//! Gateway shared runtime state, Host/Origin/CORS/CSRF/Auth/Idempotency enforcement,
//! strict JSON body parsing, audit recording, and Problem Details HTTP response rendering.

use crate::backend::GatewayBackend;
use crate::downloads::{ArtifactDeleteGate, LogEtagCache};
use crate::error::{ApiError, ApiResult, HEADER_AUDIT_STATUS, HEADER_ERROR_CODE};
use crate::idempotency::IdempotencyCoalescer;
use crate::security::{
    AuditEvent, Principal, SecurityPolicy, SecurityProfile, is_allowed_gateway_host,
    is_same_gateway_origin, is_valid_idempotency_key,
};
use axum::body::Body;
use axum::extract::State;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use axum::middleware::Next;
use bytes::Bytes;
use miro_ego_core::ids::new_uuid_v4;
use miro_ego_core::sys::fs::{DEFAULT_IO_BUFFER_BYTES, parse_strict_json_value};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, watch};

pub const MAX_BODY_BYTES: usize = 64 * 1024;
pub const MAX_JSON_DEPTH: usize = 32;
pub const DEFAULT_REQUEST_BODY_TIMEOUT: Duration = Duration::from_secs(10);
pub const DEFAULT_DOWNLOAD_STALL_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_DOWNLOAD_MIN_BYTES_PER_SEC: u64 = 16 * 1024;
pub const DEFAULT_SSE_SEND_STALL_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_PREVIEW_FRAME_INACTIVITY_TIMEOUT: Duration = Duration::from_secs(12);

/// Canonicalized peer IP address injected into Axum request extensions by [`crate::server::GatewayServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerIp(pub IpAddr);

impl PeerIp {
    pub fn is_loopback(self) -> bool {
        canonicalize_peer_ip(self.0).is_loopback()
    }
}

/// Normalize IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4 so per-IP caps and loopback
/// checks treat dual-stack mappings identically.
pub fn canonicalize_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Bucket non-loopback IPv6 peers by `/64` prefix so a single SLAAC LAN host cannot bypass
/// per-IP caps by rotating interface identifiers across the same `/64` subnet (`R2-API-11`).
pub fn bucket_external_peer_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            IpAddr::V6(Ipv6Addr::new(
                segs[0], segs[1], segs[2], segs[3], 0, 0, 0, 0,
            ))
        }
    }
}

/// Lightweight lock-free tracker for detached async and blocking tasks so graceful shutdown can
/// wait for all mutating / `/data`-fd tasks to unwind cleanly (`API-03`).
#[derive(Default)]
pub struct TaskTracker {
    active: AtomicUsize,
    notify: Notify,
}

/// RAII guard decrementing [`TaskTracker`] when a tracked task completes or unwinds.
pub struct TaskGuard {
    tracker: Arc<TaskTracker>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        if self.tracker.active.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.tracker.notify.notify_waiters();
        }
    }
}

impl TaskTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: AtomicUsize::new(0),
            notify: Notify::new(),
        })
    }

    pub fn track(self: &Arc<Self>) -> TaskGuard {
        self.active.fetch_add(1, Ordering::AcqRel);
        TaskGuard {
            tracker: Arc::clone(self),
        }
    }

    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    pub async fn wait_idle(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.active.load(Ordering::Acquire) == 0 {
                return;
            }
            notified.await;
        }
    }

    /// Wait up to `timeout` for all tracked tasks to finish. Returns `true` if completely idle.
    pub async fn drain(&self, timeout: Duration) -> bool {
        if self.active.load(Ordering::Acquire) == 0 {
            return true;
        }
        tokio::time::timeout(timeout, self.wait_idle())
            .await
            .is_ok()
    }
}

/// Fair admission limiter enforcing a global ceiling (`total_semaphore`), a reserved loopback
/// slice immune to external exhaustion, and a per-external-IP (IPv6 `/64` bucketed) cap (`API-01`).
pub struct FairSlotLimiter {
    total_semaphore: Arc<Semaphore>,
    external_semaphore: Arc<Semaphore>,
    max_per_ip: usize,
    per_ip_counts: Mutex<HashMap<IpAddr, usize>>,
}

/// RAII concurrency permit returned by [`FairSlotLimiter::try_acquire`].
pub struct SlotPermit {
    _total_permit: OwnedSemaphorePermit,
    _external_permit: Option<OwnedSemaphorePermit>,
    tracked_external_ip: Option<(Arc<FairSlotLimiter>, IpAddr)>,
}

impl Drop for SlotPermit {
    fn drop(&mut self) {
        if let Some((limiter, ip)) = self.tracked_external_ip.take()
            && let Ok(mut counts) = limiter.per_ip_counts.lock()
            && let Some(active) = counts.get_mut(&ip)
        {
            *active = active.saturating_sub(1);
            if *active == 0 {
                counts.remove(&ip);
            }
        }
    }
}

impl FairSlotLimiter {
    pub fn new(
        total_semaphore: Arc<Semaphore>,
        total_capacity: usize,
        loopback_reserve: usize,
        max_per_ip: usize,
    ) -> Arc<Self> {
        let total = total_capacity.max(1);
        let effective_reserve = if total > 1 {
            loopback_reserve.min(total - 1)
        } else {
            0
        };
        let max_external = (total - effective_reserve).max(1);
        let capped_per_ip = max_per_ip.min(max_external).max(1);
        Arc::new(Self {
            total_semaphore,
            external_semaphore: Arc::new(Semaphore::new(max_external)),
            max_per_ip: capped_per_ip,
            per_ip_counts: Mutex::new(HashMap::new()),
        })
    }

    /// Try to acquire one slot for `peer_ip` (`None` is treated as loopback for direct router tests).
    pub fn try_acquire(self: &Arc<Self>, peer_ip: Option<IpAddr>) -> Option<SlotPermit> {
        let canonical = peer_ip.map(canonicalize_peer_ip);
        let is_loopback = canonical.is_none_or(|ip| ip.is_loopback());
        if is_loopback {
            let total_permit = Arc::clone(&self.total_semaphore).try_acquire_owned().ok()?;
            return Some(SlotPermit {
                _total_permit: total_permit,
                _external_permit: None,
                tracked_external_ip: None,
            });
        }

        let bucket =
            bucket_external_peer_ip(canonical.unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)));
        let external_permit = Arc::clone(&self.external_semaphore)
            .try_acquire_owned()
            .ok()?;

        // Check per-IP cap first under mutex, then acquire total semaphore; rollback on failure.
        {
            let mut counts = self.per_ip_counts.lock().ok()?;
            let active = counts.entry(bucket).or_insert(0);
            if *active >= self.max_per_ip {
                if *active == 0 {
                    counts.remove(&bucket);
                }
                return None;
            }
            *active += 1;
        }

        match Arc::clone(&self.total_semaphore).try_acquire_owned() {
            Ok(total_permit) => Some(SlotPermit {
                _total_permit: total_permit,
                _external_permit: Some(external_permit),
                tracked_external_ip: Some((Arc::clone(self), bucket)),
            }),
            Err(_) => {
                if let Ok(mut counts) = self.per_ip_counts.lock()
                    && let Some(active) = counts.get_mut(&bucket)
                {
                    *active = active.saturating_sub(1);
                    if *active == 0 {
                        counts.remove(&bucket);
                    }
                }
                None
            }
        }
    }
}

/// Exact `Access-Control-Expose-Headers` value mandated by Miro-Ego Device API v1.
pub const CORS_EXPOSE_HEADERS: &str = "Accept-Ranges, Content-Range, ETag, Idempotency-Replayed, Retry-After, Miro-Ego-Audit-Status, Miro-Ego-Error-Code, Miro-Ego-Manifest-SHA256, Miro-Ego-Wait-State";

/// Runtime limits and parameters shared by all HTTP/HTTPS gateway handlers.
#[derive(Debug, Clone)]
pub struct GatewayRuntimeConfig {
    pub external_scheme: String,
    pub max_concurrent_downloads: usize,
    pub max_downloads_per_ip: usize,
    pub download_loopback_reserve: usize,
    pub max_sse_connections: usize,
    pub max_sse_per_ip: usize,
    pub sse_loopback_reserve: usize,
    pub max_preview_streams: usize,
    pub max_preview_per_ip: usize,
    pub preview_loopback_reserve: usize,
    pub max_firmware_slots: usize,
    pub max_firmware_check_slots: usize,
    pub sse_heartbeat_interval: Duration,
    pub sse_send_stall_timeout: Duration,
    pub preview_frame_inactivity_timeout: Duration,
    pub download_chunk_bytes: usize,
    pub download_stall_timeout: Duration,
    pub download_min_bytes_per_sec: u64,
    pub request_body_timeout: Duration,
}

impl Default for GatewayRuntimeConfig {
    fn default() -> Self {
        Self {
            external_scheme: "http".to_owned(),
            max_concurrent_downloads: 8,
            max_downloads_per_ip: 2,
            download_loopback_reserve: 1,
            max_sse_connections: 6,
            max_sse_per_ip: 2,
            sse_loopback_reserve: 1,
            max_preview_streams: 3,
            max_preview_per_ip: 1,
            preview_loopback_reserve: 1,
            max_firmware_slots: 4,
            max_firmware_check_slots: 4,
            sse_heartbeat_interval: Duration::from_secs(15),
            sse_send_stall_timeout: DEFAULT_SSE_SEND_STALL_TIMEOUT,
            preview_frame_inactivity_timeout: DEFAULT_PREVIEW_FRAME_INACTIVITY_TIMEOUT,
            download_chunk_bytes: DEFAULT_IO_BUFFER_BYTES,
            download_stall_timeout: DEFAULT_DOWNLOAD_STALL_TIMEOUT,
            download_min_bytes_per_sec: DEFAULT_DOWNLOAD_MIN_BYTES_PER_SEC,
            request_body_timeout: DEFAULT_REQUEST_BODY_TIMEOUT,
        }
    }
}

/// Shared gateway state injected into every Axum handler and middleware layer.
pub struct GatewayState {
    pub backend: Arc<dyn GatewayBackend>,
    pub security: Arc<SecurityPolicy>,
    pub config: GatewayRuntimeConfig,
    pub allowed_hosts: Arc<HashSet<String>>,
    pub download_semaphore: Arc<Semaphore>,
    pub download_limiter: Arc<FairSlotLimiter>,
    pub artifact_delete_gate: Arc<ArtifactDeleteGate>,
    pub idempotency_coalescer: Arc<IdempotencyCoalescer>,
    pub log_etag_cache: Arc<LogEtagCache>,
    pub sse_semaphore: Arc<Semaphore>,
    pub sse_limiter: Arc<FairSlotLimiter>,
    pub preview_semaphore: Arc<Semaphore>,
    pub preview_limiter: Arc<FairSlotLimiter>,
    pub firmware_semaphore: Arc<Semaphore>,
    pub firmware_check_semaphore: Arc<Semaphore>,
    pub task_tracker: Arc<TaskTracker>,
    shutdown_tx: watch::Sender<bool>,
    pub shutdown_rx: watch::Receiver<bool>,
}

impl GatewayState {
    pub fn new(
        backend: Arc<dyn GatewayBackend>,
        security: Arc<SecurityPolicy>,
        allowed_hosts: HashSet<String>,
        config: GatewayRuntimeConfig,
    ) -> Arc<Self> {
        let max_downloads = config.max_concurrent_downloads.max(1);
        let max_sse = config.max_sse_connections.max(1);
        let max_preview = config.max_preview_streams.max(1);
        let max_fw = config.max_firmware_slots.max(1);
        let max_fw_check = config.max_firmware_check_slots.max(1);
        let download_semaphore = Arc::new(Semaphore::new(max_downloads));
        let sse_semaphore = Arc::new(Semaphore::new(max_sse));
        let preview_semaphore = Arc::new(Semaphore::new(max_preview));
        let download_limiter = FairSlotLimiter::new(
            Arc::clone(&download_semaphore),
            max_downloads,
            config.download_loopback_reserve,
            config.max_downloads_per_ip,
        );
        let sse_limiter = FairSlotLimiter::new(
            Arc::clone(&sse_semaphore),
            max_sse,
            config.sse_loopback_reserve,
            config.max_sse_per_ip,
        );
        let preview_limiter = FairSlotLimiter::new(
            Arc::clone(&preview_semaphore),
            max_preview,
            config.preview_loopback_reserve,
            config.max_preview_per_ip,
        );
        let task_tracker = TaskTracker::new();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        Arc::new(Self {
            backend,
            security,
            config,
            allowed_hosts: Arc::new(allowed_hosts),
            download_semaphore,
            download_limiter,
            artifact_delete_gate: Arc::new(ArtifactDeleteGate::new()),
            idempotency_coalescer: Arc::new(
                IdempotencyCoalescer::default().with_task_tracker(Arc::clone(&task_tracker)),
            ),
            log_etag_cache: Arc::new(LogEtagCache::default()),
            sse_semaphore,
            sse_limiter,
            preview_semaphore,
            preview_limiter,
            firmware_semaphore: Arc::new(Semaphore::new(max_fw)),
            firmware_check_semaphore: Arc::new(Semaphore::new(max_fw_check)),
            task_tracker,
            shutdown_tx,
            shutdown_rx,
        })
    }

    /// Subscribe to the gateway-wide graceful shutdown signal.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_rx.clone()
    }

    /// Broadcast immediate graceful shutdown to all open SSE, preview, download, and HTTP/1.1 tasks.
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Drain all detached gateway background tasks (mutations, deletes, pinned permits, file
    /// readers, SSE/H.264 pump tasks) up to `timeout`. Returns `true` if all tasks finished.
    pub async fn drain_background_tasks(&self, timeout: Duration) -> bool {
        self.task_tracker.drain(timeout).await
    }
}

/// Per-request security & audit context extracted in handlers.
pub struct RequestCtx {
    pub request_id: String,
    pub is_head: bool,
    pub audit_failed: bool,
    pub cors_origin: Option<String>,
}

impl RequestCtx {
    pub fn new(method: &Method, headers: &HeaderMap, security: &SecurityPolicy) -> Self {
        let cors_origin = match single_header(headers, header::ORIGIN) {
            HeaderExtract::Single(origin) if security.allowed_origins().contains(origin) => {
                Some(origin.to_owned())
            }
            _ => None,
        };
        Self {
            request_id: new_uuid_v4(),
            is_head: *method == Method::HEAD,
            audit_failed: false,
            cors_origin,
        }
    }

    pub fn new_with_state(method: &Method, headers: &HeaderMap, state: &GatewayState) -> Self {
        let mut ctx = Self::new(method, headers, &state.security);
        if ctx.cors_origin.is_none()
            && let HeaderExtract::Single(origin) = single_header(headers, header::ORIGIN)
            && let HeaderExtract::Single(host) = single_header(headers, header::HOST)
            && is_same_gateway_origin(
                origin,
                host,
                &state.config.external_scheme,
                &state.allowed_hosts,
            )
        {
            ctx.cors_origin = Some(origin.to_owned());
        }
        ctx
    }

    pub async fn audit(
        &mut self,
        state: &GatewayState,
        operation_id: &str,
        resource_id: Option<&str>,
        outcome: &str,
        principal: Option<&Principal>,
    ) -> bool {
        let event = AuditEvent::new(
            &self.request_id,
            principal.map(|p| p.principal_id().to_owned()),
            operation_id,
            resource_id.map(str::to_owned),
            outcome,
        );
        match state.backend.record_audit_durable(event).await {
            Ok(true) => true,
            Ok(false) => {
                self.audit_failed = true;
                true
            }
            Err(_) => {
                self.audit_failed = true;
                false
            }
        }
    }

    /// Record the fail-closed `"allowed"` audit event after request parameters/body pass validation.
    pub async fn record_allowed(
        &mut self,
        state: &GatewayState,
        operation_id: &str,
        resource_id: Option<&str>,
        principal: &Principal,
    ) -> Result<(), Box<Response<Body>>> {
        if !self
            .audit(state, operation_id, resource_id, "allowed", Some(principal))
            .await
        {
            return Err(Box::new(self.error_response(ApiError::audit_unavailable())));
        }
        Ok(())
    }

    /// Authorize a read operation (`Host`, `Origin`, `Authorization`, permission, and fail-closed audit).
    pub async fn authorize_read(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
        resource_id: Option<&str>,
    ) -> Result<Principal, Box<Response<Body>>> {
        self.authorize_inner(state, headers, operation_id, resource_id, true)
            .await
    }

    /// Authorize read headers (`Host`, `Origin`, `Authorization`, permission) BEFORE validating
    /// query/header syntax so malformed requests emit `"invalid_request"` instead of `"allowed"`.
    pub async fn authorize_read_headers(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
        resource_id: Option<&str>,
    ) -> Result<Principal, Box<Response<Body>>> {
        self.authorize_inner(state, headers, operation_id, resource_id, false)
            .await
    }

    /// Authorize a write operation (`Host`, `Origin`, `Authorization`, permission, `X-CSRF-Token`,
    /// and fail-closed audit).
    pub async fn authorize_write(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
    ) -> Result<Principal, Box<Response<Body>>> {
        self.authorize_write_inner(state, headers, operation_id, true, true)
            .await
    }

    /// Authorize write headers (`Host`, `Origin`, `Authorization`, permission, `X-CSRF-Token`)
    /// BEFORE reading and validating the JSON body.
    pub async fn authorize_write_headers(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
    ) -> Result<Principal, Box<Response<Body>>> {
        self.authorize_write_inner(state, headers, operation_id, true, false)
            .await
    }

    /// Authorize idempotent command headers (`Host`, `Origin`, `Authorization`, permission,
    /// `X-CSRF-Token`, `Idempotency-Key`) BEFORE reading and validating the JSON body.
    pub async fn authorize_command_headers(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
    ) -> Result<(Principal, String), Box<Response<Body>>> {
        let principal = self
            .authorize_write_inner(state, headers, operation_id, true, false)
            .await?;
        let key = match single_header_str(headers, "idempotency-key") {
            HeaderExtract::Single(key) if is_valid_idempotency_key(key) => key.to_owned(),
            _ => {
                self.audit(
                    state,
                    operation_id,
                    None,
                    "invalid_request",
                    Some(&principal),
                )
                .await;
                return Err(Box::new(self.error_response(ApiError::bad_request(
                    "Idempotency-Key header is missing or invalid",
                ))));
            }
        };
        Ok((principal, key))
    }

    async fn authorize_write_inner(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
        require_unscoped_permission: bool,
        emit_allowed_audit: bool,
    ) -> Result<Principal, Box<Response<Body>>> {
        let (principal, authenticated_bearer_digest) = self
            .authenticate_caller(state, headers, operation_id, None)
            .await?;
        let permitted = if require_unscoped_permission {
            principal.permits(operation_id, None)
        } else {
            principal.has_operation_permission(operation_id)
        };
        if !permitted {
            self.audit(state, operation_id, None, "forbidden", Some(&principal))
                .await;
            return Err(Box::new(self.error_response(ApiError::forbidden(
                "forbidden",
                "principal is not authorized for this operation or resource",
            ))));
        }

        let origin_ext = single_header(headers, header::ORIGIN);
        if state.security.profile() == SecurityProfile::Customer {
            match origin_ext {
                HeaderExtract::Single(_) => {}
                HeaderExtract::Missing | HeaderExtract::Multiple => {
                    self.audit(
                        state,
                        operation_id,
                        None,
                        "origin_forbidden",
                        Some(&principal),
                    )
                    .await;
                    return Err(Box::new(self.error_response(ApiError::forbidden(
                        "origin_forbidden",
                        "customer mutation request must provide a single allowed Origin header",
                    ))));
                }
            }
        }

        let host_str = match single_header(headers, header::HOST) {
            HeaderExtract::Single(h) => Some(h),
            _ => None,
        };
        let is_cross_origin = match origin_ext {
            HeaderExtract::Single(origin) => !host_str.is_some_and(|h| {
                is_same_gateway_origin(
                    origin,
                    h,
                    &state.config.external_scheme,
                    &state.allowed_hosts,
                )
            }),
            HeaderExtract::Missing => false,
            HeaderExtract::Multiple => true,
        };

        let csrf_required = state.security.profile() == SecurityProfile::Customer
            || state.security.has_csrf_token()
            || is_cross_origin;

        let csrf_header = single_header_str(headers, "x-csrf-token");
        let csrf_ok = match csrf_header {
            HeaderExtract::Multiple => false,
            HeaderExtract::Missing => !csrf_required,
            HeaderExtract::Single(val) => {
                !csrf_required
                    || state
                        .security
                        .verify_csrf_for_caller(Some(val), authenticated_bearer_digest.as_ref())
            }
        };
        if !csrf_ok {
            self.audit(
                state,
                operation_id,
                None,
                "csrf_forbidden",
                Some(&principal),
            )
            .await;
            return Err(Box::new(self.error_response(ApiError::forbidden(
                "csrf_forbidden",
                "X-CSRF-Token is missing or invalid",
            ))));
        }

        if emit_allowed_audit
            && !self
                .audit(state, operation_id, None, "allowed", Some(&principal))
                .await
        {
            return Err(Box::new(self.error_response(ApiError::audit_unavailable())));
        }
        Ok(principal)
    }

    /// Authorize an idempotent command operation (all write checks + required `Idempotency-Key`
    /// verified BEFORE emitting the fail-closed `"allowed"` audit event).
    pub async fn authorize_command(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
    ) -> Result<(Principal, String), Box<Response<Body>>> {
        let principal = self
            .authorize_write_inner(state, headers, operation_id, true, false)
            .await?;
        let key = match single_header_str(headers, "idempotency-key") {
            HeaderExtract::Single(key) if is_valid_idempotency_key(key) => key.to_owned(),
            _ => {
                self.audit(
                    state,
                    operation_id,
                    None,
                    "invalid_request",
                    Some(&principal),
                )
                .await;
                return Err(Box::new(self.error_response(ApiError::bad_request(
                    "Idempotency-Key header is missing or invalid",
                ))));
            }
        };
        if !self
            .audit(state, operation_id, None, "allowed", Some(&principal))
            .await
        {
            return Err(Box::new(self.error_response(ApiError::audit_unavailable())));
        }
        Ok((principal, key))
    }

    /// Authenticate, CSRF-validate, and check `Idempotency-Key` for a resource-scoped idempotent
    /// command (`deleteSessions`) before per-target resource IDs are inspected in the JSON body.
    /// Emits `"invalid_request"` if `Idempotency-Key` is missing/invalid; `"allowed"` is emitted
    /// after body and resource-level authorization succeed.
    pub async fn authorize_resource_command_headers(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
    ) -> Result<(Principal, String), Box<Response<Body>>> {
        let principal = self
            .authorize_write_inner(state, headers, operation_id, false, false)
            .await?;
        match single_header_str(headers, "idempotency-key") {
            HeaderExtract::Single(key) if is_valid_idempotency_key(key) => {
                Ok((principal, key.to_owned()))
            }
            _ => {
                self.audit(
                    state,
                    operation_id,
                    None,
                    "invalid_request",
                    Some(&principal),
                )
                .await;
                Err(Box::new(self.error_response(ApiError::bad_request(
                    "Idempotency-Key header is missing or invalid",
                ))))
            }
        }
    }

    /// Authenticate a caller (`Host`, `Origin`, Bearer token) and verify operation-level permission
    /// BEFORE validating parameterized path segments. Guarantees unauthenticated Customer callers
    /// always fail closed with `401 Unauthorized` even for malformed session IDs or log traversal paths.
    pub async fn authenticate_for_operation(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
    ) -> Result<Principal, Box<Response<Body>>> {
        let (principal, _) = self
            .authenticate_caller(state, headers, operation_id, None)
            .await?;
        if !principal.has_operation_permission(operation_id) {
            self.audit(state, operation_id, None, "forbidden", Some(&principal))
                .await;
            return Err(Box::new(self.error_response(ApiError::forbidden(
                "forbidden",
                "principal is not authorized for this operation or resource",
            ))));
        }
        Ok(principal)
    }

    /// Enforce resource-scoped permission and fail-closed `"allowed"` audit after path parameters
    /// have been validated for an already-authenticated principal.
    pub async fn authorize_resource_read(
        &mut self,
        state: &GatewayState,
        principal: &Principal,
        operation_id: &str,
        resource_id: Option<&str>,
    ) -> Result<(), Box<Response<Body>>> {
        if !principal.permits(operation_id, resource_id) {
            self.audit(
                state,
                operation_id,
                resource_id,
                "forbidden",
                Some(principal),
            )
            .await;
            return Err(Box::new(self.error_response(ApiError::forbidden(
                "forbidden",
                "principal is not authorized for this operation or resource",
            ))));
        }
        if !self
            .audit(state, operation_id, resource_id, "allowed", Some(principal))
            .await
        {
            return Err(Box::new(self.error_response(ApiError::audit_unavailable())));
        }
        Ok(())
    }

    async fn authenticate_caller(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
        resource_id: Option<&str>,
    ) -> Result<(Principal, Option<[u8; 32]>), Box<Response<Body>>> {
        // 1. Host allowlist (anti-DNS-rebinding)
        let host_value = match single_header(headers, header::HOST) {
            HeaderExtract::Single(h) if is_allowed_gateway_host(h, &state.allowed_hosts) => Some(h),
            HeaderExtract::Missing => None,
            HeaderExtract::Single(_) | HeaderExtract::Multiple => {
                self.audit(state, operation_id, resource_id, "origin_forbidden", None)
                    .await;
                return Err(Box::new(self.error_response(ApiError::forbidden(
                    "origin_forbidden",
                    "request Host header is not allowed",
                ))));
            }
        };

        // 2. Origin allowlist
        match single_header(headers, header::ORIGIN) {
            HeaderExtract::Missing => {}
            HeaderExtract::Multiple => {
                self.audit(state, operation_id, resource_id, "origin_forbidden", None)
                    .await;
                return Err(Box::new(self.error_response(ApiError::forbidden(
                    "origin_forbidden",
                    "multiple Origin headers are not allowed",
                ))));
            }
            HeaderExtract::Single(origin) => {
                let same_origin = host_value.is_some_and(|h| {
                    is_same_gateway_origin(
                        origin,
                        h,
                        &state.config.external_scheme,
                        &state.allowed_hosts,
                    )
                });
                if !same_origin && !state.security.allowed_origins().contains(origin) {
                    self.audit(state, operation_id, resource_id, "origin_forbidden", None)
                        .await;
                    return Err(Box::new(self.error_response(ApiError::forbidden(
                        "origin_forbidden",
                        "request Origin is not allowed",
                    ))));
                }
            }
        }

        // 3. Bearer authentication
        let auth_header = match single_header(headers, header::AUTHORIZATION) {
            HeaderExtract::Single(val) => Some(val),
            HeaderExtract::Missing => None,
            HeaderExtract::Multiple => {
                self.audit(state, operation_id, resource_id, "unauthorized", None)
                    .await;
                return Err(Box::new(self.error_response(ApiError::unauthorized(
                    "multiple Authorization headers are not allowed",
                ))));
            }
        };
        let Some((principal, bearer_digest)) = state.security.authenticate_with_token(auth_header)
        else {
            self.audit(state, operation_id, resource_id, "unauthorized", None)
                .await;
            return Err(Box::new(self.error_response(ApiError::unauthorized(
                "bearer credential is missing or invalid",
            ))));
        };
        Ok((principal.clone(), bearer_digest))
    }

    async fn authorize_inner(
        &mut self,
        state: &GatewayState,
        headers: &HeaderMap,
        operation_id: &str,
        resource_id: Option<&str>,
        emit_allowed_audit: bool,
    ) -> Result<Principal, Box<Response<Body>>> {
        let (principal, _) = self
            .authenticate_caller(state, headers, operation_id, resource_id)
            .await?;

        // 4. Operation / resource permission
        if !principal.permits(operation_id, resource_id) {
            self.audit(
                state,
                operation_id,
                resource_id,
                "forbidden",
                Some(&principal),
            )
            .await;
            return Err(Box::new(self.error_response(ApiError::forbidden(
                "forbidden",
                "principal is not authorized for this operation or resource",
            ))));
        }

        // 5. Fail-closed audit sink on allowed read requests
        if emit_allowed_audit
            && !self
                .audit(
                    state,
                    operation_id,
                    resource_id,
                    "allowed",
                    Some(&principal),
                )
                .await
        {
            return Err(Box::new(self.error_response(ApiError::audit_unavailable())));
        }

        Ok(principal)
    }

    pub fn json_response(
        &self,
        status: StatusCode,
        body: &Value,
        extra_headers: &[(&str, &str)],
    ) -> Response<Body> {
        let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
        self.json_bytes_response(status, Bytes::from(payload), extra_headers)
    }

    pub fn json_bytes_response(
        &self,
        status: StatusCode,
        payload: Bytes,
        extra_headers: &[(&str, &str)],
    ) -> Response<Body> {
        let len = payload.len();
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .header(header::CONTENT_LENGTH, len.to_string())
            .header(header::CACHE_CONTROL, "no-store");
        builder = self.apply_common_headers(builder, extra_headers);
        let resp_body = if self.is_head {
            Body::empty()
        } else {
            Body::from(payload)
        };
        builder.body(resp_body).unwrap_or_else(|_| fallback_500())
    }

    pub fn empty_response(
        &self,
        status: StatusCode,
        extra_headers: &[(&str, &str)],
    ) -> Response<Body> {
        let mut builder = Response::builder()
            .status(status)
            .header(header::CACHE_CONTROL, "no-store");
        if self.is_head || !(status == StatusCode::NO_CONTENT || status.is_informational()) {
            builder = builder.header(header::CONTENT_LENGTH, "0");
        }
        builder = self.apply_common_headers(builder, extra_headers);
        builder
            .body(Body::empty())
            .unwrap_or_else(|_| fallback_500())
    }

    pub fn error_response(&self, error: ApiError) -> Response<Body> {
        let status =
            StatusCode::from_u16(error.status_code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut extra: Vec<(&str, &str)> = error
            .headers_slice()
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let has_error_code_header = extra
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(HEADER_ERROR_CODE));
        if !has_error_code_header {
            extra.push((HEADER_ERROR_CODE, error.code.as_str()));
        }
        if matches!(
            status,
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::REQUEST_TIMEOUT
        ) && !extra
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
        {
            extra.push(("Connection", "close"));
        }
        if self.is_head {
            return self.empty_response(status, &extra);
        }
        let problem = error.to_problem_json(&self.request_id);
        let payload = serde_json::to_vec(&problem).unwrap_or_else(|_| b"{}".to_vec());
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/problem+json")
            .header(header::CONTENT_LENGTH, payload.len().to_string())
            .header(header::CACHE_CONTROL, "no-store");
        builder = self.apply_common_headers(builder, &extra);
        builder
            .body(Body::from(payload))
            .unwrap_or_else(|_| fallback_500())
    }

    pub fn apply_common_headers(
        &self,
        mut builder: axum::http::response::Builder,
        extra_headers: &[(&str, &str)],
    ) -> axum::http::response::Builder {
        if self.audit_failed {
            builder = builder.header(HEADER_AUDIT_STATUS, "unavailable");
        }
        for (name, value) in extra_headers {
            if let (Ok(h_name), Ok(h_val)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) {
                builder = builder.header(h_name, h_val);
            }
        }
        if let Some(origin) = &self.cors_origin {
            builder = builder
                .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.as_str())
                .header(header::ACCESS_CONTROL_EXPOSE_HEADERS, CORS_EXPOSE_HEADERS)
                .header(header::VARY, "Origin");
        }
        builder
    }
}

/// Result of inspecting a single-valued HTTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderExtract<'a> {
    Missing,
    Single(&'a str),
    Multiple,
}

pub fn single_header(headers: &HeaderMap, name: HeaderName) -> HeaderExtract<'_> {
    let mut iter = headers.get_all(name).iter();
    let Some(first) = iter.next() else {
        return HeaderExtract::Missing;
    };
    if iter.next().is_some() {
        return HeaderExtract::Multiple;
    }
    match first.to_str() {
        Ok(s) => HeaderExtract::Single(s),
        Err(_) => HeaderExtract::Multiple,
    }
}

pub fn single_header_str<'a>(headers: &'a HeaderMap, name: &str) -> HeaderExtract<'a> {
    let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) else {
        return HeaderExtract::Missing;
    };
    single_header(headers, header_name)
}

/// Strictly read and parse a bounded JSON object body (`<= 64 KiB`, `Content-Type: application/json`,
/// rejecting duplicate JSON keys and nesting depth > 32) using the default body read timeout.
pub async fn read_strict_json_object(
    headers: &HeaderMap,
    body: Body,
) -> ApiResult<(Value, Vec<u8>)> {
    read_strict_json_object_with_timeout(headers, body, DEFAULT_REQUEST_BODY_TIMEOUT).await
}

/// Strictly read and parse a bounded JSON object body (`<= 64 KiB`) within `body_timeout`
/// to defeat slowloris request-body trickle attacks.
pub async fn read_strict_json_object_with_timeout(
    headers: &HeaderMap,
    body: Body,
    body_timeout: Duration,
) -> ApiResult<(Value, Vec<u8>)> {
    match single_header(headers, header::CONTENT_TYPE) {
        HeaderExtract::Single(ct) => {
            let media = ct.split(';').next().unwrap_or("").trim();
            if !media.eq_ignore_ascii_case("application/json") {
                return Err(ApiError::bad_request(
                    "Content-Type must be application/json",
                ));
            }
        }
        HeaderExtract::Missing => {
            return Err(ApiError::bad_request(
                "Content-Type must be application/json",
            ));
        }
        HeaderExtract::Multiple => {
            return Err(ApiError::bad_request(
                "Content-Type header may appear only once",
            ));
        }
    }

    let effective_timeout = body_timeout.max(Duration::from_millis(20));
    let raw_res = tokio::time::timeout(
        effective_timeout,
        axum::body::to_bytes(body, MAX_BODY_BYTES),
    )
    .await
    .map_err(|_| ApiError::request_timeout("request body read timed out"))?;
    let raw = raw_res.map_err(|_| {
        ApiError::bad_request("request body exceeds 64 KiB limit or failed to read")
    })?;
    if raw.is_empty() {
        return Err(ApiError::bad_request("request body must not be empty"));
    }
    let parsed = parse_strict_json_value(&raw, MAX_JSON_DEPTH)
        .map_err(|err| ApiError::bad_request(format!("invalid JSON body: {err}")))?;
    if !parsed.is_object() {
        return Err(ApiError::bad_request("request body must be a JSON object"));
    }
    let canonical = canonicalize_json_bytes(&parsed)?;
    Ok((parsed, canonical))
}

/// Produce deterministic sorted-key compact JSON bytes for idempotency payload comparison.
pub fn canonicalize_json_bytes(value: &Value) -> ApiResult<Vec<u8>> {
    let sorted = sort_json_value(value);
    serde_json::to_vec(&sorted)
        .map_err(|err| ApiError::internal("serialization_failed", format!("{err}")))
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.cmp(b.0));
            let mut out = serde_json::Map::with_capacity(entries.len());
            for (k, v) in entries {
                out.insert(k.clone(), sort_json_value(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

/// Handle `OPTIONS` preflight requests against one declarative route's allowed methods & headers.
pub async fn handle_options_preflight(
    state: &GatewayState,
    headers: &HeaderMap,
    allowed_methods: &[&str],
    allowed_headers_fn: fn(&str) -> &'static [&'static str],
) -> Response<Body> {
    let mut ctx = RequestCtx::new_with_state(&Method::OPTIONS, headers, state);

    // Host allowlist is enforced on OPTIONS as well as all HTTP methods.
    let host_value = match single_header(headers, header::HOST) {
        HeaderExtract::Single(h) if is_allowed_gateway_host(h, &state.allowed_hosts) => Some(h),
        HeaderExtract::Missing => None,
        HeaderExtract::Single(_) | HeaderExtract::Multiple => {
            ctx.audit(state, "options", None, "origin_forbidden", None)
                .await;
            return ctx.error_response(ApiError::forbidden(
                "origin_forbidden",
                "request Host header is not allowed",
            ));
        }
    };

    let allow_header = allowed_methods.join(", ");
    let origin = match single_header(headers, header::ORIGIN) {
        HeaderExtract::Missing => {
            return ctx.empty_response(StatusCode::NO_CONTENT, &[("Allow", &allow_header)]);
        }
        HeaderExtract::Multiple => {
            ctx.audit(state, "options", None, "origin_forbidden", None)
                .await;
            return ctx.error_response(ApiError::forbidden(
                "origin_forbidden",
                "multiple Origin headers are not allowed",
            ));
        }
        HeaderExtract::Single(o) => o,
    };

    let same_origin = host_value.is_some_and(|h| {
        is_same_gateway_origin(
            origin,
            h,
            &state.config.external_scheme,
            &state.allowed_hosts,
        )
    });
    if !same_origin && !state.security.allowed_origins().contains(origin) {
        ctx.audit(state, "options", None, "origin_forbidden", None)
            .await;
        return ctx.error_response(ApiError::forbidden(
            "origin_forbidden",
            "request Origin is not allowed",
        ));
    }

    let requested_method = match single_header(headers, header::ACCESS_CONTROL_REQUEST_METHOD) {
        HeaderExtract::Single(m) => m.to_ascii_uppercase(),
        HeaderExtract::Missing => {
            return ctx.error_response(ApiError::bad_request(
                "missing Access-Control-Request-Method header",
            ));
        }
        HeaderExtract::Multiple => {
            return ctx.error_response(ApiError::bad_request(
                "Access-Control-Request-Method may appear only once",
            ));
        }
    };

    if !allowed_methods.contains(&requested_method.as_str()) {
        return ctx.error_response(ApiError::method_not_allowed(&allow_header));
    }

    let allowed_headers = allowed_headers_fn(&requested_method);
    let allowed_lower: HashSet<String> = allowed_headers
        .iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    for raw in headers.get_all(header::ACCESS_CONTROL_REQUEST_HEADERS) {
        let Ok(text) = raw.to_str() else {
            return ctx.error_response(ApiError::forbidden(
                "forbidden",
                "invalid Access-Control-Request-Headers value",
            ));
        };
        for item in text.split(',') {
            let token = item.trim().to_ascii_lowercase();
            if !token.is_empty() && !allowed_lower.contains(&token) {
                return ctx.error_response(ApiError::forbidden(
                    "forbidden",
                    "preflight requested header is not allowed",
                ));
            }
        }
    }

    let allow_headers_joined = allowed_headers.join(", ");
    ctx.empty_response(
        StatusCode::NO_CONTENT,
        &[
            ("Allow", &allow_header),
            ("Access-Control-Allow-Methods", &allow_header),
            ("Access-Control-Allow-Headers", &allow_headers_joined),
            ("Access-Control-Max-Age", "600"),
        ],
    )
}

/// Outer Axum middleware enforcing Host anti-DNS-rebinding and HTTP request framing invariants
/// on every request (including `OPTIONS`, `404`, and `405`).
pub async fn gateway_framing_and_host_middleware(
    State(state): State<Arc<GatewayState>>,
    request: Request<Body>,
    next: Next,
) -> Response<Body> {
    let method = request.method().clone();
    let version = request.version();
    let headers = request.headers();
    let mut ctx = RequestCtx::new_with_state(&method, headers, &state);

    // 1. HTTP/1.1 and HTTP/1.0 requests must include Host header
    if matches!(
        version,
        axum::http::Version::HTTP_11 | axum::http::Version::HTTP_10
    ) && headers.get(header::HOST).is_none()
    {
        return ctx.error_response(ApiError::bad_request("HTTP request must include Host"));
    }

    // 2. Host anti-DNS-rebinding check on ALL requests (including OPTIONS / unknown paths)
    match single_header(headers, header::HOST) {
        HeaderExtract::Missing => {}
        HeaderExtract::Single(h) if is_allowed_gateway_host(h, &state.allowed_hosts) => {}
        HeaderExtract::Single(_) | HeaderExtract::Multiple => {
            ctx.audit(&state, "gatewayHost", None, "origin_forbidden", None)
                .await;
            return ctx.error_response(ApiError::forbidden(
                "origin_forbidden",
                "request Host header is not allowed",
            ));
        }
    }

    // 3. Reject Transfer-Encoding on incoming request payloads
    if headers.get(header::TRANSFER_ENCODING).is_some() {
        return ctx.error_response(ApiError::bad_request(
            "Transfer-Encoding request bodies are not supported",
        ));
    }

    // 4. Validate Content-Length framing and body-less methods
    let body_allowed = matches!(method, Method::POST | Method::PUT | Method::PATCH);
    let cl_values: Vec<_> = headers.get_all(header::CONTENT_LENGTH).iter().collect();
    if cl_values.len() > 1 {
        return ctx.error_response(ApiError::bad_request(
            "Content-Length header may appear only once",
        ));
    }
    if let Some(raw_cl) = cl_values.first() {
        let Ok(cl_str) = raw_cl.to_str() else {
            return ctx.error_response(ApiError::bad_request("invalid Content-Length header"));
        };
        let trimmed = cl_str.trim();
        let valid_decimal = trimmed == "0"
            || (!trimmed.is_empty()
                && !trimmed.starts_with('0')
                && trimmed.bytes().all(|b| b.is_ascii_digit()));
        if !valid_decimal {
            return ctx.error_response(ApiError::bad_request("invalid Content-Length format"));
        }
        let Ok(len) = trimmed.parse::<usize>() else {
            return ctx.error_response(ApiError::bad_request("request body exceeds maximum size"));
        };
        if len > MAX_BODY_BYTES {
            return ctx.error_response(ApiError::bad_request("request body exceeds 64 KiB limit"));
        }
        if !body_allowed && len != 0 {
            return ctx.error_response(ApiError::bad_request(
                "request method does not accept a request body",
            ));
        }
    }

    next.run(request).await
}

fn fallback_500() -> Response<Body> {
    Response::builder()
        .status(StatusCode::INTERNAL_SERVER_ERROR)
        .body(Body::empty())
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api01_fair_slot_limiter_enforces_per_ip_ipv6_64_and_loopback_reserve() {
        let total_sem = Arc::new(Semaphore::new(4));
        let limiter = FairSlotLimiter::new(Arc::clone(&total_sem), 4, 1, 2);
        let ext_a: IpAddr = "192.168.50.10".parse().unwrap();
        let mapped_a: IpAddr = "::ffff:192.168.50.10".parse().unwrap();
        let ext_v6_1: IpAddr = "2001:db8:cafe:0001::1".parse().unwrap();
        let ext_v6_2: IpAddr = "2001:db8:cafe:0001::99".parse().unwrap();
        let ext_v6_3: IpAddr = "2001:db8:cafe:0001::abcd".parse().unwrap();
        let ext_other: IpAddr = "10.0.0.5".parse().unwrap();
        let loopback: IpAddr = "127.0.0.1".parse().unwrap();

        // Single external IP capped at 2 (including IPv4-mapped IPv6 canonicalization).
        let p1 = limiter.try_acquire(Some(ext_a)).expect("ext_a #1");
        let p2 = limiter.try_acquire(Some(mapped_a)).expect("ext_a #2");
        assert!(
            limiter.try_acquire(Some(ext_a)).is_none(),
            "3rd slot from same external IP must fail per-IP cap"
        );

        // External cap is total(4) - loopback_reserve(1) = 3; another external IP takes the 3rd.
        let p3 = limiter.try_acquire(Some(ext_v6_1)).expect("ext_v6 #1");
        assert!(
            limiter.try_acquire(Some(ext_other)).is_none(),
            "4th external slot must be rejected to preserve loopback reserve"
        );

        // Loopback STILL acquires the reserved 4th slot while external pool is saturated!
        let p_lo = limiter
            .try_acquire(Some(loopback))
            .expect("loopback reserve slot must remain available");
        assert_eq!(total_sem.available_permits(), 0);

        // Release ext_a permits and verify IPv6 /64 bucketing caps distinct host IDs at 2.
        drop((p1, p2));
        let p_v6_2 = limiter.try_acquire(Some(ext_v6_2)).expect("ext_v6 #2");
        assert!(
            limiter.try_acquire(Some(ext_v6_3)).is_none(),
            "3rd host ID in same IPv6 /64 must share per-IP bucket"
        );
        drop((p3, p_v6_2, p_lo));
        assert_eq!(total_sem.available_permits(), 4);

        // Default SSE runtime config (6 total, 1 loopback reserve, 2 per IP) supports at least
        // 2 full LAN Web UI operators (2 SSE streams each = 4 external) plus reserved loopback.
        let defaults = GatewayRuntimeConfig::default();
        assert_eq!(defaults.max_sse_connections, 6);
        assert_eq!(defaults.max_sse_per_ip, 2);
        assert_eq!(defaults.sse_loopback_reserve, 1);
        let sse_sem = Arc::new(Semaphore::new(defaults.max_sse_connections));
        let sse_limiter = FairSlotLimiter::new(
            Arc::clone(&sse_sem),
            defaults.max_sse_connections,
            defaults.sse_loopback_reserve,
            defaults.max_sse_per_ip,
        );
        let op1_a = sse_limiter
            .try_acquire(Some(ext_a))
            .expect("op1 capture sse");
        let op1_b = sse_limiter
            .try_acquire(Some(ext_a))
            .expect("op1 network sse");
        assert!(sse_limiter.try_acquire(Some(ext_a)).is_none());
        let op2_a = sse_limiter
            .try_acquire(Some(ext_other))
            .expect("op2 capture sse");
        let op2_b = sse_limiter
            .try_acquire(Some(ext_other))
            .expect("op2 network sse");
        let lo_sse = sse_limiter
            .try_acquire(Some(loopback))
            .expect("reserved loopback sse");
        drop((op1_a, op1_b, op2_a, op2_b, lo_sse));
        assert_eq!(sse_sem.available_permits(), 6);
    }

    #[tokio::test]
    async fn api03_task_tracker_drains_detached_tasks_and_times_out_when_stuck() {
        let tracker = TaskTracker::new();
        assert_eq!(tracker.active_count(), 0);
        assert!(tracker.drain(Duration::from_millis(50)).await);

        let g1 = tracker.track();
        let g2 = tracker.track();
        assert_eq!(tracker.active_count(), 2);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            drop(g1);
        });
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            drop(g2);
        });
        assert!(
            tracker.drain(Duration::from_secs(1)).await,
            "drain must wait for detached tasks and return true"
        );
        assert_eq!(tracker.active_count(), 0);

        let stuck = tracker.track();
        assert!(
            !tracker.drain(Duration::from_millis(30)).await,
            "drain must return false when a task outlives timeout"
        );
        drop(stuck);
        assert!(tracker.drain(Duration::from_millis(100)).await);
    }
}
