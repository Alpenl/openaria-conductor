//! Framed NDJSON Unix-domain-socket RPC server & client (`/run/miro-ego/deploy-control.sock`).
//!
//! Enables the unprivileged `miro-ego.service` API daemon (`User=miro-ego`, `NoNewPrivileges=yes`)
//! to trigger real privileged root `ReleaseManager` A/B updates and rollbacks while tracking
//! `FirmwareTaskSnapshot` progress (`accepted` -> `running` -> `succeeded` / `failed`), persisting
//! bounded idempotency & task state to `<state_root>/firmware-task.json`, enforcing
//! `allowed_updates_root` (`/data/updates`), and supporting clean idle auto-exit.

use crate::bundle::{default_release_public_key, validate_commit_sha, verify_bundle_manifest};
use crate::manager::{DeploymentStatus, HeldDeployLocks, ReleaseManager};
use crate::ota::{
    CurlOtaTransport, DEFAULT_DOWNLOAD_TIMEOUT, DEFAULT_MANIFEST_TIMEOUT, OtaLocalSources,
    OtaTransport, configured_manifest_url, download_and_verify_ota_bundle_with_extract_root,
    fetch_remote_release_manifest_cancellable, sweep_stale_ota_staging_dirs,
    verify_updates_root_mounted,
};
use crate::{DeployError, DeployResult};
use miro_ego_core::ids::{hex_encode, new_uuid_v4};
use miro_ego_core::locks::{LockMode, acquire_flock, acquire_maintenance_lock};
use miro_ego_core::sys::fs::{read_bounded_json, write_bytes_atomic};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::ffi::{CString, OsStr};
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const DEFAULT_DEPLOY_SOCKET_PATH: &str = "/run/miro-ego/deploy-control.sock";
pub const DEFAULT_ALLOWED_UPDATES_ROOT: &str = "/data/updates";
pub const DEPLOY_REQUEST_SCHEMA: &str = "miro-ego.deploy-control-request.v1";
pub const DEPLOY_RESPONSE_SCHEMA: &str = "miro-ego.deploy-control-response.v1";
pub const FIRMWARE_TASK_STATE_SCHEMA: &str = "miro-ego.firmware-task-state.v1";
pub const MAX_DEPLOY_RPC_LINE_BYTES: usize = 64 * 1024;
pub const MAX_DEPLOY_TASK_STATE_BYTES: usize = 512 * 1024;
pub const MAX_DEPLOY_IDEMPOTENCY_ENTRIES: usize = 512;
pub const DEFAULT_DEPLOY_SERVER_READ_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_DEPLOY_SERVER_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DEFAULT_DEPLOY_CLIENT_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_DEPLOY_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
pub const DEFAULT_DEPLOY_MAX_CONNS: usize = 8;

static DEPLOY_UMASK_LOCK: Mutex<()> = Mutex::new(());

/// Firmware task action matching OpenAPI `FirmwareTask.action`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareTaskAction {
    Update,
    Rollback,
}

/// Firmware task lifecycle state matching OpenAPI `FirmwareTask.status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareTaskStatus {
    Accepted,
    Running,
    Succeeded,
    Failed,
}

impl FirmwareTaskStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
}

/// Authoritative privileged task snapshot matching OpenAPI `FirmwareTask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareTaskSnapshot {
    pub id: String,
    pub action: FirmwareTaskAction,
    pub target_commit: String,
    pub status: FirmwareTaskStatus,
    pub message: String,
    pub started_at: u64,
    pub finished_at: Option<u64>,
}

/// Outcome of an idempotent `install` or `rollback` RPC request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployMutationOutcome {
    pub task: FirmwareTaskSnapshot,
    pub replayed: bool,
}

/// Combined deployment + task status returned by `DeployRpcClient::status()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployControlStatus {
    pub deployment: DeploymentStatus,
    pub task: Option<FirmwareTaskSnapshot>,
}

/// Wire request envelope sent over `/run/miro-ego/deploy-control.sock`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeployRpcRequest {
    pub schema: String,
    pub operation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
}

/// Wire error body returned inside failed deploy RPC responses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployRpcErrorBody {
    pub code: String,
    pub message: String,
}

/// Wire response envelope returned by the privileged deploy control server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeployRpcResponse {
    pub schema: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<DeployRpcErrorBody>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retryable: Option<bool>,
}

impl DeployRpcResponse {
    pub fn ok(operation: &str, status: u16, body: Value) -> Self {
        Self {
            schema: DEPLOY_RESPONSE_SCHEMA.to_owned(),
            ok: true,
            operation: Some(operation.to_owned()),
            status: Some(status),
            body: Some(body),
            replayed: None,
            error: None,
            retryable: None,
        }
    }

    pub fn error(
        code: impl Into<String>,
        message: impl Into<String>,
        operation: Option<&str>,
        retryable: bool,
    ) -> Self {
        Self {
            schema: DEPLOY_RESPONSE_SCHEMA.to_owned(),
            ok: false,
            operation: operation.map(str::to_owned),
            status: None,
            body: None,
            replayed: None,
            error: Some(DeployRpcErrorBody {
                code: code.into(),
                message: message.into(),
            }),
            retryable: Some(retryable),
        }
    }
}

/// Configuration for [`DeployRpcServer`].
#[derive(Clone)]
pub struct DeployRpcServerConfig {
    pub max_line_bytes: usize,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub max_concurrent_connections: usize,
    pub allowed_updates_root: PathBuf,
    pub idle_timeout: Option<Duration>,
    pub ota_manifest_url: Option<String>,
    pub ota_transport: Arc<dyn OtaTransport>,
}

impl std::fmt::Debug for DeployRpcServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeployRpcServerConfig")
            .field("max_line_bytes", &self.max_line_bytes)
            .field("read_timeout", &self.read_timeout)
            .field("write_timeout", &self.write_timeout)
            .field(
                "max_concurrent_connections",
                &self.max_concurrent_connections,
            )
            .field("allowed_updates_root", &self.allowed_updates_root)
            .field("idle_timeout", &self.idle_timeout)
            .field("ota_manifest_url", &self.ota_manifest_url)
            .finish()
    }
}

/// Alias matching [`DeployRpcServerConfig`].
pub type DeployRpcConfig = DeployRpcServerConfig;

impl Default for DeployRpcServerConfig {
    fn default() -> Self {
        Self {
            max_line_bytes: MAX_DEPLOY_RPC_LINE_BYTES,
            read_timeout: DEFAULT_DEPLOY_SERVER_READ_TIMEOUT,
            write_timeout: DEFAULT_DEPLOY_SERVER_WRITE_TIMEOUT,
            max_concurrent_connections: DEFAULT_DEPLOY_MAX_CONNS,
            allowed_updates_root: PathBuf::from(DEFAULT_ALLOWED_UPDATES_ROOT),
            idle_timeout: None,
            ota_manifest_url: configured_manifest_url(),
            ota_transport: Arc::new(CurlOtaTransport::default()),
        }
    }
}

impl DeployRpcServerConfig {
    pub fn with_allowed_updates_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.allowed_updates_root = root.into();
        self
    }

    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    pub fn with_ota_manifest_url(mut self, url: Option<String>) -> Self {
        self.ota_manifest_url = url;
        self
    }

    pub fn with_ota_transport(mut self, transport: Arc<dyn OtaTransport>) -> Self {
        self.ota_transport = transport;
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedDeployIdempotencyEntry {
    scope: String,
    request_hash: String,
    recorded_at: u64,
    task: FirmwareTaskSnapshot,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedFirmwareTaskState {
    schema: String,
    latest_task: Option<FirmwareTaskSnapshot>,
    #[serde(default)]
    idempotency: Vec<PersistedDeployIdempotencyEntry>,
}

impl Default for PersistedFirmwareTaskState {
    fn default() -> Self {
        Self {
            schema: FIRMWARE_TASK_STATE_SCHEMA.to_owned(),
            latest_task: None,
            idempotency: Vec::new(),
        }
    }
}

struct TaskState {
    active: bool,
    response_flushed: bool,
    latest_task: Option<FirmwareTaskSnapshot>,
    idempotency: Vec<PersistedDeployIdempotencyEntry>,
    worker_handle: Option<JoinHandle<()>>,
}

struct ActiveTaskDropGuard {
    coord: Arc<DeployTaskCoordinator>,
    task_id: String,
    completed_cleanly: bool,
}

impl Drop for ActiveTaskDropGuard {
    fn drop(&mut self) {
        if self.completed_cleanly {
            return;
        }
        let finished_at = unix_now_secs();
        let mut guard = self
            .coord
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(cur) = guard.latest_task.as_mut() {
            if cur.id == self.task_id && !cur.status.is_terminal() {
                cur.status = FirmwareTaskStatus::Failed;
                cur.message = "deploy worker terminated unexpectedly".to_owned();
                cur.finished_at = Some(finished_at);
            }
        }
        if let Some(snapshot) = guard.latest_task.clone() {
            for entry in &mut guard.idempotency {
                if entry.task.id == snapshot.id {
                    entry.task = snapshot.clone();
                }
            }
        }
        guard.active = false;
        let persisted = PersistedFirmwareTaskState {
            schema: FIRMWARE_TASK_STATE_SCHEMA.to_owned(),
            latest_task: guard.latest_task.clone(),
            idempotency: guard.idempotency.clone(),
        };
        drop(guard);
        if let Err(err) = self.coord.persist_task_state(&persisted) {
            eprintln!("miro-ego-deploy: warning: failed persisting dropped task state: {err}");
        }
        self.coord.bump_activity();
        self.coord.idle_cv.notify_all();
        self.coord.wake_fd.wake();
    }
}

struct ActiveConnDropGuard {
    counter: Arc<AtomicUsize>,
    coord: Arc<DeployTaskCoordinator>,
}

impl Drop for ActiveConnDropGuard {
    fn drop(&mut self) {
        let prev = self.counter.fetch_sub(1, Ordering::AcqRel);
        self.coord.idle_cv.notify_all();
        if prev == 1 {
            self.coord.wake_fd.wake();
        }
    }
}

struct DeployTaskCoordinator {
    manager: Arc<ReleaseManager>,
    allowed_updates_root: PathBuf,
    ota_manifest_url: Option<String>,
    ota_transport: Arc<dyn OtaTransport>,
    cancel: Arc<AtomicBool>,
    wake_fd: Arc<WakeEventFd>,
    state: Mutex<TaskState>,
    idle_cv: Condvar,
    flushed_cv: Condvar,
    last_activity_mono_ns: AtomicU64,
}

impl DeployTaskCoordinator {
    fn new(
        manager: Arc<ReleaseManager>,
        allowed_updates_root: PathBuf,
        ota_manifest_url: Option<String>,
        ota_transport: Arc<dyn OtaTransport>,
        cancel: Arc<AtomicBool>,
        wake_fd: Arc<WakeEventFd>,
    ) -> Arc<Self> {
        // Best-effort non-blocking startup sweep of stale `.ota-*` staging directories left by a
        // previously killed OTA worker. Only sweeps when `deployment.lock` is exclusively acquired.
        if fs::create_dir_all(&manager.paths().run_dir).is_ok()
            && let Ok(_lock) = acquire_flock(
                manager.paths().deployment_lock_file(),
                LockMode::Exclusive,
                true,
            )
        {
            sweep_stale_ota_staging_dirs(&manager.paths().releases_dir());
            sweep_stale_ota_staging_dirs(&manager.paths().deploy_state_root);
            if verify_updates_root_mounted(&allowed_updates_root).is_ok() {
                sweep_stale_ota_staging_dirs(&allowed_updates_root);
            }
        }
        let initial = load_initial_task_state(&manager);
        manager.sync_public_firmware_status(Some(initial.latest_task.clone()));
        let now_ns = monotonic_now_ns();
        Arc::new(Self {
            manager,
            allowed_updates_root,
            ota_manifest_url,
            ota_transport,
            cancel,
            wake_fd,
            state: Mutex::new(TaskState {
                active: false,
                response_flushed: false,
                latest_task: initial.latest_task,
                idempotency: initial.idempotency,
                worker_handle: None,
            }),
            idle_cv: Condvar::new(),
            flushed_cv: Condvar::new(),
            last_activity_mono_ns: AtomicU64::new(now_ns),
        })
    }

    fn update_task_message(&self, task_id: &str, message: &str) {
        let persisted = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(cur) = guard.latest_task.as_mut() {
                if cur.id == task_id && !cur.status.is_terminal() {
                    cur.message = truncate_msg(message, 1024);
                }
            }
            if let Some(snap) = guard.latest_task.clone() {
                for entry in &mut guard.idempotency {
                    if entry.task.id == snap.id {
                        entry.task = snap.clone();
                    }
                }
            }
            PersistedFirmwareTaskState {
                schema: FIRMWARE_TASK_STATE_SCHEMA.to_owned(),
                latest_task: guard.latest_task.clone(),
                idempotency: guard.idempotency.clone(),
            }
        };
        let _ = self.persist_task_state_with_sync(&persisted, false);
        self.bump_activity();
    }

    fn task_state_path(&self) -> PathBuf {
        self.manager.paths().firmware_task_file()
    }

    fn persist_task_state(&self, state: &PersistedFirmwareTaskState) -> DeployResult<()> {
        self.persist_task_state_with_sync(state, true)
    }

    fn persist_task_state_with_sync(
        &self,
        state: &PersistedFirmwareTaskState,
        sync: bool,
    ) -> DeployResult<()> {
        let path = self.task_state_path();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| DeployError::Failed {
                    message: format!("failed creating state dir {}: {err}", parent.display()),
                })?;
            }
        }
        let mut bounded = state.clone();
        let raw = serialize_bounded_task_state(&mut bounded)?;
        write_bytes_atomic(&path, &raw, 0o600, sync).map_err(|err| DeployError::Failed {
            message: format!("failed writing {}: {err}", path.display()),
        })?;
        self.manager
            .sync_public_firmware_status_with_sync(Some(bounded.latest_task.clone()), sync);
        Ok(())
    }

    fn bump_activity(&self) {
        self.last_activity_mono_ns
            .store(monotonic_now_ns(), Ordering::Release);
    }

    fn is_active(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .active
    }

    fn status(&self) -> DeployResult<DeployControlStatus> {
        let deployment = self.manager.status()?;
        let task = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .latest_task
            .clone();
        Ok(DeployControlStatus { deployment, task })
    }

    fn notify_response_flushed(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.response_flushed = true;
        self.flushed_cv.notify_all();
    }

    fn wait_for_idle(&self, timeout: Duration) -> DeployResult<Option<FirmwareTaskSnapshot>> {
        self.notify_response_flushed();
        let deadline = Instant::now() + timeout;
        let mut join_target = None;
        let snapshot = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            while guard.active {
                let now = Instant::now();
                if now >= deadline {
                    return Err(DeployError::Blocked {
                        message: "deployment_busy: timed out waiting for firmware task".to_owned(),
                    });
                }
                let wait_dur = deadline.saturating_duration_since(now);
                let (next, _) = self
                    .idle_cv
                    .wait_timeout(guard, wait_dur)
                    .unwrap_or_else(PoisonError::into_inner);
                guard = next;
            }
            if guard
                .worker_handle
                .as_ref()
                .is_some_and(std::thread::JoinHandle::is_finished)
            {
                join_target = guard.worker_handle.take();
            }
            guard.latest_task.clone()
        };
        if let Some(h) = join_target {
            let _ = h.join();
        }
        Ok(snapshot)
    }

    fn acquire_task_locks(&self) -> DeployResult<HeldDeployLocks> {
        fs::create_dir_all(&self.manager.paths().run_dir).map_err(|err| DeployError::Failed {
            message: format!(
                "failed creating run dir {}: {err}",
                self.manager.paths().run_dir.display()
            ),
        })?;
        let deploy = acquire_flock(
            self.manager.paths().deployment_lock_file(),
            LockMode::Exclusive,
            true,
        )
        .map_err(|err| match err {
            miro_ego_core::CoreError::LockBusy { message } => DeployError::Blocked {
                message: format!("deployment_busy: {message}"),
            },
            other => DeployError::Core(other),
        })?;
        let maint =
            acquire_maintenance_lock(&self.manager.paths().run_dir, LockMode::Exclusive, true)
                .map_err(|err| match err {
                    miro_ego_core::CoreError::LockBusy { message } => DeployError::Blocked {
                        message: format!("maintenance_busy: {message}"),
                    },
                    other => DeployError::Core(other),
                })?;
        Ok(HeldDeployLocks::new(deploy, maint))
    }

    fn check_idempotency_replay(
        &self,
        scope: &str,
        request_hash: &str,
    ) -> DeployResult<Option<FirmwareTaskSnapshot>> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(entry) = guard.idempotency.iter().find(|e| e.scope == scope) {
            if entry.request_hash != request_hash {
                return Err(DeployError::Blocked {
                    message:
                        "idempotency_conflict: idempotency_key reused with different firmware payload"
                            .to_owned(),
                });
            }
            let current = guard
                .latest_task
                .as_ref()
                .filter(|t| t.id == entry.task.id)
                .cloned()
                .unwrap_or_else(|| entry.task.clone());
            return Ok(Some(current));
        }
        Ok(None)
    }

    fn start_install(
        self: &Arc<Self>,
        bundle_dir: PathBuf,
        expected_commit: String,
        activate: bool,
        idem_meta: Option<(String, String)>,
    ) -> DeployResult<DeployMutationOutcome> {
        self.bump_activity();
        validate_commit_sha(&expected_commit)?;

        if let Some((ref scope, ref req_hash)) = idem_meta {
            if let Some(replayed_task) = self.check_idempotency_replay(scope, req_hash)? {
                return Ok(DeployMutationOutcome {
                    task: replayed_task,
                    replayed: true,
                });
            }
        }

        // DEP-07: Fail closed BEFORE accepting/verifying if using the default dev signing key.
        self.manager.check_pinned_release_signing_key()?;

        verify_updates_root_mounted(&self.allowed_updates_root)?;
        validate_bundle_under_updates_root(&self.allowed_updates_root, &bundle_dir)?;

        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.active {
                return Err(DeployError::Blocked {
                    message: "deployment_busy: another firmware task is already active".to_owned(),
                });
            }
        }
        let locks = self.acquire_task_locks()?;

        // Fast synchronous preflight (`bundle.json` + Ed25519 `bundle.json.sig` + file sizes +
        // 64B ELF headers); heavy payload copy & SHA-256 verification execute once in background
        // `stage_release`!
        let verified = verify_bundle_manifest(&bundle_dir)?;
        self.manager.offline_hook().pre_install_verify(&verified)?;
        if verified.commit() != expected_commit {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "commit_mismatch: bundle commit {} does not match expected {expected_commit}",
                    verified.commit()
                ),
            });
        }
        self.manager
            .check_anti_downgrade(verified.version(), &expected_commit, false)?;

        let task = FirmwareTaskSnapshot {
            id: new_uuid_v4(),
            action: FirmwareTaskAction::Update,
            target_commit: expected_commit,
            status: FirmwareTaskStatus::Accepted,
            message: truncate_msg(
                &format!("accepted firmware update {}", verified.version()),
                1024,
            ),
            started_at: unix_now_secs(),
            finished_at: None,
        };

        let (started, replayed) =
            self.spawn_worker(task, idem_meta, locks, move |mgr, held_locks| {
                mgr.install_verified_with_locks(&verified, activate, held_locks)
            })?;
        Ok(DeployMutationOutcome {
            task: started,
            replayed,
        })
    }

    fn start_ota_update(
        self: &Arc<Self>,
        expected_commit: String,
        activate: bool,
        idem_meta: Option<(String, String)>,
    ) -> DeployResult<DeployMutationOutcome> {
        self.bump_activity();
        validate_commit_sha(&expected_commit)?;

        if let Some((ref scope, ref req_hash)) = idem_meta {
            if let Some(replayed_task) = self.check_idempotency_replay(scope, req_hash)? {
                return Ok(DeployMutationOutcome {
                    task: replayed_task,
                    replayed: true,
                });
            }
        }

        // DEP-07: Fail closed BEFORE accepting RPC or downloading OTA archive if using dev key.
        self.manager.check_pinned_release_signing_key()?;

        let Some(manifest_url) = self.ota_manifest_url.clone() else {
            return Err(DeployError::Blocked {
                message: "update_not_staged: online OTA release channel is disabled".to_owned(),
            });
        };

        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.active {
                return Err(DeployError::Blocked {
                    message: "deployment_busy: another firmware task is already active".to_owned(),
                });
            }
        }
        let locks = self.acquire_task_locks()?;

        let task_id = new_uuid_v4();
        let task = FirmwareTaskSnapshot {
            id: task_id.clone(),
            action: FirmwareTaskAction::Update,
            target_commit: expected_commit.clone(),
            status: FirmwareTaskStatus::Accepted,
            message: "accepted online firmware update".to_owned(),
            started_at: unix_now_secs(),
            finished_at: None,
        };

        let coord_for_progress = Arc::clone(self);
        let transport = Arc::clone(&self.ota_transport);
        let updates_root = self.allowed_updates_root.clone();
        let cancel = Arc::clone(&self.cancel);
        let (started, replayed) =
            self.spawn_worker(task, idem_meta, locks, move |mgr, held_locks| {
                // Ensure `/opt/miro-ego/releases` exists and sweep any stale `.ota-*` dirs while
                // holding `deployment.lock`. Online OTA stages strictly on the rootfs under
                // `releases_dir` (never `/data/updates`), enabling same-FS atomic moves without
                // 2x copy/SHA-256 and eliminating SafeSwap `/data` races (`R2-DEP-05`, `R2-API-03`).
                mgr.ensure_layout()?;
                let releases_dir = mgr.paths().releases_dir();
                sweep_stale_ota_staging_dirs(&releases_dir);
                sweep_stale_ota_staging_dirs(&mgr.paths().deploy_state_root);
                if verify_updates_root_mounted(&updates_root).is_ok() {
                    sweep_stale_ota_staging_dirs(&updates_root);
                }

                coord_for_progress.update_task_message(&task_id, "正在获取固件发布清单…");
                let manifest = fetch_remote_release_manifest_cancellable(
                    transport.as_ref(),
                    &manifest_url,
                    DEFAULT_MANIFEST_TIMEOUT,
                    Some(cancel.as_ref()),
                )?;
                if manifest.commit != expected_commit {
                    return Err(DeployError::InvalidBundle {
                        message: format!(
                            "commit_mismatch: remote channel commit {} does not match requested {expected_commit}",
                            manifest.commit
                        ),
                    });
                }
                mgr.check_anti_downgrade(&manifest.version, &expected_commit, false)?;
                let pubkey = default_release_public_key();
                let local_sources = OtaLocalSources::from_install_root(
                    &mgr.paths().install_root,
                    Some(mgr.paths().deploy_state_root.join("cas")),
                    Some(&updates_root),
                );
                let (verified, cleanup_guard) = download_and_verify_ota_bundle_with_extract_root(
                    transport.as_ref(),
                    &manifest,
                    &expected_commit,
                    &releases_dir,
                    &releases_dir,
                    &pubkey,
                    DEFAULT_DOWNLOAD_TIMEOUT,
                    &local_sources,
                    Some(cancel.as_ref()),
                    |stage_msg| coord_for_progress.update_task_message(&task_id, stage_msg),
                )?;
                mgr.offline_hook().pre_install_verify(&verified)?;
                coord_for_progress.update_task_message(
                    &task_id,
                    &format!("正在安装固件 v{} 并重启服务…", verified.version()),
                );
                mgr.install_verified_with_locks_consuming(
                    &verified,
                    Some(cleanup_guard),
                    activate,
                    held_locks,
                )
            })?;
        Ok(DeployMutationOutcome {
            task: started,
            replayed,
        })
    }

    fn start_rollback(
        self: &Arc<Self>,
        expected_previous: String,
        activate: bool,
        idem_meta: Option<(String, String)>,
    ) -> DeployResult<DeployMutationOutcome> {
        self.bump_activity();
        validate_commit_sha(&expected_previous)?;

        if let Some((ref scope, ref req_hash)) = idem_meta {
            if let Some(replayed_task) = self.check_idempotency_replay(scope, req_hash)? {
                return Ok(DeployMutationOutcome {
                    task: replayed_task,
                    replayed: true,
                });
            }
        }

        {
            let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.active {
                return Err(DeployError::Blocked {
                    message: "deployment_busy: another firmware task is already active".to_owned(),
                });
            }
        }
        let locks = self.acquire_task_locks()?;

        let current_status = self.manager.status()?;
        if !current_status.installed {
            return Err(DeployError::Blocked {
                message: "rollback_unavailable: no active release installed".to_owned(),
            });
        }
        if current_status.previous.as_deref() != Some(expected_previous.as_str()) {
            return Err(DeployError::Blocked {
                message: format!(
                    "rollback_unavailable: expected previous {expected_previous}, actual {:?}",
                    current_status.previous
                ),
            });
        }

        let task = FirmwareTaskSnapshot {
            id: new_uuid_v4(),
            action: FirmwareTaskAction::Rollback,
            target_commit: expected_previous,
            status: FirmwareTaskStatus::Accepted,
            message: "accepted firmware rollback".to_owned(),
            started_at: unix_now_secs(),
            finished_at: None,
        };

        let (started, replayed) =
            self.spawn_worker(task, idem_meta, locks, move |mgr, held_locks| {
                mgr.rollback_with_locks(activate, held_locks)
            })?;
        Ok(DeployMutationOutcome {
            task: started,
            replayed,
        })
    }

    fn spawn_worker<F>(
        self: &Arc<Self>,
        initial_task: FirmwareTaskSnapshot,
        idem_meta: Option<(String, String)>,
        locks: HeldDeployLocks,
        op: F,
    ) -> DeployResult<(FirmwareTaskSnapshot, bool)>
    where
        F: FnOnce(&ReleaseManager, &mut HeldDeployLocks) -> DeployResult<DeploymentStatus>
            + Send
            + 'static,
    {
        let (prev_handle, prev_latest_task, prev_idempotency, to_persist) = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((ref scope, ref req_hash)) = idem_meta {
                if let Some(existing) = guard.idempotency.iter().find(|e| &e.scope == scope) {
                    if &existing.request_hash != req_hash {
                        return Err(DeployError::Blocked {
                            message:
                                "idempotency_conflict: idempotency_key reused with different firmware payload"
                                    .to_owned(),
                        });
                    }
                    let current = guard
                        .latest_task
                        .as_ref()
                        .filter(|t| t.id == existing.task.id)
                        .cloned()
                        .unwrap_or_else(|| existing.task.clone());
                    return Ok((current, true));
                }
            }
            if guard.active {
                return Err(DeployError::Blocked {
                    message: "deployment_busy: another firmware task is already active".to_owned(),
                });
            }
            let prev_latest_task = guard.latest_task.clone();
            let prev_idempotency = guard.idempotency.clone();
            guard.active = true;
            guard.response_flushed = false;
            guard.latest_task = Some(initial_task.clone());
            if let Some((scope, request_hash)) = idem_meta {
                while guard.idempotency.len() >= MAX_DEPLOY_IDEMPOTENCY_ENTRIES {
                    guard.idempotency.remove(0);
                }
                guard.idempotency.push(PersistedDeployIdempotencyEntry {
                    scope,
                    request_hash,
                    recorded_at: initial_task.started_at,
                    task: initial_task.clone(),
                });
            }
            let persisted = PersistedFirmwareTaskState {
                schema: FIRMWARE_TASK_STATE_SCHEMA.to_owned(),
                latest_task: guard.latest_task.clone(),
                idempotency: guard.idempotency.clone(),
            };
            (
                guard.worker_handle.take(),
                prev_latest_task,
                prev_idempotency,
                persisted,
            )
        };
        if let Some(h) = prev_handle {
            let _ = h.join();
        }
        // API-04: Do not silently swallow task/idempotency persistence errors before spawning the
        // worker; roll back in-memory state and return an error so an unpersisted 202 replay
        // cannot be lost across idle exits.
        if let Err(err) = self.persist_task_state(&to_persist) {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.active = false;
            guard.latest_task = prev_latest_task;
            guard.idempotency = prev_idempotency;
            self.idle_cv.notify_all();
            self.wake_fd.wake();
            return Err(err);
        }

        let coord = Arc::clone(self);
        let task_id = initial_task.id.clone();
        let spawn_res = thread::Builder::new()
            .name("miro-ego-deploy-tx".to_owned())
            .spawn(move || {
                let mut held_locks = locks;
                let mut active_guard = ActiveTaskDropGuard {
                    coord: Arc::clone(&coord),
                    task_id: task_id.clone(),
                    completed_cleanly: false,
                };

                {
                    let mut guard = coord.state.lock().unwrap_or_else(PoisonError::into_inner);
                    while !guard.response_flushed {
                        let (next, wait_res) = coord
                            .flushed_cv
                            .wait_timeout(guard, Duration::from_secs(2))
                            .unwrap_or_else(PoisonError::into_inner);
                        guard = next;
                        if wait_res.timed_out() {
                            break;
                        }
                    }
                }

                coord.bump_activity();
                let running_persisted = {
                    let mut guard = coord.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(cur) = guard.latest_task.as_mut() {
                        if cur.id == task_id {
                            cur.status = FirmwareTaskStatus::Running;
                            cur.message = match cur.action {
                                FirmwareTaskAction::Update => {
                                    "installing and activating firmware release".to_owned()
                                }
                                FirmwareTaskAction::Rollback => {
                                    "rolling back to previous firmware release".to_owned()
                                }
                            };
                        }
                    }
                    if let Some(snap) = guard.latest_task.clone() {
                        for entry in &mut guard.idempotency {
                            if entry.task.id == snap.id {
                                entry.task = snap.clone();
                            }
                        }
                    }
                    PersistedFirmwareTaskState {
                        schema: FIRMWARE_TASK_STATE_SCHEMA.to_owned(),
                        latest_task: guard.latest_task.clone(),
                        idempotency: guard.idempotency.clone(),
                    }
                };
                let _ = coord.persist_task_state_with_sync(&running_persisted, false);

                let outcome = op(&coord.manager, &mut held_locks);
                drop(held_locks);
                let finished_at = unix_now_secs();

                let final_persisted = {
                    let mut guard = coord.state.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(cur) = guard.latest_task.as_mut() {
                        if cur.id == task_id {
                            match outcome {
                                Ok(st) => {
                                    cur.status = FirmwareTaskStatus::Succeeded;
                                    cur.message = format!(
                                        "active commit {}",
                                        st.current.unwrap_or_else(|| "none".to_owned())
                                    );
                                    cur.finished_at = Some(finished_at);
                                }
                                Err(err) => {
                                    cur.status = FirmwareTaskStatus::Failed;
                                    cur.message = truncate_msg(&err.to_string(), 1024);
                                    cur.finished_at = Some(finished_at);
                                }
                            }
                        }
                    }
                    if let Some(snap) = guard.latest_task.clone() {
                        for entry in &mut guard.idempotency {
                            if entry.task.id == snap.id {
                                entry.task = snap.clone();
                            }
                        }
                    }
                    guard.active = false;
                    PersistedFirmwareTaskState {
                        schema: FIRMWARE_TASK_STATE_SCHEMA.to_owned(),
                        latest_task: guard.latest_task.clone(),
                        idempotency: guard.idempotency.clone(),
                    }
                };
                if let Err(err) = coord.persist_task_state(&final_persisted) {
                    eprintln!(
                        "miro-ego-deploy: warning: failed persisting final firmware task state: {err}"
                    );
                }
                active_guard.completed_cleanly = true;
                coord.bump_activity();
                coord.idle_cv.notify_all();
                coord.wake_fd.wake();
            });

        match spawn_res {
            Ok(handle) => {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.worker_handle = Some(handle);
                Ok((initial_task, false))
            }
            Err(err) => {
                let persisted = {
                    let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.active = false;
                    if let Some(cur) = guard.latest_task.as_mut() {
                        cur.status = FirmwareTaskStatus::Failed;
                        cur.message =
                            truncate_msg(&format!("failed spawning deploy worker: {err}"), 1024);
                        cur.finished_at = Some(unix_now_secs());
                    }
                    if let Some(snap) = guard.latest_task.clone() {
                        for entry in &mut guard.idempotency {
                            if entry.task.id == snap.id {
                                entry.task = snap.clone();
                            }
                        }
                    }
                    self.idle_cv.notify_all();
                    self.wake_fd.wake();
                    PersistedFirmwareTaskState {
                        schema: FIRMWARE_TASK_STATE_SCHEMA.to_owned(),
                        latest_task: guard.latest_task.clone(),
                        idempotency: guard.idempotency.clone(),
                    }
                };
                if let Err(persist_err) = self.persist_task_state(&persisted) {
                    eprintln!(
                        "miro-ego-deploy: warning: failed persisting failed spawn task state: {persist_err}"
                    );
                }
                Err(DeployError::Failed {
                    message: format!("failed to spawn deploy worker thread: {err}"),
                })
            }
        }
    }
}

fn load_initial_task_state(manager: &ReleaseManager) -> PersistedFirmwareTaskState {
    let path = manager.paths().firmware_task_file();
    let Ok(mut loaded) =
        read_bounded_json::<PersistedFirmwareTaskState>(&path, MAX_DEPLOY_TASK_STATE_BYTES, 16)
    else {
        return PersistedFirmwareTaskState::default();
    };
    if loaded.schema != FIRMWARE_TASK_STATE_SCHEMA {
        return PersistedFirmwareTaskState::default();
    }
    let mut dirty = false;
    if loaded.idempotency.len() > MAX_DEPLOY_IDEMPOTENCY_ENTRIES {
        let excess = loaded.idempotency.len() - MAX_DEPLOY_IDEMPOTENCY_ENTRIES;
        loaded.idempotency.drain(0..excess);
        dirty = true;
    }
    if let Some(cur) = loaded.latest_task.as_mut() {
        if !cur.status.is_terminal() {
            cur.status = FirmwareTaskStatus::Failed;
            cur.message = "firmware task interrupted by deploy controller restart".to_owned();
            cur.finished_at = Some(unix_now_secs());
            for entry in &mut loaded.idempotency {
                if entry.task.id == cur.id {
                    entry.task = cur.clone();
                }
            }
            dirty = true;
        }
    }
    if dirty {
        if let Ok(raw) = serialize_bounded_task_state(&mut loaded) {
            let _ = write_bytes_atomic(&path, &raw, 0o600, true);
        }
    }
    loaded
}

fn serialize_bounded_task_state(state: &mut PersistedFirmwareTaskState) -> DeployResult<Vec<u8>> {
    if state.idempotency.len() > MAX_DEPLOY_IDEMPOTENCY_ENTRIES {
        let excess = state.idempotency.len() - MAX_DEPLOY_IDEMPOTENCY_ENTRIES;
        state.idempotency.drain(0..excess);
    }
    if let Some(cur) = state.latest_task.as_mut() {
        cur.message = truncate_msg(&cur.message, 1024);
    }
    for entry in &mut state.idempotency {
        entry.task.message = truncate_msg(&entry.task.message, 1024);
    }

    loop {
        let mut raw = serde_json::to_vec_pretty(state).map_err(|err| DeployError::Failed {
            message: format!("failed serializing firmware-task.json: {err}"),
        })?;
        raw.push(b'\n');
        if raw.len() <= MAX_DEPLOY_TASK_STATE_BYTES {
            return Ok(raw);
        }
        if !state.idempotency.is_empty() {
            let latest_id = state.latest_task.as_ref().map(|t| t.id.as_str());
            let evict_idx = state
                .idempotency
                .iter()
                .position(|entry| Some(entry.task.id.as_str()) != latest_id)
                .unwrap_or(0);
            state.idempotency.remove(evict_idx);
            continue;
        }
        if let Some(cur) = state.latest_task.as_mut()
            && cur.message.len() > 256
        {
            let next_len = (cur.message.len() / 2).max(256);
            cur.message = truncate_msg(&cur.message, next_len);
            continue;
        }
        return Err(DeployError::Failed {
            message: format!(
                "firmware-task.json exceeded maximum size ({} > {MAX_DEPLOY_TASK_STATE_BYTES} bytes)",
                raw.len()
            ),
        });
    }
}

/// Verify that `allowed_updates_root` and `bundle_dir` are normalized absolute paths with zero
/// symlinks along any path component, and that `bundle_dir` resides directly inside
/// `allowed_updates_root`.
pub fn validate_bundle_under_updates_root(
    allowed_updates_root: &Path,
    bundle_dir: &Path,
) -> DeployResult<()> {
    let root_components = collect_strict_absolute_components(allowed_updates_root, "updates_root")?;
    let bundle_components = collect_strict_absolute_components(bundle_dir, "bundle_dir")?;

    if bundle_components.len() != root_components.len() + 1
        || bundle_components[..root_components.len()] != root_components[..]
    {
        return Err(DeployError::InvalidBundle {
            message: format!(
                "bundle_dir {} must reside directly inside allowed updates root {}",
                bundle_dir.display(),
                allowed_updates_root.display()
            ),
        });
    }

    let mut cur = PathBuf::from("/");
    let root_dir_meta = fs::symlink_metadata(&cur).map_err(|err| DeployError::InvalidBundle {
        message: format!("cannot stat /: {err}"),
    })?;
    if root_dir_meta.file_type().is_symlink() || !root_dir_meta.file_type().is_dir() {
        return Err(DeployError::InvalidBundle {
            message: "root path / is not a directory".to_owned(),
        });
    }

    for seg in &bundle_components {
        cur.push(seg);
        let meta = fs::symlink_metadata(&cur).map_err(|err| DeployError::InvalidBundle {
            message: format!("bundle path component unavailable {}: {err}", cur.display()),
        })?;
        if meta.file_type().is_symlink() {
            return Err(DeployError::InvalidBundle {
                message: format!("symlink rejected along bundle path: {}", cur.display()),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "bundle path component is not a directory: {}",
                    cur.display()
                ),
            });
        }
    }
    Ok(())
}

fn collect_strict_absolute_components<'a>(
    path: &'a Path,
    label: &str,
) -> DeployResult<Vec<&'a std::ffi::OsStr>> {
    if !path.is_absolute() {
        return Err(DeployError::InvalidBundle {
            message: format!("{label} must be an absolute path: {}", path.display()),
        });
    }
    let mut normals = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(seg) if !seg.is_empty() => normals.push(seg),
            _ => {
                return Err(DeployError::InvalidBundle {
                    message: format!(
                        "{label} contains forbidden traversal or non-normal component: {}",
                        path.display()
                    ),
                });
            }
        }
    }
    Ok(normals)
}

/// Bounded framed-JSON Unix domain socket server exposing privileged [`ReleaseManager`] operations.
pub struct DeployRpcServer {
    socket_path: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    idle_exited: Arc<AtomicBool>,
    wake_fd: Arc<WakeEventFd>,
    accept_thread: Option<JoinHandle<()>>,
    active_workers: Arc<AtomicUsize>,
    coordinator: Arc<DeployTaskCoordinator>,
}

impl DeployRpcServer {
    /// Bind a new Unix domain socket at `socket_path` (mode `0660`, group `miro-ego` when root)
    /// under a restrictive `umask` (`0o077`) and start serving privileged deployment requests.
    pub fn bind(
        socket_path: impl Into<PathBuf>,
        manager: Arc<ReleaseManager>,
        config: DeployRpcServerConfig,
    ) -> DeployResult<Self> {
        let path = socket_path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| DeployError::Failed {
                    message: format!("failed to create socket dir {}: {err}", parent.display()),
                })?;
                if let Ok(pmeta) = fs::symlink_metadata(parent) {
                    if pmeta.file_type().is_symlink() || !pmeta.file_type().is_dir() {
                        return Err(DeployError::Failed {
                            message: format!(
                                "socket parent {} must be a real directory, not a symlink",
                                parent.display()
                            ),
                        });
                    }
                }
            }
        }
        if let Ok(existing) = fs::symlink_metadata(&path) {
            if existing.file_type().is_dir() {
                return Err(DeployError::Failed {
                    message: format!(
                        "refusing to unlink directory at socket path {}",
                        path.display()
                    ),
                });
            }
            let _ = fs::remove_file(&path);
        }

        let listener = {
            let _umask_lock = DEPLOY_UMASK_LOCK
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let prev_mask = unsafe { libc::umask(0o077) };
            let bind_res = UnixListener::bind(&path);
            unsafe {
                libc::umask(prev_mask);
            }
            bind_res.map_err(|err| DeployError::Failed {
                message: format!(
                    "failed to bind deploy Unix socket {}: {err}",
                    path.display()
                ),
            })?
        };

        let setup_res = (|| -> DeployResult<()> {
            let meta = fs::symlink_metadata(&path).map_err(|err| DeployError::Failed {
                message: format!(
                    "failed to stat bound deploy socket {}: {err}",
                    path.display()
                ),
            })?;
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(DeployError::Failed {
                    message: format!("bound deploy path {} is not a Unix socket", path.display()),
                });
            }
            best_effort_chgrp_miro_ego(&path);
            chmod_socket_nofollow(&path, 0o660)?;
            Ok(())
        })();

        if let Err(err) = setup_res {
            drop(listener);
            let _ = fs::remove_file(&path);
            return Err(err);
        }

        match Self::from_listener(listener, Some(path.clone()), manager, config) {
            Ok(srv) => {
                let _ = send_systemd_notify("READY=1\n");
                Ok(srv)
            }
            Err(err) => {
                let _ = fs::remove_file(&path);
                Err(err)
            }
        }
    }

    /// Start serving on an already-bound (or systemd socket-activated) `UnixListener`.
    pub fn from_listener(
        listener: UnixListener,
        socket_path: Option<PathBuf>,
        manager: Arc<ReleaseManager>,
        config: DeployRpcServerConfig,
    ) -> DeployResult<Self> {
        listener
            .set_nonblocking(true)
            .map_err(|err| DeployError::Failed {
                message: format!("failed to configure nonblocking deploy listener: {err}"),
            })?;

        let stop = Arc::new(AtomicBool::new(false));
        // Keep explicit shutdown/SIGTERM cancellation separate from `idle_timeout` accept-loop
        // stop so a `202 Accepted` `ota_update` drained from the kernel backlog during idle-exit
        // is never killed with `ota_cancelled` (`R2-DEP-13`).
        let cancel = Arc::new(AtomicBool::new(false));
        let idle_exited = Arc::new(AtomicBool::new(false));
        let wake_fd = Arc::new(WakeEventFd::new()?);
        let active_workers = Arc::new(AtomicUsize::new(0));
        let coordinator = DeployTaskCoordinator::new(
            manager,
            config.allowed_updates_root.clone(),
            config.ota_manifest_url.clone(),
            Arc::clone(&config.ota_transport),
            Arc::clone(&cancel),
            Arc::clone(&wake_fd),
        );
        let mutation_lock = Arc::new(Mutex::new(()));

        let stop_loop = Arc::clone(&stop);
        let idle_exited_loop = Arc::clone(&idle_exited);
        let wake_loop = Arc::clone(&wake_fd);
        let workers_loop = Arc::clone(&active_workers);
        let coord_loop = Arc::clone(&coordinator);
        let accept_thread = thread::Builder::new()
            .name("miro-ego-deploy-rpc".to_owned())
            .spawn(move || {
                let mut handles: Vec<JoinHandle<()>> = Vec::new();
                let spawn_accepted =
                    |stream: UnixStream,
                     handles: &mut Vec<JoinHandle<()>>,
                     workers_loop: &Arc<AtomicUsize>,
                     coord_loop: &Arc<DeployTaskCoordinator>,
                     mutation_lock: &Arc<Mutex<()>>,
                     config: &DeployRpcServerConfig| {
                        let current = workers_loop.load(Ordering::Acquire);
                        if current >= config.max_concurrent_connections {
                            let busy = DeployRpcResponse::error(
                                "deployment_busy",
                                "deploy-control server is busy",
                                None,
                                true,
                            );
                            let _ = write_framed_response(
                                stream,
                                &busy,
                                config.max_line_bytes,
                                Duration::from_millis(200),
                            );
                            return;
                        }
                        workers_loop.fetch_add(1, Ordering::AcqRel);
                        let guard = ActiveConnDropGuard {
                            counter: Arc::clone(workers_loop),
                            coord: Arc::clone(coord_loop),
                        };
                        let coord = Arc::clone(coord_loop);
                        let mlock = Arc::clone(mutation_lock);
                        let cfg = config.clone();
                        if let Ok(handle) = thread::Builder::new()
                            .name("miro-ego-deploy-conn".to_owned())
                            .spawn(move || {
                                let _conn_guard = guard;
                                handle_connection(stream, &coord, &mlock, &cfg);
                            })
                        {
                            handles.push(handle);
                        }
                    };

                while !stop_loop.load(Ordering::Acquire) {
                    handles.retain(|h| !h.is_finished());
                    match listener.accept() {
                        Ok((stream, _)) => {
                            spawn_accepted(
                                stream,
                                &mut handles,
                                &workers_loop,
                                &coord_loop,
                                &mutation_lock,
                                &config,
                            );
                        }
                        Err(err) if err.kind() == ErrorKind::WouldBlock => {
                            let mut poll_wait: Option<Duration> = None;
                            if let Some(idle_limit) = config.idle_timeout {
                                if coord_loop.is_active() {
                                    coord_loop.bump_activity();
                                } else if workers_loop.load(Ordering::Acquire) == 0 {
                                    let last_ns =
                                        coord_loop.last_activity_mono_ns.load(Ordering::Acquire);
                                    let elapsed = Duration::from_nanos(
                                        monotonic_now_ns().saturating_sub(last_ns),
                                    );
                                    if elapsed >= idle_limit {
                                        // Close TOCTOU window: re-attempt `accept()` immediately
                                        // before committing idle exit so a client that queued a
                                        // connection right as the deadline elapsed is served!
                                        match listener.accept() {
                                            Ok((stream, _)) => {
                                                spawn_accepted(
                                                    stream,
                                                    &mut handles,
                                                    &workers_loop,
                                                    &coord_loop,
                                                    &mutation_lock,
                                                    &config,
                                                );
                                                continue;
                                            }
                                            Err(recheck)
                                                if recheck.kind() == ErrorKind::WouldBlock =>
                                            {
                                                if workers_loop.load(Ordering::Acquire) == 0
                                                    && !coord_loop.is_active()
                                                {
                                                    idle_exited_loop.store(true, Ordering::Release);
                                                    stop_loop.store(true, Ordering::Release);
                                                    coord_loop.idle_cv.notify_all();
                                                    break;
                                                }
                                            }
                                            Err(_) => {}
                                        }
                                    } else {
                                        poll_wait = Some(
                                            idle_limit
                                                .saturating_sub(elapsed)
                                                .max(Duration::from_millis(1)),
                                        );
                                    }
                                }
                            }
                            poll_listener_or_wake(listener.as_raw_fd(), &wake_loop, poll_wait);
                        }
                        Err(_) => {
                            if stop_loop.load(Ordering::Acquire) {
                                break;
                            }
                            poll_listener_or_wake(
                                listener.as_raw_fd(),
                                &wake_loop,
                                Some(Duration::from_millis(50)),
                            );
                        }
                    }
                }
                // Drain any connections already queued in the kernel accept backlog before exit.
                while let Ok((stream, _)) = listener.accept() {
                    spawn_accepted(
                        stream,
                        &mut handles,
                        &workers_loop,
                        &coord_loop,
                        &mutation_lock,
                        &config,
                    );
                }
                for handle in handles {
                    let _ = handle.join();
                }
            })
            .map_err(|err| DeployError::Failed {
                message: format!("failed to spawn deploy RPC accept thread: {err}"),
            })?;

        Ok(Self {
            socket_path,
            stop,
            cancel,
            idle_exited,
            wake_fd,
            accept_thread: Some(accept_thread),
            active_workers,
            coordinator,
        })
    }

    pub fn active_workers(&self) -> usize {
        self.active_workers.load(Ordering::Acquire)
    }

    /// Return `true` when zero RPC connections and zero firmware update/rollback tasks are active.
    pub fn is_idle(&self) -> bool {
        self.active_workers() == 0 && !self.coordinator.is_active()
    }

    /// Return `true` if the server auto-stopped after reaching its configured `idle_timeout`.
    pub fn has_exited_idle(&self) -> bool {
        self.idle_exited.load(Ordering::Acquire)
    }

    /// Return monotonic duration elapsed since the last mutating RPC or active firmware task.
    pub fn idle_elapsed(&self) -> Duration {
        if !self.is_idle() {
            return Duration::ZERO;
        }
        let last_ns = self
            .coordinator
            .last_activity_mono_ns
            .load(Ordering::Acquire);
        Duration::from_nanos(monotonic_now_ns().saturating_sub(last_ns))
    }

    /// Block until `stop` becomes `true` OR the server has been continuously idle (`active_workers == 0`
    /// and no running firmware task) for at least `idle_timeout`.
    pub fn wait_for_idle_or_exit(
        &self,
        idle_timeout: Duration,
        stop: &AtomicBool,
    ) -> DeployResult<()> {
        while !stop.load(Ordering::Acquire) && !self.stop.load(Ordering::Acquire) {
            if self.coordinator.is_active() {
                self.coordinator.bump_activity();
            } else if self.is_idle() && self.idle_elapsed() >= idle_timeout {
                self.idle_exited.store(true, Ordering::Release);
                self.stop.store(true, Ordering::Release);
                self.coordinator.idle_cv.notify_all();
                self.wake_fd.wake();
                break;
            }
            let wait_for = if self.is_idle() {
                idle_timeout
                    .saturating_sub(self.idle_elapsed())
                    .min(Duration::from_millis(250))
                    .max(Duration::from_millis(1))
            } else {
                Duration::from_millis(250)
            };
            let guard = self
                .coordinator
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let _ = self.coordinator.idle_cv.wait_timeout(guard, wait_for);
        }
        if stop.load(Ordering::Acquire) {
            self.cancel.store(true, Ordering::Release);
            self.stop.store(true, Ordering::Release);
            self.wake_fd.wake();
        }
        Ok(())
    }

    /// Wait until any in-flight asynchronous update/rollback worker completes.
    pub fn wait_for_idle(&self, timeout: Duration) -> DeployResult<Option<FirmwareTaskSnapshot>> {
        self.coordinator.wait_for_idle(timeout)
    }

    /// Gracefully stop accepting connections and drain any active task worker.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        if !self.idle_exited.load(Ordering::Acquire) {
            self.cancel.store(true, Ordering::Release);
        }
        self.stop.store(true, Ordering::Release);
        self.wake_fd.wake();
        self.coordinator.idle_cv.notify_all();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        self.coordinator.notify_response_flushed();
        let task_handle = self
            .coordinator
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .worker_handle
            .take();
        if let Some(th) = task_handle {
            let _ = th.join();
        }
        if let Some(path) = self.socket_path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

impl Drop for DeployRpcServer {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn peer_uid_authorized(stream: &UnixStream) -> Result<(), String> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 || (len as usize) < std::mem::size_of::<libc::ucred>() {
        return Err(format!(
            "failed to inspect peer credentials: {}",
            std::io::Error::last_os_error()
        ));
    }
    let euid = unsafe { libc::geteuid() };
    if euid != 0 {
        if cred.uid == euid {
            return Ok(());
        }
        return Err(format!(
            "peer uid {} unauthorized (expected {euid})",
            cred.uid
        ));
    }
    if cred.uid == 0 || cached_miro_ego_uid().is_some_and(|uid| cred.uid == uid) {
        return Ok(());
    }
    Err(format!("peer uid {} is not authorized", cred.uid))
}

fn cached_miro_ego_uid() -> Option<u32> {
    use std::sync::atomic::AtomicU64;
    const UNSET: u64 = u64::MAX;
    static CACHED_UID: AtomicU64 = AtomicU64::new(UNSET);

    let cached = CACHED_UID.load(Ordering::Acquire);
    if cached != UNSET {
        return u32::try_from(cached).ok();
    }
    let resolved = crate::manager::lookup_miro_ego_uid_gid().0?;
    CACHED_UID.store(u64::from(resolved), Ordering::Release);
    Some(resolved)
}

fn handle_connection(
    mut stream: UnixStream,
    coordinator: &Arc<DeployTaskCoordinator>,
    mutation_lock: &Mutex<()>,
    config: &DeployRpcServerConfig,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(config.read_timeout));
    let _ = stream.set_write_timeout(Some(config.write_timeout));

    if let Err(msg) = peer_uid_authorized(&stream) {
        let denied = DeployRpcResponse::error("permission_denied", msg, None, false);
        let _ = write_framed_response(stream, &denied, config.max_line_bytes, config.write_timeout);
        return;
    }

    let response = match read_ndjson_line(&mut stream, config.max_line_bytes, config.read_timeout) {
        Ok(None) => return,
        Ok(Some(line)) => dispatch_raw_payload(&line, coordinator, mutation_lock),
        Err(FrameReadError::TooLarge) => DeployRpcResponse::error(
            "request_too_large",
            "deploy-control request exceeded max line bytes",
            None,
            false,
        ),
        Err(FrameReadError::Timeout) => DeployRpcResponse::error(
            "request_timeout",
            "deploy-control request timed out",
            None,
            true,
        ),
        Err(FrameReadError::Invalid(msg)) => {
            DeployRpcResponse::error("request_invalid", msg, None, false)
        }
    };

    let _ = write_framed_response(
        stream,
        &response,
        config.max_line_bytes,
        config.write_timeout,
    );
    if response.ok
        && response.replayed == Some(false)
        && matches!(
            response.operation.as_deref(),
            Some("install" | "update" | "ota_update" | "rollback")
        )
    {
        coordinator.notify_response_flushed();
    }
}

fn extract_idempotency_meta(
    op: &str,
    request: &DeployRpcRequest,
    fallback_payload: &Value,
) -> DeployResult<Option<(String, String)>> {
    let body = request.body.as_ref();
    let idem_key = request.idempotency_key.as_deref().or_else(|| {
        body.and_then(|b| b.get("idempotency_key"))
            .and_then(Value::as_str)
    });
    let Some(key) = idem_key else {
        return Ok(None);
    };
    if key.is_empty() || key.len() > 128 || key.bytes().any(|b| !(0x21..=0x7E).contains(&b)) {
        return Err(DeployError::InvalidBundle {
            message: "request_invalid: idempotency_key must be 1..=128 visible ASCII chars"
                .to_owned(),
        });
    }
    let principal = request
        .principal_id
        .as_deref()
        .or_else(|| {
            body.and_then(|b| b.get("principal_id"))
                .and_then(Value::as_str)
        })
        .unwrap_or("default");
    let explicit_hash = request.request_hash.as_deref().or_else(|| {
        body.and_then(|b| b.get("request_hash"))
            .and_then(Value::as_str)
    });
    let req_hash = match explicit_hash {
        Some(h) if !h.is_empty() && h.len() <= 128 => h.to_owned(),
        Some(_) => {
            return Err(DeployError::InvalidBundle {
                message: "request_invalid: invalid request_hash".to_owned(),
            });
        }
        None => {
            let bytes = serde_json::to_vec(fallback_payload).unwrap_or_default();
            hex_encode(Sha256::digest(&bytes).as_slice())
        }
    };
    let mut scope_hasher = Sha256::new();
    scope_hasher.update(op.as_bytes());
    scope_hasher.update([0u8]);
    scope_hasher.update(principal.as_bytes());
    scope_hasher.update([0u8]);
    scope_hasher.update(key.as_bytes());
    let scope = hex_encode(scope_hasher.finalize().as_slice());
    Ok(Some((scope, req_hash)))
}

fn dispatch_raw_payload(
    raw_line: &[u8],
    coordinator: &Arc<DeployTaskCoordinator>,
    mutation_lock: &Mutex<()>,
) -> DeployRpcResponse {
    let request: DeployRpcRequest = match serde_json::from_slice(raw_line) {
        Ok(req) => req,
        Err(_) => {
            return DeployRpcResponse::error(
                "request_invalid",
                "request must be valid JSON",
                None,
                false,
            );
        }
    };
    if request.schema != DEPLOY_REQUEST_SCHEMA {
        return DeployRpcResponse::error(
            "request_invalid",
            "unsupported deploy-control request schema",
            None,
            false,
        );
    }

    let op = request.operation.as_str();
    match op {
        "health" => DeployRpcResponse::ok(
            "health",
            200,
            json!({
                "ok": true,
                "operations": ["status", "install", "update", "ota_update", "rollback"],
            }),
        ),
        "status" => match coordinator.status() {
            Ok(st) => serialize_ok("status", 200, &st, None),
            Err(err) => error_from_deploy_error(op, &err),
        },
        "install" | "update" => {
            let _guard = mutation_lock.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(body) = &request.body else {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "missing body",
                    Some(op),
                    false,
                );
            };
            let Some(bundle_dir_str) = body.get("bundle_dir").and_then(Value::as_str) else {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "install requires bundle_dir",
                    Some(op),
                    false,
                );
            };
            let Some(expected_commit) = body.get("expected_commit").and_then(Value::as_str) else {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "install requires expected_commit",
                    Some(op),
                    false,
                );
            };
            let activate = match parse_rpc_activate(body) {
                Ok(v) => v,
                Err(msg) => {
                    return DeployRpcResponse::error("request_invalid", msg, Some(op), false);
                }
            };
            let bundle_path = PathBuf::from(bundle_dir_str);
            if !bundle_path.is_absolute() {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "bundle_dir must be an absolute path",
                    Some(op),
                    false,
                );
            }
            let idem_meta = match extract_idempotency_meta(
                "install",
                &request,
                &json!({
                    "bundle_dir": bundle_dir_str,
                    "expected_commit": expected_commit,
                    "activate": activate,
                }),
            ) {
                Ok(m) => m,
                Err(err) => return error_from_deploy_error(op, &err),
            };
            match coordinator.start_install(
                bundle_path,
                expected_commit.to_owned(),
                activate,
                idem_meta,
            ) {
                Ok(out) => serialize_ok(op, 202, &out.task, Some(out.replayed)),
                Err(err) => error_from_deploy_error(op, &err),
            }
        }
        "ota_update" => {
            let _guard = mutation_lock.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(body) = &request.body else {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "missing body",
                    Some(op),
                    false,
                );
            };
            let Some(expected_commit) = body.get("expected_commit").and_then(Value::as_str) else {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "ota_update requires expected_commit",
                    Some(op),
                    false,
                );
            };
            let activate = match parse_rpc_activate(body) {
                Ok(v) => v,
                Err(msg) => {
                    return DeployRpcResponse::error("request_invalid", msg, Some(op), false);
                }
            };
            let idem_meta = match extract_idempotency_meta(
                "ota_update",
                &request,
                &json!({
                    "expected_commit": expected_commit,
                    "activate": activate,
                }),
            ) {
                Ok(m) => m,
                Err(err) => return error_from_deploy_error(op, &err),
            };
            match coordinator.start_ota_update(expected_commit.to_owned(), activate, idem_meta) {
                Ok(out) => serialize_ok("ota_update", 202, &out.task, Some(out.replayed)),
                Err(err) => error_from_deploy_error(op, &err),
            }
        }
        "rollback" => {
            let _guard = mutation_lock.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(body) = &request.body else {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "missing body",
                    Some(op),
                    false,
                );
            };
            let Some(expected_previous) = body.get("expected_previous").and_then(Value::as_str)
            else {
                return DeployRpcResponse::error(
                    "request_invalid",
                    "rollback requires expected_previous",
                    Some(op),
                    false,
                );
            };
            let activate = match parse_rpc_activate(body) {
                Ok(v) => v,
                Err(msg) => {
                    return DeployRpcResponse::error("request_invalid", msg, Some(op), false);
                }
            };
            let idem_meta = match extract_idempotency_meta(
                "rollback",
                &request,
                &json!({
                    "expected_previous": expected_previous,
                    "activate": activate,
                }),
            ) {
                Ok(m) => m,
                Err(err) => return error_from_deploy_error(op, &err),
            };
            match coordinator.start_rollback(expected_previous.to_owned(), activate, idem_meta) {
                Ok(out) => serialize_ok("rollback", 202, &out.task, Some(out.replayed)),
                Err(err) => error_from_deploy_error(op, &err),
            }
        }
        _ => DeployRpcResponse::error(
            "operation_invalid",
            format!("unsupported operation: {op}"),
            Some(op),
            false,
        ),
    }
}

fn parse_rpc_activate(body: &Value) -> Result<bool, &'static str> {
    // DEP-03: Live deploy RPC mutations must never allow `activate: false`, which would
    // bypass health checks/auto-rollback or strand services offline.
    match body.get("activate") {
        None | Some(Value::Bool(true)) => Ok(true),
        Some(Value::Bool(false)) => {
            Err("activate=false is not permitted on live deploy RPC mutations")
        }
        Some(_) => Err("activate must be a boolean"),
    }
}

fn serialize_ok<T: Serialize>(
    op: &str,
    status: u16,
    value: &T,
    replayed: Option<bool>,
) -> DeployRpcResponse {
    match serde_json::to_value(value) {
        Ok(body) => {
            let mut resp = DeployRpcResponse::ok(op, status, body);
            resp.replayed = replayed;
            resp
        }
        Err(err) => DeployRpcResponse::error(
            "deploy_failure",
            format!("failed to serialize response: {err}"),
            Some(op),
            true,
        ),
    }
}

fn error_from_deploy_error(op: &str, err: &DeployError) -> DeployRpcResponse {
    match err {
        DeployError::InvalidBundle { message } => {
            let code = if message.contains("commit_mismatch") {
                "commit_mismatch"
            } else if message.contains("request_invalid") {
                "request_invalid"
            } else {
                "invalid_bundle"
            };
            DeployRpcResponse::error(code, message.clone(), Some(op), false)
        }
        DeployError::Blocked { message } => {
            let code = if message.contains("idempotency_conflict") {
                "idempotency_conflict"
            } else if message.contains("rollback_unavailable") {
                "rollback_unavailable"
            } else if message.contains("downgrade_rejected") {
                "downgrade_rejected"
            } else if message.contains("already_installed") {
                "already_installed"
            } else if message.contains("update_not_staged") {
                "update_not_staged"
            } else if message.contains("data_volume_unmounted") {
                "data_volume_unmounted"
            } else if message.contains("ota_cancelled") {
                "ota_cancelled"
            } else if message.contains("maintenance_busy") {
                "maintenance_busy"
            } else {
                "deployment_busy"
            };
            let retryable = !matches!(
                code,
                "rollback_unavailable"
                    | "idempotency_conflict"
                    | "downgrade_rejected"
                    | "already_installed"
                    | "update_not_staged"
            );
            DeployRpcResponse::error(code, message.clone(), Some(op), retryable)
        }
        DeployError::Failed { message } => {
            DeployRpcResponse::error("deploy_failure", message.clone(), Some(op), true)
        }
        DeployError::Core(core_err) => {
            DeployRpcResponse::error(core_err.code(), core_err.to_string(), Some(op), true)
        }
    }
}

/// Client for communicating with the privileged `/run/miro-ego/deploy-control.sock` Unix socket.
#[derive(Debug, Clone)]
pub struct DeployRpcClient {
    socket_path: PathBuf,
    timeout: Duration,
    max_line_bytes: usize,
}

impl DeployRpcClient {
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: DEFAULT_DEPLOY_CLIENT_TIMEOUT,
            max_line_bytes: MAX_DEPLOY_RPC_LINE_BYTES,
        }
    }

    pub fn canonical() -> Self {
        Self::new(DEFAULT_DEPLOY_SOCKET_PATH)
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn send(&self, request: &DeployRpcRequest) -> DeployResult<DeployRpcResponse> {
        let mut encoded =
            serde_json::to_vec(request).map_err(|err| DeployError::InvalidBundle {
                message: format!("failed to encode deploy RPC request: {err}"),
            })?;
        encoded.push(b'\n');
        if encoded.len() > self.max_line_bytes {
            return Err(DeployError::InvalidBundle {
                message: format!(
                    "request_too_large: {} > {} bytes",
                    encoded.len(),
                    self.max_line_bytes
                ),
            });
        }

        let mut stream =
            UnixStream::connect(&self.socket_path).map_err(|err| DeployError::Failed {
                message: format!(
                    "deploy_controller_unavailable: {}: {err}",
                    self.socket_path.display()
                ),
            })?;
        stream
            .set_write_timeout(Some(self.timeout))
            .and_then(|()| stream.set_read_timeout(Some(self.timeout)))
            .map_err(|err| DeployError::Failed {
                message: format!("failed configuring deploy RPC socket timeout: {err}"),
            })?;

        stream
            .write_all(&encoded)
            .and_then(|()| stream.flush())
            .map_err(|err| DeployError::Failed {
                message: format!("failed writing deploy RPC request: {err}"),
            })?;
        let _ = stream.shutdown(std::net::Shutdown::Write);

        let raw_line = match read_ndjson_line(&mut stream, self.max_line_bytes, self.timeout) {
            Ok(Some(line)) => line,
            Ok(None) => {
                return Err(DeployError::Failed {
                    message: "response_invalid: empty EOF from deploy-control".to_owned(),
                });
            }
            Err(FrameReadError::TooLarge) => {
                return Err(DeployError::Failed {
                    message: "response_too_large: response exceeded max line bytes".to_owned(),
                });
            }
            Err(FrameReadError::Timeout) => {
                return Err(DeployError::Failed {
                    message: "response_timeout: timed out waiting for deploy-control".to_owned(),
                });
            }
            Err(FrameReadError::Invalid(msg)) => {
                return Err(DeployError::Failed {
                    message: format!("response_invalid: {msg}"),
                });
            }
        };

        let resp: DeployRpcResponse =
            serde_json::from_slice(&raw_line).map_err(|err| DeployError::Failed {
                message: format!("response_invalid: malformed JSON: {err}"),
            })?;
        if resp.schema != DEPLOY_RESPONSE_SCHEMA {
            return Err(DeployError::Failed {
                message: format!("response_invalid: unexpected schema {}", resp.schema),
            });
        }
        Ok(resp)
    }

    pub fn health(&self) -> DeployResult<Value> {
        let resp = self.send(&DeployRpcRequest {
            schema: DEPLOY_REQUEST_SCHEMA.to_owned(),
            operation: "health".to_owned(),
            principal_id: None,
            idempotency_key: None,
            request_hash: None,
            body: None,
        })?;
        decode_body(resp)
    }

    pub fn status(&self) -> DeployResult<DeployControlStatus> {
        let resp = self.send(&DeployRpcRequest {
            schema: DEPLOY_REQUEST_SCHEMA.to_owned(),
            operation: "status".to_owned(),
            principal_id: None,
            idempotency_key: None,
            request_hash: None,
            body: None,
        })?;
        decode_body(resp)
    }

    pub fn install(
        &self,
        bundle_dir: &Path,
        expected_commit: &str,
        activate: bool,
    ) -> DeployResult<FirmwareTaskSnapshot> {
        self.install_idempotent(bundle_dir, expected_commit, activate, None, None, None)
            .map(|out| out.task)
    }

    pub fn install_idempotent(
        &self,
        bundle_dir: &Path,
        expected_commit: &str,
        activate: bool,
        principal_id: Option<&str>,
        idempotency_key: Option<&str>,
        request_hash: Option<&str>,
    ) -> DeployResult<DeployMutationOutcome> {
        let resp = self.send(&DeployRpcRequest {
            schema: DEPLOY_REQUEST_SCHEMA.to_owned(),
            operation: "install".to_owned(),
            principal_id: principal_id.map(str::to_owned),
            idempotency_key: idempotency_key.map(str::to_owned),
            request_hash: request_hash.map(str::to_owned),
            body: Some(json!({
                "bundle_dir": bundle_dir.to_string_lossy(),
                "expected_commit": expected_commit,
                "activate": activate,
            })),
        })?;
        let replayed = resp.replayed.unwrap_or(false);
        let task = decode_body(resp)?;
        Ok(DeployMutationOutcome { task, replayed })
    }

    pub fn ota_update_idempotent(
        &self,
        expected_commit: &str,
        activate: bool,
        principal_id: Option<&str>,
        idempotency_key: Option<&str>,
        request_hash: Option<&str>,
    ) -> DeployResult<DeployMutationOutcome> {
        let resp = self.send(&DeployRpcRequest {
            schema: DEPLOY_REQUEST_SCHEMA.to_owned(),
            operation: "ota_update".to_owned(),
            principal_id: principal_id.map(str::to_owned),
            idempotency_key: idempotency_key.map(str::to_owned),
            request_hash: request_hash.map(str::to_owned),
            body: Some(json!({
                "expected_commit": expected_commit,
                "activate": activate,
            })),
        })?;
        let replayed = resp.replayed.unwrap_or(false);
        let task = decode_body(resp)?;
        Ok(DeployMutationOutcome { task, replayed })
    }

    pub fn rollback(
        &self,
        expected_previous: &str,
        activate: bool,
    ) -> DeployResult<FirmwareTaskSnapshot> {
        self.rollback_idempotent(expected_previous, activate, None, None, None)
            .map(|out| out.task)
    }

    pub fn rollback_idempotent(
        &self,
        expected_previous: &str,
        activate: bool,
        principal_id: Option<&str>,
        idempotency_key: Option<&str>,
        request_hash: Option<&str>,
    ) -> DeployResult<DeployMutationOutcome> {
        let resp = self.send(&DeployRpcRequest {
            schema: DEPLOY_REQUEST_SCHEMA.to_owned(),
            operation: "rollback".to_owned(),
            principal_id: principal_id.map(str::to_owned),
            idempotency_key: idempotency_key.map(str::to_owned),
            request_hash: request_hash.map(str::to_owned),
            body: Some(json!({
                "expected_previous": expected_previous,
                "activate": activate,
            })),
        })?;
        let replayed = resp.replayed.unwrap_or(false);
        let task = decode_body(resp)?;
        Ok(DeployMutationOutcome { task, replayed })
    }
}

fn extract_body(resp: DeployRpcResponse) -> DeployResult<Value> {
    if !resp.ok {
        let err = resp.error.unwrap_or(DeployRpcErrorBody {
            code: "deploy_failure".to_owned(),
            message: "unknown deploy RPC error".to_owned(),
        });
        let prefix = format!("{}:", err.code);
        let formatted = if err.message.starts_with(&prefix) {
            err.message
        } else {
            format!("{}: {}", err.code, err.message)
        };
        return match err.code.as_str() {
            "invalid_bundle" | "commit_mismatch" | "request_invalid" | "operation_invalid" => {
                Err(DeployError::InvalidBundle { message: formatted })
            }
            "deployment_busy"
            | "maintenance_busy"
            | "rollback_unavailable"
            | "idempotency_conflict"
            | "downgrade_rejected"
            | "already_installed"
            | "update_not_staged"
            | "data_volume_unmounted"
            | "ota_cancelled" => Err(DeployError::Blocked { message: formatted }),
            _ => Err(DeployError::Failed { message: formatted }),
        };
    }
    resp.body.ok_or_else(|| DeployError::Failed {
        message: "response_invalid: missing body".to_owned(),
    })
}

fn decode_body<T: serde::de::DeserializeOwned>(resp: DeployRpcResponse) -> DeployResult<T> {
    let body = extract_body(resp)?;
    serde_json::from_value(body).map_err(|err| DeployError::Failed {
        message: format!("response_invalid: failed decoding body: {err}"),
    })
}

enum FrameReadError {
    TooLarge,
    Timeout,
    Invalid(String),
}

fn read_ndjson_line(
    stream: &mut UnixStream,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Option<Vec<u8>>, FrameReadError> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(max_bytes.min(4096));
    let mut chunk = [0u8; 4096];

    loop {
        let now = Instant::now();
        let Some(remaining) = deadline.checked_duration_since(now) else {
            return Err(FrameReadError::Timeout);
        };
        if remaining.is_zero() {
            return Err(FrameReadError::Timeout);
        }
        let _ = stream.set_read_timeout(Some(remaining));

        match stream.read(&mut chunk) {
            Ok(0) => {
                if buf.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(buf));
            }
            Ok(n) => {
                let slice = &chunk[..n];
                if let Some(nl_pos) = slice.iter().position(|&b| b == b'\n') {
                    if buf.len().saturating_add(nl_pos) > max_bytes {
                        return Err(FrameReadError::TooLarge);
                    }
                    buf.extend_from_slice(&slice[..nl_pos]);
                    return Ok(Some(buf));
                }
                if buf.len().saturating_add(n) > max_bytes {
                    return Err(FrameReadError::TooLarge);
                }
                buf.extend_from_slice(slice);
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) if matches!(err.kind(), ErrorKind::TimedOut | ErrorKind::WouldBlock) => {
                return Err(FrameReadError::Timeout);
            }
            Err(err) => {
                return Err(FrameReadError::Invalid(format!("socket read error: {err}")));
            }
        }
    }
}

fn write_framed_response(
    mut stream: UnixStream,
    response: &DeployRpcResponse,
    max_bytes: usize,
    timeout: Duration,
) -> DeployResult<()> {
    let _ = stream.set_write_timeout(Some(timeout));
    let mut payload = serde_json::to_vec(response).map_err(|err| DeployError::Failed {
        message: format!("failed serializing deploy RPC response: {err}"),
    })?;
    payload.push(b'\n');
    if payload.len() > max_bytes {
        let fallback = DeployRpcResponse::error(
            "response_too_large",
            "deploy-control response exceeded max line bytes",
            response.operation.as_deref(),
            false,
        );
        payload = serde_json::to_vec(&fallback).map_err(|err| DeployError::Failed {
            message: format!("failed serializing fallback deploy RPC error: {err}"),
        })?;
        payload.push(b'\n');
    }
    stream
        .write_all(&payload)
        .and_then(|()| stream.flush())
        .map_err(|err| DeployError::Failed {
            message: format!("failed writing deploy RPC response: {err}"),
        })?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    // Drain any unread client bytes in nonblocking mode after half-closing the write side so
    // closing the AF_UNIX socket never triggers ECONNRESET while keeping RPC latency sub-ms.
    if stream.set_nonblocking(true).is_ok() {
        let mut discard = [0u8; 4096];
        let mut drained = 0usize;
        while drained < MAX_DEPLOY_RPC_LINE_BYTES {
            match stream.read(&mut discard) {
                Ok(0) | Err(_) => break,
                Ok(n) => drained = drained.saturating_add(n),
            }
        }
    }
    Ok(())
}

/// Send an `sd_notify`-compatible datagram (e.g. `"READY=1\n"`) to `notify_socket`, supporting
/// both filesystem paths and Linux abstract namespace (`@...`) sockets with zero external crates.
pub fn send_systemd_notify_to(notify_socket: &OsStr, state: &str) -> bool {
    let bytes = notify_socket.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let Ok(sock) = UnixDatagram::unbound() else {
        return false;
    };
    if let Some(abstract_name) = bytes.strip_prefix(b"@") {
        if abstract_name.is_empty() {
            return false;
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(abstract_name) {
                return sock.send_to_addr(state.as_bytes(), &addr).is_ok();
            }
        }
        return false;
    }
    sock.send_to(state.as_bytes(), Path::new(notify_socket))
        .is_ok()
}

/// Send an `sd_notify` datagram over `NOTIFY_SOCKET` when set in the process environment.
pub fn send_systemd_notify(state: &str) -> bool {
    let Some(notify_socket) = std::env::var_os("NOTIFY_SOCKET") else {
        return false;
    };
    send_systemd_notify_to(&notify_socket, state)
}

struct WakeEventFd {
    fd: libc::c_int,
}

impl WakeEventFd {
    fn new() -> DeployResult<Self> {
        // SAFETY: `eventfd` is a standard Linux syscall returning a new fd or -1.
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(DeployError::Failed {
                message: format!(
                    "failed creating deploy RPC wake eventfd: {}",
                    std::io::Error::last_os_error()
                ),
            });
        }
        Ok(Self { fd })
    }

    fn as_raw_fd(&self) -> libc::c_int {
        self.fd
    }

    fn wake(&self) {
        let val: u64 = 1;
        // SAFETY: writing an 8-byte u64 counter increment to a valid nonblocking eventfd.
        let _ = unsafe {
            libc::write(
                self.fd,
                (&raw const val).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
    }

    fn drain(&self) {
        let mut buf: u64 = 0;
        loop {
            // SAFETY: reading an 8-byte u64 counter from a valid nonblocking eventfd.
            let rc = unsafe {
                libc::read(
                    self.fd,
                    (&raw mut buf).cast::<libc::c_void>(),
                    std::mem::size_of::<u64>(),
                )
            };
            if rc <= 0 {
                break;
            }
        }
    }
}

impl Drop for WakeEventFd {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is owned exclusively by this `WakeEventFd`.
        unsafe {
            let _ = libc::close(self.fd);
        }
    }
}

fn poll_listener_or_wake(listener_fd: libc::c_int, wake: &WakeEventFd, timeout: Option<Duration>) {
    let timeout_ms: libc::c_int = match timeout {
        None => -1,
        Some(dur) => i32::try_from(dur.as_millis().min(i32::MAX as u128)).unwrap_or(i32::MAX),
    };
    let mut pfds = [
        libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: `pfds` is a valid stack array referencing open listener and eventfd descriptors.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout_ms) };
    if rc > 0 && (pfds[1].revents & libc::POLLIN) != 0 {
        wake.drain();
    }
}

fn unix_now_secs() -> u64 {
    miro_ego_core::sys::clock::realtime_ns()
        .map(|ns| ns / 1_000_000_000)
        .unwrap_or(0)
}

fn monotonic_now_ns() -> u64 {
    miro_ego_core::sys::clock::monotonic_ns().unwrap_or(0)
}

fn truncate_msg(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_owned()
}

fn chmod_socket_nofollow(path: &Path, mode: u32) -> DeployResult<()> {
    let meta = fs::symlink_metadata(path).map_err(|err| DeployError::Failed {
        message: format!(
            "failed to stat deploy Unix socket {}: {err}",
            path.display()
        ),
    })?;
    if meta.file_type().is_symlink() {
        return Err(DeployError::Failed {
            message: format!("symlink rejected at deploy Unix socket {}", path.display()),
        });
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|err| DeployError::Failed {
        message: format!(
            "failed to chmod deploy Unix socket {}: {err}",
            path.display()
        ),
    })
}

fn best_effort_chgrp_miro_ego(path: &Path) {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let Some(gid) = crate::manager::lookup_miro_ego_uid_gid().1 else {
        return;
    };
    let Ok(path_c) = CString::new(path.as_os_str().as_bytes()) else {
        return;
    };
    unsafe {
        let _ = libc::fchownat(
            libc::AT_FDCWD,
            path_c.as_ptr(),
            u32::MAX,
            gid,
            libc::AT_SYMLINK_NOFOLLOW,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bundle::test_support::build_valid_bundle;
    use crate::manager::{HealthChecker, ReleaseManagerPaths, SystemctlRunner};
    use std::os::unix::fs::symlink;
    use std::sync::atomic::AtomicBool;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct NoopSystemctl;
    impl SystemctlRunner for NoopSystemctl {
        fn run_systemctl(&self, _args: &[&str]) -> DeployResult<()> {
            Ok(())
        }
        fn unit_load_state(&self, _unit: &str) -> DeployResult<String> {
            Ok("loaded".to_owned())
        }
    }

    struct OkHealth;
    impl HealthChecker for OkHealth {
        fn check_health(&self) -> DeployResult<()> {
            Ok(())
        }
    }

    fn temp_env(tag: &str) -> (PathBuf, ReleaseManagerPaths) {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "miro-ego-deploy-rpc-{tag}-{}-{unique}",
            std::process::id()
        ));
        let paths = ReleaseManagerPaths::for_system_root(&root);
        fs::create_dir_all(&paths.run_dir).unwrap();
        (root, paths)
    }

    #[test]
    fn live_deploy_rpc_installs_v1_v2_and_rolls_back_asynchronously() {
        let (root, paths) = temp_env("roundtrip");
        let updates_dir = root.join("updates");
        fs::create_dir_all(&updates_dir).unwrap();
        let sock = paths.run_dir.join("deploy-control.sock");
        let mgr = Arc::new(ReleaseManager::new(
            paths.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));
        let cfg = DeployRpcServerConfig::default().with_allowed_updates_root(&updates_dir);
        let server = DeployRpcServer::bind(&sock, Arc::clone(&mgr), cfg).unwrap();
        assert_eq!(
            fs::symlink_metadata(&sock).unwrap().permissions().mode() & 0o777,
            0o660
        );
        let client = DeployRpcClient::new(&sock);

        let health = client.health().unwrap();
        assert_eq!(health["ok"], true);

        let commit_v1 = "1".repeat(40);
        let commit_v2 = "2".repeat(40);
        let b1 = updates_dir.join("v1");
        let b2 = updates_dir.join("v2");
        build_valid_bundle(
            &b1,
            "0.3.0",
            &commit_v1,
            &[("miro-ego.service", b"[Unit]\nDescription=v1\n", false)],
        );
        build_valid_bundle(
            &b2,
            "0.3.1",
            &commit_v2,
            &[("miro-ego.service", b"[Unit]\nDescription=v2\n", false)],
        );

        // Bundle outside allowed_updates_root OR via symlink MUST be rejected!
        let outside = root.join("outside-v1");
        build_valid_bundle(&outside, "0.3.0", &commit_v1, &[]);
        assert!(matches!(
            client.install(&outside, &commit_v1, true),
            Err(DeployError::InvalidBundle { .. })
        ));
        let sym_inside = updates_dir.join("sym-v1");
        symlink(&outside, &sym_inside).unwrap();
        assert!(matches!(
            client.install(&sym_inside, &commit_v1, true),
            Err(DeployError::InvalidBundle { .. })
        ));

        // Commit mismatch fails upfront with InvalidBundle!
        let bad = client.install(&b1, &commit_v2, true).unwrap_err();
        assert!(matches!(bad, DeployError::InvalidBundle { .. }));

        // Install v1 with idempotency key + replay verification
        let out1 = client
            .install_idempotent(
                &b1,
                &commit_v1,
                true,
                Some("admin"),
                Some("idem-v1"),
                Some("hash-v1"),
            )
            .unwrap();
        assert!(!out1.replayed);
        assert_eq!(out1.task.action, FirmwareTaskAction::Update);
        assert_eq!(out1.task.status, FirmwareTaskStatus::Accepted);
        let s1 = server
            .wait_for_idle(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(s1.status, FirmwareTaskStatus::Succeeded);

        // Replaying same idempotency key + hash returns replayed=true & latest task state;
        // reusing key with different hash fails with idempotency_conflict!
        let replay1 = client
            .install_idempotent(
                &b1,
                &commit_v1,
                true,
                Some("admin"),
                Some("idem-v1"),
                Some("hash-v1"),
            )
            .unwrap();
        assert!(replay1.replayed);
        assert_eq!(replay1.task.id, out1.task.id);
        assert_eq!(replay1.task.status, FirmwareTaskStatus::Succeeded);

        let conflict = client
            .install_idempotent(
                &b2,
                &commit_v2,
                true,
                Some("admin"),
                Some("idem-v1"),
                Some("hash-different"),
            )
            .unwrap_err();
        assert!(conflict.to_string().contains("idempotency_conflict"));

        // Verify firmware-task.json persisted atomically under state_root!
        assert!(paths.firmware_task_file().is_file());

        // Install v2
        let _ = client.install(&b2, &commit_v2, true).unwrap();
        let s2 = server
            .wait_for_idle(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(s2.status, FirmwareTaskStatus::Succeeded);

        let st = client.status().unwrap();
        assert_eq!(st.deployment.current.as_deref(), Some(commit_v2.as_str()));
        assert_eq!(st.deployment.current_version.as_deref(), Some("0.3.1"));
        assert_eq!(st.deployment.previous.as_deref(), Some(commit_v1.as_str()));
        assert_eq!(st.deployment.previous_version.as_deref(), Some("0.3.0"));

        // Rollback v2 -> v1
        let rb = client.rollback(&commit_v1, true).unwrap();
        assert_eq!(rb.action, FirmwareTaskAction::Rollback);
        assert_eq!(rb.status, FirmwareTaskStatus::Accepted);
        let s_rb = server
            .wait_for_idle(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(s_rb.status, FirmwareTaskStatus::Succeeded);

        let after_rb = client.status().unwrap();
        assert_eq!(
            after_rb.deployment.current.as_deref(),
            Some(commit_v1.as_str())
        );
        assert_eq!(
            after_rb.deployment.current_version.as_deref(),
            Some("0.3.0")
        );
        assert_eq!(
            after_rb.deployment.previous.as_deref(),
            Some(commit_v2.as_str())
        );
        assert_eq!(
            after_rb.deployment.previous_version.as_deref(),
            Some("0.3.1")
        );

        server.shutdown();

        // Restart server on same state_root: persisted task & idempotency survive restart!
        let server2 = DeployRpcServer::bind(
            &sock,
            Arc::clone(&mgr),
            DeployRpcServerConfig::default()
                .with_allowed_updates_root(&updates_dir)
                .with_idle_timeout(Some(Duration::from_millis(80))),
        )
        .unwrap();
        let st_reloaded = client.status().unwrap();
        assert_eq!(
            st_reloaded.task.as_ref().map(|t| t.status),
            Some(FirmwareTaskStatus::Succeeded)
        );
        let replay_after_restart = client
            .install_idempotent(
                &b1,
                &commit_v1,
                true,
                Some("admin"),
                Some("idem-v1"),
                Some("hash-v1"),
            )
            .unwrap();
        assert!(replay_after_restart.replayed);

        // Verify wait_for_idle_or_exit exits cleanly after idle_timeout EVEN WHILE status/health
        // RPCs are continuously polled!
        let server3_sock = paths.run_dir.join("idle-poll.sock");
        let server3 = DeployRpcServer::bind(
            &server3_sock,
            Arc::clone(&mgr),
            DeployRpcServerConfig::default()
                .with_allowed_updates_root(&updates_dir)
                .with_idle_timeout(Some(Duration::from_millis(120))),
        )
        .unwrap();
        let poll_client = DeployRpcClient::new(&server3_sock);
        let start_poll = Instant::now();
        while !server3.has_exited_idle() && start_poll.elapsed() < Duration::from_secs(2) {
            let _ = poll_client.status();
            let _ = poll_client.health();
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            server3.has_exited_idle(),
            "read-only status/health polling must NOT prevent idle auto-exit"
        );
        server3.shutdown();

        // Verify sd_notify READY=1\n over UnixDatagram + single-pass background SHA-256 rejection:
        let notify_sock_path = root.join("notify.sock");
        let notify_rx = UnixDatagram::bind(&notify_sock_path).unwrap();
        notify_rx
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert!(send_systemd_notify_to(
            notify_sock_path.as_os_str(),
            "READY=1\n"
        ));
        let mut nbuf = [0u8; 32];
        let n_ready = notify_rx.recv(&mut nbuf).unwrap();
        assert_eq!(&nbuf[..n_ready], b"READY=1\n");

        // Corrupt a single payload byte inside an otherwise size-valid, ELF-valid signed bundle:
        // fast preflight returns 202 Accepted immediately, and background single-pass staging
        // catches the SHA-256 mismatch and marks the task Failed without touching current!
        let commit_bad_sha = "3".repeat(40);
        let b_bad = updates_dir.join("v3-bad-sha");
        build_valid_bundle(&b_bad, "0.3.2", &commit_bad_sha, &[]);
        let mut bin_bytes = fs::read(b_bad.join("bin/miro-ego-encoder")).unwrap();
        bin_bytes[90] ^= 0x55;
        fs::write(b_bad.join("bin/miro-ego-encoder"), &bin_bytes).unwrap();

        let server4_sock = paths.run_dir.join("single-pass.sock");
        let server4 = DeployRpcServer::bind(
            &server4_sock,
            Arc::clone(&mgr),
            DeployRpcServerConfig::default().with_allowed_updates_root(&updates_dir),
        )
        .unwrap();
        let client4 = DeployRpcClient::new(&server4_sock);
        let accepted_bad = client4.install(&b_bad, &commit_bad_sha, true).unwrap();
        assert_eq!(accepted_bad.status, FirmwareTaskStatus::Accepted);
        let settled_bad = server4
            .wait_for_idle(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(settled_bad.status, FirmwareTaskStatus::Failed);
        assert!(settled_bad.message.contains("SHA-256 mismatch"));
        assert_eq!(
            client4.status().unwrap().deployment.current.as_deref(),
            Some(commit_v1.as_str())
        );
        server4.shutdown();

        // Verify wait_for_idle_or_exit on server2:
        let stop_flag = AtomicBool::new(false);
        server2
            .wait_for_idle_or_exit(Duration::from_millis(80), &stop_flag)
            .unwrap();
        assert!(server2.has_exited_idle());
        server2.shutdown();

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rpc_enforces_anti_downgrade_sweeps_stale_ota_and_shuts_down_via_eventfd() {
        let (root, paths) = temp_env("anti-downgrade-eventfd");
        let updates_dir = root.join("updates");
        fs::create_dir_all(&updates_dir).unwrap();
        fs::create_dir_all(&paths.deploy_state_root).unwrap();

        // Seed stale `.ota-*` dirs in both updates_dir and deploy_state_root before bind().
        let stale_dl = updates_dir.join(".ota-stale-dl");
        let stale_ex = paths.deploy_state_root.join(".ota-stale-extract");
        fs::create_dir_all(&stale_dl).unwrap();
        fs::create_dir_all(&stale_ex).unwrap();
        fs::write(stale_dl.join("orphan.tar.gz"), b"stale").unwrap();
        fs::write(stale_ex.join("orphan.bin"), b"stale").unwrap();

        let sock = paths.run_dir.join("deploy-control.sock");
        let mgr = Arc::new(ReleaseManager::new(
            paths.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));
        let cfg = DeployRpcServerConfig::default().with_allowed_updates_root(&updates_dir);
        let server = DeployRpcServer::bind(&sock, Arc::clone(&mgr), cfg).unwrap();

        // Startup sweep cleaned stale `.ota-*` staging directories.
        assert!(!stale_dl.exists());
        assert!(!stale_ex.exists());

        let client = DeployRpcClient::new(&sock);
        let c030 = "a".repeat(40);
        let c029 = "b".repeat(40);
        let c030_other = "c".repeat(40);
        let c_bad = "d".repeat(40);
        let b030 = updates_dir.join("v030");
        let b029 = updates_dir.join("v029");
        let b030_other = updates_dir.join("v030-other");
        let b_bad = updates_dir.join("vbad");
        build_valid_bundle(&b030, "0.3.0", &c030, &[]);
        build_valid_bundle(&b029, "0.2.9", &c029, &[]);
        build_valid_bundle(&b030_other, "0.3.0", &c030_other, &[]);
        build_valid_bundle(&b_bad, "not-a-semver", &c_bad, &[]);

        client.install(&b030, &c030, true).unwrap();
        let done = server
            .wait_for_idle(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(done.status, FirmwareTaskStatus::Succeeded);

        // Offline RPC must reject older semver, same-version different commit, unparseable semver,
        // and same-commit non-replay synchronously as Blocked.
        let err_old = client.install(&b029, &c029, true).unwrap_err();
        assert!(
            matches!(err_old, DeployError::Blocked { ref message } if message.contains("downgrade_rejected")),
            "unexpected error: {err_old:?}"
        );
        let err_replay = client.install(&b030_other, &c030_other, true).unwrap_err();
        assert!(
            matches!(err_replay, DeployError::Blocked { ref message } if message.contains("downgrade_rejected")),
            "unexpected error: {err_replay:?}"
        );
        let err_bad = client.install(&b_bad, &c_bad, true).unwrap_err();
        assert!(
            matches!(err_bad, DeployError::Blocked { ref message } if message.contains("downgrade_rejected")),
            "unexpected error: {err_bad:?}"
        );
        let err_same = client.install(&b030, &c030, true).unwrap_err();
        assert!(
            matches!(err_same, DeployError::Blocked { ref message } if message.contains("already_installed")),
            "unexpected error: {err_same:?}"
        );

        // Eventfd shutdown with `idle_timeout: None` must wake and exit promptly (< 500ms).
        let started_shutdown = Instant::now();
        server.shutdown();
        assert!(
            started_shutdown.elapsed() < Duration::from_millis(500),
            "eventfd shutdown took too long: {:?}",
            started_shutdown.elapsed()
        );

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn task_state_persistence_bounds_utf8_bytes_and_reloads_cleanly() {
        let (root, paths) = temp_env("bounded-utf8");
        let mgr = Arc::new(ReleaseManager::new(
            paths.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));

        // 1000 Chinese chars = 3000 UTF-8 bytes; truncate_msg must cap <= 1024 bytes on a valid
        // char boundary.
        let long_cn = "固件更新错误".repeat(200);
        let truncated = truncate_msg(&long_cn, 1024);
        assert!(truncated.len() <= 1024);
        assert!(!truncated.is_empty());

        // Populate 256 idempotency entries with 1024-byte Chinese messages (naive serialization
        // would exceed 256 KiB and fail to reload on restart!).
        let mut state = PersistedFirmwareTaskState::default();
        let latest_id = "task-latest".to_owned();
        for i in 0..MAX_DEPLOY_IDEMPOTENCY_ENTRIES {
            let tid = if i + 1 == MAX_DEPLOY_IDEMPOTENCY_ENTRIES {
                latest_id.clone()
            } else {
                format!("task-{i:03}")
            };
            let snap = FirmwareTaskSnapshot {
                id: tid,
                action: FirmwareTaskAction::Update,
                target_commit: "1".repeat(40),
                status: FirmwareTaskStatus::Failed,
                message: long_cn.clone(),
                started_at: 1_700_000_000 + i as u64,
                finished_at: Some(1_700_000_010 + i as u64),
            };
            state.idempotency.push(PersistedDeployIdempotencyEntry {
                scope: format!("scope-{i:03}-{}", "a".repeat(50)),
                request_hash: "b".repeat(64),
                recorded_at: snap.started_at,
                task: snap.clone(),
            });
            state.latest_task = Some(snap);
        }

        let raw = serialize_bounded_task_state(&mut state).unwrap();
        assert!(
            raw.len() <= MAX_DEPLOY_TASK_STATE_BYTES,
            "serialized task state {} exceeded max {}",
            raw.len(),
            MAX_DEPLOY_TASK_STATE_BYTES
        );
        assert!(
            state.idempotency.iter().any(|e| e.task.id == latest_id),
            "latest task idempotency entry must be preserved during eviction"
        );

        fs::create_dir_all(&paths.deploy_state_root).unwrap();
        write_bytes_atomic(&paths.firmware_task_file(), &raw, 0o600, true).unwrap();
        let reloaded = load_initial_task_state(&mgr);
        assert_eq!(
            reloaded.latest_task.as_ref().map(|t| t.id.as_str()),
            Some(latest_id.as_str())
        );
        assert!(!reloaded.idempotency.is_empty());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn r2_dep05_and_dep13_ota_rootfs_zero_copy_move_and_idle_exit_no_cancel() {
        use crate::bundle::{default_release_public_key, verify_bundle_dir};
        use crate::ota::{
            RELEASE_MANIFEST_SCHEMA, RemoteBundleAsset, RemoteReleaseManifest, StagingCleanupGuard,
        };
        use std::os::unix::fs::MetadataExt;
        use std::process::Command;

        struct DelayedOtaTransport {
            manifest_bytes: Vec<u8>,
            manifest_sig_bytes: Vec<u8>,
            archive_bytes: Vec<u8>,
            delay: Duration,
            entered_fetch: Arc<(Mutex<bool>, Condvar)>,
            release_fetch: Arc<(Mutex<bool>, Condvar)>,
            gate_fetch: bool,
        }
        impl OtaTransport for DelayedOtaTransport {
            fn fetch_bytes(
                &self,
                url: &str,
                _max_bytes: usize,
                _timeout: Duration,
            ) -> DeployResult<Vec<u8>> {
                if url.ends_with(".sig") {
                    return Ok(self.manifest_sig_bytes.clone());
                }
                Ok(self.manifest_bytes.clone())
            }
            fn download_to_file(
                &self,
                _url: &str,
                dest: &Path,
                _max_bytes: u64,
                _timeout: Duration,
            ) -> DeployResult<()> {
                fs::write(dest, &self.archive_bytes).map_err(|err| DeployError::Failed {
                    message: err.to_string(),
                })
            }
            fn fetch_bytes_cancellable(
                &self,
                url: &str,
                _max_bytes: usize,
                _timeout: Duration,
                cancel: Option<&AtomicBool>,
            ) -> DeployResult<Vec<u8>> {
                if !url.ends_with(".sig") && self.gate_fetch {
                    {
                        let (lock, cv) = &*self.entered_fetch;
                        *lock.lock().unwrap() = true;
                        cv.notify_all();
                    }
                    let (lock, cv) = &*self.release_fetch;
                    let mut go = lock.lock().unwrap();
                    while !*go {
                        let (next, _) = cv.wait_timeout(go, Duration::from_millis(10)).unwrap();
                        go = next;
                        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                            return Err(DeployError::Blocked {
                                message: "ota_cancelled: manifest fetch cancelled during shutdown"
                                    .to_owned(),
                            });
                        }
                    }
                } else if !self.delay.is_zero() {
                    thread::sleep(self.delay);
                }
                if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
                    return Err(DeployError::Blocked {
                        message: "ota_cancelled: manifest fetch cancelled during shutdown"
                            .to_owned(),
                    });
                }
                if url.ends_with(".sig") {
                    return Ok(self.manifest_sig_bytes.clone());
                }
                Ok(self.manifest_bytes.clone())
            }
        }

        let (root, paths) = temp_env("r2-dep05-dep13");
        let commit_v1 = "1".repeat(40);
        let commit_v2 = "2".repeat(40);
        let src_v1 = root.join("src-v1");
        build_valid_bundle(&src_v1, "0.3.1", &commit_v1, &[]);
        let archive_v1 = root.join("v1.tar.gz");
        let tar_st = Command::new("tar")
            .args(["-czf"])
            .arg(&archive_v1)
            .arg("-C")
            .arg(&src_v1)
            .arg(".")
            .status()
            .unwrap();
        assert!(tar_st.success());
        let archive_v1_bytes = fs::read(&archive_v1).unwrap();
        let archive_v1_sha = hex_encode(Sha256::digest(&archive_v1_bytes).as_slice());
        let manifest_v1_sha =
            hex_encode(Sha256::digest(fs::read(src_v1.join("bundle.json")).unwrap()).as_slice());
        let pubkey_hex = hex_encode(&default_release_public_key());
        let manifest_url = "https://example.invalid/rdk-x5/latest.json";
        let manifest_v1_doc = serde_json::to_vec(&RemoteReleaseManifest {
            schema: RELEASE_MANIFEST_SCHEMA.to_owned(),
            platform: crate::bundle::TARGET_PLATFORM.to_owned(),
            version: "0.3.1".to_owned(),
            commit: commit_v1.clone(),
            release_notes: None,
            published_at: None,
            bundle: RemoteBundleAsset {
                url: "https://example.invalid/rdk-x5/v1.tar.gz".to_owned(),
                bytes: archive_v1_bytes.len() as u64,
                sha256: archive_v1_sha,
            },
            manifest_sha256: Some(manifest_v1_sha),
            public_key_hex: Some(pubkey_hex),
        })
        .unwrap();

        let manifest_v1_sig = format!(
            "{}\n",
            crate::ota::sign_remote_release_manifest_with_seed(
                &manifest_v1_doc,
                crate::ota::DEFAULT_RELEASE_CHANNEL,
                &crate::bundle::default_release_signing_seed(),
            )
        )
        .into_bytes();

        // Point `allowed_updates_root` to a path that does NOT even exist: online OTA must stage
        // strictly on rootfs (`releases_dir`) and NEVER create or touch `allowed_updates_root`!
        let untouched_updates_root = root.join("never-touched-data-updates");
        let sock = paths.run_dir.join("dep05.sock");
        let mgr = Arc::new(ReleaseManager::new(
            paths.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));
        let transport = Arc::new(DelayedOtaTransport {
            manifest_bytes: manifest_v1_doc.clone(),
            manifest_sig_bytes: manifest_v1_sig.clone(),
            archive_bytes: archive_v1_bytes.clone(),
            delay: Duration::ZERO,
            entered_fetch: Arc::new((Mutex::new(false), Condvar::new())),
            release_fetch: Arc::new((Mutex::new(true), Condvar::new())),
            gate_fetch: false,
        });
        let cfg = DeployRpcServerConfig::default()
            .with_allowed_updates_root(&untouched_updates_root)
            .with_ota_manifest_url(Some(manifest_url.to_owned()))
            .with_ota_transport(transport);
        let server = DeployRpcServer::bind(&sock, Arc::clone(&mgr), cfg).unwrap();
        let client = DeployRpcClient::new(&sock);
        let accepted = client
            .ota_update_idempotent(&commit_v1, true, Some("op"), Some("idem-ota-1"), None)
            .unwrap();
        assert_eq!(accepted.task.status, FirmwareTaskStatus::Accepted);
        let settled = server
            .wait_for_idle(Duration::from_secs(30))
            .unwrap()
            .unwrap();
        assert_eq!(
            settled.status,
            FirmwareTaskStatus::Succeeded,
            "OTA install failed: {}",
            settled.message
        );
        assert!(
            !untouched_updates_root.exists(),
            "R2-DEP-05/R2-API-03: online OTA must NOT touch /data/updates"
        );
        // Zero leftover `.ota-*` directories under releases_dir or deploy_state_root.
        for dir in [paths.releases_dir(), paths.deploy_state_root.clone()] {
            if let Ok(entries) = fs::read_dir(&dir) {
                for ent in entries.filter_map(Result::ok) {
                    let name = ent.file_name().to_string_lossy().into_owned();
                    assert!(
                        !name.starts_with(".ota-"),
                        "leftover OTA dir {name} in {}",
                        dir.display()
                    );
                }
            }
        }
        server.shutdown();

        // Direct inode proof of R2-DEP-05 zero-copy move: extract verified bundle inside
        // `releases_dir/.ota-move-test/bundle`, record `bin/miro-ego` inode, install via
        // `install_verified_with_locks_consuming`, and assert installed binary has the EXACT SAME
        // inode AND `.ota-move-test` is removed!
        let ota_dir = paths.releases_dir().join(".ota-move-test");
        let ota_bundle = ota_dir.join("bundle");
        build_valid_bundle(&ota_bundle, "0.3.2", &commit_v2, &[]);
        let pre_ino = fs::symlink_metadata(ota_bundle.join("bin/miro-ego"))
            .unwrap()
            .ino();
        let verified_v2 = verify_bundle_dir(&ota_bundle).unwrap();
        assert!(verified_v2.payloads_verified());
        let deploy_lock =
            acquire_flock(paths.deployment_lock_file(), LockMode::Exclusive, true).unwrap();
        let maint_lock =
            acquire_maintenance_lock(&paths.run_dir, LockMode::Exclusive, true).unwrap();
        let mut locks = HeldDeployLocks::new(deploy_lock, maint_lock);
        mgr.install_verified_with_locks_consuming(
            &verified_v2,
            Some(StagingCleanupGuard::new(ota_dir.clone())),
            true,
            &mut locks,
        )
        .unwrap();
        drop(locks);
        let post_ino =
            fs::symlink_metadata(paths.releases_dir().join(&commit_v2).join("bin/miro-ego"))
                .unwrap()
                .ino();
        assert_eq!(
            pre_ino, post_ino,
            "R2-DEP-05: same-FS verified OTA install must atomically rename without 2nd copy"
        );
        assert!(
            !ota_dir.exists(),
            "R2-DEP-05: temporary .ota-* dir must be cleaned up before syncfs"
        );

        // R2-DEP-13: Idle-exit (`idle_exited = true`, `stop = true`) must NOT cancel an accepted
        // in-flight `ota_update`, whereas explicit `shutdown()` without idle-exit MUST cancel it!
        let (root_idle, paths_idle) = temp_env("r2-dep13-idle");
        let mgr_idle = Arc::new(ReleaseManager::new(
            paths_idle.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));
        let entered_idle = Arc::new((Mutex::new(false), Condvar::new()));
        let release_idle = Arc::new((Mutex::new(false), Condvar::new()));
        let transport_idle = Arc::new(DelayedOtaTransport {
            manifest_bytes: manifest_v1_doc.clone(),
            manifest_sig_bytes: manifest_v1_sig.clone(),
            archive_bytes: archive_v1_bytes.clone(),
            delay: Duration::ZERO,
            entered_fetch: Arc::clone(&entered_idle),
            release_fetch: Arc::clone(&release_idle),
            gate_fetch: true,
        });
        let sock_idle = paths_idle.run_dir.join("idle.sock");
        let server_idle = DeployRpcServer::bind(
            &sock_idle,
            Arc::clone(&mgr_idle),
            DeployRpcServerConfig::default()
                .with_ota_manifest_url(Some(manifest_url.to_owned()))
                .with_ota_transport(transport_idle),
        )
        .unwrap();
        let client_idle = DeployRpcClient::new(&sock_idle);
        let acc = client_idle
            .ota_update_idempotent(&commit_v1, true, Some("op"), Some("idem-idle"), None)
            .unwrap();
        assert_eq!(acc.task.status, FirmwareTaskStatus::Accepted);
        {
            let (lock, cv) = &*entered_idle;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        }
        // Simulate idle-exit having fired (sets `idle_exited` + `stop`, NOT `cancel`), then release fetch
        // and shut down server: accepted OTA must complete with Succeeded, NEVER `ota_cancelled`!
        server_idle.idle_exited.store(true, Ordering::Release);
        server_idle.stop.store(true, Ordering::Release);
        server_idle.wake_fd.wake();
        {
            let (lock, cv) = &*release_idle;
            *lock.lock().unwrap() = true;
            cv.notify_all();
        }
        server_idle.shutdown();
        let persisted_idle = load_initial_task_state(&mgr_idle);
        assert_eq!(
            persisted_idle.latest_task.as_ref().map(|t| t.status),
            Some(FirmwareTaskStatus::Succeeded),
            "R2-DEP-13: idle-exit must NOT cancel accepted 202 ota_update, got {:?}",
            persisted_idle.latest_task
        );

        // Conversely, explicit `shutdown()` without idle-exit MUST set `cancel` -> `ota_cancelled`.
        let (root_sig, paths_sig) = temp_env("r2-dep13-sig");
        let mgr_sig = Arc::new(ReleaseManager::new(
            paths_sig.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));
        let entered_sig = Arc::new((Mutex::new(false), Condvar::new()));
        let release_sig = Arc::new((Mutex::new(false), Condvar::new()));
        let transport_sig = Arc::new(DelayedOtaTransport {
            manifest_bytes: manifest_v1_doc,
            manifest_sig_bytes: manifest_v1_sig,
            archive_bytes: archive_v1_bytes,
            delay: Duration::ZERO,
            entered_fetch: Arc::clone(&entered_sig),
            release_fetch: Arc::clone(&release_sig),
            gate_fetch: true,
        });
        let sock_sig = paths_sig.run_dir.join("sig.sock");
        let server_sig = DeployRpcServer::bind(
            &sock_sig,
            Arc::clone(&mgr_sig),
            DeployRpcServerConfig::default()
                .with_ota_manifest_url(Some(manifest_url.to_owned()))
                .with_ota_transport(transport_sig),
        )
        .unwrap();
        let client_sig = DeployRpcClient::new(&sock_sig);
        let _ = client_sig
            .ota_update_idempotent(&commit_v1, true, Some("op"), Some("idem-sig"), None)
            .unwrap();
        {
            let (lock, cv) = &*entered_sig;
            let mut g = lock.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
        }
        server_sig.shutdown();
        let persisted_sig = load_initial_task_state(&mgr_sig);
        assert_eq!(
            persisted_sig.latest_task.as_ref().map(|t| t.status),
            Some(FirmwareTaskStatus::Failed)
        );
        assert!(
            persisted_sig
                .latest_task
                .as_ref()
                .is_some_and(|t| t.message.contains("ota_cancelled")),
            "explicit shutdown must cancel in-flight OTA, got {:?}",
            persisted_sig.latest_task
        );

        let _ = fs::remove_dir_all(root);
        let _ = fs::remove_dir_all(root_idle);
        let _ = fs::remove_dir_all(root_sig);
    }

    #[test]
    fn v34_api04_dep03_dep07_rpc_idempotency_activate_and_dev_key_gates() {
        assert_eq!(MAX_DEPLOY_IDEMPOTENCY_ENTRIES, 512);

        let (root, paths) = temp_env("v34-rpc-gates");
        let updates_dir = root.join("updates");
        fs::create_dir_all(&updates_dir).unwrap();
        let commit_v1 = "a".repeat(40);
        let b1 = updates_dir.join(&commit_v1);
        build_valid_bundle(&b1, "0.3.5", &commit_v1, &[]);

        let sock = paths.run_dir.join("gates.sock");
        let mgr = Arc::new(ReleaseManager::new(
            paths.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));
        let cfg = DeployRpcServerConfig::default()
            .with_allowed_updates_root(&updates_dir)
            .with_ota_manifest_url(Some(
                "https://example.invalid/rdk-x5/latest.json".to_owned(),
            ));
        let server = DeployRpcServer::bind(&sock, Arc::clone(&mgr), cfg).unwrap();
        let client = DeployRpcClient::new(&sock);

        // DEP-03: RPC install, ota_update, and rollback MUST reject `activate: false`!
        for err in [
            client.install(&b1, &commit_v1, false).unwrap_err(),
            client
                .ota_update_idempotent(&commit_v1, false, Some("op"), Some("k-ota-noact"), None)
                .unwrap_err(),
            client.rollback(&commit_v1, false).unwrap_err(),
        ] {
            assert!(
                err.to_string().contains("activate=false is not permitted"),
                "DEP-03: expected activate=false rejection, got: {err}"
            );
        }

        // API-04: Unpersitable `firmware-task.json` MUST return Err instead of swallowing error
        // and accepting a 202 task whose idempotency key would vanish on idle exit!
        fs::create_dir_all(&paths.deploy_state_root).unwrap();
        // Make `firmware-task.json` a non-empty directory so atomic rename over it fails with EISDIR/ENOTEMPTY.
        let blocking_dir = paths.firmware_task_file();
        fs::create_dir_all(blocking_dir.join("blocker")).unwrap();
        let err_persist = client
            .install_idempotent(
                &b1,
                &commit_v1,
                true,
                Some("op"),
                Some("k-persist-fail"),
                None,
            )
            .unwrap_err();
        assert!(
            err_persist.to_string().contains("failed writing"),
            "API-04: persist_task_state failure must propagate, got: {err_persist}"
        );
        // Coordinator must remain cleanly idle (not wedged with active=true).
        assert!(
            server
                .wait_for_idle(Duration::from_secs(2))
                .unwrap()
                .is_none()
        );
        fs::remove_dir_all(&blocking_dir).unwrap();
        server.shutdown();

        // DEP-07: Enforced ReleaseManager rejects dev signing key BEFORE accepting install/ota_update
        // or calling OtaTransport!
        if crate::bundle::is_using_default_dev_signing_key()
            && !crate::bundle::env_flag_is_truthy("MIRO_EGO_ALLOW_DEV_SIGNING_KEY")
        {
            struct CountingOtaTransport {
                calls: AtomicUsize,
            }
            impl OtaTransport for CountingOtaTransport {
                fn fetch_bytes(
                    &self,
                    _url: &str,
                    _max_bytes: usize,
                    _timeout: Duration,
                ) -> DeployResult<Vec<u8>> {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Vec::new())
                }
                fn download_to_file(
                    &self,
                    _url: &str,
                    _dest: &Path,
                    _max_bytes: u64,
                    _timeout: Duration,
                ) -> DeployResult<()> {
                    self.calls.fetch_add(1, Ordering::SeqCst);
                    Ok(())
                }
            }
            let counter = Arc::new(CountingOtaTransport {
                calls: AtomicUsize::new(0),
            });
            let sock2 = paths.run_dir.join("enforced.sock");
            let enforced_mgr = Arc::new(
                ReleaseManager::new(paths.clone(), Arc::new(NoopSystemctl), Arc::new(OkHealth))
                    .with_enforce_pinned_key_in_customer_profile(true),
            );
            let srv2 = DeployRpcServer::bind(
                &sock2,
                enforced_mgr,
                DeployRpcServerConfig::default()
                    .with_allowed_updates_root(&updates_dir)
                    .with_ota_manifest_url(Some(
                        "https://example.invalid/rdk-x5/latest.json".to_owned(),
                    ))
                    .with_ota_transport(Arc::clone(&counter) as Arc<dyn OtaTransport>),
            )
            .unwrap();
            let cli2 = DeployRpcClient::new(&sock2);
            let err_inst = cli2.install(&b1, &commit_v1, true).unwrap_err();
            assert!(
                err_inst
                    .to_string()
                    .contains("default development Ed25519 signing key"),
                "DEP-07: start_install must fail closed on dev key, got: {err_inst}"
            );
            let err_ota = cli2
                .ota_update_idempotent(&commit_v1, true, Some("op"), Some("k-dev-ota"), None)
                .unwrap_err();
            assert!(
                err_ota
                    .to_string()
                    .contains("default development Ed25519 signing key"),
                "DEP-07: start_ota_update must fail closed on dev key, got: {err_ota}"
            );
            assert_eq!(
                counter.calls.load(Ordering::SeqCst),
                0,
                "DEP-07: rejected dev key must never hit OtaTransport"
            );
            srv2.shutdown();
        }

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn ota_update_rpc_uses_incremental_slot_reuse_without_touching_updates_root() {
        use crate::bundle::{
            BUNDLE_SCHEMA, BUNDLE_SIGNATURE_FILENAME, BundleFileEntry, BundleManifest,
            TARGET_PLATFORM, default_release_public_key, default_release_signing_seed,
            sign_bundle_manifest_with_seed,
        };
        use crate::delta::test_helpers::{TestDeltaOp, encode_patch};
        use crate::delta::{
            DELTA_MANIFEST_SCHEMA, DELTA_PATCH_FORMAT, DeltaBundleFileEntry, DeltaPatchEntry,
            DeltaReleaseManifest, RemoteDeltaObject, sign_delta_release_manifest_with_seed,
        };
        use crate::ota::{
            DEFAULT_RELEASE_CHANNEL, RELEASE_MANIFEST_SCHEMA,
            sign_remote_release_manifest_with_seed,
        };
        use sha2::{Digest, Sha256};
        use std::collections::HashMap;
        use std::io::Write;
        use std::process::{Command, Stdio};

        let sha = |b: &[u8]| {
            let d = Sha256::digest(b);
            d.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        };
        let gzip_det = |raw: &[u8]| -> Vec<u8> {
            let mut ch = Command::new("gzip")
                .args(["-9", "-n", "-c"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            ch.stdin.take().unwrap().write_all(raw).unwrap();
            let out = ch.wait_with_output().unwrap();
            assert!(out.status.success());
            out.stdout
        };
        let make_elf = |mut seed: u64, payload_len: usize| -> Vec<u8> {
            let mut buf = vec![0u8; 64];
            buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
            buf[4] = 2;
            buf[5] = 1;
            buf[16..18].copy_from_slice(&3u16.to_le_bytes());
            buf[18..20].copy_from_slice(&183u16.to_le_bytes());
            while buf.len() < 64 + payload_len {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                buf.extend_from_slice(&seed.to_le_bytes());
            }
            buf.truncate(64 + payload_len);
            buf
        };

        let (root, paths) = temp_env("rpc-inc-ota");
        let seed = default_release_signing_seed();
        let pubkey_hex = default_release_public_key()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();

        let commit_v1 = "3".repeat(40);
        let commit_v2 = "4".repeat(40);

        let v1_miro = make_elf(0x1010_2020_3030_4040, 128 * 1024);
        let shared_enc = make_elf(0x5050_6060_7070_8080, 128 * 1024);
        let shared_wav = b"RIFF$\x00\x00\x00WAVEfmt shared-wav-cue".to_vec();

        // Install v1 as active release in ReleaseManager (`current` -> releases/<commit_v1>).
        let v1_src = root.join("v1-src");
        fs::create_dir_all(v1_src.join("bin")).unwrap();
        fs::create_dir_all(v1_src.join("share/voice")).unwrap();
        fs::write(v1_src.join("bin/miro-ego"), &v1_miro).unwrap();
        fs::write(v1_src.join("bin/miro-ego-encoder"), &shared_enc).unwrap();
        fs::write(v1_src.join("share/voice/device_ready.wav"), &shared_wav).unwrap();
        let v1_manifest = BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.7".to_owned(),
            commit: commit_v1.clone(),
            binaries: vec![
                BundleFileEntry {
                    path: "bin/miro-ego".to_owned(),
                    bytes: v1_miro.len() as u64,
                    sha256: sha(&v1_miro),
                    executable: true,
                },
                BundleFileEntry {
                    path: "bin/miro-ego-encoder".to_owned(),
                    bytes: shared_enc.len() as u64,
                    sha256: sha(&shared_enc),
                    executable: true,
                },
            ],
            assets: vec![BundleFileEntry {
                path: "share/voice/device_ready.wav".to_owned(),
                bytes: shared_wav.len() as u64,
                sha256: sha(&shared_wav),
                executable: false,
            }],
        };
        let v1_json = serde_json::to_string_pretty(&v1_manifest).unwrap();
        let v1_sig = format!(
            "{}\n",
            sign_bundle_manifest_with_seed(v1_json.as_bytes(), &seed)
        );
        fs::write(v1_src.join("bundle.json"), &v1_json).unwrap();
        fs::write(v1_src.join(BUNDLE_SIGNATURE_FILENAME), &v1_sig).unwrap();

        let mgr = Arc::new(ReleaseManager::new(
            paths.clone(),
            Arc::new(NoopSystemctl),
            Arc::new(OkHealth),
        ));
        mgr.install(&v1_src, true).unwrap();

        // Build v2 with small edit to bin/miro-ego + identical encoder & wav.
        let mut v2_miro = v1_miro.clone();
        v2_miro[64..80].copy_from_slice(b"MIRO_EGO_V0_3_8!");
        let diff_head: Vec<u8> = (64..80)
            .map(|i| v2_miro[i].wrapping_sub(v1_miro[i]))
            .collect();
        let raw_patch = encode_patch(
            &v1_miro,
            &v2_miro,
            &[
                TestDeltaOp::Copy {
                    base_offset: 0,
                    len: 64,
                },
                TestDeltaOp::Diff {
                    base_offset: 64,
                    diff: &diff_head,
                },
                TestDeltaOp::Copy {
                    base_offset: 80,
                    len: (v1_miro.len() - 80) as u64,
                },
            ],
        );

        let v2_src = root.join("v2-src");
        fs::create_dir_all(v2_src.join("bin")).unwrap();
        fs::create_dir_all(v2_src.join("share/voice")).unwrap();
        fs::write(v2_src.join("bin/miro-ego"), &v2_miro).unwrap();
        fs::write(v2_src.join("bin/miro-ego-encoder"), &shared_enc).unwrap();
        fs::write(v2_src.join("share/voice/device_ready.wav"), &shared_wav).unwrap();
        let v2_manifest = BundleManifest {
            schema: BUNDLE_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            version: "0.3.8".to_owned(),
            commit: commit_v2.clone(),
            binaries: vec![
                BundleFileEntry {
                    path: "bin/miro-ego".to_owned(),
                    bytes: v2_miro.len() as u64,
                    sha256: sha(&v2_miro),
                    executable: true,
                },
                BundleFileEntry {
                    path: "bin/miro-ego-encoder".to_owned(),
                    bytes: shared_enc.len() as u64,
                    sha256: sha(&shared_enc),
                    executable: true,
                },
            ],
            assets: vec![BundleFileEntry {
                path: "share/voice/device_ready.wav".to_owned(),
                bytes: shared_wav.len() as u64,
                sha256: sha(&shared_wav),
                executable: false,
            }],
        };
        let v2_json = serde_json::to_string_pretty(&v2_manifest).unwrap();
        let v2_msha = sha(v2_json.as_bytes());
        let v2_sig = format!(
            "{}\n",
            sign_bundle_manifest_with_seed(v2_json.as_bytes(), &seed)
        );
        let mut sums = [
            format!("{}  bin/miro-ego", sha(&v2_miro)),
            format!("{}  bin/miro-ego-encoder", sha(&shared_enc)),
            format!("{}  share/voice/device_ready.wav", sha(&shared_wav)),
            format!("{v2_msha}  bundle.json"),
        ];
        sums.sort();
        let v2_sums = format!("{}\n", sums.join("\n"));
        fs::write(v2_src.join("bundle.json"), &v2_json).unwrap();
        fs::write(v2_src.join(BUNDLE_SIGNATURE_FILENAME), &v2_sig).unwrap();
        fs::write(v2_src.join("SHA256SUMS"), &v2_sums).unwrap();

        let archive_path = root.join("v2.tar.gz");
        assert!(
            Command::new("tar")
                .args(["-czf"])
                .arg(&archive_path)
                .arg("-C")
                .arg(&v2_src)
                .arg(".")
                .status()
                .unwrap()
                .success()
        );
        let archive_bytes = fs::read(&archive_path).unwrap();
        let archive_sha = sha(&archive_bytes);

        let base_url = "https://firmware.example.invalid/rdk-x5";
        let latest_url = format!("{base_url}/latest.json");
        let latest_sig_url = format!("{base_url}/latest.json.sig");
        let bundle_url = format!("{base_url}/releases/{commit_v2}/{archive_sha}.tar.gz");
        let delta_url = format!("{base_url}/releases/{commit_v2}/delta.json");
        let delta_sig_url = format!("{base_url}/releases/{commit_v2}/delta.json.sig");

        let latest_raw = serde_json::to_vec(&serde_json::json!({
            "schema": RELEASE_MANIFEST_SCHEMA,
            "platform": TARGET_PLATFORM,
            "version": "0.3.8",
            "commit": commit_v2,
            "release_notes": "RPC incremental OTA test",
            "published_at": "2026-12-08T12:00:00Z",
            "bundle": {
                "url": bundle_url,
                "bytes": archive_bytes.len(),
                "sha256": archive_sha,
            }
        }))
        .unwrap();
        let latest_sig = format!(
            "{}\n",
            sign_remote_release_manifest_with_seed(&latest_raw, DEFAULT_RELEASE_CHANNEL, &seed)
        )
        .into_bytes();

        let miro_gz = gzip_det(&v2_miro);
        let enc_gz = gzip_det(&shared_enc);
        let wav_gz = gzip_det(&shared_wav);
        let patch_gz = gzip_det(&raw_patch);
        let patch_gz_sha = sha(&patch_gz);
        let patch_url = format!("{base_url}/releases/{commit_v2}/deltas/{patch_gz_sha}.patch.gz");

        let delta_doc = DeltaReleaseManifest {
            schema: DELTA_MANIFEST_SCHEMA.to_owned(),
            platform: TARGET_PLATFORM.to_owned(),
            target_version: "0.3.8".to_owned(),
            target_commit: commit_v2.clone(),
            bundle_bytes: archive_bytes.len() as u64,
            bundle_sha256: archive_sha,
            bundle_manifest_sha256: v2_msha,
            public_key_hex: pubkey_hex,
            bundle_json: v2_json,
            bundle_json_sig: v2_sig,
            sha256sums: v2_sums,
            files: vec![
                DeltaBundleFileEntry {
                    path: "bin/miro-ego".to_owned(),
                    bytes: v2_miro.len() as u64,
                    sha256: sha(&v2_miro),
                    executable: true,
                    object: RemoteDeltaObject {
                        url: format!("{base_url}/cas/sha256/{}.gz", sha(&miro_gz)),
                        bytes: miro_gz.len() as u64,
                        sha256: sha(&miro_gz),
                    },
                },
                DeltaBundleFileEntry {
                    path: "bin/miro-ego-encoder".to_owned(),
                    bytes: shared_enc.len() as u64,
                    sha256: sha(&shared_enc),
                    executable: true,
                    object: RemoteDeltaObject {
                        url: format!("{base_url}/cas/sha256/{}.gz", sha(&enc_gz)),
                        bytes: enc_gz.len() as u64,
                        sha256: sha(&enc_gz),
                    },
                },
                DeltaBundleFileEntry {
                    path: "share/voice/device_ready.wav".to_owned(),
                    bytes: shared_wav.len() as u64,
                    sha256: sha(&shared_wav),
                    executable: false,
                    object: RemoteDeltaObject {
                        url: format!("{base_url}/cas/sha256/{}.gz", sha(&wav_gz)),
                        bytes: wav_gz.len() as u64,
                        sha256: sha(&wav_gz),
                    },
                },
            ],
            deltas: vec![DeltaPatchEntry {
                path: "bin/miro-ego".to_owned(),
                base_version: "0.3.7".to_owned(),
                base_commit: commit_v1,
                base_bytes: v1_miro.len() as u64,
                base_sha256: sha(&v1_miro),
                target_bytes: v2_miro.len() as u64,
                target_sha256: sha(&v2_miro),
                patch_format: DELTA_PATCH_FORMAT.to_owned(),
                patch_raw_bytes: raw_patch.len() as u64,
                patch_raw_sha256: sha(&raw_patch),
                patch: RemoteDeltaObject {
                    url: patch_url.clone(),
                    bytes: patch_gz.len() as u64,
                    sha256: patch_gz_sha,
                },
            }],
        };
        let delta_raw = serde_json::to_vec_pretty(&delta_doc).unwrap();
        let delta_sig = format!(
            "{}\n",
            sign_delta_release_manifest_with_seed(&delta_raw, DEFAULT_RELEASE_CHANNEL, &seed)
        )
        .into_bytes();

        struct MapOtaTransport {
            routes: HashMap<String, Vec<u8>>,
            fetched: Mutex<Vec<String>>,
        }
        impl OtaTransport for MapOtaTransport {
            fn fetch_bytes(
                &self,
                url: &str,
                _max_bytes: usize,
                _timeout: Duration,
            ) -> DeployResult<Vec<u8>> {
                self.fetched.lock().unwrap().push(url.to_owned());
                self.routes
                    .get(url)
                    .cloned()
                    .ok_or_else(|| DeployError::Failed {
                        message: format!("404: {url}"),
                    })
            }
            fn download_to_file(
                &self,
                url: &str,
                dest: &Path,
                _max_bytes: u64,
                _timeout: Duration,
            ) -> DeployResult<()> {
                self.fetched.lock().unwrap().push(url.to_owned());
                let body = self.routes.get(url).ok_or_else(|| DeployError::Failed {
                    message: format!("404: {url}"),
                })?;
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p).unwrap();
                }
                fs::write(dest, body).unwrap();
                Ok(())
            }
        }

        let mut routes = HashMap::new();
        routes.insert(latest_url.clone(), latest_raw);
        routes.insert(latest_sig_url, latest_sig);
        routes.insert(bundle_url.clone(), archive_bytes);
        routes.insert(delta_url, delta_raw);
        routes.insert(delta_sig_url, delta_sig);
        routes.insert(patch_url.clone(), patch_gz);
        let transport = Arc::new(MapOtaTransport {
            routes,
            fetched: Mutex::new(Vec::new()),
        });

        let untouched_updates = root.join("unmounted-updates");
        let sock = paths.run_dir.join("inc-ota.sock");
        let server = DeployRpcServer::bind(
            &sock,
            Arc::clone(&mgr),
            DeployRpcServerConfig::default()
                .with_allowed_updates_root(&untouched_updates)
                .with_ota_manifest_url(Some(latest_url))
                .with_ota_transport(Arc::clone(&transport) as Arc<dyn OtaTransport>),
        )
        .unwrap();
        let client = DeployRpcClient::new(&sock);
        let _ = client
            .ota_update_idempotent(&commit_v2, true, Some("op"), Some("k-inc-ota"), None)
            .unwrap();
        let finished = server
            .wait_for_idle(Duration::from_secs(15))
            .unwrap()
            .expect("OTA task must complete");
        assert_eq!(
            finished.status,
            FirmwareTaskStatus::Succeeded,
            "{finished:?}"
        );

        let status = mgr.status().unwrap();
        assert_eq!(status.current.as_deref(), Some(commit_v2.as_str()));
        assert_eq!(status.current_version.as_deref(), Some("0.3.8"));

        let fetched = transport.fetched.lock().unwrap().clone();
        assert!(
            fetched.contains(&patch_url),
            "RPC OTA must download binary delta patch: {fetched:?}"
        );
        assert!(
            !fetched.contains(&bundle_url),
            "RPC incremental OTA must NOT download full bundle.tar.gz: {fetched:?}"
        );
        assert!(
            !untouched_updates.exists(),
            "online incremental OTA must NOT create/touch unmounted updates root"
        );
        assert!(
            paths.deploy_state_root.join("cas").is_dir(),
            "online incremental OTA must populate rootfs deploy_state_root/cas"
        );

        server.shutdown();
        let _ = fs::remove_dir_all(root);
    }
}
