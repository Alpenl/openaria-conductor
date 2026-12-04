//! Sealed session listing, exact raw manifest delivery, retained unsuccessful outcomes,
//! verified artifact Range/HEAD streaming with page-cache eviction, and idempotent deletion.

use crate::backend::{CommandOutcome, IdempotentCommand, ListSessionsQuery};
use crate::downloads::{
    DeleteBeginResult, DeleteReplayLookup, DownloadSource, DownloadStreamOptions,
    resolve_range_selection, stream_download_body_with_options,
};
use crate::error::{ApiError, ApiResult, HEADER_MANIFEST_SHA256};
use crate::handlers::{
    DownloadResponseMeta, build_download_response, parse_strict_query, run_with_pinned_permit,
};
use crate::middleware::{
    GatewayState, HeaderExtract, PeerIp, RequestCtx, read_strict_json_object_with_timeout,
    single_header,
};
use axum::body::Body;
use axum::extract::rejection::PathRejection;
use axum::extract::{Path, State};
use axum::http::header;
use axum::http::{Method, Request, Response, StatusCode};
use miro_ego_core::ids::{is_valid_sha256, is_valid_uuid_v7};
use serde_json::Value;
use std::collections::HashSet;
use std::sync::Arc;

/// `GET /api/v1/sessions` (`listSessions`)
pub async fn list_sessions(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, _) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let principal = match ctx
        .authorize_read_headers(&state, &parts.headers, "listSessions", None)
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let query = match parse_strict_query(&parts.uri) {
        Ok(q) => q,
        Err(err) => {
            ctx.audit(&state, "listSessions", None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };
    let mut cursor: Option<String> = None;
    let mut limit: usize = 50;
    let mut take_id: Option<String> = None;

    for (k, v) in query {
        match k.as_str() {
            "cursor" => {
                if v.is_empty() {
                    ctx.audit(
                        &state,
                        "listSessions",
                        None,
                        "invalid_request",
                        Some(&principal),
                    )
                    .await;
                    return ctx.error_response(ApiError::bad_request("cursor must not be empty"));
                }
                cursor = Some(v);
            }
            "limit" => {
                let parsed = v.parse::<usize>().ok().filter(|&n| (1..=200).contains(&n));
                let Some(n) = parsed else {
                    ctx.audit(
                        &state,
                        "listSessions",
                        None,
                        "invalid_request",
                        Some(&principal),
                    )
                    .await;
                    return ctx.error_response(ApiError::bad_request(
                        "limit must be an integer in 1..=200",
                    ));
                };
                limit = n;
            }
            "take_id" => {
                if !is_valid_uuid_v7(&v) {
                    ctx.audit(
                        &state,
                        "listSessions",
                        None,
                        "invalid_request",
                        Some(&principal),
                    )
                    .await;
                    return ctx.error_response(ApiError::bad_request("take_id must be a UUIDv7"));
                }
                take_id = Some(v);
            }
            _ => {
                ctx.audit(
                    &state,
                    "listSessions",
                    None,
                    "invalid_request",
                    Some(&principal),
                )
                .await;
                return ctx.error_response(ApiError::bad_request(
                    "unexpected query parameter on /sessions",
                ));
            }
        }
    }
    if let Err(resp) = ctx
        .record_allowed(&state, "listSessions", None, &principal)
        .await
    {
        return *resp;
    }

    let include_recovery = parts
        .headers
        .get_all("prefer")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .any(|tok| tok.trim().eq_ignore_ascii_case("include-recovery"));

    let req_query = ListSessionsQuery {
        cursor,
        limit,
        take_id,
        include_recovery,
    };
    match state.backend.list_sessions_json(req_query).await {
        Ok(payload) => ctx.json_bytes_response(StatusCode::OK, payload, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `GET /api/v1/sessions/{session_id}` (`getSession`)
pub async fn get_session_manifest(
    State(state): State<Arc<GatewayState>>,
    path_res: Result<Path<String>, PathRejection>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, _) = req.into_parts();
    let peer_ip = parts.extensions.get::<PeerIp>().map(|p| p.0);
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let principal = match ctx
        .authenticate_for_operation(&state, &parts.headers, "getSession")
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let Ok(Path(session_id)) = path_res else {
        ctx.audit(
            &state,
            "getSession",
            None,
            "invalid_request",
            Some(&principal),
        )
        .await;
        return ctx.error_response(ApiError::not_found("session not found"));
    };
    if !is_valid_uuid_v7(&session_id) {
        ctx.audit(
            &state,
            "getSession",
            None,
            "invalid_request",
            Some(&principal),
        )
        .await;
        return ctx.error_response(ApiError::not_found("session not found"));
    }
    if let Err(resp) = ctx
        .authorize_resource_read(&state, &principal, "getSession", Some(&session_id))
        .await
    {
        return *resp;
    }
    let Some(permit) = state.download_limiter.try_acquire(peer_ip) else {
        return ctx.error_response(ApiError::download_capacity_exhausted());
    };
    let backend = Arc::clone(&state.backend);
    let (permit, manifest) = match run_with_pinned_permit(&state.task_tracker, permit, async move {
        backend.open_session_manifest(&session_id).await
    })
    .await
    {
        Ok(pair) => pair,
        Err(err) => return ctx.error_response(err),
    };
    let etag = manifest.etag();
    let len = manifest.bytes.len();
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, len.to_string())
        .header(header::ETAG, etag.as_str())
        .header(HEADER_MANIFEST_SHA256, manifest.sha256.as_str())
        .header(header::CACHE_CONTROL, "no-store");
    builder = ctx.apply_common_headers(builder, &[]);
    let body = if ctx.is_head {
        drop(permit);
        Body::empty()
    } else {
        stream_download_body_with_options(
            DownloadSource::Memory(manifest.bytes),
            0,
            len as u64,
            state.config.download_chunk_bytes,
            permit,
            None,
            DownloadStreamOptions {
                shutdown_rx: Some(state.subscribe_shutdown()),
                task_guard: Some(state.task_tracker.track()),
                stall_timeout: state.config.download_stall_timeout,
                min_bytes_per_sec: state.config.download_min_bytes_per_sec,
                ..DownloadStreamOptions::default()
            },
        )
    };
    builder.body(body).unwrap_or_else(|_| {
        ctx.error_response(ApiError::internal(
            "response_build_failed",
            "failed to build manifest response",
        ))
    })
}

/// `GET /api/v1/sessions/{session_id}/unsuccessful-outcome` (`getRetainedUnsuccessfulSessionOutcome`)
pub async fn get_unsuccessful_outcome(
    State(state): State<Arc<GatewayState>>,
    path_res: Result<Path<String>, PathRejection>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, _) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let principal = match ctx
        .authenticate_for_operation(
            &state,
            &parts.headers,
            "getRetainedUnsuccessfulSessionOutcome",
        )
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let Ok(Path(session_id)) = path_res else {
        ctx.audit(
            &state,
            "getRetainedUnsuccessfulSessionOutcome",
            None,
            "invalid_request",
            Some(&principal),
        )
        .await;
        return ctx.error_response(ApiError::not_found("session not found"));
    };
    if !is_valid_uuid_v7(&session_id) {
        ctx.audit(
            &state,
            "getRetainedUnsuccessfulSessionOutcome",
            None,
            "invalid_request",
            Some(&principal),
        )
        .await;
        return ctx.error_response(ApiError::not_found("session not found"));
    }
    if let Err(resp) = ctx
        .authorize_resource_read(
            &state,
            &principal,
            "getRetainedUnsuccessfulSessionOutcome",
            Some(&session_id),
        )
        .await
    {
        return *resp;
    }
    match state
        .backend
        .retained_unsuccessful_outcome_json(&session_id)
        .await
    {
        Ok(Some(payload)) => ctx.json_bytes_response(StatusCode::OK, payload, &[]),
        Ok(None) => ctx.error_response(ApiError::not_found(
            "no retained unsuccessful terminal outcome for this session",
        )),
        Err(err) => ctx.error_response(err),
    }
}

/// `GET` / `HEAD /api/v1/sessions/{session_id}/artifacts/{artifact_id}`
/// (`getSessionArtifact` / `headSessionArtifact`)
pub async fn session_artifact(
    State(state): State<Arc<GatewayState>>,
    path_res: Result<Path<(String, String)>, PathRejection>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, _) = req.into_parts();
    let peer_ip = parts.extensions.get::<PeerIp>().map(|p| p.0);
    let method = parts.method;
    let headers = parts.headers;
    let head = method == Method::HEAD;
    let op_id = if head {
        "headSessionArtifact"
    } else {
        "getSessionArtifact"
    };
    let mut ctx = RequestCtx::new_with_state(&method, &headers, &state);
    let principal = match ctx
        .authenticate_for_operation(&state, &headers, op_id)
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let Ok(Path((session_id, artifact_id))) = path_res else {
        ctx.audit(&state, op_id, None, "invalid_request", Some(&principal))
            .await;
        return ctx.error_response(ApiError::not_found("artifact not found"));
    };
    if !is_valid_uuid_v7(&session_id) || !is_valid_sha256(&artifact_id) {
        ctx.audit(&state, op_id, None, "invalid_request", Some(&principal))
            .await;
        return ctx.error_response(ApiError::not_found("artifact not found"));
    }
    if let Err(resp) = ctx
        .authorize_resource_read(&state, &principal, op_id, Some(&session_id))
        .await
    {
        return *resp;
    }

    // Per-session delete gate (checked BEFORE `artifact_io_busy_state` so an in-flight idle
    // deletion of `session_id` returns `409 session_deleting`, NEVER fake `423 capture_busy ("finalizing")`).
    let session_lease = match state.artifact_delete_gate.try_acquire_download(&session_id) {
        Ok(lease) => lease,
        Err(err) => return ctx.error_response(err),
    };

    // API-09: Subscribe to capture-active signal BEFORE Admission Gate 1 so a concurrent
    // `start_capture` transitioning during artifact open cannot slip past the watch channel.
    let capture_active_rx = state.backend.subscribe_capture_active();

    // Admission Gate 1: capture busy -> 423.
    match state.backend.artifact_io_busy_state().await {
        Ok(Some(busy_state)) => {
            drop(session_lease);
            return ctx.error_response(ApiError::capture_busy(&busy_state, 1));
        }
        Ok(None) => {}
        Err(err) => {
            drop(session_lease);
            return ctx.error_response(err);
        }
    }

    // Bounded concurrent download limiter with per-IP cap + loopback reservation (`API-01`).
    let Some(permit) = state.download_limiter.try_acquire(peer_ip) else {
        drop(session_lease);
        return ctx.error_response(ApiError::download_capacity_exhausted());
    };

    // Admission Gate 2: open verified artifact while pinning `(permit, session_lease)` across disconnect.
    let backend = Arc::clone(&state.backend);
    let ((permit, session_lease), representation) =
        match run_with_pinned_permit(&state.task_tracker, (permit, session_lease), async move {
            backend
                .open_session_artifact(&session_id, &artifact_id)
                .await
        })
        .await
        {
            Ok(pair) => pair,
            Err(err) => return ctx.error_response(err),
        };

    // API-09: Re-check capture-active before committing HTTP 200/206 response headers.
    if capture_active_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        let busy_state = state
            .backend
            .artifact_io_busy_state()
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| "recording".to_owned());
        drop(representation);
        drop(session_lease);
        drop(permit);
        return ctx.error_response(ApiError::capture_busy(&busy_state, 1));
    }

    let (range_header, range_is_single) = match single_header(&headers, header::RANGE) {
        HeaderExtract::Missing => (None, true),
        HeaderExtract::Single(v) => (Some(v), true),
        HeaderExtract::Multiple => (None, false),
    };
    let (if_range_header, if_range_is_single) = match single_header(&headers, header::IF_RANGE) {
        HeaderExtract::Missing => (None, true),
        HeaderExtract::Single(v) => (Some(v), true),
        HeaderExtract::Multiple => (None, false),
    };

    let resolved = match resolve_range_selection(
        range_header,
        range_is_single,
        if_range_header,
        if_range_is_single,
        &representation,
        head,
    ) {
        Ok(r) => r,
        Err(err) => return ctx.error_response(err),
    };

    let status = StatusCode::from_u16(resolved.status).unwrap_or(StatusCode::OK);
    let content_range = resolved
        .content_range
        .map(|r| r.content_range_header(representation.size));
    let range_reaches_file_eof =
        resolved.offset.saturating_add(resolved.length) >= representation.size;
    let crate::downloads::OpenRepresentation {
        content_type,
        etag,
        content_disposition,
        source,
        lease_guard,
        ..
    } = representation;
    let body = if head {
        drop(source);
        drop(lease_guard);
        drop(session_lease);
        drop(permit);
        Body::empty()
    } else {
        stream_download_body_with_options(
            source,
            resolved.offset,
            resolved.length,
            state.config.download_chunk_bytes,
            permit,
            Some(session_lease),
            DownloadStreamOptions {
                lease_guard,
                range_reaches_file_eof,
                shutdown_rx: Some(state.subscribe_shutdown()),
                capture_active_rx,
                task_guard: Some(state.task_tracker.track()),
                stall_timeout: state.config.download_stall_timeout,
                min_bytes_per_sec: state.config.download_min_bytes_per_sec,
            },
        )
    };

    build_download_response(
        &ctx,
        DownloadResponseMeta {
            status,
            content_type: &content_type,
            etag: &etag,
            content_length: resolved.length,
            content_range,
            content_disposition: content_disposition.as_deref(),
        },
        body,
    )
}

/// `POST /api/v1/sessions/delete` (`deleteSessions`)
pub async fn delete_sessions(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let (principal, key) = match ctx
        .authorize_resource_command_headers(&state, &parts.headers, "deleteSessions")
        .await
    {
        Ok(v) => v,
        Err(resp) => return *resp,
    };
    let (json, canonical) = match read_strict_json_object_with_timeout(
        &parts.headers,
        body,
        state.config.request_body_timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            ctx.audit(&state, "deleteSessions", None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };
    let target_sids = match validate_delete_sessions_body(&json) {
        Ok(ids) => ids,
        Err(err) => {
            ctx.audit(&state, "deleteSessions", None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };

    // Enforce per-session authorization when `deleteSessions` is resource-scoped on `Principal`.
    if !principal.permits("deleteSessions", None) {
        for sid in &target_sids {
            if !principal.permits("deleteSessions", Some(sid.as_str())) {
                ctx.audit(
                    &state,
                    "deleteSessions",
                    Some(sid.as_str()),
                    "forbidden",
                    Some(&principal),
                )
                .await;
                return ctx.error_response(ApiError::forbidden(
                    "forbidden",
                    "principal is not authorized for this operation or resource",
                ));
            }
        }
    }
    if !ctx
        .audit(&state, "deleteSessions", None, "allowed", Some(&principal))
        .await
    {
        return ctx.error_response(ApiError::audit_unavailable());
    }

    let cache_completed_in_gate = !state.backend.owns_completed_idempotency();
    // 1. Check gateway-level idempotency replay / in-flight duplicate coalescing BEFORE
    // checking `open_downloads` so retries never falsely fail with `409 open_downloads`.
    match state.artifact_delete_gate.lookup_replay_or_inflight(
        principal.principal_id(),
        &key,
        &canonical,
        cache_completed_in_gate,
    ) {
        Ok(DeleteReplayLookup::Replay(outcome)) => {
            return render_delete_outcome(&ctx, outcome);
        }
        Ok(DeleteReplayLookup::Coalesce(rx)) => {
            return render_coalesced_delete(&ctx, rx, true).await;
        }
        Ok(DeleteReplayLookup::Miss) => {}
        Err(err) => return ctx.error_response(err),
    }

    let cmd = IdempotentCommand {
        principal_id: principal.principal_id().to_owned(),
        idempotency_key: key.clone(),
        body: json,
        canonical_body: canonical.clone(),
    };

    // 2. Also consult optional backend idempotency store (e.g. persisted across daemon restarts)
    // before enforcing per-session `open_downloads`.
    match state.backend.check_delete_sessions_idempotency(&cmd).await {
        Ok(Some(outcome)) => return render_delete_outcome(&ctx, outcome),
        Ok(None) => {}
        Err(err) => return ctx.error_response(err),
    }

    // 3. Acquire per-session delete gate (only open downloads on `target_sids` block deletion!).
    let (exec_guard, rx) = match state.artifact_delete_gate.try_begin_delete(
        principal.principal_id(),
        &key,
        canonical,
        &target_sids,
        cache_completed_in_gate,
    ) {
        Ok(DeleteBeginResult::Replay(outcome)) => {
            return render_delete_outcome(&ctx, outcome);
        }
        Ok(DeleteBeginResult::Coalesce(rx)) => {
            return render_coalesced_delete(&ctx, rx, true).await;
        }
        Ok(DeleteBeginResult::Execute(guard, rx)) => (guard, rx),
        Err(err) => return ctx.error_response(err),
    };

    // Execute deletion + guard inside a tracked detached task so a disconnecting HTTP client cannot
    // drop `deleting_sessions` protection while files are unlinked, and graceful shutdown drains it (`API-03`).
    let backend = Arc::clone(&state.backend);
    let task_guard = state.task_tracker.track();
    tokio::spawn(async move {
        let _task_guard = task_guard;
        let res = backend.delete_sessions(cmd).await;
        exec_guard.finish(&res);
    });
    render_coalesced_delete(&ctx, rx, false).await
}

async fn render_coalesced_delete(
    ctx: &RequestCtx,
    mut rx: tokio::sync::watch::Receiver<Option<ApiResult<CommandOutcome>>>,
    mark_replayed: bool,
) -> Response<Body> {
    loop {
        if let Some(res) = rx.borrow_and_update().clone() {
            return match res {
                Ok(mut outcome) => {
                    if mark_replayed {
                        outcome.replayed = true;
                    }
                    render_delete_outcome(ctx, outcome)
                }
                Err(err) => ctx.error_response(err),
            };
        }
        if rx.changed().await.is_err() {
            return ctx.error_response(
                ApiError::service_unavailable(
                    "delete_interrupted",
                    "in-flight session deletion was interrupted; retry",
                )
                .with_header("Retry-After", "1"),
            );
        }
    }
}

fn render_delete_outcome(ctx: &RequestCtx, outcome: CommandOutcome) -> Response<Body> {
    let headers = if outcome.replayed {
        vec![("Idempotency-Replayed", "true")]
    } else {
        Vec::new()
    };
    let status = StatusCode::from_u16(outcome.status_code).unwrap_or(StatusCode::OK);
    match outcome.body {
        Some(ref val) => ctx.json_response(status, val, &headers),
        None => ctx.empty_response(status, &headers),
    }
}

fn validate_delete_sessions_body(body: &Value) -> Result<Vec<String>, ApiError> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request(
            "delete request must be a JSON object",
        ));
    };
    if obj.len() != 2
        || obj.get("schema").and_then(Value::as_str) != Some("miro-ego.session-delete-request.v1")
    {
        return Err(ApiError::bad_request(
            "delete request must have schema=miro-ego.session-delete-request.v1 and sessions",
        ));
    }
    let Some(items) = obj.get("sessions").and_then(Value::as_array) else {
        return Err(ApiError::bad_request("sessions must be a non-empty array"));
    };
    if items.is_empty() || items.len() > 200 {
        return Err(ApiError::bad_request(
            "sessions array must contain 1..=200 entries",
        ));
    }
    let mut seen = HashSet::with_capacity(items.len());
    let mut ordered_ids = Vec::with_capacity(items.len());
    for item in items {
        let Some(entry) = item.as_object() else {
            return Err(ApiError::bad_request(
                "each session deletion item must be an object",
            ));
        };
        if entry.len() != 2 {
            return Err(ApiError::bad_request(
                "each session item must contain only session_id and manifest_sha256",
            ));
        }
        let Some(sid) = entry.get("session_id").and_then(Value::as_str) else {
            return Err(ApiError::bad_request("missing session_id"));
        };
        let Some(digest) = entry.get("manifest_sha256").and_then(Value::as_str) else {
            return Err(ApiError::bad_request("missing manifest_sha256"));
        };
        if !is_valid_uuid_v7(sid) || !is_valid_sha256(digest) || !seen.insert(sid.to_owned()) {
            return Err(ApiError::bad_request(
                "duplicate or invalid session_id / manifest_sha256",
            ));
        }
        ordered_ids.push(sid.to_owned());
    }
    Ok(ordered_ids)
}
