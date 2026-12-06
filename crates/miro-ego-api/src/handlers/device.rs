//! Device identity, voice volume, clock calibration/sync, firmware control, and static web assets.

use crate::backend::IdempotentCommand;
use crate::error::ApiError;
use crate::handlers::{
    is_lower_hex_exact, parse_strict_query, run_with_pinned_permit, truncate_untrusted_field,
};
use crate::middleware::{GatewayState, PeerIp, RequestCtx, read_strict_json_object_with_timeout};
use axum::body::Body;
use axum::extract::State;
use axum::http::header;
use axum::http::{HeaderMap, Method, Request, Response, StatusCode};
use miro_ego_core::config::{ImuSidecarMode, RECORDING_FORMAT_SET_SCHEMA, VideoLayout};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

pub const WEB_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; base-uri 'none'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; img-src 'self' blob: data:; media-src 'self' blob:; object-src 'none'; script-src 'self'; worker-src 'self' blob:; style-src 'self'";

const CLOCK_MIN_MS: u64 = 1_704_067_200_000;
const CLOCK_MAX_MS: u64 = 4_102_444_799_999;

/// RFC 9110 §13.1.2 `If-None-Match` weak comparison against a quoted strong `ETag`.
fn if_none_match_matches(headers: &HeaderMap, asset_etag: &str) -> bool {
    let target = asset_etag.trim();
    for raw in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for candidate in text.split(',') {
            let token = candidate.trim();
            if token == "*" {
                return true;
            }
            let normalized = token.strip_prefix("W/").unwrap_or(token).trim();
            if normalized == target {
                return true;
            }
        }
    }
    false
}

/// RFC 9110 §12.5.3 `Accept-Encoding` negotiation for `gzip` (respecting `q=0` rejections).
fn accepts_gzip_encoding(headers: &HeaderMap) -> bool {
    for raw in headers.get_all(header::ACCEPT_ENCODING) {
        let Ok(text) = raw.to_str() else {
            continue;
        };
        for item in text.split(',') {
            let mut parts = item.split(';');
            let coding = parts.next().unwrap_or("").trim();
            if !(coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip")) {
                continue;
            }
            let mut rejected = false;
            for param in parts {
                if let Some((k, v)) = param.split_once('=')
                    && k.trim().eq_ignore_ascii_case("q")
                {
                    let qval = v.trim().parse::<f32>().unwrap_or(0.0);
                    if qval <= 0.0 {
                        rejected = true;
                    }
                }
            }
            if !rejected {
                return true;
            }
        }
    }
    false
}

/// Serve an immutable embedded web console asset (`/` -> `index.html`, `/<asset>`).
/// Supports RFC 9110 `If-None-Match` (`304 Not Modified`), `Cache-Control: no-cache`,
/// and pre-compressed `Accept-Encoding: gzip` negotiation with `Vary: Accept-Encoding`.
pub async fn serve_web_asset(
    state: Arc<GatewayState>,
    method: Method,
    headers: HeaderMap,
    asset_name: &str,
) -> Response<Body> {
    let ctx = RequestCtx::new_with_state(&method, &headers, &state);
    let Some(asset) = state.backend.get_web_asset(asset_name) else {
        return ctx.error_response(ApiError::not_found("resource not found"));
    };
    let use_gzip =
        accepts_gzip_encoding(&headers) && asset.gzip_bytes.is_some() && asset.gzip_etag.is_some();
    let selected_etag = if use_gzip {
        asset.gzip_etag.as_deref().unwrap_or(asset.etag.as_str())
    } else {
        asset.etag.as_str()
    };
    if if_none_match_matches(&headers, selected_etag) {
        let mut builder = Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, selected_etag)
            .header(header::VARY, "Accept-Encoding")
            .header(header::CACHE_CONTROL, "no-cache")
            .header("Content-Security-Policy", WEB_CONTENT_SECURITY_POLICY)
            .header("Cross-Origin-Resource-Policy", "same-origin")
            .header("Referrer-Policy", "no-referrer")
            .header("X-Content-Type-Options", "nosniff")
            .header("X-Frame-Options", "DENY");
        if use_gzip {
            builder = builder.header(header::CONTENT_ENCODING, "gzip");
        }
        builder = ctx.apply_common_headers(builder, &[]);
        return builder.body(Body::empty()).unwrap_or_else(|_| {
            ctx.error_response(ApiError::internal(
                "response_build_failed",
                "failed to build web asset 304 response",
            ))
        });
    }
    let payload = if use_gzip {
        asset.gzip_bytes.unwrap_or(asset.bytes)
    } else {
        asset.bytes
    };
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, asset.content_type.as_str())
        .header(header::CONTENT_LENGTH, payload.len().to_string())
        .header(header::ETAG, selected_etag)
        .header(header::VARY, "Accept-Encoding")
        .header(header::CACHE_CONTROL, "no-cache")
        .header("Content-Security-Policy", WEB_CONTENT_SECURITY_POLICY)
        .header("Cross-Origin-Resource-Policy", "same-origin")
        .header("Referrer-Policy", "no-referrer")
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Frame-Options", "DENY");
    if use_gzip {
        builder = builder.header(header::CONTENT_ENCODING, "gzip");
    }
    builder = ctx.apply_common_headers(builder, &[]);
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        Body::from(payload)
    };
    builder.body(body).unwrap_or_else(|_| {
        ctx.error_response(ApiError::internal(
            "response_build_failed",
            "failed to build web asset response",
        ))
    })
}

/// `GET /api/v1/device` (`getDevice`)
pub async fn get_device(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, _) = req.into_parts();
    let is_loopback = parts
        .extensions
        .get::<PeerIp>()
        .is_none_or(|peer| peer.is_loopback());
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    if let Err(resp) = ctx
        .authorize_read(&state, &parts.headers, "getDevice", None)
        .await
    {
        return *resp;
    }
    match state
        .backend
        .device_info_json_for_peer(state.security.profile(), is_loopback)
        .await
    {
        Ok(payload) => ctx.json_bytes_response(StatusCode::OK, payload, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `GET /api/v1/voice` (`getVoice`)
pub async fn get_voice(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    headers: HeaderMap,
) -> Response<Body> {
    let mut ctx = RequestCtx::new_with_state(&method, &headers, &state);
    if let Err(resp) = ctx.authorize_read(&state, &headers, "getVoice", None).await {
        return *resp;
    }
    match state.backend.voice_status_json().await {
        Ok(payload) => ctx.json_bytes_response(StatusCode::OK, payload, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `POST /api/v1/voice` (`setVoiceVolume`)
pub async fn set_voice_volume(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let principal = match ctx
        .authorize_write_headers(&state, &parts.headers, "setVoiceVolume")
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let (json, _) = match read_strict_json_object_with_timeout(
        &parts.headers,
        body,
        state.config.request_body_timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            ctx.audit(&state, "setVoiceVolume", None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };
    let volume = match validate_voice_set_body(&json) {
        Ok(v) => v,
        Err(err) => {
            ctx.audit(&state, "setVoiceVolume", None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };
    if let Err(resp) = ctx
        .record_allowed(&state, "setVoiceVolume", None, &principal)
        .await
    {
        return *resp;
    }
    match state.backend.set_voice_volume(volume).await {
        Ok(resp_body) => ctx.json_response(StatusCode::OK, &resp_body, &[]),
        Err(err) => ctx.error_response(err),
    }
}

fn validate_voice_set_body(body: &Value) -> Result<u8, ApiError> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request("voice request must be a JSON object"));
    };
    if obj.len() != 2 || obj.get("schema").and_then(Value::as_str) != Some("miro-ego.voice-set.v1")
    {
        return Err(ApiError::bad_request(
            "voice request must have schema=miro-ego.voice-set.v1 and volume only",
        ));
    }
    let Some(vol) = obj.get("volume").and_then(Value::as_u64) else {
        return Err(ApiError::bad_request(
            "volume must be an integer in 0..=100",
        ));
    };
    if vol > 100 {
        return Err(ApiError::bad_request(
            "volume must be an integer in 0..=100",
        ));
    };
    Ok(vol as u8)
}

/// `GET /api/v1/recording/format` (`getRecordingFormat`)
pub async fn get_recording_format(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    headers: HeaderMap,
) -> Response<Body> {
    let mut ctx = RequestCtx::new_with_state(&method, &headers, &state);
    if let Err(resp) = ctx
        .authorize_read(&state, &headers, "getRecordingFormat", None)
        .await
    {
        return *resp;
    }
    match state.backend.recording_format_json().await {
        Ok(payload) => ctx.json_bytes_response(StatusCode::OK, payload, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `POST /api/v1/recording/format` (`setRecordingFormat`)
pub async fn set_recording_format(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let principal = match ctx
        .authorize_write_headers(&state, &parts.headers, "setRecordingFormat")
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let (json, _) = match read_strict_json_object_with_timeout(
        &parts.headers,
        body,
        state.config.request_body_timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            ctx.audit(
                &state,
                "setRecordingFormat",
                None,
                &err.code,
                Some(&principal),
            )
            .await;
            return ctx.error_response(err);
        }
    };
    let (video_layout, imu_sidecar) = match validate_recording_format_set_body(&json) {
        Ok(parsed) => parsed,
        Err(err) => {
            ctx.audit(
                &state,
                "setRecordingFormat",
                None,
                &err.code,
                Some(&principal),
            )
            .await;
            return ctx.error_response(err);
        }
    };
    if let Err(resp) = ctx
        .record_allowed(&state, "setRecordingFormat", None, &principal)
        .await
    {
        return *resp;
    }
    match state
        .backend
        .set_recording_format(video_layout, imu_sidecar)
        .await
    {
        Ok(resp_body) => ctx.json_response(StatusCode::OK, &resp_body, &[]),
        Err(err) => ctx.error_response(err),
    }
}

fn validate_recording_format_set_body(
    body: &Value,
) -> Result<(VideoLayout, ImuSidecarMode), ApiError> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request(
            "recording format request must be a JSON object",
        ));
    };
    if obj.len() != 3
        || obj.get("schema").and_then(Value::as_str) != Some(RECORDING_FORMAT_SET_SCHEMA)
    {
        return Err(ApiError::bad_request(
            "recording format request must have schema=miro-ego.recording-format-set.v1, video_layout, and imu_sidecar only",
        ));
    }
    let video_layout = match obj.get("video_layout").and_then(Value::as_str) {
        Some("side-by-side") => VideoLayout::SideBySide,
        Some("split-eyes") => VideoLayout::SplitEyes,
        _ => {
            return Err(ApiError::bad_request(
                "video_layout must be 'side-by-side' or 'split-eyes'",
            ));
        }
    };
    let imu_sidecar = match obj.get("imu_sidecar").and_then(Value::as_str) {
        Some("json") => ImuSidecarMode::Json,
        Some("embedded_only") => ImuSidecarMode::EmbeddedOnly,
        _ => {
            return Err(ApiError::bad_request(
                "imu_sidecar must be 'json' or 'embedded_only'",
            ));
        }
    };
    Ok((video_layout, imu_sidecar))
}

/// `GET /api/v1/clock` (`getDeviceClock`)
pub async fn get_device_clock(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    headers: HeaderMap,
) -> Response<Body> {
    let mut ctx = RequestCtx::new_with_state(&method, &headers, &state);
    let principal = match ctx
        .authorize_read(&state, &headers, "getDeviceClock", None)
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let can_sync = principal.permits("syncDeviceClock", None);
    match state
        .backend
        .clock_status_for_principal(principal.principal_id(), can_sync)
        .await
    {
        Ok(body) => ctx.json_response(StatusCode::OK, &body, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `GET /api/v1/clock/check` (`inspectDeviceClock`)
pub async fn inspect_device_clock(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    headers: HeaderMap,
) -> Response<Body> {
    let mut ctx = RequestCtx::new_with_state(&method, &headers, &state);
    let principal = match ctx
        .authorize_read(&state, &headers, "inspectDeviceClock", None)
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let can_sync = principal.permits("syncDeviceClock", None);
    match state
        .backend
        .clock_inspect_for_principal(principal.principal_id(), can_sync)
        .await
    {
        Ok(body) => ctx.json_response(StatusCode::OK, &body, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `POST /api/v1/clock/sync` (`syncDeviceClock`)
pub async fn sync_device_clock(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let principal = match ctx
        .authorize_write_headers(&state, &parts.headers, "syncDeviceClock")
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let (json, _) = match read_strict_json_object_with_timeout(
        &parts.headers,
        body,
        state.config.request_body_timeout,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            ctx.audit(&state, "syncDeviceClock", None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };
    if let Err(err) = validate_clock_sync_body(&json) {
        ctx.audit(&state, "syncDeviceClock", None, &err.code, Some(&principal))
            .await;
        return ctx.error_response(err);
    }
    if let Err(resp) = ctx
        .record_allowed(&state, "syncDeviceClock", None, &principal)
        .await
    {
        return *resp;
    }
    match state
        .backend
        .clock_sync(principal.principal_id(), json)
        .await
    {
        Ok(resp_body) => ctx.json_response(StatusCode::OK, &resp_body, &[]),
        Err(err) => ctx.error_response(err),
    }
}

fn validate_clock_sync_body(body: &Value) -> Result<(), ApiError> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request(
            "clock sync body must be a JSON object",
        ));
    };
    for key in obj.keys() {
        if !matches!(
            key.as_str(),
            "schema" | "challenge" | "unix_time_ms" | "replace"
        ) {
            return Err(ApiError::bad_request(format!(
                "unknown field in clock sync request: {}",
                truncate_untrusted_field(key)
            )));
        }
    }
    if obj.get("schema").and_then(Value::as_str) != Some("miro-ego.clock-sync-request.v1") {
        return Err(ApiError::bad_request(
            "clock sync schema must be miro-ego.clock-sync-request.v1",
        ));
    }
    let Some(challenge) = obj.get("challenge").and_then(Value::as_str) else {
        return Err(ApiError::bad_request("missing challenge string"));
    };
    if !is_lower_hex_exact(challenge, 32) {
        return Err(ApiError::bad_request(
            "challenge must be 32 lowercase hexadecimal characters",
        ));
    }
    let Some(ts) = obj.get("unix_time_ms").and_then(Value::as_u64) else {
        return Err(ApiError::bad_request("unix_time_ms must be an integer"));
    };
    if !(CLOCK_MIN_MS..=CLOCK_MAX_MS).contains(&ts) {
        return Err(ApiError::bad_request(
            "unix_time_ms must lie within [2024, 2100) UTC",
        ));
    }
    if let Some(replace) = obj.get("replace")
        && !replace.is_boolean()
    {
        return Err(ApiError::bad_request("replace must be a boolean"));
    }
    Ok(())
}

/// `GET /api/v1/firmware` (`firmwareStatus`)
pub async fn firmware_status(
    State(state): State<Arc<GatewayState>>,
    method: Method,
    headers: HeaderMap,
) -> Response<Body> {
    let mut ctx = RequestCtx::new_with_state(&method, &headers, &state);
    if let Err(resp) = ctx
        .authorize_read(&state, &headers, "firmwareStatus", None)
        .await
    {
        return *resp;
    }
    let Ok(Ok(permit)) = tokio::time::timeout(
        Duration::from_millis(100),
        Arc::clone(&state.firmware_semaphore).acquire_owned(),
    )
    .await
    else {
        return ctx.error_response(
            ApiError::service_unavailable("firmware_busy", "firmware control channel is busy")
                .with_header("Retry-After", "1"),
        );
    };
    let backend = Arc::clone(&state.backend);
    match run_with_pinned_permit(&state.task_tracker, permit, async move {
        backend.firmware_status().await
    })
    .await
    {
        Ok((_permit, body)) => ctx.json_response(StatusCode::OK, &body, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `GET /api/v1/firmware/check` (`checkFirmware`)
pub async fn firmware_check(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    let (parts, _) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let principal = match ctx
        .authorize_read_headers(&state, &parts.headers, "checkFirmware", None)
        .await
    {
        Ok(p) => p,
        Err(resp) => return *resp,
    };
    let query = match parse_strict_query(&parts.uri) {
        Ok(q) => q,
        Err(err) => {
            ctx.audit(&state, "checkFirmware", None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };
    let mut force = false;
    for (k, v) in query {
        if k != "force" {
            ctx.audit(
                &state,
                "checkFirmware",
                None,
                "invalid_request",
                Some(&principal),
            )
            .await;
            return ctx.error_response(ApiError::bad_request(
                "unexpected query parameter on /firmware/check",
            ));
        }
        match v.as_str() {
            "true" => force = true,
            "false" => force = false,
            _ => {
                ctx.audit(
                    &state,
                    "checkFirmware",
                    None,
                    "invalid_request",
                    Some(&principal),
                )
                .await;
                return ctx.error_response(ApiError::bad_request(
                    "force query parameter must be true or false",
                ));
            }
        }
    }
    if let Err(resp) = ctx
        .record_allowed(&state, "checkFirmware", None, &principal)
        .await
    {
        return *resp;
    }
    // API-05: Isolate `/api/v1/firmware/check` onto its own semaphore so slow remote manifest
    // checks by read-only `firmwareStatus` principals can never starve `firmwareStatus`,
    // `firmwareUpdate`, or `rollbackFirmware` slots.
    let Ok(Ok(permit)) = tokio::time::timeout(
        Duration::from_millis(100),
        Arc::clone(&state.firmware_check_semaphore).acquire_owned(),
    )
    .await
    else {
        return ctx.error_response(
            ApiError::service_unavailable("firmware_busy", "firmware check channel is busy")
                .with_header("Retry-After", "1"),
        );
    };
    let backend = Arc::clone(&state.backend);
    match run_with_pinned_permit(&state.task_tracker, permit, async move {
        backend.firmware_check(force).await
    })
    .await
    {
        Ok((_permit, body)) => ctx.json_response(StatusCode::OK, &body, &[]),
        Err(err) => ctx.error_response(err),
    }
}

/// `POST /api/v1/firmware/update` (`firmwareUpdate`)
pub async fn firmware_update(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    firmware_mutation(state, req, false).await
}

/// `POST /api/v1/firmware/rollback` (`rollbackFirmware`)
pub async fn firmware_rollback(
    State(state): State<Arc<GatewayState>>,
    req: Request<Body>,
) -> Response<Body> {
    firmware_mutation(state, req, true).await
}

async fn firmware_mutation(
    state: Arc<GatewayState>,
    req: Request<Body>,
    rollback: bool,
) -> Response<Body> {
    let op_id = if rollback {
        "rollbackFirmware"
    } else {
        "firmwareUpdate"
    };
    let (parts, body) = req.into_parts();
    let mut ctx = RequestCtx::new_with_state(&parts.method, &parts.headers, &state);
    let (principal, key) = match ctx
        .authorize_command_headers(&state, &parts.headers, op_id)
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
            ctx.audit(&state, op_id, None, &err.code, Some(&principal))
                .await;
            return ctx.error_response(err);
        }
    };
    if let Err(err) = validate_firmware_commit_body(&json) {
        ctx.audit(&state, op_id, None, &err.code, Some(&principal))
            .await;
        return ctx.error_response(err);
    }
    if let Err(resp) = ctx.record_allowed(&state, op_id, None, &principal).await {
        return *resp;
    }
    let principal_id = principal.principal_id().to_owned();
    let cmd = IdempotentCommand {
        principal_id: principal_id.clone(),
        idempotency_key: key.clone(),
        body: json,
        canonical_body: canonical.clone(),
    };
    let state_exec = Arc::clone(&state);
    let owns_completed = state.backend.owns_completed_idempotency();
    let run_mutation = move || async move {
        let Ok(Ok(_permit)) = tokio::time::timeout(
            Duration::from_millis(100),
            Arc::clone(&state_exec.firmware_semaphore).acquire_owned(),
        )
        .await
        else {
            return Err(ApiError::service_unavailable(
                "firmware_busy",
                "firmware control channel is busy",
            )
            .with_header("Retry-After", "1"));
        };
        if rollback {
            state_exec.backend.firmware_rollback(cmd).await
        } else {
            state_exec.backend.firmware_update(cmd).await
        }
    };
    let res = if owns_completed {
        state
            .idempotency_coalescer
            .execute_inflight_only(&principal_id, op_id, op_id, &key, &canonical, run_mutation)
            .await
    } else {
        state
            .idempotency_coalescer
            .execute(&principal_id, op_id, op_id, &key, &canonical, run_mutation)
            .await
    };
    match res {
        Ok(outcome) => {
            let headers = if outcome.replayed {
                vec![("Idempotency-Replayed", "true")]
            } else {
                Vec::new()
            };
            let status = StatusCode::from_u16(outcome.status_code).unwrap_or(StatusCode::ACCEPTED);
            match outcome.body {
                Some(ref val) => ctx.json_response(status, val, &headers),
                None => ctx.empty_response(status, &headers),
            }
        }
        Err(err) => ctx.error_response(err),
    }
}

fn validate_firmware_commit_body(body: &Value) -> Result<(), ApiError> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request(
            "firmware commit body must be a JSON object",
        ));
    };
    if obj.len() != 1 {
        return Err(ApiError::bad_request(
            "firmware commit request must contain only commit",
        ));
    }
    let Some(commit) = obj.get("commit").and_then(Value::as_str) else {
        return Err(ApiError::bad_request("missing commit string"));
    };
    if !is_lower_hex_exact(commit, 40) {
        return Err(ApiError::bad_request(
            "commit must be a 40-character lowercase SHA-1 hex string",
        ));
    }
    Ok(())
}
