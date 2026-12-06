//! Deployment security profiles (`lab` / `customer`), constant-time token verification,
//! per-operation authorization, Host anti-DNS-rebinding validation, and audit events.

use crate::error::{ApiError, ApiResult};
use miro_ego_core::ids::{CUSTOMER_BEARER_TOKEN_MAX_LENGTH, is_valid_bearer_token};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;

pub const AUDIT_EVENT_SCHEMA: &str = "miro-ego.api-audit-event.v1";

/// Exact list of all 41 Miro-Ego v1 OpenAPI `operationId`s.
pub const ALL_V1_OPERATION_IDS: [&str; 41] = [
    "getDevice",
    "getDeviceClock",
    "inspectDeviceClock",
    "syncDeviceClock",
    "firmwareStatus",
    "checkFirmware",
    "firmwareUpdate",
    "rollbackFirmware",
    "getCaptureReadiness",
    "getCaptureStatus",
    "getVoice",
    "setVoiceVolume",
    "getRecordingFormat",
    "setRecordingFormat",
    "getCaptureTimer",
    "setCaptureTimer",
    "startCapture",
    "pauseCapture",
    "resumeCapture",
    "stopCapture",
    "streamCaptureEvents",
    "getCurrentSafeSwapReceipt",
    "getPreview",
    "getPreviewH264",
    "getCameraFocus",
    "setCameraFocus",
    "getNetworkStatus",
    "scanNetworks",
    "streamNetworkEvents",
    "createNetworkCredentialReference",
    "applyNetworkDesiredState",
    "retryNetworkTransaction",
    "forgetNetworkClientProfile",
    "listSessions",
    "getSession",
    "getRetainedUnsuccessfulSessionOutcome",
    "getSessionArtifact",
    "headSessionArtifact",
    "deleteSessions",
    "listLogs",
    "getLogFile",
];

/// All 16 mutation operations subject to Origin and CSRF protection.
pub const MUTATION_OPERATION_IDS: [&str; 16] = [
    "startCapture",
    "pauseCapture",
    "resumeCapture",
    "stopCapture",
    "deleteSessions",
    "applyNetworkDesiredState",
    "retryNetworkTransaction",
    "forgetNetworkClientProfile",
    "createNetworkCredentialReference",
    "firmwareUpdate",
    "rollbackFirmware",
    "setVoiceVolume",
    "setRecordingFormat",
    "setCaptureTimer",
    "setCameraFocus",
    "syncDeviceClock",
];

/// Subset of 11 mutation operations requiring an `Idempotency-Key` header.
pub const IDEMPOTENCY_OPERATION_IDS: [&str; 11] = [
    "startCapture",
    "pauseCapture",
    "resumeCapture",
    "stopCapture",
    "deleteSessions",
    "applyNetworkDesiredState",
    "retryNetworkTransaction",
    "forgetNetworkClientProfile",
    "firmwareUpdate",
    "rollbackFirmware",
    "setCameraFocus",
];

const DEFAULT_ALLOWED_HOSTS: [&str; 3] = ["127.0.0.1", "localhost", "::1"];
const WILDCARD_LISTEN_HOSTS: [&str; 4] = ["", "0.0.0.0", "::", "[::]"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SecurityProfile {
    Lab,
    Customer,
}

impl SecurityProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lab => "lab",
            Self::Customer => "customer",
        }
    }
}

/// Authenticated caller and its per-operation resource permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    principal_id: String,
    permissions: HashMap<String, Option<HashSet<String>>>,
    exact_operation_ids_only: bool,
}

impl Principal {
    pub fn new(
        principal_id: impl Into<String>,
        permissions: HashMap<String, Option<HashSet<String>>>,
    ) -> ApiResult<Self> {
        let principal_id = principal_id.into();
        if principal_id.is_empty() || principal_id.len() > 128 {
            return Err(ApiError::bad_request(
                "principal_id must be 1..=128 characters",
            ));
        }
        Ok(Self {
            principal_id,
            permissions,
            exact_operation_ids_only: false,
        })
    }

    pub fn all_v1_operations(principal_id: impl Into<String>) -> ApiResult<Self> {
        let permissions = ALL_V1_OPERATION_IDS
            .iter()
            .map(|op| ((*op).to_owned(), None))
            .collect();
        Self::new(principal_id, permissions)
    }

    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    pub fn permissions(&self) -> &HashMap<String, Option<HashSet<String>>> {
        &self.permissions
    }

    /// Check whether this principal holds operation-level permission (including OpenAPI
    /// Customer firmware permission aliases: `firmwareStatus` -> `checkFirmware` and
    /// `firmwareUpdate` -> `rollbackFirmware`, while keeping `Lab` `allowed_operation_ids` exact).
    pub fn has_operation_permission(&self, operation_id: &str) -> bool {
        if self.permissions.contains_key(operation_id) {
            return true;
        }
        if !self.exact_operation_ids_only
            && let Some(alias) = customer_permission_alias(operation_id)
        {
            return self.permissions.contains_key(alias);
        }
        false
    }

    pub fn permits(&self, operation_id: &str, resource_id: Option<&str>) -> bool {
        if self.permits_exact(operation_id, resource_id) {
            return true;
        }
        if !self.exact_operation_ids_only
            && let Some(alias) = customer_permission_alias(operation_id)
        {
            return self.permits_exact(alias, resource_id);
        }
        false
    }

    fn permits_exact(&self, operation_id: &str, resource_id: Option<&str>) -> bool {
        let Some(allowed_resources) = self.permissions.get(operation_id) else {
            return false;
        };
        match allowed_resources {
            None => true,
            Some(resources) => resource_id.is_some_and(|id| resources.contains(id)),
        }
    }
}

fn customer_permission_alias(operation_id: &str) -> Option<&'static str> {
    match operation_id {
        "checkFirmware" => Some("firmwareStatus"),
        "rollbackFirmware" => Some("firmwareUpdate"),
        _ => None,
    }
}

/// Secret-free per-request authorization audit record (`miro-ego.api-audit-event.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub schema: String,
    pub recorded_at: String,
    pub request_id: String,
    pub principal_id: Option<String>,
    pub operation_id: String,
    pub resource_id: Option<String>,
    pub outcome: String,
}

impl AuditEvent {
    pub fn new(
        request_id: impl Into<String>,
        principal_id: Option<String>,
        operation_id: impl Into<String>,
        resource_id: Option<String>,
        outcome: impl Into<String>,
    ) -> Self {
        Self {
            schema: AUDIT_EVENT_SCHEMA.to_owned(),
            recorded_at: rfc3339_now_utc(),
            request_id: request_id.into(),
            principal_id,
            operation_id: operation_id.into(),
            resource_id,
            outcome: outcome.into(),
        }
    }
}

/// Immutable startup security policy (`lab` or `customer`).
///
/// Retains only constant-time `[u8; 32]` SHA-256 digests of bearer and CSRF secrets so
/// `Debug` formatting or memory inspection never exposes raw plaintext credentials.
#[derive(Clone)]
pub struct SecurityPolicy {
    profile: SecurityProfile,
    tokens: Vec<([u8; 32], Principal)>,
    allowed_origins: HashSet<String>,
    csrf_token_digest: Option<[u8; 32]>,
    lab_principal: Option<Principal>,
}

impl std::fmt::Debug for SecurityPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecurityPolicy")
            .field("profile", &self.profile)
            .field("token_count", &self.tokens.len())
            .field("allowed_origins", &self.allowed_origins)
            .field("has_csrf_token", &self.csrf_token_digest.is_some())
            .field(
                "lab_principal_id",
                &self.lab_principal.as_ref().map(Principal::principal_id),
            )
            .finish()
    }
}

impl SecurityPolicy {
    pub fn customer(
        tokens: HashMap<String, Principal>,
        allowed_origins: HashSet<String>,
        csrf_token: Option<String>,
    ) -> ApiResult<Self> {
        if tokens.is_empty() {
            return Err(ApiError::bad_request(
                "customer security profile requires at least one bearer token",
            ));
        }
        for token in tokens.keys() {
            if !is_valid_bearer_token(token) {
                return Err(ApiError::bad_request(
                    "invalid customer bearer token format (must be 8..=512 visible ASCII chars)",
                ));
            }
        }
        if let Some(ref csrf) = csrf_token
            && !valid_token_characters(csrf)
        {
            return Err(ApiError::bad_request("invalid csrf_token format"));
        }
        validate_origins(&allowed_origins)?;
        let csrf_token_digest = csrf_token
            .as_deref()
            .map(|c| sha256_digest_bytes(c.as_bytes()));
        let token_entries = tokens
            .into_iter()
            .map(|(tok, principal)| {
                let digest = sha256_digest_bytes(tok.as_bytes());
                (digest, principal)
            })
            .collect();
        Ok(Self {
            profile: SecurityProfile::Customer,
            tokens: token_entries,
            allowed_origins,
            csrf_token_digest,
            lab_principal: None,
        })
    }

    pub fn lab(
        allowed_operations: HashSet<String>,
        allowed_origins: HashSet<String>,
        csrf_token: Option<String>,
    ) -> ApiResult<Self> {
        if let Some(ref csrf) = csrf_token
            && !valid_token_characters(csrf)
        {
            return Err(ApiError::bad_request("invalid csrf_token format"));
        }
        validate_origins(&allowed_origins)?;
        let permissions = allowed_operations
            .into_iter()
            .map(|op| (op, None))
            .collect();
        let mut principal = Principal::new("isolated-lab-device", permissions)?;
        principal.exact_operation_ids_only = true;
        let csrf_token_digest = csrf_token
            .as_deref()
            .map(|c| sha256_digest_bytes(c.as_bytes()));
        Ok(Self {
            profile: SecurityProfile::Lab,
            tokens: Vec::new(),
            allowed_origins,
            csrf_token_digest,
            lab_principal: Some(principal),
        })
    }

    /// Convenience constructor for a lab deployment permitting all 37 v1 operations.
    pub fn lab_default() -> Self {
        let permissions = ALL_V1_OPERATION_IDS
            .iter()
            .map(|op| ((*op).to_owned(), None))
            .collect();
        Self {
            profile: SecurityProfile::Lab,
            tokens: Vec::new(),
            allowed_origins: HashSet::new(),
            csrf_token_digest: None,
            lab_principal: Some(Principal {
                principal_id: "isolated-lab-device".to_owned(),
                permissions,
                exact_operation_ids_only: true,
            }),
        }
    }

    pub fn profile(&self) -> SecurityProfile {
        self.profile
    }

    pub fn allowed_origins(&self) -> &HashSet<String> {
        &self.allowed_origins
    }

    pub fn has_csrf_token(&self) -> bool {
        self.csrf_token_digest.is_some()
    }

    /// Authenticate a request using length-hiding constant-time SHA-256 digest comparison.
    pub fn authenticate(&self, authorization: Option<&str>) -> Option<&Principal> {
        self.authenticate_with_token(authorization).map(|(p, _)| p)
    }

    /// Authenticate a request and also return the matched Customer bearer SHA-256 digest
    /// (if in `customer` profile) without retaining or copying plaintext tokens.
    pub fn authenticate_with_token(
        &self,
        authorization: Option<&str>,
    ) -> Option<(&Principal, Option<[u8; 32]>)> {
        if self.profile == SecurityProfile::Lab {
            return self.lab_principal.as_ref().map(|p| (p, None));
        }
        let header = authorization?;
        let candidate = header.strip_prefix("Bearer ")?;
        if candidate.is_empty() || candidate.len() > CUSTOMER_BEARER_TOKEN_MAX_LENGTH {
            return None;
        }
        let candidate_digest = sha256_digest_bytes(candidate.as_bytes());
        let mut matched: Option<(&Principal, [u8; 32])> = None;
        for (expected_digest, principal) in &self.tokens {
            if bool::from(candidate_digest.ct_eq(expected_digest)) {
                matched = Some((principal, *expected_digest));
            }
        }
        matched.map(|(p, digest)| (p, Some(digest)))
    }

    pub fn verify_csrf(&self, candidate: Option<&str>) -> bool {
        match (&self.csrf_token_digest, candidate) {
            (Some(expected_digest), Some(actual))
                if !actual.is_empty() && actual.len() <= CUSTOMER_BEARER_TOKEN_MAX_LENGTH =>
            {
                let actual_digest = sha256_digest_bytes(actual.as_bytes());
                bool::from(actual_digest.ct_eq(expected_digest))
            }
            _ => false,
        }
    }

    /// Verify `X-CSRF-Token` in constant time against an explicit configured `csrf_token`, or
    /// when `csrf_token` is not configured (`None`), against the caller's authenticated bearer digest.
    pub fn verify_csrf_for_caller(
        &self,
        candidate: Option<&str>,
        authenticated_bearer_digest: Option<&[u8; 32]>,
    ) -> bool {
        let Some(actual) = candidate else {
            return false;
        };
        if actual.is_empty() || actual.len() > CUSTOMER_BEARER_TOKEN_MAX_LENGTH {
            return false;
        }
        let actual_digest = sha256_digest_bytes(actual.as_bytes());
        if let Some(expected_digest) = &self.csrf_token_digest {
            return bool::from(actual_digest.ct_eq(expected_digest));
        }
        authenticated_bearer_digest
            .is_some_and(|bearer_digest| bool::from(actual_digest.ct_eq(bearer_digest)))
    }
}

const MAX_CONSTANT_TIME_COMPARE_BYTES: usize = 4096;

fn sha256_digest_bytes(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

pub fn constant_time_eq(a: &str, b: &str) -> bool {
    constant_time_eq_bytes(a.as_bytes(), b.as_bytes())
}

/// Compare two byte slices without leaking secret length via timing: bounds incoming lengths
/// first, then compares fixed 32-byte `Sha256::digest` outputs via `subtle::ConstantTimeEq`.
pub fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() > MAX_CONSTANT_TIME_COMPARE_BYTES || b.len() > MAX_CONSTANT_TIME_COMPARE_BYTES {
        return false;
    }
    let digest_a = sha256_digest_bytes(a);
    let digest_b = sha256_digest_bytes(b);
    bool::from(digest_a.ct_eq(&digest_b))
}

pub fn valid_token_characters(value: &str) -> bool {
    (1..=CUSTOMER_BEARER_TOKEN_MAX_LENGTH).contains(&value.len())
        && value.bytes().all(|b| (0x21..=0x7E).contains(&b))
}

/// Validate single-occurrence `Idempotency-Key` (`1..=128` visible ASCII excluding spaces and `"`).
pub fn is_valid_idempotency_key(key: &str) -> bool {
    (1..=128).contains(&key.len()) && key.bytes().all(|b| b != b'"' && (0x21..=0x7E).contains(&b))
}

fn validate_origins(origins: &HashSet<String>) -> ApiResult<()> {
    if origins.contains("*") {
        return Err(ApiError::bad_request(
            "wildcard '*' Origin is prohibited by Miro-Ego security policy",
        ));
    }
    Ok(())
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|p| p >= 1)
}

fn parse_ipv6_with_optional_zone(addr: &str) -> Option<Ipv6Addr> {
    let (ip_part, has_zone) = match addr.split_once('%') {
        Some((ip_s, zone_raw)) => {
            let zone = zone_raw.strip_prefix("25").unwrap_or(zone_raw);
            let valid_zone = (1..=16).contains(&zone.len())
                && zone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
            if !valid_zone {
                return None;
            }
            (ip_s, true)
        }
        None => (addr, false),
    };
    let ip: Ipv6Addr = ip_part.parse().ok()?;
    if has_zone && (ip.segments()[0] & 0xffc0) != 0xfe80 {
        return None;
    }
    Some(ip)
}

fn extract_host_and_port(authority: &str) -> Option<(String, Option<u16>)> {
    let raw = authority.trim();
    if raw.is_empty()
        || raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b < 0x20 || matches!(b, b'/' | b'@' | b'\\' | b'#'))
    {
        return None;
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let end = after_open.find(']')?;
        let addr = &after_open[..end];
        let rest = &after_open[end + 1..];
        let port = if rest.is_empty() {
            None
        } else {
            let p_str = rest.strip_prefix(':')?;
            if !is_valid_port(p_str) {
                return None;
            }
            p_str.parse::<u16>().ok()
        };
        let ip = parse_ipv6_with_optional_zone(addr)?;
        return Some((ip.to_string().to_ascii_lowercase(), port));
    }
    let (hostname, port) = if let Some((host_part, port_part)) = raw.split_once(':') {
        if !is_valid_port(port_part) {
            return None;
        }
        (host_part, port_part.parse::<u16>().ok())
    } else {
        (raw, None)
    };
    let normalized = hostname.trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return None;
    }
    Some((normalized, port))
}

/// Extract normalized lowercase hostname from a single HTTP `Host` header.
pub fn extract_host_hostname(host_header: &str) -> Option<String> {
    extract_host_and_port(host_header).map(|(host, _)| host)
}

/// Build the normalized `Host` allowlist from the server's listen address and configured hosts.
/// Never admits wildcard addresses (`0.0.0.0`, `::`).
pub fn normalize_allowed_hosts<I, S>(listen_host: &str, configured: I) -> HashSet<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut hosts: HashSet<String> = DEFAULT_ALLOWED_HOSTS
        .iter()
        .map(|h| (*h).to_owned())
        .collect();
    let trimmed_listen = listen_host.trim();
    if !WILDCARD_LISTEN_HOSTS.contains(&trimmed_listen) {
        if let Some(norm) = extract_host_hostname(trimmed_listen) {
            if !is_unspecified_ip(&norm) {
                hosts.insert(norm);
            }
        } else if let Some(v6) = parse_ipv6_with_optional_zone(trimmed_listen)
            && !v6.is_unspecified()
        {
            hosts.insert(v6.to_string().to_ascii_lowercase());
        }
    }
    for entry in configured {
        let text = entry.as_ref().trim();
        if let Some(extracted) = extract_host_hostname(text) {
            if !is_unspecified_ip(&extracted) {
                hosts.insert(extracted);
            }
        } else if let Some(v6) = parse_ipv6_with_optional_zone(text)
            && !v6.is_unspecified()
        {
            hosts.insert(v6.to_string().to_ascii_lowercase());
        }
    }
    hosts
}

fn is_unspecified_ip(hostname: &str) -> bool {
    hostname
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_unspecified())
}

fn is_private_or_local_ip(ip: IpAddr) -> bool {
    if ip.is_unspecified() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return !mapped.is_unspecified()
                    && (mapped.is_loopback() || mapped.is_private() || mapped.is_link_local());
            }
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || is_unique_local || is_link_local
        }
    }
}

/// Anti-DNS-rebinding check for HTTP `Host` header.
/// Rejects `0.0.0.0`, `::`, bare `"local"`, unconfigured `*.local`, public domains, and public IPs.
pub fn is_allowed_gateway_host(host_header: &str, allowed_hosts: &HashSet<String>) -> bool {
    let Some(hostname) = extract_host_hostname(host_header) else {
        return false;
    };
    if is_unspecified_ip(&hostname) {
        return false;
    }
    if allowed_hosts.contains(&hostname) {
        return true;
    }
    if let Ok(ip) = hostname.parse::<IpAddr>() {
        return is_private_or_local_ip(ip);
    }
    false
}

/// Return `true` when `Origin` exactly matches `<external_scheme>://<Host>` (no path/query/fragment)
/// and `<Host>` itself passes the gateway Host allowlist.
pub fn is_same_gateway_origin(
    origin: &str,
    host_header: &str,
    external_scheme: &str,
    allowed_hosts: &HashSet<String>,
) -> bool {
    if !is_allowed_gateway_host(host_header, allowed_hosts) {
        return false;
    }
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case(external_scheme) || rest.is_empty() {
        return false;
    }
    if rest
        .bytes()
        .any(|b| matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\') || b <= 0x20)
    {
        return false;
    }
    if rest.eq_ignore_ascii_case(host_header.trim()) {
        return true;
    }
    let default_port = if external_scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else if external_scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else {
        None
    };
    match (
        extract_host_and_port(rest),
        extract_host_and_port(host_header),
    ) {
        (Some((orig_host, orig_port)), Some((host_host, host_port))) => {
            orig_host == host_host && orig_port.or(default_port) == host_port.or(default_port)
        }
        _ => false,
    }
}

/// Format current UTC wall-clock timestamp in RFC 3339 format (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn rfc3339_now_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_rfc3339(secs)
}

/// Format an unsigned Unix timestamp (seconds since 1970-01-01T00:00:00Z) as RFC 3339 UTC.
pub fn format_unix_secs_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (exact proleptic Gregorian calendar).
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_allowlist_blocks_dns_rebinding_and_wildcards() {
        let allowed_default = normalize_allowed_hosts("0.0.0.0", Vec::<String>::new());
        assert!(is_allowed_gateway_host("localhost:8080", &allowed_default));
        assert!(is_allowed_gateway_host("127.0.0.1:8080", &allowed_default));
        assert!(is_allowed_gateway_host("[::1]:8080", &allowed_default));
        assert!(is_allowed_gateway_host(
            "[fe80::1%wlan0]:8080",
            &allowed_default
        ));
        assert!(is_allowed_gateway_host(
            "[fe80::1%25wlan0]:8080",
            &allowed_default
        ));
        assert!(is_same_gateway_origin(
            "http://[fe80::1%25wlan0]:8080",
            "[fe80::1%wlan0]:8080",
            "http",
            &allowed_default,
        ));
        // Bare "local" and unconfigured wildcard "*.local" MUST fail closed (API-04).
        assert!(!is_allowed_gateway_host("local", &allowed_default));
        assert!(!is_allowed_gateway_host("local:8080", &allowed_default));
        assert!(!is_allowed_gateway_host("evil.local", &allowed_default));
        assert!(!is_allowed_gateway_host("evil..local", &allowed_default));
        assert!(!is_allowed_gateway_host(
            "miro-ego.local:8443",
            &allowed_default
        ));
        assert!(!is_same_gateway_origin(
            "http://evil.local:8080",
            "evil.local:8080",
            "http",
            &allowed_default,
        ));

        // Explicit configured device mDNS hostname is allowed while other *.local hosts stay blocked.
        let allowed = normalize_allowed_hosts("0.0.0.0", ["miro-ego.local"]);
        assert!(is_same_gateway_origin(
            "https://miro-ego.local",
            "miro-ego.local:443",
            "https",
            &allowed,
        ));
        assert!(is_same_gateway_origin(
            "https://miro-ego.local:443",
            "miro-ego.local",
            "https",
            &allowed,
        ));
        assert!(is_same_gateway_origin(
            "http://localhost",
            "localhost:80",
            "http",
            &allowed,
        ));
        assert!(is_same_gateway_origin(
            "http://localhost:80",
            "localhost",
            "http",
            &allowed,
        ));
        assert!(!is_same_gateway_origin(
            "https://miro-ego.local:8443",
            "miro-ego.local",
            "https",
            &allowed,
        ));
        assert!(!is_same_gateway_origin(
            "http://localhost:8080",
            "localhost",
            "http",
            &allowed,
        ));
        assert!(is_allowed_gateway_host("10.42.0.1:443", &allowed));
        assert!(is_allowed_gateway_host("192.168.1.42", &allowed));
        assert!(is_allowed_gateway_host("miro-ego.local:8443", &allowed));
        assert!(!is_allowed_gateway_host("evil.local:8443", &allowed));
        assert!(!is_allowed_gateway_host("evil..local", &allowed));
        assert!(!is_allowed_gateway_host("local", &allowed));

        assert!(!is_allowed_gateway_host("[::1%wlan0]:8080", &allowed));
        assert!(!is_allowed_gateway_host("[fe80::1%]:8080", &allowed));
        assert!(!is_allowed_gateway_host("0.0.0.0:8080", &allowed));
        assert!(!is_allowed_gateway_host("[::]:8080", &allowed));
        assert!(!is_allowed_gateway_host("evil.example.com", &allowed));
        assert!(!is_allowed_gateway_host("8.8.8.8", &allowed));
        assert!(!is_allowed_gateway_host("localhost:99999", &allowed));
        assert!(!is_allowed_gateway_host("localhost/evil", &allowed));
    }

    #[test]
    fn customer_policy_enforces_constant_time_bearer_and_csrf_requirement() {
        let full = Principal::all_v1_operations("operator-1").unwrap();
        let second = Principal::all_v1_operations("operator-2").unwrap();
        let mut tokens = HashMap::new();
        tokens.insert("super-secret-token-01".to_owned(), full);
        tokens.insert("super-secret-token-02".to_owned(), second);

        // Customer policy with `csrf_token = None` enforces per-caller echoed bearer token as X-CSRF-Token.
        let bearer_csrf_policy =
            SecurityPolicy::customer(tokens.clone(), HashSet::new(), None).unwrap();
        let (_, digest_1) = bearer_csrf_policy
            .authenticate_with_token(Some("Bearer super-secret-token-01"))
            .unwrap();
        assert!(
            bearer_csrf_policy
                .verify_csrf_for_caller(Some("super-secret-token-01"), digest_1.as_ref(),)
        );
        assert!(
            !bearer_csrf_policy
                .verify_csrf_for_caller(Some("super-secret-token-02"), digest_1.as_ref(),)
        );
        assert!(!bearer_csrf_policy.verify_csrf_for_caller(None, digest_1.as_ref()));

        // Debug output MUST redact all plaintext bearer/CSRF secrets (API-09).
        let debug_bearer = format!("{bearer_csrf_policy:?}");
        assert!(!debug_bearer.contains("super-secret-token-01"));
        assert!(!debug_bearer.contains("super-secret-token-02"));

        // Wildcard origin must fail closed.
        let mut bad_origins = HashSet::new();
        bad_origins.insert("*".to_owned());
        assert!(
            SecurityPolicy::customer(tokens.clone(), bad_origins, Some("csrf-1234".to_owned()))
                .is_err()
        );

        let policy =
            SecurityPolicy::customer(tokens, HashSet::new(), Some("csrf-token-1".to_owned()))
                .unwrap();
        let debug_csrf = format!("{policy:?}");
        assert!(!debug_csrf.contains("super-secret-token-01"));
        assert!(!debug_csrf.contains("csrf-token-1"));
        assert!(policy.has_csrf_token());
        assert_eq!(
            policy
                .authenticate(Some("Bearer super-secret-token-01"))
                .map(Principal::principal_id),
            Some("operator-1")
        );
        assert!(policy.authenticate(Some("Bearer wrong-token")).is_none());
        assert!(policy.authenticate(Some("Basic abc")).is_none());
        assert!(policy.authenticate(None).is_none());
        assert!(policy.verify_csrf(Some("csrf-token-1")));
        let token2_digest = sha256_digest_bytes(b"super-secret-token-02");
        assert!(policy.verify_csrf_for_caller(Some("csrf-token-1"), Some(&token2_digest)));
        assert!(
            !policy.verify_csrf_for_caller(Some("super-secret-token-02"), Some(&token2_digest))
        );
        assert!(!policy.verify_csrf(Some("csrf-token-2")));
        assert!(!policy.verify_csrf(None));
    }

    #[test]
    fn rfc3339_formatting_matches_epoch_and_known_dates() {
        assert_eq!(format_unix_secs_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_rfc3339(1_764_152_701),
            "2025-11-26T10:25:01Z"
        );
    }
}
