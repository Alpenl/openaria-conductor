//! Embedded offline Web Console assets (`index.html`, `app.js`, `styles.css`) compiled into
//! `miro-ego` from `crates/miro-ego-cli/web/` and verified against `web/assets.json`.

use bytes::Bytes;
use miro_ego_api::StaticAsset;
use std::collections::HashMap;

pub(super) const EMBEDDED_INDEX_HTML: &[u8] = include_bytes!("../../web/index.html");
pub(super) const EMBEDDED_APP_JS: &[u8] = include_bytes!("../../web/app.js");
pub(super) const EMBEDDED_STYLES_CSS: &[u8] = include_bytes!("../../web/styles.css");
pub(super) const EMBEDDED_INDEX_HTML_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/index.html.gz"));
pub(super) const EMBEDDED_APP_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/app.js.gz"));
pub(super) const EMBEDDED_STYLES_CSS_GZ: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/styles.css.gz"));
#[cfg(test)]
pub(super) const EMBEDDED_ASSETS_JSON: &str = include_str!("../../web/assets.json");

/// Build the immutable map of embedded Web Console assets served by `miro-ego-api`.
pub fn load_embedded_web_assets() -> HashMap<String, StaticAsset> {
    let mut assets = HashMap::with_capacity(3);
    assets.insert(
        "index.html".to_owned(),
        StaticAsset::new(
            "index.html",
            "text/html; charset=utf-8",
            Bytes::from_static(EMBEDDED_INDEX_HTML),
        )
        .with_gzip(Bytes::from_static(EMBEDDED_INDEX_HTML_GZ)),
    );
    assets.insert(
        "app.js".to_owned(),
        StaticAsset::new(
            "app.js",
            "application/javascript; charset=utf-8",
            Bytes::from_static(EMBEDDED_APP_JS),
        )
        .with_gzip(Bytes::from_static(EMBEDDED_APP_JS_GZ)),
    );
    assets.insert(
        "styles.css".to_owned(),
        StaticAsset::new(
            "styles.css",
            "text/css; charset=utf-8",
            Bytes::from_static(EMBEDDED_STYLES_CSS),
        )
        .with_gzip(Bytes::from_static(EMBEDDED_STYLES_CSS_GZ)),
    );
    assets
}

#[cfg(test)]
mod tests {
    use super::*;
    use miro_ego_core::ids::hex_encode;
    use serde::Deserialize;
    use sha2::{Digest, Sha256};

    #[derive(Debug, Deserialize)]
    struct WebAssetsManifest {
        schema: String,
        total_bytes: usize,
        files: Vec<WebAssetEntry>,
    }

    #[derive(Debug, Deserialize)]
    struct WebAssetEntry {
        path: String,
        bytes: usize,
        sha256: String,
        content_type: String,
    }

    #[test]
    fn embedded_web_assets_match_manifest_digests_and_sizes() {
        let manifest: WebAssetsManifest =
            serde_json::from_str(EMBEDDED_ASSETS_JSON).expect("parse web/assets.json");
        assert_eq!(manifest.schema, "miro-ego.web-assets.v1");
        assert!(
            manifest.total_bytes <= 512 * 1024,
            "total embedded web bundle ({}) exceeds 512 KiB budget",
            manifest.total_bytes
        );

        let loaded = load_embedded_web_assets();
        assert_eq!(loaded.len(), manifest.files.len());

        let mut sum_bytes = 0_usize;
        for entry in &manifest.files {
            let asset = loaded
                .get(&entry.path)
                .unwrap_or_else(|| panic!("missing embedded web asset {}", entry.path));
            assert_eq!(asset.bytes.len(), entry.bytes);
            assert_eq!(asset.content_type, entry.content_type);
            let actual_sha = hex_encode(Sha256::digest(&asset.bytes).as_slice());
            assert_eq!(actual_sha, entry.sha256);
            assert_eq!(asset.etag, format!("\"{}\"", entry.sha256));
            sum_bytes += asset.bytes.len();
        }
        assert_eq!(sum_bytes, manifest.total_bytes);
    }

    #[test]
    fn embedded_web_assets_precompressed_gzip_is_valid_and_smaller() {
        use std::io::Write;
        use std::process::{Command, Stdio};

        let loaded = load_embedded_web_assets();
        for name in ["app.js", "styles.css"] {
            let asset = loaded.get(name).expect("asset present");
            let gz = asset
                .gzip_bytes
                .as_ref()
                .unwrap_or_else(|| panic!("{name} must have build-time precompressed gzip bytes"));
            assert!(
                gz.starts_with(&[0x1f, 0x8b]),
                "{name}.gz missing gzip magic"
            );
            assert!(
                gz.len() * 2 < asset.bytes.len(),
                "{name}.gz ({}) should achieve >2x compression vs raw ({})",
                gz.len(),
                asset.bytes.len()
            );
            let gz_etag = asset
                .gzip_etag
                .as_deref()
                .expect("gzip_etag must be populated");
            assert!(gz_etag.ends_with("-gz\""));
            assert_ne!(gz_etag, asset.etag);

            let mut child = Command::new("gzip")
                .args(["-d", "-c"])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("spawn gzip -d -c");
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(gz)
                .expect("write gz bytes");
            let out = child.wait_with_output().expect("wait gzip");
            assert!(out.status.success(), "gzip -d failed for {name}");
            assert_eq!(
                out.stdout.as_slice(),
                asset.bytes.as_ref(),
                "decompressed {name}.gz must match raw bytes identically"
            );
        }
    }

    #[test]
    fn embedded_app_js_enforces_r2_preview_auth_download_and_perf_invariants() {
        let js = std::str::from_utf8(EMBEDDED_APP_JS).expect("app.js must be valid UTF-8");
        // R2-API-02: Streaming multipart MJPEG instead of 25 req/s single-frame polling.
        assert!(js.contains("multipart/x-mixed-replace, image/jpeg;q=0.9"));
        assert!(!js.contains("1000 / 25"));
        // R2-API-09: ISO-BMFF keyframe-boundary queue trimming, listener cleanup, hidden-tab pause.
        assert!(js.contains("function isIsobmffMoofKeyframe("));
        assert!(js.contains("videoEl.removeEventListener(\"error\", onVideoError)"));
        assert!(js.contains("setPageVisible(!document.hidden)"));
        // R2-API-10: Session-only token storage, streaming download, 80s firmware check timeout, 401 stop.
        assert!(js.contains("function clearCredentials()"));
        assert!(js.contains("window.showSaveFilePicker"));
        assert!(js.contains("const timeoutMs = check ? 80000 : 15000;"));
        assert!(!js.contains("localStorage.getItem(STORAGE_KEYS.accessToken)"));
        // R2-API-15: Isolated elapsed seconds leaf component + visibility-gated timers.
        assert!(js.contains("function ElapsedSecondsReadout("));
        assert!(js.contains("if (document.hidden) stop();"));
        assert!(js.contains("setInterval(tick, 100)"));
        // Network desired-vs-observed drift invariants: never disable hotspot/ethernet buttons
        // solely on desired.mode while observed interface is inactive or drifted.
        assert!(js.contains("function isHotspotObservedActive("));
        assert!(js.contains("function isEthernetDhcpObservedActive("));
        assert!(js.contains("function deriveConnectionMethod("));
        assert!(js.contains("supersededByTerminal"));
        assert!(!js.contains("desired.mode !== \"hotspot\""));
        assert!(!js.contains("desired.mode !== \"ethernet-dhcp\""));
    }
}
