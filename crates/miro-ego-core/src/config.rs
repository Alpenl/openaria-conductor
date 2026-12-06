//! Strongly-typed, strictly-bounded device configuration and dynamic settings.
//!
//! All configuration files stored on the 20 GiB system disk (`/etc/miro-ego/`) are
//! bounded to `MAX_CONFIG_FILE_BYTES` (64 KiB) to enforce zero unbounded disk growth.

use crate::error::{CoreError, CoreResult};
use crate::ids::{is_valid_sha256, is_valid_uuid_v4};
use crate::sys::fs::{read_bounded_json, write_bytes_atomic};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

pub const DEVICE_CONFIG_SCHEMA: &str = "miro-ego.device-config.v1";
pub const SETTINGS_SCHEMA: &str = "miro-ego.settings.v1";
pub const RECORDING_ENCODING_SCHEMA: &str = "miro-ego.recording-encoding.v1";
pub const RECORDING_FORMAT_SCHEMA: &str = "miro-ego.recording-format.v1";
pub const RECORDING_FORMAT_SET_SCHEMA: &str = "miro-ego.recording-format-set.v1";
pub const RECORDING_FORMAT_FILENAME: &str = "recording-format.json";
pub const IMU_SIDECAR_SCHEMA: &str = "miro-ego.imu-sync.v1";
pub const IMU_SIDECAR_FILENAME: &str = "imu.json";
pub const MAX_CONFIG_FILE_BYTES: usize = 64 * 1024;
pub const MAX_CONFIG_JSON_DEPTH: usize = 32;
pub const MAX_CAMERA_DIMENSION: u32 = 16_384;
pub const MAX_RAW_CAMERA_FPS: u32 = 240;
pub const MAX_ENCODED_FPS: u32 = 60;
pub const MAX_SEGMENT_FRAMES: u64 = 1_000_000;
pub const MAX_SYNC_TIME_OFFSET_NS: i64 = 250_000_000;
pub const MIN_AUDIO_SAMPLE_RATE_HZ: u32 = 8_000;
pub const MAX_AUDIO_SAMPLE_RATE_HZ: u32 = 384_000;
pub const MIN_AUDIO_CHANNELS: u16 = 1;
pub const MAX_AUDIO_CHANNELS: u16 = 8;
pub const MAX_AUDIO_DEVICE_LEN: usize = 128;
pub const MIN_STORAGE_AVAILABLE_BYTES: u64 = 1024;
pub const MIN_STORAGE_AVAILABLE_INODES: u64 = 1;
pub const MAX_CONFIG_PATH_BYTES: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    pub host: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ExposureSetting {
    Auto(String),
    Manual(u32),
}

impl Default for ExposureSetting {
    fn default() -> Self {
        Self::Auto("auto".to_owned())
    }
}

impl ExposureSetting {
    pub fn validate(&self) -> CoreResult<()> {
        match self {
            Self::Auto(mode) if mode == "auto" => Ok(()),
            Self::Manual(value) if (1..=100).contains(value) => Ok(()),
            _ => Err(CoreError::invalid_config(
                "invalid_config",
                "camera.exposure_time_absolute must be \"auto\" or an integer in 1..=100",
            )),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CameraConfig {
    pub device: PathBuf,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    #[serde(default = "default_frame_decimation")]
    pub frame_decimation: u32,
    #[serde(default)]
    pub exposure_time_absolute: Option<ExposureSetting>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub calibration_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub camera_audio_offset_ns: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub camera_imu_offset_ns: i64,
}

fn default_frame_decimation() -> u32 {
    2
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    pub mountpoint: PathBuf,
    #[serde(default = "default_min_available_bytes")]
    pub minimum_available_bytes: u64,
    #[serde(default = "default_min_available_inodes")]
    pub minimum_available_inodes: u64,
}

fn default_min_available_bytes() -> u64 {
    2 * 1024 * 1024 * 1024
}

fn default_min_available_inodes() -> u64 {
    1024
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceIdentity {
    pub device_id: String,
    pub device_label: String,
    pub hardware_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "profile", rename_all = "lowercase", deny_unknown_fields)]
pub enum SecurityConfig {
    Lab {
        isolated_network: bool,
    },
    Customer {
        isolated_network: bool,
        bearer_token_file: PathBuf,
        tls_certificate_file: PathBuf,
        tls_private_key_file: PathBuf,
        principal_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AudioConfig {
    pub enabled: bool,
    pub device: String,
    pub sample_rate_hz: u32,
    pub channels: u16,
    pub sample_format: String,
}

impl Default for AudioConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            device: "hw:CARD=D2UQ2,DEV=0".to_owned(),
            sample_rate_hz: 48_000,
            channels: 2,
            sample_format: "S16_LE".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodec {
    H264,
    Hevc,
}

impl VideoCodec {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::H264 => "h264",
            Self::Hevc => "hevc",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RateControlMode {
    Cbr,
    Vbr,
    Fixqp,
    Avbr,
}

impl RateControlMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cbr => "cbr",
            Self::Vbr => "vbr",
            Self::Fixqp => "fixqp",
            Self::Avbr => "avbr",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum VideoLayout {
    #[default]
    #[serde(rename = "side-by-side")]
    SideBySide,
    #[serde(rename = "split-eyes")]
    SplitEyes,
}

impl VideoLayout {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SideBySide => "side-by-side",
            Self::SplitEyes => "split-eyes",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "side-by-side" => Some(Self::SideBySide),
            "split-eyes" => Some(Self::SplitEyes),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ImuSidecarMode {
    #[default]
    #[serde(rename = "json")]
    Json,
    #[serde(rename = "embedded_only")]
    EmbeddedOnly,
}

impl ImuSidecarMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::EmbeddedOnly => "embedded_only",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "json" => Some(Self::Json),
            "embedded_only" => Some(Self::EmbeddedOnly),
            _ => None,
        }
    }

    pub const fn sidecar_filename(self) -> Option<&'static str> {
        match self {
            Self::Json => Some(IMU_SIDECAR_FILENAME),
            Self::EmbeddedOnly => None,
        }
    }
}

/// Persisted mutable recording container layout and IMU sidecar preference
/// stored in `<state_root>/recording-format.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingFormatSettings {
    pub video_layout: VideoLayout,
    pub imu_sidecar: ImuSidecarMode,
}

impl Default for RecordingFormatSettings {
    fn default() -> Self {
        Self {
            video_layout: VideoLayout::SideBySide,
            imu_sidecar: ImuSidecarMode::Json,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistedRecordingFormat {
    schema: String,
    video_layout: VideoLayout,
    imu_sidecar: ImuSidecarMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EncodingPreset {
    Standard,
    High,
    Efficient,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingEncoding {
    #[serde(default = "default_codec")]
    pub codec: VideoCodec,
    #[serde(default = "default_rate_control")]
    pub rate_control: RateControlMode,
    #[serde(default = "default_bitrate_kbps")]
    pub bitrate_kbps: u32,
    #[serde(default = "default_min_qp")]
    pub min_qp: u8,
    #[serde(default = "default_max_qp")]
    pub max_qp: u8,
    #[serde(default = "default_intra_qp")]
    pub intra_qp: u8,
    #[serde(default = "default_initial_qp")]
    pub initial_qp: u8,
    #[serde(default = "default_gop_frames")]
    pub gop_frames: u32,
    #[serde(default = "default_vbv_ms")]
    pub vbv_ms: u32,
    #[serde(default)]
    pub video_layout: VideoLayout,
    #[serde(default)]
    pub imu_sidecar: ImuSidecarMode,
}

fn default_codec() -> VideoCodec {
    VideoCodec::Hevc
}
fn default_rate_control() -> RateControlMode {
    RateControlMode::Cbr
}
fn default_bitrate_kbps() -> u32 {
    12_288
}
fn default_min_qp() -> u8 {
    18
}
fn default_max_qp() -> u8 {
    32
}
fn default_intra_qp() -> u8 {
    20
}
fn default_initial_qp() -> u8 {
    22
}
fn default_gop_frames() -> u32 {
    30
}
fn default_vbv_ms() -> u32 {
    3000
}

impl Default for RecordingEncoding {
    fn default() -> Self {
        Self::from_preset(EncodingPreset::Efficient)
    }
}

impl RecordingEncoding {
    pub fn from_preset(preset: EncodingPreset) -> Self {
        match preset {
            EncodingPreset::Standard => Self {
                codec: VideoCodec::H264,
                rate_control: RateControlMode::Cbr,
                bitrate_kbps: 8192,
                min_qp: 20,
                max_qp: 51,
                intra_qp: 22,
                initial_qp: 24,
                gop_frames: 30,
                vbv_ms: 3000,
                video_layout: VideoLayout::SideBySide,
                imu_sidecar: ImuSidecarMode::Json,
            },
            EncodingPreset::High => Self {
                codec: VideoCodec::H264,
                rate_control: RateControlMode::Cbr,
                bitrate_kbps: 16_384,
                min_qp: 18,
                max_qp: 32,
                intra_qp: 20,
                initial_qp: 22,
                gop_frames: 30,
                vbv_ms: 3000,
                video_layout: VideoLayout::SideBySide,
                imu_sidecar: ImuSidecarMode::Json,
            },
            EncodingPreset::Efficient => Self {
                codec: VideoCodec::Hevc,
                rate_control: RateControlMode::Cbr,
                bitrate_kbps: 12_288,
                min_qp: 18,
                max_qp: 32,
                intra_qp: 20,
                initial_qp: 22,
                gop_frames: 30,
                vbv_ms: 3000,
                video_layout: VideoLayout::SideBySide,
                imu_sidecar: ImuSidecarMode::Json,
            },
        }
    }

    pub fn validate(&self) -> CoreResult<()> {
        if !(1..=100_000).contains(&self.bitrate_kbps) {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "recording.bitrate_kbps must be in 1..=100000",
            ));
        }
        if !(1..=300).contains(&self.gop_frames) {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "recording.gop_frames must be in 1..=300",
            ));
        }
        if !(1..=3000).contains(&self.vbv_ms) {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "recording.vbv_ms must be in 1..=3000",
            ));
        }
        for (name, val) in [
            ("min_qp", self.min_qp),
            ("max_qp", self.max_qp),
            ("intra_qp", self.intra_qp),
            ("initial_qp", self.initial_qp),
        ] {
            if val > 51 {
                return Err(CoreError::invalid_config(
                    "invalid_config",
                    format!("recording.{name} must be in 0..=51"),
                ));
            }
        }
        if self.min_qp > self.max_qp {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "recording.min_qp must not exceed recording.max_qp",
            ));
        }
        if self.min_qp > self.intra_qp || self.intra_qp > self.max_qp {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "recording.intra_qp must lie within min_qp..=max_qp",
            ));
        }
        if self.min_qp > self.initial_qp || self.initial_qp > self.max_qp {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "recording.initial_qp must lie within min_qp..=max_qp",
            ));
        }
        Ok(())
    }

    /// Effective per-stream VPU target bitrate passed to `miro-ego-encoder`.
    ///
    /// `bitrate_kbps` in `device.json` is calibrated per eye (e.g., `12288` kbps for `1920x1080`).
    /// In single-track `side-by-side` mode (`3840x1080`), double the per-eye budget (capped at
    /// `100_000` kbps) so image quality matches split-eye encoding without forcing operators to
    /// rewrite existing `device.json` files.
    pub fn effective_encoder_bitrate_kbps(&self) -> u32 {
        match self.video_layout {
            VideoLayout::SideBySide => self.bitrate_kbps.saturating_mul(2).min(100_000),
            VideoLayout::SplitEyes => self.bitrate_kbps,
        }
    }

    pub fn format_settings(&self) -> RecordingFormatSettings {
        RecordingFormatSettings {
            video_layout: self.video_layout,
            imu_sidecar: self.imu_sidecar,
        }
    }

    /// CLI arguments passed to `miro-ego-encoder`.
    pub fn encoder_arguments(&self) -> Vec<String> {
        vec![
            "--codec".to_owned(),
            self.codec.as_str().to_owned(),
            "--rc-mode".to_owned(),
            self.rate_control.as_str().to_owned(),
            "--bitrate-kbps".to_owned(),
            self.effective_encoder_bitrate_kbps().to_string(),
            "--video-layout".to_owned(),
            self.video_layout.as_str().to_owned(),
            "--min-qp".to_owned(),
            self.min_qp.to_string(),
            "--max-qp".to_owned(),
            self.max_qp.to_string(),
            "--intra-qp".to_owned(),
            self.intra_qp.to_string(),
            "--initial-qp".to_owned(),
            self.initial_qp.to_string(),
            "--intra-period".to_owned(),
            self.gop_frames.to_string(),
            "--vbv-ms".to_owned(),
            self.vbv_ms.to_string(),
        ]
    }
}

/// Top-level bootstrap device configuration stored in `/etc/miro-ego/device.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    pub schema: String,
    pub listen: ListenConfig,
    pub camera: CameraConfig,
    pub storage: StorageConfig,
    pub state_root: PathBuf,
    pub device: DeviceIdentity,
    pub security: SecurityConfig,
    #[serde(default)]
    pub audio: AudioConfig,
    #[serde(default)]
    pub recording: RecordingEncoding,
    #[serde(default = "default_segment_seconds")]
    pub segment_seconds: f64,
}

fn default_segment_seconds() -> f64 {
    5.0
}

impl DeviceConfig {
    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != DEVICE_CONFIG_SCHEMA {
            return Err(CoreError::invalid_config(
                "invalid_config",
                format!("device config schema must be {DEVICE_CONFIG_SCHEMA}"),
            ));
        }
        let ip: IpAddr = self.listen.host.parse().map_err(|_| {
            CoreError::invalid_config("invalid_config", "listen.host must be a valid IP address")
        })?;
        if ip.is_multicast() {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "listen.host must not be multicast",
            ));
        }
        if self.listen.port == 0 {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "listen.port must be in 1..=65535",
            ));
        }
        validate_absolute_config_path(&self.camera.device, "camera.device", "invalid_config")?;
        validate_absolute_config_path(
            &self.storage.mountpoint,
            "storage.mountpoint",
            "invalid_config",
        )?;
        validate_absolute_config_path(&self.state_root, "state_root", "invalid_config")?;
        validate_storage_thresholds(
            self.storage.minimum_available_bytes,
            self.storage.minimum_available_inodes,
            "invalid_config",
        )?;
        if self.camera.width == 0
            || self.camera.width % 4 != 0
            || self.camera.width > MAX_CAMERA_DIMENSION
            || self.camera.height == 0
            || self.camera.height % 2 != 0
            || self.camera.height > MAX_CAMERA_DIMENSION
            || self.camera.fps == 0
            || self.camera.fps > MAX_RAW_CAMERA_FPS
            || self.camera.frame_decimation == 0
        {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "camera width (multiple of 4, <= 16384), height (even, <= 16384), fps (1..=240), and frame_decimation must be valid",
            ));
        }
        if self.camera.fps % self.camera.frame_decimation != 0 {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "camera.fps must be an exact multiple of camera.frame_decimation",
            ));
        }
        let encoded_fps = self.camera.fps / self.camera.frame_decimation;
        if !(1..=MAX_ENCODED_FPS).contains(&encoded_fps) {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "effective encoded fps (camera.fps / camera.frame_decimation) must be in 1..=60",
            ));
        }
        if let Some(exposure) = &self.camera.exposure_time_absolute {
            exposure.validate()?;
        }
        if let Some(cal_path) = &self.camera.calibration_file {
            validate_absolute_config_path(cal_path, "camera.calibration_file", "invalid_config")?;
        }
        if !(-MAX_SYNC_TIME_OFFSET_NS..=MAX_SYNC_TIME_OFFSET_NS)
            .contains(&self.camera.camera_audio_offset_ns)
        {
            return Err(CoreError::invalid_config(
                "invalid_config",
                format!(
                    "camera.camera_audio_offset_ns must be within +/-{MAX_SYNC_TIME_OFFSET_NS} ns"
                ),
            ));
        }
        if !(-MAX_SYNC_TIME_OFFSET_NS..=MAX_SYNC_TIME_OFFSET_NS)
            .contains(&self.camera.camera_imu_offset_ns)
        {
            return Err(CoreError::invalid_config(
                "invalid_config",
                format!(
                    "camera.camera_imu_offset_ns must be within +/-{MAX_SYNC_TIME_OFFSET_NS} ns"
                ),
            ));
        }
        if !is_valid_uuid_v4(&self.device.device_id) {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "device.device_id must be a canonical lowercase UUIDv4",
            ));
        }
        if !is_valid_device_label(&self.device.device_label) {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "device.device_label must match Miro-Ego-XXXXXXXX (8 uppercase hex chars)",
            ));
        }
        let Some(fp_hex) = self.device.hardware_fingerprint.strip_prefix("sha256:") else {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "device.hardware_fingerprint must start with sha256:",
            ));
        };
        if !is_valid_sha256(fp_hex) {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "device.hardware_fingerprint must contain a 64-char lowercase sha256 digest",
            ));
        }
        match &self.security {
            SecurityConfig::Lab { isolated_network } => {
                if !isolated_network {
                    return Err(CoreError::invalid_config(
                        "invalid_config",
                        "security.isolated_network must be true",
                    ));
                }
            }
            SecurityConfig::Customer {
                isolated_network,
                bearer_token_file,
                tls_certificate_file,
                tls_private_key_file,
                principal_id,
            } => {
                if !isolated_network
                    || !(1..=128).contains(&principal_id.len())
                    || !principal_id.bytes().all(|b| (0x21..=0x7E).contains(&b))
                {
                    return Err(CoreError::invalid_config(
                        "invalid_config",
                        "customer security profile requires isolated_network and valid principal_id",
                    ));
                }
                validate_absolute_config_path(
                    bearer_token_file,
                    "security.bearer_token_file",
                    "invalid_config",
                )?;
                validate_absolute_config_path(
                    tls_certificate_file,
                    "security.tls_certificate_file",
                    "invalid_config",
                )?;
                validate_absolute_config_path(
                    tls_private_key_file,
                    "security.tls_private_key_file",
                    "invalid_config",
                )?;
            }
        }
        validate_audio_config(&self.audio, "invalid_config")?;
        if !self.segment_seconds.is_finite() || self.segment_seconds <= 0.0 {
            return Err(CoreError::invalid_config(
                "invalid_config",
                "segment_seconds must be finite and positive",
            ));
        }
        self.recording.validate()?;
        validate_segment_frame_bounds(
            encoded_fps,
            self.segment_seconds,
            self.recording.gop_frames,
            "invalid_config",
        )?;
        Ok(())
    }
}

fn validate_absolute_config_path(path: &Path, field: &str, code: &'static str) -> CoreResult<()> {
    let bytes = path.as_os_str().as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONFIG_PATH_BYTES || !path.is_absolute() {
        return Err(CoreError::invalid_config(
            code,
            format!("{field} must be a non-empty bounded absolute path"),
        ));
    }
    if bytes.iter().any(|&b| b < 0x20 || b == 0x7F)
        || path
            .to_str()
            .is_some_and(|s| s.chars().any(char::is_control))
    {
        return Err(CoreError::invalid_config(
            code,
            format!("{field} must not contain control characters"),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(CoreError::invalid_config(
            code,
            format!("{field} must not contain parent directory traversal ('..')"),
        ));
    }
    Ok(())
}

fn validate_audio_config(audio: &AudioConfig, code: &'static str) -> CoreResult<()> {
    if audio.enabled && audio.device.is_empty() {
        return Err(CoreError::invalid_config(
            code,
            "audio.device must not be empty when audio is enabled",
        ));
    }
    if !audio.device.is_empty()
        && (audio.device.len() > MAX_AUDIO_DEVICE_LEN
            || audio.device.starts_with('-')
            || audio.device.trim().is_empty()
            || !audio.device.bytes().all(|b| (0x20..=0x7E).contains(&b)))
    {
        return Err(CoreError::invalid_config(
            code,
            "audio.device must be bounded printable ASCII not starting with '-'",
        ));
    }
    if !(MIN_AUDIO_SAMPLE_RATE_HZ..=MAX_AUDIO_SAMPLE_RATE_HZ).contains(&audio.sample_rate_hz) {
        return Err(CoreError::invalid_config(
            code,
            format!(
                "audio.sample_rate_hz must be in {MIN_AUDIO_SAMPLE_RATE_HZ}..={MAX_AUDIO_SAMPLE_RATE_HZ}"
            ),
        ));
    }
    if !(MIN_AUDIO_CHANNELS..=MAX_AUDIO_CHANNELS).contains(&audio.channels) {
        return Err(CoreError::invalid_config(
            code,
            format!("audio.channels must be in {MIN_AUDIO_CHANNELS}..={MAX_AUDIO_CHANNELS}"),
        ));
    }
    if audio.sample_format != "S16_LE" {
        return Err(CoreError::invalid_config(
            code,
            "audio.sample_format must be S16_LE",
        ));
    }
    Ok(())
}

fn validate_storage_thresholds(
    minimum_available_bytes: u64,
    minimum_available_inodes: u64,
    code: &'static str,
) -> CoreResult<()> {
    if minimum_available_bytes < MIN_STORAGE_AVAILABLE_BYTES {
        return Err(CoreError::invalid_config(
            code,
            format!(
                "storage.minimum_available_bytes must be at least {MIN_STORAGE_AVAILABLE_BYTES}"
            ),
        ));
    }
    if minimum_available_inodes < MIN_STORAGE_AVAILABLE_INODES {
        return Err(CoreError::invalid_config(
            code,
            format!(
                "storage.minimum_available_inodes must be at least {MIN_STORAGE_AVAILABLE_INODES}"
            ),
        ));
    }
    Ok(())
}

fn validate_segment_frame_bounds(
    encoded_fps: u32,
    segment_seconds: f64,
    gop_frames: u32,
    code: &'static str,
) -> CoreResult<()> {
    let raw_frames = (f64::from(encoded_fps) * segment_seconds).round();
    if !raw_frames.is_finite() || raw_frames < 1.0 || raw_frames > (MAX_SEGMENT_FRAMES as f64) {
        return Err(CoreError::invalid_config(
            code,
            format!("segment frame count must be in 1..={MAX_SEGMENT_FRAMES}"),
        ));
    }
    let gop = u64::from(gop_frames.max(1));
    let base = (raw_frames as u64).max(gop);
    let aligned = base
        .div_ceil(gop)
        .checked_mul(gop)
        .ok_or_else(|| CoreError::invalid_config(code, "segment frame alignment overflow"))?;
    if aligned > MAX_SEGMENT_FRAMES {
        return Err(CoreError::invalid_config(
            code,
            format!("GOP-aligned segment frame count exceeds {MAX_SEGMENT_FRAMES}"),
        ));
    }
    Ok(())
}

/// Validated mutable device settings stored in `/etc/miro-ego/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub schema: String,
    pub camera: CameraSettings,
    pub audio: AudioConfig,
    pub recording: RecordingEncoding,
    pub storage: StorageThresholds,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CameraSettings {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    #[serde(default)]
    pub exposure_time_absolute: Option<ExposureSetting>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageThresholds {
    pub minimum_available_bytes: u64,
    pub minimum_available_inodes: u64,
}

impl Settings {
    pub fn from_device_config(config: &DeviceConfig) -> Self {
        Self {
            schema: SETTINGS_SCHEMA.to_owned(),
            camera: CameraSettings {
                width: config.camera.width,
                height: config.camera.height,
                fps: config.camera.fps,
                exposure_time_absolute: config.camera.exposure_time_absolute.clone(),
            },
            audio: config.audio.clone(),
            recording: config.recording.clone(),
            storage: StorageThresholds {
                minimum_available_bytes: config.storage.minimum_available_bytes,
                minimum_available_inodes: config.storage.minimum_available_inodes,
            },
        }
    }

    pub fn validate(&self) -> CoreResult<()> {
        if self.schema != SETTINGS_SCHEMA {
            return Err(CoreError::invalid_config(
                "invalid_settings",
                format!("settings schema must be {SETTINGS_SCHEMA}"),
            ));
        }
        if self.camera.width == 0
            || self.camera.width % 4 != 0
            || self.camera.width > MAX_CAMERA_DIMENSION
            || self.camera.height == 0
            || self.camera.height % 2 != 0
            || self.camera.height > MAX_CAMERA_DIMENSION
            || self.camera.fps == 0
            || self.camera.fps > MAX_RAW_CAMERA_FPS
        {
            return Err(CoreError::invalid_config(
                "invalid_settings",
                "settings.camera width (multiple of 4, <= 16384), height (even, <= 16384), and fps (1..=240) must be valid",
            ));
        }
        if let Some(exposure) = &self.camera.exposure_time_absolute {
            exposure.validate()?;
        }
        validate_audio_config(&self.audio, "invalid_settings")?;
        validate_storage_thresholds(
            self.storage.minimum_available_bytes,
            self.storage.minimum_available_inodes,
            "invalid_settings",
        )?;
        self.recording.validate()?;
        Ok(())
    }

    /// Validate mutable `Settings` against the device's configured `frame_decimation`
    /// and `segment_seconds` so persisted settings remain compatible with `miro-ego-encoder`.
    pub fn validate_for_device(
        &self,
        frame_decimation: u32,
        segment_seconds: f64,
    ) -> CoreResult<()> {
        self.validate()?;
        if frame_decimation == 0 || self.camera.fps % frame_decimation != 0 {
            return Err(CoreError::invalid_config(
                "invalid_settings",
                "settings.camera.fps must be an exact multiple of frame_decimation",
            ));
        }
        let encoded_fps = self.camera.fps / frame_decimation;
        if !(1..=MAX_ENCODED_FPS).contains(&encoded_fps) {
            return Err(CoreError::invalid_config(
                "invalid_settings",
                "effective encoded fps must be in 1..=60",
            ));
        }
        validate_segment_frame_bounds(
            encoded_fps,
            segment_seconds,
            self.recording.gop_frames,
            "invalid_settings",
        )
    }
}

/// Enforce canonical device label format `^Miro-Ego-[0-9A-F]{8}$` matching OpenAPI v1 contracts.
pub fn is_valid_device_label(label: &str) -> bool {
    let Some(hex) = label.strip_prefix("Miro-Ego-") else {
        return false;
    };
    hex.len() == 8
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

/// Load and strictly validate `DeviceConfig` from a bounded JSON file (<= 64 KiB).
pub fn load_device_config(path: &Path) -> CoreResult<DeviceConfig> {
    let config: DeviceConfig =
        read_bounded_json(path, MAX_CONFIG_FILE_BYTES, MAX_CONFIG_JSON_DEPTH)
            .map_err(|err| CoreError::io("config_read_failed", "read device config", err))?;
    config.validate()?;
    Ok(config)
}

/// Load and strictly validate `Settings` from a bounded JSON file (<= 64 KiB).
pub fn load_settings(path: &Path) -> CoreResult<Settings> {
    let settings: Settings = read_bounded_json(path, MAX_CONFIG_FILE_BYTES, MAX_CONFIG_JSON_DEPTH)
        .map_err(|err| CoreError::io("settings_read_failed", "read device settings", err))?;
    settings.validate()?;
    Ok(settings)
}

/// Validate and atomically write `Settings` (strictly capped at `MAX_CONFIG_FILE_BYTES`).
pub fn save_settings_atomic(path: &Path, settings: &Settings) -> CoreResult<()> {
    settings.validate()?;
    let mut bytes = serde_json::to_vec_pretty(settings)
        .map_err(|err| CoreError::invalid_config("invalid_settings", err.to_string()))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err(CoreError::invalid_config(
            "settings_too_large",
            "serialized settings exceed maximum config size",
        ));
    }
    write_bytes_atomic(path, &bytes, 0o640, true)
        .map_err(|err| CoreError::io("settings_write_failed", "write settings atomically", err))
}

/// Load persisted recording format settings from `<state_root>/recording-format.json`,
/// falling back to `default_settings` if the file does not yet exist.
pub fn load_recording_format_or_default(
    path: &Path,
    default_settings: RecordingFormatSettings,
) -> CoreResult<RecordingFormatSettings> {
    match read_bounded_json::<PersistedRecordingFormat>(
        path,
        MAX_CONFIG_FILE_BYTES,
        MAX_CONFIG_JSON_DEPTH,
    ) {
        Ok(persisted) => {
            if persisted.schema != RECORDING_FORMAT_SCHEMA {
                return Err(CoreError::invalid_config(
                    "invalid_recording_format",
                    format!("recording format schema must be {RECORDING_FORMAT_SCHEMA}"),
                ));
            }
            Ok(RecordingFormatSettings {
                video_layout: persisted.video_layout,
                imu_sidecar: persisted.imu_sidecar,
            })
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(default_settings),
        Err(err) => Err(CoreError::io(
            "recording_format_read_failed",
            "read recording format settings",
            err,
        )),
    }
}

/// Atomically persist recording format settings to `<state_root>/recording-format.json`.
pub fn save_recording_format_atomic(
    path: &Path,
    settings: RecordingFormatSettings,
) -> CoreResult<()> {
    let payload = PersistedRecordingFormat {
        schema: RECORDING_FORMAT_SCHEMA.to_owned(),
        video_layout: settings.video_layout,
        imu_sidecar: settings.imu_sidecar,
    };
    let mut bytes = serde_json::to_vec_pretty(&payload)
        .map_err(|err| CoreError::invalid_config("invalid_recording_format", err.to_string()))?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, 0o640, true).map_err(|err| {
        CoreError::io(
            "recording_format_write_failed",
            "write recording format atomically",
            err,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::new_uuid_v4;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn sample_config() -> DeviceConfig {
        DeviceConfig {
            schema: DEVICE_CONFIG_SCHEMA.to_owned(),
            listen: ListenConfig {
                host: "0.0.0.0".to_owned(),
                port: 8080,
            },
            camera: CameraConfig {
                device: PathBuf::from("/dev/video0"),
                width: 3840,
                height: 1080,
                fps: 60,
                frame_decimation: 2,
                exposure_time_absolute: Some(ExposureSetting::default()),
                calibration_file: None,
                camera_audio_offset_ns: 0,
                camera_imu_offset_ns: 0,
            },
            storage: StorageConfig {
                mountpoint: PathBuf::from("/data"),
                minimum_available_bytes: 2 * 1024 * 1024 * 1024,
                minimum_available_inodes: 1024,
            },
            state_root: PathBuf::from("/var/lib/miro-ego"),
            device: DeviceIdentity {
                device_id: new_uuid_v4(),
                device_label: "Miro-Ego-1234ABCD".to_owned(),
                hardware_fingerprint: format!("sha256:{}", "a".repeat(64)),
            },
            security: SecurityConfig::Lab {
                isolated_network: true,
            },
            audio: AudioConfig::default(),
            recording: RecordingEncoding::from_preset(EncodingPreset::Efficient),
            segment_seconds: 5.0,
        }
    }

    #[test]
    fn round_trips_device_config_and_settings_with_strict_validation() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-config-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();

        let cfg = sample_config();
        let cfg_path = dir.join("device.json");
        let payload = serde_json::to_vec_pretty(&cfg).unwrap();
        write_bytes_atomic(&cfg_path, &payload, 0o640, true).unwrap();
        let loaded = load_device_config(&cfg_path).unwrap();
        assert_eq!(loaded, cfg);

        let settings = Settings::from_device_config(&loaded);
        let settings_path = dir.join("settings.json");
        save_settings_atomic(&settings_path, &settings).unwrap();
        let loaded_settings = load_settings(&settings_path).unwrap();
        assert_eq!(loaded_settings, settings);

        // Reject invalid labels (missing hyphen, wrong prefix, lowercase hex)
        for bad_label in ["BAD-1234", "MiroEgo-1234ABCD", "Miro-Ego-1234abcd"] {
            let mut bad = cfg.clone();
            bad.device.device_label = bad_label.to_owned();
            assert!(
                bad.validate().is_err(),
                "expected rejection for {bad_label}"
            );
        }

        // Reject oversized config (> 64 KiB)
        let huge_path = dir.join("huge.json");
        fs::write(&huge_path, vec![b' '; MAX_CONFIG_FILE_BYTES + 1]).unwrap();
        assert!(load_device_config(&huge_path).is_err());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn enforces_c_encoder_dimension_fps_decimation_and_segment_invariants() {
        let cfg = sample_config();

        // Odd height rejected in DeviceConfig and Settings
        let mut odd_h = cfg.clone();
        odd_h.camera.height = 1081;
        assert!(odd_h.validate().is_err());
        let mut odd_settings = Settings::from_device_config(&cfg);
        odd_settings.camera.height = 1081;
        assert!(odd_settings.validate().is_err());

        // Dimensions > 16384 rejected
        let mut huge_w = cfg.clone();
        huge_w.camera.width = 16_388;
        assert!(huge_w.validate().is_err());
        let mut huge_h = cfg.clone();
        huge_h.camera.height = 16_386;
        assert!(huge_h.validate().is_err());

        // Non-divisible fps % frame_decimation rejected
        let mut bad_dec = cfg.clone();
        bad_dec.camera.fps = 60;
        bad_dec.camera.frame_decimation = 7;
        assert!(bad_dec.validate().is_err());
        let ok_settings = Settings::from_device_config(&cfg);
        assert!(ok_settings.validate_for_device(2, 5.0).is_ok());
        assert!(ok_settings.validate_for_device(7, 5.0).is_err());

        // Effective encoded fps > 60 or == 0 rejected
        let mut high_fps = cfg.clone();
        high_fps.camera.fps = 180;
        high_fps.camera.frame_decimation = 2;
        assert!(high_fps.validate().is_err());
        let mut zero_eff_fps = cfg.clone();
        zero_eff_fps.camera.fps = 30;
        zero_eff_fps.camera.frame_decimation = 60;
        assert!(zero_eff_fps.validate().is_err());
        // Raw fps > 60 allowed when decimated encoded_fps <= 60; rejected when encoded_fps > 60 or raw > 240
        let mut decimated_120 = cfg.clone();
        decimated_120.camera.fps = 120;
        decimated_120.camera.frame_decimation = 2;
        assert!(decimated_120.validate().is_ok());

        let mut high_settings = Settings::from_device_config(&decimated_120);
        assert!(high_settings.validate().is_ok());
        assert!(high_settings.validate_for_device(2, 5.0).is_ok());
        assert!(high_settings.validate_for_device(1, 5.0).is_err());

        high_settings.camera.fps = MAX_RAW_CAMERA_FPS + 1;
        assert!(high_settings.validate().is_err());

        // segment_seconds exceeding 1,000,000 frames rejected
        let mut huge_seg = cfg.clone();
        huge_seg.segment_seconds = 40_000.0; // 30 fps * 40,000s = 1,200,000 > 1,000,000
        assert!(huge_seg.validate().is_err());

        // Optional calibrated sync offsets default to 0 for backward-compatible device.json files,
        // omit from JSON when 0, accept ±250 ms, and reject out-of-range values.
        let mut legacy_json: serde_json::Value = serde_json::to_value(&cfg).unwrap();
        assert!(
            legacy_json["camera"]
                .get("camera_audio_offset_ns")
                .is_none()
        );
        assert!(legacy_json["camera"].get("camera_imu_offset_ns").is_none());
        let decoded_legacy: DeviceConfig = serde_json::from_value(legacy_json.clone()).unwrap();
        assert_eq!(decoded_legacy.camera.camera_audio_offset_ns, 0);
        assert_eq!(decoded_legacy.camera.camera_imu_offset_ns, 0);

        legacy_json["camera"]["camera_audio_offset_ns"] = serde_json::json!(-12_500_000);
        legacy_json["camera"]["camera_imu_offset_ns"] = serde_json::json!(8_250_000);
        let with_offsets: DeviceConfig = serde_json::from_value(legacy_json).unwrap();
        assert!(with_offsets.validate().is_ok());
        assert_eq!(with_offsets.camera.camera_audio_offset_ns, -12_500_000);
        assert_eq!(with_offsets.camera.camera_imu_offset_ns, 8_250_000);

        for bad in [MAX_SYNC_TIME_OFFSET_NS + 1, -MAX_SYNC_TIME_OFFSET_NS - 1] {
            let mut bad_audio = cfg.clone();
            bad_audio.camera.camera_audio_offset_ns = bad;
            assert!(bad_audio.validate().is_err());

            let mut bad_imu = cfg.clone();
            bad_imu.camera.camera_imu_offset_ns = bad;
            assert!(bad_imu.validate().is_err());
        }
    }

    #[test]
    fn sto_04_validates_audio_bounds_storage_reserve_floors_and_clean_absolute_paths() {
        let cfg = sample_config();
        let settings = Settings::from_device_config(&cfg);

        // Audio sample_rate_hz bounds: 8_000..=384_000.
        for bad_rate in [0_u32, 7_999, 384_001, u32::MAX] {
            let mut c = cfg.clone();
            c.audio.sample_rate_hz = bad_rate;
            assert!(
                c.validate().is_err(),
                "config should reject rate {bad_rate}"
            );
            let mut s = settings.clone();
            s.audio.sample_rate_hz = bad_rate;
            assert!(
                s.validate().is_err(),
                "settings should reject rate {bad_rate}"
            );
        }
        for ok_rate in [MIN_AUDIO_SAMPLE_RATE_HZ, 48_000, MAX_AUDIO_SAMPLE_RATE_HZ] {
            let mut c = cfg.clone();
            c.audio.sample_rate_hz = ok_rate;
            assert!(c.validate().is_ok());
            let mut s = settings.clone();
            s.audio.sample_rate_hz = ok_rate;
            assert!(s.validate().is_ok());
        }

        // Audio channels bounds: 1..=8.
        for bad_ch in [0_u16, 9, u16::MAX] {
            let mut c = cfg.clone();
            c.audio.channels = bad_ch;
            assert!(c.validate().is_err());
            let mut s = settings.clone();
            s.audio.channels = bad_ch;
            assert!(s.validate().is_err());
        }
        for ok_ch in [MIN_AUDIO_CHANNELS, 2, MAX_AUDIO_CHANNELS] {
            let mut c = cfg.clone();
            c.audio.channels = ok_ch;
            assert!(c.validate().is_ok());
            let mut s = settings.clone();
            s.audio.channels = ok_ch;
            assert!(s.validate().is_ok());
        }

        // Audio device bounded printable ASCII without leading '-'.
        let too_long_dev = "a".repeat(MAX_AUDIO_DEVICE_LEN + 1);
        for bad_dev in [
            "-D",
            "hw:0\n",
            "hw:0\x7f",
            "hw:音频",
            "   ",
            too_long_dev.as_str(),
        ] {
            let mut c = cfg.clone();
            c.audio.device = bad_dev.to_owned();
            assert!(
                c.validate().is_err(),
                "config should reject device {bad_dev:?}"
            );
            let mut s = settings.clone();
            s.audio.device = bad_dev.to_owned();
            assert!(
                s.validate().is_err(),
                "settings should reject device {bad_dev:?}"
            );
        }

        // Storage reserve floors: non-zero minimum_available_bytes & minimum_available_inodes.
        for bad_bytes in [0_u64, MIN_STORAGE_AVAILABLE_BYTES - 1] {
            let mut c = cfg.clone();
            c.storage.minimum_available_bytes = bad_bytes;
            assert!(c.validate().is_err());
            let mut s = settings.clone();
            s.storage.minimum_available_bytes = bad_bytes;
            assert!(s.validate().is_err());
        }
        {
            let mut c = cfg.clone();
            c.storage.minimum_available_inodes = 0;
            assert!(c.validate().is_err());
            let mut s = settings.clone();
            s.storage.minimum_available_inodes = 0;
            assert!(s.validate().is_err());
        }
        {
            let mut c = cfg.clone();
            c.storage.minimum_available_bytes = MIN_STORAGE_AVAILABLE_BYTES;
            c.storage.minimum_available_inodes = MIN_STORAGE_AVAILABLE_INODES;
            assert!(c.validate().is_ok());
            let mut s = settings.clone();
            s.storage.minimum_available_bytes = MIN_STORAGE_AVAILABLE_BYTES;
            s.storage.minimum_available_inodes = MIN_STORAGE_AVAILABLE_INODES;
            assert!(s.validate().is_ok());
        }

        // All path fields must reject `..` traversal and control characters.
        let bad_paths = [
            PathBuf::from("/etc/miro-ego/../shadow"),
            PathBuf::from("/dev/video0\n"),
            PathBuf::from("/var/lib/miro-ego/\u{0085}bad"),
            PathBuf::from("relative/path"),
        ];
        for bad in &bad_paths {
            let mut c = cfg.clone();
            c.camera.device = bad.clone();
            assert!(c.validate().is_err());

            let mut c = cfg.clone();
            c.storage.mountpoint = bad.clone();
            assert!(c.validate().is_err());

            let mut c = cfg.clone();
            c.state_root = bad.clone();
            assert!(c.validate().is_err());

            let mut c = cfg.clone();
            c.camera.calibration_file = Some(bad.clone());
            assert!(c.validate().is_err());

            let mut c = cfg.clone();
            c.security = SecurityConfig::Customer {
                isolated_network: true,
                bearer_token_file: bad.clone(),
                tls_certificate_file: PathBuf::from("/etc/miro-ego/cert.pem"),
                tls_private_key_file: PathBuf::from("/etc/miro-ego/key.pem"),
                principal_id: "operator-1".to_owned(),
            };
            assert!(c.validate().is_err());

            let mut c = cfg.clone();
            c.security = SecurityConfig::Customer {
                isolated_network: true,
                bearer_token_file: PathBuf::from("/etc/miro-ego/token"),
                tls_certificate_file: bad.clone(),
                tls_private_key_file: PathBuf::from("/etc/miro-ego/key.pem"),
                principal_id: "operator-1".to_owned(),
            };
            assert!(c.validate().is_err());

            let mut c = cfg.clone();
            c.security = SecurityConfig::Customer {
                isolated_network: true,
                bearer_token_file: PathBuf::from("/etc/miro-ego/token"),
                tls_certificate_file: PathBuf::from("/etc/miro-ego/cert.pem"),
                tls_private_key_file: bad.clone(),
                principal_id: "operator-1".to_owned(),
            };
            assert!(c.validate().is_err());
        }
    }
}
