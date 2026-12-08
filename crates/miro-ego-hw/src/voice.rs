//! Factory-locked maximum-volume voice feedback controller with playback-only ALSA hardware
//! mixer enforcement (never touching capture/microphone gain), non-blocking bounded background
//! playback queue, and trait-abstracted `aplay` audio playback.

use crate::{HwError, HwResult, VoiceCue, VoiceFeedback};
use miro_ego_core::sys::fs::{read_bounded_bytes, read_bounded_json, write_bytes_atomic};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const VOICE_STATUS_SCHEMA: &str = "miro-ego.voice.v1";
pub const VOICE_SETTINGS_SCHEMA: &str = "miro-ego.voice-settings.v1";
pub const DEFAULT_VOICE_DEVICE: &str = "plughw:CARD=duplexaudio,DEV=0";
/// Factory-locked voice prompt software volume (always 100%, enabled; non-adjustable).
pub const FACTORY_LOCKED_VOICE_VOLUME: u8 = 100;
pub const MAX_VOICE_SETTINGS_BYTES: usize = 8 * 1024;
pub const MAX_WAV_ASSET_BYTES: usize = 4 * 1024 * 1024;
pub const DEFAULT_PLAYBACK_TIMEOUT: Duration = Duration::from_secs(8);
pub const DEFAULT_MIXER_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_QUEUED_VOICE_CUES: usize = 4;
const MAX_APLAY_STDERR_BYTES: usize = 512;

/// Playback-only ES8326 ALSA mixer controls maximized on RDK X5 `duplexaudio` (`0..=191` ->
/// `-95.50 dB .. 0.00 dB`, replacing the chip power-on default `151` / `-20.0 dB`).
/// Strictly excludes all capture / ADC / PGA / ALC controls so microphone recording gain is never touched.
pub const ES8326_PLAYBACK_CONTROLS: &[(&str, &str)] = &[
    ("DAC Playback Volume", "191"),
    ("HPL Playback Volume", "191"),
    ("HPR Playback Volume", "191"),
    ("SPKL Playback Volume", "191"),
    ("SPKR Playback Volume", "191"),
];

/// Complete list of supported [`VoiceCue`] variants bundled under `share/voice/`.
pub const ALL_VOICE_CUES: &[VoiceCue] = &[
    VoiceCue::DeviceReady,
    VoiceCue::ClockRequired,
    VoiceCue::RecordingStarted,
    VoiceCue::RecordingStopped,
    VoiceCue::StartFailed,
    VoiceCue::SaveFailed,
    VoiceCue::StorageLow,
    VoiceCue::ErrorAlert,
];

/// Public voice status matching OpenAPI `VoiceStatus` (`miro-ego.voice.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceStatus {
    pub schema: String,
    pub enabled: bool,
    pub volume: u8,
}

/// Persisted voice configuration stored atomically on the system disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VoiceSettings {
    pub schema: String,
    pub enabled: bool,
    pub volume: u8,
}

impl Default for VoiceSettings {
    fn default() -> Self {
        Self::factory_locked()
    }
}

impl VoiceSettings {
    /// Authoritative factory-locked voice configuration: always enabled at maximum volume (`100`).
    pub fn factory_locked() -> Self {
        Self {
            schema: VOICE_SETTINGS_SCHEMA.to_owned(),
            enabled: true,
            volume: FACTORY_LOCKED_VOICE_VOLUME,
        }
    }

    pub fn validate(&self) -> HwResult<()> {
        if self.schema != VOICE_SETTINGS_SCHEMA {
            return Err(HwError::Io {
                message: format!(
                    "voice settings schema must be {VOICE_SETTINGS_SCHEMA}, got {}",
                    self.schema
                ),
            });
        }
        if self.volume > 100 {
            return Err(HwError::Io {
                message: format!("voice volume must be in 0..=100, got {}", self.volume),
            });
        }
        Ok(())
    }

    pub fn to_status(&self) -> VoiceStatus {
        VoiceStatus {
            schema: VOICE_STATUS_SCHEMA.to_owned(),
            enabled: self.enabled,
            volume: self.volume,
        }
    }
}

/// Trait-abstracted WAV audio playback backend (`aplay` in production, mock in tests).
pub trait AudioPlayer: Send + Sync {
    fn play_wav(&self, device: &str, wav_bytes: &[u8], timeout: Duration) -> HwResult<()>;

    /// Cooperative cancellable playback invoked by [`VoiceController`] so [`VoiceController::close`]
    /// can interrupt an in-flight `aplay` subprocess promptly instead of stalling up to 8 seconds.
    fn play_wav_cancellable(
        &self,
        device: &str,
        wav_bytes: &[u8],
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> HwResult<()> {
        if cancel.load(Ordering::Acquire) {
            return Ok(());
        }
        self.play_wav(device, wav_bytes, timeout)
    }
}

/// Real ALSA `aplay` backend piping scaled PCM16 WAV bytes on stdin with a bounded timeout.
#[derive(Debug, Clone)]
pub struct AplayAudioPlayer {
    aplay_bin: PathBuf,
}

impl Default for AplayAudioPlayer {
    fn default() -> Self {
        Self {
            aplay_bin: PathBuf::from("/usr/bin/aplay"),
        }
    }
}

impl AplayAudioPlayer {
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            aplay_bin: path.into(),
        }
    }

    fn play_wav_with_cancel(
        &self,
        device: &str,
        wav_bytes: &[u8],
        timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> HwResult<()> {
        validate_alsa_device(device)?;
        if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
            return Ok(());
        }
        let mut cmd = Command::new(&self.aplay_bin);
        cmd.args(["-q", "-D", device, "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HwError::Unavailable {
                    message: format!("aplay binary unavailable: {}", self.aplay_bin.display()),
                }
            } else {
                HwError::Io {
                    message: format!("failed to spawn aplay: {err}"),
                }
            }
        })?;

        let stdin_pipe = child.stdin.take();
        let stderr_pipe = child.stderr.take();
        let payload = wav_bytes.to_vec();
        let writer_handle = std::thread::spawn(move || -> Result<(), std::io::Error> {
            if let Some(mut stdin) = stdin_pipe {
                for chunk in payload.chunks(16 * 1024) {
                    stdin.write_all(chunk)?;
                }
                stdin.flush()?;
            }
            Ok(())
        });
        let stderr_handle = std::thread::spawn(move || -> String {
            let Some(mut stderr) = stderr_pipe else {
                return String::new();
            };
            let mut captured = Vec::new();
            let mut buf = [0u8; 256];
            loop {
                match stderr.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if captured.len() < MAX_APLAY_STDERR_BYTES {
                            let take = (MAX_APLAY_STDERR_BYTES - captured.len()).min(n);
                            captured.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&captured).trim().to_owned()
        });

        let deadline = Instant::now() + timeout;
        loop {
            if cancel.is_some_and(|flag| flag.load(Ordering::Acquire)) {
                kill_child_process_group(&mut child);
                let _ = writer_handle.join();
                let _ = stderr_handle.join();
                return Ok(());
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    let write_res = writer_handle.join().unwrap_or_else(|_| {
                        Err(std::io::Error::other("aplay stdin writer thread panicked"))
                    });
                    let stderr_text = stderr_handle.join().unwrap_or_default();
                    if status.success() {
                        if let Err(err) = write_res {
                            return Err(HwError::Io {
                                message: format!("failed writing WAV bytes to aplay stdin: {err}"),
                            });
                        }
                        return Ok(());
                    }
                    let detail = if stderr_text.is_empty() {
                        format!("aplay exited with status {:?}", status.code())
                    } else {
                        format!(
                            "aplay exited with status {:?}: {stderr_text}",
                            status.code()
                        )
                    };
                    return Err(HwError::Io { message: detail });
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        kill_child_process_group(&mut child);
                        let _ = writer_handle.join();
                        let _ = stderr_handle.join();
                        return Err(HwError::Io {
                            message: "aplay playback timed out".to_owned(),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(err) => {
                    kill_child_process_group(&mut child);
                    let _ = writer_handle.join();
                    let _ = stderr_handle.join();
                    return Err(HwError::Io {
                        message: format!("failed waiting on aplay: {err}"),
                    });
                }
            }
        }
    }
}

fn validate_alsa_device(device: &str) -> HwResult<()> {
    if device.is_empty() || device.starts_with('-') || device.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(HwError::Io {
            message: format!("invalid ALSA audio device string: {device:?}"),
        });
    }
    Ok(())
}

/// Extract a validated ALSA card selector (e.g. `"duplexaudio"` or `"0"`) from an ALSA PCM device
/// string such as `"plughw:CARD=duplexaudio,DEV=0"`, `"hw:CARD=duplexaudio"`, or `"plughw:0,0"`.
pub fn extract_alsa_card_selector(audio_device: &str) -> Option<String> {
    let (_, params) = audio_device.split_once(':')?;
    let candidate = if let Some(card_part) = params
        .split(',')
        .find_map(|seg| seg.trim().strip_prefix("CARD="))
    {
        card_part.trim()
    } else {
        let first = params.split(',').next()?.trim();
        if first.contains('=') {
            return None;
        }
        first
    };
    if candidate.is_empty()
        || candidate.len() > 64
        || candidate.starts_with('-')
        || !candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return None;
    }
    Some(candidate.to_owned())
}

/// Trait-abstracted playback-only ALSA hardware mixer enforcer (never touches capture/mic gain).
pub trait PlaybackMixerEnforcer: Send + Sync {
    fn enforce_max_playback(&self, audio_device: &str, timeout: Duration) -> HwResult<()>;
}

/// No-op mixer enforcer used in unit tests without hardware ALSA devices.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopPlaybackMixerEnforcer;

impl PlaybackMixerEnforcer for NoopPlaybackMixerEnforcer {
    fn enforce_max_playback(&self, _audio_device: &str, _timeout: Duration) -> HwResult<()> {
        Ok(())
    }
}

/// Real ALSA `amixer` playback-only enforcer locking ES8326 `duplexaudio` playback controls
/// (`DAC`/`HPL`/`HPR`/`SPKL`/`SPKR Playback Volume`) to `191` (`0.00 dB`) without touching any
/// capture/microphone gain control.
#[derive(Debug, Clone)]
pub struct AmixerPlaybackEnforcer {
    amixer_bin: PathBuf,
}

impl Default for AmixerPlaybackEnforcer {
    fn default() -> Self {
        Self {
            amixer_bin: PathBuf::from("/usr/bin/amixer"),
        }
    }
}

impl AmixerPlaybackEnforcer {
    pub fn with_binary(path: impl Into<PathBuf>) -> Self {
        Self {
            amixer_bin: path.into(),
        }
    }

    fn run_cset(
        &self,
        card: &str,
        control_name: &str,
        value: &str,
        deadline: Instant,
    ) -> HwResult<()> {
        let now = Instant::now();
        if now >= deadline {
            return Err(HwError::Io {
                message: "amixer playback enforcement timed out".to_owned(),
            });
        }
        let mut cmd = Command::new(&self.amixer_bin);
        cmd.args([
            "-c",
            card,
            "-q",
            "cset",
            &format!("name={control_name}"),
            value,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let mut child = cmd.spawn().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                HwError::Unavailable {
                    message: format!("amixer binary unavailable: {}", self.amixer_bin.display()),
                }
            } else {
                HwError::Io {
                    message: format!("failed to spawn amixer: {err}"),
                }
            }
        })?;
        let stderr_pipe = child.stderr.take();
        let stderr_handle = std::thread::spawn(move || -> String {
            let Some(mut stderr) = stderr_pipe else {
                return String::new();
            };
            let mut captured = Vec::new();
            let mut buf = [0u8; 256];
            loop {
                match stderr.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if captured.len() < MAX_APLAY_STDERR_BYTES {
                            let take = (MAX_APLAY_STDERR_BYTES - captured.len()).min(n);
                            captured.extend_from_slice(&buf[..take]);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&captured).trim().to_owned()
        });
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let stderr_text = stderr_handle.join().unwrap_or_default();
                    if status.success() {
                        return Ok(());
                    }
                    let lower = stderr_text.to_ascii_lowercase();
                    if lower.contains("invalid card")
                        || lower.contains("no such file")
                        || lower.contains("cannot find")
                    {
                        return Err(HwError::Unavailable {
                            message: if stderr_text.is_empty() {
                                format!(
                                    "amixer control {control_name:?} unavailable on card {card}"
                                )
                            } else {
                                stderr_text
                            },
                        });
                    }
                    return Err(HwError::Io {
                        message: if stderr_text.is_empty() {
                            format!(
                                "amixer cset {control_name:?} exited with status {:?}",
                                status.code()
                            )
                        } else {
                            format!(
                                "amixer cset {control_name:?} exited with status {:?}: {stderr_text}",
                                status.code()
                            )
                        },
                    });
                }
                Ok(None) => {
                    if Instant::now() >= deadline {
                        kill_child_process_group(&mut child);
                        let _ = stderr_handle.join();
                        return Err(HwError::Io {
                            message: format!("amixer cset {control_name:?} timed out"),
                        });
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    kill_child_process_group(&mut child);
                    let _ = stderr_handle.join();
                    return Err(HwError::Io {
                        message: format!("failed waiting on amixer: {err}"),
                    });
                }
            }
        }
    }
}

impl PlaybackMixerEnforcer for AmixerPlaybackEnforcer {
    fn enforce_max_playback(&self, audio_device: &str, timeout: Duration) -> HwResult<()> {
        validate_alsa_device(audio_device)?;
        let Some(card) = extract_alsa_card_selector(audio_device) else {
            return Ok(());
        };
        let deadline = Instant::now() + timeout.max(Duration::from_millis(100));
        let mut applied = 0_usize;
        let mut first_err: Option<HwError> = None;
        for &(control_name, value) in ES8326_PLAYBACK_CONTROLS {
            match self.run_cset(&card, control_name, value, deadline) {
                Ok(()) => applied += 1,
                Err(err) => {
                    let is_card_missing = matches!(&err, HwError::Unavailable { message } if message.to_ascii_lowercase().contains("invalid card") || message.contains("amixer binary unavailable"));
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                    if is_card_missing {
                        break;
                    }
                }
            }
        }
        if applied > 0 {
            return Ok(());
        }
        Err(first_err.unwrap_or_else(|| HwError::Unavailable {
            message: format!("no playback mixer controls applied for card {card}"),
        }))
    }
}

impl AudioPlayer for AplayAudioPlayer {
    fn play_wav(&self, device: &str, wav_bytes: &[u8], timeout: Duration) -> HwResult<()> {
        self.play_wav_with_cancel(device, wav_bytes, timeout, None)
    }

    fn play_wav_cancellable(
        &self,
        device: &str,
        wav_bytes: &[u8],
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> HwResult<()> {
        self.play_wav_with_cancel(device, wav_bytes, timeout, Some(cancel))
    }
}

fn kill_child_process_group(child: &mut std::process::Child) {
    #[cfg(unix)]
    if let Ok(pid) = libc::pid_t::try_from(child.id()) {
        if pid > 0 {
            // SAFETY: `child` was placed in its own process group (`process_group(0)`),
            // so `-pid` targets only `aplay` and any descendants holding the stdin pipe.
            let _ = unsafe { libc::kill(-pid, libc::SIGKILL) };
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

/// Map a [`VoiceCue`] to its bundled `.wav` filename stem.
pub fn cue_asset_filename(cue: VoiceCue) -> &'static str {
    match cue {
        VoiceCue::DeviceReady => "device_ready.wav",
        VoiceCue::ClockRequired => "clock_required.wav",
        VoiceCue::RecordingStarted => "recording_started.wav",
        VoiceCue::RecordingStopped => "recording_stopped.wav",
        VoiceCue::StartFailed => "start_failed.wav",
        VoiceCue::SaveFailed => "save_failed.wav",
        VoiceCue::StorageLow => "storage_low.wav",
        VoiceCue::ErrorAlert => "error_alert.wav",
    }
}

/// Scale PCM16 little-endian WAV audio samples by `volume` (0..=100) without touching
/// the ALSA mixer or capture gain.
pub fn scale_pcm16_wav(wav_bytes: &[u8], volume: u8) -> HwResult<Vec<u8>> {
    if volume > 100 {
        return Err(HwError::Io {
            message: format!("invalid voice volume: {volume}"),
        });
    }
    if wav_bytes.len() < 44 || &wav_bytes[0..4] != b"RIFF" || &wav_bytes[8..12] != b"WAVE" {
        return Err(HwError::Io {
            message: "voice asset is not a valid RIFF/WAVE file".to_owned(),
        });
    }

    let mut out = wav_bytes.to_vec();
    let mut offset = 12_usize;
    let mut fmt_valid = false;
    let mut found_data = false;

    while offset + 8 <= out.len() {
        let chunk_id = [
            out[offset],
            out[offset + 1],
            out[offset + 2],
            out[offset + 3],
        ];
        let chunk_size = u32::from_le_bytes([
            out[offset + 4],
            out[offset + 5],
            out[offset + 6],
            out[offset + 7],
        ]) as usize;
        let data_start = offset + 8;
        let Some(data_end) = data_start.checked_add(chunk_size) else {
            return Err(HwError::Io {
                message: "corrupt WAV chunk length".to_owned(),
            });
        };
        if data_end > out.len() {
            return Err(HwError::Io {
                message: "truncated WAV chunk payload".to_owned(),
            });
        }

        if &chunk_id == b"fmt " {
            if chunk_size < 16 {
                return Err(HwError::Io {
                    message: "WAV fmt chunk too short".to_owned(),
                });
            }
            let audio_format = u16::from_le_bytes([out[data_start], out[data_start + 1]]);
            let bits_per_sample = u16::from_le_bytes([out[data_start + 14], out[data_start + 15]]);
            if audio_format != 1 || bits_per_sample != 16 {
                return Err(HwError::Io {
                    message: "voice asset must be uncompressed PCM16".to_owned(),
                });
            }
            fmt_valid = true;
        } else if &chunk_id == b"data" {
            if !fmt_valid {
                return Err(HwError::Io {
                    message: "WAV data chunk appeared before valid PCM16 fmt chunk".to_owned(),
                });
            }
            if chunk_size % 2 != 0 {
                return Err(HwError::Io {
                    message: "PCM16 WAV data chunk has odd byte length".to_owned(),
                });
            }
            if volume != 100 {
                let scale = i32::from(volume);
                for pair in out[data_start..data_end].chunks_exact_mut(2) {
                    let sample = i16::from_le_bytes([pair[0], pair[1]]);
                    let scaled = ((i32::from(sample) * scale) / 100)
                        .clamp(i32::from(i16::MIN), i32::from(i16::MAX))
                        as i16;
                    let bytes = scaled.to_le_bytes();
                    pair[0] = bytes[0];
                    pair[1] = bytes[1];
                }
            }
            found_data = true;
        }

        // RIFF chunks are word-aligned (pad byte when chunk_size is odd).
        let padded = chunk_size + (chunk_size & 1);
        offset = match data_start.checked_add(padded) {
            Some(next) => next,
            None => break,
        };
    }

    if !fmt_valid || !found_data {
        return Err(HwError::Io {
            message: "WAV file missing required PCM16 fmt/data chunks".to_owned(),
        });
    }
    Ok(out)
}

struct VoiceQueueState {
    queue: VecDeque<(VoiceCue, u8)>,
    playing: bool,
    closed: bool,
}

struct VoiceWorkerShared {
    audio_device: String,
    assets_dir: PathBuf,
    playback_timeout_ms: AtomicU64,
    cancel: AtomicBool,
    player: Arc<dyn AudioPlayer>,
    mixer_enforcer: Arc<dyn PlaybackMixerEnforcer>,
    state: Mutex<VoiceQueueState>,
    work_cv: Condvar,
    idle_cv: Condvar,
}

fn enforce_hardware_playback_max_best_effort(shared: &VoiceWorkerShared) {
    if shared.cancel.load(Ordering::Acquire) {
        return;
    }
    if let Err(err) = shared
        .mixer_enforcer
        .enforce_max_playback(&shared.audio_device, DEFAULT_MIXER_TIMEOUT)
    {
        if !matches!(err, HwError::Unavailable { .. }) {
            eprintln!("miro-ego-voice: playback mixer warning: {err}");
        }
    }
}

fn execute_single_cue(shared: &VoiceWorkerShared, cue: VoiceCue, volume: u8) -> HwResult<()> {
    if shared.cancel.load(Ordering::Acquire) {
        return Ok(());
    }
    enforce_hardware_playback_max_best_effort(shared);
    if shared.cancel.load(Ordering::Acquire) {
        return Ok(());
    }
    let asset_path = shared.assets_dir.join(cue_asset_filename(cue));
    let raw_wav = read_bounded_bytes(&asset_path, MAX_WAV_ASSET_BYTES).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            HwError::Unavailable {
                message: format!("voice asset missing: {}", asset_path.display()),
            }
        } else {
            HwError::Io {
                message: format!("failed to read voice asset {}: {err}", asset_path.display()),
            }
        }
    })?;
    let scaled = scale_pcm16_wav(&raw_wav, volume)?;
    let timeout = Duration::from_millis(shared.playback_timeout_ms.load(Ordering::Acquire).max(1));
    shared
        .player
        .play_wav_cancellable(&shared.audio_device, &scaled, timeout, &shared.cancel)
}

/// Thread-safe factory-locked voice feedback controller with playback-only ALSA hardware mixer
/// enforcement and non-blocking serialized background audio playback.
pub struct VoiceController {
    _settings_path: PathBuf,
    settings: Mutex<VoiceSettings>,
    shared: Arc<VoiceWorkerShared>,
    worker_handle: Mutex<Option<JoinHandle<()>>>,
}

impl VoiceController {
    pub fn open(
        audio_device: impl Into<String>,
        assets_dir: impl Into<PathBuf>,
        settings_path: impl Into<PathBuf>,
        player: Arc<dyn AudioPlayer>,
    ) -> HwResult<Self> {
        Self::open_with_mixer_enforcer(
            audio_device,
            assets_dir,
            settings_path,
            player,
            Arc::new(NoopPlaybackMixerEnforcer),
        )
    }

    pub fn open_with_mixer_enforcer(
        audio_device: impl Into<String>,
        assets_dir: impl Into<PathBuf>,
        settings_path: impl Into<PathBuf>,
        player: Arc<dyn AudioPlayer>,
        mixer_enforcer: Arc<dyn PlaybackMixerEnforcer>,
    ) -> HwResult<Self> {
        let audio_device = audio_device.into();
        validate_alsa_device(&audio_device)?;
        let settings_path = settings_path.into();
        let locked = VoiceSettings::factory_locked();
        let needs_heal = match fs::symlink_metadata(&settings_path) {
            Ok(_) => {
                let loaded: VoiceSettings =
                    read_bounded_json(&settings_path, MAX_VOICE_SETTINGS_BYTES, 8).map_err(
                        |err| HwError::Io {
                            message: format!(
                                "failed to read voice settings {}: {err}",
                                settings_path.display()
                            ),
                        },
                    )?;
                loaded.validate()?;
                loaded != locked
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
            Err(err) => {
                return Err(HwError::Io {
                    message: format!(
                        "failed to inspect voice settings {}: {err}",
                        settings_path.display()
                    ),
                });
            }
        };
        if needs_heal {
            // Heal any legacy or missing voice.json on disk to factory-locked maximum (100%, enabled).
            let _ = persist_voice_settings(&settings_path, &locked);
        }

        let shared = Arc::new(VoiceWorkerShared {
            audio_device,
            assets_dir: assets_dir.into(),
            playback_timeout_ms: AtomicU64::new(DEFAULT_PLAYBACK_TIMEOUT.as_millis() as u64),
            cancel: AtomicBool::new(false),
            player,
            mixer_enforcer,
            state: Mutex::new(VoiceQueueState {
                queue: VecDeque::with_capacity(MAX_QUEUED_VOICE_CUES),
                playing: false,
                closed: false,
            }),
            work_cv: Condvar::new(),
            idle_cv: Condvar::new(),
        });

        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("miro-ego-voice".to_owned())
            .spawn(move || {
                // Enforce hardware ES8326 playback max immediately on startup without blocking
                // daemon HTTP bind or capture readiness.
                enforce_hardware_playback_max_best_effort(&worker_shared);
                loop {
                    let next_item = {
                        let mut guard = worker_shared
                            .state
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        while guard.queue.is_empty() && !guard.closed {
                            guard = worker_shared
                                .work_cv
                                .wait(guard)
                                .unwrap_or_else(PoisonError::into_inner);
                        }
                        if guard.closed && guard.queue.is_empty() {
                            break;
                        }
                        let item = guard.queue.pop_front();
                        if item.is_some() {
                            guard.playing = true;
                        }
                        item
                    };

                    if let Some((cue, vol)) = next_item {
                        if let Err(err) = execute_single_cue(&worker_shared, cue, vol) {
                            eprintln!("miro-ego-voice: playback warning for {cue:?}: {err}");
                        }
                        let mut guard = worker_shared
                            .state
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner);
                        guard.playing = false;
                        if guard.queue.is_empty() {
                            worker_shared.idle_cv.notify_all();
                        }
                    }
                }
                let mut guard = worker_shared
                    .state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.playing = false;
                worker_shared.idle_cv.notify_all();
            })
            .map_err(|err| HwError::Io {
                message: format!("failed to spawn voice worker thread: {err}"),
            })?;

        Ok(Self {
            _settings_path: settings_path,
            settings: Mutex::new(locked),
            shared,
            worker_handle: Mutex::new(Some(handle)),
        })
    }

    pub fn with_playback_timeout(self, timeout: Duration) -> Self {
        let ms = u64::try_from(timeout.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.shared.playback_timeout_ms.store(ms, Ordering::Release);
        self
    }

    /// Wait up to `timeout` for all queued voice cues and any in-flight playback to finish.
    pub fn flush(&self, timeout: Duration) -> HwResult<()> {
        let deadline = Instant::now() + timeout;
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while !guard.queue.is_empty() || guard.playing {
            let now = Instant::now();
            if now >= deadline {
                return Err(HwError::Io {
                    message: "timed out flushing voice cue queue".to_owned(),
                });
            }
            let wait_dur = deadline.saturating_duration_since(now);
            let (next, _) = self
                .shared
                .idle_cv
                .wait_timeout(guard, wait_dur)
                .unwrap_or_else(PoisonError::into_inner);
            guard = next;
        }
        Ok(())
    }

    /// Clear pending queued cues, cancel any in-flight `aplay` subprocess, and shut down
    /// the background voice playback thread cleanly.
    pub fn close(&self) {
        self.shared.cancel.store(true, Ordering::Release);
        {
            let mut guard = self
                .shared
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            guard.closed = true;
            guard.queue.clear();
            self.shared.work_cv.notify_all();
            self.shared.idle_cv.notify_all();
        }
        let handle = self
            .worker_handle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(h) = handle {
            let _ = h.join();
        }
    }

    pub fn status(&self) -> HwResult<VoiceStatus> {
        let guard = self.settings.lock().map_err(|_| HwError::Io {
            message: "voice settings mutex poisoned".to_owned(),
        })?;
        Ok(guard.to_status())
    }

    /// Voice volume is factory-locked at maximum (100%) and cannot be modified by any caller.
    pub fn set_volume(&self, _volume: u8) -> HwResult<VoiceStatus> {
        Err(HwError::Locked {
            message:
                "voice prompt volume is factory-locked at maximum (100%) and cannot be modified"
                    .to_owned(),
        })
    }

    /// Voice feedback is factory-locked enabled at maximum volume (100%) and cannot be disabled.
    pub fn set_enabled(&self, _enabled: bool) -> HwResult<VoiceStatus> {
        Err(HwError::Locked {
            message:
                "voice prompt output is factory-locked enabled at maximum volume (100%) and cannot be modified"
                    .to_owned(),
        })
    }
}

impl Drop for VoiceController {
    fn drop(&mut self) {
        self.close();
    }
}

impl VoiceFeedback for VoiceController {
    fn play_cue(&self, cue: VoiceCue) -> HwResult<()> {
        let volume = FACTORY_LOCKED_VOICE_VOLUME;
        let mut guard = self
            .shared
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.closed {
            return Err(HwError::Unavailable {
                message: "voice controller is closed".to_owned(),
            });
        }
        if let Some((last_cue, last_vol)) = guard.queue.back_mut() {
            if *last_cue == cue {
                *last_vol = volume;
                self.shared.work_cv.notify_one();
                return Ok(());
            }
        }
        if guard.queue.len() >= MAX_QUEUED_VOICE_CUES {
            let _ = guard.queue.pop_front();
        }
        guard.queue.push_back((cue, volume));
        self.shared.work_cv.notify_one();
        Ok(())
    }
}

fn persist_voice_settings(path: &Path, settings: &VoiceSettings) -> HwResult<()> {
    settings.validate()?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| HwError::Io {
                message: format!(
                    "failed to create voice settings dir {}: {err}",
                    parent.display()
                ),
            })?;
        }
    }
    let mut bytes = serde_json::to_vec_pretty(settings).map_err(|err| HwError::Io {
        message: format!("failed to serialize voice settings: {err}"),
    })?;
    bytes.push(b'\n');
    write_bytes_atomic(path, &bytes, 0o640, true).map_err(|err| HwError::Io {
        message: format!("failed to write voice settings {}: {err}", path.display()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_pcm16_wav(samples: &[i16]) -> Vec<u8> {
        let data_len = (samples.len() * 2) as u32;
        let riff_len = 36 + data_len;
        let mut buf = Vec::with_capacity(44 + data_len as usize);
        buf.extend_from_slice(b"RIFF");
        buf.extend_from_slice(&riff_len.to_le_bytes());
        buf.extend_from_slice(b"WAVE");
        buf.extend_from_slice(b"fmt ");
        buf.extend_from_slice(&16u32.to_le_bytes());
        buf.extend_from_slice(&1u16.to_le_bytes()); // PCM
        buf.extend_from_slice(&1u16.to_le_bytes()); // mono
        buf.extend_from_slice(&16000u32.to_le_bytes()); // sample rate
        buf.extend_from_slice(&32000u32.to_le_bytes()); // byte rate
        buf.extend_from_slice(&2u16.to_le_bytes()); // block align
        buf.extend_from_slice(&16u16.to_le_bytes()); // bits per sample
        buf.extend_from_slice(b"data");
        buf.extend_from_slice(&data_len.to_le_bytes());
        for &s in samples {
            buf.extend_from_slice(&s.to_le_bytes());
        }
        buf
    }

    struct RecordingPlayer {
        played: Mutex<Vec<(String, Vec<u8>)>>,
    }

    impl AudioPlayer for RecordingPlayer {
        fn play_wav(&self, device: &str, wav_bytes: &[u8], _timeout: Duration) -> HwResult<()> {
            self.played
                .lock()
                .unwrap()
                .push((device.to_owned(), wav_bytes.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn factory_locks_volume_to_max_overrides_legacy_file_and_enforces_playback_mixer() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-voice-test-{}-{unique}",
            std::process::id()
        ));
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap();
        let wav = make_pcm16_wav(&[1000, -2000, 10000, -10000]);
        fs::write(assets.join("recording_started.wav"), &wav).unwrap();

        // Seed a legacy muted/attenuated voice.json on disk; opening MUST override & heal it to 100%.
        let settings_path = dir.join("voice.json");
        fs::write(
            &settings_path,
            br#"{"schema":"miro-ego.voice-settings.v1","enabled":false,"volume":25}"#,
        )
        .unwrap();

        let mixer_calls = Arc::new(AtomicUsize::new(0));
        struct CountingMixerEnforcer(Arc<AtomicUsize>);
        impl PlaybackMixerEnforcer for CountingMixerEnforcer {
            fn enforce_max_playback(&self, device: &str, _timeout: Duration) -> HwResult<()> {
                assert_eq!(device, DEFAULT_VOICE_DEVICE);
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let player = Arc::new(RecordingPlayer {
            played: Mutex::new(Vec::new()),
        });
        let ctrl = VoiceController::open_with_mixer_enforcer(
            DEFAULT_VOICE_DEVICE,
            &assets,
            &settings_path,
            player.clone(),
            Arc::new(CountingMixerEnforcer(Arc::clone(&mixer_calls))),
        )
        .unwrap();

        // Factory-locked at enabled=true, volume=100; legacy file healed on disk.
        let expected = VoiceStatus {
            schema: VOICE_STATUS_SCHEMA.to_owned(),
            enabled: true,
            volume: FACTORY_LOCKED_VOICE_VOLUME,
        };
        assert_eq!(ctrl.status().unwrap(), expected);
        let healed: VoiceSettings =
            serde_json::from_slice(&fs::read(&settings_path).unwrap()).unwrap();
        assert_eq!(healed, VoiceSettings::factory_locked());

        // Any attempt to change volume or disable MUST be rejected with HwError::Locked.
        for candidate in [0_u8, 50, 80, 100, 101] {
            let err = ctrl.set_volume(candidate).unwrap_err();
            assert!(
                matches!(err, HwError::Locked { .. }),
                "expected HwError::Locked for set_volume({candidate}), got {err:?}"
            );
        }
        assert!(matches!(
            ctrl.set_enabled(false).unwrap_err(),
            HwError::Locked { .. }
        ));
        assert!(matches!(
            ctrl.set_enabled(true).unwrap_err(),
            HwError::Locked { .. }
        ));
        assert_eq!(ctrl.status().unwrap(), expected);

        // Plays unattenuated 100% samples and enforces hardware playback mixer max.
        ctrl.play_cue(VoiceCue::RecordingStarted).unwrap();
        ctrl.flush(Duration::from_secs(2)).unwrap();
        {
            let played = player.played.lock().unwrap();
            assert_eq!(played.len(), 1);
            assert_eq!(played[0].0, DEFAULT_VOICE_DEVICE);
            let data = &played[0].1[44..];
            let samples: Vec<i16> = data
                .chunks_exact(2)
                .map(|c| i16::from_le_bytes([c[0], c[1]]))
                .collect();
            assert_eq!(samples, vec![1000, -2000, 10000, -10000]);
        }
        assert!(
            mixer_calls.load(Ordering::SeqCst) >= 2,
            "mixer enforcer should run on startup and before playback"
        );

        drop(ctrl);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn amixer_enforcer_sets_playback_only_controls_and_never_touches_capture() {
        assert_eq!(
            extract_alsa_card_selector("plughw:CARD=duplexaudio,DEV=0").as_deref(),
            Some("duplexaudio")
        );
        assert_eq!(
            extract_alsa_card_selector("hw:CARD=duplexaudio").as_deref(),
            Some("duplexaudio")
        );
        assert_eq!(
            extract_alsa_card_selector("plughw:0,0").as_deref(),
            Some("0")
        );
        assert_eq!(extract_alsa_card_selector("default"), None);
        assert_eq!(extract_alsa_card_selector("hw:CARD=-evil,DEV=0"), None);
        assert_eq!(extract_alsa_card_selector("hw:CARD=bad;cmd,DEV=0"), None);

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-amixer-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("amixer.log");
        let script = dir.join("mock-amixer.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho \"$*\" >> \"{}\"\nexit 0\n",
                log_file.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let enforcer = AmixerPlaybackEnforcer::with_binary(&script);
        enforcer
            .enforce_max_playback(DEFAULT_VOICE_DEVICE, Duration::from_secs(2))
            .unwrap();
        let log = fs::read_to_string(&log_file).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        assert_eq!(lines.len(), ES8326_PLAYBACK_CONTROLS.len());
        assert!(lines.contains(&"-c duplexaudio -q cset name=DAC Playback Volume 191"));
        assert!(lines.contains(&"-c duplexaudio -q cset name=SPKL Playback Volume 191"));
        assert!(lines.contains(&"-c duplexaudio -q cset name=SPKR Playback Volume 191"));
        assert!(
            !log.contains("ADC")
                && !log.contains("Capture")
                && !log.contains("PGA")
                && !log.contains("ALC"),
            "playback mixer enforcer must NEVER touch capture/mic controls: {log}"
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn play_cue_enqueues_non_blocking_and_serializes_audio_playback() {
        struct SlowSerialPlayer {
            active: AtomicUsize,
            max_concurrent: AtomicUsize,
            total_played: AtomicUsize,
        }
        impl AudioPlayer for SlowSerialPlayer {
            fn play_wav(
                &self,
                _device: &str,
                _wav_bytes: &[u8],
                _timeout: Duration,
            ) -> HwResult<()> {
                let cur = self.active.fetch_add(1, Ordering::SeqCst) + 1;
                let _ = self.max_concurrent.fetch_max(cur, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(80));
                self.active.fetch_sub(1, Ordering::SeqCst);
                self.total_played.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
        }

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-voice-async-{}-{unique}",
            std::process::id()
        ));
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap();
        let wav = make_pcm16_wav(&[1000, -1000]);
        for cue in [
            VoiceCue::DeviceReady,
            VoiceCue::RecordingStarted,
            VoiceCue::RecordingStopped,
        ] {
            fs::write(assets.join(cue_asset_filename(cue)), &wav).unwrap();
        }

        let player = Arc::new(SlowSerialPlayer {
            active: AtomicUsize::new(0),
            max_concurrent: AtomicUsize::new(0),
            total_played: AtomicUsize::new(0),
        });
        let ctrl = VoiceController::open(
            DEFAULT_VOICE_DEVICE,
            &assets,
            dir.join("voice.json"),
            player.clone(),
        )
        .unwrap();

        let started = Instant::now();
        ctrl.play_cue(VoiceCue::DeviceReady).unwrap();
        ctrl.play_cue(VoiceCue::RecordingStarted).unwrap();
        ctrl.play_cue(VoiceCue::RecordingStopped).unwrap();
        // Caller thread MUST NOT block waiting for the 3 × 80ms = 240ms playbacks!
        assert!(started.elapsed() < Duration::from_millis(40));

        ctrl.flush(Duration::from_secs(3)).unwrap();
        assert_eq!(player.max_concurrent.load(Ordering::SeqCst), 1);
        assert_eq!(player.total_played.load(Ordering::SeqCst), 3);

        ctrl.close();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn aplay_player_streams_large_wav_without_pipe_deadlock_on_timeout() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-aplay-timeout-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("hang-aplay.sh");
        fs::write(&script, b"#!/bin/sh\nsleep 10\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // 256 KiB WAV (> 64 KiB Linux pipe capacity) against a child that never reads stdin.
        let large_wav = make_pcm16_wav(&vec![1234i16; 131_072]);
        let player = AplayAudioPlayer::with_binary(&script);
        let started = Instant::now();
        let err = player
            .play_wav(DEFAULT_VOICE_DEVICE, &large_wav, Duration::from_millis(120))
            .unwrap_err();
        assert!(err.to_string().contains("timed out"));
        assert!(started.elapsed() < Duration::from_secs(2));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn close_discards_pending_cues_and_rejects_invalid_alsa_device() {
        struct SlowPlayer;
        impl AudioPlayer for SlowPlayer {
            fn play_wav(
                &self,
                _device: &str,
                _wav_bytes: &[u8],
                _timeout: Duration,
            ) -> HwResult<()> {
                std::thread::sleep(Duration::from_millis(150));
                Ok(())
            }
        }

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-voice-close-{}-{unique}",
            std::process::id()
        ));
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap();
        let wav = make_pcm16_wav(&[100, -100]);
        for cue in [
            VoiceCue::DeviceReady,
            VoiceCue::RecordingStarted,
            VoiceCue::RecordingStopped,
            VoiceCue::StorageLow,
        ] {
            fs::write(assets.join(cue_asset_filename(cue)), &wav).unwrap();
        }

        assert!(
            VoiceController::open(
                "-evil",
                &assets,
                dir.join("voice.json"),
                Arc::new(SlowPlayer),
            )
            .is_err()
        );
        assert!(
            VoiceController::open(
                "hw:0\n",
                &assets,
                dir.join("voice.json"),
                Arc::new(SlowPlayer),
            )
            .is_err()
        );
        assert!(
            AplayAudioPlayer::default()
                .play_wav("-D", &wav, Duration::from_millis(10))
                .is_err()
        );

        let ctrl = VoiceController::open(
            DEFAULT_VOICE_DEVICE,
            &assets,
            dir.join("voice.json"),
            Arc::new(SlowPlayer),
        )
        .unwrap();
        ctrl.play_cue(VoiceCue::DeviceReady).unwrap();
        ctrl.play_cue(VoiceCue::RecordingStarted).unwrap();
        ctrl.play_cue(VoiceCue::RecordingStopped).unwrap();
        ctrl.play_cue(VoiceCue::StorageLow).unwrap();
        std::thread::sleep(Duration::from_millis(30));

        let t0 = Instant::now();
        ctrl.close();
        // Should finish after the single in-flight cue (~150ms), NOT drain all 4 (~600ms).
        assert!(t0.elapsed() < Duration::from_millis(350));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bundled_voice_assets_cover_all_cues_with_spoken_pcm16_wavs() {
        let share_voice = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("share")
            .join("voice");
        assert!(
            share_voice.is_dir(),
            "missing bundled voice assets directory: {}",
            share_voice.display()
        );

        for &cue in ALL_VOICE_CUES {
            let path = share_voice.join(cue_asset_filename(cue));
            let raw = fs::read(&path)
                .unwrap_or_else(|err| panic!("failed reading {}: {err}", path.display()));
            // Spoken Mandarin prompts (24 kHz mono PCM16, >= 1.0 s) are >> 48 KiB, guarding
            // against accidental regression back to short ~5 KiB synthetic tone beeps.
            assert!(
                raw.len() >= 48_000,
                "voice asset {} is unexpectedly short ({} bytes); expected spoken PCM16 prompt",
                path.display(),
                raw.len()
            );
            // Verify every bundled voice WAV is normalized near full scale without clipping so
            // prompts are maximally audible out of the box.
            let peak = raw[44..]
                .chunks_exact(2)
                .map(|c| i32::from(i16::from_le_bytes([c[0], c[1]])).abs())
                .max()
                .unwrap_or(0);
            assert!(
                peak >= 28_000,
                "voice asset {} peak amplitude {} is too quiet (expected >= 28000)",
                path.display(),
                peak
            );
            for volume in [0_u8, 50, 80, 100] {
                let scaled = scale_pcm16_wav(&raw, volume).unwrap_or_else(|err| {
                    panic!(
                        "scale_pcm16_wav failed for {} at volume {volume}: {err}",
                        path.display()
                    )
                });
                assert_eq!(scaled.len(), raw.len());
            }
        }
    }

    #[test]
    fn aplay_player_surfaces_stderr_on_nonzero_exit() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-aplay-stderr-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let script = dir.join("fail-aplay.sh");
        fs::write(
            &script,
            b"#!/bin/sh\necho 'audio open error: No such card' >&2\nexit 1\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let wav = make_pcm16_wav(&[500, -500]);
        let player = AplayAudioPlayer::with_binary(&script);
        let err = player
            .play_wav(DEFAULT_VOICE_DEVICE, &wav, Duration::from_secs(2))
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("status Some(1)"), "unexpected error: {msg}");
        assert!(
            msg.contains("audio open error: No such card"),
            "missing stderr detail: {msg}"
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cap10_close_interrupts_active_aplay_subprocess_immediately() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-voice-cancel-{}-{unique}",
            std::process::id()
        ));
        let assets = dir.join("assets");
        fs::create_dir_all(&assets).unwrap();
        let wav = make_pcm16_wav(&[1000, -1000, 2000, -2000]);
        fs::write(assets.join(cue_asset_filename(VoiceCue::DeviceReady)), &wav).unwrap();

        let pid_file = dir.join("aplay.pid");
        let script = dir.join("wedged-aplay.sh");
        fs::write(
            &script,
            format!(
                "#!/bin/sh\necho $$ > \"{}\"\nexec sleep 10\n",
                pid_file.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let ctrl = VoiceController::open(
            DEFAULT_VOICE_DEVICE,
            &assets,
            dir.join("voice.json"),
            Arc::new(AplayAudioPlayer::with_binary(&script)),
        )
        .unwrap()
        .with_playback_timeout(DEFAULT_PLAYBACK_TIMEOUT);

        ctrl.play_cue(VoiceCue::DeviceReady).unwrap();

        // Wait for the fake wedged `aplay` child to start and publish its PID.
        let wait_start = Instant::now();
        let child_pid: i32 = loop {
            if let Ok(text) = fs::read_to_string(&pid_file) {
                if let Ok(pid) = text.trim().parse::<i32>() {
                    break pid;
                }
            }
            assert!(
                wait_start.elapsed() < Duration::from_secs(2),
                "timed out waiting for mock aplay subprocess to start"
            );
            std::thread::sleep(Duration::from_millis(10));
        };

        // `close()` must kill the active `aplay` process group immediately instead of waiting 8s.
        let close_start = Instant::now();
        ctrl.close();
        let elapsed = close_start.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "VoiceController::close() stalled for {:?} instead of cancelling aplay immediately",
            elapsed
        );
        #[cfg(unix)]
        {
            // Verify the wedged subprocess was actually terminated and reaped.
            let alive = unsafe { libc::kill(child_pid, 0) } == 0;
            assert!(
                !alive,
                "cancelled mock aplay subprocess (pid={child_pid}) should be terminated"
            );
        }

        fs::remove_dir_all(dir).unwrap();
    }
}
