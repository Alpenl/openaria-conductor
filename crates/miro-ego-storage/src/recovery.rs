//! Crash prefix recovery, quarantine isolation, and collision-safe atomic publication
//! for interrupted captures under `/data/.miro-ego/staging/`.

use crate::catalog::{BinarySessionCatalog, DEVICE_SESSION_SCHEMA, DEVICE_SESSION_V2_SCHEMA};
use crate::util::{
    UNKNOWN_DATE_DIR_NAME, now_rfc3339_utc, parse_rfc3339_utc_nanos,
    readable_date_time_from_rfc3339, sha256_hex, sweep_stale_atomic_temps,
};
use crate::{RecoveryManager, RecoveryReport, StorageError, StorageResult};
use miro_ego_core::artifact_verify::hash_file;
use miro_ego_core::config::{
    IMU_SIDECAR_FILENAME, IMU_SIDECAR_SCHEMA, ImuSidecarMode, RecordingEncoding, VideoCodec,
    VideoLayout,
};
use miro_ego_core::ids::{is_valid_uuid_v4, is_valid_uuid_v7, new_uuid_v4, new_uuid_v7};
use miro_ego_core::paths::DataVolumePaths;
use miro_ego_core::sys::fs::{
    create_unique_temp_file_at, fstat, fstatat_nofollow, fsync_dir_fd, fsync_directory,
    is_exfat_or_msdos, list_dir_names_pinned, open_directory_safe, open_readonly_safe,
    openat_retry, pread_retry, read_bounded_bytes, read_bounded_json_value, remove_dir_tree_pinned,
    renameat_retry, renameat2_noreplace, unlinkat_retry, write_bytes_atomic,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub const RECOVERY_CONTROL_FILES: [&str; 3] = ["recording.json", "capture.json", "checkpoint.json"];
pub const AUDIO_RECOVERY_CONTROL_FILES: [&str; 3] = [
    "audio/checkpoint.json",
    "audio/checkpoint.ndjson",
    "audio/checkpoint.tmp",
];
pub const AUDIO_CAPTURE_CLOCK_REL_PATH: &str = "audio/capture-clock.json";
const AUDIO_CHECKPOINT_SCHEMA: &str = "miro-ego.audio-checkpoint.v1";
const AUDIO_CLOCK_SCHEMA: &str = "miro-ego.audio-clock.v1";
const MAX_CONTROL_JSON_BYTES: usize = 1024 * 1024;
const MAX_AUDIO_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_COLLISION_ORDINALS: u32 = 9_999;

/// Device and build defaults used when reconstructing a manifest from an interrupted partial dir.
#[derive(Debug, Clone)]
pub struct RecoveryDefaults {
    pub device_id: String,
    pub device_label: String,
    pub hardware_fingerprint: String,
    pub platform: String,
    pub software_version: String,
    pub commit: String,
    pub timezone: String,
    pub camera_width: u32,
    pub camera_height: u32,
    pub sensor_fps: f64,
    pub frame_decimation: u32,
    pub segment_frames: u64,
    pub encoding: RecordingEncoding,
}

impl Default for RecoveryDefaults {
    fn default() -> Self {
        Self {
            device_id: new_uuid_v4(),
            device_label: "Miro-Ego-00000000".to_owned(),
            hardware_fingerprint: format!("sha256:{}", "0".repeat(64)),
            platform: "rdk-x5".to_owned(),
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            commit: "0".repeat(40),
            timezone: "Etc/UTC".to_owned(),
            camera_width: 3840,
            camera_height: 1080,
            sensor_fps: 60.0,
            frame_decimation: 2,
            segment_frames: 150,
            encoding: RecordingEncoding::default(),
        }
    }
}

/// Outcome for a single interrupted `*.partial` directory processed by recovery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RecoveryItemOutcome {
    Recovered {
        partial_name: String,
        session_id: String,
        relative_dir: String,
        recovered_segments: usize,
        discarded_tail_files: usize,
    },
    Quarantined {
        partial_name: String,
        quarantine_name: String,
        reason: String,
    },
    Deferred {
        partial_name: String,
        reason: String,
    },
}

/// Rich recovery report detailing every scanned staging entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailedRecoveryReport {
    pub summary: RecoveryReport,
    pub items: Vec<RecoveryItemOutcome>,
}

/// Scans `/data/.miro-ego/staging/*.partial`, recovers contiguous verified stereo prefixes into
/// `/data/recordings/YYYY-MM-DD/HH-MM-SS/`, and isolates unrecoverable tails or broken captures
/// into `/data/.miro-ego/quarantine/`.
pub struct StagingRecoveryManager {
    paths: DataVolumePaths,
    defaults: RecoveryDefaults,
    catalog: Option<Arc<BinarySessionCatalog>>,
}

impl StagingRecoveryManager {
    pub fn new(
        paths: DataVolumePaths,
        defaults: RecoveryDefaults,
        catalog: Option<Arc<BinarySessionCatalog>>,
    ) -> Self {
        Self {
            paths,
            defaults,
            catalog,
        }
    }

    pub fn paths(&self) -> &DataVolumePaths {
        &self.paths
    }

    /// Run crash prefix recovery over `/data/.miro-ego/staging/`, returning detailed outcomes.
    pub fn recover_staging_detailed(&self) -> StorageResult<DetailedRecoveryReport> {
        for sweep_dir in [
            self.paths.hidden_meta_dir(),
            self.paths.index_dir(),
            self.paths.receipts_dir(),
        ] {
            let _ = sweep_stale_atomic_temps(&sweep_dir);
        }
        sweep_interrupted_deletions(&self.paths);

        let staging_dir = self.paths.staging_dir();
        if !staging_dir.is_dir() {
            return Ok(DetailedRecoveryReport {
                summary: RecoveryReport {
                    scanned: 0,
                    recovered: 0,
                    quarantined: 0,
                },
                items: Vec::new(),
            });
        }

        let staging_fd =
            open_directory_safe(&staging_dir).map_err(|err| StorageError::Unavailable {
                message: format!("unable to open staging directory: {err}"),
            })?;
        let staging_dev = fstat(staging_fd.as_raw_fd())
            .map_err(|err| StorageError::io("staging_stat_failed", "fstat staging dir", err))?
            .st_dev;

        let committed_terminal_unsuccessful = load_committed_terminal_session_ids(&self.paths);

        let mut partial_names: Vec<String> = list_dir_names_pinned(staging_fd.as_raw_fd())
            .map_err(|err| StorageError::io("staging_readdir_failed", "read staging dir", err))?
            .into_iter()
            .filter_map(|c_name| c_name.into_string().ok())
            .filter(|name| name.ends_with(".partial") && !name.starts_with('.'))
            .collect();
        partial_names.sort();

        let mut report = RecoveryReport {
            scanned: 0,
            recovered: 0,
            quarantined: 0,
        };
        let mut items = Vec::new();

        for name in partial_names {
            let Ok(name_c) = CString::new(name.as_str()) else {
                continue;
            };
            let Ok(st) = fstatat_nofollow(staging_fd.as_raw_fd(), &name_c) else {
                continue;
            };
            if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR || st.st_dev != staging_dev {
                continue;
            }
            let partial_path = staging_dir.join(&name);
            report.scanned += 1;

            // Never resurrect a session that was already durably committed as terminal failed/abandoned.
            if partial_matches_committed_unsuccessful(
                &partial_path,
                &name,
                &committed_terminal_unsuccessful,
            ) {
                match move_to_quarantine(&self.paths.quarantine_dir(), &partial_path, &name) {
                    Ok(q_name) => {
                        report.quarantined += 1;
                        items.push(RecoveryItemOutcome::Quarantined {
                            partial_name: name,
                            quarantine_name: q_name,
                            reason: "session already committed as terminal unsuccessful outcome"
                                .to_owned(),
                        });
                    }
                    Err(err) if is_transient_storage_error(&err) => {
                        items.push(RecoveryItemOutcome::Deferred {
                            partial_name: name,
                            reason: err.to_string(),
                        });
                    }
                    Err(err) => return Err(err),
                }
                continue;
            }

            match self.recover_single_partial(&partial_path, &name) {
                Ok(item @ RecoveryItemOutcome::Recovered { .. }) => {
                    report.recovered += 1;
                    items.push(item);
                }
                Ok(item @ RecoveryItemOutcome::Quarantined { .. }) => {
                    report.quarantined += 1;
                    items.push(item);
                }
                Ok(item @ RecoveryItemOutcome::Deferred { .. }) => {
                    items.push(item);
                }
                Err(err) if is_transient_storage_error(&err) => {
                    // Preserve recoverable `.partial` in `staging/` on ENOSPC/EROFS/EIO!
                    items.push(RecoveryItemOutcome::Deferred {
                        partial_name: name,
                        reason: err.to_string(),
                    });
                }
                Err(err) => {
                    if partial_path.exists() {
                        match move_to_quarantine(&self.paths.quarantine_dir(), &partial_path, &name)
                        {
                            Ok(q_name) => {
                                report.quarantined += 1;
                                items.push(RecoveryItemOutcome::Quarantined {
                                    partial_name: name,
                                    quarantine_name: q_name,
                                    reason: err.to_string(),
                                });
                            }
                            Err(q_err) if is_transient_storage_error(&q_err) => {
                                items.push(RecoveryItemOutcome::Deferred {
                                    partial_name: name,
                                    reason: q_err.to_string(),
                                });
                            }
                            Err(q_err) => return Err(q_err),
                        }
                    } else {
                        return Err(err);
                    }
                }
            }
        }

        Ok(DetailedRecoveryReport {
            summary: report,
            items,
        })
    }

    fn recover_single_partial(
        &self,
        partial_path: &Path,
        partial_name: &str,
    ) -> StorageResult<RecoveryItemOutcome> {
        let session_mp4_path = partial_path.join("session.mp4");
        if let Ok(meta) = fs::symlink_metadata(&session_mp4_path) {
            if meta.is_file() && !meta.file_type().is_symlink() {
                return self.recover_single_fmp4_partial(
                    partial_path,
                    partial_name,
                    &session_mp4_path,
                );
            }
        }
        let video_dir = partial_path.join("video");
        let valid_pairs = find_contiguous_valid_stereo_pairs(&video_dir)?;

        if valid_pairs.is_empty() {
            let q_name =
                move_to_quarantine(&self.paths.quarantine_dir(), partial_path, partial_name)?;
            return Ok(RecoveryItemOutcome::Quarantined {
                partial_name: partial_name.to_owned(),
                quarantine_name: q_name,
                reason: "no contiguous verified stereo video segments found".to_owned(),
            });
        }

        let meta = load_partial_metadata(partial_path, &self.paths, &self.defaults);
        let segment_frames = meta.segment_frames.max(1);
        let effective_fps = (meta.sensor_fps / f64::from(meta.frame_decimation.max(1))).max(1.0);
        let mut planned_segment_frames: Vec<u64> = Vec::with_capacity(valid_pairs.len());
        let mut total_video_frames = 0_u64;
        for pair in &valid_pairs {
            let seg_len = pair.sample_count.unwrap_or(segment_frames).max(1);
            planned_segment_frames.push(seg_len);
            total_video_frames = total_video_frames.saturating_add(seg_len);
        }
        let duration_seconds = (total_video_frames as f64) / effective_fps;
        let max_recovered_frames = total_video_frames;
        let max_recovered_segments = valid_pairs.len() as u64;

        let frames_path = partial_path.join("frames.ndjson");
        let imu_path = partial_path.join("imu.ndjson");
        let frame_bounds = sanitize_frames_ndjson_for_recovery(
            &frames_path,
            max_recovered_frames,
            max_recovered_segments,
            duration_seconds,
        )?;
        let frames_count = frame_bounds.kept_count;
        let frame_interval_ns = ((1_000_000_000.0 / effective_fps).round() as u64).max(1);
        let imu_count = sanitize_imu_ndjson_for_recovery(
            &imu_path,
            &frame_bounds,
            frame_interval_ns,
            duration_seconds,
        )?;
        let frames_digest = hash_file(&frames_path).map_err(|err| {
            StorageError::integrity(
                "recovery_hash_failed",
                format!("frames.ndjson: {}", err.message),
            )
        })?;
        let imu_digest = hash_file(&imu_path).map_err(|err| {
            StorageError::integrity(
                "recovery_hash_failed",
                format!("imu.ndjson: {}", err.message),
            )
        })?;

        let mut video_segments_json = Vec::with_capacity(valid_pairs.len());
        let mut running_frame = 0_u64;
        for (idx, pair) in valid_pairs.iter().enumerate() {
            let left_rel = format!("video/{}", pair.left_name);
            let right_rel = format!("video/{}", pair.right_name);
            let left_digest = hash_file(&video_dir.join(&pair.left_name)).map_err(|err| {
                StorageError::integrity(
                    "recovery_hash_failed",
                    format!("{left_rel}: {}", err.message),
                )
            })?;
            let right_digest = hash_file(&video_dir.join(&pair.right_name)).map_err(|err| {
                StorageError::integrity(
                    "recovery_hash_failed",
                    format!("{right_rel}: {}", err.message),
                )
            })?;
            let seg_len = planned_segment_frames[idx];
            let start_frame = running_frame;
            let raw_end_frame = start_frame.saturating_add(seg_len);
            let end_frame = if idx + 1 == valid_pairs.len()
                && frames_count > start_frame
                && frames_count < raw_end_frame
                && pair.sample_count.is_none()
            {
                frames_count
            } else {
                raw_end_frame
            };
            running_frame = end_frame;
            let start_t = (start_frame as f64) / effective_fps;
            let end_t = ((end_frame as f64) / effective_fps).max(start_t + (1.0 / effective_fps));
            video_segments_json.push(json!({
                "index": idx as u64,
                "start_frame": start_frame,
                "end_frame": end_frame,
                "start_time_seconds": start_t,
                "end_time_seconds": end_t,
                "artifacts": {
                    "left": {
                        "artifact_id": left_digest.sha256,
                        "role": "video.left",
                        "path": left_rel,
                        "media_type": "video/mp4",
                        "bytes": left_digest.identity.size,
                        "sha256": left_digest.sha256,
                    },
                    "right": {
                        "artifact_id": right_digest.sha256,
                        "role": "video.right",
                        "path": right_rel,
                        "media_type": "video/mp4",
                        "bytes": right_digest.identity.size,
                        "sha256": right_digest.sha256,
                    }
                }
            }));
        }

        let audio_recovery = recover_durable_audio_segments(
            partial_path,
            &meta.audio_requested_mode,
            duration_seconds,
        )?;

        let kept_video_names: HashSet<String> = valid_pairs
            .iter()
            .flat_map(|pair| [pair.left_name.clone(), pair.right_name.clone()])
            .collect();
        let planned_discarded_tail_files = count_unrecoverable_tail_files(
            partial_path,
            &kept_video_names,
            &audio_recovery.kept_wav_names,
        )?;

        let now = now_rfc3339_utc();
        let manifest_id = new_uuid_v7();
        let codec_str = meta.encoding.codec.as_str();
        let profile_str = match meta.encoding.codec {
            VideoCodec::H264 => "high",
            VideoCodec::Hevc => "main",
        };

        let manifest_value = json!({
            "schema": DEVICE_SESSION_SCHEMA,
            "manifest_id": manifest_id,
            "sealed": true,
            "sealed_at": now,
            "session_id": meta.session_id,
            "volume_id": meta.volume_id,
            "capture_mode": meta.capture_mode,
            "display_name": meta.display_name,
            "device": {
                "device_id": meta.device_id,
                "device_label": meta.device_label,
                "hardware_fingerprint": meta.hardware_fingerprint,
                "platform": meta.platform,
                "software_version": meta.software_version,
                "commit": meta.commit,
            },
            "time": {
                "started_at": meta.started_at,
                "ended_at": now,
                "timezone": meta.timezone,
                "duration_seconds": duration_seconds,
                "duration_clock": "host_monotonic",
            },
            "take": {
                "take_id": meta.take_id,
                "sequence": meta.take_sequence,
                "continuation_of": meta.continuation_of,
            },
            "camera": {
                "width": meta.camera_width,
                "height": meta.camera_height,
                "eye_width": (meta.camera_width / 2).max(1),
                "sensor_fps": meta.sensor_fps,
                "frame_decimation": meta.frame_decimation,
                "effective_fps": effective_fps,
                "coordinate_frame": "opencv_optical",
            },
            "video": {
                "layout": "split-eyes",
                "codec": codec_str,
                "container": "mp4",
                "segments": video_segments_json,
                "encoding": build_manifest_encoding_json(&meta.encoding, profile_str),
            },
            "imu": {
                "artifact": {
                    "artifact_id": imu_digest.sha256,
                    "role": "imu.samples",
                    "path": "imu.ndjson",
                    "media_type": "application/x-ndjson",
                    "bytes": imu_digest.identity.size,
                    "sha256": imu_digest.sha256,
                },
                "sample_count": imu_count,
                "units": "raw_int16",
                "coordinate_frame": "raw_device_axes",
            },
            "frames": {
                "artifact": {
                    "artifact_id": frames_digest.sha256,
                    "role": "frames.index",
                    "path": "frames.ndjson",
                    "media_type": "application/x-ndjson",
                    "bytes": frames_digest.identity.size,
                    "sha256": frames_digest.sha256,
                },
                "count": frames_count,
            },
            "audio": audio_recovery.manifest_audio,
            "logs": [],
            "integrity": {
                "verified_at": now,
                "dropped_frames": 0,
                "drop_events": [],
                "fatal_errors": [],
            },
            "capture_audit": {
                "schema": "miro-ego.capture-audit.v1",
                "recovery": {
                    "recovered_prefix": true,
                    "recovered_segments": valid_pairs.len(),
                    "discarded_tail_files": planned_discarded_tail_files,
                    "recovered_at": now,
                }
            }
        });

        let mut manifest_bytes =
            serde_json::to_vec_pretty(&manifest_value).map_err(|err| StorageError::Catalog {
                message: format!("serialize recovered manifest failed: {err}"),
            })?;
        manifest_bytes.push(b'\n');
        let manifest_sha256 = sha256_hex(&manifest_bytes);

        // Pre-validate manifest schema & duplicate session_id BEFORE mutating or publishing partial_path!
        let _ = crate::catalog::parse_indexed_session_from_manifest(
            "2026-01-01/00-00-00",
            &manifest_value,
            &manifest_sha256,
        )?;
        if let Some(catalog) = &self.catalog {
            if catalog.get_indexed_session(&meta.session_id)?.is_some() {
                let q_name =
                    move_to_quarantine(&self.paths.quarantine_dir(), partial_path, partial_name)?;
                return Ok(RecoveryItemOutcome::Quarantined {
                    partial_name: partial_name.to_owned(),
                    quarantine_name: q_name,
                    reason: format!("session_id {} already exists in catalog", meta.session_id),
                });
            }
        }

        write_manifest_for_publish(partial_path, &manifest_bytes).map_err(|err| {
            StorageError::io(
                "recovery_manifest_write",
                "write recovered manifest.json",
                err,
            )
        })?;

        // Quarantine any unrecoverable tail / temporary / unpaired files while keeping
        // control markers (`capture.json`, `recording.json`, `audio/checkpoint.*`) intact
        // until catalog admission succeeds (so a transient rollback never loses provenance).
        let (mut discarded_tail_files, tail_dir_opt) = quarantine_unrecoverable_tail_files(
            &self.paths.quarantine_dir(),
            partial_path,
            partial_name,
            &kept_video_names,
            &audio_recovery.kept_wav_names,
        )?;

        let relative_dir = publish_staging_directory(&self.paths, partial_path, &meta.started_at)?;

        // --- Post-publish section: `partial_path` no longer exists; operate strictly on `final_root`! ---
        // Admit into catalog BEFORE removing control markers so any rollback on transient error
        // preserves `capture.json`, `recording.json`, and `audio/checkpoint.*` inside `staging/`.
        let final_root = self.paths.recordings_dir().join(&relative_dir);
        if let Some(catalog) = &self.catalog {
            let admit_res: StorageResult<()> = (|| {
                let mut indexed = crate::catalog::parse_indexed_session_from_manifest(
                    &relative_dir,
                    &manifest_value,
                    &manifest_sha256,
                )?;
                let build_sha256 = sha256_hex(
                    format!("miro-ego:{}:{}", meta.software_version, meta.commit).as_bytes(),
                );
                indexed.verification = Some(crate::catalog::GatewayVerification {
                    actor: "gateway".to_owned(),
                    validator: crate::catalog::GatewayValidatorInfo {
                        name: "miro-ego".to_owned(),
                        version: meta.software_version.clone(),
                        build_sha256,
                    },
                    manifest_sha256: manifest_sha256.clone(),
                    verified_at: now.clone(),
                    verdict: "usable".to_owned(),
                    diagnostics: Vec::new(),
                });
                catalog.admit_indexed_session(indexed)
            })();

            if let Err(post_err) = admit_res {
                if is_transient_storage_error(&post_err) {
                    // Roll back published directory back into `staging/` with all control markers
                    // intact so recovery can retry cleanly once disk space / writability returns.
                    if fs::rename(&final_root, partial_path).is_ok() {
                        cleanup_empty_date_parent(&self.paths.recordings_dir(), &final_root);
                        return Ok(RecoveryItemOutcome::Deferred {
                            partial_name: partial_name.to_owned(),
                            reason: post_err.to_string(),
                        });
                    }
                    return Err(post_err);
                }

                // Non-transient post-publish failure (e.g. duplicate_session_id race or corrupt state):
                // move `final_root` (NOT `partial_path`!) into `quarantine/` and clean up date parent.
                let q_name =
                    move_to_quarantine(&self.paths.quarantine_dir(), &final_root, partial_name)?;
                cleanup_empty_date_parent(&self.paths.recordings_dir(), &final_root);
                return Ok(RecoveryItemOutcome::Quarantined {
                    partial_name: partial_name.to_owned(),
                    quarantine_name: q_name,
                    reason: post_err.to_string(),
                });
            }
        }

        // Move any audio checkpoint files into the quarantine tail directory (if present) before
        // sweeping control markers so checkpoint files are isolated out of `/data/recordings/`.
        discarded_tail_files += quarantine_post_admit_audio_checkpoints(
            &self.paths.quarantine_dir(),
            &final_root,
            partial_name,
            tail_dir_opt.as_deref(),
        );
        if self.catalog.is_some() {
            let _ = remove_control_markers_with_logs(&final_root, &[]);
        } else {
            remove_control_markers_with_logs(&final_root, &[])?;
        }
        if !dir_is_exfat_or_msdos(&final_root) {
            let _ = fsync_directory(&final_root);
        }

        Ok(RecoveryItemOutcome::Recovered {
            partial_name: partial_name.to_owned(),
            session_id: meta.session_id,
            relative_dir,
            recovered_segments: valid_pairs.len(),
            discarded_tail_files,
        })
    }

    fn recover_single_fmp4_partial(
        &self,
        partial_path: &Path,
        partial_name: &str,
        session_mp4_path: &Path,
    ) -> StorageResult<RecoveryItemOutcome> {
        let meta = load_partial_metadata(partial_path, &self.paths, &self.defaults);
        let scan = match scan_and_repair_partial_fmp4(session_mp4_path) {
            Ok(Some(s)) => s,
            Ok(None) => {
                let q_name =
                    move_to_quarantine(&self.paths.quarantine_dir(), partial_path, partial_name)?;
                return Ok(RecoveryItemOutcome::Quarantined {
                    partial_name: partial_name.to_owned(),
                    quarantine_name: q_name,
                    reason: "no complete synced fragments found in session.mp4".to_owned(),
                });
            }
            Err(err) if is_transient_storage_error(&err) => return Err(err),
            Err(err) => {
                let q_name =
                    move_to_quarantine(&self.paths.quarantine_dir(), partial_path, partial_name)?;
                return Ok(RecoveryItemOutcome::Quarantined {
                    partial_name: partial_name.to_owned(),
                    quarantine_name: q_name,
                    reason: format!("corrupt session.mp4: {err}"),
                });
            }
        };

        // R2-STO-11: Skip redundant `fsync_directory(partial_path)` on exFAT where `file.sync_data()`
        // already ran and `publish_staging_directory` commits the directory entry in one `syncfs`.
        if !dir_is_exfat_or_msdos(partial_path) {
            let _ = fsync_directory(partial_path);
        }
        let media_digest = hash_file(session_mp4_path).map_err(|err| {
            StorageError::integrity(
                "recovery_hash_failed",
                format!("session.mp4: {}", err.message),
            )
        })?;

        let want_imu_sidecar = matches!(meta.explicit_imu_sidecar, Some(ImuSidecarMode::Json))
            || (meta.explicit_imu_sidecar.is_none()
                && partial_path.join(IMU_SIDECAR_FILENAME).exists());
        let recovered_imu_artifact = if want_imu_sidecar {
            let (imu_bytes, imu_sha) = rebuild_recovered_imu_sidecar(
                partial_path,
                session_mp4_path,
                scan.timescale.max(1),
                &media_digest.sha256,
            )?;
            Some(json!({
                "artifact_id": imu_sha,
                "role": "imu.samples",
                "path": IMU_SIDECAR_FILENAME,
                "media_type": "application/json",
                "bytes": imu_bytes,
                "sha256": imu_sha,
            }))
        } else {
            None
        };

        // R2-STO-11: Read and JSON-parse calibration logs ONCE and reuse the preserved set +
        // collected stray file list across manifest sizing and tail quarantine.
        let (recovered_logs, preserved_cal_names) =
            collect_recovered_fmp4_calibration_logs_with_names(partial_path)?;
        let stray_files = collect_fmp4_stray_files_with_preserved(
            partial_path,
            &preserved_cal_names,
            recovered_imu_artifact.is_some(),
        )?;
        let planned_discarded_tail_files = stray_files
            .len()
            .saturating_add(usize::from(scan.truncated_tail_bytes > 0));

        let now = now_rfc3339_utc();
        let manifest_id = new_uuid_v7();
        let codec_str = scan.codec.as_str();
        let profile_str = match scan.codec {
            VideoCodec::H264 => "high",
            VideoCodec::Hevc => "main",
        };
        let video_layout = if scan.video_tracks == 1 {
            VideoLayout::SideBySide
        } else {
            VideoLayout::SplitEyes
        };
        let is_single_sbs = video_layout == VideoLayout::SideBySide;
        let mut recovery_encoding = meta.encoding.clone();
        recovery_encoding.codec = scan.codec;
        recovery_encoding.video_layout = video_layout;

        let effective_fps = (meta.sensor_fps / f64::from(meta.frame_decimation.max(1))).max(1.0);
        let timescale = scan.timescale.max(1);
        let duration_seconds = (scan.total_duration_ticks as f64) / (timescale as f64);
        let has_audio = scan.has_audio && scan.audio_sample_count > 0;
        let audio_track_id = if is_single_sbs { 2_u64 } else { 3_u64 };
        let meta_track_id = if is_single_sbs {
            if has_audio { 3_u64 } else { 2_u64 }
        } else if has_audio {
            4_u64
        } else {
            3_u64
        };
        let duration_clock = if has_audio {
            "audio_hardware_samples"
        } else {
            "host_monotonic"
        };
        let audio_json = if has_audio {
            let req_mode = if meta.audio_requested_mode == "enabled" {
                "enabled"
            } else {
                "device_default"
            };
            json!({
                "state": "recorded",
                "requested_mode": req_mode,
                "resolved_mode": "enabled",
                "codec": "flac",
                "container": "fmp4",
                "track_id": audio_track_id,
                "sample_format": "S16_LE",
                "sample_rate": scan.audio_sample_rate.max(8_000),
                "channels": scan.audio_channels.max(1),
                "sample_count": scan.audio_sample_count,
                "sync": {
                    "time_base": "audio_hardware_samples",
                    "timescale": timescale,
                    "boundary_gap_samples": 0,
                }
            })
        } else {
            json!({
                "state": "not_recorded",
                "requested_mode": meta.audio_requested_mode,
                "resolved_mode": "disabled",
                "reason": "recording_interrupted",
            })
        };

        let video_tracks_json = if is_single_sbs {
            json!({
                "stereo_track_id": 1,
            })
        } else {
            json!({
                "left_track_id": 1,
                "right_track_id": 2,
            })
        };
        let mut imu_obj = serde_json::Map::new();
        imu_obj.insert("embedded_in".to_owned(), json!("media.session"));
        imu_obj.insert("track_id".to_owned(), json!(meta_track_id));
        imu_obj.insert(
            "mime_type".to_owned(),
            json!("application/x-miro-ego-sync+json"),
        );
        imu_obj.insert("sample_count".to_owned(), json!(scan.imu_sample_count));
        imu_obj.insert("units".to_owned(), json!("raw_int16"));
        imu_obj.insert("coordinate_frame".to_owned(), json!("raw_device_axes"));
        if let Some(imu_art) = recovered_imu_artifact {
            imu_obj.insert("artifact".to_owned(), imu_art);
        }

        let manifest_value = json!({
            "schema": DEVICE_SESSION_V2_SCHEMA,
            "manifest_id": manifest_id,
            "sealed": true,
            "sealed_at": now,
            "session_id": meta.session_id,
            "volume_id": meta.volume_id,
            "capture_mode": meta.capture_mode,
            "display_name": meta.display_name,
            "device": {
                "device_id": meta.device_id,
                "device_label": meta.device_label,
                "hardware_fingerprint": meta.hardware_fingerprint,
                "platform": meta.platform,
                "software_version": meta.software_version,
                "commit": meta.commit,
            },
            "time": {
                "started_at": meta.started_at,
                "ended_at": now,
                "timezone": meta.timezone,
                "duration_seconds": duration_seconds,
                "duration_clock": duration_clock,
            },
            "take": {
                "take_id": meta.take_id,
                "sequence": meta.take_sequence,
                "continuation_of": meta.continuation_of,
            },
            "camera": {
                "width": meta.camera_width,
                "height": meta.camera_height,
                "eye_width": (meta.camera_width / 2).max(1),
                "sensor_fps": meta.sensor_fps,
                "frame_decimation": meta.frame_decimation,
                "effective_fps": effective_fps,
                "coordinate_frame": "opencv_optical",
            },
            "media": {
                "container": "fmp4",
                "layout": "synced-fmp4",
                "timescale": timescale,
                "duration_ticks": scan.total_duration_ticks,
                "fragment_count": scan.fragment_count,
                "artifact": {
                    "artifact_id": media_digest.sha256,
                    "role": "media.session",
                    "path": "session.mp4",
                    "media_type": "video/mp4",
                    "bytes": media_digest.identity.size,
                    "sha256": media_digest.sha256,
                }
            },
            "video": {
                "layout": video_layout.as_str(),
                "codec": codec_str,
                "container": "fmp4",
                "frame_count": scan.frame_count,
                "tracks": video_tracks_json,
                "encoding": build_manifest_encoding_json(&recovery_encoding, profile_str),
            },
            "imu": Value::Object(imu_obj),
            "frames": {
                "embedded_in": "media.session",
                "track_id": meta_track_id,
                "mime_type": "application/x-miro-ego-sync+json",
                "count": scan.frame_count,
            },
            "audio": audio_json,
            "logs": recovered_logs,
            "integrity": {
                "verified_at": now,
                "dropped_frames": 0,
                "drop_events": [],
                "fatal_errors": [],
            },
            "capture_audit": {
                "schema": "miro-ego.capture-audit.v1",
                "recovery": {
                    "recovered_prefix": true,
                    "recovered_segments": scan.fragment_count,
                    "discarded_tail_files": planned_discarded_tail_files,
                    "recovered_at": now,
                }
            }
        });

        let mut manifest_bytes =
            serde_json::to_vec_pretty(&manifest_value).map_err(|err| StorageError::Catalog {
                message: format!("serialize recovered v2 manifest failed: {err}"),
            })?;
        manifest_bytes.push(b'\n');
        let manifest_sha256 = sha256_hex(&manifest_bytes);

        let _ = crate::catalog::parse_indexed_session_from_manifest(
            "2026-01-01/00-00-00",
            &manifest_value,
            &manifest_sha256,
        )?;
        if let Some(catalog) = &self.catalog {
            if catalog.get_indexed_session(&meta.session_id)?.is_some() {
                let q_name =
                    move_to_quarantine(&self.paths.quarantine_dir(), partial_path, partial_name)?;
                return Ok(RecoveryItemOutcome::Quarantined {
                    partial_name: partial_name.to_owned(),
                    quarantine_name: q_name,
                    reason: format!("session_id {} already exists in catalog", meta.session_id),
                });
            }
        }

        write_manifest_for_publish(partial_path, &manifest_bytes).map_err(|err| {
            StorageError::io(
                "recovery_manifest_write",
                "write recovered manifest.json",
                err,
            )
        })?;

        let (moved_strays, _tail_dir) = quarantine_fmp4_stray_files_from_list(
            &self.paths.quarantine_dir(),
            partial_path,
            partial_name,
            stray_files,
        )?;
        let discarded_tail_files =
            moved_strays.saturating_add(usize::from(scan.truncated_tail_bytes > 0));

        let relative_dir = publish_staging_directory(&self.paths, partial_path, &meta.started_at)?;
        let final_root = self.paths.recordings_dir().join(&relative_dir);
        if let Some(catalog) = &self.catalog {
            let admit_res: StorageResult<()> = (|| {
                let mut indexed = crate::catalog::parse_indexed_session_from_manifest(
                    &relative_dir,
                    &manifest_value,
                    &manifest_sha256,
                )?;
                let build_sha256 = sha256_hex(
                    format!("miro-ego:{}:{}", meta.software_version, meta.commit).as_bytes(),
                );
                indexed.verification = Some(crate::catalog::GatewayVerification {
                    actor: "gateway".to_owned(),
                    validator: crate::catalog::GatewayValidatorInfo {
                        name: "miro-ego".to_owned(),
                        version: meta.software_version.clone(),
                        build_sha256,
                    },
                    manifest_sha256: manifest_sha256.clone(),
                    verified_at: now.clone(),
                    verdict: "usable".to_owned(),
                    diagnostics: Vec::new(),
                });
                catalog.admit_indexed_session(indexed)
            })();

            if let Err(post_err) = admit_res {
                if is_transient_storage_error(&post_err) {
                    if fs::rename(&final_root, partial_path).is_ok() {
                        cleanup_empty_date_parent(&self.paths.recordings_dir(), &final_root);
                        return Ok(RecoveryItemOutcome::Deferred {
                            partial_name: partial_name.to_owned(),
                            reason: post_err.to_string(),
                        });
                    }
                    return Err(post_err);
                }
                let q_name =
                    move_to_quarantine(&self.paths.quarantine_dir(), &final_root, partial_name)?;
                cleanup_empty_date_parent(&self.paths.recordings_dir(), &final_root);
                return Ok(RecoveryItemOutcome::Quarantined {
                    partial_name: partial_name.to_owned(),
                    quarantine_name: q_name,
                    reason: post_err.to_string(),
                });
            }
        }

        if self.catalog.is_some() {
            let _ = remove_control_markers_with_logs(&final_root, &[]);
        } else {
            remove_control_markers_with_logs(&final_root, &[])?;
        }
        if !dir_is_exfat_or_msdos(&final_root) {
            let _ = fsync_directory(&final_root);
        }

        Ok(RecoveryItemOutcome::Recovered {
            partial_name: partial_name.to_owned(),
            session_id: meta.session_id,
            relative_dir,
            recovered_segments: scan.fragment_count as usize,
            discarded_tail_files,
        })
    }
}

impl RecoveryManager for StagingRecoveryManager {
    fn recover_staging(&self) -> StorageResult<RecoveryReport> {
        Ok(self.recover_staging_detailed()?.summary)
    }
}

/// Atomically publish a sealed staging directory into `/data/recordings/YYYY-MM-DD/HH-MM-SS[_02]/`
/// using `renameat2(RENAME_NOREPLACE)` with deterministic `_02..` collision suffixes.
pub fn publish_staging_directory(
    paths: &DataVolumePaths,
    partial_root: &Path,
    started_at: &str,
) -> StorageResult<String> {
    if !paths.hidden_meta_dir().is_dir() {
        return Err(StorageError::Unavailable {
            message: "recording volume metadata directory does not exist".to_owned(),
        });
    }
    let recordings_root = paths.recordings_dir();
    if !recordings_root.is_dir() {
        fs::create_dir_all(&recordings_root).map_err(|err| {
            StorageError::io("recordings_dir_create", "create recordings directory", err)
        })?;
    }
    let root_dir =
        open_directory_safe(&recordings_root).map_err(|err| StorageError::Unavailable {
            message: format!("recordings directory unavailable: {err}"),
        })?;
    let root_dev = fstat(root_dir.as_raw_fd())
        .map_err(|err| StorageError::io("recordings_stat", "fstat recordings directory", err))?
        .st_dev;
    let on_exfat = is_exfat_or_msdos(root_dir.as_raw_fd()).unwrap_or(false);

    let (day_name, base_name, always_suffix) = match readable_date_time_from_rfc3339(started_at) {
        Some((day, time)) => (day, time, false),
        None => (
            UNKNOWN_DATE_DIR_NAME.to_owned(),
            "recording".to_owned(),
            true,
        ),
    };

    let day_path = recordings_root.join(&day_name);
    if let Ok(meta) = fs::symlink_metadata(&day_path) {
        if meta.file_type().is_symlink() || !meta.is_dir() || meta.dev() != root_dev {
            return Err(StorageError::integrity(
                "unsafe_publish_target",
                "target date directory is a symlink or crosses filesystem boundary",
            ));
        }
    } else {
        fs::create_dir(&day_path)
            .map_err(|err| StorageError::io("date_dir_create", "create recording date dir", err))?;
        if !on_exfat {
            let _ = fsync_directory(&recordings_root);
        }
    }

    let old_c = path_cstring(partial_root)?;
    for ordinal in 1..=MAX_COLLISION_ORDINALS {
        let target_name = if ordinal == 1 && !always_suffix {
            base_name.clone()
        } else {
            format!("{base_name}_{ordinal:02}")
        };
        let target_path = day_path.join(&target_name);
        let new_c = path_cstring(&target_path)?;
        match renameat2_noreplace(&old_c, &new_c) {
            Ok(()) => {
                sync_dir_pair_with(
                    on_exfat,
                    || {
                        fsync_directory(&day_path).map_err(|err| {
                            StorageError::io(
                                "publish_dir_sync_failed",
                                "fsync publish day dir",
                                err,
                            )
                        })
                    },
                    || {
                        fsync_directory(&recordings_root).map_err(|err| {
                            StorageError::io(
                                "publish_root_sync_failed",
                                "fsync recordings root dir",
                                err,
                            )
                        })
                    },
                )?;
                return Ok(format!("{day_name}/{target_name}"));
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::EEXIST | libc::ENOTEMPTY)) => {
                continue;
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) => {
                if fs::symlink_metadata(&target_path).is_ok() {
                    continue;
                }
                fs::rename(partial_root, &target_path).map_err(|rename_err| {
                    StorageError::io("publish_rename_failed", "publish session dir", rename_err)
                })?;
                sync_dir_pair_with(
                    on_exfat,
                    || {
                        fsync_directory(&day_path).map_err(|err| {
                            StorageError::io(
                                "publish_dir_sync_failed",
                                "fsync publish day dir",
                                err,
                            )
                        })
                    },
                    || {
                        fsync_directory(&recordings_root).map_err(|err| {
                            StorageError::io(
                                "publish_root_sync_failed",
                                "fsync recordings root dir",
                                err,
                            )
                        })
                    },
                )?;
                return Ok(format!("{day_name}/{target_name}"));
            }
            Err(err) => {
                return Err(StorageError::io(
                    "publish_rename_failed",
                    "renameat2 publish session dir",
                    err,
                ));
            }
        }
    }

    Err(StorageError::conflict(
        "publish_collision_limit",
        "exceeded maximum collision suffixes for recording timestamp",
    ))
}

/// Remove staging control markers (`recording.json`, `capture.json`, `checkpoint.json`,
/// `audio/checkpoint.*`, and undeclared `audio/capture-clock.json`) after publish.
pub fn remove_control_markers(session_root: &Path) -> StorageResult<()> {
    remove_control_markers_with_logs(session_root, &[])
}

/// Remove staging control markers after publish while preserving `audio/capture-clock.json`
/// if explicitly declared in `manifest.logs`.
///
/// Uses a pinned `session_root` directory descriptor (`O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC`)
/// with `st_dev` verification and `openat`/`unlinkat` so a symlinked `audio/` directory can
/// never cause unlinks outside the session directory (`STO-03`).
pub fn remove_control_markers_with_logs(
    session_root: &Path,
    declared_log_paths: &[String],
) -> StorageResult<()> {
    remove_control_markers_pinned(session_root, declared_log_paths, false)
}

/// Best-effort variant of pinned control-marker cleanup used by catalog discovery/reconciliation.
/// Best-effort control-marker and stale-temp sweep anchored directly to an already-open
/// pinned session directory descriptor (`STO-06`).
pub(crate) fn sweep_control_markers_best_effort_in_pinned_dir(
    session_dir: &File,
    root_dev: u64,
    declared_log_paths: &[String],
) {
    let _ = remove_control_markers_in_pinned_dir(session_dir, root_dev, declared_log_paths, true);
}

fn remove_control_markers_pinned(
    session_root: &Path,
    declared_log_paths: &[String],
    best_effort: bool,
) -> StorageResult<()> {
    let session_dir = match open_directory_safe(session_root) {
        Ok(dir) => dir,
        Err(err) if best_effort => {
            let _ = err;
            return Ok(());
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            return Err(StorageError::integrity(
                "unsafe_path",
                format!("session directory must not be a symlink: {err}"),
            ));
        }
        Err(err) => {
            return Err(StorageError::io(
                "remove_control_marker_failed",
                "open session directory for control marker cleanup",
                err,
            ));
        }
    };
    let root_dev = match fstat(session_dir.as_raw_fd()) {
        Ok(st) => st.st_dev,
        Err(_) if best_effort => return Ok(()),
        Err(err) => {
            return Err(StorageError::io(
                "remove_control_marker_failed",
                "fstat session directory for control marker cleanup",
                err,
            ));
        }
    };
    remove_control_markers_in_pinned_dir(&session_dir, root_dev, declared_log_paths, best_effort)
}

fn remove_control_markers_in_pinned_dir(
    session_dir: &File,
    root_dev: u64,
    declared_log_paths: &[String],
    best_effort: bool,
) -> StorageResult<()> {
    for marker in RECOVERY_CONTROL_FILES {
        let res =
            remove_pinned_control_entry(session_dir.as_raw_fd(), root_dev, marker, marker, false);
        if !best_effort {
            res?;
        }
    }

    let keep_capture_clock = declared_log_paths
        .iter()
        .any(|p| p.eq_ignore_ascii_case(AUDIO_CAPTURE_CLOCK_REL_PATH));

    let audio_c = CString::new("audio")
        .map_err(|_| StorageError::invalid_input("invalid_path", "invalid audio directory name"))?;
    match openat_retry(
        session_dir.as_raw_fd(),
        &audio_c,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    ) {
        Ok(audio_dir) => {
            let audio_dev_ok = match fstat(audio_dir.as_raw_fd()) {
                Ok(st) => st.st_dev == root_dev,
                Err(_) => false,
            };
            if !audio_dev_ok {
                if !best_effort {
                    return Err(StorageError::integrity(
                        "cross_device_boundary",
                        "audio directory crosses filesystem boundary",
                    ));
                }
            } else {
                for leaf in ["checkpoint.json", "checkpoint.ndjson", "checkpoint.tmp"] {
                    let label = format!("audio/{leaf}");
                    let res = remove_pinned_control_entry(
                        audio_dir.as_raw_fd(),
                        root_dev,
                        leaf,
                        &label,
                        true,
                    );
                    if !best_effort {
                        res?;
                    }
                }
                if !keep_capture_clock {
                    let res = remove_pinned_control_entry(
                        audio_dir.as_raw_fd(),
                        root_dev,
                        "capture-clock.json",
                        AUDIO_CAPTURE_CLOCK_REL_PATH,
                        true,
                    );
                    if !best_effort {
                        res?;
                    }
                }
                sweep_stale_temps_in_pinned_dir(&audio_dir, root_dev);
                drop(audio_dir);
                // Remove empty `audio/` directory via pinned `unlinkat(..., AT_REMOVEDIR)`.
                let _ = unlinkat_retry(session_dir.as_raw_fd(), &audio_c, libc::AT_REMOVEDIR);
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
            if !best_effort {
                return Err(StorageError::integrity(
                    "unsafe_path",
                    format!("audio control directory must not be a symlink: {err}"),
                ));
            }
        }
        Err(err) => {
            if !best_effort {
                return Err(StorageError::io(
                    "remove_control_marker_failed",
                    "open audio directory for control marker cleanup",
                    err,
                ));
            }
        }
    }

    sweep_stale_temps_in_pinned_dir(session_dir, root_dev);
    Ok(())
}

fn remove_pinned_control_entry(
    dir_fd: libc::c_int,
    root_dev: u64,
    name: &str,
    label: &str,
    allow_dir_remove: bool,
) -> StorageResult<()> {
    let c_name = CString::new(name)
        .map_err(|_| StorageError::invalid_input("invalid_path", "NUL byte in marker name"))?;
    let st = match fstatat_nofollow(dir_fd, &c_name) {
        Ok(st) => st,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => {
            return Err(StorageError::io(
                "remove_control_marker_failed",
                format!("stat staging control file {label}"),
                err,
            ));
        }
    };
    if st.st_dev != root_dev {
        return Err(StorageError::integrity(
            "cross_device_boundary",
            format!("staging control file {label} crosses filesystem boundary"),
        ));
    }
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    let flags = if is_dir && allow_dir_remove {
        libc::AT_REMOVEDIR
    } else {
        0
    };
    match unlinkat_retry(dir_fd, &c_name, flags) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(StorageError::io(
            "remove_control_marker_failed",
            format!("remove staging control file {label}"),
            err,
        )),
    }
}

fn sweep_stale_temps_in_pinned_dir(dir: &File, root_dev: u64) {
    let dir_fd = dir.as_raw_fd();
    let Ok(entries) = list_dir_names_pinned(dir_fd) else {
        return;
    };
    let mut removed = 0_usize;
    for c_name in entries {
        let Ok(name) = c_name.to_str() else {
            continue;
        };
        if !name.starts_with('.') || !name.ends_with(".tmp") || name.len() <= 5 {
            continue;
        }
        if let Ok(st) = fstatat_nofollow(dir_fd, &c_name)
            && st.st_dev == root_dev
            && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && unlinkat_retry(dir_fd, &c_name, 0).is_ok()
        {
            removed += 1;
        }
    }
    if removed > 0 {
        let _ = fsync_dir_fd(dir);
    }
}

/// Build the `video.encoding` JSON object conforming to `miro-ego.device-session.v1`.
pub fn build_manifest_encoding_json(encoding: &RecordingEncoding, profile: &str) -> Value {
    use miro_ego_core::config::RateControlMode;
    let (bitrate, min_qp, max_qp, vbv_ms, initial_qp) = match encoding.rate_control {
        RateControlMode::Cbr | RateControlMode::Avbr => (
            json!(encoding.effective_encoder_bitrate_kbps()),
            json!(encoding.min_qp),
            json!(encoding.max_qp),
            json!(encoding.vbv_ms),
            json!(encoding.initial_qp),
        ),
        RateControlMode::Vbr => (
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
        ),
        RateControlMode::Fixqp => (
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!(encoding.initial_qp),
        ),
    };
    json!({
        "schema": miro_ego_core::config::RECORDING_ENCODING_SCHEMA,
        "codec": encoding.codec.as_str(),
        "rate_control": encoding.rate_control.as_str(),
        "profile": profile,
        "pixel_format": "yuv420p",
        "bit_depth": 8,
        "b_frames": 0,
        "bitrate_kbps": bitrate,
        "min_qp": min_qp,
        "max_qp": max_qp,
        "intra_qp": encoding.intra_qp,
        "initial_qp": initial_qp,
        "gop_frames": encoding.gop_frames,
        "vbv_ms": vbv_ms,
    })
}

struct VerifiedStereoPair {
    left_name: String,
    right_name: String,
    sample_count: Option<u64>,
}

/// Remove any half-unlinked session directories inside `/data/.miro-ego/deleting/` left behind
/// if power failed after atomic trash staging during `deleteSessions`.
///
/// R2-STO-09: Anchors directory enumeration and recursive removal strictly to open directory
/// descriptors (`hidden_meta_dir` -> `openat("deleting")` -> `remove_dir_tree_pinned`) with
/// per-entry `st_dev` verification at every nested level.
pub fn sweep_interrupted_deletions(paths: &DataVolumePaths) {
    let Ok(meta_fd) = open_directory_safe(&paths.hidden_meta_dir()) else {
        return;
    };
    let Ok(meta_stat) = fstat(meta_fd.as_raw_fd()) else {
        return;
    };
    let expected_dev = meta_stat.st_dev;
    let Ok(del_fd) = openat_retry(
        meta_fd.as_raw_fd(),
        c"deleting",
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    ) else {
        return;
    };
    let Ok(del_stat) = fstat(del_fd.as_raw_fd()) else {
        return;
    };
    if del_stat.st_dev != expected_dev {
        return;
    }
    let Ok(names) = list_dir_names_pinned(del_fd.as_raw_fd()) else {
        return;
    };
    let mut removed_any = false;
    for name in names {
        let Ok(st) = fstatat_nofollow(del_fd.as_raw_fd(), &name) else {
            continue;
        };
        if st.st_dev != expected_dev {
            continue;
        }
        let kind = st.st_mode & libc::S_IFMT;
        if kind == libc::S_IFLNK {
            continue;
        }
        if kind == libc::S_IFDIR {
            if remove_dir_tree_pinned(del_fd.as_raw_fd(), &name, expected_dev).is_ok() {
                removed_any = true;
            }
        } else if kind == libc::S_IFREG && unlinkat_retry(del_fd.as_raw_fd(), &name, 0).is_ok() {
            removed_any = true;
        }
    }
    if removed_any {
        let _ = fsync_directory(&paths.deleting_dir());
    }
}

fn find_contiguous_valid_stereo_pairs(video_dir: &Path) -> StorageResult<Vec<VerifiedStereoPair>> {
    if !video_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    for idx in 0_u64..100_000 {
        let left_name = format!("left_{idx:05}.mp4");
        let right_name = format!("right_{idx:05}.mp4");
        let left_path = video_dir.join(&left_name);
        let right_path = video_dir.join(&right_name);
        let left_info = inspect_mp4_segment(&left_path).ok().flatten();
        let right_info = inspect_mp4_segment(&right_path).ok().flatten();
        let (Some(l_samples), Some(r_samples)) = (left_info, right_info) else {
            break;
        };
        if l_samples != r_samples {
            break;
        }
        pairs.push(VerifiedStereoPair {
            left_name,
            right_name,
            sample_count: l_samples,
        });
    }
    Ok(pairs)
}

/// Fast structural ISO-BMFF (MP4) box walk verifying `ftyp` at offset 0, non-empty `mdat`,
/// finalized `moov`, and (when `trak/mdia/minf/stbl/stsz` is present) non-zero `stsz` sample count.
pub fn validate_mp4_boxes(path: &Path) -> StorageResult<bool> {
    Ok(inspect_mp4_segment(path)?.is_some())
}

fn inspect_mp4_segment(path: &Path) -> StorageResult<Option<Option<u64>>> {
    let mut file = match open_readonly_safe(path) {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    let st = fstat(file.as_raw_fd())
        .map_err(|err| StorageError::io("mp4_stat_failed", "fstat mp4 segment", err))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Ok(None);
    }
    let Ok(file_size) = u64::try_from(st.st_size) else {
        return Ok(None);
    };
    if file_size < 32 {
        return Ok(None);
    }

    let mut offset = 0_u64;
    let mut saw_ftyp_at_zero = false;
    let mut saw_non_empty_mdat = false;
    let mut saw_moov = false;
    let mut stsz_samples: Option<u64> = None;
    let mut saw_trak = false;
    let mut box_count = 0_usize;

    while offset < file_size {
        box_count += 1;
        if box_count > 4096 || file_size - offset < 8 {
            return Ok(None);
        }
        let Some((box_type, box_size, header_len)) =
            read_mp4_box_header(&mut file, offset, file_size)
        else {
            return Ok(None);
        };

        if offset == 0 {
            if &box_type != b"ftyp" || box_size < 16 {
                return Ok(None);
            }
            saw_ftyp_at_zero = true;
        }

        if &box_type == b"mdat" && box_size > header_len {
            saw_non_empty_mdat = true;
        } else if &box_type == b"moov" && box_size > header_len {
            saw_moov = true;
            let moov_start = offset + header_len;
            let moov_end = offset + box_size;
            match parse_moov_stsz_samples(&mut file, moov_start, moov_end) {
                MoovStszOutcome::Invalid => return Ok(None),
                MoovStszOutcome::NoTrak => {}
                MoovStszOutcome::Samples(count) => {
                    saw_trak = true;
                    stsz_samples = Some(count);
                }
            }
        }

        offset += box_size;
    }

    if offset != file_size || !saw_ftyp_at_zero || !saw_non_empty_mdat || !saw_moov {
        return Ok(None);
    }
    if saw_trak && stsz_samples.unwrap_or(0) == 0 {
        return Ok(None);
    }
    Ok(Some(stsz_samples))
}

enum MoovStszOutcome {
    NoTrak,
    Samples(u64),
    Invalid,
}

fn read_mp4_box_header(
    file: &mut File,
    offset: u64,
    limit_end: u64,
) -> Option<([u8; 4], u64, u64)> {
    if limit_end.saturating_sub(offset) < 8 {
        return None;
    }
    let mut header = [0_u8; 8];
    read_exact_at(file, offset, &mut header).ok()?;
    let size32 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
    let box_type = [header[4], header[5], header[6], header[7]];
    let (box_size, header_len) = if size32 == 0 {
        return None;
    } else if size32 == 1 {
        if limit_end.saturating_sub(offset) < 16 {
            return None;
        }
        let mut ext = [0_u8; 8];
        read_exact_at(file, offset + 8, &mut ext).ok()?;
        let ext_size = u64::from_be_bytes(ext);
        if ext_size < 16 {
            return None;
        }
        (ext_size, 16_u64)
    } else {
        let s = u64::from(size32);
        if s < 8 {
            return None;
        }
        (s, 8_u64)
    };
    if offset
        .checked_add(box_size)
        .is_none_or(|end| end > limit_end)
    {
        return None;
    }
    Some((box_type, box_size, header_len))
}

fn parse_moov_stsz_samples(file: &mut File, start: u64, end: u64) -> MoovStszOutcome {
    let mut cursor = start;
    let mut saw_trak = false;
    let mut found_samples: Option<u64> = None;
    let mut guard = 0_usize;
    while cursor < end {
        guard += 1;
        if guard > 1024 {
            return MoovStszOutcome::Invalid;
        }
        let Some((btype, bsize, hlen)) = read_mp4_box_header(file, cursor, end) else {
            return MoovStszOutcome::Invalid;
        };
        if &btype == b"trak" {
            saw_trak = true;
            if let Some(samples) = find_stsz_in_container(file, cursor + hlen, cursor + bsize, 0) {
                if samples == 0 {
                    return MoovStszOutcome::Invalid;
                }
                found_samples = Some(samples);
            } else {
                return MoovStszOutcome::Invalid;
            }
        }
        cursor += bsize;
    }
    if !saw_trak {
        MoovStszOutcome::NoTrak
    } else if let Some(n) = found_samples {
        MoovStszOutcome::Samples(n)
    } else {
        MoovStszOutcome::Invalid
    }
}

fn find_stsz_in_container(file: &mut File, start: u64, end: u64, depth: usize) -> Option<u64> {
    if depth > 6 {
        return None;
    }
    let mut cursor = start;
    let mut guard = 0_usize;
    while cursor < end {
        guard += 1;
        if guard > 1024 {
            return None;
        }
        let (btype, bsize, hlen) = read_mp4_box_header(file, cursor, end)?;
        let payload_start = cursor + hlen;
        let payload_end = cursor + bsize;
        if matches!(&btype, b"mdia" | b"minf" | b"stbl") {
            if let Some(n) = find_stsz_in_container(file, payload_start, payload_end, depth + 1) {
                return Some(n);
            }
        } else if &btype == b"stsz" {
            let payload_len = payload_end.saturating_sub(payload_start);
            if payload_len < 12 {
                return None;
            }
            let mut stsz_hdr = [0_u8; 12];
            read_exact_at(file, payload_start, &mut stsz_hdr).ok()?;
            let sample_size =
                u32::from_be_bytes([stsz_hdr[4], stsz_hdr[5], stsz_hdr[6], stsz_hdr[7]]);
            let sample_count = u64::from(u32::from_be_bytes([
                stsz_hdr[8],
                stsz_hdr[9],
                stsz_hdr[10],
                stsz_hdr[11],
            ]));
            if sample_count == 0 {
                return None;
            }
            if sample_size == 0
                && payload_len < 12_u64.saturating_add(sample_count.saturating_mul(4))
            {
                return None;
            }
            return Some(sample_count);
        }
        cursor += bsize;
    }
    None
}

fn read_exact_at(file: &mut File, offset: u64, buf: &mut [u8]) -> io::Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buf)
}

/// Check whether a [`StorageError`] represents a transient volume/capacity/writability fault
/// (`ENOSPC`, `EROFS`, `EIO`, `EDQUOT`, `EACCES`, or `Unavailable`) where recoverable staging
/// directories must NOT be moved into `quarantine/`.
pub fn is_transient_storage_error(err: &StorageError) -> bool {
    match err {
        StorageError::Unavailable { .. } => true,
        StorageError::Io { source, .. } => matches!(
            source.raw_os_error(),
            Some(libc::ENOSPC | libc::EROFS | libc::EIO | libc::EDQUOT | libc::EACCES)
        ),
        _ => false,
    }
}

/// Quarantine a failed or split-brain session directory under `/data/.miro-ego/quarantine/`,
/// verifying that `.miro-ego` exists on the mounted volume so `/data` is never created on ext4.
pub fn quarantine_session_directory(
    paths: &DataVolumePaths,
    src_dir: &Path,
    base_name: &str,
) -> StorageResult<String> {
    if !paths.hidden_meta_dir().is_dir() {
        return Err(StorageError::Unavailable {
            message: "recording volume metadata directory does not exist".to_owned(),
        });
    }
    move_to_quarantine(&paths.quarantine_dir(), src_dir, base_name)
}

pub(crate) fn cleanup_empty_date_parent(recordings_root: &Path, final_root: &Path) {
    if let Some(parent) = final_root.parent() {
        if parent != recordings_root && fs::remove_dir(parent).is_ok() {
            let _ = fsync_directory(recordings_root);
        }
    }
}

fn load_committed_terminal_session_ids(paths: &DataVolumePaths) -> HashSet<String> {
    let mut out = HashSet::new();
    let receipts_file = paths.receipts_dir().join("coordinator-receipts.json");
    let Ok(val) = read_bounded_json_value(&receipts_file, 1024 * 1024, 16) else {
        return out;
    };
    if let Some(items) = val.get("unsuccessful").and_then(Value::as_array) {
        for item in items {
            let rs = item.get("outcome").and_then(|o| o.get("recording_state"));
            let state = rs.and_then(|r| r.get("state")).and_then(Value::as_str);
            if matches!(state, Some("failed" | "abandoned")) {
                if let Some(sid) = rs.and_then(|r| r.get("session_id")).and_then(Value::as_str) {
                    out.insert(sid.to_owned());
                }
            }
        }
    }
    out
}

fn partial_matches_committed_unsuccessful(
    partial_path: &Path,
    partial_name: &str,
    committed_ids: &HashSet<String>,
) -> bool {
    if committed_ids.is_empty() {
        return false;
    }
    if let Some(stem) = partial_name.strip_suffix(".partial") {
        if committed_ids.contains(stem) {
            return true;
        }
    }
    for marker in ["capture.json", "recording.json"] {
        if let Ok(v) =
            read_bounded_json_value(&partial_path.join(marker), MAX_CONTROL_JSON_BYTES, 16)
        {
            if let Some(sid) = v.get("session_id").and_then(Value::as_str) {
                if committed_ids.contains(sid) {
                    return true;
                }
            }
        }
    }
    false
}

struct RecoveredAudioResult {
    manifest_audio: Value,
    kept_wav_names: HashSet<String>,
}

struct CheckpointedAudioEntry {
    index: u64,
    path: String,
    start_sample: u64,
    end_sample: u64,
    start_time_seconds: Option<f64>,
    end_time_seconds: Option<f64>,
    bytes: Option<u64>,
    sha256: Option<String>,
}

struct ValidatedWavHeader {
    sample_rate: u32,
    channels: u16,
    pcm_payload_bytes: u64,
    sample_frames: u64,
}

fn build_not_recorded_audio_json(requested_mode: &str) -> Value {
    let reason = if requested_mode == "disabled" {
        "user_disabled"
    } else {
        "recording_interrupted"
    };
    json!({
        "state": "not_recorded",
        "requested_mode": requested_mode,
        "resolved_mode": "disabled",
        "reason": reason,
    })
}

fn recover_durable_audio_segments(
    partial_path: &Path,
    requested_mode: &str,
    video_duration_seconds: f64,
) -> StorageResult<RecoveredAudioResult> {
    let audio_dir = partial_path.join("audio");
    if requested_mode == "disabled" || !audio_dir.is_dir() {
        return Ok(RecoveredAudioResult {
            manifest_audio: build_not_recorded_audio_json(requested_mode),
            kept_wav_names: HashSet::new(),
        });
    }

    let Ok(partial_meta) = fs::symlink_metadata(partial_path) else {
        return Ok(RecoveredAudioResult {
            manifest_audio: build_not_recorded_audio_json(requested_mode),
            kept_wav_names: HashSet::new(),
        });
    };
    let Ok(audio_meta) = fs::symlink_metadata(&audio_dir) else {
        return Ok(RecoveredAudioResult {
            manifest_audio: build_not_recorded_audio_json(requested_mode),
            kept_wav_names: HashSet::new(),
        });
    };
    if audio_meta.file_type().is_symlink()
        || !audio_meta.is_dir()
        || audio_meta.dev() != partial_meta.dev()
    {
        return Ok(RecoveredAudioResult {
            manifest_audio: build_not_recorded_audio_json(requested_mode),
            kept_wav_names: HashSet::new(),
        });
    }

    let Some(entries) = load_audio_checkpoint_entries(&audio_dir, partial_meta.dev()) else {
        return Ok(RecoveredAudioResult {
            manifest_audio: build_not_recorded_audio_json(requested_mode),
            kept_wav_names: HashSet::new(),
        });
    };

    let mut kept_wav_names = HashSet::new();
    let mut segments_json = Vec::new();
    let mut expected_sample = 0_u64;
    let mut common_rate: Option<u32> = None;
    let mut common_channels: Option<u16> = None;
    let mut first_start_time: Option<f64> = None;
    let mut last_end_time: Option<f64> = None;

    for (expected_idx, entry) in entries.iter().enumerate() {
        let idx = expected_idx as u64;
        let expected_leaf = format!("audio_{idx:05}.wav");
        let expected_rel = format!("audio/{expected_leaf}");
        if entry.index != idx
            || entry.path != expected_rel
            || entry.start_sample != expected_sample
            || entry.end_sample <= entry.start_sample
        {
            break;
        }

        let wav_path = audio_dir.join(&expected_leaf);
        let Some(wav_hdr) = validate_durable_wav_segment(&wav_path, partial_meta.dev()) else {
            break;
        };
        let expected_frames = entry.end_sample - entry.start_sample;
        if wav_hdr.sample_frames != expected_frames {
            break;
        }
        if let Some(rate) = common_rate {
            if wav_hdr.sample_rate != rate {
                break;
            }
        } else {
            common_rate = Some(wav_hdr.sample_rate);
        }
        if let Some(ch) = common_channels {
            if wav_hdr.channels != ch {
                break;
            }
        } else {
            common_channels = Some(wav_hdr.channels);
        }

        let computed_start = (entry.start_sample as f64) / f64::from(wav_hdr.sample_rate);
        let computed_end = (entry.end_sample as f64) / f64::from(wav_hdr.sample_rate);
        let start_t = entry
            .start_time_seconds
            .filter(|t| t.is_finite() && *t >= 0.0)
            .unwrap_or(computed_start);
        let end_t = entry
            .end_time_seconds
            .filter(|t| t.is_finite() && *t > start_t)
            .unwrap_or(computed_end);
        if end_t <= start_t || end_t <= 0.0 {
            break;
        }
        // Stop before any segment that begins completely after the recovered video prefix.
        if idx > 0 && video_duration_seconds > 0.0 && start_t >= video_duration_seconds {
            break;
        }

        let Ok(digest) = hash_file(&wav_path) else {
            break;
        };
        if let Some(expected_bytes) = entry.bytes {
            if digest.identity.size != expected_bytes {
                break;
            }
        }
        if let Some(expected_sha) = &entry.sha256 {
            if &digest.sha256 != expected_sha {
                break;
            }
        }

        if first_start_time.is_none() {
            first_start_time = Some(start_t);
        }
        last_end_time = Some(end_t);
        expected_sample = entry.end_sample;
        kept_wav_names.insert(expected_leaf);
        segments_json.push(json!({
            "index": idx,
            "start_sample": entry.start_sample,
            "end_sample": entry.end_sample,
            "start_time_seconds": start_t,
            "end_time_seconds": end_t,
            "pcm_payload_bytes": wav_hdr.pcm_payload_bytes,
            "wav_header_bytes": 44_u64,
            "artifact": {
                "artifact_id": digest.sha256,
                "role": "audio.wav",
                "path": expected_rel,
                "media_type": "audio/wav",
                "bytes": digest.identity.size,
                "sha256": digest.sha256,
            }
        }));
    }

    let (Some(sample_rate), Some(channels), Some(start_t), Some(end_t)) = (
        common_rate,
        common_channels,
        first_start_time,
        last_end_time,
    ) else {
        return Ok(RecoveredAudioResult {
            manifest_audio: build_not_recorded_audio_json(requested_mode),
            kept_wav_names: HashSet::new(),
        });
    };
    if segments_json.is_empty() || expected_sample == 0 {
        return Ok(RecoveredAudioResult {
            manifest_audio: build_not_recorded_audio_json(requested_mode),
            kept_wav_names: HashSet::new(),
        });
    }

    let recorded_req_mode = if requested_mode == "enabled" {
        "enabled"
    } else {
        "device_default"
    };
    let mut audio_obj = json!({
        "state": "recorded",
        "requested_mode": recorded_req_mode,
        "resolved_mode": "enabled",
        "codec": "pcm_s16le",
        "container": "wav",
        "sample_format": "S16_LE",
        "sample_rate": sample_rate,
        "channels": channels,
        "sample_count": expected_sample,
        "sync": {
            "time_base": "host_monotonic",
            "start_time_seconds": start_t,
            "end_time_seconds": end_t,
            "video_time_reference": "session_time_seconds",
        },
        "segments": segments_json,
    });
    if let Some(clock_val) = load_optional_audio_capture_clock(partial_path, partial_meta.dev()) {
        if let Some(map) = audio_obj.as_object_mut() {
            map.insert("capture_clock".to_owned(), clock_val);
        }
    }

    Ok(RecoveredAudioResult {
        manifest_audio: audio_obj,
        kept_wav_names,
    })
}

fn load_optional_audio_capture_clock(partial_path: &Path, expected_dev: u64) -> Option<Value> {
    let clock_path = partial_path.join(AUDIO_CAPTURE_CLOCK_REL_PATH);
    let meta = fs::symlink_metadata(&clock_path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.dev() != expected_dev {
        return None;
    }
    let val = read_bounded_json_value(&clock_path, MAX_CONTROL_JSON_BYTES, 16).ok()?;
    if val.get("schema").and_then(Value::as_str) == Some(AUDIO_CLOCK_SCHEMA) {
        Some(val)
    } else {
        None
    }
}

fn load_audio_checkpoint_entries(
    audio_dir: &Path,
    expected_dev: u64,
) -> Option<Vec<CheckpointedAudioEntry>> {
    let ckpt_path = audio_dir.join("checkpoint.json");
    let ckpt_meta = fs::symlink_metadata(&ckpt_path).ok()?;
    if ckpt_meta.file_type().is_symlink() || !ckpt_meta.is_file() || ckpt_meta.dev() != expected_dev
    {
        return None;
    }
    let head = read_bounded_json_value(&ckpt_path, MAX_CONTROL_JSON_BYTES, 16).ok()?;
    if head.get("schema").and_then(Value::as_str) != Some(AUDIO_CHECKPOINT_SCHEMA) {
        return None;
    }

    // Mode 1: Incremental journal (`checkpoint.json` header + `checkpoint.ndjson` verified prefix).
    if let (Some(journal_bytes), Some(expected_journal_sha)) = (
        head.get("journal_bytes").and_then(Value::as_u64),
        head.get("journal_sha256").and_then(Value::as_str),
    ) {
        let prefix_len = usize::try_from(journal_bytes).ok()?;
        if prefix_len > MAX_AUDIO_JOURNAL_BYTES {
            return None;
        }
        let mut parsed = Vec::new();
        if prefix_len > 0 {
            let journal_path = audio_dir.join("checkpoint.ndjson");
            let mut jfile = open_readonly_safe(&journal_path).ok()?;
            let jst = fstat(jfile.as_raw_fd()).ok()?;
            if (jst.st_mode & libc::S_IFMT) != libc::S_IFREG || jst.st_dev != expected_dev {
                return None;
            }
            let jsize = u64::try_from(jst.st_size).ok()?;
            if jsize < journal_bytes {
                return None;
            }
            let mut prefix = vec![0_u8; prefix_len];
            jfile.read_exact(&mut prefix).ok()?;
            if sha256_hex(&prefix) != expected_journal_sha {
                return None;
            }
            for (expected_seq, line) in prefix
                .split(|&b| b == b'\n')
                .filter(|l| !l.is_empty())
                .enumerate()
            {
                let row: Value = serde_json::from_slice(line).ok()?;
                if row.get("sequence").and_then(Value::as_u64) != Some(expected_seq as u64) {
                    return None;
                }
                let segs = row.get("segments").and_then(Value::as_array)?;
                for raw_seg in segs {
                    parsed.push(parse_checkpoint_segment_value(raw_seg)?);
                }
            }
            if let Some(expected_records) = head.get("journal_records").and_then(Value::as_u64) {
                let actual_records = prefix
                    .split(|&b| b == b'\n')
                    .filter(|l| !l.is_empty())
                    .count() as u64;
                if actual_records != expected_records {
                    return None;
                }
            }
        }
        if let Some(expected_seg_count) = head.get("segment_count").and_then(Value::as_u64) {
            if parsed.len() as u64 != expected_seg_count {
                return None;
            }
        }
        return Some(parsed);
    }

    // Mode 2: Standalone inline `segments` array inside `checkpoint.json`.
    let segs = head.get("segments").and_then(Value::as_array)?;
    let mut parsed = Vec::with_capacity(segs.len());
    for raw_seg in segs {
        parsed.push(parse_checkpoint_segment_value(raw_seg)?);
    }
    Some(parsed)
}

fn parse_checkpoint_segment_value(raw: &Value) -> Option<CheckpointedAudioEntry> {
    let index = raw.get("index")?.as_u64()?;
    let path = raw
        .get("path")
        .or_else(|| raw.get("relative_path"))?
        .as_str()?
        .to_owned();
    let start_sample = raw.get("start_sample")?.as_u64()?;
    let end_sample = raw.get("end_sample")?.as_u64()?;
    let start_time_seconds = raw.get("start_time_seconds").and_then(Value::as_f64);
    let end_time_seconds = raw.get("end_time_seconds").and_then(Value::as_f64);
    let bytes = raw.get("bytes").and_then(Value::as_u64);
    let sha256 = raw
        .get("sha256")
        .and_then(Value::as_str)
        .filter(|s| miro_ego_core::ids::is_valid_sha256(s))
        .map(str::to_owned);
    Some(CheckpointedAudioEntry {
        index,
        path,
        start_sample,
        end_sample,
        start_time_seconds,
        end_time_seconds,
        bytes,
        sha256,
    })
}

fn validate_durable_wav_segment(path: &Path, expected_dev: u64) -> Option<ValidatedWavHeader> {
    let mut file = open_readonly_safe(path).ok()?;
    let st = fstat(file.as_raw_fd()).ok()?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_dev != expected_dev {
        return None;
    }
    #[allow(clippy::useless_conversion)]
    let nlink = u64::from(st.st_nlink);
    if nlink != 1 {
        return None;
    }
    let file_size = u64::try_from(st.st_size).ok()?;
    if file_size <= 44 {
        return None;
    }

    let mut hdr = [0_u8; 44];
    file.read_exact(&mut hdr).ok()?;
    if &hdr[0..4] != b"RIFF" || &hdr[8..12] != b"WAVE" || &hdr[12..16] != b"fmt " {
        return None;
    }
    let riff_size = u64::from(u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]));
    let fmt_chunk_size = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let audio_format = u16::from_le_bytes([hdr[20], hdr[21]]);
    let channels = u16::from_le_bytes([hdr[22], hdr[23]]);
    let sample_rate = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]);
    let byte_rate = u32::from_le_bytes([hdr[28], hdr[29], hdr[30], hdr[31]]);
    let block_align = u16::from_le_bytes([hdr[32], hdr[33]]);
    let bits_per_sample = u16::from_le_bytes([hdr[34], hdr[35]]);
    if fmt_chunk_size != 16
        || audio_format != 1
        || !(1..=8).contains(&channels)
        || !(8_000..=384_000).contains(&sample_rate)
        || bits_per_sample != 16
        || &hdr[36..40] != b"data"
    {
        return None;
    }
    let frame_bytes = u64::from(channels) * 2;
    if u64::from(block_align) != frame_bytes
        || u64::from(byte_rate) != u64::from(sample_rate) * frame_bytes
    {
        return None;
    }
    let data_size = u64::from(u32::from_le_bytes([hdr[40], hdr[41], hdr[42], hdr[43]]));
    if data_size == 0
        || riff_size.checked_add(8) != Some(file_size)
        || data_size.checked_add(44) != Some(file_size)
        || data_size % frame_bytes != 0
    {
        return None;
    }
    Some(ValidatedWavHeader {
        sample_rate,
        channels,
        pcm_payload_bytes: data_size,
        sample_frames: data_size / frame_bytes,
    })
}

fn is_audio_checkpoint_control_name(name: &str) -> bool {
    matches!(
        name,
        "checkpoint.json" | "checkpoint.ndjson" | "capture-clock.json"
    )
}

fn collect_unrecoverable_tail_files(
    partial_path: &Path,
    kept_video_names: &HashSet<String>,
    kept_audio_names: &HashSet<String>,
) -> StorageResult<Vec<(PathBuf, String)>> {
    let mut stray_files: Vec<(PathBuf, String)> = Vec::new();

    let video_dir = partial_path.join("video");
    if video_dir.is_dir() {
        for entry in fs::read_dir(&video_dir)
            .map_err(|err| StorageError::io("recovery_readdir", "readdir staging video", err))?
            .flatten()
        {
            if let Ok(name) = entry.file_name().into_string() {
                if !kept_video_names.contains(&name) {
                    stray_files.push((entry.path(), format!("video_{name}")));
                }
            }
        }
    }

    // Move any `.tmp` files at session root and any uncommitted/truncated audio tail files,
    // while keeping `audio/checkpoint.json` & `audio/checkpoint.ndjson` until catalog admit succeeds!
    for entry in fs::read_dir(partial_path)
        .map_err(|err| StorageError::io("recovery_readdir", "readdir staging root", err))?
        .flatten()
    {
        if let Ok(name) = entry.file_name().into_string() {
            if name.contains(".tmp") {
                stray_files.push((entry.path(), name));
            } else if name == "audio" {
                let audio_path = entry.path();
                if audio_path.is_dir() {
                    for aentry in fs::read_dir(&audio_path)
                        .map_err(|err| {
                            StorageError::io("recovery_readdir", "readdir staging audio", err)
                        })?
                        .flatten()
                    {
                        if let Ok(aname) = aentry.file_name().into_string() {
                            if !kept_audio_names.contains(&aname)
                                && !is_audio_checkpoint_control_name(&aname)
                            {
                                stray_files.push((aentry.path(), format!("audio_{aname}")));
                            }
                        }
                    }
                } else {
                    stray_files.push((audio_path, name));
                }
            }
        }
    }
    Ok(stray_files)
}

fn count_unrecoverable_tail_files(
    partial_path: &Path,
    kept_video_names: &HashSet<String>,
    kept_audio_names: &HashSet<String>,
) -> StorageResult<usize> {
    let mut count =
        collect_unrecoverable_tail_files(partial_path, kept_video_names, kept_audio_names)?.len();
    let audio_dir = partial_path.join("audio");
    if audio_dir.is_dir() {
        for ckpt_name in ["checkpoint.json", "checkpoint.ndjson"] {
            if fs::symlink_metadata(audio_dir.join(ckpt_name)).is_ok() {
                count += 1;
            }
        }
    }
    Ok(count)
}

fn quarantine_unrecoverable_tail_files(
    quarantine_root: &Path,
    partial_path: &Path,
    partial_name: &str,
    kept_video_names: &HashSet<String>,
    kept_audio_names: &HashSet<String>,
) -> StorageResult<(usize, Option<PathBuf>)> {
    let stray_files =
        collect_unrecoverable_tail_files(partial_path, kept_video_names, kept_audio_names)?;
    if stray_files.is_empty() {
        return Ok((0, None));
    }

    fs::create_dir_all(quarantine_root)
        .map_err(|err| StorageError::io("quarantine_dir_create", "create quarantine root", err))?;
    let tail_dir_name =
        allocate_unique_child_dir(quarantine_root, &format!("{partial_name}-tail"))?;
    let tail_dir = quarantine_root.join(tail_dir_name);

    let mut moved = 0_usize;
    for (src, flat_name) in stray_files {
        let dst = tail_dir.join(flat_name);
        fs::rename(&src, &dst).map_err(|err| {
            StorageError::io(
                "quarantine_tail_move_failed",
                format!("move unrecoverable tail file {}", src.display()),
                err,
            )
        })?;
        moved += 1;
    }
    fsync_dir_pair(&tail_dir, quarantine_root);
    Ok((moved, Some(tail_dir)))
}

fn quarantine_post_admit_audio_checkpoints(
    quarantine_root: &Path,
    final_root: &Path,
    partial_name: &str,
    existing_tail_dir: Option<&Path>,
) -> usize {
    let audio_dir = final_root.join("audio");
    if !audio_dir.is_dir() {
        return 0;
    }
    let mut ckpt_files = Vec::new();
    for ckpt_name in ["checkpoint.json", "checkpoint.ndjson"] {
        let p = audio_dir.join(ckpt_name);
        if fs::symlink_metadata(&p).is_ok() {
            ckpt_files.push((p, format!("audio_{ckpt_name}")));
        }
    }
    if ckpt_files.is_empty() {
        return 0;
    }
    let tail_dir = match existing_tail_dir {
        Some(dir) => dir.to_path_buf(),
        None => {
            if fs::create_dir_all(quarantine_root).is_err() {
                return 0;
            }
            let Ok(name) =
                allocate_unique_child_dir(quarantine_root, &format!("{partial_name}-tail"))
            else {
                return 0;
            };
            quarantine_root.join(name)
        }
    };
    let mut moved = 0_usize;
    for (src, flat_name) in ckpt_files {
        if fs::rename(&src, tail_dir.join(flat_name)).is_ok() {
            moved += 1;
        }
    }
    fsync_dir_pair(&tail_dir, quarantine_root);
    moved
}

fn move_to_quarantine(
    quarantine_root: &Path,
    src_dir: &Path,
    base_name: &str,
) -> StorageResult<String> {
    fs::create_dir_all(quarantine_root).map_err(|err| {
        StorageError::io("quarantine_dir_create", "create quarantine directory", err)
    })?;
    let old_c = path_cstring(src_dir)?;
    for ordinal in 1..=MAX_COLLISION_ORDINALS {
        let candidate = if ordinal == 1 {
            base_name.to_owned()
        } else {
            format!("{base_name}_{ordinal:02}")
        };
        let dst = quarantine_root.join(&candidate);
        let new_c = path_cstring(&dst)?;
        match renameat2_noreplace(&old_c, &new_c) {
            Ok(()) => {
                let _ = fsync_directory(quarantine_root);
                return Ok(candidate);
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::EEXIST | libc::ENOTEMPTY)) => {
                continue;
            }
            Err(err) if matches!(err.raw_os_error(), Some(libc::ENOSYS | libc::EINVAL)) => {
                if fs::symlink_metadata(&dst).is_ok() {
                    continue;
                }
                fs::rename(src_dir, &dst).map_err(|e| {
                    StorageError::io("quarantine_move_failed", "move partial to quarantine", e)
                })?;
                let _ = fsync_directory(quarantine_root);
                return Ok(candidate);
            }
            Err(err) => {
                return Err(StorageError::io(
                    "quarantine_move_failed",
                    "renameat2 partial to quarantine",
                    err,
                ));
            }
        }
    }
    Err(StorageError::conflict(
        "quarantine_collision_limit",
        "exceeded quarantine directory collision limit",
    ))
}

fn allocate_unique_child_dir(parent: &Path, base_name: &str) -> StorageResult<String> {
    for ordinal in 1..=MAX_COLLISION_ORDINALS {
        let candidate = if ordinal == 1 {
            base_name.to_owned()
        } else {
            format!("{base_name}_{ordinal:02}")
        };
        let path = parent.join(&candidate);
        match fs::create_dir(&path) {
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(StorageError::io(
                    "quarantine_tail_create",
                    "create quarantine tail directory",
                    err,
                ));
            }
        }
    }
    Err(StorageError::conflict(
        "quarantine_collision_limit",
        "exceeded quarantine tail collision limit",
    ))
}

#[derive(Default)]
struct RecoveredFrameBounds {
    kept_count: u64,
    last_kept_monotonic_ns: Option<u64>,
    first_discarded_monotonic_ns: Option<u64>,
}

fn extract_ndjson_monotonic_ns(val: &Value) -> Option<u64> {
    val.get("host_monotonic_ns")
        .or_else(|| val.get("monotonic_ns"))
        .or_else(|| val.get("timestamp_ns"))
        .and_then(Value::as_u64)
}

fn sanitize_frames_ndjson_for_recovery(
    path: &Path,
    max_frames: u64,
    max_segments: u64,
    max_duration_seconds: f64,
) -> StorageResult<RecoveredFrameBounds> {
    let mut bounds = RecoveredFrameBounds::default();
    let kept = sanitize_ndjson_with_filter(path, |kept_so_far, val| {
        let frame_idx_ok = val
            .get("frame")
            .or_else(|| val.get("frame_index"))
            .and_then(Value::as_u64)
            .is_none_or(|f| f < max_frames);
        let seg_idx_ok = val
            .get("segment_index")
            .and_then(Value::as_u64)
            .is_none_or(|s| s < max_segments);
        let time_ok = val
            .get("session_time_seconds")
            .or_else(|| val.get("time_seconds"))
            .and_then(Value::as_f64)
            .is_none_or(|t| t <= max_duration_seconds + 1e-6);

        let keep = kept_so_far < max_frames && frame_idx_ok && seg_idx_ok && time_ok;
        if keep {
            if let Some(ns) = extract_ndjson_monotonic_ns(val) {
                bounds.last_kept_monotonic_ns = Some(
                    bounds
                        .last_kept_monotonic_ns
                        .map_or(ns, |prev| prev.max(ns)),
                );
            }
        } else if bounds.first_discarded_monotonic_ns.is_none() {
            bounds.first_discarded_monotonic_ns = extract_ndjson_monotonic_ns(val);
        }
        keep
    })?;
    bounds.kept_count = kept;
    Ok(bounds)
}

fn sanitize_imu_ndjson_for_recovery(
    path: &Path,
    frame_bounds: &RecoveredFrameBounds,
    frame_interval_ns: u64,
    max_duration_seconds: f64,
) -> StorageResult<u64> {
    let max_time_secs = max_duration_seconds + (frame_interval_ns as f64 / 1_000_000_000.0);
    sanitize_ndjson_with_filter(path, |_kept_so_far, val| {
        if let Some(ns) = extract_ndjson_monotonic_ns(val) {
            if let Some(cutoff_ns) = frame_bounds.first_discarded_monotonic_ns {
                if ns >= cutoff_ns {
                    return false;
                }
            } else if let Some(last_ns) = frame_bounds.last_kept_monotonic_ns {
                if ns > last_ns.saturating_add(frame_interval_ns) {
                    return false;
                }
            }
        }
        if let Some(t) = val
            .get("session_time_seconds")
            .or_else(|| val.get("time_seconds"))
            .and_then(Value::as_f64)
        {
            if t > max_time_secs + 1e-6 {
                return false;
            }
        }
        true
    })
}

/// Stream-scan an NDJSON file in bounded 64 KiB chunks and truncate in-place via `ftruncate`
/// at the last valid newline-terminated JSON line (zero 2x-RAM or 2x-disk rewrite).
pub fn sanitize_ndjson_file(path: &Path) -> StorageResult<u64> {
    sanitize_ndjson_with_filter(path, |_, _| true)
}

fn sanitize_ndjson_with_filter(
    path: &Path,
    mut keep_record: impl FnMut(u64, &Value) -> bool,
) -> StorageResult<u64> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let fname_os = path
        .file_name()
        .ok_or_else(|| StorageError::invalid_input("invalid_path", "invalid ndjson filename"))?;
    let target_name_c = CString::new(fname_os.as_bytes()).map_err(|_| {
        StorageError::invalid_input("invalid_path", "ndjson filename contains NUL byte")
    })?;
    let parent_dir = open_directory_safe(parent).map_err(|err| {
        StorageError::io("recovery_ndjson_open", "open ndjson parent directory", err)
    })?;
    let parent_fd = parent_dir.as_raw_fd();
    let parent_dev = fstat(parent_fd)
        .map_err(|err| StorageError::io("recovery_ndjson_stat", "fstat ndjson parent dir", err))?
        .st_dev;

    match fstatat_nofollow(parent_fd, &target_name_c) {
        Ok(st) => {
            if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_dev != parent_dev {
                return Err(StorageError::integrity(
                    "recovery_ndjson_invalid",
                    format!("ndjson target is not a regular file: {}", path.display()),
                ));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            write_bytes_atomic(path, b"", 0o640, true).map_err(|e| {
                StorageError::io("recovery_ndjson_create", "create empty ndjson file", e)
            })?;
            return Ok(0);
        }
        Err(err) => {
            return Err(StorageError::io(
                "recovery_ndjson_stat",
                "stat partial ndjson file",
                err,
            ));
        }
    }

    let file = openat_retry(
        parent_fd,
        &target_name_c,
        libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
    .map_err(|err| StorageError::io("recovery_ndjson_open", "open partial ndjson file", err))?;
    let st = fstat(file.as_raw_fd())
        .map_err(|err| StorageError::io("recovery_ndjson_stat", "fstat partial ndjson", err))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_dev != parent_dev {
        return Err(StorageError::integrity(
            "recovery_ndjson_invalid",
            "ndjson descriptor is not a regular file",
        ));
    }
    #[allow(clippy::useless_conversion)]
    let nlink = u64::from(st.st_nlink);
    if nlink != 1 {
        return Err(StorageError::integrity(
            "recovery_ndjson_invalid",
            "ndjson file must not have hardlinks",
        ));
    }
    let file_size = u64::try_from(st.st_size).map_err(|_| {
        StorageError::integrity("recovery_ndjson_invalid", "negative ndjson file size")
    })?;
    if file_size == 0 {
        return Ok(0);
    }

    const CHUNK_BYTES: usize = 64 * 1024;
    const MAX_NDJSON_LINE_BYTES: usize = 2 * 1024 * 1024;

    let mut chunk = vec![0_u8; CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut read_offset = 0_u64;
    let mut prefix_end = 0_u64;
    let mut valid_count = 0_u64;
    let mut needs_truncate = false;
    let mut saw_skip = false;
    let mut tmp_writer: Option<(CString, BufWriter<File>)> = None;

    let open_compaction_tmp = |prefix_bytes: u64| -> StorageResult<(CString, BufWriter<File>)> {
        let (tmp_name_c, tmp_file) = create_unique_temp_file_at(parent_fd, fname_os, 0o640)
            .map_err(|err| {
                StorageError::io(
                    "recovery_ndjson_compact",
                    "create unique ndjson compaction tmp",
                    err,
                )
            })?;
        let tmp_st = fstat(tmp_file.as_raw_fd()).map_err(|err| {
            let _ = unlinkat_retry(parent_fd, &tmp_name_c, 0);
            StorageError::io(
                "recovery_ndjson_compact",
                "fstat ndjson compaction tmp",
                err,
            )
        })?;
        #[allow(clippy::useless_conversion)]
        let tmp_nlink = u64::from(tmp_st.st_nlink);
        if (tmp_st.st_mode & libc::S_IFMT) != libc::S_IFREG
            || tmp_st.st_dev != parent_dev
            || tmp_nlink != 1
        {
            drop(tmp_file);
            let _ = unlinkat_retry(parent_fd, &tmp_name_c, 0);
            return Err(StorageError::integrity(
                "recovery_ndjson_compact",
                "ndjson compaction tmp failed regular-file identity check",
            ));
        }
        let mut writer = BufWriter::with_capacity(CHUNK_BYTES, tmp_file);
        let mut copy_off = 0_u64;
        let mut copy_buf = vec![0_u8; CHUNK_BYTES];
        while copy_off < prefix_bytes {
            let want = usize::try_from((prefix_bytes - copy_off).min(CHUNK_BYTES as u64))
                .unwrap_or(CHUNK_BYTES);
            let off = libc::off_t::try_from(copy_off).map_err(|_| {
                StorageError::integrity("recovery_ndjson_invalid", "ndjson offset overflow")
            })?;
            let read =
                pread_retry(file.as_raw_fd(), &mut copy_buf[..want], off).map_err(|err| {
                    StorageError::io("recovery_ndjson_read", "copy ndjson prefix to tmp", err)
                })?;
            if read == 0 {
                break;
            }
            if let Err(err) = writer.write_all(&copy_buf[..read]) {
                drop(writer);
                let _ = unlinkat_retry(parent_fd, &tmp_name_c, 0);
                return Err(StorageError::io(
                    "recovery_ndjson_compact",
                    "write ndjson prefix to tmp",
                    err,
                ));
            }
            copy_off += read as u64;
        }
        Ok((tmp_name_c, writer))
    };

    'scan: while read_offset < file_size {
        let to_read = usize::try_from((file_size - read_offset).min(CHUNK_BYTES as u64))
            .unwrap_or(CHUNK_BYTES);
        let off = libc::off_t::try_from(read_offset).map_err(|_| {
            StorageError::integrity("recovery_ndjson_invalid", "ndjson offset overflow")
        })?;
        let n = pread_retry(file.as_raw_fd(), &mut chunk[..to_read], off).map_err(|err| {
            StorageError::io("recovery_ndjson_read", "pread partial ndjson file", err)
        })?;
        if n == 0 {
            break;
        }

        let mut slice = &chunk[..n];
        let mut consumed_in_chunk = 0_u64;
        while !slice.is_empty() {
            if let Some(nl_idx) = slice.iter().position(|&b| b == b'\n') {
                let piece = &slice[..=nl_idx];
                if line_buf.len().saturating_add(piece.len()) > MAX_NDJSON_LINE_BYTES {
                    needs_truncate = true;
                    line_buf.clear();
                    break 'scan;
                }
                line_buf.extend_from_slice(piece);
                consumed_in_chunk += piece.len() as u64;
                slice = &slice[nl_idx + 1..];

                let trimmed = &line_buf[..line_buf.len() - 1];
                if trimmed.is_empty() {
                    needs_truncate = true;
                    saw_skip = true;
                    line_buf.clear();
                    continue;
                }
                if let Ok(parsed_val) = serde_json::from_slice::<Value>(trimmed) {
                    if !keep_record(valid_count, &parsed_val) {
                        needs_truncate = true;
                        saw_skip = true;
                        line_buf.clear();
                        continue;
                    }
                    if !saw_skip {
                        prefix_end = read_offset + consumed_in_chunk;
                    } else {
                        if tmp_writer.is_none() {
                            tmp_writer = Some(open_compaction_tmp(prefix_end)?);
                        }
                        if let Some((ref tmp_name_c, ref mut writer)) = tmp_writer
                            && let Err(err) = writer.write_all(&line_buf)
                        {
                            let cleanup_name = tmp_name_c.clone();
                            drop(tmp_writer.take());
                            let _ = unlinkat_retry(parent_fd, &cleanup_name, 0);
                            return Err(StorageError::io(
                                "recovery_ndjson_compact",
                                "write sanitized ndjson record to tmp",
                                err,
                            ));
                        }
                    }
                    valid_count += 1;
                    line_buf.clear();
                } else {
                    needs_truncate = true;
                    line_buf.clear();
                    break 'scan;
                }
            } else {
                if line_buf.len().saturating_add(slice.len()) > MAX_NDJSON_LINE_BYTES {
                    needs_truncate = true;
                    line_buf.clear();
                    break 'scan;
                }
                line_buf.extend_from_slice(slice);
                consumed_in_chunk += slice.len() as u64;
                break;
            }
        }
        read_offset += consumed_in_chunk;
    }

    if !line_buf.is_empty() {
        needs_truncate = true;
    }

    if let Some((tmp_name_c, mut writer)) = tmp_writer {
        if let Err(err) = writer.flush() {
            drop(writer);
            let _ = unlinkat_retry(parent_fd, &tmp_name_c, 0);
            return Err(StorageError::io(
                "recovery_ndjson_compact",
                "flush sanitized ndjson tmp",
                err,
            ));
        }
        let tmp_file = writer.into_inner().map_err(|err| {
            let _ = unlinkat_retry(parent_fd, &tmp_name_c, 0);
            StorageError::io(
                "recovery_ndjson_compact",
                "unwrap sanitized ndjson tmp writer",
                err.into_error(),
            )
        })?;
        if let Err(err) = tmp_file.sync_all() {
            drop(tmp_file);
            let _ = unlinkat_retry(parent_fd, &tmp_name_c, 0);
            return Err(StorageError::io(
                "recovery_ndjson_sync",
                "fsync sanitized ndjson tmp",
                err,
            ));
        }
        drop(tmp_file);
        drop(file);
        if let Err(err) = renameat_retry(parent_fd, &tmp_name_c, parent_fd, &target_name_c) {
            let _ = unlinkat_retry(parent_fd, &tmp_name_c, 0);
            return Err(StorageError::io(
                "recovery_ndjson_compact",
                "rename sanitized ndjson tmp over target",
                err,
            ));
        }
        let _ = fsync_dir_fd(&parent_dir);
    } else if needs_truncate || prefix_end < file_size {
        ftruncate_ndjson_fd(file.as_raw_fd(), prefix_end).map_err(|err| {
            StorageError::io(
                "recovery_ndjson_truncate",
                "ftruncate sanitized ndjson file",
                err,
            )
        })?;
        file.sync_all().map_err(|err| {
            StorageError::io("recovery_ndjson_sync", "fsync sanitized ndjson file", err)
        })?;
    }

    Ok(valid_count)
}

fn ftruncate_ndjson_fd(fd: libc::c_int, new_size: u64) -> io::Result<()> {
    let off = libc::off_t::try_from(new_size)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "ftruncate size overflow"))?;
    loop {
        // SAFETY: `fd` is a valid open regular file descriptor.
        if unsafe { libc::ftruncate(fd, off) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

struct PartialMetadata {
    session_id: String,
    take_id: String,
    take_sequence: u64,
    continuation_of: Option<String>,
    volume_id: String,
    capture_mode: String,
    display_name: String,
    device_id: String,
    device_label: String,
    hardware_fingerprint: String,
    platform: String,
    software_version: String,
    commit: String,
    started_at: String,
    timezone: String,
    camera_width: u32,
    camera_height: u32,
    sensor_fps: f64,
    frame_decimation: u32,
    segment_frames: u64,
    encoding: RecordingEncoding,
    explicit_imu_sidecar: Option<ImuSidecarMode>,
    audio_requested_mode: String,
}

fn load_partial_metadata(
    partial_path: &Path,
    paths: &DataVolumePaths,
    defaults: &RecoveryDefaults,
) -> PartialMetadata {
    let capture_meta = read_bounded_json_value(
        &partial_path.join("capture.json"),
        MAX_CONTROL_JSON_BYTES,
        16,
    )
    .ok();
    let rec_meta = read_bounded_json_value(
        &partial_path.join("recording.json"),
        MAX_CONTROL_JSON_BYTES,
        16,
    )
    .ok();
    let manifest_meta = read_bounded_json_value(
        &partial_path.join("manifest.json"),
        MAX_CONTROL_JSON_BYTES,
        16,
    )
    .ok();
    let vol_meta = read_bounded_json_value(&paths.volume_metadata_file(), 8 * 1024, 8).ok();

    let pick_str = |key: &str| -> Option<String> {
        capture_meta
            .as_ref()
            .and_then(|v| v.get(key))
            .and_then(Value::as_str)
            .or_else(|| {
                rec_meta
                    .as_ref()
                    .and_then(|v| v.get(key))
                    .and_then(Value::as_str)
            })
            .or_else(|| {
                manifest_meta
                    .as_ref()
                    .and_then(|v| v.get(key))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned)
    };

    let stem_uuid = partial_path
        .file_name()
        .and_then(|os| os.to_str())
        .and_then(|name| name.strip_suffix(".partial"))
        .filter(|stem| is_valid_uuid_v7(stem))
        .map(str::to_owned);

    let session_id = pick_str("session_id")
        .filter(|s| is_valid_uuid_v7(s))
        .or(stem_uuid)
        .unwrap_or_else(new_uuid_v7);

    let manifest_take = manifest_meta.as_ref().and_then(|m| m.get("take"));
    let take_id = pick_str("take_id")
        .or_else(|| {
            manifest_take
                .and_then(|t| t.get("take_id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| is_valid_uuid_v7(s))
        .unwrap_or_else(|| session_id.clone());

    let continuation_of = pick_str("continuation_of")
        .or_else(|| {
            manifest_take
                .and_then(|t| t.get("continuation_of"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| is_valid_uuid_v7(s));

    let take_sequence = capture_meta
        .as_ref()
        .and_then(|v| v.get("take_sequence"))
        .and_then(Value::as_u64)
        .or_else(|| {
            manifest_take
                .and_then(|t| t.get("sequence"))
                .and_then(Value::as_u64)
        })
        .filter(|&s| (continuation_of.is_some() && s >= 2) || (continuation_of.is_none() && s == 1))
        .unwrap_or(if continuation_of.is_some() { 2 } else { 1 });

    let volume_id = pick_str("volume_id")
        .or_else(|| {
            rec_meta
                .as_ref()
                .and_then(|v| v.get("storage"))
                .and_then(|s| s.get("volume_id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .or_else(|| {
            vol_meta
                .as_ref()
                .and_then(|v| v.get("volume_id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|s| is_valid_uuid_v4(s))
        .unwrap_or_else(new_uuid_v4);

    let capture_mode = pick_str("capture_mode")
        .filter(|m| m == "production" || m == "calibration")
        .unwrap_or_else(|| "production".to_owned());
    let display_name = pick_str("display_name")
        .filter(|s| {
            let count = s.chars().count();
            (1..=160).contains(&count)
        })
        .unwrap_or_else(|| format!("Recovered {session_id}"));
    let started_at = pick_str("started_at")
        .or_else(|| {
            manifest_meta
                .as_ref()
                .and_then(|m| m.get("time"))
                .and_then(|t| t.get("started_at"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .or_else(|| pick_str("updated_at"))
        .filter(|s| parse_rfc3339_utc_nanos(s).is_some())
        .unwrap_or_else(now_rfc3339_utc);

    let segment_frames = capture_meta
        .as_ref()
        .and_then(|v| v.get("segment_frames"))
        .and_then(Value::as_u64)
        .filter(|&n| n > 0)
        .unwrap_or(defaults.segment_frames);

    let cap_device = capture_meta.as_ref().and_then(|v| v.get("device"));
    let rec_device = rec_meta.as_ref().and_then(|v| v.get("device"));
    let man_device = manifest_meta.as_ref().and_then(|v| v.get("device"));
    let pick_dev_str = |key: &str| -> Option<String> {
        cap_device
            .and_then(|d| d.get(key))
            .and_then(Value::as_str)
            .or_else(|| rec_device.and_then(|d| d.get(key)).and_then(Value::as_str))
            .or_else(|| man_device.and_then(|d| d.get(key)).and_then(Value::as_str))
            .map(str::to_owned)
    };

    let device_id = pick_dev_str("device_id")
        .filter(|s| is_valid_uuid_v4(s))
        .unwrap_or_else(|| defaults.device_id.clone());
    let device_label = pick_dev_str("device_label")
        .filter(|s| is_valid_device_label(s))
        .unwrap_or_else(|| defaults.device_label.clone());
    let hardware_fingerprint = pick_dev_str("hardware_fingerprint")
        .filter(|s| {
            s.strip_prefix("sha256:")
                .is_some_and(miro_ego_core::ids::is_valid_sha256)
        })
        .unwrap_or_else(|| defaults.hardware_fingerprint.clone());
    let platform = pick_dev_str("platform")
        .filter(|s| !s.is_empty() && s.len() <= 128)
        .unwrap_or_else(|| defaults.platform.clone());
    let software_version = pick_dev_str("software_version")
        .filter(|s| !s.is_empty() && s.len() <= 64)
        .unwrap_or_else(|| defaults.software_version.clone());
    let commit = pick_dev_str("commit")
        .filter(|s| {
            (40..=64).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .unwrap_or_else(|| defaults.commit.clone());

    let timezone = pick_str("timezone")
        .or_else(|| {
            manifest_meta
                .as_ref()
                .and_then(|m| m.get("time"))
                .and_then(|t| t.get("timezone"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|tz| tz.contains('/') && !tz.starts_with('/') && !tz.ends_with('/'))
        .unwrap_or_else(|| defaults.timezone.clone());

    let cap_camera = capture_meta.as_ref().and_then(|v| v.get("camera"));
    let man_camera = manifest_meta.as_ref().and_then(|v| v.get("camera"));
    let camera_width = cap_camera
        .and_then(|c| c.get("width"))
        .or_else(|| capture_meta.as_ref().and_then(|v| v.get("camera_width")))
        .or_else(|| man_camera.and_then(|c| c.get("width")))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&w| w > 0)
        .unwrap_or(defaults.camera_width);
    let camera_height = cap_camera
        .and_then(|c| c.get("height"))
        .or_else(|| capture_meta.as_ref().and_then(|v| v.get("camera_height")))
        .or_else(|| man_camera.and_then(|c| c.get("height")))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&h| h > 0)
        .unwrap_or(defaults.camera_height);
    let sensor_fps = cap_camera
        .and_then(|c| c.get("sensor_fps"))
        .or_else(|| capture_meta.as_ref().and_then(|v| v.get("sensor_fps")))
        .or_else(|| man_camera.and_then(|c| c.get("sensor_fps")))
        .and_then(Value::as_f64)
        .filter(|f| f.is_finite() && *f > 0.0)
        .unwrap_or(defaults.sensor_fps);
    let frame_decimation = cap_camera
        .and_then(|c| c.get("frame_decimation"))
        .or_else(|| {
            capture_meta
                .as_ref()
                .and_then(|v| v.get("frame_decimation"))
        })
        .or_else(|| man_camera.and_then(|c| c.get("frame_decimation")))
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&d| d > 0)
        .unwrap_or(defaults.frame_decimation);

    let explicit_imu_sidecar = capture_meta
        .as_ref()
        .and_then(|v| v.get("encoding"))
        .and_then(|e| e.get("imu_sidecar"))
        .and_then(Value::as_str)
        .and_then(ImuSidecarMode::parse);
    let encoding = capture_meta
        .as_ref()
        .and_then(|v| v.get("encoding"))
        .and_then(parse_recording_encoding_value)
        .or_else(|| {
            manifest_meta
                .as_ref()
                .and_then(|m| m.get("video"))
                .and_then(|vid| vid.get("encoding"))
                .and_then(parse_recording_encoding_value)
        })
        .unwrap_or_else(|| defaults.encoding.clone());

    let audio_requested_mode = pick_str("audio_requested_mode")
        .or_else(|| {
            manifest_meta
                .as_ref()
                .and_then(|m| m.get("audio"))
                .and_then(|a| a.get("requested_mode"))
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .filter(|m| matches!(m.as_str(), "device_default" | "disabled" | "enabled"))
        .unwrap_or_else(|| "device_default".to_owned());

    PartialMetadata {
        session_id,
        take_id,
        take_sequence,
        continuation_of,
        volume_id,
        capture_mode,
        display_name,
        device_id,
        device_label,
        hardware_fingerprint,
        platform,
        software_version,
        commit,
        started_at,
        timezone,
        camera_width,
        camera_height,
        sensor_fps,
        frame_decimation,
        segment_frames,
        encoding,
        explicit_imu_sidecar,
        audio_requested_mode,
    }
}

fn is_valid_device_label(label: &str) -> bool {
    let Some(hex) = label.strip_prefix("Miro-Ego-") else {
        return false;
    };
    hex.len() == 8
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b))
}

fn parse_recording_encoding_value(val: &Value) -> Option<RecordingEncoding> {
    if let Ok(enc) = serde_json::from_value::<RecordingEncoding>(val.clone()) {
        if enc.validate().is_ok() {
            return Some(enc);
        }
    }
    // Also support manifest-shaped `video.encoding` (where VBR/Fixqp fields may be `null`).
    let obj = val.as_object()?;
    let codec_str = obj.get("codec")?.as_str()?;
    let rc_str = obj.get("rate_control")?.as_str()?;
    let mut base = RecordingEncoding {
        codec: serde_json::from_value(Value::String(codec_str.to_owned())).ok()?,
        rate_control: serde_json::from_value(Value::String(rc_str.to_owned())).ok()?,
        ..RecordingEncoding::default()
    };
    if let Some(v) = obj
        .get("bitrate_kbps")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        base.bitrate_kbps = v;
    }
    if let Some(v) = obj
        .get("min_qp")
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
    {
        base.min_qp = v;
    }
    if let Some(v) = obj
        .get("max_qp")
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
    {
        base.max_qp = v;
    }
    if let Some(v) = obj
        .get("intra_qp")
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
    {
        base.intra_qp = v;
    }
    if let Some(v) = obj
        .get("initial_qp")
        .and_then(Value::as_u64)
        .and_then(|n| u8::try_from(n).ok())
    {
        base.initial_qp = v;
    }
    if let Some(v) = obj
        .get("gop_frames")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        base.gop_frames = v;
    }
    if let Some(v) = obj
        .get("vbv_ms")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
    {
        base.vbv_ms = v;
    }
    base.validate().ok()?;
    Some(base)
}

fn path_cstring(path: &Path) -> StorageResult<CString> {
    CString::new(path.as_os_str().as_bytes())
        .map_err(|_| StorageError::invalid_input("invalid_path", "path contains NUL byte"))
}

const MAX_FMP4_MOOV_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FMP4_MOOF_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FMP4_METT_SAMPLE_BYTES: usize = 1024 * 1024;
/// Hard upper bound on fMP4 fragments scanned during crash recovery (STO-03 OOM protection).
const MAX_FMP4_FRAGMENTS: u64 = 250_000;
/// Hard upper bound on an existing trailing `mfra` box read into RAM during recovery.
const MAX_FMP4_MFRA_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
struct PartialFmp4RecoveryScan {
    codec: VideoCodec,
    video_tracks: usize,
    has_audio: bool,
    timescale: u32,
    audio_sample_rate: u32,
    audio_channels: u16,
    total_duration_ticks: u64,
    fragment_count: u64,
    frame_count: u64,
    audio_sample_count: u64,
    imu_sample_count: u64,
    truncated_tail_bytes: u64,
}

#[derive(Debug, Clone, Copy)]
struct BoxHeader {
    tag: [u8; 4],
    header_size: u64,
    total_size: u64,
}

#[derive(Debug, Clone, Copy)]
struct DurationFieldOffset {
    file_offset: u64,
    is_u64: bool,
}

#[derive(Debug, Clone)]
struct MoovLayout {
    timescale: u32,
    codec: VideoCodec,
    video_tracks: usize,
    has_audio: bool,
    audio_sample_rate: u32,
    audio_channels: u16,
    num_tracks: usize,
    meta_track_id: u32,
    duration_fields: Vec<DurationFieldOffset>,
}

fn read_be_u16(bytes: &[u8]) -> Option<u16> {
    bytes
        .get(..2)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_be_bytes)
}

fn read_be_u32(bytes: &[u8]) -> Option<u32> {
    bytes
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_be_bytes)
}

fn read_be_i32(bytes: &[u8]) -> Option<i32> {
    bytes
        .get(..4)
        .and_then(|s| s.try_into().ok())
        .map(i32::from_be_bytes)
}

fn read_be_u64(bytes: &[u8]) -> Option<u64> {
    bytes
        .get(..8)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_be_bytes)
}

fn read_at_exact(
    file: &File,
    buf: &mut [u8],
    offset: u64,
    context: &'static str,
) -> StorageResult<()> {
    let mut done = 0_usize;
    while done < buf.len() {
        let off = i64::try_from(offset.saturating_add(done as u64)).map_err(|_| {
            StorageError::integrity("recovery_fmp4_offset", "file offset exceeds i64::MAX")
        })?;
        let n = pread_retry(file.as_raw_fd(), &mut buf[done..], off)
            .map_err(|err| StorageError::io("recovery_fmp4_read", context, err))?;
        if n == 0 {
            return Err(StorageError::integrity(
                "recovery_fmp4_eof",
                format!("unexpected EOF while reading {context}"),
            ));
        }
        done += n;
    }
    Ok(())
}

fn read_box_header_at(file: &File, offset: u64, file_len: u64) -> StorageResult<Option<BoxHeader>> {
    if offset.saturating_add(8) > file_len {
        return Ok(None);
    }
    let mut hdr = [0_u8; 8];
    read_at_exact(file, &mut hdr, offset, "read mp4 box header")?;
    let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let tag = [hdr[4], hdr[5], hdr[6], hdr[7]];
    let (header_size, total_size) = if size32 == 1 {
        if offset.saturating_add(16) > file_len {
            return Ok(None);
        }
        let mut ext = [0_u8; 8];
        read_at_exact(file, &mut ext, offset + 8, "read mp4 ext box size")?;
        (16_u64, u64::from_be_bytes(ext))
    } else if size32 == 0 {
        // Miro-Ego never emits open-ended (`size32 == 0`) ISO-BMFF boxes; treat a zeroed size
        // header as a torn/incomplete tail so recovery truncates cleanly before appending `mfra`.
        return Ok(None);
    } else {
        (8_u64, u64::from(size32))
    };
    if total_size < header_size {
        return Ok(None);
    }
    Ok(Some(BoxHeader {
        tag,
        header_size,
        total_size,
    }))
}

fn parse_slice_box_header(buf: &[u8], off: usize) -> Option<(usize, [u8; 4], usize, usize)> {
    let hdr = buf.get(off..off.checked_add(8)?)?;
    let size32 = read_be_u32(&hdr[..4])?;
    let tag = [hdr[4], hdr[5], hdr[6], hdr[7]];
    let (hdr_len, total_len) = if size32 == 1 {
        let ext = buf.get(off + 8..off + 16)?;
        let sz64 = read_be_u64(ext)?;
        (16_usize, usize::try_from(sz64).ok()?)
    } else if size32 == 0 {
        (8_usize, buf.len().checked_sub(off)?)
    } else {
        (8_usize, usize::try_from(size32).ok()?)
    };
    if total_len < hdr_len || off.checked_add(total_len)? > buf.len() {
        return None;
    }
    Some((hdr_len, tag, off + hdr_len, off + total_len))
}

fn find_child_box_ranges_strict(
    buf: &[u8],
    start: usize,
    end: usize,
    target_tag: [u8; 4],
) -> Option<Vec<(usize, usize)>> {
    let slice = buf.get(start..end)?;
    let mut out = Vec::new();
    let mut cur = 0_usize;
    while cur < slice.len() {
        let (_hdr, tag, rel_ps, rel_end) = parse_slice_box_header(slice, cur)?;
        if rel_end <= cur || rel_end > slice.len() {
            return None;
        }
        if tag == target_tag {
            out.push((start + rel_ps, start + rel_end));
        }
        cur = rel_end;
    }
    Some(out)
}

fn parse_dfla_streaminfo(dfla: &[u8]) -> Option<(u32, u16)> {
    // `dfLa`: 4B version/flags + 4B METADATA_BLOCK_HEADER + 34B STREAMINFO.
    if dfla.len() < 42 || dfla[0..4] != [0, 0, 0, 0] {
        return None;
    }
    let block_type = dfla[4] & 0x7F;
    let block_len = u32::from_be_bytes([0, dfla[5], dfla[6], dfla[7]]);
    if block_type != 0 || block_len != 34 {
        return None;
    }
    // STREAMINFO bytes 10..18 (within `dfla[8..42]`, so `dfla[18..26]`):
    // top 20 bits = sample_rate, next 3 bits = (channels - 1), next 5 bits = (bps - 1).
    let packed = read_be_u64(&dfla[18..26])?;
    let sample_rate = ((packed >> 44) & 0xF_FFFF) as u32;
    let channels = (((packed >> 41) & 0x7) as u16) + 1;
    Some((sample_rate, channels))
}

fn parse_moov_layout(moov_bytes: &[u8], moov_payload_file_off: u64) -> Option<MoovLayout> {
    let mut duration_fields = Vec::new();
    let mut timescale = 0_u32;

    let mvhds = find_child_box_ranges_strict(moov_bytes, 0, moov_bytes.len(), *b"mvhd")?;
    if mvhds.len() != 1 {
        return None;
    }
    for (ps, pe) in mvhds {
        let mvhd = moov_bytes.get(ps..pe)?;
        let version = *mvhd.first()?;
        if version == 0 && mvhd.len() >= 20 {
            timescale = read_be_u32(&mvhd[12..16])?;
            duration_fields.push(DurationFieldOffset {
                file_offset: moov_payload_file_off + (ps as u64) + 16,
                is_u64: false,
            });
        } else if version == 1 && mvhd.len() >= 32 {
            timescale = read_be_u32(&mvhd[20..24])?;
            duration_fields.push(DurationFieldOffset {
                file_offset: moov_payload_file_off + (ps as u64) + 24,
                is_u64: true,
            });
        } else {
            return None;
        }
    }
    if timescale == 0 {
        return None;
    }

    for (mvs, mve) in find_child_box_ranges_strict(moov_bytes, 0, moov_bytes.len(), *b"mvex")? {
        let mehds = find_child_box_ranges_strict(moov_bytes, mvs, mve, *b"mehd")?;
        if mehds.len() > 1 {
            return None;
        }
        for (mes, mee) in mehds {
            let mehd = moov_bytes.get(mes..mee)?;
            let version = *mehd.first()?;
            if version == 0 && mehd.len() >= 8 {
                duration_fields.push(DurationFieldOffset {
                    file_offset: moov_payload_file_off + (mes as u64) + 4,
                    is_u64: false,
                });
            } else if version == 1 && mehd.len() >= 12 {
                duration_fields.push(DurationFieldOffset {
                    file_offset: moov_payload_file_off + (mes as u64) + 4,
                    is_u64: true,
                });
            } else {
                return None;
            }
        }
    }

    let mut codec: Option<VideoCodec> = None;
    let mut video_tracks = 0_usize;
    let mut has_audio = false;
    let mut audio_sample_rate = timescale;
    let mut audio_channels = 2_u16;
    let mut meta_track_id = 0_u32;
    let mut track_count = 0_usize;

    for (ts, te) in find_child_box_ranges_strict(moov_bytes, 0, moov_bytes.len(), *b"trak")? {
        let mut track_id = 0_u32;
        let tkhds = find_child_box_ranges_strict(moov_bytes, ts, te, *b"tkhd")?;
        if tkhds.len() != 1 {
            return None;
        }
        for (tks, tke) in tkhds {
            let tkhd = moov_bytes.get(tks..tke)?;
            let version = *tkhd.first()?;
            if version == 0 && tkhd.len() >= 24 {
                track_id = read_be_u32(&tkhd[12..16])?;
                duration_fields.push(DurationFieldOffset {
                    file_offset: moov_payload_file_off + (tks as u64) + 20,
                    is_u64: false,
                });
            } else if version == 1 && tkhd.len() >= 36 {
                track_id = read_be_u32(&tkhd[20..24])?;
                duration_fields.push(DurationFieldOffset {
                    file_offset: moov_payload_file_off + (tks as u64) + 28,
                    is_u64: true,
                });
            } else {
                return None;
            }
        }
        if track_id == 0 {
            return None;
        }
        track_count += 1;
        if usize::try_from(track_id).ok()? != track_count {
            return None;
        }

        let mut handler = [0_u8; 4];
        let mut found_sample_tag = [0_u8; 4];
        let mut mdhd_timescale: Option<u32> = None;
        let mut parsed_audio_meta: Option<(u32, u16)> = None;

        let mdias = find_child_box_ranges_strict(moov_bytes, ts, te, *b"mdia")?;
        if mdias.len() != 1 {
            return None;
        }
        for (mds, mde) in mdias {
            let mdhds = find_child_box_ranges_strict(moov_bytes, mds, mde, *b"mdhd")?;
            if mdhds.len() > 1 {
                return None;
            }
            for (mhs, mhe) in mdhds {
                let mdhd = moov_bytes.get(mhs..mhe)?;
                let version = *mdhd.first()?;
                let ts_val = if version == 0 && mdhd.len() >= 20 {
                    read_be_u32(&mdhd[12..16])?
                } else if version == 1 && mdhd.len() >= 32 {
                    read_be_u32(&mdhd[20..24])?
                } else {
                    return None;
                };
                mdhd_timescale = Some(ts_val);
            }
            let hdlrs = find_child_box_ranges_strict(moov_bytes, mds, mde, *b"hdlr")?;
            if hdlrs.len() != 1 {
                return None;
            }
            for (hs, he) in hdlrs {
                let h = moov_bytes.get(hs..he)?.get(8..12)?;
                handler.copy_from_slice(h);
            }
            let minfs = find_child_box_ranges_strict(moov_bytes, mds, mde, *b"minf")?;
            if minfs.len() != 1 {
                return None;
            }
            for (mis, mie) in minfs {
                let stbls = find_child_box_ranges_strict(moov_bytes, mis, mie, *b"stbl")?;
                if stbls.len() != 1 {
                    return None;
                }
                for (sts, ste) in stbls {
                    let stsds = find_child_box_ranges_strict(moov_bytes, sts, ste, *b"stsd")?;
                    if stsds.len() != 1 {
                        return None;
                    }
                    for (sds, sde) in stsds {
                        // Bound sample-entry parsing strictly to `stsd = moov_bytes[sds..sde]` (STO-07).
                        let stsd = moov_bytes.get(sds..sde)?;
                        if stsd.len() < 16 || read_be_u32(&stsd[4..8])? == 0 {
                            return None;
                        }
                        let (_ehdr, etag, eps, epe) = parse_slice_box_header(stsd, 8)?;
                        found_sample_tag = etag;
                        if etag == *b"fLaC" {
                            let flac = stsd.get(eps..epe)?;
                            if flac.len() < 28 {
                                return None;
                            }
                            let stsd_channels = read_be_u16(&flac[16..18])?;
                            let sr_fixed = read_be_u32(&flac[24..28])?;
                            let dflas =
                                find_child_box_ranges_strict(flac, 28, flac.len(), *b"dfLa")?;
                            if !dflas.is_empty() {
                                if dflas.len() != 1 {
                                    return None;
                                }
                                let (ds, de) = dflas[0];
                                let (dfla_sr, dfla_ch) = parse_dfla_streaminfo(flac.get(ds..de)?)?;
                                if !(1..=8).contains(&dfla_ch)
                                    || stsd_channels != dfla_ch
                                    || !(8_000..=384_000).contains(&dfla_sr)
                                {
                                    return None;
                                }
                                parsed_audio_meta = Some((dfla_sr, dfla_ch));
                            } else {
                                if !(1..=8).contains(&stsd_channels) {
                                    return None;
                                }
                                // Prefer 32-bit `mdhd.timescale` (avoids 16.16 fixed-point wrap > 65,535 Hz).
                                let sr = if let Some(md_ts) = mdhd_timescale
                                    && (8_000..=384_000).contains(&md_ts)
                                {
                                    let fixed_sr = sr_fixed >> 16;
                                    if md_ts <= 65_535 && fixed_sr != 0 && fixed_sr != md_ts {
                                        return None;
                                    }
                                    md_ts
                                } else {
                                    let fixed_sr = sr_fixed >> 16;
                                    if !(8_000..=384_000).contains(&fixed_sr) {
                                        return None;
                                    }
                                    fixed_sr
                                };
                                parsed_audio_meta = Some((sr, stsd_channels));
                            }
                        }
                    }
                }
            }
        }

        match &handler {
            b"vide" => {
                if has_audio || meta_track_id != 0 || video_tracks >= 2 {
                    return None;
                }
                let detected = match &found_sample_tag {
                    b"avc1" => VideoCodec::H264,
                    b"hvc1" => VideoCodec::Hevc,
                    _ => return None,
                };
                if let Some(prev) = codec {
                    if prev != detected {
                        return None;
                    }
                } else {
                    codec = Some(detected);
                }
                video_tracks += 1;
            }
            b"soun" => {
                if found_sample_tag != *b"fLaC"
                    || !(1..=2).contains(&video_tracks)
                    || has_audio
                    || meta_track_id != 0
                    || track_id != (video_tracks as u32) + 1
                {
                    return None;
                }
                let (sr, ch) = parsed_audio_meta?;
                audio_sample_rate = sr;
                audio_channels = ch;
                has_audio = true;
            }
            b"meta" => {
                if found_sample_tag != *b"mett" || meta_track_id != 0 {
                    return None;
                }
                meta_track_id = track_id;
            }
            _ => return None,
        }
    }

    if !(1..=2).contains(&video_tracks) {
        return None;
    }
    let expected_tracks = video_tracks + usize::from(has_audio) + 1;
    if track_count != expected_tracks || meta_track_id != expected_tracks as u32 {
        return None;
    }

    Some(MoovLayout {
        timescale,
        codec: codec?,
        video_tracks,
        has_audio,
        audio_sample_rate,
        audio_channels,
        num_tracks: expected_tracks,
        meta_track_id,
        duration_fields,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MfraEntry {
    time: u64,
    moof_offset: u64,
    traf_number: u8,
}

#[derive(Debug)]
struct ParsedTraf {
    track_id: u32,
    traf_number: u8,
    base_dts: u64,
    sample_count: u64,
    total_duration: u64,
    data_offset: i64,
    sample_sizes: Vec<u32>,
    sample_durations: Vec<u32>,
}

fn parse_traf_box(traf_bytes: &[u8], traf_number: u8) -> Option<ParsedTraf> {
    const TFHD_SAMPLE_DESC_INDEX_PRESENT: u32 = 0x00_0002;
    const TFHD_DEFAULT_DURATION_PRESENT: u32 = 0x00_0008;
    const TFHD_DEFAULT_SIZE_PRESENT: u32 = 0x00_0010;
    const TFHD_DEFAULT_FLAGS_PRESENT: u32 = 0x00_0020;
    const TFHD_DEFAULT_BASE_IS_MOOF: u32 = 0x02_0000;
    const ALLOWED_TFHD_FLAGS: u32 = TFHD_SAMPLE_DESC_INDEX_PRESENT
        | TFHD_DEFAULT_DURATION_PRESENT
        | TFHD_DEFAULT_SIZE_PRESENT
        | TFHD_DEFAULT_FLAGS_PRESENT
        | TFHD_DEFAULT_BASE_IS_MOOF;

    let tfhds = find_child_box_ranges_strict(traf_bytes, 0, traf_bytes.len(), *b"tfhd")?;
    if tfhds.len() != 1 {
        return None;
    }
    let (ts, te) = tfhds[0];
    let tfhd = traf_bytes.get(ts..te)?;
    if tfhd.len() < 8 || tfhd[0] != 0 {
        return None;
    }
    let tfhd_flags = u32::from_be_bytes([0, tfhd[1], tfhd[2], tfhd[3]]);
    // Require `default-base-is-moof` and reject `base-data-offset` / `duration-is-empty` /
    // unknown flags because `trun.data_offset` is resolved strictly relative to `moof` (STO-07).
    if (tfhd_flags & TFHD_DEFAULT_BASE_IS_MOOF) == 0 || (tfhd_flags & !ALLOWED_TFHD_FLAGS) != 0 {
        return None;
    }
    let track_id = read_be_u32(&tfhd[4..8])?;
    let mut default_dur = 0_u32;
    let mut default_size = 0_u32;
    let mut off = 8_usize;
    if tfhd_flags & TFHD_SAMPLE_DESC_INDEX_PRESENT != 0 {
        let _ = tfhd.get(off..off.checked_add(4)?)?;
        off += 4;
    }
    if tfhd_flags & TFHD_DEFAULT_DURATION_PRESENT != 0 {
        default_dur = read_be_u32(tfhd.get(off..off.checked_add(4)?)?)?;
        off += 4;
    }
    if tfhd_flags & TFHD_DEFAULT_SIZE_PRESENT != 0 {
        default_size = read_be_u32(tfhd.get(off..off.checked_add(4)?)?)?;
        off += 4;
    }
    if tfhd_flags & TFHD_DEFAULT_FLAGS_PRESENT != 0 {
        let _ = tfhd.get(off..off.checked_add(4)?)?;
        off += 4;
    }
    if off != tfhd.len() {
        return None;
    }

    let tfdts = find_child_box_ranges_strict(traf_bytes, 0, traf_bytes.len(), *b"tfdt")?;
    if tfdts.len() != 1 {
        return None;
    }
    let (ds, de) = tfdts[0];
    let tfdt = traf_bytes.get(ds..de)?;
    if tfdt.len() < 4 || tfdt[1..4] != [0, 0, 0] {
        return None;
    }
    let base_dts = match tfdt[0] {
        0 if tfdt.len() == 8 => u64::from(read_be_u32(&tfdt[4..8])?),
        1 if tfdt.len() == 12 => read_be_u64(&tfdt[4..12])?,
        _ => return None,
    };

    /// Hard upper bound on samples per fMP4 `trun` box (STO-01 OOM protection).
    const MAX_FMP4_TRUN_SAMPLES: u32 = 65_536;
    const ALLOWED_TRUN_FLAGS: u32 = 0x01 | 0x04 | 0x100 | 0x200 | 0x400 | 0x800;

    let truns = find_child_box_ranges_strict(traf_bytes, 0, traf_bytes.len(), *b"trun")?;
    if truns.len() != 1 {
        return None;
    }
    let (rs, re) = truns[0];
    let trun = traf_bytes.get(rs..re)?;
    if trun.len() < 8 || trun[0] > 1 {
        return None;
    }
    let flags = u32::from_be_bytes([0, trun[1], trun[2], trun[3]]);
    if (flags & 0x01) == 0 || (flags & !ALLOWED_TRUN_FLAGS) != 0 {
        return None;
    }
    let sample_count = read_be_u32(&trun[4..8])?;
    if sample_count > MAX_FMP4_TRUN_SAMPLES {
        return None;
    }
    let mut off = 8_usize;
    let data_offset = i64::from(read_be_i32(trun.get(off..off.checked_add(4)?)?)?);
    off = off.checked_add(4)?;
    if flags & 0x04 != 0 {
        off = off.checked_add(4)?;
        if off > trun.len() {
            return None;
        }
    }
    let per_sample_bytes = usize::from(flags & 0x100 != 0) * 4
        + usize::from(flags & 0x200 != 0) * 4
        + usize::from(flags & 0x400 != 0) * 4
        + usize::from(flags & 0x800 != 0) * 4;
    let required_end = (sample_count as usize)
        .checked_mul(per_sample_bytes)
        .and_then(|bytes| off.checked_add(bytes))?;
    if required_end != trun.len() {
        return None;
    }
    let mut sample_sizes = Vec::with_capacity(sample_count as usize);
    let mut sample_durations = Vec::with_capacity(sample_count as usize);
    let mut total_duration = 0_u64;
    for _ in 0..sample_count {
        let dur = if flags & 0x100 != 0 {
            let d = read_be_u32(trun.get(off..off + 4)?)?;
            off += 4;
            d
        } else {
            default_dur
        };
        let sz = if flags & 0x200 != 0 {
            let s = read_be_u32(trun.get(off..off + 4)?)?;
            off += 4;
            s
        } else {
            default_size
        };
        if flags & 0x400 != 0 {
            off += 4;
        }
        if flags & 0x800 != 0 {
            off += 4;
        }
        total_duration = total_duration.checked_add(u64::from(dur))?;
        sample_sizes.push(sz);
        sample_durations.push(dur);
    }

    Some(ParsedTraf {
        track_id,
        traf_number,
        base_dts,
        sample_count: u64::from(sample_count),
        total_duration,
        data_offset,
        sample_sizes,
        sample_durations,
    })
}

fn compute_mfra_exact_size(mfra_entries: &[&[MfraEntry]]) -> Option<usize> {
    if mfra_entries.is_empty() || mfra_entries.len() > 2 {
        return None;
    }
    // 8B `mfra` box header + 16B `mfro` trailer.
    let mut total = 24_u64;
    for entries in mfra_entries {
        let count = u32::try_from(entries.len()).ok()?;
        // Each `tfra` box: 24B header + 19B per entry (8 time + 8 moof_off + 1 traf + 1 trun + 1 sample).
        let entries_bytes = u64::from(count).checked_mul(19)?;
        let tfra_size = 24_u64.checked_add(entries_bytes)?;
        let _ = u32::try_from(tfra_size).ok()?;
        total = total.checked_add(tfra_size)?;
    }
    let _ = u32::try_from(total).ok()?;
    usize::try_from(total).ok()
}

fn build_mfra_bytes(mfra_entries: &[&[MfraEntry]]) -> Option<Vec<u8>> {
    let exact_len = compute_mfra_exact_size(mfra_entries)?;
    let total_sz = u32::try_from(exact_len).ok()?;
    let mut out = Vec::with_capacity(exact_len);
    out.extend_from_slice(&total_sz.to_be_bytes());
    out.extend_from_slice(b"mfra");

    for (idx, entries) in mfra_entries.iter().enumerate() {
        let track_id = (idx as u32) + 1;
        let entry_count = u32::try_from(entries.len()).ok()?;
        let tfra_sz =
            u32::try_from(24_u64.checked_add(u64::from(entry_count).checked_mul(19)?)?).ok()?;
        out.extend_from_slice(&tfra_sz.to_be_bytes());
        out.extend_from_slice(b"tfra");
        out.extend_from_slice(&0x0100_0000_u32.to_be_bytes());
        out.extend_from_slice(&track_id.to_be_bytes());
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(&entry_count.to_be_bytes());
        for entry in *entries {
            out.extend_from_slice(&entry.time.to_be_bytes());
            out.extend_from_slice(&entry.moof_offset.to_be_bytes());
            out.push(entry.traf_number);
            out.push(1);
            out.push(1);
        }
    }

    out.extend_from_slice(&16_u32.to_be_bytes());
    out.extend_from_slice(b"mfro");
    out.extend_from_slice(&0_u32.to_be_bytes());
    out.extend_from_slice(&total_sz.to_be_bytes());
    if out.len() != exact_len {
        return None;
    }
    Some(out)
}

fn read_be_uint(bytes: &[u8]) -> Option<u32> {
    match bytes.len() {
        1 => Some(u32::from(bytes[0])),
        2 => Some(u32::from(u16::from_be_bytes([bytes[0], bytes[1]]))),
        3 => Some(u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]])),
        4 => Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])),
        _ => None,
    }
}

/// Validate whether `file[pos..file_len]` is already a complete, spec-valid `mfra` + `mfro`
/// matching every scanned fragment's `(time, moof_offset, traf_number)` with zero trailing junk (STO-02).
fn validate_existing_trailing_mfra(
    file: &File,
    pos: u64,
    file_len: u64,
    expected: &[&[MfraEntry]],
) -> StorageResult<bool> {
    if expected.is_empty() || expected.len() > 2 {
        return Ok(false);
    }
    let expected_tracks = expected.len();
    let rem = file_len.saturating_sub(pos);
    if !(24..=MAX_FMP4_MFRA_BYTES).contains(&rem) || rem > u64::from(u32::MAX) {
        return Ok(false);
    }
    let Some(mfra_hdr) = read_box_header_at(file, pos, file_len)? else {
        return Ok(false);
    };
    if &mfra_hdr.tag != b"mfra" || mfra_hdr.header_size != 8 || mfra_hdr.total_size != rem {
        return Ok(false);
    }
    let Ok(rem_usize) = usize::try_from(rem) else {
        return Ok(false);
    };
    let mut mfra_buf = vec![0_u8; rem_usize];
    read_at_exact(file, &mut mfra_buf, pos, "read existing mfra box")?;

    // Check trailing `mfro` box (16 bytes) matching exact `mfra` size.
    let mfro_tail = &mfra_buf[rem_usize - 16..];
    if read_be_u32(&mfro_tail[0..4]) != Some(16)
        || &mfro_tail[4..8] != b"mfro"
        || read_be_u32(&mfro_tail[8..12]) != Some(0)
        || read_be_u32(&mfro_tail[12..16]) != Some(rem as u32)
    {
        return Ok(false);
    }

    let mut seen_tracks = [false; 2];
    let mut saw_mfro = false;
    let mut cur = 8_usize;
    while cur < mfra_buf.len() {
        let Some((_hdr, tag, ps, pe)) = parse_slice_box_header(&mfra_buf, cur) else {
            return Ok(false);
        };
        if pe <= cur || pe > mfra_buf.len() {
            return Ok(false);
        }
        if tag == *b"mfro" {
            if saw_mfro || pe != mfra_buf.len() {
                return Ok(false);
            }
            saw_mfro = true;
        } else if tag == *b"tfra" {
            if saw_mfro {
                return Ok(false);
            }
            let tfra = &mfra_buf[ps..pe];
            if tfra.len() < 16 || tfra[1..4] != [0, 0, 0] {
                return Ok(false);
            }
            let version = tfra[0];
            if version > 1 {
                return Ok(false);
            }
            let Some(track_id) = read_be_u32(&tfra[4..8]) else {
                return Ok(false);
            };
            if track_id == 0 || (track_id as usize) > expected_tracks {
                return Ok(false);
            }
            let track_idx = (track_id - 1) as usize;
            if seen_tracks[track_idx] {
                return Ok(false);
            }
            let Some(len_fields) = read_be_u32(&tfra[8..12]) else {
                return Ok(false);
            };
            if (len_fields & !0x3F) != 0 {
                return Ok(false);
            }
            let traf_sz = (((len_fields >> 4) & 3) + 1) as usize;
            let trun_sz = (((len_fields >> 2) & 3) + 1) as usize;
            let sample_sz = ((len_fields & 3) + 1) as usize;
            let Some(entry_count_u32) = read_be_u32(&tfra[12..16]) else {
                return Ok(false);
            };
            let entry_count = entry_count_u32 as usize;
            let exp_entries = expected[track_idx];
            if entry_count != exp_entries.len() {
                return Ok(false);
            }
            let time_off_sz = if version == 1 { 8_usize } else { 4_usize };
            let entry_bytes = time_off_sz * 2 + traf_sz + trun_sz + sample_sz;
            let Some(total_entries_bytes) = entry_count.checked_mul(entry_bytes) else {
                return Ok(false);
            };
            if 16_usize.checked_add(total_entries_bytes) != Some(tfra.len()) {
                return Ok(false);
            }
            let mut off = 16_usize;
            for exp in exp_entries {
                let (time, moof_off) = if version == 1 {
                    let Some(t) = read_be_u64(&tfra[off..off + 8]) else {
                        return Ok(false);
                    };
                    let Some(m) = read_be_u64(&tfra[off + 8..off + 16]) else {
                        return Ok(false);
                    };
                    off += 16;
                    (t, m)
                } else {
                    let Some(t) = read_be_u32(&tfra[off..off + 4]) else {
                        return Ok(false);
                    };
                    let Some(m) = read_be_u32(&tfra[off + 4..off + 8]) else {
                        return Ok(false);
                    };
                    off += 8;
                    (u64::from(t), u64::from(m))
                };
                let Some(traf_num) = read_be_uint(&tfra[off..off + traf_sz]) else {
                    return Ok(false);
                };
                off += traf_sz;
                let Some(trun_num) = read_be_uint(&tfra[off..off + trun_sz]) else {
                    return Ok(false);
                };
                off += trun_sz;
                let Some(sample_num) = read_be_uint(&tfra[off..off + sample_sz]) else {
                    return Ok(false);
                };
                off += sample_sz;
                if time != exp.time
                    || moof_off != exp.moof_offset
                    || traf_num != u32::from(exp.traf_number)
                    || trun_num != 1
                    || sample_num != 1
                {
                    return Ok(false);
                }
            }
            seen_tracks[track_idx] = true;
        } else {
            return Ok(false);
        }
        cur = pe;
    }

    Ok(saw_mfro && (0..expected_tracks).all(|i| seen_tracks[i]))
}

/// Zero-DOM serde visitor counting elements of a JSON object's `"imu"` array
/// while still validating JSON syntax (STO-14).
struct MettImuCounter(u64);

impl<'de> serde::Deserialize<'de> for MettImuCounter {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ImuFieldCount(u64);
        impl<'de> serde::Deserialize<'de> for ImuFieldCount {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                struct SeqOrIgnoreVisitor;
                impl<'de> serde::de::Visitor<'de> for SeqOrIgnoreVisitor {
                    type Value = ImuFieldCount;

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("any JSON value")
                    }

                    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
                    where
                        A: serde::de::SeqAccess<'de>,
                    {
                        let mut count = 0_u64;
                        while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                            count = count.saturating_add(1);
                        }
                        Ok(ImuFieldCount(count))
                    }

                    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                        Ok(ImuFieldCount(0))
                    }
                    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                        Ok(ImuFieldCount(0))
                    }
                    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                        Ok(ImuFieldCount(0))
                    }
                    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                        Ok(ImuFieldCount(0))
                    }
                    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                        Ok(ImuFieldCount(0))
                    }
                    fn visit_unit<E>(self) -> Result<Self::Value, E> {
                        Ok(ImuFieldCount(0))
                    }
                    fn visit_none<E>(self) -> Result<Self::Value, E> {
                        Ok(ImuFieldCount(0))
                    }
                    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
                    where
                        A: serde::de::MapAccess<'de>,
                    {
                        while map
                            .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                            .is_some()
                        {}
                        Ok(ImuFieldCount(0))
                    }
                }
                deserializer.deserialize_any(SeqOrIgnoreVisitor)
            }
        }

        struct RootVisitor;
        impl<'de> serde::de::Visitor<'de> for RootVisitor {
            type Value = MettImuCounter;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut imu_count = 0_u64;
                while let Some(key) = map.next_key::<std::borrow::Cow<'de, str>>()? {
                    if key == "imu" {
                        imu_count = map.next_value::<ImuFieldCount>()?.0;
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(MettImuCounter(imu_count))
            }
        }
        deserializer.deserialize_map(RootVisitor)
    }
}

fn scan_and_repair_partial_fmp4(
    session_mp4_path: &Path,
) -> StorageResult<Option<PartialFmp4RecoveryScan>> {
    scan_and_repair_partial_fmp4_with_cap(session_mp4_path, MAX_FMP4_FRAGMENTS)
}

fn scan_and_repair_partial_fmp4_with_cap(
    session_mp4_path: &Path,
    max_fragments: u64,
) -> StorageResult<Option<PartialFmp4RecoveryScan>> {
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(session_mp4_path)
        .map_err(|err| {
            StorageError::io("recovery_fmp4_open", "open session.mp4 for repair", err)
        })?;

    let st = fstat(file.as_raw_fd())
        .map_err(|err| StorageError::io("recovery_fmp4_stat", "fstat session.mp4", err))?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(StorageError::integrity(
            "recovery_fmp4_invalid",
            "session.mp4 must be a regular file",
        ));
    }
    #[allow(clippy::useless_conversion)]
    let nlink = u64::from(st.st_nlink);
    if nlink != 1 {
        return Err(StorageError::integrity(
            "recovery_fmp4_invalid",
            "session.mp4 must not have hardlinks",
        ));
    }
    let file_len = u64::try_from(st.st_size).map_err(|_| {
        StorageError::integrity("recovery_fmp4_invalid", "negative session.mp4 size")
    })?;
    if file_len < 16 {
        return Ok(None);
    }

    let Some(ftyp) = read_box_header_at(&file, 0, file_len)? else {
        return Ok(None);
    };
    if &ftyp.tag != b"ftyp" || ftyp.total_size > file_len {
        return Ok(None);
    }
    let moov_off = ftyp.total_size;
    let Some(moov_hdr) = read_box_header_at(&file, moov_off, file_len)? else {
        return Ok(None);
    };
    if &moov_hdr.tag != b"moov"
        || moov_off.saturating_add(moov_hdr.total_size) > file_len
        || moov_hdr.total_size > MAX_FMP4_MOOV_BYTES
    {
        return Ok(None);
    }
    let moov_payload_len = usize::try_from(moov_hdr.total_size - moov_hdr.header_size)
        .map_err(|_| StorageError::integrity("recovery_fmp4_invalid", "moov size overflow"))?;
    let mut moov_bytes = vec![0_u8; moov_payload_len];
    let moov_payload_off = moov_off + moov_hdr.header_size;
    read_at_exact(&file, &mut moov_bytes, moov_payload_off, "read moov box")?;

    let Some(layout) = parse_moov_layout(&moov_bytes, moov_payload_off) else {
        return Ok(None);
    };

    let mut pos = moov_off + moov_hdr.total_size;
    let mut last_valid_end = 0_u64;
    let mut total_duration_ticks = 0_u64;
    let mut fragment_count = 0_u64;
    let mut frame_count = 0_u64;
    let mut audio_sample_count = 0_u64;
    let mut imu_sample_count = 0_u64;
    let mut last_mfhd_seq = 0_u32;
    let mut expected_next_dts = 0_u64;
    let mut track1_mfra: Vec<MfraEntry> = Vec::new();
    let mut track2_mfra: Vec<MfraEntry> = Vec::new();
    let mut moof_bytes: Vec<u8> = Vec::new();
    let mut mett_batch_buf: Vec<u8> = Vec::new();
    let meta_track_idx = layout.meta_track_id.checked_sub(1).map(|v| v as usize);

    while pos < file_len {
        let Some(moof_hdr) = read_box_header_at(&file, pos, file_len)? else {
            break;
        };
        if &moof_hdr.tag == b"mfra" || &moof_hdr.tag != b"moof" {
            break;
        }
        if fragment_count >= max_fragments {
            return Err(StorageError::integrity(
                "recovery_fmp4_too_many_fragments",
                format!("session.mp4 exceeds maximum fragment limit of {max_fragments}"),
            ));
        }
        let Some(moof_end) = pos.checked_add(moof_hdr.total_size) else {
            break;
        };
        if moof_end > file_len || moof_hdr.total_size > MAX_FMP4_MOOF_BYTES {
            break;
        }
        let Some(mdat_hdr) = read_box_header_at(&file, moof_end, file_len)? else {
            break;
        };
        if &mdat_hdr.tag != b"mdat" {
            break;
        }
        let Some(mdat_end) = moof_end.checked_add(mdat_hdr.total_size) else {
            break;
        };
        if mdat_end > file_len {
            break;
        }
        let mdat_payload_start = moof_end + mdat_hdr.header_size;

        let Ok(moof_payload_len) = usize::try_from(moof_hdr.total_size - moof_hdr.header_size)
        else {
            break;
        };
        moof_bytes.resize(moof_payload_len, 0);
        read_at_exact(
            &file,
            &mut moof_bytes[..moof_payload_len],
            pos + moof_hdr.header_size,
            "read moof box",
        )?;

        let Some(mfhd_ranges) =
            find_child_box_ranges_strict(&moof_bytes, 0, moof_bytes.len(), *b"mfhd")
        else {
            break;
        };
        if mfhd_ranges.len() != 1 {
            break;
        }
        let (mfs, mfe) = mfhd_ranges[0];
        let Some(mfhd) = moof_bytes.get(mfs..mfe) else {
            break;
        };
        if mfhd.len() != 8 || mfhd[0..4] != [0, 0, 0, 0] {
            break;
        }
        let Some(mfhd_seq) = read_be_u32(&mfhd[4..8]) else {
            break;
        };
        if mfhd_seq <= last_mfhd_seq {
            break;
        }

        let Some(traf_ranges) =
            find_child_box_ranges_strict(&moof_bytes, 0, moof_bytes.len(), *b"traf")
        else {
            break;
        };
        if traf_ranges.len() != layout.num_tracks {
            break;
        }
        let mut trafs: Vec<Option<ParsedTraf>> = (0..layout.num_tracks).map(|_| None).collect();
        let mut parse_ok = true;
        for (traf_idx, (ts, te)) in traf_ranges.into_iter().enumerate() {
            let Ok(traf_number) = u8::try_from(traf_idx.saturating_add(1)) else {
                parse_ok = false;
                break;
            };
            let Some(pt) = parse_traf_box(&moof_bytes[ts..te], traf_number) else {
                parse_ok = false;
                break;
            };
            let Some(idx) = pt.track_id.checked_sub(1).map(|v| v as usize) else {
                parse_ok = false;
                break;
            };
            if idx >= layout.num_tracks || trafs[idx].is_some() {
                parse_ok = false;
                break;
            }
            trafs[idx] = Some(pt);
        }
        if !parse_ok || trafs.iter().any(Option::is_none) {
            break;
        }

        let Some(t0) = trafs[0].as_ref() else {
            break;
        };
        let t1 = if layout.video_tracks == 2 {
            let Some(t1_ref) = trafs[1].as_ref() else {
                break;
            };
            Some(t1_ref)
        } else {
            None
        };
        let Some(t_meta) = meta_track_idx
            .and_then(|i| trafs.get(i))
            .and_then(Option::as_ref)
        else {
            break;
        };
        let frag_dur = t0.total_duration;
        if frag_dur == 0
            || t0.sample_count == 0
            || t1.is_some_and(|tr| tr.sample_count != t0.sample_count)
            || t_meta.sample_count != t0.sample_count
        {
            break;
        }
        if !trafs
            .iter()
            .flatten()
            .all(|tr| tr.total_duration == frag_dur && tr.base_dts == expected_next_dts)
        {
            break;
        }
        let Some(next_dts) = expected_next_dts.checked_add(frag_dur) else {
            break;
        };
        let Some(next_total_dur) = total_duration_ticks.checked_add(frag_dur) else {
            break;
        };

        let mut payload_bounds_ok = true;
        let mut frag_imu_count = 0_u64;
        for tr in trafs.iter().flatten() {
            let Ok(start_i128) = i128::from(pos)
                .checked_add(i128::from(tr.data_offset))
                .ok_or(())
            else {
                payload_bounds_ok = false;
                break;
            };
            let Ok(start_off) = u64::try_from(start_i128) else {
                payload_bounds_ok = false;
                break;
            };
            if start_off < mdat_payload_start {
                payload_bounds_ok = false;
                break;
            }

            // Validate every sample's bounds first.
            let mut cur = start_off;
            for &sz in &tr.sample_sizes {
                let Some(sample_end) = cur.checked_add(u64::from(sz)) else {
                    payload_bounds_ok = false;
                    break;
                };
                if sample_end > mdat_end {
                    payload_bounds_ok = false;
                    break;
                }
                if tr.track_id == layout.meta_track_id {
                    let s_len = sz as usize;
                    if s_len == 0 || s_len > MAX_FMP4_METT_SAMPLE_BYTES {
                        payload_bounds_ok = false;
                        break;
                    }
                }
                cur = sample_end;
            }
            if !payload_bounds_ok {
                break;
            }

            // Batch-read contiguous `mett` metadata samples in bounded chunks using a single
            // reused buffer and zero-DOM deserialization (STO-14).
            if tr.track_id == layout.meta_track_id && !tr.sample_sizes.is_empty() {
                const METT_BATCH_CAP_BYTES: usize = 4 * 1024 * 1024;
                let mut sample_idx = 0_usize;
                let mut batch_off = start_off;
                while sample_idx < tr.sample_sizes.len() {
                    let mut batch_end_idx = sample_idx;
                    let mut batch_bytes = 0_usize;
                    while batch_end_idx < tr.sample_sizes.len() {
                        let s_len = tr.sample_sizes[batch_end_idx] as usize;
                        if batch_bytes > 0
                            && batch_bytes.saturating_add(s_len) > METT_BATCH_CAP_BYTES
                        {
                            break;
                        }
                        batch_bytes = batch_bytes.saturating_add(s_len);
                        batch_end_idx += 1;
                    }
                    mett_batch_buf.resize(batch_bytes, 0);
                    read_at_exact(
                        &file,
                        &mut mett_batch_buf[..batch_bytes],
                        batch_off,
                        "read mett metadata batch",
                    )?;
                    let mut rel = 0_usize;
                    for &sz in &tr.sample_sizes[sample_idx..batch_end_idx] {
                        let s_len = sz as usize;
                        let Ok(parsed) = serde_json::from_slice::<MettImuCounter>(
                            &mett_batch_buf[rel..rel + s_len],
                        ) else {
                            payload_bounds_ok = false;
                            break;
                        };
                        frag_imu_count = frag_imu_count.saturating_add(parsed.0);
                        rel += s_len;
                    }
                    if !payload_bounds_ok {
                        break;
                    }
                    batch_off = batch_off.saturating_add(batch_bytes as u64);
                    sample_idx = batch_end_idx;
                }
            }
            if !payload_bounds_ok {
                break;
            }
        }
        if !payload_bounds_ok {
            break;
        }

        track1_mfra.push(MfraEntry {
            time: t0.base_dts,
            moof_offset: pos,
            traf_number: t0.traf_number,
        });
        if let Some(t1_ref) = t1 {
            track2_mfra.push(MfraEntry {
                time: t1_ref.base_dts,
                moof_offset: pos,
                traf_number: t1_ref.traf_number,
            });
        }
        last_mfhd_seq = mfhd_seq;
        expected_next_dts = next_dts;
        total_duration_ticks = next_total_dur;
        fragment_count = fragment_count.saturating_add(1);
        frame_count = frame_count.saturating_add(t0.sample_count);
        if layout.has_audio {
            audio_sample_count = audio_sample_count.saturating_add(frag_dur);
        }
        imu_sample_count = imu_sample_count.saturating_add(frag_imu_count);
        last_valid_end = mdat_end;
        pos = mdat_end;
    }

    if fragment_count == 0 || frame_count == 0 || last_valid_end == 0 {
        return Ok(None);
    }

    // Fail closed BEFORE mutating disk if v0 32-bit duration fields would overflow (STO-07).
    if total_duration_ticks > u64::from(u32::MAX)
        && layout.duration_fields.iter().any(|field| !field.is_u64)
    {
        return Err(StorageError::integrity(
            "recovery_fmp4_duration_overflow",
            "session.mp4 duration exceeds 32-bit v0 moov duration field capacity",
        ));
    }

    let mfra_slices: Vec<&[MfraEntry]> = if layout.video_tracks == 2 {
        vec![track1_mfra.as_slice(), track2_mfra.as_slice()]
    } else {
        vec![track1_mfra.as_slice()]
    };
    let existing_mfra_valid =
        validate_existing_trailing_mfra(&file, last_valid_end, file_len, &mfra_slices)?;

    let mut mutated_file = false;
    let truncated_tail_bytes = if existing_mfra_valid {
        0_u64
    } else {
        let truncated = file_len.saturating_sub(last_valid_end);
        let mfra_bytes = build_mfra_bytes(&mfra_slices).ok_or_else(|| {
            StorageError::integrity("recovery_fmp4_mfra", "failed to construct mfra index box")
        })?;
        file.set_len(last_valid_end).map_err(|err| {
            StorageError::io("recovery_fmp4_truncate", "truncate session.mp4 tail", err)
        })?;
        file.seek(SeekFrom::Start(last_valid_end)).map_err(|err| {
            StorageError::io("recovery_fmp4_seek", "seek to mfra write offset", err)
        })?;
        file.write_all(&mfra_bytes)
            .map_err(|err| StorageError::io("recovery_fmp4_write", "write mfra box", err))?;
        mutated_file = true;
        truncated
    };

    for field in &layout.duration_fields {
        let rel_off = field
            .file_offset
            .checked_sub(moov_payload_off)
            .and_then(|v| usize::try_from(v).ok());
        if field.is_u64 {
            let expected_bytes = total_duration_ticks.to_be_bytes();
            let already_matches = rel_off
                .and_then(|o| moov_bytes.get(o..o + 8))
                .is_some_and(|cur| cur == expected_bytes);
            if !already_matches {
                file.seek(SeekFrom::Start(field.file_offset))
                    .map_err(|err| {
                        StorageError::io("recovery_fmp4_seek", "seek to moov duration offset", err)
                    })?;
                file.write_all(&expected_bytes).map_err(|err| {
                    StorageError::io("recovery_fmp4_write", "patch u64 duration", err)
                })?;
                mutated_file = true;
            }
        } else {
            let d32 = u32::try_from(total_duration_ticks).map_err(|_| {
                StorageError::integrity(
                    "recovery_fmp4_duration_overflow",
                    "v0 moov duration overflow",
                )
            })?;
            let expected_bytes = d32.to_be_bytes();
            let already_matches = rel_off
                .and_then(|o| moov_bytes.get(o..o + 4))
                .is_some_and(|cur| cur == expected_bytes);
            if !already_matches {
                file.seek(SeekFrom::Start(field.file_offset))
                    .map_err(|err| {
                        StorageError::io("recovery_fmp4_seek", "seek to moov duration offset", err)
                    })?;
                file.write_all(&expected_bytes).map_err(|err| {
                    StorageError::io("recovery_fmp4_write", "patch u32 duration", err)
                })?;
                mutated_file = true;
            }
        }
    }

    if mutated_file {
        file.sync_data().map_err(|err| {
            StorageError::io("recovery_fmp4_fsync", "fsync repaired session.mp4", err)
        })?;
    }

    Ok(Some(PartialFmp4RecoveryScan {
        codec: layout.codec,
        video_tracks: layout.video_tracks,
        has_audio: layout.has_audio,
        timescale: layout.timescale,
        audio_sample_rate: layout.audio_sample_rate,
        audio_channels: layout.audio_channels,
        total_duration_ticks,
        fragment_count,
        frame_count,
        audio_sample_count,
        imu_sample_count,
        truncated_tail_bytes,
    }))
}

struct HashingBufWriter<W: Write> {
    inner: BufWriter<W>,
    hasher: Sha256,
    bytes: u64,
}

impl<W: Write> HashingBufWriter<W> {
    fn new(writer: W) -> Self {
        Self {
            inner: BufWriter::with_capacity(64 * 1024, writer),
            hasher: Sha256::new(),
            bytes: 0,
        }
    }

    fn write_bytes(&mut self, data: &[u8]) -> io::Result<()> {
        self.inner.write_all(data)?;
        self.hasher.update(data);
        self.bytes = self.bytes.saturating_add(data.len() as u64);
        Ok(())
    }

    fn finish(mut self) -> io::Result<(W, u64, String)> {
        self.inner.flush()?;
        let writer = self.inner.into_inner().map_err(|e| e.into_error())?;
        let digest = self.hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = std::fmt::Write::write_fmt(&mut hex, format_args!("{b:02x}"));
        }
        Ok((writer, self.bytes, hex))
    }
}

/// Deterministically rebuild a sealed, 0-tick aligned `imu.json` sidecar directly from a
/// repaired `session.mp4`'s `mett` track and bind it to `media_sha256` with O(1) RAM.
fn rebuild_recovered_imu_sidecar(
    partial_path: &Path,
    session_mp4_path: &Path,
    timescale: u32,
    media_sha256: &str,
) -> StorageResult<(u64, String)> {
    let file = open_readonly_safe(session_mp4_path).map_err(|err| {
        StorageError::io(
            "recovery_imu_open_mp4",
            "open repaired session.mp4 for imu.json rebuild",
            err,
        )
    })?;
    let st = fstat(file.as_raw_fd()).map_err(|err| {
        StorageError::io(
            "recovery_imu_stat_mp4",
            "fstat repaired session.mp4 for imu.json rebuild",
            err,
        )
    })?;
    let file_len = u64::try_from(st.st_size).map_err(|_| {
        StorageError::integrity("recovery_imu_invalid", "negative session.mp4 size")
    })?;
    let ftyp = read_box_header_at(&file, 0, file_len)?
        .ok_or_else(|| StorageError::integrity("recovery_imu_invalid", "missing ftyp box"))?;
    let moov_off = ftyp.total_size;
    let moov_hdr = read_box_header_at(&file, moov_off, file_len)?
        .ok_or_else(|| StorageError::integrity("recovery_imu_invalid", "missing moov box"))?;
    let moov_payload_len = usize::try_from(moov_hdr.total_size - moov_hdr.header_size)
        .map_err(|_| StorageError::integrity("recovery_imu_invalid", "moov size overflow"))?;
    let mut moov_bytes = vec![0_u8; moov_payload_len];
    let moov_payload_off = moov_off + moov_hdr.header_size;
    read_at_exact(&file, &mut moov_bytes, moov_payload_off, "read moov box")?;
    let layout = parse_moov_layout(&moov_bytes, moov_payload_off).ok_or_else(|| {
        StorageError::integrity(
            "recovery_imu_invalid",
            "invalid moov layout during imu rebuild",
        )
    })?;

    let partial_dir = open_directory_safe(partial_path).map_err(|err| {
        StorageError::io(
            "recovery_imu_dir",
            "open staging dir for imu.json rebuild",
            err,
        )
    })?;
    let (tmp_c_name, tmp_file) = create_unique_temp_file_at(
        partial_dir.as_raw_fd(),
        std::ffi::OsStr::new(IMU_SIDECAR_FILENAME),
        0o640,
    )
    .map_err(|err| {
        StorageError::io(
            "recovery_imu_tmp",
            "create temp imu.json during recovery",
            err,
        )
    })?;

    let write_res: StorageResult<(File, u64, String)> = (|| {
        let mut out = HashingBufWriter::new(tmp_file);
        let header = format!(
            "{{\"schema\":\"{IMU_SIDECAR_SCHEMA}\",\"timescale\":{timescale},\
             \"units\":\"raw_int16\",\"coordinate_frame\":\"raw_device_axes\",\
             \"imu_columns\":[\"host_monotonic_ns\",\"accel_x\",\"accel_y\",\"accel_z\",\
             \"gyro_x\",\"gyro_y\",\"gyro_z\"],\"frames\":["
        );
        out.write_bytes(header.as_bytes())
            .map_err(|err| StorageError::io("recovery_imu_write", "write imu.json header", err))?;

        let mut pos = moov_off + moov_hdr.total_size;
        let mut moof_bytes: Vec<u8> = Vec::new();
        let mut mett_buf: Vec<u8> = Vec::new();
        let mut ordinal = 0_u64;
        let mut total_ticks = 0_u64;
        let mut imu_sample_count = 0_u64;

        while pos < file_len {
            let Some(moof_hdr) = read_box_header_at(&file, pos, file_len)? else {
                break;
            };
            if &moof_hdr.tag == b"mfra" || &moof_hdr.tag != b"moof" {
                break;
            }
            let moof_end = pos.saturating_add(moof_hdr.total_size);
            let Some(mdat_hdr) = read_box_header_at(&file, moof_end, file_len)? else {
                break;
            };
            if &mdat_hdr.tag != b"mdat" {
                break;
            }
            let mdat_end = moof_end.saturating_add(mdat_hdr.total_size);
            if mdat_end > file_len {
                break;
            }
            let moof_payload_len = usize::try_from(moof_hdr.total_size - moof_hdr.header_size)
                .map_err(|_| {
                    StorageError::integrity("recovery_imu_invalid", "moof size overflow")
                })?;
            moof_bytes.resize(moof_payload_len, 0);
            read_at_exact(
                &file,
                &mut moof_bytes[..moof_payload_len],
                pos + moof_hdr.header_size,
                "read moof box for imu rebuild",
            )?;

            let traf_ranges =
                find_child_box_ranges_strict(&moof_bytes, 0, moof_bytes.len(), *b"traf")
                    .ok_or_else(|| {
                        StorageError::integrity("recovery_imu_invalid", "malformed moof traf")
                    })?;
            for (traf_idx, (ts, te)) in traf_ranges.into_iter().enumerate() {
                let traf_num = u8::try_from(traf_idx.saturating_add(1)).unwrap_or(1);
                let pt = parse_traf_box(&moof_bytes[ts..te], traf_num).ok_or_else(|| {
                    StorageError::integrity("recovery_imu_invalid", "malformed traf")
                })?;
                if pt.track_id != layout.meta_track_id {
                    continue;
                }
                let start_off_i128 = i128::from(pos) + i128::from(pt.data_offset);
                let mut cur_off = u64::try_from(start_off_i128).map_err(|_| {
                    StorageError::integrity("recovery_imu_invalid", "negative mett offset")
                })?;
                let mut cur_pts = pt.base_dts;
                for (&sz, &dur) in pt.sample_sizes.iter().zip(pt.sample_durations.iter()) {
                    let s_len = sz as usize;
                    mett_buf.resize(s_len, 0);
                    read_at_exact(&file, &mut mett_buf[..s_len], cur_off, "read mett sample")?;
                    cur_off = cur_off.saturating_add(u64::from(sz));

                    let parsed = serde_json::from_slice::<MettImuCounter>(&mett_buf[..s_len])
                        .map_err(|_| {
                            StorageError::integrity("recovery_imu_invalid", "invalid mett json")
                        })?;
                    imu_sample_count = imu_sample_count.saturating_add(parsed.0);

                    let trimmed = trim_ascii_ws(&mett_buf[..s_len]);
                    if trimmed.len() < 2
                        || trimmed.first() != Some(&b'{')
                        || trimmed.last() != Some(&b'}')
                    {
                        return Err(StorageError::integrity(
                            "recovery_imu_invalid",
                            "mett sample must be a JSON object",
                        ));
                    }
                    let inner = trim_ascii_ws(&trimmed[1..trimmed.len() - 1]);
                    let prefix = if ordinal == 0 {
                        format!("\n{{\"pts_ticks\":{cur_pts}")
                    } else {
                        format!(",\n{{\"pts_ticks\":{cur_pts}")
                    };
                    out.write_bytes(prefix.as_bytes()).map_err(|err| {
                        StorageError::io("recovery_imu_write", "write imu frame prefix", err)
                    })?;
                    if !inner.is_empty() {
                        out.write_bytes(b",").map_err(|err| {
                            StorageError::io("recovery_imu_write", "write imu comma", err)
                        })?;
                        out.write_bytes(inner).map_err(|err| {
                            StorageError::io("recovery_imu_write", "write imu frame body", err)
                        })?;
                    }
                    out.write_bytes(b"}").map_err(|err| {
                        StorageError::io("recovery_imu_write", "write imu frame close", err)
                    })?;

                    cur_pts = cur_pts.saturating_add(u64::from(dur));
                    total_ticks = total_ticks.saturating_add(u64::from(dur));
                    ordinal = ordinal.saturating_add(1);
                }
            }
            pos = mdat_end;
        }

        let trailer = format!(
            "\n],\"frame_count\":{ordinal},\"duration_ticks\":{total_ticks},\
             \"imu_sample_count\":{imu_sample_count},\"media_file\":\"session.mp4\",\
             \"media_sha256\":\"{media_sha256}\"}}\n"
        );
        out.write_bytes(trailer.as_bytes())
            .map_err(|err| StorageError::io("recovery_imu_write", "write imu.json trailer", err))?;
        let (tmp_file, total_bytes, sha_hex) = out.finish().map_err(|err| {
            StorageError::io("recovery_imu_flush", "flush recovered imu.json", err)
        })?;
        tmp_file.sync_all().map_err(|err| {
            StorageError::io("recovery_imu_fsync", "fsync recovered imu.json", err)
        })?;
        Ok((tmp_file, total_bytes, sha_hex))
    })();

    let (tmp_file, total_bytes, sha_hex) = match write_res {
        Ok(ok) => ok,
        Err(err) => {
            let _ = unlinkat_retry(partial_dir.as_raw_fd(), &tmp_c_name, 0);
            return Err(err);
        }
    };
    drop(tmp_file);

    let dst_c_name = CString::new(IMU_SIDECAR_FILENAME)
        .map_err(|_| StorageError::invalid_input("invalid_path", "invalid imu.json name"))?;
    if let Err(err) = renameat_retry(
        partial_dir.as_raw_fd(),
        &tmp_c_name,
        partial_dir.as_raw_fd(),
        &dst_c_name,
    ) {
        let _ = unlinkat_retry(partial_dir.as_raw_fd(), &tmp_c_name, 0);
        return Err(StorageError::io(
            "recovery_imu_rename",
            "rename recovered imu.json into place",
            err,
        ));
    }
    if !is_exfat_or_msdos(partial_dir.as_raw_fd()).unwrap_or(false) {
        let _ = fsync_dir_fd(&partial_dir);
    }
    Ok((total_bytes, sha_hex))
}

fn trim_ascii_ws(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

const MAX_RECOVERED_CALIBRATION_LOG_BYTES: usize = 256 * 1024;

fn fmp4_calibration_log_role(file_name: &str) -> Option<&'static str> {
    match file_name {
        "clock-calibration.json" => Some("log.clock-calibration"),
        "camera-calibration.json" => Some("log.camera-calibration"),
        _ => None,
    }
}

fn read_valid_fmp4_calibration_log(path: &Path) -> Option<Vec<u8>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    let bytes = read_bounded_bytes(path, MAX_RECOVERED_CALIBRATION_LOG_BYTES).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let _: Value = serde_json::from_slice(&bytes).ok()?;
    Some(bytes)
}

fn collect_recovered_fmp4_calibration_logs_with_names(
    partial_path: &Path,
) -> StorageResult<(Vec<Value>, HashSet<String>)> {
    let logs_dir = partial_path.join("logs");
    if !fs::symlink_metadata(&logs_dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink()) {
        return Ok((Vec::new(), HashSet::new()));
    }
    let mut entries: Vec<Value> = Vec::new();
    let mut preserved_names: HashSet<String> = HashSet::new();
    for file_name in ["clock-calibration.json", "camera-calibration.json"] {
        let Some(role) = fmp4_calibration_log_role(file_name) else {
            continue;
        };
        let path = logs_dir.join(file_name);
        let Some(bytes) = read_valid_fmp4_calibration_log(&path) else {
            continue;
        };
        preserved_names.insert(file_name.to_owned());
        let sha256 = sha256_hex(&bytes);
        entries.push(json!({
            "artifact_id": sha256,
            "role": role,
            "path": format!("logs/{file_name}"),
            "media_type": "application/json",
            "bytes": bytes.len() as u64,
            "sha256": sha256,
        }));
    }
    Ok((entries, preserved_names))
}

#[cfg(test)]
fn collect_recovered_fmp4_calibration_logs(partial_path: &Path) -> StorageResult<Vec<Value>> {
    collect_recovered_fmp4_calibration_logs_with_names(partial_path).map(|(entries, _)| entries)
}

struct Fmp4StrayEntry {
    parent_subdir: Option<String>,
    entry_name: String,
    flat_name: String,
}

fn collect_fmp4_stray_files_with_preserved(
    partial_path: &Path,
    preserved_cal_names: &HashSet<String>,
    preserve_imu_sidecar: bool,
) -> StorageResult<Vec<Fmp4StrayEntry>> {
    let partial_dir = open_directory_safe(partial_path).map_err(|err| {
        StorageError::io("recovery_readdir", "open fmp4 staging root safely", err)
    })?;
    let partial_fd = partial_dir.as_raw_fd();
    let partial_dev = fstat(partial_fd)
        .map_err(|err| StorageError::io("recovery_readdir", "fstat fmp4 staging root", err))?
        .st_dev;

    let mut stray_files = Vec::new();
    let mut root_names: Vec<String> = list_dir_names_pinned(partial_fd)
        .map_err(|err| StorageError::io("recovery_readdir", "readdir fmp4 staging root", err))?
        .into_iter()
        .filter_map(|c_name| c_name.into_string().ok())
        .collect();
    root_names.sort();

    for name in root_names {
        if name == "session.mp4"
            || name == "manifest.json"
            || (preserve_imu_sidecar && name == IMU_SIDECAR_FILENAME)
            || RECOVERY_CONTROL_FILES.contains(&name.as_str())
        {
            continue;
        }
        let Ok(c_name) = CString::new(name.as_str()) else {
            continue;
        };
        let Ok(st) = fstatat_nofollow(partial_fd, &c_name) else {
            continue;
        };
        if st.st_dev != partial_dev {
            continue;
        }
        if (st.st_mode & libc::S_IFMT) == libc::S_IFDIR {
            let sub_dir = openat_retry(
                partial_fd,
                &c_name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
            .map_err(|err| {
                StorageError::io("recovery_readdir", "open fmp4 stray subdir safely", err)
            })?;
            let sub_st = fstat(sub_dir.as_raw_fd()).map_err(|err| {
                StorageError::io("recovery_readdir", "fstat fmp4 stray subdir", err)
            })?;
            if sub_st.st_dev != partial_dev {
                continue;
            }
            let mut sub_names: Vec<String> = list_dir_names_pinned(sub_dir.as_raw_fd())
                .map_err(|err| {
                    StorageError::io("recovery_readdir", "readdir fmp4 stray subdir", err)
                })?
                .into_iter()
                .filter_map(|c_sub| c_sub.into_string().ok())
                .collect();
            sub_names.sort();
            for sname in sub_names {
                let is_preserved_cal_log = name == "logs" && preserved_cal_names.contains(&sname);
                if !is_preserved_cal_log
                    && (name != "audio" || !is_audio_checkpoint_control_name(&sname))
                {
                    stray_files.push(Fmp4StrayEntry {
                        parent_subdir: Some(name.clone()),
                        flat_name: format!("{name}_{sname}"),
                        entry_name: sname,
                    });
                }
            }
        } else {
            stray_files.push(Fmp4StrayEntry {
                parent_subdir: None,
                flat_name: name.clone(),
                entry_name: name,
            });
        }
    }
    Ok(stray_files)
}

#[cfg(test)]
fn collect_fmp4_stray_files(partial_path: &Path) -> StorageResult<Vec<(PathBuf, String)>> {
    let (_, preserved) = collect_recovered_fmp4_calibration_logs_with_names(partial_path)?;
    let entries = collect_fmp4_stray_files_with_preserved(partial_path, &preserved, false)?;
    Ok(entries
        .into_iter()
        .map(|entry| {
            let path = match entry.parent_subdir {
                Some(sub) => partial_path.join(sub).join(entry.entry_name),
                None => partial_path.join(entry.entry_name),
            };
            (path, entry.flat_name)
        })
        .collect())
}

fn quarantine_fmp4_stray_files_from_list(
    quarantine_root: &Path,
    partial_path: &Path,
    partial_name: &str,
    stray_files: Vec<Fmp4StrayEntry>,
) -> StorageResult<(usize, Option<PathBuf>)> {
    if stray_files.is_empty() {
        return Ok((0, None));
    }
    let partial_dir = open_directory_safe(partial_path).map_err(|err| {
        StorageError::io(
            "quarantine_tail_move_failed",
            "open partial dir safely",
            err,
        )
    })?;
    let partial_fd = partial_dir.as_raw_fd();
    let partial_dev = fstat(partial_fd)
        .map_err(|err| StorageError::io("quarantine_tail_move_failed", "fstat partial dir", err))?
        .st_dev;

    fs::create_dir_all(quarantine_root)
        .map_err(|err| StorageError::io("quarantine_dir_create", "create quarantine root", err))?;
    let quarantine_dir = open_directory_safe(quarantine_root).map_err(|err| {
        StorageError::io("quarantine_dir_create", "open quarantine root safely", err)
    })?;
    let tail_dir_name =
        allocate_unique_child_dir(quarantine_root, &format!("{partial_name}-tail"))?;
    let tail_dir_c = CString::new(tail_dir_name.as_str()).map_err(|_| {
        StorageError::invalid_input("invalid_path", "quarantine tail dir contains NUL byte")
    })?;
    let tail_dir_fd = openat_retry(
        quarantine_dir.as_raw_fd(),
        &tail_dir_c,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
    )
    .map_err(|err| {
        StorageError::io(
            "quarantine_dir_create",
            "open quarantine tail dir safely",
            err,
        )
    })?;
    let tail_dir = quarantine_root.join(tail_dir_name);
    let mut moved = 0_usize;
    for entry in stray_files {
        let entry_c = CString::new(entry.entry_name.as_str()).map_err(|_| {
            StorageError::invalid_input("invalid_path", "stray entry name contains NUL byte")
        })?;
        let flat_c = CString::new(entry.flat_name.as_str()).map_err(|_| {
            StorageError::invalid_input("invalid_path", "stray flat name contains NUL byte")
        })?;
        if let Some(sub) = entry.parent_subdir {
            let sub_c = CString::new(sub.as_str()).map_err(|_| {
                StorageError::invalid_input("invalid_path", "stray subdir contains NUL byte")
            })?;
            let sub_dir = openat_retry(
                partial_fd,
                &sub_c,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
            .map_err(|err| {
                StorageError::io(
                    "quarantine_tail_move_failed",
                    format!("open stray fmp4 subdir {sub}"),
                    err,
                )
            })?;
            let sub_st = fstat(sub_dir.as_raw_fd()).map_err(|err| {
                StorageError::io("quarantine_tail_move_failed", "fstat stray subdir", err)
            })?;
            if sub_st.st_dev != partial_dev {
                return Err(StorageError::integrity(
                    "cross_device_boundary",
                    "stray fmp4 subdir crosses filesystem boundary",
                ));
            }
            renameat_retry(
                sub_dir.as_raw_fd(),
                &entry_c,
                tail_dir_fd.as_raw_fd(),
                &flat_c,
            )
            .map_err(|err| {
                StorageError::io(
                    "quarantine_tail_move_failed",
                    format!("move stray fmp4 file {sub}/{}", entry.entry_name),
                    err,
                )
            })?;
        } else {
            renameat_retry(partial_fd, &entry_c, tail_dir_fd.as_raw_fd(), &flat_c).map_err(
                |err| {
                    StorageError::io(
                        "quarantine_tail_move_failed",
                        format!("move stray fmp4 file {}", entry.entry_name),
                        err,
                    )
                },
            )?;
        }
        moved += 1;
    }
    for leftover_dir in ["video", "audio", "logs"] {
        if let Ok(c_leftover) = CString::new(leftover_dir)
            && let Ok(st) = fstatat_nofollow(partial_fd, &c_leftover)
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            && st.st_dev == partial_dev
        {
            let _ = unlinkat_retry(partial_fd, &c_leftover, libc::AT_REMOVEDIR);
        }
    }
    let on_exfat = is_exfat_or_msdos(tail_dir_fd.as_raw_fd()).unwrap_or(false);
    let _ = sync_dir_pair_with::<()>(
        on_exfat,
        || {
            let _ = fsync_dir_fd(&tail_dir_fd);
            Ok(())
        },
        || {
            let _ = fsync_dir_fd(&quarantine_dir);
            Ok(())
        },
    );
    Ok((moved, Some(tail_dir)))
}

fn dir_is_exfat_or_msdos(path: &Path) -> bool {
    open_directory_safe(path)
        .ok()
        .and_then(|dir| is_exfat_or_msdos(dir.as_raw_fd()).ok())
        .unwrap_or(false)
}

/// Atomically write `manifest.json` inside `staging_root` immediately prior to
/// [`publish_staging_directory`].
///
/// Always flushes `manifest.json` file contents via `file.sync_all()` before rename.
/// On POSIX filesystems (`ext4`/`tmpfs`), also syncs `staging_root` (`sync_dir = true`).
/// On exFAT/FAT, sets `sync_dir = false` because [`publish_staging_directory`] immediately
/// renames `staging_root -> final_root` and calls `fsync_directory` (`syncfs(/data)`),
/// durably committing BOTH `manifest.json`'s directory entry and the published directory
/// in a single `syncfs(/data)` instead of two. Power loss before publish leaves staging
/// recoverable by [`StagingRecoveryManager`]; power loss after publish has both durable.
pub(crate) fn write_manifest_for_publish(
    staging_root: &Path,
    manifest_bytes: &[u8],
) -> io::Result<()> {
    let on_exfat = dir_is_exfat_or_msdos(staging_root);
    write_manifest_for_publish_with(staging_root, manifest_bytes, on_exfat, write_bytes_atomic)
}

fn write_manifest_for_publish_with<W>(
    staging_root: &Path,
    manifest_bytes: &[u8],
    on_exfat: bool,
    write_atomic: W,
) -> io::Result<()>
where
    W: FnOnce(&Path, &[u8], u32, bool) -> io::Result<()>,
{
    let manifest_path = staging_root.join("manifest.json");
    let sync_dir = !on_exfat;
    write_atomic(&manifest_path, manifest_bytes, 0o640, sync_dir)
}

fn sync_dir_pair_with<E>(
    on_exfat: bool,
    mut sync_first: impl FnMut() -> Result<(), E>,
    mut sync_second: impl FnMut() -> Result<(), E>,
) -> Result<(), E> {
    sync_first()?;
    if !on_exfat {
        sync_second()?;
    }
    Ok(())
}

fn fsync_dir_pair(first: &Path, second: &Path) {
    let on_exfat = dir_is_exfat_or_msdos(first);
    let _ = sync_dir_pair_with::<()>(
        on_exfat,
        || {
            let _ = fsync_directory(first);
            Ok(())
        },
        || {
            let _ = fsync_directory(second);
            Ok(())
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_dir_pair_with_runs_single_sync_on_exfat_and_both_on_posix() {
        let mut first_calls = 0_usize;
        let mut second_calls = 0_usize;
        sync_dir_pair_with::<()>(
            true,
            || {
                first_calls += 1;
                Ok(())
            },
            || {
                second_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(first_calls, 1);
        assert_eq!(second_calls, 0);

        sync_dir_pair_with::<()>(
            false,
            || {
                first_calls += 1;
                Ok(())
            },
            || {
                second_calls += 1;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(first_calls, 2);
        assert_eq!(second_calls, 1);
    }

    #[test]
    fn write_manifest_for_publish_skips_dir_sync_only_on_exfat_and_preserves_staging_recovery() {
        let dir =
            std::env::temp_dir().join(format!("miro-ego-rec-manifest-sync-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut recorded_calls: Vec<(PathBuf, u32, bool, usize)> = Vec::new();
        write_manifest_for_publish_with(&dir, b"{\"ok\":true}\n", true, |p, bytes, mode, sync| {
            recorded_calls.push((p.to_path_buf(), mode, sync, bytes.len()));
            write_bytes_atomic(p, bytes, mode, sync)
        })
        .unwrap();
        assert_eq!(recorded_calls.len(), 1);
        assert_eq!(recorded_calls[0].0, dir.join("manifest.json"));
        assert_eq!(recorded_calls[0].1, 0o640);
        assert!(
            !recorded_calls[0].2,
            "exFAT manifest write before publish must set sync_dir=false"
        );
        assert_eq!(
            fs::read(dir.join("manifest.json")).unwrap(),
            b"{\"ok\":true}\n"
        );

        write_manifest_for_publish_with(&dir, b"{\"ok\":2}\n", false, |p, bytes, mode, sync| {
            recorded_calls.push((p.to_path_buf(), mode, sync, bytes.len()));
            write_bytes_atomic(p, bytes, mode, sync)
        })
        .unwrap();
        assert_eq!(recorded_calls.len(), 2);
        assert!(
            recorded_calls[1].2,
            "POSIX manifest write before publish must keep sync_dir=true"
        );
        assert_eq!(
            fs::read(dir.join("manifest.json")).unwrap(),
            b"{\"ok\":2}\n"
        );

        // Crash-safety check: if power fails AFTER `write_manifest_for_publish(..., on_exfat=true)`
        // and BEFORE `publish_staging_directory()`, the partial directory remains under `staging/`
        // and `StagingRecoveryManager` recovers it cleanly (overwriting any pre-publish manifest).
        let paths = DataVolumePaths::new(&dir);
        fs::create_dir_all(paths.recordings_dir()).unwrap();
        fs::create_dir_all(paths.staging_dir()).unwrap();
        fs::create_dir_all(paths.quarantine_dir()).unwrap();
        fs::create_dir_all(paths.index_dir()).unwrap();
        let sid = new_uuid_v7();
        let partial = paths.staging_dir().join(format!("{sid}.partial"));
        fs::create_dir_all(partial.join("video")).unwrap();
        fs::write(
            partial.join("capture.json"),
            serde_json::to_vec_pretty(&json!({
                "session_id": sid,
                "take_id": new_uuid_v7(),
                "take_sequence": 1,
                "volume_id": new_uuid_v4(),
                "capture_mode": "production",
                "display_name": "Crash Before Publish",
                "started_at": "2026-12-02T10:00:00Z",
                "timezone": "UTC",
                "segment_frames": 30,
                "audio_requested_mode": "disabled",
                "camera": { "width": 3840, "height": 1080, "sensor_fps": 30.0, "frame_decimation": 1 }
            }))
            .unwrap(),
        )
        .unwrap();
        let make_valid_mp4 = |tag: &[u8]| {
            let mut out = Vec::new();
            out.extend_from_slice(&16_u32.to_be_bytes());
            out.extend_from_slice(b"ftyp");
            out.extend_from_slice(b"isom\0\0\x02\0");
            let mdat_size = (8 + tag.len()) as u32;
            out.extend_from_slice(&mdat_size.to_be_bytes());
            out.extend_from_slice(b"mdat");
            out.extend_from_slice(tag);
            out.extend_from_slice(&16_u32.to_be_bytes());
            out.extend_from_slice(b"moov");
            out.extend_from_slice(&8_u32.to_be_bytes());
            out.extend_from_slice(b"mvhd");
            out
        };
        fs::write(
            partial.join("video/left_00000.mp4"),
            make_valid_mp4(b"left-frame-payload"),
        )
        .unwrap();
        fs::write(
            partial.join("video/right_00000.mp4"),
            make_valid_mp4(b"right-frame-payload"),
        )
        .unwrap();
        fs::write(
            partial.join("frames.ndjson"),
            b"{\"frame_index\":0,\"timestamp_ns\":1000,\"session_time_seconds\":0.0}\n",
        )
        .unwrap();
        fs::write(
            partial.join("imu.ndjson"),
            b"{\"sequence\":0,\"host_monotonic_ns\":1000,\"accelerometer\":[0,0,1],\"gyroscope\":[0,0,0]}\n",
        )
        .unwrap();
        // Simulate manifest.json written with sync_dir=false right before power loss pre-publish.
        write_manifest_for_publish_with(&partial, b"{\"stale\":true}\n", true, write_bytes_atomic)
            .unwrap();
        assert!(partial.join("manifest.json").is_file());

        let mgr = StagingRecoveryManager::new(paths.clone(), RecoveryDefaults::default(), None);
        let report = mgr.recover_staging().unwrap();
        assert_eq!(report.recovered, 1);
        assert_eq!(report.quarantined, 0);
        assert!(!partial.exists());
        let published_manifest = paths
            .recordings_dir()
            .join("2026-12-02/10-00-00/manifest.json");
        assert!(published_manifest.is_file());
        let parsed: Value =
            serde_json::from_slice(&fs::read(&published_manifest).unwrap()).unwrap();
        assert_eq!(
            parsed.get("session_id").and_then(Value::as_str),
            Some(sid.as_str())
        );
        assert_eq!(parsed.get("sealed").and_then(Value::as_bool), Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_or_oversized_fmp4_calibration_log_is_rejected_and_quarantined_consistently() {
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-rec-cal-log-unit-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        let partial = dir.join("partial");
        fs::create_dir_all(partial.join("logs")).unwrap();

        // Valid JSON calibration log is preserved and indexed.
        fs::write(
            partial.join("logs/clock-calibration.json"),
            b"{\"schema\":\"miro-ego.clock-calibration.v1\",\"source\":\"ntp\"}\n",
        )
        .unwrap();
        // Corrupt truncated JSON calibration log must be excluded AND reported as stray!
        fs::write(partial.join("logs/camera-calibration.json"), b"{truncated").unwrap();

        let indexed = collect_recovered_fmp4_calibration_logs(&partial).unwrap();
        assert_eq!(indexed.len(), 1);
        assert_eq!(
            indexed[0].get("path").and_then(Value::as_str),
            Some("logs/clock-calibration.json")
        );

        let strays = collect_fmp4_stray_files(&partial).unwrap();
        assert_eq!(strays.len(), 1);
        assert_eq!(strays[0].1, "logs_camera-calibration.json");

        // Oversized (>256 KiB) JSON calibration log must also be rejected and quarantined.
        let mut oversized = Vec::with_capacity(MAX_RECOVERED_CALIBRATION_LOG_BYTES + 64);
        oversized.extend_from_slice(b"{\"pad\":\"");
        oversized.resize(MAX_RECOVERED_CALIBRATION_LOG_BYTES + 32, b'x');
        oversized.extend_from_slice(b"\"}");
        fs::write(partial.join("logs/clock-calibration.json"), &oversized).unwrap();

        assert!(
            collect_recovered_fmp4_calibration_logs(&partial)
                .unwrap()
                .is_empty()
        );
        let strays2 = collect_fmp4_stray_files(&partial).unwrap();
        assert_eq!(strays2.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }

    fn test_push_box(out: &mut Vec<u8>, tag: &[u8; 4], body: impl FnOnce(&mut Vec<u8>)) {
        let start = out.len();
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(tag);
        body(out);
        let len = u32::try_from(out.len() - start).unwrap();
        out[start..start + 4].copy_from_slice(&len.to_be_bytes());
    }

    #[derive(Clone)]
    struct SyntheticFmp4Opts {
        timescale: u32,
        audio_sample_rate: u32,
        audio_channels: u16,
        with_audio: bool,
        with_dfla: bool,
        v1_durations: bool,
        swap_video_traf_order: bool,
        fragments: usize,
        ticks_per_frag: u32,
        mett_payload: Vec<u8>,
    }

    impl Default for SyntheticFmp4Opts {
        fn default() -> Self {
            Self {
                timescale: 48_000,
                audio_sample_rate: 48_000,
                audio_channels: 2,
                with_audio: true,
                with_dfla: true,
                v1_durations: false,
                swap_video_traf_order: false,
                fragments: 2,
                ticks_per_frag: 1600,
                mett_payload: br#"{"seq":0,"imu":[[1,2,3,4,5,6,7]]}"#.to_vec(),
            }
        }
    }

    fn build_synthetic_fmp4(opts: &SyntheticFmp4Opts) -> Vec<u8> {
        let num_tracks: u32 = if opts.with_audio { 4 } else { 3 };
        let mut out = Vec::new();
        test_push_box(&mut out, b"ftyp", |b| {
            b.extend_from_slice(b"isom\0\0\x02\0isomiso6");
        });
        test_push_box(&mut out, b"moov", |b| {
            test_push_box(b, b"mvhd", |m| {
                if opts.v1_durations {
                    m.extend_from_slice(&0x0100_0000_u32.to_be_bytes());
                    m.extend_from_slice(&[0_u8; 16]);
                    m.extend_from_slice(&opts.timescale.to_be_bytes());
                    m.extend_from_slice(&0_u64.to_be_bytes());
                    m.extend_from_slice(&[0_u8; 80]);
                } else {
                    m.extend_from_slice(&[0_u8; 12]);
                    m.extend_from_slice(&opts.timescale.to_be_bytes());
                    m.extend_from_slice(&0_u32.to_be_bytes());
                    m.extend_from_slice(&[0_u8; 80]);
                }
            });
            test_push_box(b, b"mvex", |mv| {
                test_push_box(mv, b"mehd", |me| {
                    if opts.v1_durations {
                        me.extend_from_slice(&0x0100_0000_u32.to_be_bytes());
                        me.extend_from_slice(&0_u64.to_be_bytes());
                    } else {
                        me.extend_from_slice(&0_u32.to_be_bytes());
                        me.extend_from_slice(&0_u32.to_be_bytes());
                    }
                });
            });
            for tid in 1_u32..=num_tracks {
                let is_video = tid <= 2;
                let is_audio = opts.with_audio && tid == 3;
                test_push_box(b, b"trak", |tr| {
                    test_push_box(tr, b"tkhd", |tk| {
                        if opts.v1_durations {
                            tk.extend_from_slice(&0x0100_0003_u32.to_be_bytes());
                            tk.extend_from_slice(&[0_u8; 16]);
                            tk.extend_from_slice(&tid.to_be_bytes());
                            tk.extend_from_slice(&0_u32.to_be_bytes());
                            tk.extend_from_slice(&0_u64.to_be_bytes());
                            tk.extend_from_slice(&[0_u8; 60]);
                        } else {
                            tk.extend_from_slice(&0x0000_0003_u32.to_be_bytes());
                            tk.extend_from_slice(&[0_u8; 8]);
                            tk.extend_from_slice(&tid.to_be_bytes());
                            tk.extend_from_slice(&0_u32.to_be_bytes());
                            tk.extend_from_slice(&0_u32.to_be_bytes());
                            tk.extend_from_slice(&[0_u8; 60]);
                        }
                    });
                    test_push_box(tr, b"mdia", |md| {
                        test_push_box(md, b"mdhd", |mh| {
                            let track_ts = if is_audio {
                                opts.audio_sample_rate
                            } else {
                                opts.timescale
                            };
                            mh.extend_from_slice(&[0_u8; 12]);
                            mh.extend_from_slice(&track_ts.to_be_bytes());
                            mh.extend_from_slice(&0_u64.to_be_bytes());
                        });
                        test_push_box(md, b"hdlr", |hd| {
                            hd.extend_from_slice(&[0_u8; 8]);
                            hd.extend_from_slice(if is_video {
                                b"vide"
                            } else if is_audio {
                                b"soun"
                            } else {
                                b"meta"
                            });
                            hd.extend_from_slice(&[0_u8; 16]);
                        });
                        test_push_box(md, b"minf", |mi| {
                            test_push_box(mi, b"stbl", |sb| {
                                test_push_box(sb, b"stsd", |sd| {
                                    sd.extend_from_slice(&0_u32.to_be_bytes());
                                    sd.extend_from_slice(&1_u32.to_be_bytes());
                                    if is_video {
                                        test_push_box(sd, b"hvc1", |ve| {
                                            ve.extend_from_slice(&[0_u8; 78]);
                                        });
                                    } else if is_audio {
                                        test_push_box(sd, b"fLaC", |ae| {
                                            ae.extend_from_slice(&[0_u8; 16]);
                                            ae.extend_from_slice(
                                                &opts.audio_channels.to_be_bytes(),
                                            );
                                            ae.extend_from_slice(&16_u16.to_be_bytes());
                                            ae.extend_from_slice(&0_u32.to_be_bytes());
                                            // Deliberately use 16.16 wrapping arithmetic like ISO-BMFF.
                                            ae.extend_from_slice(
                                                &(opts.audio_sample_rate.wrapping_shl(16))
                                                    .to_be_bytes(),
                                            );
                                            if opts.with_dfla {
                                                test_push_box(ae, b"dfLa", |df| {
                                                    df.extend_from_slice(&0_u32.to_be_bytes());
                                                    df.push(0x80);
                                                    df.extend_from_slice(&[0, 0, 34]);
                                                    df.extend_from_slice(&[0_u8; 10]);
                                                    let ch_minus_1 = u64::from(
                                                        opts.audio_channels.saturating_sub(1),
                                                    ) & 0x7;
                                                    let packed =
                                                        (u64::from(opts.audio_sample_rate) << 44)
                                                            | (ch_minus_1 << 41)
                                                            | (15_u64 << 36);
                                                    df.extend_from_slice(&packed.to_be_bytes());
                                                    df.extend_from_slice(&[0_u8; 16]);
                                                });
                                            }
                                        });
                                    } else {
                                        test_push_box(sd, b"mett", |mt| {
                                            mt.extend_from_slice(&[0_u8; 8]);
                                            mt.extend_from_slice(
                                                b"\0application/x-miro-ego-sync+json\0",
                                            );
                                        });
                                    }
                                });
                            });
                        });
                    });
                });
            }
        });

        let track_order: Vec<u32> = if opts.swap_video_traf_order {
            let mut order = vec![2, 1];
            for tid in 3..=num_tracks {
                order.push(tid);
            }
            order
        } else {
            (1..=num_tracks).collect()
        };

        for frag in 0..opts.fragments {
            let moof_off = out.len();
            let base_dts = (frag as u64) * u64::from(opts.ticks_per_frag);
            let payloads: Vec<Vec<u8>> = track_order
                .iter()
                .map(|&tid| {
                    if tid == num_tracks {
                        opts.mett_payload.clone()
                    } else {
                        vec![0xAA; 16]
                    }
                })
                .collect();
            let mut trun_off_pos = Vec::new();
            test_push_box(&mut out, b"moof", |mf| {
                test_push_box(mf, b"mfhd", |fh| {
                    fh.extend_from_slice(&0_u32.to_be_bytes());
                    fh.extend_from_slice(&((frag + 1) as u32).to_be_bytes());
                });
                for (&tid, payload) in track_order.iter().zip(payloads.iter()) {
                    test_push_box(mf, b"traf", |tf| {
                        test_push_box(tf, b"tfhd", |th| {
                            th.extend_from_slice(&0x0002_0000_u32.to_be_bytes());
                            th.extend_from_slice(&tid.to_be_bytes());
                        });
                        test_push_box(tf, b"tfdt", |td| {
                            td.extend_from_slice(&0x0100_0000_u32.to_be_bytes());
                            td.extend_from_slice(&base_dts.to_be_bytes());
                        });
                        test_push_box(tf, b"trun", |rn| {
                            rn.extend_from_slice(&0x0000_0701_u32.to_be_bytes());
                            rn.extend_from_slice(&1_u32.to_be_bytes());
                            trun_off_pos.push(rn.len());
                            rn.extend_from_slice(&0_i32.to_be_bytes());
                            rn.extend_from_slice(&opts.ticks_per_frag.to_be_bytes());
                            rn.extend_from_slice(&(payload.len() as u32).to_be_bytes());
                            rn.extend_from_slice(&0_u32.to_be_bytes());
                        });
                    });
                }
            });
            let mdat_payload_off = out.len() + 8;
            let mut cur_rel = (mdat_payload_off - moof_off) as i32;
            for (idx, pos) in trun_off_pos.into_iter().enumerate() {
                out[pos..pos + 4].copy_from_slice(&cur_rel.to_be_bytes());
                cur_rel += payloads[idx].len() as i32;
            }
            test_push_box(&mut out, b"mdat", |md| {
                for p in &payloads {
                    md.extend_from_slice(p);
                }
            });
        }
        out
    }

    #[test]
    fn sto_02_tracks_per_track_traf_number_and_preserves_valid_trailing_mfra() {
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-rec-sto02-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. Standard Track 1 -> traf 1, Track 2 -> traf 2: repaired mfra encodes exact traf_number.
        let mp4_path = dir.join("session.mp4");
        let raw = build_synthetic_fmp4(&SyntheticFmp4Opts::default());
        fs::write(&mp4_path, &raw).unwrap();
        let scan1 = scan_and_repair_partial_fmp4(&mp4_path).unwrap().unwrap();
        assert_eq!(scan1.fragment_count, 2);
        assert_eq!(scan1.truncated_tail_bytes, 0);
        let repaired_bytes = fs::read(&mp4_path).unwrap();

        // Parse the written `mfra` and confirm Track 1 has traf_number=1, Track 2 has traf_number=2.
        let mfra_off = raw.len();
        let mfra_slice = &repaired_bytes[mfra_off..];
        let tfra_ranges = find_child_box_ranges_strict(mfra_slice, 8, mfra_slice.len(), *b"tfra")
            .expect("valid mfra children");
        assert_eq!(tfra_ranges.len(), 2);
        for (idx, (ps, pe)) in tfra_ranges.iter().enumerate() {
            let tfra = &mfra_slice[*ps..*pe];
            let tid = read_be_u32(&tfra[4..8]).unwrap();
            assert_eq!(tid, (idx as u32) + 1);
            // Entry 0 traf_number at offset 16 (hdr) + 8 (time) + 8 (moof_off) = 32.
            assert_eq!(tfra[32], (idx as u8) + 1);
            // Entry 1 traf_number at offset 32 + 19 = 51.
            assert_eq!(tfra[51], (idx as u8) + 1);
        }

        // 2. Re-running recovery on already-finalized session.mp4 with valid trailing `mfra`+`mfro`
        //    must preserve it untouched and report `truncated_tail_bytes == 0`.
        let scan2 = scan_and_repair_partial_fmp4(&mp4_path).unwrap().unwrap();
        assert_eq!(scan2.truncated_tail_bytes, 0);
        assert_eq!(fs::read(&mp4_path).unwrap(), repaired_bytes);

        // 3. Corrupt Track 2's traf_number back to 1 (old broken bug): recovery must detect the
        //    invalid mfra, truncate/replace it, and report `truncated_tail_bytes > 0`.
        let mut broken = repaired_bytes.clone();
        let (t2_ps, _) = tfra_ranges[1];
        broken[mfra_off + t2_ps + 32] = 1;
        fs::write(&mp4_path, &broken).unwrap();
        let scan3 = scan_and_repair_partial_fmp4(&mp4_path).unwrap().unwrap();
        assert!(scan3.truncated_tail_bytes > 0);
        assert_eq!(fs::read(&mp4_path).unwrap(), repaired_bytes);

        // 4. Swapped traf order inside `moof` (Track 2 first, Track 1 second):
        //    Track 1 must get traf_number=2 and Track 2 must get traf_number=1!
        let swapped_path = dir.join("swapped.mp4");
        let swapped_raw = build_synthetic_fmp4(&SyntheticFmp4Opts {
            swap_video_traf_order: true,
            ..SyntheticFmp4Opts::default()
        });
        fs::write(&swapped_path, &swapped_raw).unwrap();
        let _ = scan_and_repair_partial_fmp4(&swapped_path)
            .unwrap()
            .unwrap();
        let swapped_repaired = fs::read(&swapped_path).unwrap();
        let swapped_mfra = &swapped_repaired[swapped_raw.len()..];
        let swapped_tfras =
            find_child_box_ranges_strict(swapped_mfra, 8, swapped_mfra.len(), *b"tfra").unwrap();
        assert_eq!(swapped_mfra[swapped_tfras[0].0 + 32], 2);
        assert_eq!(swapped_mfra[swapped_tfras[1].0 + 32], 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sto_03_enforces_fragment_cap_and_prechecks_mfra_exact_size_without_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-rec-sto03-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        let mp4_path = dir.join("capped.mp4");
        let raw = build_synthetic_fmp4(&SyntheticFmp4Opts {
            fragments: 3,
            ..SyntheticFmp4Opts::default()
        });
        fs::write(&mp4_path, &raw).unwrap();
        let err = scan_and_repair_partial_fmp4_with_cap(&mp4_path, 2).unwrap_err();
        assert_eq!(err.code(), "recovery_fmp4_too_many_fragments");
        // Must fail closed without mutating the file on disk.
        assert_eq!(fs::read(&mp4_path).unwrap(), raw);

        // Exact size pre-computation matches built bytes without reallocation.
        let e1 = [MfraEntry {
            time: 0,
            moof_offset: 100,
            traf_number: 1,
        }];
        let e2 = [MfraEntry {
            time: 0,
            moof_offset: 100,
            traf_number: 2,
        }];
        let exact = compute_mfra_exact_size(&[&e1, &e2]).unwrap();
        let built = build_mfra_bytes(&[&e1, &e2]).unwrap();
        assert_eq!(built.len(), exact);
        assert_eq!(built.capacity(), exact);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sto_07_hardens_moov_stsd_flac_rate_traf_flags_mfhd_dts_mett_and_v0_duration_overflow() {
        let dir = std::env::temp_dir().join(format!(
            "miro-ego-rec-sto07-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        // 1. 96 kHz audio sample rate does NOT wrap to 30,464 Hz (both with `dfLa` and with `mdhd`).
        for with_dfla in [true, false] {
            let p = dir.join(format!("sr96k_dfla_{with_dfla}.mp4"));
            let bytes = build_synthetic_fmp4(&SyntheticFmp4Opts {
                timescale: 96_000,
                audio_sample_rate: 96_000,
                with_dfla,
                ..SyntheticFmp4Opts::default()
            });
            fs::write(&p, &bytes).unwrap();
            let scan = scan_and_repair_partial_fmp4(&p).unwrap().unwrap();
            assert_eq!(scan.audio_sample_rate, 96_000);
            assert_eq!(scan.audio_channels, 2);
        }

        // 2. Invalid audio_channels (0 or 9) is rejected before mutating session.mp4.
        for bad_ch in [0_u16, 9] {
            let p = dir.join(format!("bad_ch_{bad_ch}.mp4"));
            let bytes = build_synthetic_fmp4(&SyntheticFmp4Opts {
                audio_channels: bad_ch,
                with_dfla: false,
                ..SyntheticFmp4Opts::default()
            });
            fs::write(&p, &bytes).unwrap();
            assert!(scan_and_repair_partial_fmp4(&p).unwrap().is_none());
            assert_eq!(fs::read(&p).unwrap(), bytes);
        }

        // 3. `find_child_box_ranges_strict` fails closed on trailing malformed child header.
        let mut malformed_children = Vec::new();
        test_push_box(&mut malformed_children, b"free", |b| {
            b.extend_from_slice(&[0; 4])
        });
        malformed_children.extend_from_slice(&[0, 0, 0, 2]); // invalid size < 8
        malformed_children.extend_from_slice(b"junk");
        assert!(
            find_child_box_ranges_strict(
                &malformed_children,
                0,
                malformed_children.len(),
                *b"free"
            )
            .is_none()
        );

        // 4. `parse_traf_box` rejects missing `default-base-is-moof`, `base-data-offset`,
        //    truncated `tfhd`, and duplicate `tfhd`/`tfdt`/`trun`.
        let make_traf = |tfhd_flags: u32, extra_tfhd: &[u8], dup_tfhd: bool| {
            let mut traf = Vec::new();
            let push_tfhd = |buf: &mut Vec<u8>| {
                test_push_box(buf, b"tfhd", |th| {
                    th.extend_from_slice(&tfhd_flags.to_be_bytes());
                    th.extend_from_slice(&1_u32.to_be_bytes());
                    th.extend_from_slice(extra_tfhd);
                });
            };
            push_tfhd(&mut traf);
            if dup_tfhd {
                push_tfhd(&mut traf);
            }
            test_push_box(&mut traf, b"tfdt", |td| {
                td.extend_from_slice(&0x0100_0000_u32.to_be_bytes());
                td.extend_from_slice(&0_u64.to_be_bytes());
            });
            test_push_box(&mut traf, b"trun", |rn| {
                rn.extend_from_slice(&0x0000_0701_u32.to_be_bytes());
                rn.extend_from_slice(&1_u32.to_be_bytes());
                rn.extend_from_slice(&100_i32.to_be_bytes());
                rn.extend_from_slice(&1600_u32.to_be_bytes());
                rn.extend_from_slice(&16_u32.to_be_bytes());
                rn.extend_from_slice(&0_u32.to_be_bytes());
            });
            traf
        };
        assert!(parse_traf_box(&make_traf(0x02_0000, &[], false), 1).is_some());
        assert!(parse_traf_box(&make_traf(0x00_0000, &[], false), 1).is_none()); // missing default-base-is-moof
        assert!(parse_traf_box(&make_traf(0x02_0001, &[0; 8], false), 1).is_none()); // base-data-offset unsupported
        assert!(parse_traf_box(&make_traf(0x02_0002, &[0; 2], false), 1).is_none()); // truncated tfhd
        assert!(parse_traf_box(&make_traf(0x02_0000, &[], true), 1).is_none()); // duplicate tfhd

        // 5. `MettImuCounter` rejects bare JSON primitives (`null`, `0`, `[]`).
        for bad_mett in [&b"null"[..], b"0", b"[]", b"\"str\"", b"true"] {
            assert!(
                serde_json::from_slice::<MettImuCounter>(bad_mett).is_err(),
                "non-object mett payload {bad_mett:?} must be rejected"
            );
        }
        assert_eq!(
            serde_json::from_slice::<MettImuCounter>(br#"{"imu":[[1],[2]]}"#)
                .unwrap()
                .0,
            2
        );
        let p_bad_mett = dir.join("bad_mett.mp4");
        fs::write(
            &p_bad_mett,
            build_synthetic_fmp4(&SyntheticFmp4Opts {
                mett_payload: b"null".to_vec(),
                ..SyntheticFmp4Opts::default()
            }),
        )
        .unwrap();
        assert!(scan_and_repair_partial_fmp4(&p_bad_mett).unwrap().is_none());

        // 6. v0 duration overflow (`total_duration_ticks > u32::MAX`) fails closed BEFORE mutating
        //    disk, whereas v1 64-bit `moov` duration fields succeed with exact u64 value.
        let p_v0_overflow = dir.join("v0_overflow.mp4");
        let v0_bytes = build_synthetic_fmp4(&SyntheticFmp4Opts {
            v1_durations: false,
            fragments: 2,
            ticks_per_frag: u32::MAX - 10,
            ..SyntheticFmp4Opts::default()
        });
        fs::write(&p_v0_overflow, &v0_bytes).unwrap();
        let err = scan_and_repair_partial_fmp4(&p_v0_overflow).unwrap_err();
        assert_eq!(err.code(), "recovery_fmp4_duration_overflow");
        assert_eq!(fs::read(&p_v0_overflow).unwrap(), v0_bytes);

        let p_v1_large = dir.join("v1_large.mp4");
        let v1_bytes = build_synthetic_fmp4(&SyntheticFmp4Opts {
            v1_durations: true,
            fragments: 2,
            ticks_per_frag: u32::MAX - 10,
            ..SyntheticFmp4Opts::default()
        });
        fs::write(&p_v1_large, &v1_bytes).unwrap();
        let v1_scan = scan_and_repair_partial_fmp4(&p_v1_large).unwrap().unwrap();
        assert_eq!(v1_scan.total_duration_ticks, 2 * u64::from(u32::MAX - 10));

        // 7. `stsd` entry extending past `sde` into a sibling box must be rejected by `parse_moov_layout`.
        let mut overrun_moov = build_synthetic_fmp4(&SyntheticFmp4Opts {
            fragments: 1,
            ..SyntheticFmp4Opts::default()
        });
        let ftyp_len = u32::from_be_bytes(overrun_moov[0..4].try_into().unwrap()) as usize;
        let moov_len =
            u32::from_be_bytes(overrun_moov[ftyp_len..ftyp_len + 4].try_into().unwrap()) as usize;
        let moov_slice = &mut overrun_moov[ftyp_len + 8..ftyp_len + moov_len];
        let stsd_pos = moov_slice
            .windows(4)
            .position(|w| w == b"stsd")
            .expect("stsd tag");
        // Sample entry box header starts at `stsd_pos + 4 (tag) + 8 (ver/flags + entry_count)`.
        let entry_hdr_off = stsd_pos + 12;
        let orig_entry_sz = u32::from_be_bytes(
            moov_slice[entry_hdr_off..entry_hdr_off + 4]
                .try_into()
                .unwrap(),
        );
        // Inflate entry size by +16 bytes so it overruns `sde` while still inside `moov_bytes`.
        moov_slice[entry_hdr_off..entry_hdr_off + 4]
            .copy_from_slice(&(orig_entry_sz + 16).to_be_bytes());
        assert!(parse_moov_layout(moov_slice, (ftyp_len + 8) as u64).is_none());

        // 8. Fragment-level checks: duplicate `mfhd` sequence, misaligned `tfdt.base_dts`, and
        //    mismatched `t_meta.sample_count` stop recovery cleanly before the corrupt fragment.
        let mut dup_mfhd = build_synthetic_fmp4(&SyntheticFmp4Opts {
            fragments: 2,
            ..SyntheticFmp4Opts::default()
        });
        // Find second `mfhd` and reset its sequence_number from 2 back to 1.
        let second_mfhd = dup_mfhd
            .windows(4)
            .enumerate()
            .filter_map(|(i, w)| (w == b"mfhd").then_some(i))
            .nth(1)
            .unwrap();
        dup_mfhd[second_mfhd + 8..second_mfhd + 12].copy_from_slice(&1_u32.to_be_bytes());
        let p_dup_mfhd = dir.join("dup_mfhd.mp4");
        fs::write(&p_dup_mfhd, &dup_mfhd).unwrap();
        let s_dup_mfhd = scan_and_repair_partial_fmp4(&p_dup_mfhd).unwrap().unwrap();
        assert_eq!(s_dup_mfhd.fragment_count, 1);

        let mut bad_dts = build_synthetic_fmp4(&SyntheticFmp4Opts {
            fragments: 2,
            ..SyntheticFmp4Opts::default()
        });
        // Corrupt the first `tfdt` of fragment 2 so its base_dts jumps instead of matching 1600.
        let frag2_tfdt = bad_dts
            .windows(4)
            .enumerate()
            .filter_map(|(i, w)| (w == b"tfdt").then_some(i))
            .nth(4)
            .unwrap();
        bad_dts[frag2_tfdt + 8..frag2_tfdt + 16].copy_from_slice(&9999_u64.to_be_bytes());
        let p_bad_dts = dir.join("bad_dts.mp4");
        fs::write(&p_bad_dts, &bad_dts).unwrap();
        let s_bad_dts = scan_and_repair_partial_fmp4(&p_bad_dts).unwrap().unwrap();
        assert_eq!(s_bad_dts.fragment_count, 1);

        // Mismatched `t_meta.sample_count` (2 meta samples of 800 ticks vs 1 video frame of 1600 ticks).
        let mut mismatch_meta = build_synthetic_fmp4(&SyntheticFmp4Opts {
            with_audio: false,
            fragments: 1,
            ..SyntheticFmp4Opts::default()
        });
        // Rewrite fragment 1's moof+mdat cleanly with 2 meta samples in track 3.
        let header_end = {
            let f_len = u32::from_be_bytes(mismatch_meta[0..4].try_into().unwrap()) as usize;
            let m_len =
                u32::from_be_bytes(mismatch_meta[f_len..f_len + 4].try_into().unwrap()) as usize;
            f_len + m_len
        };
        mismatch_meta.truncate(header_end);
        let moof_off = mismatch_meta.len();
        let v_payload = vec![0xAA_u8; 16];
        let m_sample = br#"{"seq":0,"imu":[]}"#;
        let mut trun_off_pos = Vec::new();
        test_push_box(&mut mismatch_meta, b"moof", |mf| {
            test_push_box(mf, b"mfhd", |fh| {
                fh.extend_from_slice(&0_u32.to_be_bytes());
                fh.extend_from_slice(&1_u32.to_be_bytes());
            });
            for tid in 1_u32..=3 {
                test_push_box(mf, b"traf", |tf| {
                    test_push_box(tf, b"tfhd", |th| {
                        th.extend_from_slice(&0x0002_0000_u32.to_be_bytes());
                        th.extend_from_slice(&tid.to_be_bytes());
                    });
                    test_push_box(tf, b"tfdt", |td| {
                        td.extend_from_slice(&0x0100_0000_u32.to_be_bytes());
                        td.extend_from_slice(&0_u64.to_be_bytes());
                    });
                    test_push_box(tf, b"trun", |rn| {
                        rn.extend_from_slice(&0x0000_0701_u32.to_be_bytes());
                        if tid == 3 {
                            rn.extend_from_slice(&2_u32.to_be_bytes());
                            trun_off_pos.push(rn.len());
                            rn.extend_from_slice(&0_i32.to_be_bytes());
                            for _ in 0..2 {
                                rn.extend_from_slice(&800_u32.to_be_bytes());
                                rn.extend_from_slice(&(m_sample.len() as u32).to_be_bytes());
                                rn.extend_from_slice(&0_u32.to_be_bytes());
                            }
                        } else {
                            rn.extend_from_slice(&1_u32.to_be_bytes());
                            trun_off_pos.push(rn.len());
                            rn.extend_from_slice(&0_i32.to_be_bytes());
                            rn.extend_from_slice(&1600_u32.to_be_bytes());
                            rn.extend_from_slice(&(v_payload.len() as u32).to_be_bytes());
                            rn.extend_from_slice(&0_u32.to_be_bytes());
                        }
                    });
                });
            }
        });
        let mdat_payload_off = mismatch_meta.len() + 8;
        let sizes = [v_payload.len(), v_payload.len(), m_sample.len() * 2];
        let mut cur_rel = (mdat_payload_off - moof_off) as i32;
        for (idx, pos) in trun_off_pos.into_iter().enumerate() {
            mismatch_meta[pos..pos + 4].copy_from_slice(&cur_rel.to_be_bytes());
            cur_rel += sizes[idx] as i32;
        }
        test_push_box(&mut mismatch_meta, b"mdat", |md| {
            md.extend_from_slice(&v_payload);
            md.extend_from_slice(&v_payload);
            md.extend_from_slice(m_sample);
            md.extend_from_slice(m_sample);
        });
        let p_mismatch = dir.join("mismatch_meta.mp4");
        fs::write(&p_mismatch, &mismatch_meta).unwrap();
        assert!(scan_and_repair_partial_fmp4(&p_mismatch).unwrap().is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sto_06_sanitize_ndjson_uses_unique_excl_temp_and_does_not_clobber_predictable_tmp() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "miro-ego-rec-sto06-ndjson-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        fs::create_dir_all(&dir).unwrap();

        let outside = dir.join("outside.txt");
        fs::write(&outside, b"untouched").unwrap();
        // Pre-plant the old predictable `{fname}.tmp` as a symlink to `outside.txt`.
        symlink(&outside, dir.join("frames.ndjson.tmp")).unwrap();

        let ndjson = dir.join("frames.ndjson");
        fs::write(
            &ndjson,
            b"{\"frame_index\":0}\n{\"frame_index\":99}\n{\"frame_index\":1}\n",
        )
        .unwrap();
        // Trigger compaction by filtering out the middle line (frame_index == 99).
        let kept = sanitize_ndjson_with_filter(&ndjson, |_, v| {
            v.get("frame_index").and_then(Value::as_u64) != Some(99)
        })
        .unwrap();
        assert_eq!(kept, 2);
        assert_eq!(
            fs::read_to_string(&outside).unwrap(),
            "untouched",
            "compaction must use unique O_EXCL temp file, never predictable frames.ndjson.tmp"
        );
        assert_eq!(
            fs::read_to_string(&ndjson).unwrap(),
            "{\"frame_index\":0}\n{\"frame_index\":1}\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
