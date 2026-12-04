//! Targeted regression tests for storage & core security, correctness, and performance
//! audit findings `STO-01` through `STO-15`.

use miro_ego_core::artifact_verify::validate_relative_artifact_path;
use miro_ego_core::ids::{new_uuid_v4, new_uuid_v7};
use miro_ego_core::locks::{LockMode, acquire_flock};
use miro_ego_core::paths::{DataVolumePaths, RECORDING_VOLUME_LABEL};
use miro_ego_storage::artifact_io::{
    open_manifest, open_verified_artifact, validate_artifact_relative_path,
};
use miro_ego_storage::audit::{ApiAuditEvent, AuditConfig, AuditLogger, AuditWriteTarget};
use miro_ego_storage::catalog::{BinarySessionCatalog, GatewayValidatorInfo, GatewayVerification};
use miro_ego_storage::coordinator::{
    ActiveCaptureHandle, BackendStartRequest, CAPTURE_TIMER_SET_SCHEMA, CameraFocusSetRequest,
    CameraFocusStatus, CaptureBackend, CaptureCoordinator, CapturePhase, CaptureProgressSnapshot,
    CaptureStartRequest, CaptureStopRequest, CaptureTimerSetRequest, CapturedArtifact,
    CapturedAudioOutcome, CapturedSessionArtifacts, CapturedVideoSegment, CoordinatorConfig,
    DeleteSessionTarget, DeleteSessionsRequest, RuntimeObservation, SESSION_DELETE_REQUEST_SCHEMA,
    StopReason,
};
use miro_ego_storage::logs::LogStore;
use miro_ego_storage::recovery::{StagingRecoveryManager, sweep_interrupted_deletions};
use miro_ego_storage::util::sha256_hex;
use miro_ego_storage::volume::{
    ExfatVolumeManager, FsCapacity, PhysicalVolumeIdentity, ReleasedMountObservation, VolumePolicy,
    VolumeProbe,
};
use miro_ego_storage::{SessionCatalog, StorageResult, VolumeManager};
use serde_json::json;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TestEnv {
    root: PathBuf,
    run_dir: PathBuf,
    chmod_restore: Mutex<Vec<PathBuf>>,
}

impl TestEnv {
    fn new(tag: &str) -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "miro-ego-sto-{tag}-{}-{unique}",
            std::process::id()
        ));
        let root = base.join("data");
        let run_dir = base.join("run");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        Self {
            root,
            run_dir,
            chmod_restore: Mutex::new(Vec::new()),
        }
    }

    fn paths(&self) -> DataVolumePaths {
        DataVolumePaths::new(&self.root)
    }

    fn restore_dir_mode_on_drop(&self, dir: PathBuf) {
        self.chmod_restore.lock().unwrap().push(dir);
    }
}

impl Drop for TestEnv {
    fn drop(&mut self) {
        if let Ok(dirs) = self.chmod_restore.lock() {
            for d in dirs.iter().rev() {
                let _ = fs::set_permissions(d, fs::Permissions::from_mode(0o755));
            }
        }
        if let Some(parent) = self.root.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }
}

#[derive(Clone)]
struct StoProbe {
    cap: Arc<Mutex<FsCapacity>>,
    phys: Arc<Mutex<PhysicalVolumeIdentity>>,
    released_obs: Arc<Mutex<Option<ReleasedMountObservation>>>,
    volume_probes: Arc<AtomicUsize>,
}

impl StoProbe {
    fn new(dir: &Path) -> Self {
        let dev = fs::metadata(dir).unwrap().dev();
        Self {
            cap: Arc::new(Mutex::new(FsCapacity {
                total_bytes: 64 * 1024 * 1024 * 1024,
                available_bytes: 32 * 1024 * 1024 * 1024,
                available_inodes: 100_000,
                read_only: false,
                writable: true,
                is_exfat: true,
                device_id: dev,
                mount_identity: format!("mount:42:{dev}"),
                mounted: true,
            })),
            phys: Arc::new(Mutex::new(PhysicalVolumeIdentity {
                label: Some(RECORDING_VOLUME_LABEL.to_owned()),
                uuid: None,
                partuuid: None,
            })),
            released_obs: Arc::new(Mutex::new(None)),
            volume_probes: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn set_cap(&self, f: impl FnOnce(&mut FsCapacity)) {
        f(&mut self.cap.lock().unwrap());
    }

    fn set_phys(&self, f: impl FnOnce(&mut PhysicalVolumeIdentity)) {
        f(&mut self.phys.lock().unwrap());
    }

    fn set_released_obs(&self, obs: Option<ReleasedMountObservation>) {
        *self.released_obs.lock().unwrap() = obs;
    }
}

impl VolumeProbe for StoProbe {
    fn probe_volume(&self, _mountpoint: &Path) -> io::Result<FsCapacity> {
        self.volume_probes.fetch_add(1, Ordering::AcqRel);
        Ok(self.cap.lock().unwrap().clone())
    }

    fn probe_system(&self, _state_root: &Path) -> io::Result<(u64, u64)> {
        Ok((8 * 1024 * 1024 * 1024, 100_000))
    }

    fn probe_physical_identity(
        &self,
        _mountpoint: &Path,
        _device_id: u64,
    ) -> PhysicalVolumeIdentity {
        self.phys.lock().unwrap().clone()
    }

    fn observe_released_mount(&self, _mountpoint: &Path) -> ReleasedMountObservation {
        self.released_obs
            .lock()
            .unwrap()
            .clone()
            .unwrap_or(ReleasedMountObservation::Unsupported)
    }
}

fn push_box<F: FnOnce(&mut Vec<u8>)>(out: &mut Vec<u8>, tag: &[u8; 4], body: F) {
    let start = out.len();
    out.extend_from_slice(&0_u32.to_be_bytes());
    out.extend_from_slice(tag);
    body(out);
    let len = (out.len() - start) as u32;
    out[start..start + 4].copy_from_slice(&len.to_be_bytes());
}

fn build_minimal_fmp4_init(out: &mut Vec<u8>, with_audio: bool) {
    let timescale: u32 = 48_000;
    let num_tracks: u32 = if with_audio { 4 } else { 3 };
    push_box(out, b"ftyp", |b| {
        b.extend_from_slice(b"isom");
        b.extend_from_slice(&0x200_u32.to_be_bytes());
        b.extend_from_slice(b"isomiso6");
    });
    push_box(out, b"moov", |b| {
        push_box(b, b"mvhd", |m| {
            m.extend_from_slice(&[0_u8; 12]);
            m.extend_from_slice(&timescale.to_be_bytes());
            m.extend_from_slice(&0_u32.to_be_bytes());
            m.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
            m.extend_from_slice(&0x0100_u16.to_be_bytes());
            m.extend_from_slice(&[0_u8; 82]);
        });
        push_box(b, b"mvex", |mv| {
            push_box(mv, b"mehd", |me| {
                me.extend_from_slice(&0_u32.to_be_bytes());
                me.extend_from_slice(&0_u32.to_be_bytes());
            });
        });
        for tid in 1_u32..=num_tracks {
            let is_video = tid <= 2;
            let is_audio = with_audio && tid == 3;
            push_box(b, b"trak", |tr| {
                push_box(tr, b"tkhd", |tk| {
                    tk.extend_from_slice(&0x0000_0003_u32.to_be_bytes());
                    tk.extend_from_slice(&[0_u8; 8]);
                    tk.extend_from_slice(&tid.to_be_bytes());
                    tk.extend_from_slice(&0_u32.to_be_bytes());
                    tk.extend_from_slice(&0_u32.to_be_bytes());
                    tk.extend_from_slice(&[0_u8; 60]);
                });
                push_box(tr, b"mdia", |md| {
                    push_box(md, b"mdhd", |mh| {
                        mh.extend_from_slice(&[0_u8; 12]);
                        mh.extend_from_slice(&timescale.to_be_bytes());
                        mh.extend_from_slice(&0_u64.to_be_bytes());
                    });
                    push_box(md, b"hdlr", |hd| {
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
                    push_box(md, b"minf", |mi| {
                        push_box(mi, b"stbl", |sb| {
                            push_box(sb, b"stsd", |sd| {
                                sd.extend_from_slice(&0_u32.to_be_bytes());
                                sd.extend_from_slice(&1_u32.to_be_bytes());
                                if is_video {
                                    push_box(sd, b"hvc1", |ve| {
                                        ve.extend_from_slice(&[0_u8; 78]);
                                    });
                                } else if is_audio {
                                    push_box(sd, b"fLaC", |ae| {
                                        ae.extend_from_slice(&[0_u8; 16]);
                                        ae.extend_from_slice(&2_u16.to_be_bytes());
                                        ae.extend_from_slice(&16_u16.to_be_bytes());
                                        ae.extend_from_slice(&0_u32.to_be_bytes());
                                        ae.extend_from_slice(&(timescale << 16).to_be_bytes());
                                    });
                                } else {
                                    push_box(sd, b"mett", |mt| {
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
}

fn build_multi_sample_fmp4(
    fragments: usize,
    samples_per_frag: usize,
    imu_per_sample: usize,
) -> Vec<u8> {
    let ticks_per_frame: u32 = 1600;
    let mut out = Vec::new();
    build_minimal_fmp4_init(&mut out, false);

    let mut frame_seq: usize = 0;
    for frag in 0..fragments {
        let moof_off = out.len();
        let mut track_samples: Vec<Vec<Vec<u8>>> = vec![Vec::new(), Vec::new(), Vec::new()];
        for _ in 0..samples_per_frag {
            track_samples[0].push(vec![0x11; 16]);
            track_samples[1].push(vec![0x22; 16]);
            let imu_entries: Vec<String> = (0..imu_per_sample)
                .map(|i| format!("[{},1,2,3,4,5,6]", 1000 + i))
                .collect();
            let meta = format!(
                "{{\"seq\":{frame_seq},\"vseq\":{},\"mono_ns\":1000,\"raw_ns\":1000,\"hw_s\":0,\"dur\":{ticks_per_frame},\"flags\":16,\"imu\":[{}]}}",
                frame_seq + 1,
                imu_entries.join(",")
            )
            .into_bytes();
            track_samples[2].push(meta);
            frame_seq += 1;
        }

        let mut trun_off_pos = Vec::new();
        push_box(&mut out, b"moof", |mf| {
            push_box(mf, b"mfhd", |fh| {
                fh.extend_from_slice(&0_u32.to_be_bytes());
                fh.extend_from_slice(&((frag + 1) as u32).to_be_bytes());
            });
            for (tidx, samples) in track_samples.iter().enumerate() {
                let tid = (tidx + 1) as u32;
                push_box(mf, b"traf", |tf| {
                    push_box(tf, b"tfhd", |th| {
                        th.extend_from_slice(&0x0002_0000_u32.to_be_bytes());
                        th.extend_from_slice(&tid.to_be_bytes());
                    });
                    push_box(tf, b"tfdt", |td| {
                        td.extend_from_slice(&0x0100_0000_u32.to_be_bytes());
                        td.extend_from_slice(
                            &((frag * samples_per_frag) as u64 * u64::from(ticks_per_frame))
                                .to_be_bytes(),
                        );
                    });
                    push_box(tf, b"trun", |rn| {
                        rn.extend_from_slice(&0x0000_0701_u32.to_be_bytes());
                        rn.extend_from_slice(&(samples.len() as u32).to_be_bytes());
                        trun_off_pos.push(rn.len());
                        rn.extend_from_slice(&0_i32.to_be_bytes());
                        for s in samples {
                            rn.extend_from_slice(&ticks_per_frame.to_be_bytes());
                            rn.extend_from_slice(&(s.len() as u32).to_be_bytes());
                            rn.extend_from_slice(&0_u32.to_be_bytes());
                        }
                    });
                });
            }
        });

        let mdat_payload_off = out.len() + 8;
        let mut cur_rel = (mdat_payload_off - moof_off) as i32;
        for (tidx, pos) in trun_off_pos.into_iter().enumerate() {
            out[pos..pos + 4].copy_from_slice(&cur_rel.to_be_bytes());
            let track_bytes: usize = track_samples[tidx].iter().map(Vec::len).sum();
            cur_rel += track_bytes as i32;
        }
        push_box(&mut out, b"mdat", |md| {
            for samples in &track_samples {
                for s in samples {
                    md.extend_from_slice(s);
                }
            }
        });
    }
    out
}

fn synthetic_valid_mp4(tag: &[u8]) -> Vec<u8> {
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
}

fn write_valid_v1_session(
    recordings_dir: &Path,
    rel_dir: &str,
    session_id: &str,
    started_at: &str,
    continuation_of: Option<&str>,
) -> String {
    let session_dir = recordings_dir.join(rel_dir);
    fs::create_dir_all(session_dir.join("video")).unwrap();
    let left_bytes = synthetic_valid_mp4(b"left");
    let right_bytes = synthetic_valid_mp4(b"right");
    let frames_bytes = b"{\"frame\":0}\n";
    let imu_bytes = b"{\"seq\":0}\n";
    fs::write(session_dir.join("video/left_00000.mp4"), &left_bytes).unwrap();
    fs::write(session_dir.join("video/right_00000.mp4"), &right_bytes).unwrap();
    fs::write(session_dir.join("frames.ndjson"), frames_bytes).unwrap();
    fs::write(session_dir.join("imu.ndjson"), imu_bytes).unwrap();

    let left_sha = sha256_hex(&left_bytes);
    let right_sha = sha256_hex(&right_bytes);
    let frames_sha = sha256_hex(frames_bytes);
    let imu_sha = sha256_hex(imu_bytes);

    let manifest = json!({
        "schema": "miro-ego.device-session.v1",
        "manifest_id": new_uuid_v7(),
        "sealed": true,
        "sealed_at": started_at,
        "session_id": session_id,
        "volume_id": new_uuid_v4(),
        "capture_mode": "production",
        "display_name": "STO Regression Session",
        "device": {
            "device_id": new_uuid_v4(),
            "device_label": "Miro-Ego-ABCD1234",
            "hardware_fingerprint": format!("sha256:{}", "a".repeat(64)),
            "platform": "rdk-x5",
            "software_version": "0.3.0",
            "commit": "b".repeat(40)
        },
        "time": {
            "started_at": started_at,
            "ended_at": started_at,
            "timezone": "Etc/UTC",
            "duration_seconds": 1.0,
            "duration_clock": "host_monotonic"
        },
        "take": {
            "take_id": new_uuid_v7(),
            "sequence": if continuation_of.is_some() { 2 } else { 1 },
            "continuation_of": continuation_of
        },
        "camera": {
            "width": 3840,
            "height": 1080,
            "eye_width": 1920,
            "sensor_fps": 60.0,
            "frame_decimation": 2,
            "effective_fps": 30.0,
            "coordinate_frame": "opencv_optical"
        },
        "video": {
            "layout": "split-eyes",
            "codec": "hevc",
            "container": "mp4",
            "segments": [{
                "index": 0,
                "start_frame": 0,
                "end_frame": 1,
                "start_time_seconds": 0.0,
                "end_time_seconds": 1.0,
                "artifacts": {
                    "left": {
                        "artifact_id": left_sha,
                        "role": "video.left",
                        "path": "video/left_00000.mp4",
                        "media_type": "video/mp4",
                        "bytes": left_bytes.len(),
                        "sha256": left_sha
                    },
                    "right": {
                        "artifact_id": right_sha,
                        "role": "video.right",
                        "path": "video/right_00000.mp4",
                        "media_type": "video/mp4",
                        "bytes": right_bytes.len(),
                        "sha256": right_sha
                    }
                }
            }],
            "encoding": {
                "schema": "miro-ego.recording-encoding.v1",
                "codec": "hevc",
                "rate_control": "cbr",
                "profile": "main",
                "pixel_format": "yuv420p",
                "bit_depth": 8,
                "b_frames": 0,
                "bitrate_kbps": 12288,
                "min_qp": 18,
                "max_qp": 32,
                "intra_qp": 20,
                "initial_qp": 22,
                "gop_frames": 30,
                "vbv_ms": 3000
            }
        },
        "frames": {
            "artifact": {
                "artifact_id": frames_sha,
                "role": "frames.index",
                "path": "frames.ndjson",
                "media_type": "application/x-ndjson",
                "bytes": frames_bytes.len(),
                "sha256": frames_sha
            },
            "count": 1
        },
        "imu": {
            "artifact": {
                "artifact_id": imu_sha,
                "role": "imu.samples",
                "path": "imu.ndjson",
                "media_type": "application/x-ndjson",
                "bytes": imu_bytes.len(),
                "sha256": imu_sha
            },
            "sample_count": 1,
            "units": "raw_int16",
            "coordinate_frame": "raw_device_axes"
        },
        "audio": {
            "state": "not_recorded",
            "requested_mode": "disabled",
            "resolved_mode": "disabled",
            "reason": "user_disabled"
        },
        "logs": [],
        "integrity": {
            "verified_at": started_at,
            "dropped_frames": 0,
            "drop_events": [],
            "fatal_errors": []
        }
    });
    let raw = serde_json::to_vec_pretty(&manifest).unwrap();
    fs::write(session_dir.join("manifest.json"), &raw).unwrap();
    sha256_hex(&raw)
}

fn default_recovery_mgr(env: &TestEnv, cat: Arc<BinarySessionCatalog>) -> StagingRecoveryManager {
    let cfg = CoordinatorConfig {
        device_id: new_uuid_v4(),
        device_label: "Miro-Ego-ABCD0001".to_owned(),
        hardware_fingerprint: format!("sha256:{}", "b".repeat(64)),
        run_dir: Some(env.run_dir.clone()),
        ..CoordinatorConfig::default()
    };
    StagingRecoveryManager::new(env.paths(), cfg.recovery_defaults(), Some(cat))
}

fn make_coord_with_backend(
    env: &TestEnv,
    probe: StoProbe,
    backend: Arc<dyn CaptureBackend>,
) -> (
    Arc<ExfatVolumeManager>,
    Arc<BinarySessionCatalog>,
    Arc<CaptureCoordinator>,
) {
    let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
    policy.system_state_root = Some(env.root.clone());
    let vol = Arc::new(ExfatVolumeManager::with_probe(
        env.paths(),
        policy,
        Arc::new(probe),
    ));
    let _ = vol.ensure_layout().unwrap();
    let cat = Arc::new(BinarySessionCatalog::open(env.paths()).unwrap());
    let cfg = CoordinatorConfig {
        device_id: new_uuid_v4(),
        device_label: "Miro-Ego-ABCD0002".to_owned(),
        hardware_fingerprint: format!("sha256:{}", "c".repeat(64)),
        run_dir: Some(env.run_dir.clone()),
        ..CoordinatorConfig::default()
    };
    let coord = Arc::new(CaptureCoordinator::new(
        cfg,
        Arc::clone(&vol),
        Arc::clone(&cat),
        backend,
    ));
    (vol, cat, coord)
}

struct SimpleHandle {
    staging_dir: PathBuf,
    override_left_path: Option<String>,
    panic_on_finish: bool,
    create_symlink_escape: bool,
}

impl ActiveCaptureHandle for SimpleHandle {
    fn progress(&self) -> CaptureProgressSnapshot {
        CaptureProgressSnapshot {
            elapsed_seconds: 1.0,
            captured_frames: 1,
            bytes_written: 64,
        }
    }

    fn finish(self: Box<Self>, _reason: StopReason) -> StorageResult<CapturedSessionArtifacts> {
        if self.panic_on_finish {
            panic!("STO-09 simulated backend panic in finish()");
        }
        fs::create_dir_all(self.staging_dir.join("video")).unwrap();
        let left_bytes = synthetic_valid_mp4(b"left");
        let right_bytes = synthetic_valid_mp4(b"right");
        let left_path = if self.create_symlink_escape {
            let outside = self
                .staging_dir
                .parent()
                .unwrap()
                .join("outside-target.mp4");
            fs::write(&outside, &left_bytes).unwrap();
            symlink(&outside, self.staging_dir.join("video/left_00000.mp4")).unwrap();
            "video/left_00000.mp4".to_owned()
        } else if let Some(p) = self.override_left_path {
            p
        } else {
            fs::write(self.staging_dir.join("video/left_00000.mp4"), &left_bytes).unwrap();
            "video/left_00000.mp4".to_owned()
        };
        fs::write(self.staging_dir.join("video/right_00000.mp4"), &right_bytes).unwrap();
        let frames_bytes = b"{\"frame\":0}\n";
        let imu_bytes = b"{\"seq\":0}\n";
        fs::write(self.staging_dir.join("frames.ndjson"), frames_bytes).unwrap();
        fs::write(self.staging_dir.join("imu.ndjson"), imu_bytes).unwrap();
        Ok(CapturedSessionArtifacts {
            duration_seconds: 1.0,
            effective_fps: 30.0,
            frames_count: 1,
            imu_sample_count: 1,
            dropped_frames: 0,
            drop_events: Vec::new(),
            segments: vec![CapturedVideoSegment {
                index: 0,
                start_frame: 0,
                end_frame: 1,
                start_time_seconds: 0.0,
                end_time_seconds: 1.0,
                left_path,
                left_bytes: left_bytes.len() as u64,
                left_sha256: None,
                right_path: "video/right_00000.mp4".to_owned(),
                right_bytes: right_bytes.len() as u64,
                right_sha256: None,
            }],
            frames_artifact: CapturedArtifact {
                path: "frames.ndjson".to_owned(),
                media_type: "application/x-ndjson".to_owned(),
                role: "frames.index".to_owned(),
                sha256: None,
                bytes: frames_bytes.len() as u64,
            },
            imu_artifact: CapturedArtifact {
                path: "imu.ndjson".to_owned(),
                media_type: "application/x-ndjson".to_owned(),
                role: "imu.samples".to_owned(),
                sha256: None,
                bytes: imu_bytes.len() as u64,
            },
            audio: CapturedAudioOutcome::NotRecorded {
                requested_mode: "disabled".to_owned(),
                reason: "user_disabled".to_owned(),
            },
            logs: Vec::new(),
            synced_fmp4: None,
        })
    }

    fn abort(self: Box<Self>) {}
}

struct ConfigurableBackend {
    override_left_path: Mutex<Option<String>>,
    panic_on_finish: AtomicBool,
    create_symlink_escape: AtomicBool,
    runtime_obs_barriers: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
}

impl ConfigurableBackend {
    fn new() -> Self {
        Self {
            override_left_path: Mutex::new(None),
            panic_on_finish: AtomicBool::new(false),
            create_symlink_escape: AtomicBool::new(false),
            runtime_obs_barriers: Mutex::new(None),
        }
    }
}

impl CaptureBackend for ConfigurableBackend {
    fn is_camera_connected(&self) -> bool {
        true
    }

    fn begin_capture(
        &self,
        req: &BackendStartRequest,
    ) -> StorageResult<Box<dyn ActiveCaptureHandle>> {
        Ok(Box::new(SimpleHandle {
            staging_dir: req.staging_dir.clone(),
            override_left_path: self.override_left_path.lock().unwrap().clone(),
            panic_on_finish: self.panic_on_finish.load(Ordering::Acquire),
            create_symlink_escape: self.create_symlink_escape.load(Ordering::Acquire),
        }))
    }

    fn camera_focus(&self) -> StorageResult<Option<CameraFocusStatus>> {
        Ok(None)
    }

    fn set_camera_focus(&self, _req: &CameraFocusSetRequest) -> StorageResult<CameraFocusStatus> {
        unreachable!("focus not used in audit_sto_regressions")
    }

    fn runtime_observation(&self) -> RuntimeObservation {
        let maybe_barriers = self.runtime_obs_barriers.lock().unwrap().take();
        if let Some((entered, release)) = maybe_barriers {
            entered.wait();
            release.wait();
        }
        RuntimeObservation::default_with_camera(true, None)
    }
}

// ============================================================================
// STO-01: Bounded `trun` sample_count & buffer validation (no OOM DoS)
// ============================================================================

#[test]
fn sto_01_crafted_trun_sample_count_overflow_is_quarantined_without_oom() {
    let env = TestEnv::new("sto01");
    let _ = env.paths().ensure_layout().unwrap();
    let cat = Arc::new(BinarySessionCatalog::open(env.paths()).unwrap());
    let rec = default_recovery_mgr(&env, cat);

    // Payload 1: ~200B crafted `session.mp4` with `trun` flags=0, sample_count=0xFFFF_FFFF.
    // Payload 2: `trun` flags=0x0400, sample_count=65_536 but truncated buffer (0 sample bytes).
    // Payload 3: `trun` flags=0x0000, sample_count=70_000 (> MAX_FMP4_TRUN_SAMPLES).
    let crafted_cases: &[(u32, u32)] = &[
        (0x0000_0000, 0xFFFF_FFFF),
        (0x0000_0400, 65_536),
        (0x0000_0000, 70_000),
    ];

    for (flags, sample_count) in crafted_cases {
        let sid = new_uuid_v7();
        let partial = env.paths().staging_dir().join(format!("{sid}.partial"));
        fs::create_dir_all(&partial).unwrap();
        let mut mp4 = Vec::new();
        // Compact ~200B crafted fMP4: ftyp + minimal moov + moof(mfhd + traf(tfhd + trun)) + mdat
        push_box(&mut mp4, b"ftyp", |b| {
            b.extend_from_slice(b"isom\0\0\x02\0isomiso6");
        });
        push_box(&mut mp4, b"moov", |b| {
            push_box(b, b"trak", |tr| {
                push_box(tr, b"tkhd", |tk| {
                    tk.extend_from_slice(&[0_u8; 12]);
                    tk.extend_from_slice(&1_u32.to_be_bytes());
                });
                push_box(tr, b"mdia", |md| {
                    push_box(md, b"hdlr", |hd| {
                        hd.extend_from_slice(&[0_u8; 8]);
                        hd.extend_from_slice(b"vide");
                        hd.extend_from_slice(&[0_u8; 4]);
                    });
                });
            });
        });
        push_box(&mut mp4, b"moof", |mf| {
            push_box(mf, b"mfhd", |fh| {
                fh.extend_from_slice(&0_u32.to_be_bytes());
                fh.extend_from_slice(&1_u32.to_be_bytes());
            });
            push_box(mf, b"traf", |tf| {
                push_box(tf, b"tfhd", |th| {
                    th.extend_from_slice(&0x0002_0000_u32.to_be_bytes());
                    th.extend_from_slice(&1_u32.to_be_bytes());
                });
                push_box(tf, b"trun", |rn| {
                    rn.extend_from_slice(&flags.to_be_bytes());
                    rn.extend_from_slice(&sample_count.to_be_bytes());
                });
            });
        });
        push_box(&mut mp4, b"mdat", |md| md.extend_from_slice(b"12345678"));
        assert!(
            mp4.len() <= 256,
            "crafted payload should stay compact (~200B), got {}B",
            mp4.len()
        );
        fs::write(partial.join("session.mp4"), &mp4).unwrap();
    }

    let t0 = Instant::now();
    let detailed = rec.recover_staging_detailed().unwrap();
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "STO-01 recovery must not spin or allocate gigabytes (elapsed {:?})",
        t0.elapsed()
    );
    assert_eq!(detailed.summary.scanned, 3);
    assert_eq!(detailed.summary.recovered, 0);
    assert_eq!(detailed.summary.quarantined, 3);
}

// ============================================================================
// STO-02: Case-insensitive control/tmp checks, dedup, sealed, schema, media_type
// ============================================================================

#[test]
fn sto_02_artifact_io_enforces_case_insensitive_blocklist_sealed_schema_and_media_type() {
    let env = TestEnv::new("sto02");
    let _ = env.paths().ensure_layout().unwrap();

    for forbidden in [
        "MANIFEST.JSON",
        "Recording.Json",
        "CAPTURE.JSON",
        "SEGMENTS.JSON",
        "CHECKPOINT.JSON",
        "AUDIO/CHECKPOINT.JSON",
        "audio/CHECKPOINT.NDJSON",
        "Audio/Capture-Clock.JSON",
        "video/seg.TMP",
    ] {
        assert!(
            validate_relative_artifact_path(forbidden).is_err(),
            "core validator must reject {forbidden}"
        );
        assert!(
            validate_artifact_relative_path(forbidden).is_err(),
            "storage validator must reject {forbidden}"
        );
    }

    let rec_dir = env.paths().recordings_dir();
    let sid = new_uuid_v7();
    let rel = "2026-12-03/12-00-00";
    let _ = write_valid_v1_session(&rec_dir, rel, &sid, "2026-12-03T12:00:00Z", None);
    let man_path = rec_dir.join(rel).join("manifest.json");
    let valid_val: serde_json::Value =
        serde_json::from_slice(&fs::read(&man_path).unwrap()).unwrap();

    // 1. Unsealed manifest (`sealed: false`) rejected.
    let mut unsealed = valid_val.clone();
    unsealed["sealed"] = json!(false);
    fs::write(&man_path, serde_json::to_vec(&unsealed).unwrap()).unwrap();
    let unsealed_err = open_manifest(&rec_dir, rel, Some(&sid)).unwrap_err();
    assert_eq!(unsealed_err.code(), "manifest_invalid");
    assert!(unsealed_err.to_string().contains("not sealed"));

    // 2. Unknown schema rejected.
    let mut bad_schema = valid_val.clone();
    bad_schema["schema"] = json!("miro-ego.device-session.v99");
    fs::write(&man_path, serde_json::to_vec(&bad_schema).unwrap()).unwrap();
    let schema_err = open_manifest(&rec_dir, rel, Some(&sid)).unwrap_err();
    assert_eq!(schema_err.code(), "manifest_invalid");
    assert!(
        schema_err
            .to_string()
            .contains("unsupported manifest schema")
    );

    // 3. Browser-active `text/html` / `image/svg+xml` / malformed media_type rejected by `open_verified_artifact`.
    let frames_sha = valid_val["frames"]["artifact"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    for bad_mt in [
        "text/html",
        "image/svg+xml",
        "application/xhtml+xml",
        "bad\r\nX-Inject: 1",
        "noslash",
    ] {
        let mut bad_media = valid_val.clone();
        bad_media["frames"]["artifact"]["media_type"] = json!(bad_mt);
        fs::write(&man_path, serde_json::to_vec(&bad_media).unwrap()).unwrap();
        assert!(
            open_verified_artifact(&rec_dir, rel, &frames_sha, Some(&sid), false).is_err(),
            "media_type '{bad_mt}' must be rejected"
        );
    }

    // 4. Case-folded duplicate path aliasing (`frames.ndjson` + `FRAMES.NDJSON`) rejected.
    let mut dup_alias = valid_val.clone();
    dup_alias["logs"] = json!([{
        "artifact_id": dup_alias["frames"]["artifact"]["sha256"],
        "path": "FRAMES.NDJSON",
        "bytes": dup_alias["frames"]["artifact"]["bytes"],
        "sha256": dup_alias["frames"]["artifact"]["sha256"],
        "media_type": "application/x-ndjson",
        "role": "log.extra"
    }]);
    fs::write(&man_path, serde_json::to_vec(&dup_alias).unwrap()).unwrap();
    assert!(open_verified_artifact(&rec_dir, rel, &frames_sha, Some(&sid), false).is_err());

    // 5. Restoring valid manifest succeeds.
    fs::write(&man_path, serde_json::to_vec(&valid_val).unwrap()).unwrap();
    assert!(open_manifest(&rec_dir, rel, Some(&sid)).is_ok());
    assert!(open_verified_artifact(&rec_dir, rel, &frames_sha, Some(&sid), true).is_ok());
}

// ============================================================================
// STO-03: deleting_dir symlink, audio marker symlink, hardlinked session.mp4
// ============================================================================

#[test]
fn sto_03_rejects_deleting_dir_symlink_audio_symlink_and_hardlinked_fmp4() {
    let env = TestEnv::new("sto03");
    let probe = StoProbe::new(&env.root);
    let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
    policy.system_state_root = Some(env.root.clone());
    let vol = Arc::new(ExfatVolumeManager::with_probe(
        env.paths(),
        policy,
        Arc::new(probe),
    ));
    let _ = vol.ensure_layout().unwrap();
    assert!(env.paths().deleting_dir().is_dir());

    // (a) Plant symlink at `.miro-ego/deleting` -> outside victim dir: both `ensure_layout` & `admit` reject!
    let victim_dir = env.root.parent().unwrap().join("victim-deleting");
    fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = victim_dir.join("precious.txt");
    fs::write(&victim_file, b"keep-me").unwrap();
    fs::remove_dir(env.paths().deleting_dir()).unwrap();
    symlink(&victim_dir, env.paths().deleting_dir()).unwrap();

    assert_eq!(vol.ensure_layout().unwrap_err().code(), "volume_invalid");
    assert_eq!(vol.admit(None).unwrap_err().code(), "volume_invalid");
    assert!(victim_file.is_file());

    // Restore real `.miro-ego/deleting`.
    fs::remove_file(env.paths().deleting_dir()).unwrap();
    fs::create_dir_all(env.paths().deleting_dir()).unwrap();

    // (b) Plant symlink `<session>/audio -> outside_audio` with `checkpoint.json` inside:
    //     catalog open control-marker sweep MUST NOT traverse symlink and delete outside file!
    let outside_audio = env.root.parent().unwrap().join("outside-audio");
    fs::create_dir_all(&outside_audio).unwrap();
    let outside_cp = outside_audio.join("checkpoint.json");
    fs::write(&outside_cp, b"{\"keep\":true}\n").unwrap();

    let sid = new_uuid_v7();
    let rel = "2026-12-03/13-00-00";
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel,
        &sid,
        "2026-12-03T13:00:00Z",
        None,
    );
    symlink(
        &outside_audio,
        env.paths().recordings_dir().join(rel).join("audio"),
    )
    .unwrap();

    let cat = Arc::new(BinarySessionCatalog::open(env.paths()).unwrap());
    assert!(
        outside_cp.is_file(),
        "STO-03: symlinked audio/checkpoint.json outside session must NEVER be unlinked"
    );

    // (c) Hardlinked `session.mp4` (`st_nlink == 2`) in `staging/<sid>.partial/` with truncated tail:
    //     recovery MUST reject before truncating/modifying the outside hardlink target!
    let hl_sid = new_uuid_v7();
    let partial = env.paths().staging_dir().join(format!("{hl_sid}.partial"));
    fs::create_dir_all(&partial).unwrap();
    let mut mp4 = build_multi_sample_fmp4(2, 1, 2);
    mp4.extend_from_slice(&999_u32.to_be_bytes());
    mp4.extend_from_slice(b"moof_truncated_tail");
    let orig_len = mp4.len() as u64;
    let outside_mp4 = env.root.parent().unwrap().join("outside-hardlink.mp4");
    fs::write(&outside_mp4, &mp4).unwrap();
    fs::hard_link(&outside_mp4, partial.join("session.mp4")).unwrap();

    let rec = default_recovery_mgr(&env, cat);
    let rep = rec.recover_staging_detailed().unwrap();
    assert_eq!(rep.summary.recovered, 0);
    assert_eq!(rep.summary.quarantined, 1);
    assert_eq!(
        fs::metadata(&outside_mp4).unwrap().len(),
        orig_len,
        "STO-03: hardlinked external file must NOT be truncated or modified in place"
    );
}

// ============================================================================
// STO-04: Strict physical identity fails closed on `None` & never backfills
// ============================================================================

#[test]
fn sto_04_strict_physical_identity_fails_closed_on_none_and_never_backfills() {
    let env = TestEnv::new("sto04");
    let probe = StoProbe::new(&env.root);
    // Unlabeled foreign card (`label: None`)
    probe.set_phys(|p| {
        p.label = None;
        p.uuid = None;
        p.partuuid = None;
    });
    let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
    policy.system_state_root = Some(env.root.clone());
    let mgr = ExfatVolumeManager::with_probe(env.paths(), policy.clone(), Arc::new(probe.clone()));
    assert_eq!(mgr.ensure_layout().unwrap_err().code(), "volume_invalid");
    assert!(!env.paths().volume_metadata_file().exists());

    // Label matches, but expected_uuid configured while phys.uuid == None -> fails closed!
    probe.set_phys(|p| p.label = Some(RECORDING_VOLUME_LABEL.to_owned()));
    let mut uuid_policy = policy.clone();
    uuid_policy.expected_uuid = Some("CAFE-0001".to_owned());
    let mgr_uuid =
        ExfatVolumeManager::with_probe(env.paths(), uuid_policy.clone(), Arc::new(probe.clone()));
    assert_eq!(
        mgr_uuid.ensure_layout().unwrap_err().code(),
        "volume_invalid"
    );
    assert!(!env.paths().volume_metadata_file().exists());

    // expected_partuuid configured while phys.partuuid == None -> fails closed!
    let mut part_policy = uuid_policy.clone();
    part_policy.expected_partuuid = Some("11223344-01".to_owned());
    probe.set_phys(|p| p.uuid = Some("CAFE-0001".to_owned()));
    let mgr_part =
        ExfatVolumeManager::with_probe(env.paths(), part_policy.clone(), Arc::new(probe.clone()));
    assert_eq!(
        mgr_part.ensure_layout().unwrap_err().code(),
        "volume_invalid"
    );

    // Once all physical fields match, `ensure_layout` & `admit` succeed with observed values.
    probe.set_phys(|p| p.partuuid = Some("11223344-01".to_owned()));
    let _ = mgr_part.ensure_layout().unwrap();
    let adm = mgr_part.admit(None).unwrap();
    assert_eq!(adm.uuid, "CAFE-0001");
    assert_eq!(adm.partuuid, "11223344-01");
}

// ============================================================================
// STO-05: seal_and_publish rejects escaped / symlink artifacts before publish
// ============================================================================

#[test]
fn sto_05_seal_and_publish_rejects_escaped_and_symlink_artifacts_before_publish() {
    for (tag, override_path, sym_escape) in [
        ("abs", Some("/etc/hosts".to_owned()), false),
        ("traversal", Some("../escape.mp4".to_owned()), false),
        ("symlink", None, true),
    ] {
        let env = TestEnv::new(&format!("sto05-{tag}"));
        let probe = StoProbe::new(&env.root);
        let backend = Arc::new(ConfigurableBackend::new());
        *backend.override_left_path.lock().unwrap() = override_path;
        backend
            .create_symlink_escape
            .store(sym_escape, Ordering::Release);
        let (_vol, cat, coord) = make_coord_with_backend(&env, probe, backend);

        let _ = coord
            .start_capture(CaptureStartRequest::new_production(), None)
            .unwrap();
        let stop = coord
            .stop_capture(CaptureStopRequest::user(), None)
            .unwrap();
        let snap = stop.value.unwrap().snapshot;
        assert!(
            snap.retained_unsuccessful.is_some(),
            "case '{tag}' must fail seal_and_publish and retain unsuccessful outcome"
        );
        assert!(
            cat.list_sessions().unwrap().is_empty(),
            "case '{tag}' must NEVER admit an invalid session to catalog"
        );
        // Zero directories published under `/data/recordings/`.
        let rec_entries: Vec<_> = fs::read_dir(env.paths().recordings_dir())
            .unwrap()
            .flatten()
            .collect();
        assert!(
            rec_entries.is_empty(),
            "case '{tag}' must reject before publishing into /data/recordings/"
        );
    }
}

// ============================================================================
// STO-06: Released volume monitors mountinfo passively without probing `/data`
// ============================================================================

#[test]
fn sto_06_released_volume_monitors_mountinfo_passively_without_probing_data() {
    let env = TestEnv::new("sto06");
    let probe = StoProbe::new(&env.root);
    let dev = fs::metadata(&env.root).unwrap().dev();
    let initial_mount_id = format!("mount:42:{dev}");
    probe.set_released_obs(Some(ReleasedMountObservation::Mounted {
        mount_identity: initial_mount_id.clone(),
    }));
    let backend = Arc::new(ConfigurableBackend::new());
    let (vol, _cat, coord) = make_coord_with_backend(&env, probe.clone(), backend);

    let _ = coord.refresh_volume_admission().unwrap();
    let _ = coord
        .stop_capture(CaptureStopRequest::safe_swap(), Some("swap-sto06"))
        .unwrap();
    assert!(vol.is_volume_released());

    // Reset counter: 5 ticks while released on unchanged mount -> ZERO `probe_volume` calls!
    probe.volume_probes.store(0, Ordering::Release);
    for _ in 0..5 {
        let _ = coord.enforce_storage_reserve().unwrap();
    }
    assert_eq!(
        probe.volume_probes.load(Ordering::Acquire),
        0,
        "STO-06: must not open/probe /data while released on unchanged mount"
    );

    // Passive mountinfo sees `Unmounted` -> marks saw_unmount with ZERO `probe_volume` calls!
    probe.set_released_obs(Some(ReleasedMountObservation::Unmounted));
    let _ = coord.enforce_storage_reserve().unwrap();
    assert_eq!(probe.volume_probes.load(Ordering::Acquire), 0);
    assert!(vol.is_volume_released());

    // New card mounted with a new mount ID -> triggers re-admission and clears `volume_released`.
    let new_mount_id = format!("mount:99:{dev}");
    probe.set_cap(|c| c.mount_identity = new_mount_id.clone());
    probe.set_released_obs(Some(ReleasedMountObservation::Mounted {
        mount_identity: new_mount_id,
    }));
    let _ = coord.enforce_storage_reserve().unwrap();
    assert!(
        !vol.is_volume_released(),
        "new mount generation after unmount must auto-re-admit volume"
    );
}

// ============================================================================
// STO-07: Propagate `catalog.compact()` & receipt persistence errors
// ============================================================================

#[test]
fn sto_07_safe_swap_and_delete_propagate_compaction_and_receipt_errors() {
    // Part A: Idle SafeSwap fails closed & rolls back `volume_released` when receipts dir is gone.
    let env = TestEnv::new("sto07-swap");
    let probe = StoProbe::new(&env.root);
    let backend = Arc::new(ConfigurableBackend::new());
    let (vol, _cat, coord) = make_coord_with_backend(&env, probe, backend);
    let _ = coord.refresh_volume_admission().unwrap();

    fs::remove_dir_all(env.paths().receipts_dir()).unwrap();
    let swap_err = coord
        .stop_capture(CaptureStopRequest::safe_swap(), Some("swap-fail-1"))
        .unwrap_err();
    assert!(
        !vol.is_volume_released(),
        "STO-07: volume_released must be rolled back on receipt persistence error ({swap_err})"
    );
    assert!(coord.safe_swap_receipt().unwrap().is_none());

    // Part B: Active-capture SafeSwap fails closed & rolls back `volume_released` when receipts dir missing.
    fs::create_dir_all(env.paths().receipts_dir()).unwrap();
    let _ = coord
        .start_capture(CaptureStartRequest::new_production(), None)
        .unwrap();
    fs::remove_dir_all(env.paths().receipts_dir()).unwrap();
    let active_swap_err = coord
        .stop_capture(CaptureStopRequest::safe_swap(), Some("swap-fail-2"))
        .unwrap_err();
    assert!(
        !vol.is_volume_released(),
        "STO-07: active SafeSwap must roll back volume_released on receipt failure ({active_swap_err})"
    );
    assert_eq!(coord.phase().unwrap(), CapturePhase::Idle);

    // Part C: `delete_sessions` aborts BEFORE Phase A when `set_pending_delete_intent` cannot persist.
    let sid = new_uuid_v7();
    let rel = "2026-12-03/14-00-00";
    let sha = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel,
        &sid,
        "2026-12-03T14:00:00Z",
        None,
    );
    let _ = coord.catalog().reconcile().unwrap();
    // Keep `receipts_dir` absent so `set_pending_delete_intent` fails closed.
    let del_err = coord
        .delete_sessions_for_principal(
            DeleteSessionsRequest {
                schema: SESSION_DELETE_REQUEST_SCHEMA.to_owned(),
                sessions: vec![DeleteSessionTarget {
                    session_id: sid.clone(),
                    manifest_sha256: sha,
                }],
            },
            "del-fail-1",
            "op-1",
        )
        .unwrap_err();
    assert_eq!(del_err.code(), "storage_unavailable");
    assert!(
        env.paths().recordings_dir().join(rel).is_dir(),
        "STO-07: session directory must remain intact when pending_delete intent fails to persist"
    );
    assert!(coord.catalog().get_session(&sid).unwrap().is_some());
}

// ============================================================================
// STO-08: Catalog flock fails closed on symlink & exclusive lock contention
// ============================================================================

#[test]
fn sto_08_catalog_flock_fails_closed_on_symlink_and_waits_under_contention() {
    let env = TestEnv::new("sto08");
    let _ = env.paths().ensure_layout().unwrap();
    let sid = new_uuid_v7();
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        "2026-12-03/15-00-00",
        &sid,
        "2026-12-03T15:00:00Z",
        None,
    );
    let cat = BinarySessionCatalog::open(env.paths()).unwrap();
    cat.compact().unwrap();
    cat.mark_mount_clean();

    // (a) Active exclusive flock held >250ms causes `open_fast_if_clean` to fall back to blocking
    //     `Self::open` rather than proceeding unlocked while the writer holds the lock.
    let lock_path = env.paths().catalog_lock_file();
    let exclusive = acquire_flock(&lock_path, LockMode::Exclusive, true).unwrap();
    let paths_clone = env.paths();
    let releaser = thread::spawn(move || {
        thread::sleep(Duration::from_millis(380));
        drop(exclusive);
    });
    let t0 = Instant::now();
    let (opened, fast_opened) = BinarySessionCatalog::open_fast_if_clean(paths_clone).unwrap();
    let elapsed = t0.elapsed();
    releaser.join().unwrap();
    assert!(
        !fast_opened,
        "STO-08: open_fast_if_clean must fall back to blocking open when exclusive flock is held"
    );
    assert!(
        elapsed >= Duration::from_millis(320),
        "STO-08: open_fast_if_clean must wait for exclusive flock release, not read unlocked (elapsed {elapsed:?})"
    );
    assert!(opened.get_session(&sid).unwrap().is_some());

    // (b) Symlinked `catalog.lock` (`ELOOP`) must fail closed on `open`, `open_fast_if_clean`, and `compact`.
    let outside = env.root.parent().unwrap().join("fake-lock");
    fs::write(&outside, b"").unwrap();
    let _ = fs::remove_file(&lock_path);
    symlink(&outside, &lock_path).unwrap();

    assert!(BinarySessionCatalog::open(env.paths()).is_err());
    assert!(BinarySessionCatalog::open_fast_if_clean(env.paths()).is_err());
    assert!(cat.compact().is_err());
}

// ============================================================================
// STO-09: StoppingCleanupGuard on panic & no transient `blocked` state
// ============================================================================

#[test]
fn sto_09_stopping_cleanup_guard_recovers_from_panic_and_no_transient_blocked_state() {
    // Part A: Panicking `finish()` in async stop worker triggers `StoppingCleanupGuard`!
    let env1 = TestEnv::new("sto09-panic");
    let probe1 = StoProbe::new(&env1.root);
    let backend1 = Arc::new(ConfigurableBackend::new());
    backend1.panic_on_finish.store(true, Ordering::Release);
    let (_vol1, _cat1, coord1) = make_coord_with_backend(&env1, probe1, backend1);

    let _ = coord1
        .start_capture(CaptureStartRequest::new_production(), None)
        .unwrap();
    let _ = coord1
        .begin_stop_capture_for_principal(CaptureStopRequest::user(), None, "op-1")
        .unwrap();

    let phase = coord1.wait_until_not_busy(Duration::from_secs(3)).unwrap();
    assert_eq!(
        phase,
        CapturePhase::Failed,
        "STO-09: panicking stop worker must transition Stopping -> Failed instead of wedging"
    );

    // Verify `maintenance.lock` was released (exclusive lock succeeds immediately).
    let maint_lock_path = env1.run_dir.join("locks").join("maintenance.lock");
    let maint_guard = acquire_flock(&maint_lock_path, LockMode::Exclusive, true);
    assert!(
        maint_guard.is_ok(),
        "STO-09: maintenance.lock must be released when stop worker panics"
    );
    drop(maint_guard);

    // Recover from failure back to Idle cleanly.
    assert_eq!(coord1.recover_from_failure().unwrap(), CapturePhase::Idle);

    // Part B: `capture_status()` during `runtime_observation()` inside `Stopping` MUST NOT report `"blocked"`.
    let env2 = TestEnv::new("sto09-no-blocked");
    let probe2 = StoProbe::new(&env2.root);
    let backend2 = Arc::new(ConfigurableBackend::new());
    let (_vol2, _cat2, coord2) = make_coord_with_backend(
        &env2,
        probe2,
        Arc::clone(&backend2) as Arc<dyn CaptureBackend>,
    );
    let _ = coord2
        .start_capture(CaptureStartRequest::new_production(), None)
        .unwrap();

    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    *backend2.runtime_obs_barriers.lock().unwrap() =
        Some((Arc::clone(&entered), Arc::clone(&release)));

    let stop_coord = Arc::clone(&coord2);
    let stopper = thread::spawn(move || stop_coord.stop_capture(CaptureStopRequest::user(), None));
    entered.wait();

    // While inside `runtime_observation()` during `CapturePhase::Stopping`, `guard.active` is
    // still populated so `capture_status()` reports `"recording"` / `"verifying"`, NEVER `"blocked"`.
    let mid_snap = coord2.capture_status().unwrap();
    assert_ne!(
        mid_snap.snapshot.device_state, "blocked",
        "STO-09: must never transiently report device_state == 'blocked' during Stopping"
    );
    assert!(mid_snap.snapshot.active_recording.is_some());

    release.wait();
    assert!(stopper.join().unwrap().unwrap().value.is_some());
    assert_eq!(coord2.phase().unwrap(), CapturePhase::Idle);
}

// ============================================================================
// STO-10: PendingDeleteIntent breaks on failure & retains intent on transient EACCES
// ============================================================================

#[test]
fn sto_10_pending_delete_recovery_breaks_on_failure_and_retries_after_transient_error() {
    let env = TestEnv::new("sto10");
    let probe = StoProbe::new(&env.root);
    let backend = Arc::new(ConfigurableBackend::new());
    let (_vol, cat, coord) = make_coord_with_backend(&env, probe, backend);

    let sid_a = new_uuid_v7();
    let sid_b = new_uuid_v7();
    let rel_a = "2026-12-02/10-00-00";
    let rel_b = "2026-12-03/10-00-00";
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel_a,
        &sid_a,
        "2026-12-02T10:00:00Z",
        None,
    );
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel_b,
        &sid_b,
        "2026-12-03T10:00:00Z",
        Some(&sid_a),
    );
    let _ = cat.reconcile().unwrap();

    // Seed a `PendingDeleteIntent` in `coordinator-receipts.json` targeting [B, A] (continuation first).
    let vid = fs::read_to_string(env.paths().volume_metadata_file())
        .ok()
        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        .and_then(|v| v["volume_id"].as_str().map(str::to_owned))
        .unwrap();
    let receipts_json = json!({
        "volume_id": vid,
        "snapshot_seq": 5,
        "idempotency": [],
        "unsuccessful": [],
        "safe_swap": null,
        "pending_delete": {
            "principal_id": "op-1",
            "key": "del-sto10",
            "request_hash": "hash-sto10",
            "targets": [[sid_b, rel_b], [sid_a, rel_a]],
            "recorded_at": "2026-12-03T12:00:00Z"
        }
    });
    let receipts_path = env.paths().receipts_dir().join("coordinator-receipts.json");
    fs::write(
        &receipts_path,
        serde_json::to_vec_pretty(&receipts_json).unwrap(),
    )
    .unwrap();

    // Make `2026-12-03` read-only (`0o555`) so unlinking `B` fails with `EACCES` (transient I/O error).
    // (Skip `chmod` assertion only if running as root where `CAP_DAC_OVERRIDE` bypasses `0o555`.)
    let b_date_dir = env.paths().recordings_dir().join("2026-12-03");
    // SAFETY: `geteuid` has no preconditions.
    let is_root = unsafe { libc::geteuid() == 0 };
    if !is_root {
        env.restore_dir_mode_on_drop(b_date_dir.clone());
        fs::set_permissions(&b_date_dir, fs::Permissions::from_mode(0o555)).unwrap();

        // Reload coordinator from disk and run startup recovery.
        let probe2 = StoProbe::new(&env.root);
        let (_v2, cat2, coord2) =
            make_coord_with_backend(&env, probe2, Arc::new(ConfigurableBackend::new()));
        let _ = coord2.recover_on_startup().unwrap();

        // 1. Continuation `B` failed -> predecessor `A` MUST NOT have been deleted!
        assert!(
            env.paths().recordings_dir().join(rel_a).is_dir(),
            "STO-10: predecessor A must remain intact when continuation B deletion fails"
        );
        assert!(cat2.get_session(&sid_a).unwrap().is_some());

        // 2. Transient `EACCES` MUST keep `pending_delete` intact on disk for retry.
        let on_disk: serde_json::Value =
            serde_json::from_slice(&fs::read(&receipts_path).unwrap()).unwrap();
        assert!(
            !on_disk["pending_delete"].is_null(),
            "STO-10: transient I/O error must keep pending_delete on disk for retry"
        );

        // Restore write permissions and retry recovery -> BOTH B and A are deleted cleanly!
        fs::set_permissions(&b_date_dir, fs::Permissions::from_mode(0o755)).unwrap();
        let _ = coord2.recover_on_startup().unwrap();
        assert!(!env.paths().recordings_dir().join(rel_b).exists());
        assert!(!env.paths().recordings_dir().join(rel_a).exists());
        assert!(cat2.get_session(&sid_a).unwrap().is_none());
        assert!(cat2.get_session(&sid_b).unwrap().is_none());

        let on_disk_after: serde_json::Value =
            serde_json::from_slice(&fs::read(&receipts_path).unwrap()).unwrap();
        assert!(on_disk_after["pending_delete"].is_null());
    }
    let _ = coord;
}

// ============================================================================
// STO-11: Bounded range reads & cursor length bound
// ============================================================================

#[test]
fn sto_11_bounded_range_reads_and_cursor_length_limit() {
    let env = TestEnv::new("sto11");
    let _ = env.paths().ensure_layout().unwrap();

    // Artifact range bound
    let sid = new_uuid_v7();
    let rel = "2026-12-03/16-00-00";
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel,
        &sid,
        "2026-12-03T16:00:00Z",
        None,
    );
    let opened_man = open_manifest(&env.paths().recordings_dir(), rel, Some(&sid)).unwrap();
    let left_sha = opened_man.parsed["video"]["segments"][0]["artifacts"]["left"]["sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    let art = open_verified_artifact(
        &env.paths().recordings_dir(),
        rel,
        &left_sha,
        Some(&sid),
        true,
    )
    .unwrap();
    assert_eq!(
        art.read_range_bytes_bounded(None, 4).unwrap_err().code(),
        "range_too_large"
    );
    assert_eq!(
        art.read_range_bytes_bounded(None, 1024).unwrap().len() as u64,
        art.descriptor.bytes
    );

    // Log range bound
    fs::write(env.paths().logs_dir().join("app.log"), b"0123456789abcdef").unwrap();
    let log_store = LogStore::new(env.paths(), Arc::new(|| true));
    let opened_log = log_store.open_log("app.log").unwrap();
    let etag = opened_log.compute_sha256_and_etag().unwrap().1;
    assert_eq!(
        opened_log
            .read_with_range_bounded(None, None, &etag, 4)
            .unwrap_err()
            .code(),
        "range_too_large"
    );
    assert_eq!(
        opened_log
            .read_with_range_bounded(None, None, &etag, 64)
            .unwrap()
            .1
            .len(),
        16
    );

    // Cursor length cap (> 1024 bytes rejected before base64/JSON work)
    let cat = BinarySessionCatalog::open(env.paths()).unwrap();
    let huge_cursor = "A".repeat(1025);
    let err = cat
        .list_sessions_page(Some(10), Some(&huge_cursor), false, None)
        .unwrap_err();
    assert_eq!(err.code(), "invalid_cursor");
}

// ============================================================================
// STO-12, STO-13, STO-14, STO-15: Perf invariants & behavioral checks
// ============================================================================

#[test]
fn sto_12_13_14_15_perf_invariants_audit_catalog_fmp4_mett_and_timer() {
    let env = TestEnv::new("sto12-15");
    let probe = StoProbe::new(&env.root);
    let backend = Arc::new(ConfigurableBackend::new());
    let (vol, cat, coord) = make_coord_with_backend(&env, probe.clone(), backend);

    // STO-12: AuditLogger with volume TTL cache + coalesced flush + batch fallback drain.
    probe.volume_probes.store(0, Ordering::Release);
    let vol_for_audit = Arc::clone(&vol);
    let audit = AuditLogger::new(
        env.paths(),
        AuditConfig {
            max_file_bytes: 8 * 1024,
            max_generations: 4,
            fallback_ring_bytes: 256 * 1024,
            ..AuditConfig::default()
        },
        Arc::new(move || vol_for_audit.is_mounted_and_writable()),
    )
    .with_volume(&vol)
    .with_flush_interval(Duration::from_secs(10));
    for i in 0..10 {
        let ev = ApiAuditEvent::new(format!("req-{i}"), None, "getStatus", None, "allowed");
        assert_eq!(audit.record(&ev).unwrap(), AuditWriteTarget::Disk);
    }
    // `ExfatVolumeManager::is_mounted_and_writable()` TTL cache keeps 10 writes at <= 1 probe!
    assert!(
        probe.volume_probes.load(Ordering::Acquire) <= 1,
        "STO-12: cached mount readiness must avoid probing per audit event"
    );
    audit.flush().unwrap();
    let disk_lines = fs::read_to_string(audit.active_log_path())
        .unwrap()
        .lines()
        .count();
    assert_eq!(disk_lines, 10);

    // STO-13: Incremental catalog `by_continuation_of`, `sorted_ids`, and `reconcile` stat cache.
    let sid_root = new_uuid_v7();
    let sid_cont1 = new_uuid_v7();
    let sid_cont2 = new_uuid_v7();
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        "2026-12-01/10-00-00",
        &sid_root,
        "2026-12-01T10:00:00Z",
        None,
    );
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        "2026-12-01/11-00-00",
        &sid_cont1,
        "2026-12-01T11:00:00Z",
        Some(&sid_root),
    );
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        "2026-12-01/12-00-00",
        &sid_cont2,
        "2026-12-01T12:00:00Z",
        Some(&sid_root),
    );
    let _ = cat.reconcile().unwrap();
    let cont_ids: Vec<String> = cat
        .continuations_of(&sid_root)
        .unwrap()
        .into_iter()
        .map(|s| s.session_id)
        .collect();
    assert_eq!(cont_ids.len(), 2);
    assert!(cont_ids.contains(&sid_cont1));
    assert!(cont_ids.contains(&sid_cont2));

    let list_before = cat.list_sessions().unwrap();
    assert_eq!(list_before[0].session_id, sid_cont2);
    assert_eq!(list_before[1].session_id, sid_cont1);
    assert_eq!(list_before[2].session_id, sid_root);

    // Incremental forget removes continuation from both `sorted_ids` and `by_continuation_of`.
    cat.forget_paths(&["2026-12-01/11-00-00".to_owned()])
        .unwrap();
    let remaining_cont_ids: Vec<String> = cat
        .continuations_of(&sid_root)
        .unwrap()
        .into_iter()
        .map(|s| s.session_id)
        .collect();
    assert_eq!(remaining_cont_ids, vec![sid_cont2.clone()]);
    let rev_after_forget = cat.catalog_revision().unwrap();
    // Second reconcile hits `manifest_stat_cache` and preserves entries cleanly.
    let _ = fs::remove_dir_all(env.paths().recordings_dir().join("2026-12-01/11-00-00"));
    let _ = cat.reconcile().unwrap();
    assert_eq!(cat.list_sessions().unwrap().len(), 2);
    assert!(!rev_after_forget.is_empty());

    // STO-14: Batched `mett` pread + zero-DOM IMU counter recovers multi-sample fragments accurately.
    let fmp4_sid = new_uuid_v7();
    let partial = env
        .paths()
        .staging_dir()
        .join(format!("{fmp4_sid}.partial"));
    fs::create_dir_all(&partial).unwrap();
    // 3 fragments * 4 samples/fragment * 3 IMU points/sample = 12 frames, 36 IMU samples.
    let fmp4_bytes = build_multi_sample_fmp4(3, 4, 3);
    fs::write(partial.join("session.mp4"), &fmp4_bytes).unwrap();
    let rec = default_recovery_mgr(&env, Arc::clone(&cat));
    let rep = rec.recover_staging_detailed().unwrap();
    assert_eq!(rep.summary.recovered, 1);
    let recovered_idx = cat.get_indexed_session(&fmp4_sid).unwrap().unwrap();
    let opened = open_manifest(
        &env.paths().recordings_dir(),
        &recovered_idx.relative_dir,
        Some(&fmp4_sid),
    )
    .unwrap();
    assert_eq!(opened.parsed["frames"]["count"], 12);
    assert_eq!(opened.parsed["imu"]["sample_count"], 36);

    // STO-15: `set_capture_timer` succeeds outside state mutex and persists cleanly.
    let timer_res = coord
        .set_capture_timer(CaptureTimerSetRequest {
            schema: CAPTURE_TIMER_SET_SCHEMA.to_owned(),
            enabled: true,
            duration_seconds: 120,
        })
        .unwrap();
    assert!(timer_res.settings.enabled);
    assert_eq!(timer_res.settings.duration_seconds, 120);
    assert!(vol.read_volume_id_cached().is_ok());
}

// ============================================================================
// R2-STO-01: Uncached `is_mounted_and_writable_live()` before `media_lost`
// ============================================================================

struct FailingCaptureHandle {
    staging_dir: PathBuf,
    bg_failure: Mutex<Option<(String, String)>>,
    fail_on_finish: Option<(&'static str, String)>,
}

impl ActiveCaptureHandle for FailingCaptureHandle {
    fn progress(&self) -> CaptureProgressSnapshot {
        CaptureProgressSnapshot {
            elapsed_seconds: 1.0,
            captured_frames: 10,
            bytes_written: 1024,
        }
    }

    fn take_failure(&self) -> Option<(String, String)> {
        self.bg_failure.lock().unwrap().take()
    }

    fn finish(self: Box<Self>, _reason: StopReason) -> StorageResult<CapturedSessionArtifacts> {
        if let Some((code, msg)) = self.fail_on_finish {
            return Err(miro_ego_storage::StorageError::io(
                code,
                msg,
                io::Error::from_raw_os_error(libc::EIO),
            ));
        }
        // Trigger a seal_and_publish failure via missing staging dir.
        let _ = fs::remove_dir_all(&self.staging_dir);
        Err(miro_ego_storage::StorageError::io(
            "finish_io_err",
            "simulated finish error",
            io::Error::from_raw_os_error(libc::EIO),
        ))
    }

    fn abort(self: Box<Self>) {}
}

struct ScriptedFailureBackend {
    mode: Mutex<String>,
    pending_bg_failure: Arc<Mutex<Option<(String, String)>>>,
}

impl CaptureBackend for ScriptedFailureBackend {
    fn is_camera_connected(&self) -> bool {
        true
    }

    fn begin_capture(
        &self,
        req: &BackendStartRequest,
    ) -> StorageResult<Box<dyn ActiveCaptureHandle>> {
        let mode = self.mode.lock().unwrap().clone();
        let bg = if mode == "bg" {
            self.pending_bg_failure.lock().unwrap().take()
        } else {
            None
        };
        let fail_on_finish = if mode == "finish" {
            Some(("encoder_io_failed", "write failed".to_owned()))
        } else {
            None
        };
        Ok(Box::new(FailingCaptureHandle {
            staging_dir: req.staging_dir.clone(),
            bg_failure: Mutex::new(bg),
            fail_on_finish,
        }))
    }

    fn camera_focus(&self) -> StorageResult<Option<CameraFocusStatus>> {
        Ok(None)
    }

    fn set_camera_focus(&self, _req: &CameraFocusSetRequest) -> StorageResult<CameraFocusStatus> {
        unreachable!("focus not used in r2_sto_01")
    }

    fn runtime_observation(&self) -> RuntimeObservation {
        RuntimeObservation::default_with_camera(true, None)
    }
}

#[test]
fn r2_sto_01_media_lost_bypasses_writable_ttl_cache_on_capture_and_seal_failure() {
    let env = TestEnv::new("r2sto01");
    let probe = StoProbe::new(&env.root);
    let bg_fail = Arc::new(Mutex::new(None));
    let backend = Arc::new(ScriptedFailureBackend {
        mode: Mutex::new("finish".to_owned()),
        pending_bg_failure: Arc::clone(&bg_fail),
    });
    let (vol, cat, coord) = make_coord_with_backend(&env, probe.clone(), backend.clone());

    // 1. Start capture, prime the 500 ms writable TTL cache to `true`, then IMMEDIATELY
    //    flip `/data` read-only (< 5 ms after cache fill) and trigger `handle.finish()` error!
    let _ = coord
        .start_capture(CaptureStartRequest::new_production(), None)
        .unwrap();
    assert!(vol.is_mounted_and_writable()); // primes 500ms TTL cache == true
    probe.set_cap(|c| {
        c.read_only = true;
        c.writable = false;
    });
    // Cached check would still return stale `true`, while live check MUST see `false`!
    assert!(vol.is_mounted_and_writable());
    let stop_snap = coord
        .stop_capture(CaptureStopRequest::user(), None)
        .unwrap()
        .value
        .expect("stop snapshot");
    assert_eq!(
        coord.phase().unwrap(),
        CapturePhase::Failed,
        "R2-STO-01: stop failure on RO volume within 500ms TTL must enter Failed (media_lost), not Idle"
    );
    assert_eq!(stop_snap.snapshot.device_state, "blocked");
    assert!(!vol.is_mounted_and_writable());

    // 2. Recover to writable, start capture, prime TTL cache == true, flip unmounted, and
    //    trigger `poll_active_failure()` within 500ms TTL!
    probe.set_cap(|c| {
        c.read_only = false;
        c.writable = true;
    });
    let _ = coord.recover_from_failure().unwrap();
    *backend.mode.lock().unwrap() = "bg".to_owned();
    *bg_fail.lock().unwrap() = Some(("sink_io_error".to_owned(), "card yanked".to_owned()));
    let _ = coord
        .start_capture(CaptureStartRequest::new_production(), None)
        .unwrap();
    assert!(vol.is_mounted_and_writable()); // prime 500ms TTL cache == true
    probe.set_cap(|c| c.mounted = false);
    assert!(coord.poll_active_failure().unwrap());
    assert_eq!(
        coord.phase().unwrap(),
        CapturePhase::Failed,
        "R2-STO-01: poll_active_failure must bypass 500ms TTL cache and enter Failed on unmount"
    );

    // 3. Catalog I/O error hook invalidates `writable_cache` immediately.
    probe.set_cap(|c| c.mounted = true);
    let _ = coord.recover_from_failure().unwrap();
    assert!(vol.is_mounted_and_writable()); // prime cache == true
    probe.set_cap(|c| {
        c.read_only = true;
        c.writable = false;
    });
    assert!(vol.is_mounted_and_writable()); // still cached true before disk error
    fs::remove_dir_all(env.paths().hidden_meta_dir()).unwrap();
    assert!(cat.compact().is_err());
    assert!(
        !vol.is_mounted_and_writable(),
        "R2-STO-01: catalog persistence error must immediately invalidate writable_cache"
    );
}

// ============================================================================
// R2-STO-02: SafeSwap remount (`mnt_id` reuse), transient udev & invalid backoff
// ============================================================================

#[test]
fn r2_sto_02_safe_swap_remount_detection_transient_udev_and_invalid_card_backoff() {
    let env = TestEnv::new("r2sto02");
    let probe = StoProbe::new(&env.root);
    let dev = fs::metadata(&env.root).unwrap().dev();
    let initial_mount_id = format!("mount:42:{dev}");
    probe.set_released_obs(Some(ReleasedMountObservation::Mounted {
        mount_identity: initial_mount_id.clone(),
    }));
    let backend = Arc::new(ConfigurableBackend::new());
    let (vol, _cat, coord) = make_coord_with_backend(&env, probe.clone(), backend);

    let _ = coord.refresh_volume_admission().unwrap();
    let _ = coord
        .stop_capture(CaptureStopRequest::safe_swap(), Some("swap-r2sto02-a"))
        .unwrap();
    assert!(vol.is_volume_released());

    // (a) Fast `umount && mount` reusing identical `mnt_id` reported via `Remounted`:
    //     MUST break out of `volume_released` and re-admit immediately!
    probe.set_released_obs(Some(ReleasedMountObservation::Remounted {
        mount_identity: initial_mount_id.clone(),
    }));
    let _ = coord.enforce_storage_reserve().unwrap();
    assert!(
        !vol.is_volume_released(),
        "R2-STO-02: fast remount reusing mnt_id must re-admit volume"
    );

    // (b) Release again, swap in an invalid card (wrong label / transient udev missing label)
    //     that fails `admit()`:
    //     - `volume_released` MUST stay `true` (never momentarily un-released),
    //     - `saw_unmount_since_release` MUST NOT be cleared on failed admit, and
    //     - subsequent 1 Hz ticks within backoff window MUST NOT probe `/data` (0 opens!).
    probe.set_released_obs(Some(ReleasedMountObservation::Mounted {
        mount_identity: initial_mount_id.clone(),
    }));
    let _ = coord
        .stop_capture(CaptureStopRequest::safe_swap(), Some("swap-r2sto02-b"))
        .unwrap();
    assert!(vol.is_volume_released());

    probe.set_released_obs(Some(ReleasedMountObservation::Unmounted));
    let _ = coord.enforce_storage_reserve().unwrap();
    assert!(vol.is_volume_released());

    // Card mounts with the SAME reused `mnt_id`, but udev label is temporarily unavailable!
    probe.set_phys(|p| p.label = None);
    probe.set_released_obs(Some(ReleasedMountObservation::Mounted {
        mount_identity: initial_mount_id.clone(),
    }));
    probe.volume_probes.store(0, Ordering::Release);
    let _ = coord.enforce_storage_reserve().unwrap();
    assert!(
        vol.is_volume_released(),
        "R2-STO-02: failed admit on swapped card must keep volume_released == true"
    );
    let probes_after_first_attempt = probe.volume_probes.load(Ordering::Acquire);
    assert!(probes_after_first_attempt >= 1);

    // Next 5 ticks within 2s exponential backoff MUST perform ZERO `/data` probes (no EBUSY thrash).
    probe.volume_probes.store(0, Ordering::Release);
    for _ in 0..5 {
        let _ = coord.enforce_storage_reserve().unwrap();
        assert!(vol.is_volume_released());
    }
    assert_eq!(
        probe.volume_probes.load(Ordering::Acquire),
        0,
        "R2-STO-02: rejected/invalid swapped card must back off without probing /data at 1 Hz"
    );

    // When udev finishes populating label and the user re-inserts (or new mount appears),
    // `saw_unmount_since_release` was preserved and backoff resets on mount change -> admits!
    probe.set_phys(|p| p.label = Some(RECORDING_VOLUME_LABEL.to_owned()));
    let next_mount_id = format!("mount:77:{dev}");
    probe.set_cap(|c| c.mount_identity = next_mount_id.clone());
    probe.set_released_obs(Some(ReleasedMountObservation::Mounted {
        mount_identity: next_mount_id,
    }));
    let _ = coord.enforce_storage_reserve().unwrap();
    assert!(
        !vol.is_volume_released(),
        "R2-STO-02: new valid card mount must reset backoff and auto-admit cleanly"
    );
}

// ============================================================================
// R2-STO-04: `scan_and_commit_from_disk` & `mark_mount_clean()` persistence
// ============================================================================

#[test]
fn r2_sto_04_reconcile_persist_failure_saturates_wal_ops_and_mark_mount_clean_checks_compact() {
    let env = TestEnv::new("r2sto04");
    let _ = env.paths().ensure_layout().unwrap();
    let rec_root = env.paths().recordings_dir();

    let sid1 = new_uuid_v7();
    let _ = write_valid_v1_session(
        &rec_root,
        "2026-12-04/10-00-00",
        &sid1,
        "2026-12-04T10:00:00Z",
        None,
    );
    let cat = BinarySessionCatalog::open(env.paths()).unwrap();
    cat.compact().unwrap();
    let rev_on_disk = cat.revision_seq().unwrap();

    // Add S2 on disk, then make index dir disappear (simulating transient unavailable/ENOSPC
    // during `reconcile()`), while preserving the old `catalog.bin` snapshot to restore after.
    let saved_catalog_bin = fs::read(env.paths().catalog_file()).unwrap();
    let sid2 = new_uuid_v7();
    let sha2 = write_valid_v1_session(
        &rec_root,
        "2026-12-04/11-00-00",
        &sid2,
        "2026-12-04T11:00:00Z",
        None,
    );

    fs::remove_dir_all(env.paths().hidden_meta_dir()).unwrap();
    assert_eq!(cat.reconcile().unwrap(), 2);
    assert_eq!(cat.revision_seq().unwrap(), rev_on_disk + 1);

    // `mark_mount_clean()` MUST NOT write `mount-clean.marker` when `compact()` fails!
    cat.mark_mount_clean();
    assert!(
        !env.paths().mount_clean_marker_file().exists(),
        "R2-STO-04: mark_mount_clean must not write mount-clean.marker when compact fails"
    );

    // Restore `.miro-ego/index` containing the OLD `catalog.bin` (at `rev_on_disk`, missing S2).
    fs::create_dir_all(env.paths().index_dir()).unwrap();
    fs::write(env.paths().catalog_file(), &saved_catalog_bin).unwrap();

    // Perform a WAL-eligible mutation (`set_verification`) now that writability returned.
    // Because `wal_ops` was saturated on the failed reconcile snapshot write, this MUST force
    // a full `catalog.bin` compaction instead of appending a mismatched-base `MEGOWAL2`!
    let custom_ver = GatewayVerification {
        actor: "gateway".to_owned(),
        validator: GatewayValidatorInfo {
            name: "miro-ego".to_owned(),
            version: "0.3.2".to_owned(),
            build_sha256: "a".repeat(64),
        },
        manifest_sha256: sha2,
        verified_at: "2026-12-04T11:05:00Z".to_owned(),
        verdict: "usable".to_owned(),
        diagnostics: Vec::new(),
    };
    assert!(
        cat.set_verification(&sid2, Some(custom_ver.clone()))
            .unwrap()
    );

    // Reopen strictly read-only from disk: BOTH S2 and its verification verdict MUST survive!
    let reopened = BinarySessionCatalog::open_read_only(env.paths()).unwrap();
    let loaded_s2 = reopened
        .get_indexed_session(&sid2)
        .unwrap()
        .expect("R2-STO-04: S2 must survive restart after transient reconcile write error");
    assert_eq!(loaded_s2.verification, Some(custom_ver));
}

// ============================================================================
// R2-STO-05: Full-card ENOSPC `deleteSessions` trash unlink & partial failure
// ============================================================================

#[derive(Clone)]
struct ScriptedWritableProbe {
    inner: StoProbe,
    /// Sequence of `writable` overrides consumed on each `probe_volume()` call when non-empty.
    script: Arc<Mutex<std::collections::VecDeque<bool>>>,
}

impl VolumeProbe for ScriptedWritableProbe {
    fn probe_volume(&self, mountpoint: &Path) -> io::Result<FsCapacity> {
        let mut cap = self.inner.probe_volume(mountpoint)?;
        if let Some(w) = self.script.lock().unwrap().pop_front() {
            cap.writable = w;
            cap.read_only = !w;
        }
        Ok(cap)
    }

    fn probe_system(&self, state_root: &Path) -> io::Result<(u64, u64)> {
        self.inner.probe_system(state_root)
    }

    fn probe_physical_identity(&self, mountpoint: &Path, device_id: u64) -> PhysicalVolumeIdentity {
        self.inner.probe_physical_identity(mountpoint, device_id)
    }
}

#[test]
fn r2_sto_05_delete_sessions_reclaims_trash_on_commit_error_and_protects_failed_sessions() {
    // Part A: `commit_delete_sessions_bundle` fails on attempt 1 (simulating full-card ENOSPC)
    //         -> MUST unlink `.miro-ego/deleting/<sid>` immediately to reclaim space, then retry
    //            and succeed with receipt committed and 0 leftover trash directories!
    let env = TestEnv::new("r2sto05-enospc");
    let inner_probe = StoProbe::new(&env.root);
    let script = Arc::new(Mutex::new(std::collections::VecDeque::new()));
    let scripted_probe = ScriptedWritableProbe {
        inner: inner_probe,
        script: Arc::clone(&script),
    };
    let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
    policy.system_state_root = Some(env.root.clone());
    let vol = Arc::new(ExfatVolumeManager::with_probe(
        env.paths(),
        policy,
        Arc::new(scripted_probe),
    ));
    let _ = vol.ensure_layout().unwrap();
    let cat = Arc::new(BinarySessionCatalog::open(env.paths()).unwrap());
    let cfg = CoordinatorConfig {
        device_id: new_uuid_v4(),
        device_label: "Miro-Ego-ABCD0005".to_owned(),
        hardware_fingerprint: format!("sha256:{}", "e".repeat(64)),
        run_dir: Some(env.run_dir.clone()),
        ..CoordinatorConfig::default()
    };
    let coord = Arc::new(CaptureCoordinator::new(
        cfg,
        Arc::clone(&vol),
        Arc::clone(&cat),
        Arc::new(ConfigurableBackend::new()),
    ));

    let sid = new_uuid_v7();
    let rel = "2026-12-04/12-00-00";
    let sha = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel,
        &sid,
        "2026-12-04T12:00:00Z",
        None,
    );
    let _ = cat.reconcile().unwrap();

    // Script `probe_volume` calls during `delete_sessions`:
    // 1. `sync_volume_binding_before_idempotency` / pre-lookup `is_mounted_and_writable` -> true
    // 2. `set_pending_delete_intent` live probe -> true (persists pending_delete)
    // 3. `commit_delete_sessions_bundle` attempt 1 live probe -> false (simulates ENOSPC!)
    // 4. `commit_delete_sessions_bundle` retry after trash unlink -> true (space reclaimed!)
    {
        let mut q = script.lock().unwrap();
        q.push_back(true);
        q.push_back(true);
        q.push_back(false);
        q.push_back(true);
    }
    vol.invalidate_writable_cache();
    let req = DeleteSessionsRequest {
        schema: SESSION_DELETE_REQUEST_SCHEMA.to_owned(),
        sessions: vec![DeleteSessionTarget {
            session_id: sid.clone(),
            manifest_sha256: sha,
        }],
    };
    let outcome = coord
        .delete_sessions_for_principal(req.clone(), "r2sto05-enospc-key", "op-1")
        .unwrap();
    assert!(
        script.lock().unwrap().is_empty(),
        "Part A must execute all 4 scripted probes (lookup, pending, commit-fail, commit-retry)"
    );
    assert_eq!(outcome.value.deleted_session_ids, vec![sid.clone()]);
    assert!(outcome.value.failed_sessions.is_empty());
    assert!(
        !env.paths().recordings_dir().join(rel).exists(),
        "deleted session dir must be gone"
    );
    assert!(
        !env.paths().deleting_dir().join(&sid).exists(),
        "R2-STO-05: staged trash dir must be unlinked to reclaim space instead of left behind"
    );
    // Receipt was durably committed on retry, so replay hits idempotency!
    let replayed = coord
        .lookup_delete_sessions_idempotency(&req, "r2sto05-enospc-key", "op-1")
        .unwrap();
    assert!(replayed.is_some());

    // Part B: Partial Phase A failure (`S1` succeeds, `S2` fails due to planted symlink at
    //         `.miro-ego/deleting/<S2>`) + persistent commit/narrowing failure MUST return `Err`
    //         instead of HTTP 200 with full-batch `[S1, S2]` still armed in `pending_delete`!
    let sid_a = new_uuid_v7();
    let sid_b = new_uuid_v7();
    // Ensure `sid_high` runs BEFORE `sid_low` (deletion sorts by session_id desc for same take_seq).
    let (sid_high, sid_low) = if sid_a > sid_b {
        (sid_a, sid_b)
    } else {
        (sid_b, sid_a)
    };
    let rel_high = "2026-12-04/12-10-00";
    let rel_low = "2026-12-04/12-11-00";
    let sha_high = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel_high,
        &sid_high,
        "2026-12-04T12:10:00Z",
        None,
    );
    let sha_low = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel_low,
        &sid_low,
        "2026-12-04T12:11:00Z",
        None,
    );
    let _ = cat.reconcile().unwrap();

    // Plant a symlink at `.miro-ego/deleting/<sid_low>` so Phase A moves `sid_high` cleanly
    // and then FAILS `sid_low`!
    let decoy = env.root.parent().unwrap().join("decoy-trash-target");
    fs::create_dir_all(&decoy).unwrap();
    symlink(&decoy, env.paths().deleting_dir().join(&sid_low)).unwrap();

    // Script: lookup -> true, set_pending_delete_intent -> true, commit #1 -> false,
    //         retry commit -> false, narrow set_pending_delete_intent -> false.
    vol.invalidate_writable_cache();
    {
        let mut q = script.lock().unwrap();
        q.clear();
        q.push_back(true);
        q.push_back(true);
        q.push_back(false);
        q.push_back(false);
        q.push_back(false);
    }
    let partial_req = DeleteSessionsRequest {
        schema: SESSION_DELETE_REQUEST_SCHEMA.to_owned(),
        sessions: vec![
            DeleteSessionTarget {
                session_id: sid_high.clone(),
                manifest_sha256: sha_high,
            },
            DeleteSessionTarget {
                session_id: sid_low.clone(),
                manifest_sha256: sha_low,
            },
        ],
    };
    let partial_res =
        coord.delete_sessions_for_principal(partial_req, "r2sto05-partial-key", "op-1");
    assert!(
        script.lock().unwrap().is_empty(),
        "Part B must execute all 5 scripted probes (lookup, pending, commit-fail, retry-fail, narrow-fail)"
    );
    assert!(
        partial_res.is_err(),
        "R2-STO-05: partial Phase A failure with failed receipt+narrowing must NOT return HTTP 200"
    );
    // `sid_low` MUST remain intact in recordings!
    assert!(env.paths().recordings_dir().join(rel_low).is_dir());
    // And `sid_high`'s staged trash was reclaimed!
    assert!(!env.paths().deleting_dir().join(&sid_high).exists());

    // Part C: Partial Phase A failure where receipt commit fails twice, but narrowing
    //         `pending_delete` SUCCEEDS -> returns partial result and subsequent startup recovery
    //         (`recover_startup_orphans`) MUST NOT delete `sid_low2` that was reported failed!
    let sid_c1 = new_uuid_v7();
    let sid_c2 = new_uuid_v7();
    let (sid_c_high, sid_c_low) = if sid_c1 > sid_c2 {
        (sid_c1, sid_c2)
    } else {
        (sid_c2, sid_c1)
    };
    let rel_c_high = "2026-12-04/12-20-00";
    let rel_c_low = "2026-12-04/12-21-00";
    let sha_c_high = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel_c_high,
        &sid_c_high,
        "2026-12-04T12:20:00Z",
        None,
    );
    let sha_c_low = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel_c_low,
        &sid_c_low,
        "2026-12-04T12:21:00Z",
        None,
    );
    let _ = cat.reconcile().unwrap();
    symlink(&decoy, env.paths().deleting_dir().join(&sid_c_low)).unwrap();

    // Script: lookup -> true, pending -> true, commit #1 -> false, retry -> false, narrow -> true.
    vol.invalidate_writable_cache();
    {
        let mut q = script.lock().unwrap();
        q.clear();
        q.push_back(true);
        q.push_back(true);
        q.push_back(false);
        q.push_back(false);
        q.push_back(true);
    }
    let narrow_req = DeleteSessionsRequest {
        schema: SESSION_DELETE_REQUEST_SCHEMA.to_owned(),
        sessions: vec![
            DeleteSessionTarget {
                session_id: sid_c_high.clone(),
                manifest_sha256: sha_c_high,
            },
            DeleteSessionTarget {
                session_id: sid_c_low.clone(),
                manifest_sha256: sha_c_low,
            },
        ],
    };
    let narrow_out = coord
        .delete_sessions_for_principal(narrow_req, "r2sto05-narrow-key", "op-1")
        .unwrap();
    assert!(script.lock().unwrap().is_empty());
    assert_eq!(narrow_out.value.deleted_session_ids, vec![sid_c_high]);
    assert_eq!(narrow_out.value.failed_sessions.len(), 1);
    assert_eq!(narrow_out.value.failed_sessions[0].session_id, sid_c_low);
    // Remove the decoy symlink so startup recovery would succeed if `sid_c_low` were still in pending_delete.
    fs::remove_file(env.paths().deleting_dir().join(&sid_c_low)).unwrap();
    fs::remove_file(env.paths().deleting_dir().join(&sid_low)).unwrap();
    vol.invalidate_writable_cache();
    let _ = coord.recover_on_startup().unwrap();
    assert!(
        env.paths().recordings_dir().join(rel_c_low).is_dir(),
        "R2-STO-05: narrowed pending_delete must NEVER delete a session previously reported in failed_sessions"
    );
}

// ============================================================================
// R2-STO-08: `read_volume_id_cached` fd-pinned `.miro-ego` symlink / st_dev check
// ============================================================================

#[test]
fn r2_sto_08_read_volume_id_cached_rejects_symlinked_hidden_meta_dir() {
    let env = TestEnv::new("r2sto08");
    let probe = StoProbe::new(&env.root);
    let mut policy = VolumePolicy::production(1024 * 1024 * 1024, 100);
    policy.system_state_root = Some(env.root.clone());
    let vol = ExfatVolumeManager::with_probe(env.paths(), policy, Arc::new(probe));
    let _ = vol.ensure_layout().unwrap();

    // Warm `volume_id_sig_cache`.
    let real_vid = vol.read_volume_id_cached().unwrap();
    assert_eq!(vol.read_volume_id_cached().unwrap(), real_vid);

    // Move real `.miro-ego` outside the volume and replace `.miro-ego` with a symlink to it.
    // Note: `volume.json` itself has the EXACT same `(dev, ino, len, mtime, ctime)` signature!
    let moved_meta = env.root.parent().unwrap().join("relocated-miro-ego");
    fs::rename(env.paths().hidden_meta_dir(), &moved_meta).unwrap();
    symlink(&moved_meta, env.paths().hidden_meta_dir()).unwrap();

    // R2-STO-08: Cached lookup MUST reject symlinked `.miro-ego` instead of hitting cache via
    // path-based `symlink_metadata(meta_path)`!
    let err = vol.read_volume_id_cached().unwrap_err();
    assert_eq!(err.code(), "volume_invalid");

    // Restore real `.miro-ego` -> succeeds cleanly again.
    fs::remove_file(env.paths().hidden_meta_dir()).unwrap();
    fs::rename(&moved_meta, env.paths().hidden_meta_dir()).unwrap();
    assert_eq!(vol.read_volume_id_cached().unwrap(), real_vid);
}

// ============================================================================
// R2-STO-09: Pinned dirfd deletion & `deleting_dir` validated BEFORE `rec_dir`
// ============================================================================

#[test]
fn r2_sto_09_deleting_dir_validated_before_rec_unlink_and_pinned_sweep() {
    let env = TestEnv::new("r2sto09");
    let probe = StoProbe::new(&env.root);
    let backend = Arc::new(ConfigurableBackend::new());
    let (_vol, cat, coord) = make_coord_with_backend(&env, probe, backend);

    let sid = new_uuid_v7();
    let rel = "2026-12-04/13-00-00";
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel,
        &sid,
        "2026-12-04T13:00:00Z",
        None,
    );
    let _ = cat.reconcile().unwrap();

    // Write an interrupted `pending_delete` targeting `sid` on disk.
    let receipts_json = json!({
        "volume_id": _vol.read_metadata().unwrap().volume_id,
        "snapshot_seq": 1,
        "idempotency": [],
        "safe_swap": null,
        "unsuccessful": [],
        "pending_delete": {
            "principal_id": "op-1",
            "key": "r2sto09-key",
            "request_hash": "hash-r2sto09",
            "targets": [[sid, rel]],
            "recorded_at": "2026-12-04T13:00:01Z"
        }
    });
    fs::write(
        env.paths().receipts_dir().join("coordinator-receipts.json"),
        serde_json::to_vec_pretty(&receipts_json).unwrap(),
    )
    .unwrap();

    // Plant symlink at `.miro-ego/deleting -> victim_dir`!
    let victim_dir = env.root.parent().unwrap().join("r2sto09-victim");
    fs::create_dir_all(&victim_dir).unwrap();
    let victim_file = victim_dir.join("precious.txt");
    fs::write(&victim_file, b"keep-me").unwrap();
    fs::remove_dir(env.paths().deleting_dir()).unwrap();
    symlink(&victim_dir, env.paths().deleting_dir()).unwrap();

    // Reopen coordinator on the same volume and run `recover_on_startup()`:
    // `deleting_dir` symlink MUST be detected BEFORE unlinking `recordings/<rel>`!
    let cfg = CoordinatorConfig {
        device_id: new_uuid_v4(),
        device_label: "Miro-Ego-ABCD0009".to_owned(),
        hardware_fingerprint: format!("sha256:{}", "f".repeat(64)),
        run_dir: Some(env.run_dir.clone()),
        ..CoordinatorConfig::default()
    };
    let coord2 = CaptureCoordinator::new(
        cfg,
        Arc::clone(&_vol),
        Arc::clone(&cat),
        Arc::new(ConfigurableBackend::new()),
    );
    let _ = coord2.recover_on_startup().unwrap();
    assert!(victim_file.is_file(), "victim dir must remain untouched");
    assert!(
        env.paths().recordings_dir().join(rel).is_dir(),
        "R2-STO-09: recordings/<rel> must NOT be unlinked before deleting_dir validation succeeds"
    );

    // Part B: Restore real `.miro-ego/deleting`, place a staged session dir containing an
    //         internal symlink pointing outside, and verify `sweep_interrupted_deletions`
    //         removes the staged dir via pinned dirfds without touching the symlink target!
    fs::remove_file(env.paths().deleting_dir()).unwrap();
    fs::create_dir_all(env.paths().deleting_dir()).unwrap();
    let trash_session = env.paths().deleting_dir().join(new_uuid_v7());
    fs::create_dir_all(trash_session.join("nested")).unwrap();
    fs::write(trash_session.join("nested/data.bin"), b"trash").unwrap();
    symlink(&victim_dir, trash_session.join("nested/escape_link")).unwrap();
    sweep_interrupted_deletions(&env.paths());
    assert!(!trash_session.exists());
    assert!(
        victim_file.is_file(),
        "R2-STO-09: pinned sweep must never traverse nested symlinks"
    );
    drop(coord);
}

// ============================================================================
// R2-STO-10 & R2-STO-11: Non-blocking `reconcile`, zero-clone compaction & seal
// ============================================================================

#[test]
fn r2_sto_10_and_11_nonblocking_reconcile_compaction_order_and_single_pass_seal() {
    let env = TestEnv::new("r2sto10-11");
    let probe = StoProbe::new(&env.root);
    let backend = Arc::new(ConfigurableBackend::new());
    let (_vol, cat, coord) = make_coord_with_backend(&env, probe, backend);

    // Populate 32 sessions with interleaved timestamps and verify `reconcile()`, `compact()`,
    // and WAL-threshold compaction preserve exact newest-first ordering and concurrent
    // `open_read_only()` never hits `LockBusy`.
    let mut expected_order: Vec<(String, String)> = Vec::new();
    for i in 0..32_u32 {
        let sid = new_uuid_v7();
        let minute = (i * 7) % 59;
        let second = (i * 13) % 59;
        let rel = format!("2026-12-04/10-{minute:02}-{second:02}_{i:02}");
        let ts = format!("2026-12-04T10:{minute:02}:{second:02}Z");
        let _ = write_valid_v1_session(&env.paths().recordings_dir(), &rel, &sid, &ts, None);
        expected_order.push((ts, sid));
    }
    expected_order.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));

    // Run `reconcile()` in parallel with repeated `open_read_only()` probes.
    let stop_readers = Arc::new(AtomicBool::new(false));
    let reader_paths = env.paths();
    let stop_clone = Arc::clone(&stop_readers);
    let reader_handle = thread::spawn(move || {
        let mut ok_reads = 0_usize;
        while !stop_clone.load(Ordering::Acquire) {
            let ro = BinarySessionCatalog::open_read_only(reader_paths.clone())
                .expect("R2-STO-10: open_read_only must not starve on reconcile");
            let _ = ro.list_sessions().unwrap();
            ok_reads += 1;
        }
        ok_reads
    });
    assert_eq!(cat.reconcile().unwrap(), 32);
    assert_eq!(cat.reconcile().unwrap(), 32); // second call hits delta fast path
    cat.compact().unwrap();
    stop_readers.store(true, Ordering::Release);
    assert!(reader_handle.join().unwrap() >= 1);

    let listed: Vec<String> = cat
        .list_sessions()
        .unwrap()
        .into_iter()
        .map(|s| s.session_id)
        .collect();
    let expected_ids: Vec<String> = expected_order.into_iter().map(|(_, sid)| sid).collect();
    assert_eq!(listed, expected_ids);

    // Reload compacted snapshot from disk and verify exact order + revision match.
    let reloaded = BinarySessionCatalog::open_read_only(env.paths()).unwrap();
    let reloaded_ids: Vec<String> = reloaded
        .list_sessions()
        .unwrap()
        .into_iter()
        .map(|s| s.session_id)
        .collect();
    assert_eq!(reloaded_ids, expected_ids);

    // R2-STO-11: Verify single-pass `seal_and_publish` produces a valid usable session
    // without re-parsing `manifest_bytes` or double-statting artifacts.
    let _ = coord
        .start_capture(CaptureStartRequest::new_production(), None)
        .unwrap();
    let stopped = coord
        .stop_capture(CaptureStopRequest::user(), None)
        .unwrap()
        .value
        .expect("stop snapshot");
    assert_eq!(stopped.snapshot.device_state, "idle");
    assert_eq!(cat.list_sessions().unwrap().len(), 33);
}

#[test]
fn sto_05_and_sto_10_rebuild_index_reverifies_artifacts_sweeps_markers_and_blocks_xss_media_types()
{
    let env = TestEnv::new("sto05-sto10");
    let sid = new_uuid_v7();
    let rel = "2026-12-04/15-30-00";
    let session_dir = env.paths().recordings_dir().join(rel);
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        rel,
        &sid,
        "2026-12-04T15:30:00Z",
        None,
    );

    let cat = BinarySessionCatalog::open(env.paths()).unwrap();
    let initial = cat.get_indexed_session(&sid).unwrap().unwrap();
    assert_eq!(
        initial.verification.as_ref().map(|v| v.verdict.as_str()),
        Some("usable")
    );

    // Tamper on disk WITHOUT changing manifest.json: delete a declared artifact and drop a
    // leftover control marker.
    fs::remove_file(session_dir.join("video/left_00000.mp4")).unwrap();
    fs::write(session_dir.join("recording.json"), b"{\"stale\":true}\n").unwrap();

    // `rebuild_index()` MUST re-verify artifacts on disk (not copy stale `"usable"`) AND sweep
    // leftover control markers outside locks.
    assert_eq!(cat.rebuild_index().unwrap(), 1);
    let rebuilt = cat.get_indexed_session(&sid).unwrap().unwrap();
    assert_eq!(
        rebuilt.verification.as_ref().map(|v| v.verdict.as_str()),
        Some("unusable"),
        "rebuild_index() must detect missing/corrupt artifacts even when manifest.json is unchanged"
    );
    assert!(
        !session_dir.join("recording.json").exists(),
        "rebuild_index() must sweep leftover control markers"
    );

    // STO-10: Catalog manifest validation must reject XSS media_types via shared helper.
    let xss_sid = new_uuid_v7();
    let xss_rel = "2026-12-04/15-31-00";
    let xss_dir = env.paths().recordings_dir().join(xss_rel);
    let _ = write_valid_v1_session(
        &env.paths().recordings_dir(),
        xss_rel,
        &xss_sid,
        "2026-12-04T15:31:00Z",
        None,
    );
    let manifest_path = xss_dir.join("manifest.json");
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
    let payload = b"<svg onload=alert(1)>";
    fs::create_dir_all(xss_dir.join("logs")).unwrap();
    fs::write(xss_dir.join("logs/xss.svg"), payload).unwrap();
    let svg_sha = sha256_hex(payload);
    manifest["logs"] = json!([{
        "artifact_id": svg_sha,
        "role": "log.device",
        "path": "logs/xss.svg",
        "media_type": "image/svg+xml",
        "bytes": payload.len() as u64,
        "sha256": svg_sha,
    }]);
    fs::write(
        &manifest_path,
        serde_json::to_vec_pretty(&manifest).unwrap(),
    )
    .unwrap();
    assert_eq!(cat.rebuild_index().unwrap(), 1);
    assert!(
        cat.get_indexed_session(&xss_sid).unwrap().is_none(),
        "manifest declaring image/svg+xml artifact must be rejected by catalog validation"
    );
}
