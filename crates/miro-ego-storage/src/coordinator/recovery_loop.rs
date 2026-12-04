//! Startup crash recovery, mid-delete `PendingDeleteIntent` crash replay, 1 Hz reserve
//! enforcement, idle `AuditLogger` descriptor eviction, and bounded exponential recovery
//! backoff (preventing 1 Hz `Failed <-> Recovering` thrash on persistent volume faults).

use super::fsm::{CaptureCoordinator, CoordinatorState};
use super::types::{
    CAPTURE_DIAGNOSTIC_EVENT_SCHEMA, CAPTURE_STATE_EVENT_SCHEMA, CaptureEventType, CapturePhase,
    CaptureStopRequest, DeleteSessionsResult, FailedDeleteSession, ReserveEnforcementOutcome,
    SESSION_DELETE_RESULT_SCHEMA,
};
use crate::recovery::StagingRecoveryManager;
use crate::util::{is_canonical_session_relative_dir, now_rfc3339_utc};
use crate::volume::{ReleasedMountObservation, VolumeAdmission};
use crate::{RecoveryManager, RecoveryReport, StorageError, StorageResult, VolumeManager};
use miro_ego_core::CoreError;
use miro_ego_core::ids::is_valid_uuid_v7;
use miro_ego_core::sys::clock::monotonic_ns;
use miro_ego_core::sys::fs::{
    fstat, fstatat_nofollow, fsync_dir_fd, is_exfat_or_msdos, open_directory_safe, openat_retry,
    read_bounded_json, remove_dir_tree_pinned, unlinkat_retry,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const RECOVERY_BACKOFF_BASE_SECS: u64 = 2;
const RECOVERY_BACKOFF_MAX_SECS: u64 = 30;

struct VolumeAdmissionBusyGuard<'a> {
    state: &'a Mutex<CoordinatorState>,
    cv: &'a Condvar,
    active: bool,
}

impl<'a> VolumeAdmissionBusyGuard<'a> {
    fn new(state: &'a Mutex<CoordinatorState>, cv: &'a Condvar) -> Self {
        Self {
            state,
            cv,
            active: true,
        }
    }

    fn release_now(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut guard) = self.state.lock() {
                guard.volume_admission_in_progress = false;
                self.cv.notify_all();
            } else if let Err(poisoned) = self.state.lock() {
                let mut guard = poisoned.into_inner();
                guard.volume_admission_in_progress = false;
                self.cv.notify_all();
            }
        }
    }

    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for VolumeAdmissionBusyGuard<'_> {
    fn drop(&mut self) {
        self.release_now();
    }
}

impl CaptureCoordinator {
    /// Complete any interrupted `PendingDeleteIntent` left behind by power loss mid-batch-delete.
    fn finish_pending_delete_intent(&self) {
        let writable = self.volume.is_mounted_and_writable();
        if !writable {
            return;
        }
        let Some(intent) = self.receipts.peek_pending_delete_intent(writable) else {
            return;
        };
        let recordings_root = self.volume.paths().recordings_dir();
        let deleting_root = self.volume.paths().deleting_dir();
        let (recordings_root_fd, root_dev, on_exfat) = match open_directory_safe(&recordings_root) {
            Ok(dir) => match fstat(dir.as_raw_fd()) {
                Ok(st) => {
                    let exfat = is_exfat_or_msdos(dir.as_raw_fd()).unwrap_or(false);
                    (Some(dir), st.st_dev, exfat)
                }
                Err(_) => return,
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                let Ok(del_dir) = open_directory_safe(&deleting_root) else {
                    return;
                };
                match fstat(del_dir.as_raw_fd()) {
                    Ok(st) => (
                        None,
                        st.st_dev,
                        is_exfat_or_msdos(del_dir.as_raw_fd()).unwrap_or(false),
                    ),
                    Err(_) => return,
                }
            }
            Err(_) => return,
        };

        // Pin `deleting_root` BEFORE deleting any `rec_dir` (`STO-03`, `R2-STO-09`) so a planted
        // symlink at `.miro-ego/deleting` can neither direct removal outside the volume NOR leave
        // already-deleted recordings misreported in `failed_sessions`.
        let deleting_dir_fd = match open_directory_safe(&deleting_root) {
            Ok(del_dir) => match fstat(del_dir.as_raw_fd()) {
                Ok(st) if st.st_dev == root_dev => Some(del_dir),
                Ok(_) => {
                    let failed_sessions = intent
                        .targets
                        .into_iter()
                        .map(|(sid, _)| FailedDeleteSession {
                            session_id: sid,
                            error: "deleting directory crosses filesystem boundary".to_owned(),
                        })
                        .collect();
                    let res = DeleteSessionsResult {
                        schema: SESSION_DELETE_RESULT_SCHEMA.to_owned(),
                        deleted_session_ids: Vec::new(),
                        failed_sessions,
                    };
                    if let Ok(json_val) = serde_json::to_value(&res) {
                        let _ = self.receipts.commit_delete_sessions_bundle(
                            &intent.principal_id,
                            &intent.key,
                            &intent.request_hash,
                            json_val,
                            writable,
                        );
                    }
                    return;
                }
                Err(_) => {
                    let failed_sessions = intent
                        .targets
                        .into_iter()
                        .map(|(sid, _)| FailedDeleteSession {
                            session_id: sid,
                            error: "failed to stat deleting directory".to_owned(),
                        })
                        .collect();
                    let res = DeleteSessionsResult {
                        schema: SESSION_DELETE_RESULT_SCHEMA.to_owned(),
                        deleted_session_ids: Vec::new(),
                        failed_sessions,
                    };
                    if let Ok(json_val) = serde_json::to_value(&res) {
                        let _ = self.receipts.commit_delete_sessions_bundle(
                            &intent.principal_id,
                            &intent.key,
                            &intent.request_hash,
                            json_val,
                            writable,
                        );
                    }
                    return;
                }
            },
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(_) => {
                let failed_sessions = intent
                    .targets
                    .into_iter()
                    .map(|(sid, _)| FailedDeleteSession {
                        session_id: sid,
                        error: "deleting directory failed symlink or open check".to_owned(),
                    })
                    .collect();
                let res = DeleteSessionsResult {
                    schema: SESSION_DELETE_RESULT_SCHEMA.to_owned(),
                    deleted_session_ids: Vec::new(),
                    failed_sessions,
                };
                if let Ok(json_val) = serde_json::to_value(&res) {
                    let _ = self.receipts.commit_delete_sessions_bundle(
                        &intent.principal_id,
                        &intent.key,
                        &intent.request_hash,
                        json_val,
                        writable,
                    );
                }
                return;
            }
        };

        let mut deleted_ids = Vec::with_capacity(intent.targets.len());
        let mut forgotten_rels = Vec::with_capacity(intent.targets.len());
        let mut failed_sessions = Vec::new();
        let mut touched_date_segments: HashSet<String> = HashSet::new();
        let mut encountered_transient_io_err = false;
        let mut iter = intent.targets.into_iter();
        while let Some((sid, rel)) = iter.next() {
            let abort_remaining =
                |failed: &mut Vec<FailedDeleteSession>,
                 remaining: &mut std::vec::IntoIter<(String, String)>| {
                    for (rem_sid, _) in remaining {
                        failed.push(FailedDeleteSession {
                            session_id: rem_sid,
                            error: "aborted after earlier session deletion failure".to_owned(),
                        });
                    }
                };
            let Some((day_seg, leaf_seg)) = rel.split_once('/') else {
                failed_sessions.push(FailedDeleteSession {
                    session_id: sid,
                    error: "refusing to delete invalid pending delete target".to_owned(),
                });
                abort_remaining(&mut failed_sessions, &mut iter);
                break;
            };
            if !is_valid_uuid_v7(&sid) || !is_canonical_session_relative_dir(&rel) {
                failed_sessions.push(FailedDeleteSession {
                    session_id: sid,
                    error: "refusing to delete invalid pending delete target".to_owned(),
                });
                abort_remaining(&mut failed_sessions, &mut iter);
                break;
            }
            let (Ok(c_day), Ok(c_leaf), Ok(c_sid)) = (
                CString::new(day_seg),
                CString::new(leaf_seg),
                CString::new(sid.as_str()),
            ) else {
                failed_sessions.push(FailedDeleteSession {
                    session_id: sid,
                    error: "refusing to delete invalid pending delete target".to_owned(),
                });
                abort_remaining(&mut failed_sessions, &mut iter);
                break;
            };

            let mut rec_removed = true;
            if let Some(ref root_fd) = recordings_root_fd {
                let day_dir_opt = match openat_retry(
                    root_fd.as_raw_fd(),
                    &c_day,
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                ) {
                    Ok(day_dir) => match fstat(day_dir.as_raw_fd()) {
                        Ok(dst) if dst.st_dev == root_dev => Some(day_dir),
                        Ok(_) => {
                            failed_sessions.push(FailedDeleteSession {
                                session_id: sid,
                                error: "parent date directory failed symlink or st_dev check"
                                    .to_owned(),
                            });
                            abort_remaining(&mut failed_sessions, &mut iter);
                            break;
                        }
                        Err(err) => {
                            if is_transient_delete_io_error(&err) {
                                encountered_transient_io_err = true;
                            }
                            failed_sessions.push(FailedDeleteSession {
                                session_id: sid,
                                error: format!("failed to stat parent date directory: {err}"),
                            });
                            abort_remaining(&mut failed_sessions, &mut iter);
                            break;
                        }
                    },
                    Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                    Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                        failed_sessions.push(FailedDeleteSession {
                            session_id: sid,
                            error: "parent date directory failed symlink or st_dev check"
                                .to_owned(),
                        });
                        abort_remaining(&mut failed_sessions, &mut iter);
                        break;
                    }
                    Err(err) => {
                        if is_transient_delete_io_error(&err) {
                            encountered_transient_io_err = true;
                        }
                        failed_sessions.push(FailedDeleteSession {
                            session_id: sid,
                            error: format!("failed to open parent date directory: {err}"),
                        });
                        abort_remaining(&mut failed_sessions, &mut iter);
                        break;
                    }
                };
                if let Some(day_dir) = day_dir_opt {
                    match fstatat_nofollow(day_dir.as_raw_fd(), &c_leaf) {
                        Ok(meta) => {
                            if (meta.st_mode & libc::S_IFMT) != libc::S_IFDIR
                                || meta.st_dev != root_dev
                            {
                                failed_sessions.push(FailedDeleteSession {
                                    session_id: sid,
                                    error: "session directory failed symlink or st_dev check"
                                        .to_owned(),
                                });
                                abort_remaining(&mut failed_sessions, &mut iter);
                                break;
                            }
                            match remove_dir_tree_pinned(day_dir.as_raw_fd(), &c_leaf, root_dev) {
                                Ok(()) => {
                                    rec_removed = true;
                                    touched_date_segments.insert(day_seg.to_owned());
                                }
                                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                    rec_removed = true;
                                }
                                Err(err) => {
                                    if is_transient_delete_io_error(&err) {
                                        encountered_transient_io_err = true;
                                    }
                                    failed_sessions.push(FailedDeleteSession {
                                        session_id: sid,
                                        error: format!("failed to remove session directory: {err}"),
                                    });
                                    abort_remaining(&mut failed_sessions, &mut iter);
                                    break;
                                }
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::NotFound => {
                            rec_removed = true;
                        }
                        Err(err) => {
                            if is_transient_delete_io_error(&err) {
                                encountered_transient_io_err = true;
                            }
                            failed_sessions.push(FailedDeleteSession {
                                session_id: sid,
                                error: format!("failed to stat session directory: {err}"),
                            });
                            abort_remaining(&mut failed_sessions, &mut iter);
                            break;
                        }
                    }
                }
            }

            if let Some(ref del_dir) = deleting_dir_fd {
                match fstatat_nofollow(del_dir.as_raw_fd(), &c_sid) {
                    Ok(tmeta) => {
                        if (tmeta.st_mode & libc::S_IFMT) != libc::S_IFDIR
                            || tmeta.st_dev != root_dev
                        {
                            if rec_removed {
                                forgotten_rels.push(rel);
                            }
                            failed_sessions.push(FailedDeleteSession {
                                session_id: sid,
                                error: "staged trash directory failed symlink or st_dev check"
                                    .to_owned(),
                            });
                            abort_remaining(&mut failed_sessions, &mut iter);
                            break;
                        }
                        match remove_dir_tree_pinned(del_dir.as_raw_fd(), &c_sid, root_dev) {
                            Ok(()) => {}
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                            Err(err) => {
                                if is_transient_delete_io_error(&err) {
                                    encountered_transient_io_err = true;
                                }
                                if rec_removed {
                                    forgotten_rels.push(rel);
                                }
                                failed_sessions.push(FailedDeleteSession {
                                    session_id: sid,
                                    error: format!(
                                        "failed to remove staged trash directory: {err}"
                                    ),
                                });
                                abort_remaining(&mut failed_sessions, &mut iter);
                                break;
                            }
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        if is_transient_delete_io_error(&err) {
                            encountered_transient_io_err = true;
                        }
                        if rec_removed {
                            forgotten_rels.push(rel);
                        }
                        failed_sessions.push(FailedDeleteSession {
                            session_id: sid,
                            error: format!("failed to stat staged trash directory: {err}"),
                        });
                        abort_remaining(&mut failed_sessions, &mut iter);
                        break;
                    }
                }
            }

            forgotten_rels.push(rel);
            deleted_ids.push(sid);
        }

        let mut removed_any_parent = false;
        if let Some(ref root_fd) = recordings_root_fd {
            // STO-06: Remove empty `<date>/` dirs and sync non-empty ones strictly via pinned `root_fd`.
            for day_seg in &touched_date_segments {
                let Ok(c_day) = CString::new(day_seg.as_str()) else {
                    continue;
                };
                let Ok(day_st) = fstatat_nofollow(root_fd.as_raw_fd(), &c_day) else {
                    continue;
                };
                if (day_st.st_mode & libc::S_IFMT) != libc::S_IFDIR || day_st.st_dev != root_dev {
                    continue;
                }
                match unlinkat_retry(root_fd.as_raw_fd(), &c_day, libc::AT_REMOVEDIR) {
                    Ok(()) => {
                        removed_any_parent = true;
                    }
                    Err(_) => {
                        if !on_exfat
                            && let Ok(day_dir) = openat_retry(
                                root_fd.as_raw_fd(),
                                &c_day,
                                libc::O_RDONLY
                                    | libc::O_DIRECTORY
                                    | libc::O_NOFOLLOW
                                    | libc::O_CLOEXEC,
                            )
                            && fstat(day_dir.as_raw_fd()).is_ok_and(|st| st.st_dev == root_dev)
                        {
                            let _ = fsync_dir_fd(&day_dir);
                        }
                    }
                }
            }
        }
        let mut synced_fs = false;
        if let Some(ref root_fd) = recordings_root_fd
            && (removed_any_parent || (on_exfat && !touched_date_segments.is_empty()))
        {
            let _ = fsync_dir_fd(root_fd);
            synced_fs = true;
        }
        if let Some(ref del_fd) = deleting_dir_fd
            && !(on_exfat && synced_fs)
        {
            let _ = fsync_dir_fd(del_fd);
        }
        if !forgotten_rels.is_empty() && self.catalog.forget_paths(&forgotten_rels).is_err() {
            let _ = self.catalog.forget_paths_in_memory(&forgotten_rels);
        }

        // STO-10: On transient storage I/O errors, keep `pending_delete` intact on disk so the
        // next startup/remount recovery retries instead of locking in a permanent partial failure.
        if encountered_transient_io_err {
            return;
        }
        let res = DeleteSessionsResult {
            schema: SESSION_DELETE_RESULT_SCHEMA.to_owned(),
            deleted_session_ids: deleted_ids,
            failed_sessions,
        };
        if let Ok(json_val) = serde_json::to_value(&res) {
            let _ = self.receipts.commit_delete_sessions_bundle(
                &intent.principal_id,
                &intent.key,
                &intent.request_hash,
                json_val,
                writable,
            );
        }
    }

    /// Run crash prefix recovery on startup (`Idle -> Recovering -> Idle`).
    pub fn recover_on_startup(&self) -> StorageResult<RecoveryReport> {
        let maintenance_lock = self.acquire_shared_maintenance_lock()?;
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if (guard.phase != CapturePhase::Idle && guard.phase != CapturePhase::Failed)
                || guard.safe_swap_in_progress
                || guard.volume_admission_in_progress
            {
                return Err(guard.busy_error("run crash recovery"));
            }
            if guard.volume_released || self.volume.is_volume_released() {
                return Err(StorageError::conflict(
                    "volume_released",
                    "cannot run crash recovery while recording volume is released for safe swap",
                ));
            }
            guard.transition(CapturePhase::Recovering)?;
            self.phase_cv.notify_all();
        }

        self.receipts
            .ensure_loaded_from_disk(self.volume.is_mounted_and_writable());
        self.finish_pending_delete_intent();

        let recovery_mgr = StagingRecoveryManager::new(
            self.volume.paths().clone(),
            self.config.recovery_defaults(),
            Some(Arc::clone(&self.catalog)),
        );
        let result = recovery_mgr.recover_staging();

        let (epoch, rev) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            match &result {
                Ok(_) => {
                    guard.last_failure_reason = None;
                    guard.recovery_failure_streak = 0;
                    guard.next_recovery_retry_at = None;
                    let _ = guard.transition(CapturePhase::Idle);
                }
                Err(err) => {
                    guard.last_failure_reason = Some(err.to_string());
                    let streak = guard.recovery_failure_streak.saturating_add(1);
                    guard.recovery_failure_streak = streak;
                    let delay_secs = RECOVERY_BACKOFF_BASE_SECS
                        .saturating_mul(1_u64 << streak.saturating_sub(1).min(4))
                        .min(RECOVERY_BACKOFF_MAX_SECS);
                    guard.next_recovery_retry_at =
                        Some(Instant::now() + Duration::from_secs(delay_secs));
                    let _ = guard.transition(CapturePhase::Failed);
                }
            }
            self.phase_cv.notify_all();
            (guard.authority_epoch.clone(), guard.source_revision)
        };
        drop(maintenance_lock);

        if let Ok(ref report) = result
            && (report.recovered > 0 || report.quarantined > 0)
        {
            self.events.emit(
                &epoch,
                rev,
                CaptureEventType::Diagnostic,
                None,
                json!({
                    "schema": CAPTURE_DIAGNOSTIC_EVENT_SCHEMA,
                    "diagnostic": {
                        "code": "staging_recovery_completed",
                        "severity": "info",
                        "message": format!(
                            "scanned {} interrupted captures: {} recovered, {} quarantined",
                            report.scanned, report.recovered, report.quarantined
                        ),
                        "at": now_rfc3339_utc(),
                        "recoverable": true,
                    }
                }),
            );
        }
        result
    }

    /// Explicitly recover the coordinator FSM from `Failed` back to `Idle` once faults clear.
    pub fn recover_from_failure(&self) -> StorageResult<CapturePhase> {
        let (prev_adm, prev_vid, was_released) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.phase != CapturePhase::Failed {
                return Ok(guard.phase);
            }
            if guard.safe_swap_in_progress || guard.volume_admission_in_progress {
                return Err(guard.busy_error("recover from failure"));
            }
            guard.volume_admission_in_progress = true;
            guard.recovery_failure_streak = 0;
            guard.next_recovery_retry_at = None;
            guard.saw_unmount_since_release = false;
            self.phase_cv.notify_all();
            (
                guard.admission.clone(),
                guard.active_volume_id.clone(),
                guard.volume_released,
            )
        };
        let mut busy_guard = VolumeAdmissionBusyGuard::new(&self.state, &self.phase_cv);

        self.volume.set_volume_released(false);
        let prev_binding = if was_released {
            None
        } else {
            prev_adm.as_ref().map(|p| {
                (
                    p.volume_id.as_str(),
                    p.device_id,
                    p.mount_identity.as_str(),
                    p.generation_id.as_str(),
                )
            })
        };
        let admitted = self.volume.admit(prev_binding).ok();
        let writable = admitted.as_ref().is_some_and(|a| a.writable);
        let new_vid = admitted.as_ref().map(|a| a.volume_id.clone());
        let volume_changed = match (&prev_vid, &new_vid) {
            (Some(old_v), Some(new_v)) => old_v != new_v,
            _ => false,
        };
        let generation_changed = was_released
            || match (&prev_adm, &admitted) {
                (Some(p), Some(a)) => {
                    p.volume_id != a.volume_id || p.generation_id != a.generation_id
                }
                (None, Some(_)) => true,
                _ => false,
            };
        if let Some(ref vid) = new_vid {
            self.receipts
                .bind_volume_with_reload(Some(vid), writable, generation_changed);
        } else {
            self.receipts.ensure_loaded_from_disk(writable);
        }
        if admitted.is_some() {
            let _ = self.catalog.reconcile();
        }

        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.phase != CapturePhase::Failed {
                return Ok(guard.phase);
            }
            guard.last_failure_reason = None;
            guard.volume_released = false;
            guard.released_mount_signature = None;
            guard.saw_unmount_since_release = false;
            guard.last_failed_released_mount_identity = None;
            guard.volume_admission_in_progress = false;
            busy_guard.disarm();
            if volume_changed {
                guard.retained_unsuccessful = None;
            }
            if new_vid.is_some() {
                guard.active_volume_id = new_vid;
            }
            guard.admission = admitted;
            guard.transition(CapturePhase::Idle)?;
            self.phase_cv.notify_all();
        }

        if writable {
            let _ = self.recover_on_startup();
        }
        Ok(CapturePhase::Idle)
    }

    /// Re-admit a remounted or newly inserted volume, isolating cross-card state, reconciling
    /// the catalog, running crash recovery when recovering from a released/swapped/failed volume,
    /// and atomically invalidating any prior safe-swap handoff receipt.
    pub fn refresh_volume_admission(&self) -> StorageResult<VolumeAdmission> {
        {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.is_busy_for_ops() || guard.phase == CapturePhase::Closing {
                return Err(guard.busy_error("refresh volume admission"));
            }
            guard.recovery_failure_streak = 0;
            guard.next_recovery_retry_at = None;
            guard.last_failed_released_mount_identity = None;
        }
        self.reconcile_and_admit_volume(false, None)
    }

    fn reconcile_and_admit_volume(
        &self,
        run_recovery_always: bool,
        attempted_mount_identity: Option<String>,
    ) -> StorageResult<VolumeAdmission> {
        let (prev, prev_vid, was_released, was_failed) = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.is_busy_for_ops() || guard.phase == CapturePhase::Closing {
                return Err(guard.busy_error("refresh volume admission"));
            }
            guard.volume_admission_in_progress = true;
            // R2-STO-02: Do NOT clear `saw_unmount_since_release` or `volume_released`
            // until `self.volume.admit()` succeeds; otherwise transient udev delays wedge
            // auto-recovery and invalid swapped cards momentarily un-release `/data`!
            self.phase_cv.notify_all();
            (
                guard.admission.clone(),
                guard.active_volume_id.clone(),
                guard.volume_released,
                guard.phase == CapturePhase::Failed,
            )
        };
        let mut busy_guard = VolumeAdmissionBusyGuard::new(&self.state, &self.phase_cv);

        let prev_binding = if was_released || was_failed {
            None
        } else {
            prev.as_ref().map(|p| {
                (
                    p.volume_id.as_str(),
                    p.device_id,
                    p.mount_identity.as_str(),
                    p.generation_id.as_str(),
                )
            })
        };
        let admitted = match self.volume.admit_and_clear_released(prev_binding) {
            Ok(adm) => adm,
            Err(err) => {
                if (was_released || was_failed || prev.is_none())
                    && let Ok(mut guard) = self.state.lock()
                {
                    let streak = guard.recovery_failure_streak.saturating_add(1);
                    guard.recovery_failure_streak = streak;
                    let delay_secs = RECOVERY_BACKOFF_BASE_SECS
                        .saturating_mul(1_u64 << streak.saturating_sub(1).min(4))
                        .min(RECOVERY_BACKOFF_MAX_SECS);
                    guard.next_recovery_retry_at =
                        Some(Instant::now() + Duration::from_secs(delay_secs));
                    if let Some(mnt_id) = attempted_mount_identity {
                        guard.last_failed_released_mount_identity = Some(mnt_id);
                    }
                }
                return Err(err);
            }
        };

        let volume_changed = prev_vid
            .as_deref()
            .is_some_and(|old_vid| old_vid != admitted.volume_id);
        let generation_changed = was_released
            || was_failed
            || prev.as_ref().is_none_or(|p| {
                p.volume_id != admitted.volume_id || p.generation_id != admitted.generation_id
            });
        self.receipts.bind_volume_with_reload(
            Some(&admitted.volume_id),
            admitted.writable,
            generation_changed,
        );
        if generation_changed {
            self.receipts.set_safe_swap(None, admitted.writable);
        }
        if generation_changed || volume_changed {
            let _ = self.catalog.reconcile();
        }

        // Observe runtime strictly OUTSIDE `self.state.lock()` so slow backend/RPC calls
        // never block concurrent status/focus/FSM operations!
        let runtime_json = if was_failed {
            Some(self.backend.runtime_observation().to_openapi_runtime_json())
        } else {
            None
        };

        let snap_info = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if guard.phase.is_busy() || guard.phase == CapturePhase::Closing {
                return Err(guard.busy_error("commit volume admission"));
            }
            if volume_changed {
                guard.retained_unsuccessful = None;
            }
            guard.active_volume_id = Some(admitted.volume_id.clone());
            guard.admission = Some(admitted.clone());
            guard.volume_released = false;
            guard.released_mount_signature = None;
            guard.saw_unmount_since_release = false;
            guard.last_failed_released_mount_identity = None;
            guard.recovery_failure_streak = 0;
            guard.next_recovery_retry_at = None;
            guard.last_failure_reason = None;
            guard.volume_admission_in_progress = false;
            busy_guard.disarm();
            if guard.phase == CapturePhase::Failed {
                guard.transition(CapturePhase::Idle)?;
                self.phase_cv.notify_all();
                let rt = runtime_json.unwrap_or_else(|| json!({}));
                let snap = self.build_status_snapshot_locked(&guard, rt);
                Some((guard.authority_epoch.clone(), guard.source_revision, snap))
            } else {
                self.phase_cv.notify_all();
                guard.bump_revision();
                None
            }
        };

        if let Some((epoch, rev, snap)) = snap_info {
            self.events.emit(
                &epoch,
                rev,
                CaptureEventType::Snapshot,
                None,
                serde_json::to_value(&snap.snapshot).unwrap_or(Value::Null),
            );
        }

        if admitted.writable && (run_recovery_always || volume_changed || was_failed) {
            let _ = self.recover_on_startup();
        }

        Ok(admitted)
    }

    /// Poll the active capture handle for asynchronous background failures (encoder/camera/sink
    /// crash), immediately aborting the handle, releasing `maintenance.lock`, quarantining any
    /// partial staging directory, transitioning to `Idle` (or `Failed` on `media_lost`), and
    /// committing `retained_unsuccessful` + SSE events.
    pub fn poll_active_failure(&self) -> StorageResult<bool> {
        let extracted = {
            let mut guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            if !matches!(guard.phase, CapturePhase::Recording | CapturePhase::Paused) {
                return Ok(false);
            }
            let failure = guard
                .active
                .as_ref()
                .and_then(|ctx| ctx.handle.as_ref())
                .and_then(|h| h.take_failure());
            let Some((code, msg)) = failure else {
                return Ok(false);
            };
            let ctx = guard.active.as_mut().ok_or_else(|| {
                StorageError::conflict("invalid_state", "missing active session context")
            })?;
            let handle = ctx.handle.take();
            let progress = ctx.snapshot_progress(
                handle
                    .as_ref()
                    .map(|h| h.progress())
                    .unwrap_or(ctx.last_progress),
            );
            ctx.recording_stage = "finalizing".to_owned();
            ctx.last_progress = progress;
            let meta = ctx.metadata_snapshot();
            guard.transition(CapturePhase::Stopping)?;
            self.phase_cv.notify_all();
            let stop_epoch = guard.authority_epoch.clone();
            let stop_rev = guard.source_revision;
            (meta, handle, progress, code, msg, stop_epoch, stop_rev)
        };

        let (meta, handle, progress, code, msg, stop_epoch, stop_rev) = extracted;
        self.events.emit(
            &stop_epoch,
            stop_rev,
            CaptureEventType::State,
            Some(meta.session_id.clone()),
            json!({
                "schema": CAPTURE_STATE_EVENT_SCHEMA,
                "state": "finalizing",
                "volume_id": meta.admission.volume_id,
                "generation_id": meta.admission.generation_id,
            }),
        );
        if let Some(h) = handle {
            h.abort();
        }
        let media_lost = !self.volume.is_mounted_and_writable_live();
        let _ = self
            .record_unsuccessful_stop(&meta, progress, "failed", &code, &msg, media_lost, false);
        Ok(true)
    }

    /// Check whether an active capture timer has expired (or an active background failure occurred)
    /// and trigger normal stop/seal if expired.
    pub fn poll_capture_timer(&self) -> StorageResult<bool> {
        if self.poll_active_failure()? {
            return Ok(false);
        }
        let expired = {
            let now_ns = monotonic_ns().unwrap_or(0);
            let guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            guard.phase == CapturePhase::Recording
                && guard
                    .active
                    .as_ref()
                    .and_then(|ctx| ctx.timer_deadline_ns)
                    .is_some_and(|deadline| now_ns >= deadline)
        };
        if !expired {
            return Ok(false);
        }
        let _ = self.stop_capture(CaptureStopRequest::user(), None)?;
        Ok(true)
    }

    /// Enforce storage reserve thresholds during active capture (refreshing cached
    /// `remaining_bytes` at 1 Hz), evict idle `AuditLogger` descriptors, and auto-recover
    /// from `Failed` / `volume_released` with bounded exponential backoff on persistent faults.
    pub fn enforce_storage_reserve(&self) -> StorageResult<ReserveEnforcementOutcome> {
        if let Ok(guard) = self.audit_logger.lock()
            && let Some(audit) = guard.as_ref()
        {
            audit.evict_idle_handle();
        }

        let _ = self.poll_active_failure()?;

        let (
            phase,
            volume_released,
            busy_for_ops,
            released_sig,
            mut saw_unmount,
            has_admission,
            active_session_id,
            mut next_retry_at,
            last_failed_mnt_id,
        ) = {
            let guard = self
                .state
                .lock()
                .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
            (
                guard.phase,
                guard.volume_released || self.volume.is_volume_released(),
                guard.is_busy_for_ops(),
                guard.released_mount_signature.clone(),
                guard.saw_unmount_since_release,
                guard.admission.is_some(),
                guard.active.as_ref().map(|a| a.session_id.clone()),
                guard.next_recovery_retry_at,
                guard.last_failed_released_mount_identity.clone(),
            )
        };

        if !matches!(phase, CapturePhase::Recording | CapturePhase::Paused) {
            if !busy_for_ops && phase != CapturePhase::Closing {
                if phase == CapturePhase::Failed || volume_released {
                    // STO-06 / R2-STO-02: While `volume_released == true`, monitor unmount/remount
                    // strictly via `/proc/self/mountinfo` (+ kernel `POLLPRI`/`IN_UNMOUNT`) without
                    // opening `/data`, preventing `umount /data` `EBUSY` races during `SafeSwap`
                    // and exponential-backoff periods for rejected cards.
                    let mut passive_mount_identity: Option<String> = None;
                    if volume_released {
                        let old_mnt = released_sig.as_ref().map(|(_, _, m)| m.as_str());
                        match self.volume.observe_released_mount(old_mnt) {
                            ReleasedMountObservation::Mounted { mount_identity } => {
                                let same_released_mount = !saw_unmount
                                    && old_mnt.is_some_and(|old| old == mount_identity);
                                if same_released_mount {
                                    return Ok(ReserveEnforcementOutcome::Healthy);
                                }
                                let same_failed_mount = last_failed_mnt_id
                                    .as_deref()
                                    .is_some_and(|prev_failed| prev_failed == mount_identity);
                                if same_failed_mount {
                                    let backoff_elapsed = next_retry_at
                                        .is_none_or(|deadline| Instant::now() >= deadline);
                                    if !backoff_elapsed {
                                        return Ok(ReserveEnforcementOutcome::Healthy);
                                    }
                                } else if last_failed_mnt_id.is_some() {
                                    if let Ok(mut guard) = self.state.lock() {
                                        guard.recovery_failure_streak = 0;
                                        guard.next_recovery_retry_at = None;
                                        guard.last_failed_released_mount_identity = None;
                                    }
                                    next_retry_at = None;
                                }
                                passive_mount_identity = Some(mount_identity);
                            }
                            ReleasedMountObservation::Remounted { mount_identity } => {
                                saw_unmount = true;
                                next_retry_at = None;
                                if let Ok(mut guard) = self.state.lock() {
                                    guard.saw_unmount_since_release = true;
                                    guard.recovery_failure_streak = 0;
                                    guard.next_recovery_retry_at = None;
                                    guard.last_failed_released_mount_identity = None;
                                }
                                passive_mount_identity = Some(mount_identity);
                            }
                            ReleasedMountObservation::Unmounted => {
                                if let Ok(mut guard) = self.state.lock() {
                                    guard.saw_unmount_since_release = true;
                                    guard.recovery_failure_streak = 0;
                                    guard.next_recovery_retry_at = None;
                                    guard.last_failed_released_mount_identity = None;
                                }
                                return Ok(ReserveEnforcementOutcome::Healthy);
                            }
                            ReleasedMountObservation::Unsupported => {
                                // Non-mountpoint test/mock probe: fall through to `probe_raw_volume`.
                            }
                        }
                    }

                    match self.volume.probe_raw_volume() {
                        Some(cap) if cap.mounted && cap.writable && !cap.read_only => {
                            let mount_id_or_dev_changed = match &released_sig {
                                None => false,
                                Some((_, old_dev, old_mnt)) => {
                                    cap.device_id != *old_dev || cap.mount_identity != *old_mnt
                                }
                            };
                            // Avoid opening `/data/.miro-ego/volume.json` every 1 Hz tick while
                            // logically released for `SafeSwap` on the unchanged mount generation;
                            // only inspect `volume.json` once mount identity changes or after unmount.
                            let disk_vid =
                                if volume_released && !saw_unmount && !mount_id_or_dev_changed {
                                    None
                                } else {
                                    read_bounded_json::<crate::volume::VolumeMetadata>(
                                        &self.volume.paths().volume_metadata_file(),
                                        8 * 1024,
                                        8,
                                    )
                                    .ok()
                                    .map(|m| m.volume_id)
                                };
                            let mount_changed = mount_id_or_dev_changed
                                || match &released_sig {
                                    None => false,
                                    Some((old_vid, _, _)) => {
                                        disk_vid.as_deref().is_some_and(|v| v != old_vid)
                                    }
                                };
                            let current_mnt_id = passive_mount_identity
                                .unwrap_or_else(|| cap.mount_identity.clone());
                            let changed_since_last_failure = last_failed_mnt_id
                                .as_deref()
                                .is_some_and(|prev_failed| prev_failed != current_mnt_id);
                            if changed_since_last_failure {
                                if let Ok(mut guard) = self.state.lock() {
                                    guard.recovery_failure_streak = 0;
                                    guard.next_recovery_retry_at = None;
                                    guard.last_failed_released_mount_identity = None;
                                }
                                next_retry_at = None;
                            }
                            let backoff_elapsed =
                                next_retry_at.is_none_or(|deadline| Instant::now() >= deadline);
                            let should_attempt = if volume_released {
                                (saw_unmount || mount_changed) && backoff_elapsed
                            } else {
                                // `phase == CapturePhase::Failed`: honor backoff unless the
                                // mount/device actually changed since the last failed attempt.
                                backoff_elapsed || changed_since_last_failure
                            };
                            if should_attempt {
                                let _ = self.reconcile_and_admit_volume(true, Some(current_mnt_id));
                            }
                        }
                        _ => {
                            if let Ok(mut guard) = self.state.lock() {
                                guard.saw_unmount_since_release = true;
                                guard.recovery_failure_streak = 0;
                                guard.next_recovery_retry_at = None;
                                guard.last_failed_released_mount_identity = None;
                            }
                        }
                    }
                } else if phase == CapturePhase::Idle
                    && !has_admission
                    && self.volume.is_raw_mounted_and_writable()
                {
                    let backoff_elapsed =
                        next_retry_at.is_none_or(|deadline| Instant::now() >= deadline);
                    if backoff_elapsed {
                        let _ = self.reconcile_and_admit_volume(true, None);
                    }
                }
            }
            return Ok(ReserveEnforcementOutcome::Healthy);
        }

        let Some(session_id) = active_session_id else {
            return Ok(ReserveEnforcementOutcome::Healthy);
        };

        let reserve = self.volume.check_reserve()?;
        if let Some(rec_budget) = &reserve.recording
            && let Ok(mut guard) = self.state.lock()
        {
            if let Some(ctx) = guard.active.as_mut() {
                ctx.admission.available_bytes = rec_budget.available_bytes;
            }
            if let Some(adm) = guard.admission.as_mut() {
                adm.available_bytes = rec_budget.available_bytes;
            }
        }
        if reserve.ok {
            return Ok(ReserveEnforcementOutcome::Healthy);
        }

        if !reserve.writable {
            let extracted = {
                let mut guard = self
                    .state
                    .lock()
                    .map_err(|_| StorageError::Core(CoreError::poisoned("coordinator_state")))?;
                if !matches!(guard.phase, CapturePhase::Recording | CapturePhase::Paused) {
                    None
                } else if let Some(ctx) = guard.active.as_mut() {
                    let handle = ctx.handle.take();
                    let progress = ctx.snapshot_progress(
                        handle
                            .as_ref()
                            .map(|h| h.progress())
                            .unwrap_or(ctx.last_progress),
                    );
                    ctx.recording_stage = "finalizing".to_owned();
                    ctx.last_progress = progress;
                    let meta = ctx.metadata_snapshot();
                    let _ = guard.transition(CapturePhase::Stopping);
                    self.phase_cv.notify_all();
                    Some((meta, handle, progress))
                } else {
                    None
                }
            };
            if let Some((meta, handle, progress)) = extracted {
                if let Some(h) = handle {
                    h.abort();
                }
                let _ = self.record_unsuccessful_stop(
                    &meta,
                    progress,
                    "failed",
                    "media_lost",
                    &reserve.message,
                    true,
                    false,
                );
            }
            return Ok(ReserveEnforcementOutcome::FailedMediaLost {
                session_id,
                reason: reserve.message,
            });
        }

        let _ = self.stop_capture(CaptureStopRequest::user(), None)?;
        Ok(ReserveEnforcementOutcome::StoppedForReserve {
            session_id,
            reason: reserve.message,
        })
    }
}

/// Classify storage I/O errors that are potentially transient across a remount/retry so
/// `finish_pending_delete_intent` keeps `pending_delete` intact on disk rather than locking
/// in a partial failure receipt (STO-10).
fn is_transient_delete_io_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(
            libc::ENOSPC
                | libc::EROFS
                | libc::EIO
                | libc::EDQUOT
                | libc::EACCES
                | libc::EBUSY
                | libc::ESTALE
                | libc::ENODEV
                | libc::EAGAIN
        )
    )
}
