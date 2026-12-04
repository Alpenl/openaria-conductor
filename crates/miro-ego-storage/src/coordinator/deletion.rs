//! Crash-atomic trash-staged `deleteSessions` (`recordings/<sid>` -> `.miro-ego/deleting/<sid>`)
//! with continuation DAG validation, single-batch `catalog.forget_paths` WAL commit, and
//! pre-unlink idempotency receipt persistence.

use super::fsm::{CaptureCoordinator, IdempotencyReplayPolicy};
use super::receipts::{InFlightRegistration, PendingDeleteIntent};
use super::types::{
    CapturePhase, DeleteSessionsRequest, DeleteSessionsResult, FailedDeleteSession,
    IdempotentOutcome, MAX_DELETE_BATCH_SIZE, SESSION_DELETE_REQUEST_SCHEMA,
    SESSION_DELETE_RESULT_SCHEMA, request_fingerprint, validate_idempotency_key,
};
use crate::artifact_io::open_manifest;
use crate::catalog::IndexedSession;
use crate::util::{is_canonical_session_relative_dir, now_rfc3339_utc};
use crate::{StorageError, StorageResult, VolumeManager};
use miro_ego_core::CoreError;
use miro_ego_core::ids::{is_valid_sha256, is_valid_uuid_v7};
use miro_ego_core::sys::fs::{
    fstat, fstatat_nofollow, fsync_dir_fd, is_exfat_or_msdos, open_directory_safe, openat_retry,
    remove_dir_tree_pinned, renameat_retry, unlinkat_retry,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

/// RAII tracker ensuring `CaptureCoordinator::close()` waits until Phase C background trash
/// unlinks, directory fsyncs, handle leases, and maintenance locks finish cleanly (`API-03`).
struct PhaseCDeletionGuard<'a> {
    coordinator: &'a CaptureCoordinator,
}

impl Drop for PhaseCDeletionGuard<'_> {
    fn drop(&mut self) {
        let mut guard = match self.coordinator.state.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.phase_c_deletions_in_flight = guard.phase_c_deletions_in_flight.saturating_sub(1);
        self.coordinator.phase_cv.notify_all();
    }
}

impl CaptureCoordinator {
    /// Read-only lookup of a previously persisted `delete_sessions` idempotency receipt
    /// (e.g. across daemon restarts) without mutating coordinator state or acquiring delete locks.
    pub fn lookup_delete_sessions_idempotency(
        &self,
        req: &DeleteSessionsRequest,
        idempotency_key: &str,
        principal_id: &str,
    ) -> StorageResult<Option<DeleteSessionsResult>> {
        validate_idempotency_key(idempotency_key)?;
        let IdempotencyReplayPolicy::Allow { disk_allowed } =
            self.sync_volume_binding_before_idempotency(false)
        else {
            return Ok(None);
        };
        let volume_writable_hint = disk_allowed && self.volume.is_mounted_and_writable();
        let req_hash = request_fingerprint(req)?;
        let Some(cached) = self.receipts.lookup_idempotency(
            principal_id,
            "delete_sessions",
            idempotency_key,
            &req_hash,
            volume_writable_hint,
        )?
        else {
            return Ok(None);
        };
        let result: DeleteSessionsResult =
            serde_json::from_value(cached).map_err(|e| StorageError::Catalog {
                message: format!("corrupt cached delete receipt: {e}"),
            })?;
        Ok(Some(result))
    }

    /// Batch-delete explicitly selected sealed recordings with idempotency, digest preflight,
    /// continuation dependency enforcement, active-capture refusal, and empty date-dir cleanup.
    pub fn delete_sessions(
        &self,
        req: DeleteSessionsRequest,
        idempotency_key: &str,
    ) -> StorageResult<IdempotentOutcome<DeleteSessionsResult>> {
        self.delete_sessions_for_principal(req, idempotency_key, "")
    }

    /// Batch-delete explicitly selected sealed recordings scoped to `principal_id`.
    pub fn delete_sessions_for_principal(
        &self,
        req: DeleteSessionsRequest,
        idempotency_key: &str,
        principal_id: &str,
    ) -> StorageResult<IdempotentOutcome<DeleteSessionsResult>> {
        validate_idempotency_key(idempotency_key)?;
        if req.schema != SESSION_DELETE_REQUEST_SCHEMA {
            return Err(StorageError::invalid_input(
                "invalid_request",
                format!("delete request schema must be {SESSION_DELETE_REQUEST_SCHEMA}"),
            ));
        }
        if req.sessions.is_empty() || req.sessions.len() > MAX_DELETE_BATCH_SIZE {
            return Err(StorageError::invalid_input(
                "invalid_request",
                format!("sessions list must contain 1..={MAX_DELETE_BATCH_SIZE} items"),
            ));
        }

        let mut requested_ids = HashSet::with_capacity(req.sessions.len());
        for item in &req.sessions {
            if !is_valid_uuid_v7(&item.session_id) || !is_valid_sha256(&item.manifest_sha256) {
                return Err(StorageError::invalid_input(
                    "invalid_request",
                    "delete target requires canonical UUIDv7 session_id and 64-char sha256",
                ));
            }
            if !requested_ids.insert(item.session_id.clone()) {
                return Err(StorageError::invalid_input(
                    "duplicate_session_target",
                    "duplicate session_id in delete request",
                ));
            }
        }

        let replay_policy = self.sync_volume_binding_before_idempotency(false);
        let volume_writable_hint = matches!(
            replay_policy,
            IdempotencyReplayPolicy::Allow { disk_allowed: true }
        ) && self.volume.is_mounted_and_writable();
        let req_hash = request_fingerprint(&req)?;
        if matches!(replay_policy, IdempotencyReplayPolicy::Allow { .. })
            && let Some(cached) = self.receipts.lookup_idempotency(
                principal_id,
                "delete_sessions",
                idempotency_key,
                &req_hash,
                volume_writable_hint,
            )?
        {
            let result: DeleteSessionsResult =
                serde_json::from_value(cached).map_err(|e| StorageError::Catalog {
                    message: format!("corrupt cached delete receipt: {e}"),
                })?;
            return Ok(IdempotentOutcome {
                value: result,
                replayed: true,
            });
        }

        let inflight_leader = match self.inflight.acquire(
            principal_id,
            "delete_sessions",
            idempotency_key,
            &req_hash,
        )? {
            InFlightRegistration::Replayed(cached) => {
                let result: DeleteSessionsResult =
                    serde_json::from_value(cached).map_err(|e| StorageError::Catalog {
                        message: format!("corrupt replayed delete receipt: {e}"),
                    })?;
                return Ok(IdempotentOutcome {
                    value: result,
                    replayed: true,
                });
            }
            InFlightRegistration::Leader(leader) => {
                if matches!(replay_policy, IdempotencyReplayPolicy::Allow { .. })
                    && let Some(cached) = self.receipts.lookup_idempotency(
                        principal_id,
                        "delete_sessions",
                        idempotency_key,
                        &req_hash,
                        volume_writable_hint,
                    )?
                {
                    let result: DeleteSessionsResult = serde_json::from_value(cached.clone())
                        .map_err(|e| StorageError::Catalog {
                            message: format!("corrupt cached delete receipt: {e}"),
                        })?;
                    leader.succeed(cached);
                    return Ok(IdempotentOutcome {
                        value: result,
                        replayed: true,
                    });
                }
                leader
            }
        };

        let mut trash_names_to_unlink: Vec<String> = Vec::new();
        // Declared before `phase_c_maintenance_lock` / `phase_c_volume_lease` so reverse drop
        // order always releases leases/locks before signaling `close()` that Phase C drained.
        let mut phase_c_guard: Option<PhaseCDeletionGuard<'_>> = None;
        let mut phase_c_maintenance_lock = None;
        let mut phase_c_volume_lease = None;
        let run_res: StorageResult<(DeleteSessionsResult, Value)> =
            (|| {
                let maintenance_lock = self.acquire_shared_maintenance_lock()?;
                {
                    let mut guard = self.state.lock().map_err(|_| {
                        StorageError::Core(CoreError::poisoned("coordinator_state"))
                    })?;
                    if guard.phase != CapturePhase::Idle || guard.is_busy_for_ops() {
                        return Err(guard.busy_error("delete sessions"));
                    }
                    if guard.volume_released || self.volume.is_volume_released() {
                        return Err(StorageError::locked(
                            "volume_released",
                            "cannot delete sessions while recording volume is released",
                        ));
                    }
                    guard.transition(CapturePhase::Deleting)?;
                    self.phase_cv.notify_all();
                }

                let delete_outcome = self.execute_trash_staged_delete(
                    &req,
                    &requested_ids,
                    principal_id,
                    idempotency_key,
                    &req_hash,
                    &mut trash_names_to_unlink,
                );

                // Acquire a `VolumeHandleLease` before leaving `Deleting` so a concurrent
                // `SafeSwap` cannot declare `/data` released while Phase C unlinks trash dirs.
                if delete_outcome.is_ok() && !trash_names_to_unlink.is_empty() {
                    phase_c_volume_lease = self.try_acquire_open_handle_lease();
                }

                {
                    let mut guard = self.state.lock().map_err(|_| {
                        StorageError::Core(CoreError::poisoned("coordinator_state"))
                    })?;
                    // Register in-flight Phase C cleanup BEFORE leaving `Deleting` so a concurrent
                    // `CaptureCoordinator::close()` cannot observe an empty gap and return early (`API-03`).
                    if delete_outcome.is_ok()
                        && !trash_names_to_unlink.is_empty()
                        && phase_c_volume_lease.is_some()
                    {
                        guard.phase_c_deletions_in_flight =
                            guard.phase_c_deletions_in_flight.saturating_add(1);
                        phase_c_guard = Some(PhaseCDeletionGuard { coordinator: self });
                    }
                    if guard.phase == CapturePhase::Deleting {
                        let _ = guard.transition(CapturePhase::Idle);
                        self.phase_cv.notify_all();
                    }
                }
                if delete_outcome.is_ok() && !trash_names_to_unlink.is_empty() {
                    phase_c_maintenance_lock = Some(maintenance_lock);
                } else {
                    drop(maintenance_lock);
                }

                delete_outcome
            })();

        let (result, json_val) = match run_res {
            Ok(pair) => pair,
            Err(err) => {
                drop(phase_c_volume_lease);
                drop(phase_c_maintenance_lock);
                drop(phase_c_guard);
                inflight_leader.fail(&err);
                return Err(err);
            }
        };

        // Phase C: physically unlink `.miro-ego/deleting/<sid>` outside `Deleting` phase & catalog
        // lock, anchored strictly to `del_fd` via `remove_dir_tree_pinned` (`R2-STO-09`), while
        // STILL holding `VolumeHandleLease`, shared `maintenance.lock`, and `phase_c_guard` so
        // `SafeSwap`, exclusive deploy/maintenance, and `close()` cannot race `/data` unlinks.
        if phase_c_volume_lease.is_some() && !self.volume.is_volume_released() {
            let deleting_root = self.volume.paths().deleting_dir();
            if let Ok(del_fd) = open_directory_safe(&deleting_root)
                && let Ok(del_st) = fstat(del_fd.as_raw_fd())
            {
                let del_dev = del_st.st_dev;
                for sid in trash_names_to_unlink {
                    if self.volume.is_volume_released() {
                        break;
                    }
                    if let Ok(c_sid) = CString::new(sid.as_str()) {
                        let _ = remove_dir_tree_pinned(del_fd.as_raw_fd(), &c_sid, del_dev);
                    }
                }
                if !self.volume.is_volume_released() {
                    let _ = fsync_dir_fd(&del_fd);
                }
            }
        }
        drop(phase_c_volume_lease);
        drop(phase_c_maintenance_lock);
        drop(phase_c_guard);

        inflight_leader.succeed(json_val);
        Ok(IdempotentOutcome {
            value: result,
            replayed: false,
        })
    }

    fn execute_trash_staged_delete(
        &self,
        req: &DeleteSessionsRequest,
        requested_ids: &HashSet<String>,
        principal_id: &str,
        idempotency_key: &str,
        req_hash: &str,
        trash_names_to_unlink: &mut Vec<String>,
    ) -> StorageResult<(DeleteSessionsResult, Value)> {
        let mut resolved: HashMap<String, IndexedSession> =
            HashMap::with_capacity(req.sessions.len());
        let recordings_root = self.volume.paths().recordings_dir();
        let root_fd =
            open_directory_safe(&recordings_root).map_err(|err| StorageError::Unavailable {
                message: format!("recordings directory unavailable: {err}"),
            })?;
        let root_dev = fstat(root_fd.as_raw_fd())
            .map_err(|err| StorageError::io("recordings_stat", "fstat recordings root", err))?
            .st_dev;

        for target in &req.sessions {
            let entry = self
                .catalog
                .get_indexed_session(&target.session_id)?
                .ok_or_else(|| StorageError::NotFound {
                    session_id: target.session_id.clone(),
                })?;

            if !is_valid_uuid_v7(&entry.session_id)
                || !is_valid_sha256(&entry.manifest_sha256)
                || !is_canonical_session_relative_dir(&entry.relative_dir)
            {
                return Err(StorageError::integrity(
                    "unsafe_delete_target",
                    format!(
                        "catalog entry for session {} has non-canonical relative_dir or digest",
                        target.session_id
                    ),
                ));
            }

            if entry.manifest_sha256 != target.manifest_sha256 {
                return Err(StorageError::conflict(
                    "manifest_digest_mismatch",
                    format!("manifest_sha256 mismatch for session {}", target.session_id),
                ));
            }
            let disk_manifest = open_manifest(
                &recordings_root,
                &entry.relative_dir,
                Some(&entry.session_id),
            )?;
            if disk_manifest.sha256 != target.manifest_sha256 {
                return Err(StorageError::conflict(
                    "manifest_digest_mismatch",
                    format!(
                        "on-disk manifest digest mismatch for session {}",
                        target.session_id
                    ),
                ));
            }

            for child in self.catalog.continuations_of(&entry.session_id)? {
                if !requested_ids.contains(&child.session_id) {
                    return Err(StorageError::conflict(
                        "continuation_dependency",
                        format!(
                            "session {} cannot be deleted while continuation {} remains",
                            entry.session_id, child.session_id
                        ),
                    ));
                }
            }

            resolved.insert(entry.session_id.clone(), entry);
        }

        // Order deletions so continuations (higher take_sequence) are removed BEFORE predecessors.
        let mut ordered: Vec<IndexedSession> = resolved.into_values().collect();
        ordered.sort_by(|a, b| {
            b.take_sequence
                .cmp(&a.take_sequence)
                .then_with(|| b.session_id.cmp(&a.session_id))
        });

        self.catalog.mark_mount_dirty();
        let hidden_meta_dir = self.volume.paths().hidden_meta_dir();
        let deleting_root = self.volume.paths().deleting_dir();
        let deleting_dir_fd = match open_directory_safe(&hidden_meta_dir) {
            Ok(meta_fd) => {
                let meta_dev = fstat(meta_fd.as_raw_fd())
                    .map_err(|err| {
                        StorageError::io("deleting_dir_stat", "fstat hidden meta dir", err)
                    })?
                    .st_dev;
                if meta_dev != root_dev {
                    return Err(StorageError::integrity(
                        "cross_device_boundary",
                        "hidden metadata directory crosses filesystem boundary",
                    ));
                }
                match fs::symlink_metadata(&deleting_root) {
                    Ok(dmeta) => {
                        if dmeta.file_type().is_symlink() || !dmeta.is_dir() {
                            return Err(StorageError::integrity(
                                "unsafe_path",
                                "deleting staging directory must not be a symlink or file",
                            ));
                        }
                        if dmeta.dev() != root_dev {
                            return Err(StorageError::integrity(
                                "cross_device_boundary",
                                "deleting staging directory crosses filesystem boundary",
                            ));
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&deleting_root).map_err(|create_err| {
                            StorageError::io(
                                "deleting_dir_create",
                                "create deleting staging directory",
                                create_err,
                            )
                        })?;
                    }
                    Err(err) => {
                        return Err(StorageError::io(
                            "deleting_dir_stat",
                            "stat deleting staging directory",
                            err,
                        ));
                    }
                }
                let del_fd = open_directory_safe(&deleting_root).map_err(|err| {
                    if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                        StorageError::integrity(
                            "unsafe_path",
                            format!("deleting staging directory must not be a symlink: {err}"),
                        )
                    } else {
                        StorageError::io(
                            "deleting_dir_open",
                            "open deleting staging directory safely",
                            err,
                        )
                    }
                })?;
                let del_dev = fstat(del_fd.as_raw_fd())
                    .map_err(|err| {
                        StorageError::io("deleting_dir_stat", "fstat deleting staging dir", err)
                    })?
                    .st_dev;
                if del_dev != root_dev {
                    return Err(StorageError::integrity(
                        "cross_device_boundary",
                        "deleting staging directory crosses filesystem boundary",
                    ));
                }
                Some(del_fd)
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => {
                return Err(StorageError::integrity(
                    "unsafe_path",
                    format!("hidden metadata directory invalid: {err}"),
                ));
            }
        };

        // STO-07: Persist `PendingDeleteIntent` durably BEFORE mutating `/data/recordings/`.
        // Abort Phase A if writing the crash-recovery delete journal fails.
        let writable_now = self.volume.is_mounted_and_writable_live();
        self.receipts.set_pending_delete_intent(
            Some(PendingDeleteIntent {
                principal_id: principal_id.to_owned(),
                key: idempotency_key.to_owned(),
                request_hash: req_hash.to_owned(),
                targets: ordered
                    .iter()
                    .map(|e| (e.session_id.clone(), e.relative_dir.clone()))
                    .collect(),
                recorded_at: now_rfc3339_utc(),
            }),
            writable_now,
        )?;

        let mut deleted_session_ids = Vec::with_capacity(ordered.len());
        let mut deleted_relative_dirs = Vec::with_capacity(ordered.len());
        let mut deleted_targets: Vec<(String, String)> = Vec::with_capacity(ordered.len());
        let mut failed_sessions = Vec::new();
        let mut touched_date_segments: HashSet<String> = HashSet::new();

        // Phase A: atomically rename each `recordings/<day>/<leaf>` into `.miro-ego/deleting/<sid>`
        // using dirfd-anchored `openat` / `renameat` / `remove_dir_tree_pinned` (`R2-STO-09`).
        let mut iter = ordered.into_iter();
        while let Some(entry) = iter.next() {
            let Some((day_seg, leaf_seg)) = entry.relative_dir.split_once('/') else {
                failed_sessions.push(FailedDeleteSession {
                    session_id: entry.session_id,
                    error: "refusing to delete non-canonical session path".to_owned(),
                });
                for remaining in iter {
                    failed_sessions.push(FailedDeleteSession {
                        session_id: remaining.session_id,
                        error: "aborted after earlier session deletion failure".to_owned(),
                    });
                }
                break;
            };
            if !is_valid_uuid_v7(&entry.session_id)
                || !is_valid_sha256(&entry.manifest_sha256)
                || !is_canonical_session_relative_dir(&entry.relative_dir)
            {
                failed_sessions.push(FailedDeleteSession {
                    session_id: entry.session_id,
                    error: "refusing to delete non-canonical session path".to_owned(),
                });
                for remaining in iter {
                    failed_sessions.push(FailedDeleteSession {
                        session_id: remaining.session_id,
                        error: "aborted after earlier session deletion failure".to_owned(),
                    });
                }
                break;
            }
            let (Ok(c_day), Ok(c_leaf), Ok(c_sid)) = (
                CString::new(day_seg),
                CString::new(leaf_seg),
                CString::new(entry.session_id.as_str()),
            ) else {
                failed_sessions.push(FailedDeleteSession {
                    session_id: entry.session_id,
                    error: "refusing to delete session path containing NUL byte".to_owned(),
                });
                for remaining in iter {
                    failed_sessions.push(FailedDeleteSession {
                        session_id: remaining.session_id,
                        error: "aborted after earlier session deletion failure".to_owned(),
                    });
                }
                break;
            };

            let day_dir_opt = match openat_retry(
                root_fd.as_raw_fd(),
                &c_day,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            ) {
                Ok(day_dir) => match fstat(day_dir.as_raw_fd()) {
                    Ok(dst) if dst.st_dev == root_dev => Some(day_dir),
                    Ok(_) => {
                        failed_sessions.push(FailedDeleteSession {
                            session_id: entry.session_id,
                            error: "parent date directory failed symlink or st_dev check"
                                .to_owned(),
                        });
                        for remaining in iter {
                            failed_sessions.push(FailedDeleteSession {
                                session_id: remaining.session_id,
                                error: "aborted after earlier session deletion failure".to_owned(),
                            });
                        }
                        break;
                    }
                    Err(err) => {
                        failed_sessions.push(FailedDeleteSession {
                            session_id: entry.session_id,
                            error: format!("failed to stat parent date directory: {err}"),
                        });
                        for remaining in iter {
                            failed_sessions.push(FailedDeleteSession {
                                session_id: remaining.session_id,
                                error: "aborted after earlier session deletion failure".to_owned(),
                            });
                        }
                        break;
                    }
                },
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) if matches!(err.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) => {
                    failed_sessions.push(FailedDeleteSession {
                        session_id: entry.session_id,
                        error: "parent date directory failed symlink or st_dev check".to_owned(),
                    });
                    for remaining in iter {
                        failed_sessions.push(FailedDeleteSession {
                            session_id: remaining.session_id,
                            error: "aborted after earlier session deletion failure".to_owned(),
                        });
                    }
                    break;
                }
                Err(err) => {
                    failed_sessions.push(FailedDeleteSession {
                        session_id: entry.session_id,
                        error: format!("failed to open parent date directory: {err}"),
                    });
                    for remaining in iter {
                        failed_sessions.push(FailedDeleteSession {
                            session_id: remaining.session_id,
                            error: "aborted after earlier session deletion failure".to_owned(),
                        });
                    }
                    break;
                }
            };

            if let Some(day_dir) = day_dir_opt {
                match fstatat_nofollow(day_dir.as_raw_fd(), &c_leaf) {
                    Ok(tmeta) => {
                        if (tmeta.st_mode & libc::S_IFMT) != libc::S_IFDIR
                            || tmeta.st_dev != root_dev
                        {
                            failed_sessions.push(FailedDeleteSession {
                                session_id: entry.session_id,
                                error: "session directory failed symlink or st_dev check"
                                    .to_owned(),
                            });
                            for remaining in iter {
                                failed_sessions.push(FailedDeleteSession {
                                    session_id: remaining.session_id,
                                    error: "aborted after earlier session deletion failure"
                                        .to_owned(),
                                });
                            }
                            break;
                        }
                        let mut trash_clear_ok = true;
                        if let Some(ref del_fd) = deleting_dir_fd {
                            match fstatat_nofollow(del_fd.as_raw_fd(), &c_sid) {
                                Ok(st) => {
                                    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                                    if !is_dir || st.st_dev != root_dev {
                                        failed_sessions.push(FailedDeleteSession {
                                            session_id: entry.session_id.clone(),
                                            error:
                                                "staged trash entry failed symlink or st_dev check"
                                                    .to_owned(),
                                        });
                                        trash_clear_ok = false;
                                    } else if let Err(err) =
                                        remove_dir_tree_pinned(del_fd.as_raw_fd(), &c_sid, root_dev)
                                        && err.kind() != io::ErrorKind::NotFound
                                    {
                                        failed_sessions.push(FailedDeleteSession {
                                            session_id: entry.session_id.clone(),
                                            error: format!(
                                                "failed to clear staged trash entry: {err}"
                                            ),
                                        });
                                        trash_clear_ok = false;
                                    }
                                }
                                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                                Err(err) => {
                                    failed_sessions.push(FailedDeleteSession {
                                        session_id: entry.session_id.clone(),
                                        error: format!("failed to stat staged trash entry: {err}"),
                                    });
                                    trash_clear_ok = false;
                                }
                            }
                        }
                        let moved_ok = if !trash_clear_ok {
                            false
                        } else if let Some(ref del_fd) = deleting_dir_fd
                            && renameat_retry(
                                day_dir.as_raw_fd(),
                                &c_leaf,
                                del_fd.as_raw_fd(),
                                &c_sid,
                            )
                            .is_ok()
                        {
                            trash_names_to_unlink.push(entry.session_id.clone());
                            true
                        } else {
                            match remove_dir_tree_pinned(day_dir.as_raw_fd(), &c_leaf, root_dev) {
                                Ok(()) => true,
                                Err(err) if err.kind() == io::ErrorKind::NotFound => true,
                                Err(err) => {
                                    failed_sessions.push(FailedDeleteSession {
                                        session_id: entry.session_id.clone(),
                                        error: format!("failed to remove session directory: {err}"),
                                    });
                                    false
                                }
                            }
                        };
                        if !moved_ok {
                            for remaining in iter {
                                failed_sessions.push(FailedDeleteSession {
                                    session_id: remaining.session_id,
                                    error: "aborted after earlier session deletion failure"
                                        .to_owned(),
                                });
                            }
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        failed_sessions.push(FailedDeleteSession {
                            session_id: entry.session_id,
                            error: format!("failed to stat session directory: {err}"),
                        });
                        for remaining in iter {
                            failed_sessions.push(FailedDeleteSession {
                                session_id: remaining.session_id,
                                error: "aborted after earlier session deletion failure".to_owned(),
                            });
                        }
                        break;
                    }
                }
            }

            touched_date_segments.insert(day_seg.to_owned());
            deleted_targets.push((entry.session_id.clone(), entry.relative_dir.clone()));
            deleted_relative_dirs.push(entry.relative_dir);
            deleted_session_ids.push(entry.session_id);
        }

        let on_exfat = is_exfat_or_msdos(root_fd.as_raw_fd()).unwrap_or(false);
        let mut removed_any_parent = false;
        // STO-06: Remove empty `<date>/` directories and sync non-empty ones strictly via
        // pinned `root_fd` (`unlinkat(..., AT_REMOVEDIR)` / `openat` + `fsync_dir_fd`).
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
                    // STO-10: Sync non-empty `<date>/` parent directories on POSIX so child
                    // session removals inside `<date>/` are durable across crashes.
                    if !on_exfat
                        && let Ok(day_dir) = openat_retry(
                            root_fd.as_raw_fd(),
                            &c_day,
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                        && fstat(day_dir.as_raw_fd()).is_ok_and(|st| st.st_dev == root_dev)
                    {
                        let _ = fsync_dir_fd(&day_dir);
                    }
                }
            }
        }
        // R2-STO-11: On exFAT, `fsync_dir_fd(&root_fd)` executes a full-FS `syncfs`,
        // so skip the redundant back-to-back `fsync_dir_fd(del_fd)` when it ran.
        let mut synced_fs = false;
        if removed_any_parent || (on_exfat && !touched_date_segments.is_empty()) {
            let _ = fsync_dir_fd(&root_fd);
            synced_fs = true;
        }
        if let Some(ref del_fd) = deleting_dir_fd
            && !trash_names_to_unlink.is_empty()
            && !(on_exfat && synced_fs)
        {
            let _ = fsync_dir_fd(del_fd);
        }

        // Phase B: commit single-batch `forget_paths` in `BinarySessionCatalog` + persist final
        // `delete_sessions` receipt BEFORE unlinking `.miro-ego/deleting/<sid>`!
        let mut catalog_forget_failed = false;
        if !deleted_relative_dirs.is_empty()
            && self.catalog.forget_paths(&deleted_relative_dirs).is_err()
        {
            catalog_forget_failed = true;
            let _ = self.catalog.forget_paths_in_memory(&deleted_relative_dirs);
        }

        let result = DeleteSessionsResult {
            schema: SESSION_DELETE_RESULT_SCHEMA.to_owned(),
            deleted_session_ids,
            failed_sessions,
        };
        let json_val = serde_json::to_value(&result).unwrap_or(Value::Null);
        if let Err(first_commit_err) = self.receipts.commit_delete_sessions_bundle(
            principal_id,
            idempotency_key,
            req_hash,
            json_val.clone(),
            self.volume.is_mounted_and_writable_live(),
        ) {
            // R2-STO-05: When committing the receipt fails (e.g. full-card `ENOSPC`), unlink
            // already-staged `.miro-ego/deleting/<sid>` directories immediately via pinned
            // `del_fd` to reclaim disk space, then retry catalog forget + receipt commit once.
            let mut reclaimed_any = false;
            if let Some(ref del_fd) = deleting_dir_fd
                && !trash_names_to_unlink.is_empty()
            {
                let mut remaining_trash = Vec::new();
                for sid in trash_names_to_unlink.drain(..) {
                    if let Ok(c_sid) = CString::new(sid.as_str()) {
                        match remove_dir_tree_pinned(del_fd.as_raw_fd(), &c_sid, root_dev) {
                            Ok(()) => reclaimed_any = true,
                            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                                reclaimed_any = true;
                            }
                            Err(_) => remaining_trash.push(sid),
                        }
                    }
                }
                *trash_names_to_unlink = remaining_trash;
                if reclaimed_any {
                    let _ = fsync_dir_fd(del_fd);
                }
            }

            if reclaimed_any && catalog_forget_failed && !deleted_relative_dirs.is_empty() {
                let _ = self.catalog.forget_paths(&deleted_relative_dirs);
            }

            let final_commit_res = if reclaimed_any {
                self.receipts.commit_delete_sessions_bundle(
                    principal_id,
                    idempotency_key,
                    req_hash,
                    json_val.clone(),
                    self.volume.is_mounted_and_writable_live(),
                )
            } else {
                Err(first_commit_err)
            };

            if let Err(commit_err) = final_commit_res {
                // Any still-staged dirs will be swept on next startup once storage is writable.
                trash_names_to_unlink.clear();

                // R2-STO-05: If Phase A partially failed AND persisting the receipt failed,
                // narrow on-disk `pending_delete` to ONLY already-moved targets (or clear it if
                // none moved) so next restart never deletes sessions reported in `failed_sessions`.
                // If narrowing also fails, fail the request instead of returning HTTP 200.
                if !result.failed_sessions.is_empty() {
                    let narrowed = if deleted_targets.is_empty() {
                        None
                    } else {
                        Some(PendingDeleteIntent {
                            principal_id: principal_id.to_owned(),
                            key: idempotency_key.to_owned(),
                            request_hash: req_hash.to_owned(),
                            targets: deleted_targets,
                            recorded_at: now_rfc3339_utc(),
                        })
                    };
                    if self
                        .receipts
                        .set_pending_delete_intent(
                            narrowed,
                            self.volume.is_mounted_and_writable_live(),
                        )
                        .is_err()
                    {
                        return Err(commit_err);
                    }
                }
            }
        }
        Ok((result, json_val))
    }
}
