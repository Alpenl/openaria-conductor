//! Firmware status formatting and check caching for `/api/v1/firmware*`.

use miro_ego_deploy::{DeployRpcClient, ReleaseManager};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

pub(super) const FIRMWARE_CHECK_CACHE_TTL: Duration = Duration::from_secs(30);
/// Default cooldown enforced on `GET /api/v1/firmware/check?force=true` (`API-05`).
pub(super) const DEFAULT_FIRMWARE_FORCE_CHECK_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct FirmwareRuntimeState {
    pub checked_at: Option<u64>,
    pub checked_instant: Option<Instant>,
    pub last_force_check_instant: Option<Instant>,
    pub updates_dir_entries: Option<Vec<String>>,
    pub available: Option<Value>,
    pub available_is_online: bool,
    pub task: Option<Value>,
}

fn task_value_is_active(task: Option<&Value>) -> bool {
    task.and_then(|v| v.get("status"))
        .and_then(Value::as_str)
        .is_some_and(|s| matches!(s, "accepted" | "running"))
}

pub(super) fn load_firmware_status_parts(
    deploy_client: Option<&DeployRpcClient>,
    release_manager: &ReleaseManager,
    fallback_task: Option<&Value>,
) -> (Option<miro_ego_deploy::DeploymentStatus>, Option<Value>) {
    // Fast path: when no update/rollback task is active and the root-authored secret-free
    // public status mirror exists, read `/opt/miro-ego/{current,previous}` +
    // `/var/lib/miro-ego/firmware-status-public.json` locally (~0.5 ms) instead of
    // socket-activating `miro-ego-deploy.service` (~180-220 ms).
    if !task_value_is_active(fallback_task)
        && let Some(mirror) = release_manager.read_public_firmware_status()
        && mirror
            .latest_task
            .as_ref()
            .is_none_or(|t| t.status.is_terminal())
        && let Ok(mut deploy) = release_manager.status()
    {
        if deploy.activation_failure.is_none() {
            deploy.activation_failure = mirror.activation_failure;
        }
        let task = mirror
            .latest_task
            .and_then(|t| serde_json::to_value(t).ok())
            .or_else(|| fallback_task.cloned());
        return (Some(deploy), task);
    }

    match deploy_client {
        Some(rpc) => match rpc.status() {
            Ok(ctrl) => (
                Some(ctrl.deployment),
                ctrl.task
                    .and_then(|t| serde_json::to_value(t).ok())
                    .or_else(|| fallback_task.cloned()),
            ),
            Err(_) => (release_manager.status().ok(), fallback_task.cloned()),
        },
        None => (release_manager.status().ok(), fallback_task.cloned()),
    }
}

pub(super) fn build_firmware_status_payload(
    deploy_client: Option<&DeployRpcClient>,
    release_manager: &ReleaseManager,
    fallback_commit: &str,
    checked_at: Option<u64>,
    available: Option<Value>,
    fallback_task: Option<Value>,
) -> Value {
    let (deploy, task) =
        load_firmware_status_parts(deploy_client, release_manager, fallback_task.as_ref());
    format_firmware_status_from_parts(deploy, fallback_commit, checked_at, available, task)
}

pub(super) fn format_firmware_status_from_parts(
    deploy: Option<miro_ego_deploy::DeploymentStatus>,
    fallback_commit: &str,
    checked_at: Option<u64>,
    available: Option<Value>,
    task: Option<Value>,
) -> Value {
    let current_version = deploy
        .as_ref()
        .and_then(|d| d.current_version.clone())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
    let current_commit = deploy
        .as_ref()
        .and_then(|d| d.current.clone())
        .unwrap_or_else(|| fallback_commit.to_owned());
    let previous = deploy.as_ref().and_then(|d| {
        let commit = d.previous.clone()?;
        let version = d
            .previous_version
            .clone()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_owned());
        Some(json!({
            "version": version,
            "commit": commit,
        }))
    });
    let warning = deploy
        .as_ref()
        .and_then(|d| d.activation_failure.as_ref().map(|f| f.message.clone()));

    let filtered_available = available.filter(|av| {
        av.get("commit")
            .and_then(Value::as_str)
            .is_some_and(|c| c != current_commit)
            && av
                .get("version")
                .and_then(Value::as_str)
                .is_some_and(|v| miro_ego_deploy::is_newer_version(v, &current_version))
    });
    let has_update = filtered_available.is_some();

    json!({
        "schema": miro_ego_deploy::FIRMWARE_STATUS_SCHEMA,
        "supported": true,
        "current": {
            "version": current_version,
            "commit": current_commit,
        },
        "previous": previous,
        "available": filtered_available.unwrap_or(Value::Null),
        "has_update": has_update,
        "checked_at": checked_at,
        "warning": warning,
        "task": task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use miro_ego_deploy::{
        ActivationFailureRecord, DeployResult, FirmwareTaskAction, FirmwareTaskSnapshot,
        FirmwareTaskStatus, HealthChecker, PUBLIC_FIRMWARE_STATUS_SCHEMA,
        PublicFirmwareStatusMirror, ReleaseManagerPaths, SystemctlRunner,
    };
    use std::fs;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct NoopSysctl;
    impl SystemctlRunner for NoopSysctl {
        fn run_systemctl(&self, _args: &[&str]) -> DeployResult<()> {
            Ok(())
        }
        fn unit_load_state(&self, _unit: &str) -> DeployResult<String> {
            Ok("loaded".to_owned())
        }
    }
    struct NoopHealth;
    impl HealthChecker for NoopHealth {
        fn check_health(&self) -> DeployResult<()> {
            Ok(())
        }
    }

    #[test]
    fn firmware_status_uses_public_mirror_without_waking_deploy_socket_when_idle() {
        let root = std::env::temp_dir().join(format!(
            "miro-ego-fw-mirror-test-{}",
            miro_ego_core::ids::new_uuid_v4()
        ));
        let paths = ReleaseManagerPaths::for_system_root(&root);
        fs::create_dir_all(&paths.state_root).unwrap();
        let sock_path = root.join("deploy.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        listener.set_nonblocking(true).unwrap();

        let mgr = ReleaseManager::new(paths.clone(), Arc::new(NoopSysctl), Arc::new(NoopHealth));
        let rpc_client = DeployRpcClient::new(&sock_path).with_timeout(Duration::from_millis(200));

        // Populate secret-free public mirror with a terminal task + activation failure warning.
        let mirror = PublicFirmwareStatusMirror {
            schema: PUBLIC_FIRMWARE_STATUS_SCHEMA.to_owned(),
            latest_task: Some(FirmwareTaskSnapshot {
                id: "task-1".to_owned(),
                action: FirmwareTaskAction::Update,
                target_commit: "a".repeat(40),
                status: FirmwareTaskStatus::Succeeded,
                message: "active commit aaa".to_owned(),
                started_at: 100,
                finished_at: Some(110),
            }),
            activation_failure: Some(ActivationFailureRecord {
                schema: miro_ego_deploy::ACTIVATION_FAILURE_SCHEMA.to_owned(),
                release_commit: "b".repeat(40),
                message: "health probe timed out".to_owned(),
                rolled_back_to: Some("a".repeat(40)),
            }),
        };
        fs::write(
            paths.firmware_public_status_file(),
            serde_json::to_vec(&mirror).unwrap(),
        )
        .unwrap();

        let payload = build_firmware_status_payload(
            Some(&rpc_client),
            &mgr,
            &"0".repeat(40),
            Some(1234),
            None,
            None,
        );
        // Listener MUST receive zero connections (zero socket activation of miro-ego-deploy.service).
        assert!(
            listener.accept().is_err(),
            "idle firmware status must not connect to deploy-control.sock"
        );
        assert_eq!(
            payload.get("warning").and_then(Value::as_str),
            Some("health probe timed out")
        );
        assert_eq!(
            payload
                .get("task")
                .and_then(|t| t.get("status"))
                .and_then(Value::as_str),
            Some("succeeded")
        );

        // When the mirror reports an active `Running` task, it MUST hit the RPC socket.
        let running_mirror = PublicFirmwareStatusMirror {
            latest_task: Some(FirmwareTaskSnapshot {
                id: "task-2".to_owned(),
                action: FirmwareTaskAction::Update,
                target_commit: "c".repeat(40),
                status: FirmwareTaskStatus::Running,
                message: "installing".to_owned(),
                started_at: 200,
                finished_at: None,
            }),
            ..mirror
        };
        fs::write(
            paths.firmware_public_status_file(),
            serde_json::to_vec(&running_mirror).unwrap(),
        )
        .unwrap();

        let connects = Arc::new(AtomicUsize::new(0));
        let connects_bg = Arc::clone(&connects);
        let bg = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(false);
            if let Ok((_stream, _)) = listener.accept() {
                connects_bg.fetch_add(1, Ordering::SeqCst);
            }
        });
        let _ = build_firmware_status_payload(
            Some(&rpc_client),
            &mgr,
            &"0".repeat(40),
            None,
            None,
            None,
        );
        bg.join().unwrap();
        assert_eq!(
            connects.load(Ordering::SeqCst),
            1,
            "active running task must query live deploy RPC"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn format_firmware_status_rejects_older_and_equal_versions() {
        let cur_commit = "a".repeat(40);
        let other_commit = "b".repeat(40);
        let deploy = Some(miro_ego_deploy::DeploymentStatus {
            schema: "miro-ego.deploy-status.v1".to_owned(),
            installed: true,
            current: Some(cur_commit.clone()),
            current_version: Some("0.3.0".to_owned()),
            previous: None,
            previous_version: None,
            transaction_pending: false,
            activation_failure: None,
            recovery_delegated: false,
        });

        let older = format_firmware_status_from_parts(
            deploy.clone(),
            &cur_commit,
            Some(100),
            Some(json!({"version": "0.2.9", "commit": other_commit})),
            None,
        );
        assert_eq!(older["has_update"], false);
        assert!(older["available"].is_null());

        let equal = format_firmware_status_from_parts(
            deploy.clone(),
            &cur_commit,
            Some(100),
            Some(json!({"version": "0.3.0", "commit": other_commit})),
            None,
        );
        assert_eq!(equal["has_update"], false);
        assert!(equal["available"].is_null());

        let newer = format_firmware_status_from_parts(
            deploy,
            &cur_commit,
            Some(100),
            Some(json!({"version": "0.4.0", "commit": other_commit})),
            None,
        );
        assert_eq!(newer["has_update"], true);
        assert_eq!(newer["available"]["version"], "0.4.0");
    }
}
