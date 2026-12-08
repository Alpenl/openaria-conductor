//! Native firmware release bundle verification, Backlog-ready CAS/offline hooks, and
//! transactional A/B deployment manager for Miro-Ego (0 Python runtime, staging bundles on
//! `/data/updates/` to protect the 20 GiB system disk).

pub mod bundle;
pub mod delta;
pub mod manager;
pub mod ota;
pub mod rpc;

use miro_ego_core::CoreError;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

pub use bundle::{
    BUNDLE_SCHEMA, BUNDLE_SIGNATURE_DOMAIN, BUNDLE_SIGNATURE_FILENAME, BundleFileEntry,
    BundleManifest, CasGcReport, DEFAULT_RELEASE_SIGNING_SEED_LABEL, DefaultOfflinePackageHook,
    LocalCasStore, MAX_BINARY_BYTES, MAX_BUNDLE_FILES, MAX_MANIFEST_BYTES,
    MAX_SIGNATURE_FILE_BYTES, MAX_TOTAL_BUNDLE_BYTES, OfflinePackageDescriptor, OfflinePackageHook,
    ParsedSemVer, REQUIRED_BINARIES, StoreLayer, TARGET_PLATFORM, VerifiedBundle,
    compare_semver_strict, copy_and_verify_safe, default_release_public_key,
    default_release_signing_seed, hash_file_safe, is_allowed_bundle_asset_path,
    is_using_default_dev_signing_key, parse_semver_strict, sign_bundle_manifest_with_seed,
    validate_aarch64_elf64_header, validate_bundle_relative_path, validate_commit_sha,
    verify_bundle_dir, verify_bundle_dir_with_key, verify_bundle_manifest,
    verify_bundle_manifest_with_key,
};
pub use delta::{
    DEFAULT_CAS_MAX_BYTES, DEFAULT_CAS_MAX_OBJECTS, DELTA_MANIFEST_FILENAME, DELTA_MANIFEST_SCHEMA,
    DELTA_MANIFEST_SIGNATURE_DOMAIN, DELTA_MANIFEST_SIGNATURE_FILENAME, DELTA_PATCH_FORMAT,
    DELTA_PATCH_HEADER_LEN, DELTA_PATCH_MAGIC, DeltaBundleFileEntry, DeltaPatchEntry,
    DeltaPatchHeader, DeltaReleaseManifest, MAX_DELTA_ENTRIES, MAX_DELTA_MANIFEST_BYTES,
    MAX_DELTA_OPS, MAX_DELTA_PATCH_COMPRESSED_BYTES, MAX_DELTA_PATCH_RAW_BYTES, RemoteDeltaObject,
    apply_delta_patch_bytes, apply_delta_patch_files, delta_manifest_urls_for_bundle,
    parse_and_validate_delta_manifest, parse_delta_patch_header,
    sign_delta_release_manifest_with_seed, verify_delta_release_manifest_signature,
};
pub use manager::{
    ACTIVATION_FAILURE_SCHEMA, ACTIVATION_SYSTEMCTL_TIMEOUT, ActivationFailureRecord, AssetSpec,
    BoundedSystemctlRunner, DEPLOYMENT_ASSETS, DEPLOYMENT_LOCK_NAME, DeploymentStatus,
    HealthChecker, INSTALL_TRANSACTION_SCHEMA, INSTALLED_ASSETS_SCHEMA, InstallTransaction,
    InstalledAssetsManifest, InstalledReleaseMetadata, LocalHttpHealthChecker,
    PUBLIC_FIRMWARE_STATUS_SCHEMA, PublicFirmwareStatusMirror, RELEASE_METADATA_SCHEMA,
    RealSystemctlRunner, ReleaseManager, ReleaseManagerPaths, SYSTEM_DEPLOY_STATE_DIR,
    SystemctlRunner, TransactionAction, TransactionState, UninstallReport,
};
pub use ota::{
    CurlOtaTransport, DEFAULT_DOWNLOAD_TIMEOUT, DEFAULT_MANIFEST_TIMEOUT, DEFAULT_RELEASE_CHANNEL,
    DEFAULT_RELEASE_MANIFEST_URL, MAX_RELEASE_NOTES_BYTES, MAX_REMOTE_MANIFEST_BYTES,
    OtaLocalSources, OtaTransport, RELEASE_MANIFEST_SCHEMA, RELEASE_MANIFEST_SIGNATURE_DOMAIN,
    RemoteBundleAsset, RemoteReleaseManifest, StagingCleanupGuard, configured_manifest_url,
    configured_release_channel, download_and_verify_ota_bundle,
    download_and_verify_ota_bundle_with_sources, extract_bundle_archive_safe,
    fetch_remote_release_manifest, fetch_remote_release_manifest_with_key_and_channel,
    is_newer_version, parse_and_validate_remote_manifest, parse_rfc3339_utc_secs,
    parse_semver_tuple, release_manifest_signature_url, sign_remote_release_manifest_with_seed,
    sweep_stale_ota_staging_dirs, validate_https_url, validate_release_channel,
    verify_remote_release_manifest_signature, verify_updates_root_mounted,
};
pub use rpc::{
    DEFAULT_ALLOWED_UPDATES_ROOT, DEFAULT_DEPLOY_CLIENT_TIMEOUT, DEFAULT_DEPLOY_IDLE_TIMEOUT,
    DEFAULT_DEPLOY_SOCKET_PATH, DEPLOY_REQUEST_SCHEMA, DEPLOY_RESPONSE_SCHEMA, DeployControlStatus,
    DeployMutationOutcome, DeployRpcClient, DeployRpcConfig, DeployRpcErrorBody, DeployRpcRequest,
    DeployRpcResponse, DeployRpcServer, DeployRpcServerConfig, FIRMWARE_TASK_STATE_SCHEMA,
    FirmwareTaskAction, FirmwareTaskSnapshot, FirmwareTaskStatus, MAX_DEPLOY_IDEMPOTENCY_ENTRIES,
    MAX_DEPLOY_RPC_LINE_BYTES, send_systemd_notify, send_systemd_notify_to,
};

pub const FIRMWARE_STATUS_SCHEMA: &str = "miro-ego.firmware-status.v1";

#[derive(Debug, Error)]
pub enum DeployError {
    #[error("release bundle invalid: {message}")]
    InvalidBundle { message: String },

    #[error("deployment blocked: {message}")]
    Blocked { message: String },

    #[error("deployment failed: {message}")]
    Failed { message: String },

    #[error(transparent)]
    Core(#[from] CoreError),
}

pub type DeployResult<T> = Result<T, DeployError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStage {
    Idle,
    Staged,
    Verified,
    Applying,
    RebootPending,
    RolledBack,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseInfo {
    pub schema: String,
    pub version: String,
    pub commit_sha: String,
    pub stage: UpdateStage,
}

pub trait FirmwareManager: Send + Sync {
    fn current_release(&self) -> DeployResult<ReleaseInfo>;
    fn verify_bundle(&self, bundle_path: &Path) -> DeployResult<ReleaseInfo>;
    fn apply_update(&self, bundle_path: &Path) -> DeployResult<ReleaseInfo>;
    fn rollback(&self) -> DeployResult<ReleaseInfo>;
}
