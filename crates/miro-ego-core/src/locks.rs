//! Safe POSIX advisory `flock` guards for Miro-Ego maintenance and network locks.

use crate::error::{CoreError, CoreResult};
pub use crate::paths::{
    MAINTENANCE_LOCK_ENV, MAINTENANCE_LOCK_NAME, NETWORK_OPERATION_LOCK_ENV,
    NETWORK_OPERATION_LOCK_NAME, resolve_maintenance_lock_path,
    resolve_network_operation_lock_path,
};
use crate::sys::fs::fstat;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const DEFAULT_LOCK_MODE: u32 = 0o660;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    Exclusive,
    Shared,
}

/// RAII POSIX `flock` guard. Unlocks and closes the file descriptor on drop.
#[derive(Debug)]
pub struct FlockGuard {
    file: File,
    path: PathBuf,
    mode: LockMode,
}

impl FlockGuard {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn mode(&self) -> LockMode {
        self.mode
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.file` holds an open valid file descriptor until after drop.
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Acquire a safe POSIX `flock` at `path` using `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`.
///
/// Rejects symlinks and non-regular files. When `nonblocking` is `true` and another
/// holder conflicts, returns `CoreError::LockBusy`.
pub fn acquire_flock(
    path: impl AsRef<Path>,
    mode: LockMode,
    nonblocking: bool,
) -> CoreResult<FlockGuard> {
    let target = path.as_ref();
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| CoreError::io("lock_dir_failed", "create lock directory", err))?;
        }
    }

    let common_flags = libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let file = open_lock_file(target, common_flags)
        .map_err(|err| CoreError::io("lock_open_failed", "open lock file", err))?;

    let stat = fstat(file.as_raw_fd())
        .map_err(|err| CoreError::io("lock_stat_failed", "fstat lock file", err))?;
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(CoreError::invalid_input(
            "lock_invalid",
            "lock path must be a regular file",
        ));
    }

    let mut operation = match mode {
        LockMode::Exclusive => libc::LOCK_EX,
        LockMode::Shared => libc::LOCK_SH,
    };
    if nonblocking {
        operation |= libc::LOCK_NB;
    }

    loop {
        // SAFETY: `file.as_raw_fd()` is a valid open regular file descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), operation) } == 0 {
            return Ok(FlockGuard {
                file,
                path: target.to_path_buf(),
                mode,
            });
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock
            || error.raw_os_error() == Some(libc::EWOULDBLOCK)
        {
            return Err(CoreError::lock_busy(format!(
                "lock already held: {}",
                target.display()
            )));
        }
        return Err(CoreError::io("lock_failed", "acquire flock", error));
    }
}

const MAX_LOCK_OPEN_ATTEMPTS: usize = 8;

fn open_lock_file(target: &Path, common_flags: libc::c_int) -> io::Result<File> {
    // POSIX/Linux `flock(LOCK_EX | LOCK_SH)` operates on `O_RDONLY` descriptors too,
    // allowing unprivileged daemons to lock pre-existing root-created lockfiles without
    // requiring write permission on the inode. Never use non-exclusive `O_CREAT`, and
    // verify `S_IFREG` via `fstat` before applying `fchmod` (STO-11).
    for _ in 0..MAX_LOCK_OPEN_ATTEMPTS {
        match OpenOptions::new()
            .read(true)
            .custom_flags(common_flags)
            .open(target)
        {
            Ok(file) => return Ok(file),
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err),
            Err(_) => {}
        }

        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(DEFAULT_LOCK_MODE)
            .custom_flags(common_flags)
            .open(target)
        {
            Ok(file) => {
                let stat = fstat(file.as_raw_fd())?;
                if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "lock path must be a regular file",
                    ));
                }
                // Ensure group-writable 0660 mode regardless of the caller's process umask.
                // SAFETY: `file.as_raw_fd()` is a newly created verified regular file descriptor.
                let _ =
                    unsafe { libc::fchmod(file.as_raw_fd(), DEFAULT_LOCK_MODE as libc::mode_t) };
                return Ok(file);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "lock file raced repeatedly during open",
    ))
}

/// Acquire `/run/miro-ego/maintenance.lock` (honoring `MIRO_EGO_MAINTENANCE_LOCK` when
/// `run_dir` is `/run/miro-ego`, or using `run_dir/maintenance.lock` for custom test dirs).
pub fn acquire_maintenance_lock(
    run_dir: impl AsRef<Path>,
    mode: LockMode,
    nonblocking: bool,
) -> CoreResult<FlockGuard> {
    acquire_flock(resolve_maintenance_lock_path(run_dir), mode, nonblocking)
}

/// Acquire `/run/miro-ego/network-operation.lock` (honoring
/// `MIRO_EGO_NETWORK_OPERATION_LOCK_PATH` when `run_dir` is `/run/miro-ego`, or using
/// `run_dir/network-operation.lock` for custom test dirs).
pub fn acquire_network_operation_lock(
    run_dir: impl AsRef<Path>,
    mode: LockMode,
    nonblocking: bool,
) -> CoreResult<FlockGuard> {
    acquire_flock(
        resolve_network_operation_lock_path(run_dir),
        mode,
        nonblocking,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_run_dir(name: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "miro-ego-lock-{name}-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn exclusive_and_shared_flocks_coordinate_and_release_on_drop() {
        let dir = temp_run_dir("coord");
        let guard = acquire_maintenance_lock(&dir, LockMode::Exclusive, true).unwrap();
        assert_eq!(guard.mode(), LockMode::Exclusive);

        let contended = acquire_maintenance_lock(&dir, LockMode::Exclusive, true).unwrap_err();
        assert_eq!(contended.code(), "lock_busy");

        let shared_contended = acquire_maintenance_lock(&dir, LockMode::Shared, true).unwrap_err();
        assert_eq!(shared_contended.code(), "lock_busy");

        drop(guard);

        let s1 = acquire_maintenance_lock(&dir, LockMode::Shared, true).unwrap();
        let s2 = acquire_maintenance_lock(&dir, LockMode::Shared, true).unwrap();
        let ex_contended = acquire_maintenance_lock(&dir, LockMode::Exclusive, true).unwrap_err();
        assert_eq!(ex_contended.code(), "lock_busy");
        drop(s1);
        drop(s2);

        let net = acquire_network_operation_lock(&dir, LockMode::Exclusive, true).unwrap();
        assert!(net.path().ends_with(NETWORK_OPERATION_LOCK_NAME));
        drop(net);

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rejects_symlink_lock_targets() {
        let dir = temp_run_dir("symlink");
        let real = dir.join("real.txt");
        let link = dir.join(MAINTENANCE_LOCK_NAME);
        fs::write(&real, b"").unwrap();
        symlink(&real, &link).unwrap();

        let err = acquire_maintenance_lock(&dir, LockMode::Exclusive, true).unwrap_err();
        assert_eq!(err.code(), "lock_open_failed");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn exclusive_flock_succeeds_on_readonly_lockfile_and_sets_0660_mode_on_create() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_run_dir("readonly-mode");
        let created = acquire_maintenance_lock(&dir, LockMode::Exclusive, true).unwrap();
        let created_mode = fs::metadata(created.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(created_mode, DEFAULT_LOCK_MODE);
        drop(created);

        let lock_path = dir.join(MAINTENANCE_LOCK_NAME);
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o444)).unwrap();

        let ex_guard = acquire_maintenance_lock(&dir, LockMode::Exclusive, true).unwrap();
        assert_eq!(
            acquire_maintenance_lock(&dir, LockMode::Exclusive, true)
                .unwrap_err()
                .code(),
            "lock_busy"
        );
        drop(ex_guard);

        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o660)).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn honors_lock_env_overrides_for_canonical_run_dir_while_keeping_custom_dirs_isolated() {
        use crate::paths::{SYSTEM_RUN_DIR, SystemPaths, resolve_lock_path_with_env};
        use std::ffi::OsStr;
        use std::process::Command;

        if let Some(mode) = std::env::var_os("MIRO_EGO_TEST_LOCK_SUBPROCESS") {
            let maint_expected = PathBuf::from(std::env::var_os(MAINTENANCE_LOCK_ENV).unwrap());
            let net_expected = PathBuf::from(std::env::var_os(NETWORK_OPERATION_LOCK_ENV).unwrap());
            let custom_dir =
                PathBuf::from(std::env::var_os("MIRO_EGO_TEST_CUSTOM_RUN_DIR").unwrap());

            let sys = SystemPaths::canonical();
            assert_eq!(sys.maintenance_lock_file(), maint_expected);
            assert_eq!(sys.network_operation_lock_file(), net_expected);

            if mode == "contended" {
                assert_eq!(
                    acquire_maintenance_lock(SYSTEM_RUN_DIR, LockMode::Exclusive, true)
                        .unwrap_err()
                        .code(),
                    "lock_busy"
                );
                assert_eq!(
                    acquire_network_operation_lock(SYSTEM_RUN_DIR, LockMode::Exclusive, true)
                        .unwrap_err()
                        .code(),
                    "lock_busy"
                );
            } else {
                let m = acquire_maintenance_lock(SYSTEM_RUN_DIR, LockMode::Exclusive, true)
                    .expect("canonical run_dir must honor MIRO_EGO_MAINTENANCE_LOCK");
                assert_eq!(m.path(), maint_expected.as_path());
                let n = acquire_network_operation_lock(SYSTEM_RUN_DIR, LockMode::Exclusive, true)
                    .expect("canonical run_dir must honor MIRO_EGO_NETWORK_OPERATION_LOCK_PATH");
                assert_eq!(n.path(), net_expected.as_path());
            }

            // Custom test run_dir stays isolated even while env vars are set.
            let isolated =
                acquire_maintenance_lock(&custom_dir, LockMode::Exclusive, true).unwrap();
            assert_eq!(
                isolated.path(),
                custom_dir.join(MAINTENANCE_LOCK_NAME).as_path()
            );
            return;
        }

        let dir = temp_run_dir("env-override");
        let maint_override = dir.join("custom-maint.lock");
        let net_override = dir.join("custom-net.lock");

        // Pure resolver check for empty vs populated overrides and custom run_dir isolation.
        assert_eq!(
            resolve_lock_path_with_env(
                Path::new(SYSTEM_RUN_DIR),
                MAINTENANCE_LOCK_NAME,
                Some(OsStr::new("")),
            ),
            PathBuf::from("/run/miro-ego/maintenance.lock")
        );
        assert_eq!(
            resolve_lock_path_with_env(
                &dir,
                MAINTENANCE_LOCK_NAME,
                Some(maint_override.as_os_str()),
            ),
            dir.join(MAINTENANCE_LOCK_NAME)
        );

        let exe = std::env::current_exe().unwrap();
        let test_name = "locks::tests::honors_lock_env_overrides_for_canonical_run_dir_while_keeping_custom_dirs_isolated";

        // 1. Hold locks in parent and verify child sees lock_busy via env-resolved paths.
        let maint_guard = acquire_flock(&maint_override, LockMode::Exclusive, true).unwrap();
        let net_guard = acquire_flock(&net_override, LockMode::Exclusive, true).unwrap();

        let contended_status = Command::new(&exe)
            .args(["--exact", test_name, "--nocapture"])
            .env("MIRO_EGO_TEST_LOCK_SUBPROCESS", "contended")
            .env(MAINTENANCE_LOCK_ENV, &maint_override)
            .env(NETWORK_OPERATION_LOCK_ENV, &net_override)
            .env("MIRO_EGO_TEST_CUSTOM_RUN_DIR", &dir)
            .status()
            .unwrap();
        assert!(contended_status.success());

        drop(net_guard);
        drop(maint_guard);

        // 2. Release locks and verify child acquires both env-overridden locks cleanly.
        let uncontended_status = Command::new(&exe)
            .args(["--exact", test_name, "--nocapture"])
            .env("MIRO_EGO_TEST_LOCK_SUBPROCESS", "uncontended")
            .env(MAINTENANCE_LOCK_ENV, &maint_override)
            .env(NETWORK_OPERATION_LOCK_ENV, &net_override)
            .env("MIRO_EGO_TEST_CUSTOM_RUN_DIR", &dir)
            .status()
            .unwrap();
        assert!(uncontended_status.success());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn sto_11_rejects_fifo_without_modifying_permissions_and_handles_create_contention() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_run_dir("sto11-fifo");
        let fifo_path = dir.join("race.lock");
        let fifo_c = CString::new(fifo_path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `fifo_c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        // Explicitly set 0600 regardless of umask.
        fs::set_permissions(&fifo_path, fs::Permissions::from_mode(0o600)).unwrap();

        let err = acquire_flock(&fifo_path, LockMode::Exclusive, true).unwrap_err();
        assert_eq!(err.code(), "lock_invalid");
        let mode_after = fs::symlink_metadata(&fifo_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode_after, 0o600,
            "acquire_flock must never fchmod a non-regular file"
        );

        // Concurrent initial creation of a regular lock file must cleanly serialize.
        let lock_path = dir.join("contended.lock");
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let p = lock_path.clone();
                std::thread::spawn(move || {
                    let guard = acquire_flock(&p, LockMode::Exclusive, false).unwrap();
                    drop(guard);
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        let created_mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(created_mode, DEFAULT_LOCK_MODE);

        fs::remove_dir_all(dir).unwrap();
    }
}
