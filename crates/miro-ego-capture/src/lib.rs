//! Pure-Rust hardware capture, audio recording, zero-copy SHM encoder IPC,
//! streaming SHA-256 session sealing, and preview fan-out for Miro-Ego.

pub mod audio;
pub mod hardware;
pub mod session;

/// Best-effort restoration of the calling thread back to `SCHED_OTHER` normal scheduling
/// before teardown, blocking control ioctls, or non-RT callbacks.
#[cfg(target_os = "linux")]
pub(crate) fn try_restore_normal_priority() -> bool {
    let param = libc::sched_param { sched_priority: 0 };
    // SAFETY: `pthread_self()` is always valid and `param.sched_priority = 0` is required for SCHED_OTHER.
    unsafe { libc::pthread_setschedparam(libc::pthread_self(), libc::SCHED_OTHER, &param) == 0 }
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn try_restore_normal_priority() -> bool {
    false
}

/// RAII scope guard that elevates the calling thread to `SCHED_FIFO` only for a steady-state
/// real-time loop and unconditionally restores `SCHED_OTHER` on exit or early error return.
pub(crate) struct RealtimePriorityGuard {
    elevated: bool,
}

impl RealtimePriorityGuard {
    pub(crate) fn enter(priority: i32) -> Self {
        let elevated = miro_ego_core::sys::clock::try_enable_realtime_priority(priority);
        Self { elevated }
    }
}

impl Drop for RealtimePriorityGuard {
    fn drop(&mut self) {
        if self.elevated {
            let _ = try_restore_normal_priority();
            self.elevated = false;
        }
    }
}
