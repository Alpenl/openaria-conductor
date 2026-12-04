use std::io;

pub fn clock_ns(clock: libc::clockid_t) -> io::Result<u64> {
    let mut timestamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `timestamp` points to valid writable storage.
    if unsafe { libc::clock_gettime(clock, &mut timestamp) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if timestamp.tv_sec < 0 || !(0..1_000_000_000).contains(&timestamp.tv_nsec) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "clock_gettime returned out-of-range timespec",
        ));
    }
    (timestamp.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|seconds| seconds.checked_add(timestamp.tv_nsec as u64))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "clock timestamp overflow"))
}

pub fn monotonic_ns() -> io::Result<u64> {
    clock_ns(libc::CLOCK_MONOTONIC)
}

pub fn monotonic_raw_ns() -> io::Result<u64> {
    clock_ns(libc::CLOCK_MONOTONIC_RAW)
}

pub fn realtime_ns() -> io::Result<u64> {
    clock_ns(libc::CLOCK_REALTIME)
}

/// Best-effort elevation of the calling thread to Linux `SCHED_FIFO` real-time priority
/// with `SCHED_RESET_ON_FORK` so child processes automatically revert to `SCHED_OTHER`.
///
/// Clamps `priority` to `1..=20` (matching `LimitRTPRIO=20` in `miro-ego.service`, which permits
/// unprivileged `SCHED_FIFO` without granting `CAP_SYS_NICE`). Returns `true` if
/// `sched_setscheduler` succeeded, or `false` cleanly on `EPERM` or non-Linux targets.
#[cfg(target_os = "linux")]
pub fn try_enable_realtime_priority(priority: i32) -> bool {
    let param = libc::sched_param {
        sched_priority: priority.clamp(1, 20),
    };
    // SAFETY: `pid == 0` targets the calling thread on Linux and `param` is valid initialized storage.
    unsafe {
        libc::sched_setscheduler(0, libc::SCHED_FIFO | libc::SCHED_RESET_ON_FORK, &param) == 0
    }
}

#[cfg(not(target_os = "linux"))]
pub fn try_enable_realtime_priority(_priority: i32) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::{
        clock_ns, monotonic_ns, monotonic_raw_ns, realtime_ns, try_enable_realtime_priority,
    };

    #[test]
    fn monotonic_and_raw_clocks_advance_and_reject_invalid_clock_id() {
        let first = monotonic_ns().unwrap();
        let second = monotonic_ns().unwrap();
        assert!(first > 0);
        assert!(second >= first);
        assert!(monotonic_raw_ns().unwrap() > 0);
        assert!(realtime_ns().unwrap() > 0);
        assert_eq!(clock_ns(-1).unwrap_err().raw_os_error(), Some(libc::EINVAL));
    }

    #[test]
    fn realtime_priority_is_best_effort_and_never_panics() {
        // Run on a short-lived worker thread so any successful RT elevation under root/RLIMIT_RTPRIO
        // never alters the test runner thread's scheduling policy.
        std::thread::spawn(|| {
            for prio in [-10, 0, 1, 10, 15, 20, 99] {
                let _enabled: bool = try_enable_realtime_priority(prio);
            }
        })
        .join()
        .unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sto_08_realtime_priority_sets_sched_reset_on_fork_when_permitted() {
        assert_ne!(
            libc::SCHED_FIFO | libc::SCHED_RESET_ON_FORK,
            libc::SCHED_FIFO
        );
        std::thread::spawn(|| {
            let enabled = try_enable_realtime_priority(5);
            // SAFETY: `pid == 0` queries the calling thread's scheduling policy.
            let policy = unsafe { libc::sched_getscheduler(0) };
            assert!(policy >= 0);
            if enabled {
                assert_eq!(policy & libc::SCHED_FIFO, libc::SCHED_FIFO);
                assert_ne!(policy & libc::SCHED_RESET_ON_FORK, 0);
            } else {
                assert_eq!(policy, libc::SCHED_OTHER);
            }
        })
        .join()
        .unwrap();
    }
}
