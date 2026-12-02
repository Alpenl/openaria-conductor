use miro_ego_core::sys::clock;
use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::RawFd;
use std::os::raw::c_ulong;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::Duration;

const UVC_GET_CUR: u8 = 0x81;
const UVC_GET_LEN: u8 = 0x85;
const UVC_CS_INTERFACE: u8 = 0x24;
const UVC_EXTENSION_UNIT: u8 = 0x06;
const PACKET_BYTES: usize = 27;
const GENERIC_XU_PAYLOAD_MAX: usize = 256;
const KNOWN_IMU_UNIT: u8 = 3;
const KNOWN_IMU_SELECTOR: u8 = 1;
const SAMPLES_PER_PACKET: usize = 2;
const DEVICE_TIMESTAMP_MODULUS: u64 = 1 << 24;
const DEFAULT_STALE_POLL: Duration = Duration::from_millis(1);
const DEFAULT_SAMPLE_PERIOD_NS: u64 = 2_500_000;
const XU_GUID_BYTES: [u8; 16] = [
    0x2c, 0xf4, 0xc2, 0xd5, 0x08, 0x18, 0x9f, 0x4d, 0xbe, 0x56, 0x75, 0x3e, 0x27, 0x1c, 0x92, 0x44,
];

#[repr(C)]
struct UvcXuControlQuery {
    unit: u8,
    selector: u8,
    query: u8,
    size: u16,
    data: *mut u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImuError {
    pub code: &'static str,
    pub message: String,
    pub retryable: bool,
}

impl ImuError {
    pub const XU_NOT_FOUND_CODE: &'static str = "xu_not_found";

    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: false,
        }
    }

    fn retryable(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: true,
        }
    }

    fn io(code: &'static str, context: &str, error: io::Error) -> Self {
        Self::new(code, format!("{context}: {error}"))
    }

    /// Returns `true` when UVC Extension Unit discovery found USB descriptors
    /// for the video device, but the Miro-Ego IMU XU GUID was absent.
    pub fn is_xu_not_found(&self) -> bool {
        self.code == Self::XU_NOT_FOUND_CODE
    }

    /// Returns `true` when the camera lacks the Miro-Ego IMU XU or USB sysfs
    /// descriptors (e.g. non-IMU UVC webcam or virtual/CSI V4L2 device).
    pub fn is_xu_unavailable(&self) -> bool {
        matches!(self.code, "xu_not_found" | "xu_discovery_unavailable")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawVector3 {
    pub x: i16,
    pub y: i16,
    pub z: i16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImuSample {
    pub sequence: u64,
    pub packet_sequence: u64,
    pub sample_index: u8,
    pub device_timestamp_raw: u32,
    pub device_ticks: u64,
    pub host_read_start_ns: u64,
    pub host_read_end_ns: u64,
    pub host_monotonic_ns: u64,
    pub accelerometer: RawVector3,
    pub gyroscope: RawVector3,
    pub sync_offset_ns: Option<i64>,
    pub sync_residual_ns: Option<u64>,
    pub sync_quality: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImuObservation {
    pub samples: [ImuSample; SAMPLES_PER_PACKET],
    pub dropped_samples: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PacketRead {
    payload: [u8; PACKET_BYTES],
    host_read_start_ns: u64,
    host_read_end_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedRawSample {
    sample_index: u8,
    accelerometer: RawVector3,
    gyroscope: RawVector3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedPacket {
    device_timestamp_raw: u32,
    samples: [DecodedRawSample; SAMPLES_PER_PACKET],
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct SyncEstimate {
    offset_ns: Option<i64>,
    residual_ns: Option<u64>,
    quality: &'static str,
}

#[derive(Debug, Clone, Copy)]
struct SyncPoint {
    device_ticks: u64,
    host_ns: u64,
    uncertainty_ns: u64,
}

pub struct Collector {
    io: Mutex<IoState>,
    latest_observation: Mutex<Option<ImuObservation>>,
    stop: AtomicBool,
    stop_gate: (Mutex<bool>, Condvar),
}

struct IoState {
    fd: Option<RawFd>,
    unit: u8,
    selector: u8,
    stale_poll_interval: Duration,
    last_payload: Option<[u8; PACKET_BYTES]>,
    unwrapper: TimestampUnwrapper,
    synchronizer: TimeSynchronizer,
    packet_sequence: u64,
    sample_sequence: u64,
    last_device_ticks: Option<u64>,
    min_positive_tick_delta: Option<u64>,
    nominal_packet_ticks: Option<u64>,
    observed_tick_deltas: usize,
    last_packet_monotonic_ns: Option<u64>,
    last_sample_monotonic_ns: Option<u64>,
}

impl Collector {
    pub fn open(
        device: &str,
        unit: Option<u8>,
        selector: u8,
        stale_poll_interval: Option<Duration>,
    ) -> Result<Self, ImuError> {
        if selector == 0 {
            return Err(ImuError::new(
                "invalid_argument",
                "UVC XU selector must be non-zero",
            ));
        }
        let (fp, unit, from_cache) = match unit {
            Some(0) => {
                return Err(ImuError::new(
                    "invalid_argument",
                    "UVC XU unit must be non-zero",
                ));
            }
            Some(value) => (None, value, false),
            None => {
                let fp = probe_video_node_fingerprint(device);
                if let Some(ref cur_fp) = fp
                    && let Some(cached_unit) = xu_discovery_cache().lookup(device, cur_fp)
                {
                    (fp, cached_unit, true)
                } else {
                    let discovered = discover_uvc_xu_unit(device)?;
                    (fp, discovered, false)
                }
            }
        };
        let fd = match open_device(device) {
            Ok(fd) => fd,
            Err(error) => {
                if from_cache {
                    invalidate_xu_cache(Some(device));
                }
                return Err(error);
            }
        };
        let mut io = IoState::new(
            Some(fd),
            unit,
            selector,
            stale_poll_interval.unwrap_or(DEFAULT_STALE_POLL),
        );
        if let Err(error) = io.verify_packet_length() {
            io.close();
            if from_cache {
                invalidate_xu_cache(Some(device));
                let fresh_unit = discover_uvc_xu_unit(device)?;
                if fresh_unit != unit {
                    let retry_fd = open_device(device)?;
                    let mut retry_io = IoState::new(
                        Some(retry_fd),
                        fresh_unit,
                        selector,
                        stale_poll_interval.unwrap_or(DEFAULT_STALE_POLL),
                    );
                    if let Err(retry_err) = retry_io.verify_packet_length() {
                        retry_io.close();
                        return Err(retry_err);
                    }
                    if let Some(cur_fp) = probe_video_node_fingerprint(device) {
                        xu_discovery_cache().insert(device, cur_fp, fresh_unit);
                    }
                    return Ok(Self {
                        io: Mutex::new(retry_io),
                        latest_observation: Mutex::new(None),
                        stop: AtomicBool::new(false),
                        stop_gate: (Mutex::new(false), Condvar::new()),
                    });
                }
            }
            return Err(error);
        }
        if !from_cache && let Some(cur_fp) = fp {
            xu_discovery_cache().insert(device, cur_fp, unit);
        }
        Ok(Self {
            io: Mutex::new(io),
            latest_observation: Mutex::new(None),
            stop: AtomicBool::new(false),
            stop_gate: (Mutex::new(false), Condvar::new()),
        })
    }

    pub fn read(&self, timeout: Duration) -> Result<ImuObservation, ImuError> {
        if timeout.is_zero() {
            return Err(ImuError::new(
                "invalid_argument",
                "IMU timeout must be positive",
            ));
        }
        let result = {
            let mut io = self
                .io
                .lock()
                .map_err(|_| ImuError::new("native_imu_poisoned", "IMU mutex is poisoned"))?;
            if self.stop.load(Ordering::Acquire) {
                io.close();
                return Err(ImuError::new("invalid_state", "IMU source is closed"));
            }
            let result = io.read(timeout, &self.stop, &self.stop_gate);
            match &result {
                Ok(observation) => {
                    if let Ok(mut latest) = self.latest_observation.lock() {
                        *latest = Some(observation.clone());
                    }
                    if self.stop.load(Ordering::Acquire) {
                        io.close();
                    }
                }
                Err(error) if error.retryable && !self.stop.load(Ordering::Acquire) => {}
                Err(_) => {
                    io.close();
                }
            }
            result
        };
        // Explicit SeqCst fence after releasing `io` so weak-memory architectures
        // (AArch64) cannot reorder `Release` unlock past the `SeqCst` stop check.
        fence(Ordering::SeqCst);
        if self.stop.load(Ordering::SeqCst) {
            if let Ok(mut io) = self.io.try_lock() {
                io.close();
            }
        }
        result
    }

    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
        match self.stop_gate.0.lock() {
            Ok(mut stopped) => {
                *stopped = true;
                self.stop_gate.1.notify_all();
            }
            Err(poisoned) => {
                *poisoned.into_inner() = true;
                self.stop_gate.1.notify_all();
            }
        }
        fence(Ordering::SeqCst);
        if let Ok(mut io) = self.io.try_lock() {
            io.close();
        }
    }

    pub fn latest_observation(&self) -> Result<Option<ImuObservation>, ImuError> {
        self.latest_observation
            .lock()
            .map(|latest| latest.clone())
            .map_err(|_| ImuError::new("native_imu_poisoned", "IMU mutex is poisoned"))
    }

    #[cfg(test)]
    pub(crate) fn test_with_fd(fd: Option<RawFd>) -> Self {
        Self {
            io: Mutex::new(IoState::new(
                fd,
                KNOWN_IMU_UNIT,
                KNOWN_IMU_SELECTOR,
                Duration::from_millis(1),
            )),
            latest_observation: Mutex::new(None),
            stop: AtomicBool::new(false),
            stop_gate: (Mutex::new(false), Condvar::new()),
        }
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        match self.stop_gate.0.lock() {
            Ok(mut stopped) => {
                *stopped = true;
                self.stop_gate.1.notify_all();
            }
            Err(poisoned) => {
                *poisoned.into_inner() = true;
                self.stop_gate.1.notify_all();
            }
        }
        if let Ok(io) = self.io.get_mut() {
            io.close();
        }
    }
}

impl IoState {
    fn new(fd: Option<RawFd>, unit: u8, selector: u8, stale_poll_interval: Duration) -> Self {
        Self {
            fd,
            unit,
            selector,
            stale_poll_interval,
            last_payload: None,
            unwrapper: TimestampUnwrapper::new(DEVICE_TIMESTAMP_MODULUS),
            synchronizer: TimeSynchronizer::default(),
            packet_sequence: 0,
            sample_sequence: 0,
            last_device_ticks: None,
            min_positive_tick_delta: None,
            nominal_packet_ticks: None,
            observed_tick_deltas: 0,
            last_packet_monotonic_ns: None,
            last_sample_monotonic_ns: None,
        }
    }
    fn verify_packet_length(&mut self) -> Result<(), ImuError> {
        let payload = self.query(UVC_GET_LEN, 2, "xu_query_failed")?;
        if payload.len() != 2 {
            return Err(ImuError::new(
                "xu_query_failed",
                "UVC GET_LEN did not return two bytes",
            ));
        }
        let packet_bytes = u16::from_le_bytes([payload[0], payload[1]]);
        if usize::from(packet_bytes) != PACKET_BYTES {
            return Err(ImuError::new(
                "unsupported_packet_length",
                format!(
                    "Miro-Ego XU packet must be {PACKET_BYTES} bytes, device reports {packet_bytes}"
                ),
            ));
        }
        Ok(())
    }

    fn read(
        &mut self,
        timeout: Duration,
        stop: &AtomicBool,
        stop_gate: &(Mutex<bool>, Condvar),
    ) -> Result<ImuObservation, ImuError> {
        let packet_read = self.read_fresh_packet(timeout, stop, stop_gate)?;
        self.observe_packet(packet_read)
    }

    fn observe_packet(&mut self, packet_read: PacketRead) -> Result<ImuObservation, ImuError> {
        let packet = decode_packet(&packet_read.payload);
        let device_ticks = self
            .unwrapper
            .update(u64::from(packet.device_timestamp_raw))?;
        let estimate = self.synchronizer.add(
            device_ticks,
            packet_read.host_read_start_ns,
            packet_read.host_read_end_ns,
        )?;

        let mut dropped_samples = 0_u64;
        if let Some(prev_ticks) = self.last_device_ticks {
            let tick_delta = device_ticks.saturating_sub(prev_ticks);
            if tick_delta > 0 {
                if let Some(nominal) = self.nominal_packet_ticks
                    && nominal > 0
                {
                    if u128::from(tick_delta) * 2 > u128::from(nominal) * 3 {
                        let rounded_packets = (u128::from(tick_delta) * 2 + u128::from(nominal))
                            / (u128::from(nominal) * 2);
                        let missed_packets = u64::try_from(rounded_packets.saturating_sub(1))
                            .unwrap_or(u64::MAX)
                            .max(1);
                        dropped_samples = missed_packets.saturating_mul(SAMPLES_PER_PACKET as u64);
                    } else if tick_delta < nominal {
                        self.nominal_packet_ticks = Some(tick_delta);
                    }
                }
                self.min_positive_tick_delta = Some(
                    self.min_positive_tick_delta
                        .map_or(tick_delta, |cur| cur.min(tick_delta)),
                );
                self.observed_tick_deltas = self.observed_tick_deltas.saturating_add(1);
                if self.nominal_packet_ticks.is_none() && self.observed_tick_deltas >= 2 {
                    self.nominal_packet_ticks = self.min_positive_tick_delta;
                }
            }
        }
        self.last_device_ticks = Some(device_ticks);

        let packet_mono_ns =
            midpoint_ns(packet_read.host_read_start_ns, packet_read.host_read_end_ns);
        let sample_period_ns = self
            .last_packet_monotonic_ns
            .and_then(|prev| packet_mono_ns.checked_sub(prev))
            .map(|packet_dt| (packet_dt / (SAMPLES_PER_PACKET as u64)).max(1))
            .unwrap_or(DEFAULT_SAMPLE_PERIOD_NS)
            .min(DEFAULT_SAMPLE_PERIOD_NS * 4);
        let raw_sample0_ns = packet_mono_ns.saturating_sub(sample_period_ns);
        let sample0_mono_ns = match self.last_sample_monotonic_ns {
            Some(prev) => raw_sample0_ns.max(prev.saturating_add(1)),
            None => raw_sample0_ns,
        };
        let sample1_mono_ns = packet_mono_ns.max(sample0_mono_ns.saturating_add(1));
        let sample_mono = [sample0_mono_ns, sample1_mono_ns];
        self.last_packet_monotonic_ns = Some(packet_mono_ns);
        self.last_sample_monotonic_ns = Some(sample1_mono_ns);

        let packet_sequence = self.packet_sequence;
        let first_sequence = self.sample_sequence;
        let samples = packet.samples.map(|raw| {
            let idx = usize::from(raw.sample_index);
            let sequence = first_sequence + u64::from(raw.sample_index);
            ImuSample {
                sequence,
                packet_sequence,
                sample_index: raw.sample_index,
                device_timestamp_raw: packet.device_timestamp_raw,
                device_ticks,
                host_read_start_ns: packet_read.host_read_start_ns,
                host_read_end_ns: packet_read.host_read_end_ns,
                host_monotonic_ns: sample_mono.get(idx).copied().unwrap_or(sample1_mono_ns),
                accelerometer: raw.accelerometer,
                gyroscope: raw.gyroscope,
                sync_offset_ns: estimate.offset_ns,
                sync_residual_ns: estimate.residual_ns,
                sync_quality: estimate.quality,
            }
        });
        self.packet_sequence += 1;
        self.sample_sequence += SAMPLES_PER_PACKET as u64;
        Ok(ImuObservation {
            samples,
            dropped_samples,
        })
    }

    fn read_fresh_packet(
        &mut self,
        timeout: Duration,
        stop: &AtomicBool,
        stop_gate: &(Mutex<bool>, Condvar),
    ) -> Result<PacketRead, ImuError> {
        let deadline = monotonic_ns()?.saturating_add(duration_ns(timeout)?);
        loop {
            if stop.load(Ordering::Acquire) {
                return Err(ImuError::new("invalid_state", "IMU source is closed"));
            }
            let host_read_start_ns = monotonic_ns()?;
            let payload = self.query(UVC_GET_CUR, PACKET_BYTES, "disconnected")?;
            let host_read_end_ns = monotonic_ns()?;
            if payload.len() != PACKET_BYTES {
                return Err(ImuError::new(
                    "invalid_packet_length",
                    format!(
                        "UVC GET_CUR returned {} bytes instead of {PACKET_BYTES}",
                        payload.len()
                    ),
                ));
            }
            let mut packet = [0_u8; PACKET_BYTES];
            packet.copy_from_slice(&payload);
            if self.accept_payload(packet) {
                return Ok(PacketRead {
                    payload: packet,
                    host_read_start_ns,
                    host_read_end_ns,
                });
            }
            if stop.load(Ordering::Acquire) {
                return Err(ImuError::new("invalid_state", "IMU source is closed"));
            }
            if host_read_end_ns >= deadline {
                return Err(ImuError::retryable(
                    "sensor_stalled",
                    "IMU did not advance before timeout",
                ));
            }
            let remaining = Duration::from_nanos(deadline - host_read_end_ns);
            wait_interruptible(stop, stop_gate, self.stale_poll_interval.min(remaining));
        }
    }

    fn accept_payload(&mut self, payload: [u8; PACKET_BYTES]) -> bool {
        // Frame numbers can repeat while both IMU slots continue updating.
        if self.last_payload == Some(payload) {
            return false;
        }
        self.last_payload = Some(payload);
        true
    }

    fn query(
        &mut self,
        request: u8,
        size: usize,
        error_code: &'static str,
    ) -> Result<Vec<u8>, ImuError> {
        if size == 0 || size > u16::MAX as usize {
            return Err(ImuError::new(
                "invalid_argument",
                "UVC XU query size is out of range",
            ));
        }
        validate_xu_query(self.unit, self.selector, request, size)?;
        let fd = self
            .fd
            .ok_or_else(|| ImuError::new("invalid_state", "IMU source is closed"))?;
        let mut buffer = vec![0_u8; size];
        let mut query = UvcXuControlQuery {
            unit: self.unit,
            selector: self.selector,
            query: request,
            size: size as u16,
            data: buffer.as_mut_ptr(),
        };
        let status = loop {
            let result = unsafe { libc::ioctl(fd, uvc_ioctl_ctrl_query(), &mut query) };
            if result == 0 {
                break Ok(());
            }
            if result > 0 {
                break Err(Ok(result));
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break Err(Err(error));
        };
        match status {
            Ok(()) => Ok(buffer),
            Err(Ok(result)) => {
                let message = format!("UVC XU query returned non-zero status {result}");
                if error_code == "disconnected" {
                    return Err(ImuError::retryable(
                        "disconnected",
                        format!("IMU read failed: {message}"),
                    ));
                }
                Err(ImuError::new(error_code, message))
            }
            Err(Err(error)) => {
                if error_code == "disconnected" {
                    return Err(ImuError::retryable(
                        "disconnected",
                        format!("IMU read failed: {error}"),
                    ));
                }
                Err(ImuError::io(error_code, "UVC XU query failed", error))
            }
        }
    }

    fn close(&mut self) {
        if let Some(fd) = self.fd.take() {
            unsafe {
                libc::close(fd);
            }
        }
    }
}

fn is_get_request(request: u8) -> bool {
    request & 0x80 != 0
}

fn validate_xu_query(unit: u8, selector: u8, request: u8, size: usize) -> Result<(), ImuError> {
    if !is_get_request(request) {
        return Err(ImuError::new(
            "xu_query_denied",
            "UVC XU SET requests are disabled",
        ));
    }
    if request == UVC_GET_CUR && unit == 4 && matches!(selector, 10 | 15) {
        return Err(ImuError::new(
            "xu_query_denied",
            "UVC XU GET_CUR is denied for this unit/selector",
        ));
    }
    if request == UVC_GET_CUR && unit == KNOWN_IMU_UNIT && selector == KNOWN_IMU_SELECTOR {
        if size != PACKET_BYTES {
            return Err(ImuError::new(
                "xu_query_denied",
                format!("known IMU UVC XU GET_CUR must request exactly {PACKET_BYTES} bytes"),
            ));
        }
        return Ok(());
    }
    if size > GENERIC_XU_PAYLOAD_MAX {
        return Err(ImuError::new(
            "xu_query_denied",
            format!("unknown UVC XU payloads are limited to {GENERIC_XU_PAYLOAD_MAX} bytes"),
        ));
    }
    Ok(())
}

fn open_device(device: &str) -> Result<RawFd, ImuError> {
    let device = CString::new(device)
        .map_err(|_| ImuError::new("invalid_argument", "device contains NUL"))?;
    let fd = loop {
        let fd = unsafe {
            libc::open(
                device.as_ptr(),
                libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd >= 0 {
            break fd;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(ImuError::io("disconnected", "open IMU video device", error));
        }
    };
    Ok(fd)
}

fn uvc_ioctl_ctrl_query() -> c_ulong {
    const IOC_NRBITS: u64 = 8;
    const IOC_TYPEBITS: u64 = 8;
    const IOC_SIZEBITS: u64 = 14;
    const IOC_NRSHIFT: u64 = 0;
    const IOC_TYPESHIFT: u64 = IOC_NRSHIFT + IOC_NRBITS;
    const IOC_SIZESHIFT: u64 = IOC_TYPESHIFT + IOC_TYPEBITS;
    const IOC_DIRSHIFT: u64 = IOC_SIZESHIFT + IOC_SIZEBITS;
    const IOC_READ_WRITE: u64 = 3;
    ((IOC_READ_WRITE << IOC_DIRSHIFT)
        | ((std::mem::size_of::<UvcXuControlQuery>() as u64) << IOC_SIZESHIFT)
        | ((b'u' as u64) << IOC_TYPESHIFT)
        | (0x21 << IOC_NRSHIFT)) as c_ulong
}

fn wait_interruptible(stop: &AtomicBool, stop_gate: &(Mutex<bool>, Condvar), duration: Duration) {
    if duration.is_zero() || stop.load(Ordering::Acquire) {
        return;
    }
    let stopped = match stop_gate.0.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    };
    let _ = stop_gate.1.wait_timeout_while(stopped, duration, |closed| {
        !*closed && !stop.load(Ordering::Acquire)
    });
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VideoNodeFingerprint {
    dev_rdev: u64,
    sysfs_device_link: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedXuEntry {
    fingerprint: VideoNodeFingerprint,
    unit: u8,
}

#[derive(Default)]
struct XuDiscoveryCache {
    entries: Mutex<HashMap<String, CachedXuEntry>>,
}

impl XuDiscoveryCache {
    fn lookup(&self, device: &str, current_fp: &VideoNodeFingerprint) -> Option<u8> {
        let guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard
            .get(device)
            .filter(|entry| &entry.fingerprint == current_fp)
            .map(|entry| entry.unit)
    }

    fn insert(&self, device: &str, fingerprint: VideoNodeFingerprint, unit: u8) {
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.insert(device.to_owned(), CachedXuEntry { fingerprint, unit });
    }

    fn invalidate(&self, device: Option<&str>) {
        let mut guard = match self.entries.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        match device {
            Some(dev) => {
                guard.remove(dev);
            }
            None => {
                guard.clear();
            }
        }
    }

    #[cfg(test)]
    fn resolve_with<FP, D>(
        &self,
        device: &str,
        probe_fp: FP,
        discover: D,
    ) -> Result<(u8, bool), ImuError>
    where
        FP: FnOnce(&str) -> Option<VideoNodeFingerprint>,
        D: FnOnce(&str) -> Result<u8, ImuError>,
    {
        let fp = probe_fp(device);
        if let Some(ref cur_fp) = fp
            && let Some(unit) = self.lookup(device, cur_fp)
        {
            return Ok((unit, true));
        }
        let unit = discover(device)?;
        if let Some(cur_fp) = fp {
            self.insert(device, cur_fp, unit);
        }
        Ok((unit, false))
    }
}

fn xu_discovery_cache() -> &'static XuDiscoveryCache {
    static CACHE: OnceLock<XuDiscoveryCache> = OnceLock::new();
    CACHE.get_or_init(XuDiscoveryCache::default)
}

/// Invalidate cached UVC Extension Unit discovery entries (for a single device path or all).
pub fn invalidate_xu_cache(device: Option<&str>) {
    xu_discovery_cache().invalidate(device);
}

fn probe_video_node_fingerprint(device: &str) -> Option<VideoNodeFingerprint> {
    let meta = fs::metadata(device).ok()?;
    let name = resolve_video_node_name(Path::new(device))?;
    let sysfs_device = Path::new("/sys")
        .join("class")
        .join("video4linux")
        .join(&name)
        .join("device");
    let sysfs_device_link = fs::read_link(&sysfs_device).ok()?;
    Some(VideoNodeFingerprint {
        dev_rdev: meta.rdev(),
        sysfs_device_link,
    })
}

fn resolve_video_node_name(device: &Path) -> Option<String> {
    let canonical = fs::canonicalize(device).unwrap_or_else(|_| PathBuf::from(device));
    canonical
        .file_name()
        .and_then(|value| value.to_str())
        .map(str::to_owned)
}

fn discover_uvc_xu_unit(device: &str) -> Result<u8, ImuError> {
    let name = resolve_video_node_name(Path::new(device))
        .ok_or_else(|| ImuError::new("xu_discovery_unavailable", "invalid video device path"))?;
    let class_entry = Path::new("/sys")
        .join("class")
        .join("video4linux")
        .join(&name)
        .join("device");
    let resolved = fs::canonicalize(&class_entry).map_err(|error| {
        ImuError::io(
            "xu_discovery_unavailable",
            "locate video device USB sysfs descriptor",
            error,
        )
    })?;
    for parent in resolved.ancestors() {
        let descriptor_path = parent.join("descriptors");
        let descriptors = match fs::read(&descriptor_path) {
            Ok(value) => value,
            Err(_) => continue,
        };
        match find_uvc_xu_unit(&descriptors) {
            Ok(unit) => return Ok(unit),
            Err(error) if error.code == "xu_not_found" => continue,
            Err(error) => return Err(error),
        }
    }
    Err(ImuError::new(
        "xu_not_found",
        format!("UVC XU GUID was not found for {device}"),
    ))
}

fn parse_uvc_extension_units(descriptors: &[u8]) -> Result<Vec<(u8, [u8; 16])>, ImuError> {
    let mut units = Vec::new();
    let mut offset = 0_usize;
    while offset < descriptors.len() {
        if descriptors.len() - offset < 2 {
            return Err(ImuError::new(
                "xu_descriptor_invalid",
                "USB descriptor has a truncated header",
            ));
        }
        let length = usize::from(descriptors[offset]);
        if length < 2 || offset + length > descriptors.len() {
            return Err(ImuError::new(
                "xu_descriptor_invalid",
                "USB descriptor has an invalid length",
            ));
        }
        if descriptors[offset + 1] == UVC_CS_INTERFACE
            && length >= 20
            && descriptors[offset + 2] == UVC_EXTENSION_UNIT
        {
            let mut guid = [0_u8; 16];
            guid.copy_from_slice(&descriptors[offset + 4..offset + 20]);
            units.push((descriptors[offset + 3], guid));
        }
        offset += length;
    }
    Ok(units)
}

fn find_uvc_xu_unit(descriptors: &[u8]) -> Result<u8, ImuError> {
    let mut selected = None;
    for (unit, guid) in parse_uvc_extension_units(descriptors)? {
        if guid == XU_GUID_BYTES {
            if unit == 0 {
                return Err(ImuError::new(
                    "xu_descriptor_invalid",
                    "UVC XU unit ID must be non-zero",
                ));
            }
            if selected.is_some() {
                return Err(ImuError::new(
                    "xu_ambiguous",
                    "UVC XU GUID matched multiple units",
                ));
            }
            selected = Some(unit);
        }
    }
    selected.ok_or_else(|| ImuError::new("xu_not_found", "UVC XU GUID was not found"))
}

fn decode_packet(payload: &[u8; PACKET_BYTES]) -> DecodedPacket {
    let device_timestamp_raw = device_timestamp(payload);
    let mut axes = [0_i16; 12];
    for (index, chunk) in payload[3..].chunks_exact(2).enumerate() {
        axes[index] = i16::from_be_bytes([chunk[0], chunk[1]]);
    }
    let sample = |index: usize| {
        let start = index * 6;
        DecodedRawSample {
            sample_index: index as u8,
            accelerometer: RawVector3 {
                x: axes[start],
                y: axes[start + 1],
                z: axes[start + 2],
            },
            gyroscope: RawVector3 {
                x: axes[start + 3],
                y: axes[start + 4],
                z: axes[start + 5],
            },
        }
    };
    DecodedPacket {
        device_timestamp_raw,
        samples: [sample(0), sample(1)],
    }
}

fn device_timestamp(payload: &[u8]) -> u32 {
    (u32::from(payload[0]) << 16) | (u32::from(payload[1]) << 8) | u32::from(payload[2])
}

struct TimestampUnwrapper {
    modulus: u64,
    raw: Option<u64>,
    unwrapped: Option<u64>,
}

impl TimestampUnwrapper {
    fn new(modulus: u64) -> Self {
        Self {
            modulus,
            raw: None,
            unwrapped: None,
        }
    }

    fn update(&mut self, raw: u64) -> Result<u64, ImuError> {
        if raw >= self.modulus {
            return Err(ImuError::new(
                "invalid_timestamp",
                "device time exceeds 24-bit range",
            ));
        }
        let Some(previous_raw) = self.raw else {
            self.raw = Some(raw);
            self.unwrapped = Some(raw);
            return Ok(raw);
        };
        let delta = (raw + self.modulus - previous_raw) % self.modulus;
        if delta == 0 {
            return Ok(self.unwrapped.unwrap_or(raw));
        }
        if delta > self.modulus / 2 {
            return Err(ImuError::retryable(
                "timestamp_regression",
                "device time regressed",
            ));
        }
        let current = self.unwrapped.unwrap_or(raw).saturating_add(delta);
        self.raw = Some(raw);
        self.unwrapped = Some(current);
        Ok(current)
    }
}

struct TimeSynchronizer {
    points: VecDeque<SyncPoint>,
    last_host_ns: Option<u64>,
    minimum_points: usize,
    window_points: usize,
    good_residual_ns: u64,
}

impl Default for TimeSynchronizer {
    fn default() -> Self {
        Self {
            points: VecDeque::with_capacity(64),
            last_host_ns: None,
            minimum_points: 3,
            window_points: 64,
            good_residual_ns: 1_000_000,
        }
    }
}

impl TimeSynchronizer {
    fn add(
        &mut self,
        device_ticks: u64,
        host_read_start_ns: u64,
        host_read_end_ns: u64,
    ) -> Result<SyncEstimate, ImuError> {
        if host_read_end_ns < host_read_start_ns {
            return Err(ImuError::new(
                "invalid_time_evidence",
                "device time or host read interval is invalid",
            ));
        }
        let host_ns = midpoint_ns(host_read_start_ns, host_read_end_ns);
        if let Some(previous) = self.points.back() {
            if device_ticks < previous.device_ticks
                || self.last_host_ns.is_some_and(|last| host_ns <= last)
            {
                return Err(ImuError::retryable(
                    "non_monotonic_time",
                    "time evidence must move strictly forward",
                ));
            }
            self.last_host_ns = Some(host_ns);
            if device_ticks == previous.device_ticks {
                // This response has no independent device-time anchor. Do not
                // reuse a frame fit as if it timed the new IMU samples.
                return Ok(SyncEstimate {
                    offset_ns: None,
                    residual_ns: None,
                    quality: "insufficient",
                });
            }
        }
        self.last_host_ns = Some(host_ns);
        if self.points.len() == self.window_points {
            self.points.pop_front();
        }
        self.points.push_back(SyncPoint {
            device_ticks,
            host_ns,
            uncertainty_ns: (host_read_end_ns - host_read_start_ns) / 2,
        });
        self.estimate()
    }

    fn estimate(&self) -> Result<SyncEstimate, ImuError> {
        let count = self.points.len();
        if count < self.minimum_points {
            return Ok(SyncEstimate {
                offset_ns: None,
                residual_ns: None,
                quality: "insufficient",
            });
        }
        let Some(origin) = self.points.front().copied() else {
            return Ok(SyncEstimate {
                offset_ns: None,
                residual_ns: None,
                quality: "insufficient",
            });
        };
        let count_f64 = count as f64;
        let mean_dx = self
            .points
            .iter()
            .map(|point| (point.device_ticks - origin.device_ticks) as f64)
            .sum::<f64>()
            / count_f64;
        let mean_dy = self
            .points
            .iter()
            .map(|point| (point.host_ns - origin.host_ns) as f64)
            .sum::<f64>()
            / count_f64;
        let denominator = self
            .points
            .iter()
            .map(|point| {
                let x = (point.device_ticks - origin.device_ticks) as f64 - mean_dx;
                x * x
            })
            .sum::<f64>();
        if denominator == 0.0 {
            return Ok(SyncEstimate {
                offset_ns: None,
                residual_ns: None,
                quality: "insufficient",
            });
        }
        let scale = self
            .points
            .iter()
            .map(|point| {
                let x = (point.device_ticks - origin.device_ticks) as f64 - mean_dx;
                let y = (point.host_ns - origin.host_ns) as f64 - mean_dy;
                x * y
            })
            .sum::<f64>()
            / denominator;
        if !scale.is_finite() || scale <= 0.0 {
            return Err(ImuError::new(
                "invalid_clock_fit",
                "device clock fit slope is invalid",
            ));
        }
        let delta_from_origin = (mean_dy - scale * mean_dx) - scale * (origin.device_ticks as f64);
        if !delta_from_origin.is_finite()
            || delta_from_origin < (i64::MIN as f64)
            || delta_from_origin > (i64::MAX as f64)
        {
            return Err(ImuError::new(
                "invalid_clock_fit",
                "device clock offset is out of range",
            ));
        }
        let offset_i128 = i128::from(origin.host_ns) + (delta_from_origin.round() as i128);
        let offset_ns = i64::try_from(offset_i128).map_err(|_| {
            ImuError::new("invalid_clock_fit", "device clock offset overflowed i64")
        })?;
        let fit_residual = self
            .points
            .iter()
            .map(|point| {
                let x = (point.device_ticks - origin.device_ticks) as f64 - mean_dx;
                let y = (point.host_ns - origin.host_ns) as f64 - mean_dy;
                (y - scale * x).abs()
            })
            .fold(0.0_f64, f64::max);
        let uncertainty = self
            .points
            .iter()
            .map(|point| point.uncertainty_ns)
            .max()
            .unwrap_or(0);
        let residual = (fit_residual.ceil() as u64).saturating_add(uncertainty);
        let quality = if residual > self.good_residual_ns {
            "degraded"
        } else {
            "good"
        };
        Ok(SyncEstimate {
            offset_ns: Some(offset_ns),
            residual_ns: Some(residual),
            quality,
        })
    }
}

fn monotonic_ns() -> Result<u64, ImuError> {
    clock::monotonic_ns().map_err(|error| ImuError::io("clock_failed", "clock_gettime", error))
}

fn duration_ns(duration: Duration) -> Result<u64, ImuError> {
    u64::try_from(duration.as_nanos())
        .map_err(|_| ImuError::new("invalid_argument", "IMU timeout is too large"))
}

fn midpoint_ns(start_ns: u64, end_ns: u64) -> u64 {
    start_ns + (end_ns - start_ns) / 2
}

pub fn available() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(test)]
mod tests {
    use super::{
        Collector, DEVICE_TIMESTAMP_MODULUS, IoState, PACKET_BYTES, PacketRead, TimeSynchronizer,
        TimestampUnwrapper, UVC_CS_INTERFACE, UVC_EXTENSION_UNIT, UVC_GET_CUR, UVC_GET_LEN,
        XU_GUID_BYTES, decode_packet, find_uvc_xu_unit, validate_xu_query,
    };
    use std::sync::Mutex;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    fn packet(timestamp: u32, seed: i16) -> [u8; PACKET_BYTES] {
        let mut payload = [0_u8; PACKET_BYTES];
        payload[0..3].copy_from_slice(&timestamp.to_be_bytes()[1..4]);
        for index in 0..12 {
            let value = seed + index as i16;
            payload[3 + index * 2..5 + index * 2].copy_from_slice(&value.to_be_bytes());
        }
        payload
    }

    #[test]
    fn decodes_fixed_packet() {
        let payload = packet(0x123456, -6);
        let decoded = decode_packet(&payload);
        assert_eq!(decoded.device_timestamp_raw, 0x123456);
        assert_eq!(decoded.samples[0].accelerometer.x, -6);
        assert_eq!(decoded.samples[0].gyroscope.z, -1);
        assert_eq!(decoded.samples[1].accelerometer.x, 0);
        assert_eq!(decoded.samples[1].gyroscope.z, 5);
    }

    #[test]
    fn same_frame_updates_survive_filter_clock_and_observation() {
        let mut state = IoState::new(None, 3, 1, Duration::from_millis(1));
        let mut samples = Vec::new();
        let mut last_observation = None;
        for (index, (frame, seed)) in [(0xFF_FFFF, -6), (0xFF_FFFF, -5), (0, -4), (3, -3)]
            .into_iter()
            .enumerate()
        {
            let payload = packet(frame, seed);
            assert!(state.accept_payload(payload));
            assert!(!state.accept_payload(payload));
            let start = 1_000_000_000 + index as u64 * 5_000_000;
            let observation = state
                .observe_packet(PacketRead {
                    payload,
                    host_read_start_ns: start,
                    host_read_end_ns: start + 4_800_000,
                })
                .unwrap();
            assert_eq!(observation.dropped_samples, 0);
            assert!(
                observation.samples[0].host_monotonic_ns < observation.samples[1].host_monotonic_ns
            );
            assert_eq!(observation.samples[0].packet_sequence, index as u64);
            assert_eq!(observation.samples[0].accelerometer.x, seed);
            assert_eq!(observation.samples[1].gyroscope.z, seed + 11);
            if index == 1 {
                assert_eq!(observation.samples[0].sync_quality, "insufficient");
                assert_eq!(observation.samples[0].sync_offset_ns, None);
            }
            samples.extend(observation.samples.clone());
            last_observation = Some(observation);
        }
        assert!(
            samples
                .windows(2)
                .all(|w| w[0].host_monotonic_ns < w[1].host_monotonic_ns),
            "expected strictly increasing intra- and inter-packet host_monotonic_ns"
        );
        assert_eq!(
            samples
                .iter()
                .map(|sample| sample.sequence)
                .collect::<Vec<_>>(),
            (0..8).collect::<Vec<_>>()
        );
        assert_eq!(samples[4].device_ticks, 0x1_000000);
        assert_eq!(samples[6].device_ticks, 0x1_000003);
        assert_eq!(last_observation.unwrap().samples[1].sequence, 7);
        for pair in samples.windows(2) {
            assert_eq!(
                pair[1].host_monotonic_ns - pair[0].host_monotonic_ns,
                2_500_000
            );
        }
    }

    #[test]
    fn intra_packet_timestamps_have_uniform_two_point_five_ms_spacing_and_clamp_jitter() {
        let mut state = IoState::new(None, 3, 1, Duration::from_millis(1));
        let mut samples = Vec::new();
        for index in 0_u32..5 {
            let start = 10_000_000_000 + u64::from(index) * 5_000_000;
            let obs = state
                .observe_packet(PacketRead {
                    payload: packet(1_000 * (index + 1), index as i16),
                    host_read_start_ns: start,
                    host_read_end_ns: start,
                })
                .unwrap();
            samples.extend(obs.samples);
        }
        for pair in samples.windows(2) {
            assert_eq!(
                pair[1].host_monotonic_ns - pair[0].host_monotonic_ns,
                2_500_000
            );
        }

        // Tight/repeated packet timestamp clamps sample0 >= prev + 1 and sample1 > sample0.
        let prev_last = samples.last().unwrap().host_monotonic_ns;
        let tight = state
            .observe_packet(PacketRead {
                payload: packet(6_000, 9),
                host_read_start_ns: prev_last + 1,
                host_read_end_ns: prev_last + 1,
            })
            .unwrap();
        assert_eq!(tight.samples[0].host_monotonic_ns, prev_last + 1);
        assert_eq!(tight.samples[1].host_monotonic_ns, prev_last + 2);
    }

    #[test]
    fn dropped_samples_detected_when_device_ticks_exceed_one_point_five_nominal() {
        let mut state = IoState::new(None, 3, 1, Duration::from_millis(1));
        for (idx, ticks) in [1_000_u32, 2_000, 3_000, 4_400, 6_000, 9_000]
            .into_iter()
            .enumerate()
        {
            let start = 2_000_000_000 + (idx as u64) * 5_000_000;
            let obs = state
                .observe_packet(PacketRead {
                    payload: packet(ticks, idx as i16),
                    host_read_start_ns: start,
                    host_read_end_ns: start + 200_000,
                })
                .unwrap();
            let expected_drops = match ticks {
                6_000 => 2, // delta=1600 > 1.5*1000 -> 1 missed packet = 2 samples
                9_000 => 4, // delta=3000 > 1.5*1000 -> 2 missed packets = 4 samples
                _ => 0,     // delta=1400 <= 1.5*1000 -> jitter tolerated
            };
            assert_eq!(obs.dropped_samples, expected_drops, "at ticks={ticks}");
            assert!(obs.samples[0].host_monotonic_ns < obs.samples[1].host_monotonic_ns);
        }
    }

    #[test]
    fn latest_observation_and_close_never_block_on_io_lock() {
        let mut io = IoState::new(None, 3, 1, Duration::from_millis(1));
        let obs = io
            .observe_packet(PacketRead {
                payload: packet(10, 1),
                host_read_start_ns: 1_000,
                host_read_end_ns: 2_000,
            })
            .unwrap();
        let collector = Collector {
            io: Mutex::new(io),
            latest_observation: Mutex::new(Some(obs.clone())),
            stop: AtomicBool::new(false),
            stop_gate: (Mutex::new(false), std::sync::Condvar::new()),
        };
        let _io_guard = collector.io.lock().unwrap();
        let started = Instant::now();
        assert_eq!(collector.latest_observation().unwrap(), Some(obs));
        collector.close();
        assert!(started.elapsed() < Duration::from_millis(50));
        assert!(collector.stop.load(std::sync::atomic::Ordering::Acquire));
    }

    #[test]
    fn finds_matching_uvc_extension_unit() {
        let mut extension = vec![24, UVC_CS_INTERFACE, UVC_EXTENSION_UNIT, 7];
        extension.extend_from_slice(&XU_GUID_BYTES);
        extension.extend_from_slice(&[0, 0, 0, 0]);
        let mut descriptors = vec![4, 4, 0, 0];
        assert!(
            find_uvc_xu_unit(&descriptors)
                .unwrap_err()
                .is_xu_not_found()
        );
        assert!(
            find_uvc_xu_unit(&descriptors)
                .unwrap_err()
                .is_xu_unavailable()
        );
        descriptors.extend_from_slice(&extension);
        assert_eq!(find_uvc_xu_unit(&descriptors).unwrap(), 7);

        let mut zero_unit = vec![24, UVC_CS_INTERFACE, UVC_EXTENSION_UNIT, 0];
        zero_unit.extend_from_slice(&XU_GUID_BYTES);
        zero_unit.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            find_uvc_xu_unit(&zero_unit).unwrap_err().code,
            "xu_descriptor_invalid"
        );

        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("miro-ego-imu-sym-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(dir.join("by-id")).unwrap();
        let fake_node = dir.join("video7");
        std::fs::write(&fake_node, b"").unwrap();
        let sym = dir.join("by-id/usb-Miro_Ego_Cam-video-index0");
        std::os::unix::fs::symlink(&fake_node, &sym).unwrap();
        assert_eq!(
            super::resolve_video_node_name(&sym).as_deref(),
            Some("video7")
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validates_fail_closed_xu_query_shape() {
        assert!(validate_xu_query(3, 1, UVC_GET_CUR, PACKET_BYTES).is_ok());
        assert!(validate_xu_query(3, 1, UVC_GET_LEN, 2).is_ok());

        assert_eq!(
            validate_xu_query(4, 9, 0x01, 1).unwrap_err().code,
            "xu_query_denied"
        );
        assert_eq!(
            validate_xu_query(4, 10, UVC_GET_CUR, 16).unwrap_err().code,
            "xu_query_denied"
        );
        assert_eq!(
            validate_xu_query(4, 15, UVC_GET_CUR, 16).unwrap_err().code,
            "xu_query_denied"
        );
        assert_eq!(
            validate_xu_query(4, 9, UVC_GET_CUR, 257).unwrap_err().code,
            "xu_query_denied"
        );
        assert_eq!(
            validate_xu_query(3, 1, UVC_GET_CUR, PACKET_BYTES + 1)
                .unwrap_err()
                .code,
            "xu_query_denied"
        );
    }

    #[test]
    fn unwraps_rollover_and_rejects_regression() {
        let mut unwrapper = TimestampUnwrapper::new(256);
        assert_eq!(unwrapper.update(250).unwrap(), 250);
        assert_eq!(unwrapper.update(3).unwrap(), 259);
        let mut regressed = TimestampUnwrapper::new(256);
        regressed.update(10).unwrap();
        assert_eq!(
            regressed.update(9).unwrap_err().code,
            "timestamp_regression"
        );
        let mut full = TimestampUnwrapper::new(DEVICE_TIMESTAMP_MODULUS);
        assert_eq!(full.update(0xFF_FFFE).unwrap(), 0xFF_FFFE);
        assert_eq!(full.update(1).unwrap(), 0x1_000001);
    }

    #[test]
    fn synchronizer_reports_insufficient_then_good_and_degraded_residual() {
        let mut sync = TimeSynchronizer::default();
        assert_eq!(
            sync.add(1_000, 10_999_900, 11_000_100).unwrap().quality,
            "insufficient"
        );
        assert_eq!(
            sync.add(2_000, 11_999_900, 12_000_100).unwrap().quality,
            "insufficient"
        );
        let estimate = sync.add(3_000, 12_999_900, 13_000_100).unwrap();
        assert_eq!(estimate.quality, "good");
        assert_eq!(estimate.offset_ns, Some(10_000_000));
        assert_eq!(estimate.residual_ns, Some(100));

        let mut jittered = TimeSynchronizer::default();
        jittered.add(1_000, 10_999_900, 11_000_100).unwrap();
        jittered.add(2_000, 12_999_900, 13_000_100).unwrap();
        let degraded = jittered.add(3_000, 18_999_900, 19_000_100).unwrap();
        assert_eq!(degraded.quality, "degraded");
        assert!(degraded.residual_ns.unwrap() > 1_000_000);

        // Verify sub-nanosecond OLS precision above 2^53 ns (>104 days uptime)
        let mut long_uptime = TimeSynchronizer::default();
        let base_host: u64 = (1_u64 << 55) + 123_456_789;
        long_uptime
            .add(1_000, base_host + 999_900, base_host + 1_000_100)
            .unwrap();
        long_uptime
            .add(2_000, base_host + 1_999_900, base_host + 2_000_100)
            .unwrap();
        let high_est = long_uptime
            .add(3_000, base_host + 2_999_900, base_host + 3_000_100)
            .unwrap();
        assert_eq!(high_est.quality, "good");
        assert_eq!(high_est.residual_ns, Some(100));
        assert_eq!(high_est.offset_ns, Some(base_host as i64));
    }

    #[test]
    fn collector_read_preserves_io_on_retryable_error_and_closes_on_fatal() {
        let collector = Collector {
            io: Mutex::new(IoState::new(None, 3, 1, Duration::from_millis(1))),
            latest_observation: Mutex::new(None),
            stop: AtomicBool::new(false),
            stop_gate: (Mutex::new(false), std::sync::Condvar::new()),
        };
        let mut pipe_fds = [-1_i32; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let fd = pipe_fds[0];
        unsafe { libc::close(pipe_fds[1]) };
        collector.io.lock().unwrap().fd = Some(fd);
        let err = collector.read(Duration::from_millis(1)).unwrap_err();
        assert!(err.retryable);
        assert_eq!(err.code, "disconnected");
        assert_eq!(collector.io.lock().unwrap().fd, Some(fd));

        collector
            .stop
            .store(true, std::sync::atomic::Ordering::Release);
        let err = collector.read(Duration::from_millis(1)).unwrap_err();
        assert_eq!(err.code, "invalid_state");
        assert_eq!(collector.io.lock().unwrap().fd, None);
    }

    #[test]
    fn xu_discovery_cache_hits_and_invalidates_on_fingerprint_change_or_explicit_clear() {
        use super::{VideoNodeFingerprint, XuDiscoveryCache};
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let cache = XuDiscoveryCache::default();
        let discover_calls = AtomicUsize::new(0);
        let fp1 = VideoNodeFingerprint {
            dev_rdev: 0x5100,
            sysfs_device_link: PathBuf::from("../../../1-1.2:1.0"),
        };

        // First call misses cache and invokes discoverer.
        let (u1, hit1) = cache
            .resolve_with(
                "/dev/video0",
                |_| Some(fp1.clone()),
                |_| {
                    discover_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(3)
                },
            )
            .unwrap();
        assert_eq!((u1, hit1), (3, false));
        assert_eq!(discover_calls.load(Ordering::SeqCst), 1);

        // Second call with identical fingerprint hits cache without re-scanning sysfs.
        let (u2, hit2) = cache
            .resolve_with(
                "/dev/video0",
                |_| Some(fp1.clone()),
                |_| {
                    discover_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(9)
                },
            )
            .unwrap();
        assert_eq!((u2, hit2), (3, true));
        assert_eq!(discover_calls.load(Ordering::SeqCst), 1);

        // Changing USB sysfs link (replug to another port / different camera) invalidates cache.
        let fp2 = VideoNodeFingerprint {
            dev_rdev: 0x5100,
            sysfs_device_link: PathBuf::from("../../../1-1.4:1.0"),
        };
        let (u3, hit3) = cache
            .resolve_with(
                "/dev/video0",
                |_| Some(fp2.clone()),
                |_| {
                    discover_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(5)
                },
            )
            .unwrap();
        assert_eq!((u3, hit3), (5, false));
        assert_eq!(discover_calls.load(Ordering::SeqCst), 2);

        // Changing st_rdev also misses cache.
        let fp3 = VideoNodeFingerprint {
            dev_rdev: 0x5101,
            sysfs_device_link: PathBuf::from("../../../1-1.4:1.0"),
        };
        let (u4, hit4) = cache
            .resolve_with(
                "/dev/video0",
                |_| Some(fp3.clone()),
                |_| {
                    discover_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(6)
                },
            )
            .unwrap();
        assert_eq!((u4, hit4), (6, false));
        assert_eq!(discover_calls.load(Ordering::SeqCst), 3);

        // Explicit invalidation forces rediscovery even when fingerprint matches.
        cache.invalidate(Some("/dev/video0"));
        let (u5, hit5) = cache
            .resolve_with(
                "/dev/video0",
                |_| Some(fp3.clone()),
                |_| {
                    discover_calls.fetch_add(1, Ordering::SeqCst);
                    Ok(7)
                },
            )
            .unwrap();
        assert_eq!((u5, hit5), (7, false));
        assert_eq!(discover_calls.load(Ordering::SeqCst), 4);

        // Errors from discoverer are never cached.
        cache.invalidate(None);
        let err = cache
            .resolve_with(
                "/dev/video0",
                |_| Some(fp3.clone()),
                |_| Err(super::ImuError::new("xu_not_found", "absent")),
            )
            .unwrap_err();
        assert!(err.is_xu_not_found());
        assert_eq!(cache.lookup("/dev/video0", &fp3), None);
    }

    #[test]
    fn collector_close_wakes_interruptible_stale_poll_wait_immediately() {
        use std::sync::Arc;
        let collector = Arc::new(Collector::test_with_fd(None));
        let waiter_collector = Arc::clone(&collector);
        let started = Instant::now();
        let handle = std::thread::spawn(move || {
            super::wait_interruptible(
                &waiter_collector.stop,
                &waiter_collector.stop_gate,
                Duration::from_secs(5),
            );
        });
        std::thread::sleep(Duration::from_millis(15));
        collector.close();
        handle.join().unwrap();
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "Collector::close() must wake stale-poll wait promptly, took {:?}",
            started.elapsed()
        );
    }
}
