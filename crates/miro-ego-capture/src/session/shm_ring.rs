//! Zero-copy `memfd_create` + `eventfd` shared-memory ring buffer IPC matching
//! `miro-ego-encoder` (`MEGO_SHM` v1) byte-for-byte.
//!
//! Binary layout (little-endian):
//! - Header (`4096` bytes at offset `0`):
//!   - `0..8`: `magic: [u8; 8] = *b"MEGO_SHM"`
//!   - `8..12`: `version: u32 = 1`
//!   - `12..16`: `slot_count: u32` (power of 2, `1..=256`, default `16`)
//!   - `16..20`: `slot_capacity: u32` (default `4 MiB`)
//!   - `20..24`: `flags: AtomicU32` (`bit 0` = EOF/shutdown)
//!   - `64..72`: `write_idx: AtomicU64` (producer monotonic)
//!   - `128..136`: `read_idx: AtomicU64` (consumer monotonic)
//!   - `192..200`: `dropped_frames: AtomicU64`
//!   - `256..260`: `consumer_waiting: AtomicU32` (`1` when consumer parked in `poll`)
//!   - `320..324`: `producer_waiting: AtomicU32` (`1` when producer parked in `poll`)
//! - Slot descriptor table at offset `4096`, `slot_count` entries of `64` bytes each (`#[repr(C)]`):
//!   - `0..8`: `frame_seq: u64`
//!   - `8..16`: `monotonic_ns: u64`
//!   - `16..20`: `payload_len: u32` (MJPEG bytes at slot data offset)
//!   - `20..24`: `flags: u32` (`bit 0` = `SLOT_FLAG_SYNC_BUNDLE`)
//!   - `24..32`: `data_offset: u64`
//!   - `32..40`: `sample_number: u64` (48 kHz ALSA hardware sample start `S[k]`)
//!   - `40..44`: `duration_ticks: u32` (`N_k = S[k+1] - S[k]`)
//!   - `44..48`: `pcm_offset: u32` (relative to `data_offset`, 8B aligned)
//!   - `48..52`: `pcm_len: u32` (interleaved S16_LE bytes = `N_k * 4`)
//!   - `52..56`: `meta_offset: u32` (relative to `data_offset`, 8B aligned)
//!   - `56..60`: `meta_len: u32` (Track 4 UTF-8 JSON bytes)
//!   - `60..64`: `reserved: u32`
//! - Data region starts right after the slot table, 4096-byte aligned,
//!   occupying `slot_count * slot_capacity` bytes.

use miro_ego_core::sys::fs::{dup_cloexec, fstat};
use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub const SHM_MAGIC: [u8; 8] = *b"MEGO_SHM";
pub const SHM_VERSION: u32 = 1;
pub const SHM_HEADER_BYTES: usize = 4096;
pub const SHM_SLOT_DESC_BYTES: usize = 64;
pub const SHM_PAGE_ALIGN: usize = 4096;

pub const DEFAULT_SLOT_COUNT: u32 = 16;
pub const MAX_SLOT_COUNT: u32 = 256;
pub const DEFAULT_SLOT_CAPACITY: u32 = 4 * 1024 * 1024;
pub const MAX_SLOT_CAPACITY: u32 = 64 * 1024 * 1024;
pub const MIN_MJPEG_SLOT_BYTES: u64 = 2 * 1024 * 1024;
pub const MAX_DEFAULT_MJPEG_SLOT_BYTES: u64 = 8 * 1024 * 1024;

/// Bit 0 of `ShmHeader::flags`: producer has reached EOF / shutdown.
pub const SHM_FLAG_EOF: u32 = 1 << 0;
/// Bit 0 of `ShmSlotDescriptor::flags`: slot carries synchronized PCM + metadata bundle.
pub const SLOT_FLAG_SYNC_BUNDLE: u32 = 1 << 0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmRingConfig {
    pub slot_count: u32,
    pub slot_capacity: u32,
}

impl Default for ShmRingConfig {
    fn default() -> Self {
        Self {
            slot_count: DEFAULT_SLOT_COUNT,
            slot_capacity: DEFAULT_SLOT_CAPACITY,
        }
    }
}

impl ShmRingConfig {
    pub fn for_dimensions(width: u32, height: u32) -> Self {
        let slot_capacity = min_slot_capacity_for_dimensions(u64::from(width), u64::from(height))
            .unwrap_or(DEFAULT_SLOT_CAPACITY)
            .max(DEFAULT_SLOT_CAPACITY);
        Self {
            slot_count: DEFAULT_SLOT_COUNT,
            slot_capacity,
        }
    }

    pub fn validate(self) -> Result<ShmLayout, ShmRingError> {
        ShmLayout::compute(self.slot_count, self.slot_capacity)
    }
}

/// Minimum SHM slot capacity (bytes) sized for compressed stereo MJPEG payloads:
/// page-aligned `(width * height)` clamped to `2 MiB ..= 8 MiB`.
pub fn min_slot_capacity_for_dimensions(width: u64, height: u64) -> Option<u32> {
    if width == 0 || height == 0 {
        return None;
    }
    let pixels = width.checked_mul(height)?;
    let page_aligned = pixels.checked_add(0xfff).map(|v| v & !0xfff)?;
    let sized = page_aligned.clamp(MIN_MJPEG_SLOT_BYTES, MAX_DEFAULT_MJPEG_SLOT_BYTES);
    u32::try_from(sized).ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmLayout {
    pub slot_count: u32,
    pub slot_capacity: u32,
    pub slot_table_offset: usize,
    pub data_region_offset: usize,
    pub total_bytes: usize,
}

impl ShmLayout {
    pub fn compute(slot_count: u32, slot_capacity: u32) -> Result<Self, ShmRingError> {
        if slot_count == 0 || slot_count > MAX_SLOT_COUNT || !slot_count.is_power_of_two() {
            return Err(ShmRingError::new(
                "invalid_shm_config",
                format!("slot_count must be a power of 2 in 1..={MAX_SLOT_COUNT}"),
            ));
        }
        if slot_capacity == 0 || slot_capacity > MAX_SLOT_CAPACITY {
            return Err(ShmRingError::new(
                "invalid_shm_config",
                format!("slot_capacity must be in 1..={MAX_SLOT_CAPACITY}"),
            ));
        }
        let table_bytes = (slot_count as usize)
            .checked_mul(SHM_SLOT_DESC_BYTES)
            .ok_or_else(|| ShmRingError::new("invalid_shm_config", "slot table size overflow"))?;
        let table_end = SHM_HEADER_BYTES
            .checked_add(table_bytes)
            .ok_or_else(|| ShmRingError::new("invalid_shm_config", "slot table offset overflow"))?;
        let data_region_offset = align_up(table_end, SHM_PAGE_ALIGN)
            .ok_or_else(|| ShmRingError::new("invalid_shm_config", "data alignment overflow"))?;
        let data_bytes = (slot_count as usize)
            .checked_mul(slot_capacity as usize)
            .ok_or_else(|| ShmRingError::new("invalid_shm_config", "data region size overflow"))?;
        let total_bytes = data_region_offset
            .checked_add(data_bytes)
            .ok_or_else(|| ShmRingError::new("invalid_shm_config", "total SHM size overflow"))?;
        Ok(Self {
            slot_count,
            slot_capacity,
            slot_table_offset: SHM_HEADER_BYTES,
            data_region_offset,
            total_bytes,
        })
    }

    pub fn slot_data_offset(&self, slot_index: u32) -> Option<usize> {
        if slot_index >= self.slot_count {
            return None;
        }
        let offset = (slot_index as usize).checked_mul(self.slot_capacity as usize)?;
        self.data_region_offset.checked_add(offset)
    }
}

fn align_up(value: usize, align: usize) -> Option<usize> {
    let rem = value % align;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(align - rem)
    }
}

/// Shared-memory ring header (exactly 4096 bytes, 64-byte aligned atomics).
#[repr(C)]
pub struct ShmHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub slot_count: u32,
    pub slot_capacity: u32,
    pub flags: AtomicU32,
    _pad0: [u8; 40],
    pub write_idx: AtomicU64,
    _pad1: [u8; 56],
    pub read_idx: AtomicU64,
    _pad2: [u8; 56],
    pub dropped_frames: AtomicU64,
    _pad3: [u8; 56],
    pub consumer_waiting: AtomicU32,
    _pad4: [u8; 60],
    pub producer_waiting: AtomicU32,
    _pad5: [u8; 3772],
}

/// Shared-memory slot descriptor (exactly 64 bytes, matching `miro_ego_shm_slot_t`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShmSlotDescriptor {
    pub frame_seq: u64,
    pub monotonic_ns: u64,
    pub payload_len: u32,
    pub flags: u32,
    pub data_offset: u64,
    pub sample_number: u64,
    pub duration_ticks: u32,
    pub pcm_offset: u32,
    pub pcm_len: u32,
    pub meta_offset: u32,
    pub meta_len: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(std::mem::size_of::<ShmHeader>() == SHM_HEADER_BYTES);
    assert!(std::mem::offset_of!(ShmHeader, magic) == 0);
    assert!(std::mem::offset_of!(ShmHeader, version) == 8);
    assert!(std::mem::offset_of!(ShmHeader, slot_count) == 12);
    assert!(std::mem::offset_of!(ShmHeader, slot_capacity) == 16);
    assert!(std::mem::offset_of!(ShmHeader, flags) == 20);
    assert!(std::mem::offset_of!(ShmHeader, write_idx) == 64);
    assert!(std::mem::offset_of!(ShmHeader, read_idx) == 128);
    assert!(std::mem::offset_of!(ShmHeader, dropped_frames) == 192);
    assert!(std::mem::offset_of!(ShmHeader, consumer_waiting) == 256);
    assert!(std::mem::offset_of!(ShmHeader, producer_waiting) == 320);

    assert!(std::mem::size_of::<ShmSlotDescriptor>() == SHM_SLOT_DESC_BYTES);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, frame_seq) == 0);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, monotonic_ns) == 8);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, payload_len) == 16);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, flags) == 20);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, data_offset) == 24);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, sample_number) == 32);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, duration_ticks) == 40);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, pcm_offset) == 44);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, pcm_len) == 48);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, meta_offset) == 52);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, meta_len) == 56);
    assert!(std::mem::offset_of!(ShmSlotDescriptor, reserved) == 60);
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShmRingError {
    pub code: &'static str,
    pub message: String,
}

impl ShmRingError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn io(code: &'static str, context: &str, error: io::Error) -> Self {
        Self::new(code, format!("{context}: {error}"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PushStatus {
    Pushed { write_idx: u64, slot_index: u32 },
    Full,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedFrame {
    pub frame_seq: u64,
    pub monotonic_ns: u64,
    pub flags: u32,
    pub payload: Vec<u8>,
    pub sample_number: u64,
    pub duration_ticks: u32,
    pub pcm: Vec<u8>,
    pub meta: Vec<u8>,
}

/// Synchronized hardware-timestamped audio/video/metadata payload bundle pushed
/// atomically into a single MEGO_SHM slot.
#[derive(Debug, Clone, Copy)]
pub struct SyncSlotBundle<'a> {
    pub frame_seq: u64,
    pub monotonic_ns: u64,
    pub sample_number: u64,
    pub duration_ticks: u32,
    pub jpeg: &'a [u8],
    pub pcm: &'a [u8],
    pub meta: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PopStatus {
    Frame(ConsumedFrame),
    Empty,
    Eof,
}

struct MmapRegion {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: Accesses to the shared-memory mapping are synchronized by header atomics
// (`write_idx`, `read_idx`, `flags`) with Acquire/Release ordering; slots are exclusively
// owned by producer or consumer at any instant.
unsafe impl Send for MmapRegion {}

impl MmapRegion {
    fn map(fd: RawFd, len: usize) -> Result<Self, ShmRingError> {
        if len == 0 {
            return Err(ShmRingError::new("invalid_shm_config", "zero mmap length"));
        }
        // SAFETY: `fd` is an open memfd sized to at least `len` bytes.
        let addr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if addr == libc::MAP_FAILED {
            return Err(ShmRingError::io(
                "shm_mmap_failed",
                "mmap shared ring",
                io::Error::last_os_error(),
            ));
        }
        let ptr = NonNull::new(addr.cast::<u8>())
            .ok_or_else(|| ShmRingError::new("shm_mmap_failed", "mmap returned null"))?;
        Ok(Self { ptr, len })
    }

    fn header_ptr(&self) -> *mut ShmHeader {
        self.ptr.as_ptr().cast::<ShmHeader>()
    }

    fn flags_atomic(&self) -> &AtomicU32 {
        let hdr_ptr = self.header_ptr();
        // SAFETY: `self.len >= SHM_HEADER_BYTES`, `mmap` returns page-aligned memory,
        // and `flags` is accessed exclusively through atomic operations without creating
        // a `&ShmHeader` reference across cross-process mutable fields.
        unsafe { &*std::ptr::addr_of!((*hdr_ptr).flags) }
    }

    fn write_idx_atomic(&self) -> &AtomicU64 {
        let hdr_ptr = self.header_ptr();
        // SAFETY: `self.len >= SHM_HEADER_BYTES`, `mmap` returns page-aligned memory,
        // and `write_idx` is a 64-byte-aligned `AtomicU64` accessed only via atomics.
        unsafe { &*std::ptr::addr_of!((*hdr_ptr).write_idx) }
    }

    fn read_idx_atomic(&self) -> &AtomicU64 {
        let hdr_ptr = self.header_ptr();
        // SAFETY: `self.len >= SHM_HEADER_BYTES`, `mmap` returns page-aligned memory,
        // and `read_idx` is a 64-byte-aligned `AtomicU64` accessed only via atomics.
        unsafe { &*std::ptr::addr_of!((*hdr_ptr).read_idx) }
    }

    fn dropped_frames_atomic(&self) -> &AtomicU64 {
        let hdr_ptr = self.header_ptr();
        // SAFETY: `self.len >= SHM_HEADER_BYTES`, `mmap` returns page-aligned memory,
        // and `dropped_frames` is a 64-byte-aligned `AtomicU64` accessed only via atomics.
        unsafe { &*std::ptr::addr_of!((*hdr_ptr).dropped_frames) }
    }

    fn consumer_waiting_atomic(&self) -> &AtomicU32 {
        let hdr_ptr = self.header_ptr();
        // SAFETY: `self.len >= SHM_HEADER_BYTES`, `mmap` returns page-aligned memory,
        // and `consumer_waiting` is a 64-byte-aligned `AtomicU32` accessed only via atomics.
        unsafe { &*std::ptr::addr_of!((*hdr_ptr).consumer_waiting) }
    }

    fn producer_waiting_atomic(&self) -> &AtomicU32 {
        let hdr_ptr = self.header_ptr();
        // SAFETY: `self.len >= SHM_HEADER_BYTES`, `mmap` returns page-aligned memory,
        // and `producer_waiting` is a 64-byte-aligned `AtomicU32` accessed only via atomics.
        unsafe { &*std::ptr::addr_of!((*hdr_ptr).producer_waiting) }
    }

    fn slot_ptr(&self, slot_index: u32) -> *mut ShmSlotDescriptor {
        let byte_offset = SHM_HEADER_BYTES + (slot_index as usize) * SHM_SLOT_DESC_BYTES;
        // SAFETY: Caller validates `slot_index < slot_count` and mapping covers slot table.
        unsafe {
            self.ptr
                .as_ptr()
                .add(byte_offset)
                .cast::<ShmSlotDescriptor>()
        }
    }

    fn data_ptr(&self, byte_offset: usize) -> *mut u8 {
        // SAFETY: Caller validates `byte_offset + payload_len <= self.len`.
        unsafe { self.ptr.as_ptr().add(byte_offset) }
    }
}

impl Drop for MmapRegion {
    fn drop(&mut self) {
        // SAFETY: `ptr` and `len` came from a successful `libc::mmap`.
        let _ = unsafe { libc::munmap(self.ptr.as_ptr().cast::<libc::c_void>(), self.len) };
    }
}

/// Producer side of the `MEGO_SHM` v1 ring buffer (`memfd` + `eventfd`).
pub struct ShmRingProducer {
    layout: ShmLayout,
    shm_fd: OwnedFd,
    kick_fd: OwnedFd,
    done_fd: OwnedFd,
    region: MmapRegion,
}

impl ShmRingProducer {
    pub fn create(config: ShmRingConfig) -> Result<Self, ShmRingError> {
        let layout = config.validate()?;
        let shm_fd = create_memfd("miro-ego-shm")?;
        ftruncate_retry(shm_fd.as_raw_fd(), layout.total_bytes)?;
        let kick_fd = create_eventfd()?;
        let done_fd = create_eventfd()?;
        let region = MmapRegion::map(shm_fd.as_raw_fd(), layout.total_bytes)?;

        // Initialize header and pre-populate descriptor data_offsets before consumer attaches.
        // SAFETY: Exclusive owner during initialization before spawning/sharing fds; all writes
        // go through field raw pointers (`addr_of_mut!`) without materializing `&mut ShmHeader`.
        unsafe {
            let hdr_ptr = region.header_ptr();
            std::ptr::write_bytes(region.ptr.as_ptr(), 0, layout.data_region_offset);
            std::ptr::write(std::ptr::addr_of_mut!((*hdr_ptr).magic), SHM_MAGIC);
            std::ptr::write(std::ptr::addr_of_mut!((*hdr_ptr).version), SHM_VERSION);
            std::ptr::write(
                std::ptr::addr_of_mut!((*hdr_ptr).slot_count),
                layout.slot_count,
            );
            std::ptr::write(
                std::ptr::addr_of_mut!((*hdr_ptr).slot_capacity),
                layout.slot_capacity,
            );
            std::ptr::write(std::ptr::addr_of_mut!((*hdr_ptr).flags), AtomicU32::new(0));
            std::ptr::write(
                std::ptr::addr_of_mut!((*hdr_ptr).write_idx),
                AtomicU64::new(0),
            );
            std::ptr::write(
                std::ptr::addr_of_mut!((*hdr_ptr).read_idx),
                AtomicU64::new(0),
            );
            std::ptr::write(
                std::ptr::addr_of_mut!((*hdr_ptr).dropped_frames),
                AtomicU64::new(0),
            );
            std::ptr::write(
                std::ptr::addr_of_mut!((*hdr_ptr).consumer_waiting),
                AtomicU32::new(0),
            );
            std::ptr::write(
                std::ptr::addr_of_mut!((*hdr_ptr).producer_waiting),
                AtomicU32::new(0),
            );

            for slot in 0..layout.slot_count {
                let data_offset = layout.slot_data_offset(slot).ok_or_else(|| {
                    ShmRingError::new("invalid_shm_config", "slot data offset overflow")
                })?;
                std::ptr::write(
                    region.slot_ptr(slot),
                    ShmSlotDescriptor {
                        frame_seq: 0,
                        monotonic_ns: 0,
                        payload_len: 0,
                        flags: 0,
                        data_offset: data_offset as u64,
                        sample_number: 0,
                        duration_ticks: 0,
                        pcm_offset: 0,
                        pcm_len: 0,
                        meta_offset: 0,
                        meta_len: 0,
                        reserved: 0,
                    },
                );
            }
        }

        Ok(Self {
            layout,
            shm_fd,
            kick_fd,
            done_fd,
            region,
        })
    }

    pub fn layout(&self) -> ShmLayout {
        self.layout
    }

    pub fn shm_raw_fd(&self) -> RawFd {
        self.shm_fd.as_raw_fd()
    }

    pub fn kick_raw_fd(&self) -> RawFd {
        self.kick_fd.as_raw_fd()
    }

    pub fn done_raw_fd(&self) -> RawFd {
        self.done_fd.as_raw_fd()
    }

    pub fn write_idx(&self) -> u64 {
        self.region.write_idx_atomic().load(Ordering::Acquire)
    }

    pub fn read_idx(&self) -> u64 {
        self.region.read_idx_atomic().load(Ordering::Acquire)
    }

    pub fn dropped_frames(&self) -> u64 {
        self.region.dropped_frames_atomic().load(Ordering::Acquire)
    }

    pub fn record_dropped_frame(&self) -> u64 {
        self.region
            .dropped_frames_atomic()
            .fetch_add(1, Ordering::AcqRel)
            + 1
    }

    /// Try to push one frame without blocking; if the ring is full, atomically increments
    /// `dropped_frames` in the SHM header and returns `PushStatus::Full`.
    pub fn try_push_or_drop(
        &mut self,
        frame_seq: u64,
        monotonic_ns: u64,
        flags: u32,
        payload: &[u8],
    ) -> Result<PushStatus, ShmRingError> {
        let status = self.try_push(frame_seq, monotonic_ns, flags, payload)?;
        if status == PushStatus::Full {
            self.record_dropped_frame();
        }
        Ok(status)
    }

    /// Try to push one frame without blocking. Returns `PushStatus::Full` when all slots are in use.
    pub fn try_push(
        &mut self,
        frame_seq: u64,
        monotonic_ns: u64,
        flags: u32,
        payload: &[u8],
    ) -> Result<PushStatus, ShmRingError> {
        if payload.is_empty() {
            return Err(ShmRingError::new(
                "invalid_argument",
                "frame payload must not be empty",
            ));
        }
        let payload_len = u32::try_from(payload.len()).map_err(|_| {
            ShmRingError::new("frame_too_large", "frame payload exceeds u32 length")
        })?;
        if payload_len > self.layout.slot_capacity {
            return Err(ShmRingError::new(
                "frame_too_large",
                format!(
                    "frame payload ({payload_len} bytes) exceeds slot_capacity ({} bytes)",
                    self.layout.slot_capacity
                ),
            ));
        }

        if (self.region.flags_atomic().load(Ordering::Acquire) & SHM_FLAG_EOF) != 0 {
            return Err(ShmRingError::new(
                "shm_eof",
                "cannot push frame after EOF has been signaled",
            ));
        }

        let write_idx = self.region.write_idx_atomic().load(Ordering::Relaxed);
        let read_idx = self.region.read_idx_atomic().load(Ordering::Acquire);
        if write_idx < read_idx || (write_idx - read_idx) > u64::from(self.layout.slot_count) {
            return Err(ShmRingError::new(
                "shm_corrupt",
                "SHM ring write_idx/read_idx out of bounds",
            ));
        }
        let in_flight = write_idx - read_idx;
        if in_flight == u64::from(self.layout.slot_count) {
            return Ok(PushStatus::Full);
        }

        let mask = u64::from(self.layout.slot_count - 1);
        let slot_index = (write_idx & mask) as u32;
        let data_offset = self
            .layout
            .slot_data_offset(slot_index)
            .ok_or_else(|| ShmRingError::new("shm_corrupt", "invalid slot data offset"))?;

        // SAFETY: `in_flight < slot_count` guarantees the consumer is not reading this slot,
        // and `payload_len <= slot_capacity` guarantees `data_offset + payload.len() <= total_bytes`.
        unsafe {
            if !payload.is_empty() {
                std::ptr::copy_nonoverlapping(
                    payload.as_ptr(),
                    self.region.data_ptr(data_offset),
                    payload.len(),
                );
            }
            std::ptr::write(
                self.region.slot_ptr(slot_index),
                ShmSlotDescriptor {
                    frame_seq,
                    monotonic_ns,
                    payload_len,
                    flags,
                    data_offset: data_offset as u64,
                    sample_number: 0,
                    duration_ticks: 0,
                    pcm_offset: 0,
                    pcm_len: 0,
                    meta_offset: 0,
                    meta_len: 0,
                    reserved: 0,
                },
            );
        }

        let next_write_idx = write_idx.wrapping_add(1);
        self.region
            .write_idx_atomic()
            .store(next_write_idx, Ordering::SeqCst);
        if self.region.consumer_waiting_atomic().load(Ordering::SeqCst) != 0 {
            signal_eventfd(self.kick_fd.as_raw_fd())?;
        }
        Ok(PushStatus::Pushed {
            write_idx: next_write_idx,
            slot_index,
        })
    }

    pub fn try_push_sync_bundle(
        &mut self,
        bundle: SyncSlotBundle<'_>,
    ) -> Result<PushStatus, ShmRingError> {
        if bundle.jpeg.is_empty() {
            return Err(ShmRingError::new(
                "invalid_argument",
                "bundle jpeg payload must not be empty",
            ));
        }
        let payload_len = u32::try_from(bundle.jpeg.len())
            .map_err(|_| ShmRingError::new("frame_too_large", "jpeg payload exceeds u32 length"))?;
        let pcm_len = u32::try_from(bundle.pcm.len())
            .map_err(|_| ShmRingError::new("frame_too_large", "pcm payload exceeds u32 length"))?;
        let meta_len = u32::try_from(bundle.meta.len())
            .map_err(|_| ShmRingError::new("frame_too_large", "meta payload exceeds u32 length"))?;
        let pcm_rel = if pcm_len > 0 {
            align_up(bundle.jpeg.len(), 8)
                .ok_or_else(|| ShmRingError::new("frame_too_large", "slot pcm offset overflow"))?
        } else {
            0
        };
        let after_pcm = if pcm_len > 0 {
            pcm_rel
                .checked_add(bundle.pcm.len())
                .ok_or_else(|| ShmRingError::new("frame_too_large", "slot pcm end overflow"))?
        } else {
            bundle.jpeg.len()
        };
        let meta_rel = if meta_len > 0 {
            align_up(after_pcm, 8)
                .ok_or_else(|| ShmRingError::new("frame_too_large", "slot meta offset overflow"))?
        } else {
            0
        };
        let total_slot_bytes = if meta_len > 0 {
            meta_rel
                .checked_add(bundle.meta.len())
                .ok_or_else(|| ShmRingError::new("frame_too_large", "slot total bytes overflow"))?
        } else {
            after_pcm
        };
        if total_slot_bytes > self.layout.slot_capacity as usize {
            return Err(ShmRingError::new(
                "frame_too_large",
                format!(
                    "sync bundle ({total_slot_bytes} bytes) exceeds slot_capacity ({} bytes)",
                    self.layout.slot_capacity
                ),
            ));
        }

        if (self.region.flags_atomic().load(Ordering::Acquire) & SHM_FLAG_EOF) != 0 {
            return Err(ShmRingError::new(
                "shm_eof",
                "cannot push bundle after EOF has been signaled",
            ));
        }
        let write_idx = self.region.write_idx_atomic().load(Ordering::Relaxed);
        let read_idx = self.region.read_idx_atomic().load(Ordering::Acquire);
        if write_idx < read_idx || (write_idx - read_idx) > u64::from(self.layout.slot_count) {
            return Err(ShmRingError::new(
                "shm_corrupt",
                "SHM ring write_idx/read_idx out of bounds",
            ));
        }
        if (write_idx - read_idx) == u64::from(self.layout.slot_count) {
            return Ok(PushStatus::Full);
        }

        let mask = u64::from(self.layout.slot_count - 1);
        let slot_index = (write_idx & mask) as u32;
        let data_offset = self
            .layout
            .slot_data_offset(slot_index)
            .ok_or_else(|| ShmRingError::new("shm_corrupt", "invalid slot data offset"))?;
        let pcm_offset_u32 = u32::try_from(pcm_rel)
            .map_err(|_| ShmRingError::new("frame_too_large", "pcm_offset exceeds u32"))?;
        let meta_offset_u32 = u32::try_from(meta_rel)
            .map_err(|_| ShmRingError::new("frame_too_large", "meta_offset exceeds u32"))?;

        // SAFETY: slot exclusively owned while `in_flight < slot_count`; bounds verified above.
        unsafe {
            let base = self.region.data_ptr(data_offset);
            std::ptr::copy_nonoverlapping(bundle.jpeg.as_ptr(), base, bundle.jpeg.len());
            if !bundle.pcm.is_empty() {
                std::ptr::copy_nonoverlapping(
                    bundle.pcm.as_ptr(),
                    base.add(pcm_rel),
                    bundle.pcm.len(),
                );
            }
            if !bundle.meta.is_empty() {
                std::ptr::copy_nonoverlapping(
                    bundle.meta.as_ptr(),
                    base.add(meta_rel),
                    bundle.meta.len(),
                );
            }
            std::ptr::write(
                self.region.slot_ptr(slot_index),
                ShmSlotDescriptor {
                    frame_seq: bundle.frame_seq,
                    monotonic_ns: bundle.monotonic_ns,
                    payload_len,
                    flags: SLOT_FLAG_SYNC_BUNDLE,
                    data_offset: data_offset as u64,
                    sample_number: bundle.sample_number,
                    duration_ticks: bundle.duration_ticks,
                    pcm_offset: pcm_offset_u32,
                    pcm_len,
                    meta_offset: meta_offset_u32,
                    meta_len,
                    reserved: 0,
                },
            );
        }

        let next_write_idx = write_idx.wrapping_add(1);
        self.region
            .write_idx_atomic()
            .store(next_write_idx, Ordering::SeqCst);
        if self.region.consumer_waiting_atomic().load(Ordering::SeqCst) != 0 {
            signal_eventfd(self.kick_fd.as_raw_fd())?;
        }
        Ok(PushStatus::Pushed {
            write_idx: next_write_idx,
            slot_index,
        })
    }

    pub(crate) fn push_bundle_wait_with_backpressure_check<E, F>(
        &mut self,
        bundle: SyncSlotBundle<'_>,
        timeout: Duration,
        mut check: F,
    ) -> Result<u64, E>
    where
        E: From<ShmRingError>,
        F: FnMut(bool) -> Result<(), E>,
    {
        const POLL_SLICE: Duration = Duration::from_millis(100);
        let deadline = Instant::now() + timeout;
        loop {
            check(false)?;
            match self.try_push_sync_bundle(bundle)? {
                PushStatus::Pushed { write_idx, .. } => return Ok(write_idx),
                PushStatus::Full => {
                    check(true)?;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        self.record_dropped_frame();
                        return Err(ShmRingError::new(
                            "shm_backpressure_timeout",
                            "timed out waiting for encoder to free a SHM slot",
                        )
                        .into());
                    }
                    let _wait_guard =
                        WaitingFlagGuard::enter(self.region.producer_waiting_atomic());
                    let write_idx = self.region.write_idx_atomic().load(Ordering::Relaxed);
                    let read_idx = self.region.read_idx_atomic().load(Ordering::SeqCst);
                    if write_idx < read_idx
                        || (write_idx - read_idx) < u64::from(self.layout.slot_count)
                    {
                        continue;
                    }
                    let _ = wait_and_drain_eventfd(
                        self.done_fd.as_raw_fd(),
                        remaining.min(POLL_SLICE),
                    )?;
                }
            }
        }
    }

    /// Push a frame, waiting on `done_fd` up to `timeout` if the ring is full.
    pub fn push_wait(
        &mut self,
        frame_seq: u64,
        monotonic_ns: u64,
        flags: u32,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<u64, ShmRingError> {
        self.push_wait_with_check(frame_seq, monotonic_ns, flags, payload, timeout, || {
            Ok::<(), ShmRingError>(())
        })
    }

    /// Push a frame, polling `done_fd` in bounded slices while periodically running `check`
    /// so child encoder crashes / unexpected EOF abort immediately instead of stalling for `timeout`.
    pub fn push_wait_with_check<E, F>(
        &mut self,
        frame_seq: u64,
        monotonic_ns: u64,
        flags: u32,
        payload: &[u8],
        timeout: Duration,
        mut check: F,
    ) -> Result<u64, E>
    where
        E: From<ShmRingError>,
        F: FnMut() -> Result<(), E>,
    {
        self.push_wait_with_backpressure_check(
            frame_seq,
            monotonic_ns,
            flags,
            payload,
            timeout,
            |_| check(),
        )
    }

    /// Push a frame, running `check(false)` prior to each push attempt and `check(true)` when
    /// all SHM slots are full so normal in-flight drain succeeds while backpressured
    /// stops/aborts unblock immediately.
    pub(crate) fn push_wait_with_backpressure_check<E, F>(
        &mut self,
        frame_seq: u64,
        monotonic_ns: u64,
        flags: u32,
        payload: &[u8],
        timeout: Duration,
        mut check: F,
    ) -> Result<u64, E>
    where
        E: From<ShmRingError>,
        F: FnMut(bool) -> Result<(), E>,
    {
        const POLL_SLICE: Duration = Duration::from_millis(100);
        let deadline = Instant::now() + timeout;
        loop {
            check(false)?;
            match self.try_push(frame_seq, monotonic_ns, flags, payload)? {
                PushStatus::Pushed { write_idx, .. } => return Ok(write_idx),
                PushStatus::Full => {
                    check(true)?;
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        self.record_dropped_frame();
                        return Err(ShmRingError::new(
                            "shm_backpressure_timeout",
                            "timed out waiting for encoder to free a SHM slot",
                        )
                        .into());
                    }
                    let _wait_guard =
                        WaitingFlagGuard::enter(self.region.producer_waiting_atomic());
                    let write_idx = self.region.write_idx_atomic().load(Ordering::Relaxed);
                    let read_idx = self.region.read_idx_atomic().load(Ordering::SeqCst);
                    if write_idx < read_idx
                        || (write_idx - read_idx) < u64::from(self.layout.slot_count)
                    {
                        continue;
                    }
                    let _ = wait_and_drain_eventfd(
                        self.done_fd.as_raw_fd(),
                        remaining.min(POLL_SLICE),
                    )?;
                }
            }
        }
    }

    pub(crate) fn clone_done_wakeup_fd(&self) -> Result<OwnedFd, ShmRingError> {
        dup_owned(self.done_fd.as_raw_fd())
    }

    /// Mark EOF in `header.flags` (`SHM_FLAG_EOF`) and wake the consumer via `kick_fd`.
    pub fn signal_eof(&self) -> Result<(), ShmRingError> {
        self.region
            .flags_atomic()
            .fetch_or(SHM_FLAG_EOF, Ordering::SeqCst);
        signal_eventfd(self.kick_fd.as_raw_fd())
    }

    /// Returns `true` if `SHM_FLAG_EOF` is currently set in the SHM header.
    pub fn is_eof_signaled(&self) -> bool {
        (self.region.flags_atomic().load(Ordering::Acquire) & SHM_FLAG_EOF) != 0
    }

    /// Reset ring indices, dropped counter, slot descriptors, and `SHM_FLAG_EOF`, and drain
    /// pending `kick_fd`/`done_fd` wakeups between persistent sessions while the consumer is idle.
    pub fn reset_for_next_session(&mut self) -> Result<(), ShmRingError> {
        drain_eventfd(self.kick_fd.as_raw_fd())?;
        drain_eventfd(self.done_fd.as_raw_fd())?;
        for slot in 0..self.layout.slot_count {
            let data_offset = self
                .layout
                .slot_data_offset(slot)
                .ok_or_else(|| ShmRingError::new("shm_corrupt", "invalid slot data offset"))?;
            // SAFETY: Caller invokes `reset_for_next_session()` only between sessions while the
            // consumer is idle; `slot < slot_count` is within the validated slot descriptor table.
            unsafe {
                std::ptr::write(
                    self.region.slot_ptr(slot),
                    ShmSlotDescriptor {
                        frame_seq: 0,
                        monotonic_ns: 0,
                        payload_len: 0,
                        flags: 0,
                        data_offset: data_offset as u64,
                        sample_number: 0,
                        duration_ticks: 0,
                        pcm_offset: 0,
                        pcm_len: 0,
                        meta_offset: 0,
                        meta_len: 0,
                        reserved: 0,
                    },
                );
            }
        }
        self.region.write_idx_atomic().store(0, Ordering::Release);
        self.region.read_idx_atomic().store(0, Ordering::Release);
        self.region
            .dropped_frames_atomic()
            .store(0, Ordering::Release);
        self.region
            .consumer_waiting_atomic()
            .store(0, Ordering::Release);
        self.region
            .producer_waiting_atomic()
            .store(0, Ordering::Release);
        self.region.flags_atomic().store(0, Ordering::Release);
        Ok(())
    }

    /// Duplicate `(shm_fd, kick_fd, done_fd)` with `FD_CLOEXEC` for an in-process consumer
    /// (primarily used in tests and pure-Rust loopback pipelines).
    pub fn clone_consumer_fds(&self) -> Result<(OwnedFd, OwnedFd, OwnedFd), ShmRingError> {
        let shm = dup_owned(self.shm_fd.as_raw_fd())?;
        let kick = dup_owned(self.kick_fd.as_raw_fd())?;
        let done = dup_owned(self.done_fd.as_raw_fd())?;
        Ok((shm, kick, done))
    }
}

/// Consumer side of the `MEGO_SHM` v1 ring buffer, validating header magic, version,
/// power-of-2 slot count, mapping bounds, and per-slot `data_offset + payload_len`.
pub struct ShmRingConsumer {
    layout: ShmLayout,
    _shm_fd: OwnedFd,
    kick_fd: OwnedFd,
    done_fd: OwnedFd,
    region: MmapRegion,
}

impl ShmRingConsumer {
    pub fn attach(
        shm_fd: OwnedFd,
        kick_fd: OwnedFd,
        done_fd: OwnedFd,
    ) -> Result<Self, ShmRingError> {
        let stat = fstat(shm_fd.as_raw_fd())
            .map_err(|err| ShmRingError::io("shm_stat_failed", "fstat shm_fd", err))?;
        let file_size = usize::try_from(stat.st_size)
            .map_err(|_| ShmRingError::new("shm_invalid", "shm_fd has negative size"))?;
        if file_size < SHM_HEADER_BYTES {
            return Err(ShmRingError::new(
                "shm_invalid",
                "shm_fd smaller than 4096-byte header",
            ));
        }

        // First map header to inspect and validate dimensions via raw field pointers.
        let header_map = MmapRegion::map(shm_fd.as_raw_fd(), SHM_HEADER_BYTES)?;
        let hdr_ptr = header_map.header_ptr();
        // SAFETY: `header_map.len == SHM_HEADER_BYTES`, and immutable header fields
        // (`magic`, `version`, `slot_count`, `slot_capacity`) are written prior to attach.
        let (magic, version, slot_count, slot_capacity) = unsafe {
            (
                std::ptr::read(std::ptr::addr_of!((*hdr_ptr).magic)),
                std::ptr::read(std::ptr::addr_of!((*hdr_ptr).version)),
                std::ptr::read(std::ptr::addr_of!((*hdr_ptr).slot_count)),
                std::ptr::read(std::ptr::addr_of!((*hdr_ptr).slot_capacity)),
            )
        };
        if magic != SHM_MAGIC {
            return Err(ShmRingError::new("shm_invalid", "invalid MEGO_SHM magic"));
        }
        if version != SHM_VERSION {
            return Err(ShmRingError::new(
                "shm_invalid",
                format!("unsupported MEGO_SHM version {version}"),
            ));
        }
        let layout = ShmLayout::compute(slot_count, slot_capacity)?;
        drop(header_map);

        if file_size < layout.total_bytes {
            return Err(ShmRingError::new(
                "shm_invalid",
                format!(
                    "shm_fd length ({file_size}) smaller than required layout ({})",
                    layout.total_bytes
                ),
            ));
        }

        let region = MmapRegion::map(shm_fd.as_raw_fd(), layout.total_bytes)?;
        let read_idx = region.read_idx_atomic().load(Ordering::Acquire);
        let write_idx = region.write_idx_atomic().load(Ordering::Acquire);
        if write_idx < read_idx || (write_idx - read_idx) > u64::from(layout.slot_count) {
            return Err(ShmRingError::new(
                "shm_invalid",
                "SHM ring initial write_idx/read_idx out of bounds",
            ));
        }
        Ok(Self {
            layout,
            _shm_fd: shm_fd,
            kick_fd,
            done_fd,
            region,
        })
    }

    pub fn layout(&self) -> ShmLayout {
        self.layout
    }

    /// Try to consume one frame without blocking.
    pub fn try_pop(&mut self) -> Result<PopStatus, ShmRingError> {
        let read_idx = self.region.read_idx_atomic().load(Ordering::Relaxed);
        let mut write_idx = self.region.write_idx_atomic().load(Ordering::Acquire);
        if write_idx < read_idx || (write_idx - read_idx) > u64::from(self.layout.slot_count) {
            return Err(ShmRingError::new(
                "shm_corrupt",
                "SHM ring write_idx/read_idx out of bounds",
            ));
        }
        if read_idx == write_idx {
            if (self.region.flags_atomic().load(Ordering::Acquire) & SHM_FLAG_EOF) != 0 {
                // Re-check write_idx after observing EOF so a final frame pushed right before
                // signal_eof() is never lost.
                write_idx = self.region.write_idx_atomic().load(Ordering::Acquire);
                if write_idx < read_idx
                    || (write_idx - read_idx) > u64::from(self.layout.slot_count)
                {
                    return Err(ShmRingError::new(
                        "shm_corrupt",
                        "SHM ring write_idx/read_idx out of bounds",
                    ));
                }
                if write_idx == read_idx {
                    return Ok(PopStatus::Eof);
                }
            } else {
                return Ok(PopStatus::Empty);
            }
        }

        let mask = u64::from(self.layout.slot_count - 1);
        let slot_index = (read_idx & mask) as u32;
        // SAFETY: `read_idx < write_idx` with Acquire fence guarantees producer finished writing.
        let desc = unsafe { std::ptr::read(self.region.slot_ptr(slot_index)) };
        if desc.payload_len == 0 || desc.payload_len > self.layout.slot_capacity {
            return Err(ShmRingError::new(
                "shm_corrupt",
                "slot payload_len is zero or exceeds slot_capacity",
            ));
        }
        let expected_offset = self
            .layout
            .slot_data_offset(slot_index)
            .ok_or_else(|| ShmRingError::new("shm_corrupt", "invalid slot index"))?;
        let data_offset = usize::try_from(desc.data_offset)
            .map_err(|_| ShmRingError::new("shm_corrupt", "slot data_offset overflow"))?;
        let payload_len = desc.payload_len as usize;
        let end_offset = data_offset
            .checked_add(payload_len)
            .ok_or_else(|| ShmRingError::new("shm_corrupt", "slot payload end overflow"))?;
        if data_offset != expected_offset || end_offset > self.region.len {
            return Err(ShmRingError::new(
                "shm_corrupt",
                "slot data_offset does not match slot index or exceeds SHM data region",
            ));
        }

        let mut payload = vec![0_u8; payload_len];
        if payload_len > 0 {
            // SAFETY: Bounds validated against `self.region.len` and slot owned by consumer.
            unsafe {
                std::ptr::copy_nonoverlapping(
                    self.region.data_ptr(data_offset),
                    payload.as_mut_ptr(),
                    payload_len,
                );
            }
        }

        let mut pcm = Vec::new();
        let mut meta = Vec::new();
        if (desc.flags & SLOT_FLAG_SYNC_BUNDLE) != 0 {
            let cap = self.layout.slot_capacity as usize;
            if desc.pcm_len > 0 {
                let po = desc.pcm_offset as usize;
                let pl = desc.pcm_len as usize;
                let pe = po
                    .checked_add(pl)
                    .ok_or_else(|| ShmRingError::new("shm_corrupt", "slot pcm bounds overflow"))?;
                if po < payload_len || pe > cap {
                    return Err(ShmRingError::new(
                        "shm_corrupt",
                        "slot pcm overlaps payload or exceeds slot_capacity",
                    ));
                }
                pcm.resize(pl, 0);
                // SAFETY: `data_offset + pe <= expected_offset + cap <= self.region.len`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.region.data_ptr(data_offset + po),
                        pcm.as_mut_ptr(),
                        pl,
                    );
                }
            }
            if desc.meta_len > 0 {
                let mo = desc.meta_offset as usize;
                let ml = desc.meta_len as usize;
                let me = mo
                    .checked_add(ml)
                    .ok_or_else(|| ShmRingError::new("shm_corrupt", "slot meta bounds overflow"))?;
                if mo < payload_len || me > cap {
                    return Err(ShmRingError::new(
                        "shm_corrupt",
                        "slot meta overlaps payload or exceeds slot_capacity",
                    ));
                }
                meta.resize(ml, 0);
                // SAFETY: `data_offset + me <= expected_offset + cap <= self.region.len`.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.region.data_ptr(data_offset + mo),
                        meta.as_mut_ptr(),
                        ml,
                    );
                }
            }
        }

        self.region
            .read_idx_atomic()
            .store(read_idx.wrapping_add(1), Ordering::SeqCst);
        if self.region.producer_waiting_atomic().load(Ordering::SeqCst) != 0 {
            signal_eventfd(self.done_fd.as_raw_fd())?;
        }

        Ok(PopStatus::Frame(ConsumedFrame {
            frame_seq: desc.frame_seq,
            monotonic_ns: desc.monotonic_ns,
            flags: desc.flags,
            payload,
            sample_number: desc.sample_number,
            duration_ticks: desc.duration_ticks,
            pcm,
            meta,
        }))
    }

    /// Pop the next frame, waiting on `kick_fd` up to `timeout`.
    pub fn pop_wait(&mut self, timeout: Duration) -> Result<PopStatus, ShmRingError> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.try_pop()? {
                PopStatus::Empty => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Ok(PopStatus::Empty);
                    }
                    let _wait_guard =
                        WaitingFlagGuard::enter(self.region.consumer_waiting_atomic());
                    let read_idx = self.region.read_idx_atomic().load(Ordering::Relaxed);
                    let write_idx = self.region.write_idx_atomic().load(Ordering::SeqCst);
                    let flags = self.region.flags_atomic().load(Ordering::SeqCst);
                    if write_idx != read_idx || (flags & SHM_FLAG_EOF) != 0 {
                        continue;
                    }
                    let _ = wait_and_drain_eventfd(self.kick_fd.as_raw_fd(), remaining)?;
                }
                status => return Ok(status),
            }
        }
    }
}

struct WaitingFlagGuard<'a> {
    flag: &'a AtomicU32,
}

impl<'a> WaitingFlagGuard<'a> {
    fn enter(flag: &'a AtomicU32) -> Self {
        flag.store(1, Ordering::SeqCst);
        Self { flag }
    }
}

impl Drop for WaitingFlagGuard<'_> {
    fn drop(&mut self) {
        self.flag.store(0, Ordering::Relaxed);
    }
}

fn ensure_fd_ge_3(fd: OwnedFd) -> Result<OwnedFd, ShmRingError> {
    if fd.as_raw_fd() >= 3 {
        return Ok(fd);
    }
    loop {
        // SAFETY: `F_DUPFD_CLOEXEC` duplicates `fd` onto the lowest available descriptor >= 3.
        let duplicated = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 3) };
        if duplicated >= 0 {
            drop(fd);
            // SAFETY: `duplicated` is a newly created owned descriptor >= 3.
            return Ok(unsafe { OwnedFd::from_raw_fd(duplicated) });
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(ShmRingError::io(
                "shm_dup_failed",
                "fcntl(F_DUPFD_CLOEXEC, 3)",
                error,
            ));
        }
    }
}

fn create_memfd(name: &str) -> Result<OwnedFd, ShmRingError> {
    let c_name = CString::new(name)
        .map_err(|_| ShmRingError::new("invalid_shm_config", "memfd name contains NUL"))?;
    // SAFETY: `c_name` is a valid NUL-terminated string.
    let fd = unsafe { libc::memfd_create(c_name.as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(ShmRingError::io(
            "shm_create_failed",
            "memfd_create",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: `fd` is a newly created owned descriptor.
    ensure_fd_ge_3(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn create_eventfd() -> Result<OwnedFd, ShmRingError> {
    // SAFETY: `eventfd` takes an initial value and flags.
    let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
    if fd < 0 {
        return Err(ShmRingError::io(
            "eventfd_create_failed",
            "eventfd",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: `fd` is a newly created owned descriptor.
    ensure_fd_ge_3(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn ftruncate_retry(fd: RawFd, len: usize) -> Result<(), ShmRingError> {
    let off = libc::off_t::try_from(len)
        .map_err(|_| ShmRingError::new("invalid_shm_config", "SHM size exceeds off_t"))?;
    loop {
        // SAFETY: `fd` is an owned memfd descriptor.
        if unsafe { libc::ftruncate(fd, off) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(ShmRingError::io("shm_resize_failed", "ftruncate", error));
        }
    }
}

fn dup_owned(fd: RawFd) -> Result<OwnedFd, ShmRingError> {
    let dup =
        dup_cloexec(fd).map_err(|err| ShmRingError::io("shm_dup_failed", "dup_cloexec", err))?;
    // SAFETY: `dup_cloexec` returned a newly owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

fn signal_eventfd(fd: RawFd) -> Result<(), ShmRingError> {
    let value: u64 = 1;
    loop {
        // SAFETY: `value` points to 8 readable bytes expected by eventfd write.
        let written = unsafe {
            libc::write(
                fd,
                (&raw const value).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if written == std::mem::size_of::<u64>() as isize {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock || error.raw_os_error() == Some(libc::EAGAIN) {
            // Counter already saturated; peer already has a pending wakeup.
            return Ok(());
        }
        return Err(ShmRingError::io(
            "eventfd_signal_failed",
            "write eventfd",
            error,
        ));
    }
}

pub(crate) fn wake_eventfd_best_effort(fd: RawFd) {
    let _ = signal_eventfd(fd);
}

fn wait_and_drain_eventfd(fd: RawFd, timeout: Duration) -> Result<bool, ShmRingError> {
    if fd < 0 {
        return Err(ShmRingError::io(
            "eventfd_poll_failed",
            "poll eventfd",
            io::Error::from_raw_os_error(libc::EBADF),
        ));
    }
    let deadline = Instant::now() + timeout;
    let nonblocking = timeout.is_zero();
    let mut pollfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let timeout_ms = if nonblocking {
            0
        } else {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            remaining.as_millis().max(1).min(i32::MAX as u128) as i32
        };
        pollfd.revents = 0;
        // SAFETY: `pollfd` points to a valid `libc::pollfd` of length 1.
        let rc = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
        if rc > 0 {
            if (pollfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                return Err(ShmRingError::new(
                    "eventfd_poll_failed",
                    format!("poll eventfd returned error revents={:#x}", pollfd.revents),
                ));
            }
            if (pollfd.revents & libc::POLLIN) != 0 {
                drain_eventfd(fd)?;
                return Ok(true);
            }
            return Ok(false);
        }
        if rc == 0 {
            return Ok(false);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(ShmRingError::io(
                "eventfd_poll_failed",
                "poll eventfd",
                error,
            ));
        }
    }
}

fn drain_eventfd(fd: RawFd) -> Result<(), ShmRingError> {
    let mut counter: u64 = 0;
    loop {
        // SAFETY: `counter` points to 8 writable bytes expected by eventfd read.
        let read = unsafe {
            libc::read(
                fd,
                (&raw mut counter).cast::<libc::c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if read == std::mem::size_of::<u64>() as isize {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if error.kind() == io::ErrorKind::WouldBlock || error.raw_os_error() == Some(libc::EAGAIN) {
            return Ok(());
        }
        return Err(ShmRingError::io(
            "eventfd_drain_failed",
            "read eventfd",
            error,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn verifies_exact_mego_shm_v1_layout_and_alignment() {
        let layout = ShmLayout::compute(16, 4 * 1024 * 1024).unwrap();
        assert_eq!(layout.slot_table_offset, 4096);
        // 4096 + 16 * 64 = 5120 -> 4096-byte aligned = 8192
        assert_eq!(layout.data_region_offset, 8192);
        assert_eq!(layout.data_region_offset % 4096, 0);
        assert_eq!(layout.total_bytes, 8192 + 16 * 4 * 1024 * 1024);

        // 64 slots * 64 bytes = 4096 -> 4096 + 4096 = 8192 (exact alignment)
        let layout64 = ShmLayout::compute(64, 4096).unwrap();
        assert_eq!(layout64.data_region_offset, 8192);

        // Reject invalid slot counts (0, non-power-of-two, > 256) and 0 capacity
        assert!(ShmLayout::compute(0, 4096).is_err());
        assert!(ShmLayout::compute(3, 4096).is_err());
        assert!(ShmLayout::compute(512, 4096).is_err());
        assert!(ShmLayout::compute(16, 0).is_err());
    }

    #[test]
    fn single_thread_wrap_around_full_backpressure_and_eof_drain() {
        let mut producer = ShmRingProducer::create(ShmRingConfig {
            slot_count: 4,
            slot_capacity: 128,
        })
        .unwrap();
        let (shm, kick, done) = producer.clone_consumer_fds().unwrap();
        let mut consumer = ShmRingConsumer::attach(shm, kick, done).unwrap();

        // Fill all 4 slots
        for seq in 0..4_u64 {
            let payload = vec![seq as u8; 16 + seq as usize];
            assert!(matches!(
                producer.try_push(seq, 1000 + seq, 0, &payload).unwrap(),
                PushStatus::Pushed { .. }
            ));
        }
        // 5th push hits full-ring backpressure and tracks dropped_frames on timeout / try_push_or_drop
        assert_eq!(producer.dropped_frames(), 0);
        assert_eq!(
            producer.try_push(4, 1004, 0, b"blocked").unwrap(),
            PushStatus::Full
        );
        assert_eq!(producer.dropped_frames(), 0);
        assert_eq!(
            producer.try_push_or_drop(4, 1004, 0, b"blocked").unwrap(),
            PushStatus::Full
        );
        assert_eq!(producer.dropped_frames(), 1);
        assert_eq!(
            producer
                .push_wait(4, 1004, 0, b"blocked", Duration::from_millis(20))
                .unwrap_err()
                .code,
            "shm_backpressure_timeout"
        );
        assert_eq!(producer.dropped_frames(), 2);

        // Reject oversized payload
        assert_eq!(
            producer
                .try_push(99, 9999, 0, &[0_u8; 129])
                .unwrap_err()
                .code,
            "frame_too_large"
        );

        // Pop 2 frames and push 6 more across multiple wrap-arounds
        for expected in 0..2_u64 {
            let PopStatus::Frame(frame) = consumer.try_pop().unwrap() else {
                panic!("expected frame {expected}");
            };
            assert_eq!(frame.frame_seq, expected);
            assert_eq!(frame.monotonic_ns, 1000 + expected);
            assert_eq!(frame.payload, vec![expected as u8; 16 + expected as usize]);
        }

        for seq in 4..12_u64 {
            assert!(matches!(
                producer
                    .try_push(seq, 2000 + seq, 7, &[seq as u8; 32])
                    .unwrap(),
                PushStatus::Pushed { .. }
            ));
            let PopStatus::Frame(frame) = consumer.try_pop().unwrap() else {
                panic!("expected wrapped frame");
            };
            assert_eq!(frame.frame_seq, seq - 2);
        }

        // Signal EOF while 2 frames remain unread; consumer must drain them before Eof
        producer.signal_eof().unwrap();
        assert_eq!(
            producer.try_push(100, 0, 0, b"late").unwrap_err().code,
            "shm_eof"
        );

        let PopStatus::Frame(f10) = consumer.try_pop().unwrap() else {
            panic!("expected frame 10");
        };
        assert_eq!(f10.frame_seq, 10);
        let PopStatus::Frame(f11) = consumer.try_pop().unwrap() else {
            panic!("expected frame 11");
        };
        assert_eq!(f11.frame_seq, 11);
        assert_eq!(consumer.try_pop().unwrap(), PopStatus::Eof);
    }

    #[test]
    fn multithreaded_producer_consumer_streams_frames_under_backpressure() {
        let mut producer = ShmRingProducer::create(ShmRingConfig {
            slot_count: 8,
            slot_capacity: 4096,
        })
        .unwrap();
        let (shm, kick, done) = producer.clone_consumer_fds().unwrap();

        let consumer_thread = thread::spawn(move || {
            let mut consumer = ShmRingConsumer::attach(shm, kick, done).unwrap();
            let mut count = 0_u64;
            loop {
                match consumer.pop_wait(Duration::from_secs(2)).unwrap() {
                    PopStatus::Frame(frame) => {
                        assert_eq!(frame.frame_seq, count);
                        assert_eq!(frame.monotonic_ns, 10_000 + count);
                        assert_eq!(frame.payload.len(), (count as usize % 2048) + 1);
                        assert!(frame.payload.iter().all(|&b| b == (count & 0xff) as u8));
                        count += 1;
                    }
                    PopStatus::Eof => break count,
                    PopStatus::Empty => panic!("consumer timed out before EOF"),
                }
            }
        });

        for seq in 0..200_u64 {
            let payload = vec![(seq & 0xff) as u8; (seq as usize % 2048) + 1];
            producer
                .push_wait(seq, 10_000 + seq, 1, &payload, Duration::from_secs(2))
                .unwrap();
        }
        producer.signal_eof().unwrap();

        let received = consumer_thread.join().unwrap();
        assert_eq!(received, 200);
        assert_eq!(producer.write_idx(), 200);
        assert_eq!(producer.read_idx(), 200);
    }

    #[test]
    fn consumer_rejects_corrupted_magic_and_out_of_bounds_descriptors() {
        let producer = ShmRingProducer::create(ShmRingConfig {
            slot_count: 4,
            slot_capacity: 64,
        })
        .unwrap();
        let (shm, kick, done) = producer.clone_consumer_fds().unwrap();
        let mut consumer = ShmRingConsumer::attach(shm, kick, done).unwrap();

        // Corrupt descriptor data_offset past end of mapping
        unsafe {
            let slot = consumer.region.slot_ptr(0);
            (*slot).data_offset = (consumer.layout.total_bytes as u64) + 16;
            (*slot).payload_len = 8;
        }
        producer
            .region
            .write_idx_atomic()
            .store(1, Ordering::Release);
        assert_eq!(consumer.try_pop().unwrap_err().code, "shm_corrupt");

        // Corrupt descriptor data_offset to point to slot 1 instead of slot 0 (exact offset check)
        unsafe {
            let slot = consumer.region.slot_ptr(0);
            (*slot).data_offset = consumer.layout.slot_data_offset(1).unwrap() as u64;
            (*slot).payload_len = 8;
        }
        assert_eq!(consumer.try_pop().unwrap_err().code, "shm_corrupt");

        // Corrupt write_idx > read_idx + slot_count is rejected as shm_corrupt (not treated as Full)
        producer
            .region
            .write_idx_atomic()
            .store(99, Ordering::Release);
        assert_eq!(consumer.try_pop().unwrap_err().code, "shm_corrupt");
        assert_eq!(DEFAULT_SLOT_CAPACITY, 4 * 1024 * 1024);
        assert!(producer.shm_raw_fd() >= 3);
        assert!(producer.kick_raw_fd() >= 3);
        assert!(producer.done_raw_fd() >= 3);

        // Corrupt magic and verify new attach fails
        unsafe {
            let hdr = producer.region.header_ptr();
            std::ptr::write(std::ptr::addr_of_mut!((*hdr).magic), *b"BADMAGIC");
        }
        let (shm2, kick2, done2) = producer.clone_consumer_fds().unwrap();
        assert_eq!(
            ShmRingConsumer::attach(shm2, kick2, done2)
                .err()
                .unwrap()
                .code,
            "shm_invalid"
        );
    }

    #[test]
    fn rejects_empty_payloads_and_handles_submillisecond_and_invalid_eventfd_polls() {
        let mut producer = ShmRingProducer::create(ShmRingConfig {
            slot_count: 4,
            slot_capacity: 64,
        })
        .unwrap();
        let (shm, kick, done) = producer.clone_consumer_fds().unwrap();
        let mut consumer = ShmRingConsumer::attach(shm, kick, done).unwrap();

        assert_eq!(
            producer.try_push(0, 100, 0, b"").unwrap_err().code,
            "invalid_argument"
        );
        assert_eq!(
            producer
                .push_wait(0, 100, 0, b"", Duration::from_millis(5))
                .unwrap_err()
                .code,
            "invalid_argument"
        );

        // Positive sub-millisecond wait clamps to >= 1ms without busy-spinning and times out cleanly.
        assert!(
            !super::wait_and_drain_eventfd(
                producer.done_fd.as_raw_fd(),
                Duration::from_micros(250),
            )
            .unwrap()
        );
        // Negative fd is rejected immediately, and a closed non-negative fd triggers POLLNVAL.
        assert_eq!(
            super::wait_and_drain_eventfd(-1, Duration::from_millis(1))
                .unwrap_err()
                .code,
            "eventfd_poll_failed"
        );
        let closed_fd = dup_cloexec(producer.done_fd.as_raw_fd()).unwrap();
        unsafe {
            libc::close(closed_fd);
        }
        assert_eq!(
            super::wait_and_drain_eventfd(closed_fd, Duration::from_millis(1))
                .unwrap_err()
                .code,
            "eventfd_poll_failed"
        );

        // Zero-length forged slot descriptor is rejected as shm_corrupt.
        unsafe {
            let slot = consumer.region.slot_ptr(0);
            (*slot).data_offset = consumer.layout.data_region_offset as u64;
            (*slot).payload_len = 0;
        }
        producer
            .region
            .write_idx_atomic()
            .store(1, Ordering::Release);
        assert_eq!(consumer.try_pop().unwrap_err().code, "shm_corrupt");

        // Corrupt descriptor data_offset to point to slot 1 instead of slot 0 (exact offset check)
        unsafe {
            let slot = consumer.region.slot_ptr(0);
            (*slot).data_offset = consumer.layout.slot_data_offset(1).unwrap() as u64;
            (*slot).payload_len = 8;
        }
        assert_eq!(consumer.try_pop().unwrap_err().code, "shm_corrupt");

        // Corrupt write_idx > read_idx + slot_count is rejected as shm_corrupt (not treated as Full)
        producer
            .region
            .write_idx_atomic()
            .store(99, Ordering::Release);
        assert_eq!(consumer.try_pop().unwrap_err().code, "shm_corrupt");
        assert_eq!(DEFAULT_SLOT_CAPACITY, 4 * 1024 * 1024);
        assert!(producer.shm_raw_fd() >= 3);
        assert!(producer.kick_raw_fd() >= 3);
        assert!(producer.done_raw_fd() >= 3);
    }

    #[test]
    fn shm_ring_config_for_dimensions_scales_for_4k_and_preserves_4mib_floor() {
        let uhd = ShmRingConfig::for_dimensions(3840, 2160);
        assert_eq!(uhd.slot_count, DEFAULT_SLOT_COUNT);
        assert_eq!(uhd.slot_capacity, 8_294_400);
        assert!(uhd.validate().is_ok());

        let sbs = ShmRingConfig::for_dimensions(3840, 1080);
        assert_eq!(sbs.slot_capacity, DEFAULT_SLOT_CAPACITY);

        let small = ShmRingConfig::for_dimensions(640, 480);
        assert_eq!(small.slot_capacity, DEFAULT_SLOT_CAPACITY);
    }

    #[test]
    fn reset_for_next_session_clears_eof_indices_drops_and_drains_eventfds() {
        let mut producer = ShmRingProducer::create(ShmRingConfig {
            slot_count: 4,
            slot_capacity: 256,
        })
        .unwrap();
        let (shm, kick, done) = producer.clone_consumer_fds().unwrap();
        let mut consumer = ShmRingConsumer::attach(shm, kick, done).unwrap();

        // Session 1: fill ring, record a drop, signal EOF, and drain
        for seq in 0..4_u64 {
            assert!(matches!(
                producer
                    .try_push(seq, 1000 + seq, 0, &[seq as u8; 32])
                    .unwrap(),
                PushStatus::Pushed { .. }
            ));
        }
        assert_eq!(
            producer.try_push_or_drop(4, 1004, 0, b"drop").unwrap(),
            PushStatus::Full
        );
        assert_eq!(producer.dropped_frames(), 1);
        producer.signal_eof().unwrap();
        assert!(producer.is_eof_signaled());

        for expected in 0..4_u64 {
            let PopStatus::Frame(frame) = consumer.try_pop().unwrap() else {
                panic!("expected frame {expected}");
            };
            assert_eq!(frame.frame_seq, expected);
        }
        assert_eq!(consumer.try_pop().unwrap(), PopStatus::Eof);

        // Reset ring between sessions while consumer is idle
        producer.reset_for_next_session().unwrap();
        assert!(!producer.is_eof_signaled());
        assert_eq!(producer.write_idx(), 0);
        assert_eq!(producer.read_idx(), 0);
        assert_eq!(producer.dropped_frames(), 0);
        assert!(
            !super::wait_and_drain_eventfd(producer.kick_raw_fd(), Duration::ZERO).unwrap(),
            "kick_fd should be drained after reset"
        );
        assert!(
            !super::wait_and_drain_eventfd(producer.done_raw_fd(), Duration::ZERO).unwrap(),
            "done_fd should be drained after reset"
        );

        // Session 2 reuses the exact same memfd and eventfds cleanly
        let bundle = SyncSlotBundle {
            frame_seq: 0,
            monotonic_ns: 99_000,
            sample_number: 0,
            duration_ticks: 1600,
            jpeg: &[0xDE; 24],
            pcm: &[0x11; 64],
            meta: br#"{"seq":0}"#,
        };
        assert!(matches!(
            producer.try_push_sync_bundle(bundle).unwrap(),
            PushStatus::Pushed {
                write_idx: 1,
                slot_index: 0
            }
        ));
        let PopStatus::Frame(f2) = consumer.pop_wait(Duration::from_millis(200)).unwrap() else {
            panic!("expected session 2 frame");
        };
        assert_eq!(f2.frame_seq, 0);
        assert_eq!(f2.monotonic_ns, 99_000);
        assert_eq!(f2.payload, vec![0xDE; 24]);
        assert_eq!(f2.pcm, vec![0x11; 64]);
        assert_eq!(f2.meta, br#"{"seq":0}"#);
        producer.signal_eof().unwrap();
        assert_eq!(
            consumer.pop_wait(Duration::from_millis(200)).unwrap(),
            PopStatus::Eof
        );
    }

    #[test]
    fn skips_eventfd_signals_when_peer_is_not_parked() {
        let mut producer = ShmRingProducer::create(ShmRingConfig {
            slot_count: 4,
            slot_capacity: 128,
        })
        .unwrap();
        let (shm, kick, done) = producer.clone_consumer_fds().unwrap();
        let mut consumer = ShmRingConsumer::attach(shm, kick, done).unwrap();

        // Non-blocking push/pop steady state with neither side parked must not touch eventfds.
        for seq in 0..8_u64 {
            assert!(matches!(
                producer
                    .try_push(seq, 1000 + seq, 0, &[seq as u8; 16])
                    .unwrap(),
                PushStatus::Pushed { .. }
            ));
            let PopStatus::Frame(frame) = consumer.try_pop().unwrap() else {
                panic!("expected frame {seq}");
            };
            assert_eq!(frame.frame_seq, seq);
        }
        assert!(
            !super::wait_and_drain_eventfd(producer.kick_raw_fd(), Duration::ZERO).unwrap(),
            "kick_fd must remain unsignaled when consumer is not parked"
        );
        assert!(
            !super::wait_and_drain_eventfd(producer.done_raw_fd(), Duration::ZERO).unwrap(),
            "done_fd must remain unsignaled when producer is not parked"
        );

        // When consumer parks, push signals kick_fd and wakes it promptly.
        let (shm2, kick2, done2) = producer.clone_consumer_fds().unwrap();
        let handle = thread::spawn(move || {
            let mut c = ShmRingConsumer::attach(shm2, kick2, done2).unwrap();
            c.pop_wait(Duration::from_secs(2)).unwrap()
        });
        thread::sleep(Duration::from_millis(15));
        assert!(matches!(
            producer.try_push(99, 9999, 0, b"wake").unwrap(),
            PushStatus::Pushed { .. }
        ));
        let PopStatus::Frame(woken) = handle.join().unwrap() else {
            panic!("parked consumer did not wake");
        };
        assert_eq!(woken.frame_seq, 99);
        assert_eq!(woken.payload, b"wake");
    }
}
