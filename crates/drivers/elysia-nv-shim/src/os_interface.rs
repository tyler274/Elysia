//! Clean-room native NVIDIA `os-interface.h` shim contracts for Elysia.
//!
//! Written strictly from clean-room interface semantics with zero proprietary
//! headers. Bridges status codes, memory allocation tracking, MMIO mapping,
//! PCI ECAM config accesses, bounded atomic delays, timers, and spinlocks to
//! `linuxkpi`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicBool, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicBool, Ordering};

use linuxkpi::dma::DMA_PAGE_SIZE;
use linuxkpi::errno::{
    EBUSY, EINVAL, EIO, ENOENT, ENOMEM, ENOSPC, EOPNOTSUPP, ETIMEDOUT, LinuxErrno,
};
use linuxkpi::mmio::{BarCacheMode, MmioWindow};

use crate::nv_state::NvPciBdf;

/// Maximum busy-wait delay allowed inside atomic/IRQ context (microseconds).
pub const MAX_OS_ATOMIC_DELAY_US: u32 = 1000;
/// Size of one PCIe Extended Configuration Space (ECAM) function window.
pub const PCI_ECAM_CONFIG_BYTES: u16 = 4096;

/// Clean-room status codes matching the native OS interface boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum OsStatus {
    /// Operation succeeded (`NV_OK`).
    Ok = 0,
    /// Unspecified I/O or internal failure.
    ErrGeneric = 1,
    /// Allocation failure.
    ErrNoMemory = 2,
    /// Invalid parameter or misaligned request.
    ErrInvalidArgument = 3,
    /// Resource busy or already owned.
    ErrBusy = 4,
    /// Wait or poll exceeded deadline.
    ErrTimeout = 5,
    /// Operation unsupported on this platform/device.
    ErrNotSupported = 6,
    /// Capacity or hardware resource limit exhausted.
    ErrInsufficientResources = 7,
    /// Requested handle or object does not exist.
    ErrObjectNotFound = 8,
}

impl OsStatus {
    /// Total conversion into a validated negative [`LinuxErrno`] (`Ok(())` for `OsStatus::Ok`).
    pub const fn to_linux_result(self) -> Result<(), LinuxErrno> {
        match self {
            Self::Ok => Ok(()),
            Self::ErrGeneric => Err(LinuxErrno::new(EIO).unwrap()),
            Self::ErrNoMemory => Err(LinuxErrno::new(ENOMEM).unwrap()),
            Self::ErrInvalidArgument => Err(LinuxErrno::new(EINVAL).unwrap()),
            Self::ErrBusy => Err(LinuxErrno::new(EBUSY).unwrap()),
            Self::ErrTimeout => Err(LinuxErrno::new(ETIMEDOUT).unwrap()),
            Self::ErrNotSupported => Err(LinuxErrno::new(EOPNOTSUPP).unwrap()),
            Self::ErrInsufficientResources => Err(LinuxErrno::new(ENOSPC).unwrap()),
            Self::ErrObjectNotFound => Err(LinuxErrno::new(ENOENT).unwrap()),
        }
    }
}

/// Clean-room caching mode requested by `os_map_kernel_space`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OsCacheMode {
    /// Normal write-back cacheable memory (forbidden for MMIO).
    Cached,
    /// Strongly ordered uncached (`UC`).
    Uncached,
    /// Write-combining (`WC`, permitted for VRAM/framebuffer apertures).
    WriteCombined,
}

impl OsCacheMode {
    /// Converts to [`BarCacheMode`] for MMIO mappings; rejects [`Self::Cached`].
    pub const fn to_mmio_cache_mode(self) -> Result<BarCacheMode, OsStatus> {
        match self {
            Self::Uncached => Ok(BarCacheMode::Uncached),
            Self::WriteCombined => Ok(BarCacheMode::WriteCombining),
            Self::Cached => Err(OsStatus::ErrInvalidArgument),
        }
    }
}

/// Descriptor of an active `os_alloc_mem` / `os_alloc_contig_pages` allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsAllocDesc {
    /// Non-zero opaque handle identifier.
    pub handle: u64,
    /// Byte length (non-zero; page-aligned when `contiguous` is true).
    pub bytes: u64,
    /// Whether this allocation came from DMA-capable contiguous pages.
    pub contiguous: bool,
}

/// Bounded zero-allocation tracker guaranteeing no double-free, overflow, or leak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsAllocTracker<const N: usize> {
    slots: [Option<OsAllocDesc>; N],
    live_bytes: u64,
    next_handle: u64,
}

impl<const N: usize> Default for OsAllocTracker<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> OsAllocTracker<N> {
    /// Creates an empty allocation tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [None; N],
            live_bytes: 0,
            next_handle: 1,
        }
    }

    /// Total bytes currently held by live allocations.
    #[must_use]
    pub const fn live_bytes(&self) -> u64 {
        self.live_bytes
    }

    /// Returns `true` when zero allocations remain live.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.live_bytes == 0
    }

    /// Tracks a new allocation (`os_alloc_mem` / `os_alloc_contig_pages`).
    pub fn alloc(&mut self, bytes: u64, contiguous: bool) -> Result<u64, OsStatus> {
        if bytes == 0 || (contiguous && (bytes & (DMA_PAGE_SIZE - 1)) != 0) {
            return Err(OsStatus::ErrInvalidArgument);
        }
        let new_total = self
            .live_bytes
            .checked_add(bytes)
            .ok_or(OsStatus::ErrNoMemory)?;
        let handle = self.next_handle;
        let next_handle = handle
            .checked_add(1)
            .ok_or(OsStatus::ErrInsufficientResources)?;
        let mut i = 0;
        while i < N {
            if self.slots[i].is_none() {
                self.slots[i] = Some(OsAllocDesc {
                    handle,
                    bytes,
                    contiguous,
                });
                self.live_bytes = new_total;
                self.next_handle = next_handle;
                return Ok(handle);
            }
            i += 1;
        }
        Err(OsStatus::ErrInsufficientResources)
    }

    /// Releases a live allocation handle (`os_free_mem`), rejecting double-free.
    pub fn free(&mut self, handle: u64) -> Result<(), OsStatus> {
        if handle == 0 {
            return Err(OsStatus::ErrInvalidArgument);
        }
        let mut i = 0;
        while i < N {
            if let Some(desc) = self.slots[i]
                && desc.handle == handle
            {
                self.slots[i] = None;
                self.live_bytes -= desc.bytes;
                return Ok(());
            }
            i += 1;
        }
        Err(OsStatus::ErrObjectNotFound)
    }
}

/// Request validated by `os_map_kernel_space`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsMapIoSpaceReq {
    /// Physical base address (page-aligned, non-zero).
    pub phys_base: u64,
    /// Mapping length in bytes (page-aligned, non-zero).
    pub size_bytes: u64,
    /// Requested caching mode (`Cached` forbidden for MMIO).
    pub cache_mode: OsCacheMode,
}

impl OsMapIoSpaceReq {
    /// Validates the mapping request and produces a `linuxkpi::mmio::MmioWindow`.
    pub const fn validate(self) -> Result<MmioWindow, OsStatus> {
        let mode = match self.cache_mode.to_mmio_cache_mode() {
            Ok(m) => m,
            Err(e) => return Err(e),
        };
        match MmioWindow::new(self.phys_base, self.size_bytes, mode) {
            Ok(w) => Ok(w),
            Err(_) => Err(OsStatus::ErrInvalidArgument),
        }
    }
}

/// Validated PCIe config-space read/write request (`os_pci_read_*`/`write_*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsPciConfigReq {
    /// Target PCI bus/device/function.
    pub bdf: NvPciBdf,
    /// Byte offset inside the 4 KiB ECAM function window.
    pub offset: u16,
    /// Access width in bytes (`1`, `2`, or `4`).
    pub width: u8,
}

impl OsPciConfigReq {
    /// Validates width, natural alignment, and ECAM 4 KiB window containment.
    pub const fn validate(self) -> Result<(), OsStatus> {
        if self.width != 1 && self.width != 2 && self.width != 4 {
            return Err(OsStatus::ErrInvalidArgument);
        }
        if (self.offset & ((self.width as u16) - 1)) != 0 {
            return Err(OsStatus::ErrInvalidArgument);
        }
        let end = match self.offset.checked_add(self.width as u16) {
            Some(e) => e,
            None => return Err(OsStatus::ErrInvalidArgument),
        };
        if end > PCI_ECAM_CONFIG_BYTES {
            return Err(OsStatus::ErrInvalidArgument);
        }
        Ok(())
    }
}

/// Validates a busy-wait delay request (`os_delay_us`). Atomic contexts are
/// capped at [`MAX_OS_ATOMIC_DELAY_US`].
pub const fn validate_delay_us(micros: u32, in_atomic: bool) -> Result<(), OsStatus> {
    if in_atomic && micros > MAX_OS_ATOMIC_DELAY_US {
        return Err(OsStatus::ErrInvalidArgument);
    }
    Ok(())
}

/// Clean-room timer contract (`os_schedule_timer` / `os_cancel_timer`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct OsTimerState {
    deadline_ns: Option<u64>,
    fired: u64,
}

impl OsTimerState {
    /// Creates an unarmed timer.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            deadline_ns: None,
            fired: 0,
        }
    }

    /// Arms a timer at monotonic `deadline_ns`, rejecting past deadlines.
    pub const fn schedule(&mut self, now_ns: u64, deadline_ns: u64) -> Result<(), OsStatus> {
        if deadline_ns < now_ns {
            return Err(OsStatus::ErrInvalidArgument);
        }
        self.deadline_ns = Some(deadline_ns);
        Ok(())
    }

    /// Idempotently cancels any armed timer; returns `true` if one was armed.
    pub fn cancel(&mut self) -> bool {
        self.deadline_ns.take().is_some()
    }

    /// Fires the timer if armed and `now_ns >= deadline_ns`.
    pub fn poll_fire(&mut self, now_ns: u64) -> bool {
        match self.deadline_ns {
            Some(dl) if now_ns >= dl => {
                self.deadline_ns = None;
                self.fired = self.fired.saturating_add(1);
                true
            }
            _ => false,
        }
    }

    /// Total number of times this timer has fired.
    #[must_use]
    pub const fn fired_count(&self) -> u64 {
        self.fired
    }
}

/// Lock-free atomic spinlock contract backing `os_acquire_spinlock` /
/// `os_release_spinlock` (Loom-instrumented under `#[cfg(all(test, loom))]`).
pub struct OsAtomicSpinlock {
    locked: AtomicBool,
}

impl Default for OsAtomicSpinlock {
    fn default() -> Self {
        Self::new()
    }
}

impl OsAtomicSpinlock {
    /// Creates an unlocked spinlock.
    #[must_use]
    pub fn new() -> Self {
        Self {
            locked: AtomicBool::new(false),
        }
    }

    /// Attempts to acquire the spinlock without blocking (`Acquire` ordering).
    #[must_use]
    pub fn try_acquire(&self) -> bool {
        self.locked
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Releases the spinlock (`Release` ordering).
    pub fn release(&self) {
        self.locked.store(false, Ordering::Release);
    }

    /// Observes whether the spinlock is currently held.
    #[must_use]
    pub fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Acquire)
    }
}

/// Clean-room mapping between native `os_*` entry points and `linuxkpi` symbol names.
pub const OS_INTERFACE_SYMBOL_MAP: &[(&str, &str)] = &[
    ("os_alloc_mem", "vmalloc"),
    ("os_free_mem", "vfree"),
    ("os_alloc_contig_pages", "dma_alloc_coherent"),
    ("os_map_kernel_space", "ioremap"),
    ("os_unmap_kernel_space", "iounmap"),
    ("os_pci_read_dword", "pci_read_config_dword"),
    ("os_pci_write_dword", "pci_write_config_dword"),
    ("os_acquire_spinlock", "spin_lock_irqsave"),
    ("os_release_spinlock", "spin_unlock_irqrestore"),
    ("os_queue_work_item", "queue_work"),
    ("os_delay_us", "udelay"),
];

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn os_status_total_errno_conversion() {
        assert_eq!(OsStatus::Ok.to_linux_result(), Ok(()));
        assert!(OsStatus::ErrGeneric.to_linux_result().is_err());
        assert!(OsStatus::ErrNoMemory.to_linux_result().is_err());
        assert!(OsStatus::ErrInvalidArgument.to_linux_result().is_err());
        assert!(OsStatus::ErrBusy.to_linux_result().is_err());
        assert!(OsStatus::ErrTimeout.to_linux_result().is_err());
        assert!(OsStatus::ErrNotSupported.to_linux_result().is_err());
        assert!(
            OsStatus::ErrInsufficientResources
                .to_linux_result()
                .is_err()
        );
        assert!(OsStatus::ErrObjectNotFound.to_linux_result().is_err());
    }

    #[test]
    fn os_alloc_mmio_pci_delay_and_timer_contracts() {
        let mut tracker: OsAllocTracker<4> = OsAllocTracker::new();
        assert_eq!(tracker.alloc(0, false), Err(OsStatus::ErrInvalidArgument));
        assert_eq!(tracker.alloc(100, true), Err(OsStatus::ErrInvalidArgument));
        let h = tracker.alloc(4096, true).unwrap();
        assert_eq!(tracker.live_bytes(), 4096);
        assert_eq!(tracker.free(h), Ok(()));
        assert_eq!(tracker.free(h), Err(OsStatus::ErrObjectNotFound));
        assert!(tracker.is_clean());

        let bad_mmio = OsMapIoSpaceReq {
            phys_base: 0xFC00_0000,
            size_bytes: 4096,
            cache_mode: OsCacheMode::Cached,
        };
        assert_eq!(bad_mmio.validate(), Err(OsStatus::ErrInvalidArgument));
        let ok_mmio = OsMapIoSpaceReq {
            phys_base: 0xFC00_0000,
            size_bytes: 4096,
            cache_mode: OsCacheMode::Uncached,
        };
        assert_eq!(
            ok_mmio.validate().unwrap().cache_mode(),
            BarCacheMode::Uncached
        );

        let bdf = NvPciBdf::new(0, 1, 0, 0).unwrap();
        assert_eq!(
            (OsPciConfigReq {
                bdf,
                offset: 0x10,
                width: 4
            })
            .validate(),
            Ok(())
        );
        assert_eq!(
            (OsPciConfigReq {
                bdf,
                offset: 0x11,
                width: 4
            })
            .validate(),
            Err(OsStatus::ErrInvalidArgument)
        );
        assert_eq!(
            (OsPciConfigReq {
                bdf,
                offset: 0xFFE,
                width: 4
            })
            .validate(),
            Err(OsStatus::ErrInvalidArgument)
        );

        assert_eq!(validate_delay_us(500, true), Ok(()));
        assert_eq!(
            validate_delay_us(1500, true),
            Err(OsStatus::ErrInvalidArgument)
        );
        assert_eq!(validate_delay_us(1500, false), Ok(()));

        let mut timer = OsTimerState::new();
        assert_eq!(timer.schedule(100, 90), Err(OsStatus::ErrInvalidArgument));
        assert_eq!(timer.schedule(100, 200), Ok(()));
        assert!(!timer.poll_fire(150));
        assert!(timer.cancel());
        assert!(!timer.cancel());
        assert!(!timer.poll_fire(250));
        assert_eq!(timer.schedule(200, 300), Ok(()));
        assert!(timer.poll_fire(300));
        assert_eq!(timer.fired_count(), 1);
    }

    #[test]
    fn os_atomic_spinlock_excludes_double_acquire() {
        let lock = OsAtomicSpinlock::new();
        assert!(!lock.is_locked());
        assert!(lock.try_acquire());
        assert!(lock.is_locked());
        assert!(!lock.try_acquire());
        lock.release();
        assert!(!lock.is_locked());
    }
}
