//! DO-178C / ISO-26262-grade safeguards for faulty or malicious hardware
//! (`DAB-1213`, `M21.7`).
//!
//! Covers the untrusted PCIe, USB, Thunderbolt, NVMe, GPU, and firmware threat
//! model in pure-safe `#![no_std]` Rust (`#![forbid(unsafe_code)]`):
//! - Bounded MMIO polling rejecting `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`
//!   hot-unplug and bus-fault reads (zero unbounded spins).
//! - Copy-once DMA descriptor snapshotting eliminating rogue-device double-fetch
//!   TOCTOU (`CWE-367`).
//! - Default-deny DMA-window, PCIe ECAM, and BAR range/alignment/overflow
//!   validation reusing [`PhysRange`] and [`ProtectedRegions`].
//! - Single-word packed [`AtomicIrqStormGuard`] rate-limiting and absorbing
//!   storm mute latch (zero split-atomic races).
//! - Fixed-capacity fail-closed [`PoisonPageQuarantine`] ensuring MCE/ECC
//!   poisoned physical pages are never reused for DMA or allocation.

#![forbid(unsafe_code)]

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use elysia_core::PAGE_SIZE;

use crate::amd_vi::PASSTHROUGH_DOMAIN_ID;
use crate::quarantine::{PhysRange, ProtectedRegions};

/// Hot-unplug / bus-fault sentinel for 32-bit MMIO reads.
pub const MMIO_BUS_FAULT_32: u32 = 0xFFFF_FFFF;

/// Hot-unplug / bus-fault sentinel for 64-bit MMIO reads.
pub const MMIO_BUS_FAULT_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Minimum non-zero upper bound on PCIe extended config space (4 KiB).
pub const PCIE_ECAM_FUNC_BYTES: u16 = 4096;

/// Fail-closed error returned by malicious/faulty hardware safeguards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaliciousHwError {
    /// MMIO read returned all-ones (`0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF`).
    BusFault,
    /// Bounded MMIO polling loop hit `max_iters` without matching predicate.
    PollTimeout,
    /// Caller supplied zero polling iterations.
    ZeroPollBudget,
    /// Untrusted DMA descriptor slice length did not match snapshot size.
    DescriptorLengthMismatch,
    /// Copy-once descriptor failed caller semantic validation.
    DescriptorRejected,
    /// Domain ID `0` or [`PASSTHROUGH_DOMAIN_ID`] is forbidden.
    ForbiddenDomainId,
    /// Address range is empty, unaligned, non-power-of-two, or overflows `u64`.
    InvalidRange,
    /// Candidate range extends outside the allowed default-deny window.
    OutOfWindow,
    /// Candidate range overlaps a protected kernel/secret/peer region.
    ProtectedOverlap,
    /// PCIe ECAM coordinates, register offset, or access width are invalid.
    InvalidEcamAccess,
    /// Poison-page quarantine table is full (fail closed rather than drop poison).
    PoisonTableFull,
    /// Physical range contains one or more MCE/ECC poisoned pages.
    PoisonedMemory,
}

/// Polls a 32-bit MMIO register strictly at most `max_iters` times.
///
/// Immediately rejects [`MMIO_BUS_FAULT_32`] hot-unplug/bus-fault reads and
/// fails closed with [`MaliciousHwError::PollTimeout`] once the budget expires.
pub fn poll_mmio_u32_bounded<R, P>(
    max_iters: u32,
    mut read_reg: R,
    mut is_ready: P,
) -> Result<(u32, u32), MaliciousHwError>
where
    R: FnMut() -> u32,
    P: FnMut(u32) -> bool,
{
    if max_iters == 0 {
        return Err(MaliciousHwError::ZeroPollBudget);
    }
    let mut iter = 0u32;
    while iter < max_iters {
        let val = read_reg();
        iter += 1;
        if val == MMIO_BUS_FAULT_32 {
            return Err(MaliciousHwError::BusFault);
        }
        if is_ready(val) {
            return Ok((val, iter));
        }
    }
    Err(MaliciousHwError::PollTimeout)
}

/// Polls a 64-bit MMIO register strictly at most `max_iters` times.
///
/// Immediately rejects [`MMIO_BUS_FAULT_64`] hot-unplug/bus-fault reads and
/// fails closed with [`MaliciousHwError::PollTimeout`] once the budget expires.
pub fn poll_mmio_u64_bounded<R, P>(
    max_iters: u32,
    mut read_reg: R,
    mut is_ready: P,
) -> Result<(u64, u32), MaliciousHwError>
where
    R: FnMut() -> u64,
    P: FnMut(u64) -> bool,
{
    if max_iters == 0 {
        return Err(MaliciousHwError::ZeroPollBudget);
    }
    let mut iter = 0u32;
    while iter < max_iters {
        let val = read_reg();
        iter += 1;
        if val == MMIO_BUS_FAULT_64 {
            return Err(MaliciousHwError::BusFault);
        }
        if is_ready(val) {
            return Ok((val, iter));
        }
    }
    Err(MaliciousHwError::PollTimeout)
}

/// Private validated copy of an untrusted DMA descriptor (`CWE-367` defense).
///
/// Created solely by [`CopyOnceDescriptor::capture_and_validate`], guaranteeing
/// that validation and consumption observe the exact same private snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedDescriptor<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> ValidatedDescriptor<N> {
    /// Returns the immutable private snapshot bytes.
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }
}

/// Helper enforcing single-copy capture of device-shared DMA descriptors.
pub struct CopyOnceDescriptor<const N: usize>;

impl<const N: usize> CopyOnceDescriptor<N> {
    /// Copies `untrusted` into private storage exactly once, runs `validate`
    /// solely against the private copy, and returns [`ValidatedDescriptor`].
    ///
    /// A malicious device mutating the backing buffer after the single copy
    /// cannot cause a TOCTOU mismatch between check and use (`CWE-367`).
    pub fn capture_and_validate<F>(
        untrusted: &[u8],
        validate: F,
    ) -> Result<ValidatedDescriptor<N>, MaliciousHwError>
    where
        F: FnOnce(&[u8; N]) -> bool,
    {
        if untrusted.len() != N {
            return Err(MaliciousHwError::DescriptorLengthMismatch);
        }
        let mut bytes = [0u8; N];
        bytes.copy_from_slice(untrusted);
        if !validate(&bytes) {
            return Err(MaliciousHwError::DescriptorRejected);
        }
        Ok(ValidatedDescriptor { bytes })
    }
}

/// Returns `true` when `inner` is completely contained inside `outer`.
#[inline]
#[must_use]
pub const fn range_contained_in(inner: PhysRange, outer: PhysRange) -> bool {
    inner.start >= outer.start && inner.end <= outer.end
}

/// Validates a default-deny DMA mapping against an allowed window, protected
/// kernel/secret/peer ranges, and poison-page quarantine.
pub fn validate_dma_window<const P: usize>(
    domain_id: u16,
    allowed_window: PhysRange,
    iova_start: u64,
    pa_start: u64,
    len: u64,
    protected: &ProtectedRegions,
    poison: &PoisonPageQuarantine<P>,
) -> Result<(PhysRange, PhysRange), MaliciousHwError> {
    if domain_id == 0 || domain_id == PASSTHROUGH_DOMAIN_ID {
        return Err(MaliciousHwError::ForbiddenDomainId);
    }
    let iova =
        PhysRange::from_start_len(iova_start, len).map_err(|_| MaliciousHwError::InvalidRange)?;
    let pa =
        PhysRange::from_start_len(pa_start, len).map_err(|_| MaliciousHwError::InvalidRange)?;
    if !range_contained_in(iova, allowed_window) || !range_contained_in(pa, allowed_window) {
        return Err(MaliciousHwError::OutOfWindow);
    }
    protected
        .check_disjoint(pa, domain_id)
        .map_err(|_| MaliciousHwError::ProtectedOverlap)?;
    if poison.range_contains_poison(pa) {
        return Err(MaliciousHwError::PoisonedMemory);
    }
    Ok((iova, pa))
}

/// Validates a PCIe ECAM configuration-space access and returns its byte address.
///
/// Rejects out-of-range device/function numbers, unsupported widths, misaligned
/// offsets, reads crossing the 4 KiB function boundary, and `u64` overflow.
pub const fn validate_pcie_ecam_access(
    ecam_base: u64,
    bus: u8,
    device: u8,
    function: u8,
    reg_offset: u16,
    width: u16,
) -> Result<u64, MaliciousHwError> {
    if device >= 32 || function >= 8 {
        return Err(MaliciousHwError::InvalidEcamAccess);
    }
    if !matches!(width, 1 | 2 | 4) {
        return Err(MaliciousHwError::InvalidEcamAccess);
    }
    if (reg_offset & (width - 1)) != 0 {
        return Err(MaliciousHwError::InvalidEcamAccess);
    }
    let Some(end_reg) = reg_offset.checked_add(width) else {
        return Err(MaliciousHwError::InvalidEcamAccess);
    };
    if end_reg > PCIE_ECAM_FUNC_BYTES {
        return Err(MaliciousHwError::InvalidEcamAccess);
    }
    let rel = ((bus as u64) << 20)
        | ((device as u64) << 15)
        | ((function as u64) << 12)
        | (reg_offset as u64);
    match ecam_base.checked_add(rel) {
        Some(addr) => Ok(addr),
        None => Err(MaliciousHwError::InvalidEcamAccess),
    }
}

/// Validates a PCIe BAR MMIO assignment against bus-fault sentinels, size
/// power-of-two alignment, `u64` overflow, and the allowed MMIO window.
pub const fn validate_pcie_bar_range(
    base: u64,
    size: u64,
    mmio_window: PhysRange,
) -> Result<PhysRange, MaliciousHwError> {
    if base == MMIO_BUS_FAULT_64 || size == 0 || !size.is_power_of_two() {
        return Err(MaliciousHwError::InvalidRange);
    }
    let ps = PAGE_SIZE as u64;
    if size < ps || (base & (size - 1)) != 0 {
        return Err(MaliciousHwError::InvalidRange);
    }
    let Some(end) = base.checked_add(size) else {
        return Err(MaliciousHwError::InvalidRange);
    };
    let bar = PhysRange { start: base, end };
    if !range_contained_in(bar, mmio_window) {
        return Err(MaliciousHwError::OutOfWindow);
    }
    Ok(bar)
}

/// Decision returned by [`AtomicIrqStormGuard::record_irq`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqStormDecision {
    /// Interrupt is within rate limits and may be serviced.
    Allow,
    /// Interrupt hit the storm threshold on this event and latched muted.
    TripMute,
    /// Storm mute is already latched; interrupt remains suppressed until reset.
    Muted,
}

const IRQ_MUTED_BIT: u64 = 1u64 << 63;
const IRQ_COUNT_SHIFT: u32 = 32;
const IRQ_COUNT_MASK: u64 = 0x7FFF_FFFFu64;
const IRQ_WIN_MASK: u64 = 0xFFFF_FFFFu64;

/// Single-word lock-free IRQ storm rate-limiter with absorbing mute latch.
///
/// Packs `window_start_tick` (`bits 0..=31`), `count` (`bits 32..=62`), and
/// `muted` (`bit 63`) in one `AtomicU64` so concurrent IRQ observers never see
/// a split/torn tuple.
pub struct AtomicIrqStormGuard {
    state: AtomicU64,
    window_ticks: u32,
    max_irqs_per_window: u32,
}

impl AtomicIrqStormGuard {
    /// Creates a new rate-limiter allowing up to `max_irqs_per_window` IRQs per
    /// `window_ticks` before latching muted.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(window_ticks: u32, max_irqs_per_window: u32) -> Self {
        Self {
            state: AtomicU64::new(0),
            window_ticks: if window_ticks == 0 { 1 } else { window_ticks },
            max_irqs_per_window: if max_irqs_per_window == 0 {
                1
            } else {
                max_irqs_per_window
            },
        }
    }

    /// Creates a new rate-limiter under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(window_ticks: u32, max_irqs_per_window: u32) -> Self {
        Self {
            state: AtomicU64::new(0),
            window_ticks: if window_ticks == 0 { 1 } else { window_ticks },
            max_irqs_per_window: if max_irqs_per_window == 0 {
                1
            } else {
                max_irqs_per_window
            },
        }
    }

    /// Returns `true` when the storm mute latch is currently asserted.
    #[inline]
    #[must_use]
    pub fn is_muted(&self) -> bool {
        (self.state.load(Ordering::Acquire) & IRQ_MUTED_BIT) != 0
    }

    /// Returns a coherent `(window_start_tick, count, muted)` snapshot.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (u32, u32, bool) {
        let word = self.state.load(Ordering::Acquire);
        (
            (word & IRQ_WIN_MASK) as u32,
            ((word >> IRQ_COUNT_SHIFT) & IRQ_COUNT_MASK) as u32,
            (word & IRQ_MUTED_BIT) != 0,
        )
    }

    /// Records one interrupt delivery at monotonic tick `now_tick`.
    ///
    /// Once `count` exceeds `max_irqs_per_window` within `window_ticks`, bit 63
    /// latches irreversibly until [`Self::reset_after_device_quiesce`].
    pub fn record_irq(&self, now_tick: u32) -> IrqStormDecision {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & IRQ_MUTED_BIT) != 0 {
                return IrqStormDecision::Muted;
            }
            let win_start = (cur & IRQ_WIN_MASK) as u32;
            let count = ((cur >> IRQ_COUNT_SHIFT) & IRQ_COUNT_MASK) as u32;
            // Signed half-range difference prevents an older concurrent tick
            // from wrapping `wrapping_sub` and resetting the storm window.
            let elapsed_signed = now_tick.wrapping_sub(win_start) as i32;
            let window_expired =
                elapsed_signed >= 0 && (elapsed_signed as u32) >= self.window_ticks;
            let (next_win, next_count) = if count == 0 || window_expired {
                (now_tick, 1u32)
            } else {
                (
                    win_start,
                    count.saturating_add(1).min(IRQ_COUNT_MASK as u32),
                )
            };
            let mute = next_count > self.max_irqs_per_window;
            let mut next = (u64::from(next_win)) | (u64::from(next_count) << IRQ_COUNT_SHIFT);
            if mute {
                next |= IRQ_MUTED_BIT;
            }
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return if mute {
                        IrqStormDecision::TripMute
                    } else {
                        IrqStormDecision::Allow
                    };
                }
                Err(observed) => cur = observed,
            }
        }
    }

    /// Clears the storm mute latch only after the device has been reset/quiesced.
    pub fn reset_after_device_quiesce(&self) {
        self.state.store(0, Ordering::Release);
    }
}

/// Fixed-capacity fail-closed quarantine registry for MCE/ECC poisoned pages.
///
/// Once a PFN is recorded, it cannot be cleared or removed so poisoned physical
/// memory is never returned to allocators or mapped for DMA.
#[derive(Clone, Debug)]
pub struct PoisonPageQuarantine<const N: usize> {
    pfns: [u64; N],
    count: usize,
}

impl<const N: usize> Default for PoisonPageQuarantine<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PoisonPageQuarantine<N> {
    /// Creates an empty quarantine registry holding up to `N` distinct PFNs.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pfns: [0; N],
            count: 0,
        }
    }

    /// Returns the number of poisoned PFNs currently quarantined.
    #[inline]
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Permanently quarantines `pfn` (idempotent if already recorded).
    pub fn record_mce_poison(&mut self, pfn: u64) -> Result<(), MaliciousHwError> {
        let mut i = 0;
        while i < self.count {
            if self.pfns[i] == pfn {
                return Ok(());
            }
            i += 1;
        }
        if self.count >= N {
            return Err(MaliciousHwError::PoisonTableFull);
        }
        self.pfns[self.count] = pfn;
        self.count += 1;
        Ok(())
    }

    /// Returns `true` iff `pfn` is permanently quarantined.
    #[must_use]
    pub fn is_poisoned(&self, pfn: u64) -> bool {
        let mut i = 0;
        while i < self.count {
            if self.pfns[i] == pfn {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Returns `true` iff any page in `range` (`[start, end)`) is poisoned.
    #[must_use]
    pub fn range_contains_poison(&self, range: PhysRange) -> bool {
        let ps = PAGE_SIZE as u64;
        let first_pfn = range.start / ps;
        let last_pfn_excl = range.end / ps;
        let mut i = 0;
        while i < self.count {
            let pfn = self.pfns[i];
            if pfn >= first_pfn && pfn < last_pfn_excl {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::quarantine::ProtectedKind;

    #[test]
    fn mmio_poll_rejects_bus_fault_and_timeout() {
        assert_eq!(
            poll_mmio_u32_bounded(0, || 1, |_| true),
            Err(MaliciousHwError::ZeroPollBudget)
        );
        assert_eq!(
            poll_mmio_u32_bounded(16, || MMIO_BUS_FAULT_32, |_| true),
            Err(MaliciousHwError::BusFault)
        );
        assert_eq!(
            poll_mmio_u64_bounded(16, || MMIO_BUS_FAULT_64, |_| true),
            Err(MaliciousHwError::BusFault)
        );
        let mut reads = 0u32;
        assert_eq!(
            poll_mmio_u32_bounded(
                5,
                || {
                    reads += 1;
                    0
                },
                |v| v == 1
            ),
            Err(MaliciousHwError::PollTimeout)
        );
        assert_eq!(reads, 5);

        let mut step = 0u32;
        let ok = poll_mmio_u32_bounded(
            10,
            || {
                step += 1;
                if step == 3 { 0x10 } else { 0 }
            },
            |v| (v & 0x10) != 0,
        );
        assert_eq!(ok, Ok((0x10, 3)));
    }

    #[test]
    fn copy_once_descriptor_prevents_double_fetch_toctou() {
        let mut shared = [1u8, 2, 3, 4];
        let snap = CopyOnceDescriptor::<4>::capture_and_validate(&shared, |b| {
            // Simulate malicious device mutating backing memory during validation.
            b[0] == 1 && b[3] == 4
        })
        .unwrap();
        shared[0] = 0xFF;
        shared[3] = 0xEE;
        assert_eq!(snap.as_bytes(), &[1, 2, 3, 4]);
        assert_eq!(
            CopyOnceDescriptor::<4>::capture_and_validate(&[1, 2, 3], |_| true),
            Err(MaliciousHwError::DescriptorLengthMismatch)
        );
        assert_eq!(
            CopyOnceDescriptor::<4>::capture_and_validate(&shared, |b| b[0] == 1),
            Err(MaliciousHwError::DescriptorRejected)
        );
    }

    #[test]
    fn dma_window_ecam_bar_and_poison_fail_closed() {
        let window = PhysRange::from_start_len(0x1000_0000, 0x0100_0000).unwrap();
        let mut protected = ProtectedRegions::new();
        protected
            .add(
                PhysRange::from_start_len(0x1010_0000, 0x2000).unwrap(),
                ProtectedKind::KernelTcb,
            )
            .unwrap();
        let mut poison = PoisonPageQuarantine::<2>::new();
        poison
            .record_mce_poison(0x1020_0000 / (PAGE_SIZE as u64))
            .unwrap();
        // Idempotent duplicate does not consume extra slot.
        poison
            .record_mce_poison(0x1020_0000 / (PAGE_SIZE as u64))
            .unwrap();
        poison
            .record_mce_poison(0x1020_1000 / (PAGE_SIZE as u64))
            .unwrap();
        assert_eq!(
            poison.record_mce_poison(0x1020_2000 / (PAGE_SIZE as u64)),
            Err(MaliciousHwError::PoisonTableFull)
        );

        assert_eq!(
            validate_dma_window(
                PASSTHROUGH_DOMAIN_ID,
                window,
                0x1000_0000,
                0x1000_0000,
                0x1000,
                &protected,
                &poison,
            ),
            Err(MaliciousHwError::ForbiddenDomainId)
        );
        assert_eq!(
            validate_dma_window(
                7,
                window,
                0x1000_0000,
                0x1010_0000,
                0x1000,
                &protected,
                &poison,
            ),
            Err(MaliciousHwError::ProtectedOverlap)
        );
        assert_eq!(
            validate_dma_window(
                7,
                window,
                0x1000_0000,
                0x1020_0000,
                0x1000,
                &protected,
                &poison,
            ),
            Err(MaliciousHwError::PoisonedMemory)
        );
        assert_eq!(
            validate_dma_window(
                7,
                window,
                0x2000_0000,
                0x1000_0000,
                0x1000,
                &protected,
                &poison,
            ),
            Err(MaliciousHwError::OutOfWindow)
        );
        assert!(
            validate_dma_window(
                7,
                window,
                0x1000_0000,
                0x1000_0000,
                0x2000,
                &protected,
                &poison,
            )
            .is_ok()
        );

        assert_eq!(
            validate_pcie_ecam_access(0xE000_0000, 0, 32, 0, 0, 4),
            Err(MaliciousHwError::InvalidEcamAccess)
        );
        assert_eq!(
            validate_pcie_ecam_access(0xE000_0000, 0, 1, 0, 0xFFF, 4),
            Err(MaliciousHwError::InvalidEcamAccess)
        );
        assert_eq!(
            validate_pcie_ecam_access(0xE000_0000, 0, 1, 0, 2, 4),
            Err(MaliciousHwError::InvalidEcamAccess)
        );
        assert_eq!(
            validate_pcie_ecam_access(0xE000_0000, 1, 2, 3, 0x10, 4),
            Ok(0xE011_3010)
        );

        assert_eq!(
            validate_pcie_bar_range(MMIO_BUS_FAULT_64, 0x1000, window),
            Err(MaliciousHwError::InvalidRange)
        );
        assert_eq!(
            validate_pcie_bar_range(0x1000_1000, 0x4000, window),
            Err(MaliciousHwError::InvalidRange)
        );
        assert_eq!(
            validate_pcie_bar_range(0x1000_0000, 0x4000, window),
            Ok(PhysRange::from_start_len(0x1000_0000, 0x4000).unwrap())
        );
    }

    #[test]
    fn irq_storm_guard_trips_and_stays_muted_until_reset() {
        let guard = AtomicIrqStormGuard::new(100, 2);
        assert_eq!(guard.record_irq(10), IrqStormDecision::Allow);
        assert_eq!(guard.record_irq(20), IrqStormDecision::Allow);
        assert_eq!(guard.record_irq(30), IrqStormDecision::TripMute);
        assert!(guard.is_muted());
        assert_eq!(guard.record_irq(500), IrqStormDecision::Muted);
        guard.reset_after_device_quiesce();
        assert!(!guard.is_muted());
        assert_eq!(guard.record_irq(500), IrqStormDecision::Allow);
        // Slightly older concurrent tick must NOT reset the window (anti-bypass).
        assert_eq!(guard.record_irq(495), IrqStormDecision::Allow);
        assert_eq!(guard.record_irq(490), IrqStormDecision::TripMute);
    }
}
