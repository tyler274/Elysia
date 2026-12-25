//! Zen 5 `MOVDIRI` / `MOVDIR64B` BlueFlame doorbell contract.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU32, Ordering};

/// Required alignment and payload size for `MOVDIR64B` BlueFlame doorbells.
pub const BLUEFLAME_ALIGN_BYTES: u64 = 64;
/// Payload size for `MOVDIRI` 32-bit direct doorbell writes.
pub const DOORBELL_MOVDIRI_BYTES: u64 = 4;

/// Selected hardware doorbell transport mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DoorbellMode {
    /// Standard ordered MMIO 32-bit write fallback.
    MmioWrite32,
    /// Direct 32-bit store bypassing write-combine buffer coalescing (`MOVDIRI`).
    MovDiri32,
    /// Atomic 64-byte direct write to BlueFlame aperture (`MOVDIR64B`).
    MovDir64b,
}

/// CPU/BAR capability bits controlling Zen 5 doorbell selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Zen5DoorbellCaps {
    /// CPUID reports `MOVDIRI` support.
    pub has_movdiri: bool,
    /// CPUID reports `MOVDIR64B` support.
    pub has_movdir64b: bool,
    /// BlueFlame UAR BAR is mapped `WriteCombining`.
    pub bar_wc_mapped: bool,
}

/// Selects the strongest safe doorbell mode supported by hardware and mapping.
#[must_use]
pub const fn select_doorbell_mode(caps: Zen5DoorbellCaps) -> DoorbellMode {
    if caps.bar_wc_mapped && caps.has_movdir64b {
        DoorbellMode::MovDir64b
    } else if caps.has_movdiri {
        DoorbellMode::MovDiri32
    } else {
        DoorbellMode::MmioWrite32
    }
}

/// Validated BlueFlame doorbell target descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoorbellTarget {
    /// Selected doorbell mode.
    pub mode: DoorbellMode,
    /// UAR aperture base address.
    pub uar_base: u64,
    /// Byte offset inside the UAR aperture.
    pub offset: u64,
    /// Total UAR aperture size in bytes.
    pub uar_size: u64,
}

impl DoorbellTarget {
    /// Validates alignment, bounds, overflow safety, and mode capability gating.
    pub const fn validate(
        caps: Zen5DoorbellCaps,
        requested: DoorbellMode,
        uar_base: u64,
        offset: u64,
        uar_size: u64,
    ) -> Option<Self> {
        let allowed = match requested {
            DoorbellMode::MovDir64b => caps.bar_wc_mapped && caps.has_movdir64b,
            DoorbellMode::MovDiri32 => caps.has_movdiri,
            DoorbellMode::MmioWrite32 => true,
        };
        if !allowed || uar_base == 0 || uar_size == 0 {
            return None;
        }
        let (align, width) = match requested {
            DoorbellMode::MovDir64b => (BLUEFLAME_ALIGN_BYTES, BLUEFLAME_ALIGN_BYTES),
            DoorbellMode::MovDiri32 | DoorbellMode::MmioWrite32 => {
                (DOORBELL_MOVDIRI_BYTES, DOORBELL_MOVDIRI_BYTES)
            }
        };
        if (uar_base & (align - 1)) != 0 || (offset & (align - 1)) != 0 {
            return None;
        }
        let Some(end) = offset.checked_add(width) else {
            return None;
        };
        if end > uar_size || uar_base.checked_add(uar_size).is_none() {
            return None;
        }
        Some(Self {
            mode: requested,
            uar_base,
            offset,
            uar_size,
        })
    }
}

/// Lock-free strictly monotonic doorbell producer-index latch.
pub struct AtomicDoorbellPi {
    pi: AtomicU32,
}

impl Default for AtomicDoorbellPi {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicDoorbellPi {
    /// Initializes producer index to `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pi: AtomicU32::new(0),
        }
    }

    /// Loads the current published producer index (`Acquire`).
    #[must_use]
    pub fn load(&self) -> u32 {
        self.pi.load(Ordering::Acquire)
    }

    /// Advances producer index monotonically via `fetch_max` (`AcqRel`).
    pub fn publish(&self, new_pi: u32) -> u32 {
        self.pi.fetch_max(new_pi, Ordering::AcqRel)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn zen5_doorbell_selection_and_bounds() {
        let full = Zen5DoorbellCaps {
            has_movdiri: true,
            has_movdir64b: true,
            bar_wc_mapped: true,
        };
        assert_eq!(select_doorbell_mode(full), DoorbellMode::MovDir64b);
        let no_wc = Zen5DoorbellCaps {
            bar_wc_mapped: false,
            ..full
        };
        assert_eq!(select_doorbell_mode(no_wc), DoorbellMode::MovDiri32);
        assert!(
            DoorbellTarget::validate(no_wc, DoorbellMode::MovDir64b, 0x1000, 0, 4096).is_none()
        );
        assert!(
            DoorbellTarget::validate(full, DoorbellMode::MovDir64b, 0x1000, 32, 4096).is_none()
        );
        assert!(
            DoorbellTarget::validate(full, DoorbellMode::MovDir64b, 0x1000, 4064, 4096).is_none()
        );
        assert!(
            DoorbellTarget::validate(full, DoorbellMode::MovDir64b, 0x1000, 64, 4096).is_some()
        );
    }
}
