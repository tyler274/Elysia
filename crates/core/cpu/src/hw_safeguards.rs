//! Pure-safe CPU/firmware hardware safeguards (`DAB-1356`, `DAB-1213`):
//! PCIe ECAM address bounds, ACPI/FDT header validation, and single-word
//! lock-free IRQ storm rate limiting with signed half-range tick comparison.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Maximum ECAM configuration space size (256 MiB for 256 buses).
pub const ECAM_MAX_BYTES: u64 = 256 * 1024 * 1024;

/// Minimum standard ACPI SDT header length in bytes.
pub const ACPI_MIN_HEADER_LEN: usize = 36;

/// Canonical Flattened Device Tree (FDT) big-endian magic (`0xD00D_FEED`).
pub const FDT_MAGIC: u32 = 0xD00D_FEED;

/// Minimum FDT v17 header length in bytes.
pub const FDT_MIN_HEADER_LEN: u32 = 40;

/// Maximum accepted FDT `totalsize` (64 MiB).
pub const FDT_MAX_TOTALSIZE: u32 = 64 * 1024 * 1024;

/// Maximum IRQ arrivals accepted in one storm-guard tick window.
pub const MAX_IRQ_BURST: u32 = 1024;

/// Computes a validated PCIe ECAM register address, rejecting poisoned bases,
/// invalid `dev`/`fun`/`width`, misaligned offsets, and `u64` overflow.
#[must_use]
pub const fn check_ecam_offset(
    base: u64,
    bus: u8,
    dev: u8,
    fun: u8,
    reg: u16,
    width: u16,
) -> Option<u64> {
    if base == 0 || base == 0xFFFF_FFFF || base == 0xFFFF_FFFF_FFFF_FFFF {
        return None;
    }
    if dev >= 32 || fun >= 8 {
        return None;
    }
    if !matches!(width, 1 | 2 | 4) || (reg & (width - 1)) != 0 {
        return None;
    }
    let reg_end = match reg.checked_add(width) {
        Some(v) if v <= 4096 => v,
        _ => return None,
    };
    let _ = reg_end;
    let rel = ((bus as u64) << 20) | ((dev as u64) << 15) | ((fun as u64) << 12) | (reg as u64);
    if rel >= ECAM_MAX_BYTES {
        return None;
    }
    base.checked_add(rel)
}

/// Validates an ACPI SDT header signature, length, and enclosing buffer size.
#[must_use]
pub const fn check_acpi_table_header(signature: u32, length: u32, buf_len: usize) -> bool {
    if signature == 0 || signature == 0xFFFF_FFFF {
        return false;
    }
    let len = length as usize;
    len >= ACPI_MIN_HEADER_LEN && len <= buf_len
}

/// Validates FDT header magic, total size, and disjoint struct/strings bounds.
#[must_use]
pub const fn check_fdt_header(
    magic: u32,
    totalsize: u32,
    off_struct: u32,
    size_struct: u32,
    off_strings: u32,
    size_strings: u32,
    buf_len: usize,
) -> bool {
    if magic != FDT_MAGIC
        || totalsize < FDT_MIN_HEADER_LEN
        || totalsize > FDT_MAX_TOTALSIZE
        || (totalsize as usize) > buf_len
    {
        return false;
    }
    if off_struct < FDT_MIN_HEADER_LEN || off_strings < FDT_MIN_HEADER_LEN {
        return false;
    }
    let Some(s_end) = off_struct.checked_add(size_struct) else {
        return false;
    };
    let Some(str_end) = off_strings.checked_add(size_strings) else {
        return false;
    };
    if s_end > totalsize || str_end > totalsize {
        return false;
    }
    // Struct and strings blocks must not overlap.
    s_end <= off_strings || str_end <= off_struct
}

/// Single-word lock-free IRQ storm guard (`window_tick: u32 << 32 | count: u32`).
///
/// Uses signed half-range tick comparison `(now.wrapping_sub(win) as i32) > 0`
/// so concurrent out-of-order older timestamps cannot reset the storm window
/// (`CWE-362`).
pub struct AtomicIrqStormWindow {
    word: AtomicU64,
    burst_limit: u32,
}

impl AtomicIrqStormWindow {
    /// Creates a new storm guard allowing up to `burst_limit` IRQs per window
    /// (clamped to `1..=MAX_IRQ_BURST`).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new(burst_limit: u32) -> Self {
        let clamped = if burst_limit == 0 {
            1
        } else if burst_limit > MAX_IRQ_BURST {
            MAX_IRQ_BURST
        } else {
            burst_limit
        };
        Self {
            word: AtomicU64::new(0),
            burst_limit: clamped,
        }
    }

    /// Creates a new storm guard under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new(burst_limit: u32) -> Self {
        let clamped = if burst_limit == 0 {
            1
        } else if burst_limit > MAX_IRQ_BURST {
            MAX_IRQ_BURST
        } else {
            burst_limit
        };
        Self {
            word: AtomicU64::new(0),
            burst_limit: clamped,
        }
    }

    /// Records one IRQ at `now_tick`; returns `true` if allowed, `false` if throttled.
    pub fn allow_irq(&self, now_tick: u32) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let win_tick = (cur >> 32) as u32;
            let count = cur as u32;
            let delta = now_tick.wrapping_sub(win_tick) as i32;
            let (next_win, next_count, allowed) = if delta > 0 {
                (now_tick, 1u32, true)
            } else if count < self.burst_limit {
                (win_tick, count.saturating_add(1), true)
            } else {
                return false;
            };
            let next = ((next_win as u64) << 32) | (next_count as u64);
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return allowed,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ecam_acpi_fdt_and_irq_storm_guards() {
        assert_eq!(
            check_ecam_offset(0xE000_0000, 1, 2, 3, 0x10, 4),
            Some(0xE000_0000 + (1 << 20) + (2 << 15) + (3 << 12) + 0x10)
        );
        assert_eq!(check_ecam_offset(0, 0, 0, 0, 0, 4), None);
        assert_eq!(check_ecam_offset(0xFFFF_FFFF, 0, 0, 0, 0, 4), None);
        assert_eq!(check_ecam_offset(0xE000_0000, 0, 32, 0, 0, 4), None);
        assert_eq!(check_ecam_offset(0xE000_0000, 0, 0, 0, 2, 4), None);
        assert_eq!(check_ecam_offset(0xE000_0000, 0, 0, 0, 4094, 4), None);

        assert!(check_acpi_table_header(0x5444_5352, 64, 128));
        assert!(!check_acpi_table_header(0xFFFF_FFFF, 64, 128));
        assert!(!check_acpi_table_header(0x5444_5352, 20, 128));
        assert!(!check_acpi_table_header(0x5444_5352, 256, 128));

        assert!(check_fdt_header(FDT_MAGIC, 256, 40, 100, 140, 60, 256));
        assert!(!check_fdt_header(0x1234, 256, 40, 100, 140, 60, 256));
        assert!(!check_fdt_header(FDT_MAGIC, 256, 40, 120, 140, 60, 256)); // overlap

        let guard = AtomicIrqStormWindow::new(2);
        assert!(guard.allow_irq(10));
        assert!(guard.allow_irq(10));
        assert!(!guard.allow_irq(10));
        // Older out-of-order tick must NOT reset window 10!
        assert!(!guard.allow_irq(9));
        // Newer tick advances window cleanly.
        assert!(guard.allow_irq(11));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_irq_storm_burst_and_older_tick_safety() {
        loom::model(|| {
            let guard = Arc::new(AtomicIrqStormWindow::new(1));
            assert!(guard.allow_irq(10));
            let g1 = Arc::clone(&guard);
            let g2 = Arc::clone(&guard);
            let t_old = thread::spawn(move || g1.allow_irq(9));
            let t_same = thread::spawn(move || g2.allow_irq(10));
            assert!(!t_old.join().unwrap());
            assert!(!t_same.join().unwrap());
        });
    }

    #[test]
    fn loom_irq_storm_single_winner_per_window() {
        loom::model(|| {
            let guard = Arc::new(AtomicIrqStormWindow::new(1));
            let g1 = Arc::clone(&guard);
            let g2 = Arc::clone(&guard);
            let t1 = thread::spawn(move || g1.allow_irq(5));
            let t2 = thread::spawn(move || g2.allow_irq(5));
            assert_eq!(
                usize::from(t1.join().unwrap()) + usize::from(t2.join().unwrap()),
                1
            );
        });
    }
}
