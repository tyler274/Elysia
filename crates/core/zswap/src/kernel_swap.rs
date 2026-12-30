//! Pure-safe kernel-independent swap subsystem state machine (`DAB-3517`).
//!
//! Keeps swap-area management (`swapon`/`swapoff`), ZFS dataset pin matching,
//! slot allocation, sensitivity gating, and `/proc/swaps` formatting outside
//! `crates/kernel/src/` so the kernel module stays a thin facade.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::PAGE_SIZE;
use crate::uapi::{AnonSwapMeta, anon_page_swappable};
use crate::zram::{BackingDeviceKind, ZramError, check_swap_backing_allowed};

/// Maximum number of concurrently active swap areas (fits in a 4-bit PTE type field).
pub const MAX_SWAP_AREAS: usize = 16;

/// Maximum swap page offset accepted by the tri-arch 46-bit swap-PTE layout.
pub const MAX_SWAP_OFFSET: u64 = (1u64 << 46) - 1;

/// Configuration supplied when activating a swap area via `swapon(2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapAreaSpec {
    /// Device or swapfile path (e.g. `/dev/zvol/tank/swap` or `/swapfile`).
    pub path: String,
    /// Underlying device classification used for anti-double-compression gating.
    pub kind: BackingDeviceKind,
    /// Total capacity in `PAGE_SIZE` (4 KiB) pages.
    pub total_pages: u64,
    /// Swap priority (`-1..=32767`).
    pub priority: i32,
    /// Backing ZFS pool/dataset name when hosted on `Elysia-ZFS`, if any.
    pub zfs_dataset: Option<String>,
}

/// Active swap area registered in [`SwapAreaTable`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapAreaEntry {
    /// Swap area index (`0..MAX_SWAP_AREAS`) encoded in swap PTEs.
    pub swap_type: u8,
    /// Device or swapfile path.
    pub path: String,
    /// Underlying device classification.
    pub kind: BackingDeviceKind,
    /// Total capacity in 4 KiB pages.
    pub total_pages: u64,
    /// Currently allocated swap slots in 4 KiB pages.
    pub used_pages: u64,
    /// Priority value emitted in `/proc/swaps`.
    pub priority: i32,
    /// Backing ZFS dataset pinned for the lifetime of this swap area.
    pub zfs_dataset: Option<String>,
    /// Next sequential allocation cursor (wrapped within `total_pages`).
    pub next_offset: u64,
}

impl SwapAreaEntry {
    /// Returns the number of free 4 KiB pages remaining in this swap area.
    #[must_use]
    pub const fn free_pages(&self) -> u64 {
        self.total_pages.saturating_sub(self.used_pages)
    }
}

/// Error returned by [`SwapAreaTable`] state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwapAreaError {
    /// Path is empty, contains NUL, or exceeds sanity limits.
    InvalidPath,
    /// Total capacity is zero or exceeds the 46-bit swap-PTE offset range.
    InvalidSize,
    /// Anti-double-compression guard rejected a `zram`-backed swap target.
    DoubleCompressionDisallowed,
    /// All [`MAX_SWAP_AREAS`] slots are already active.
    TableFull,
    /// Target path is already active.
    AlreadyActive,
    /// Requested path or swap type is not active.
    NotFound,
    /// Swap area still has in-use pages and cannot be disabled cleanly.
    Busy,
    /// Swap area has no free slots remaining.
    NoSpace,
    /// Priority outside Linux's accepted range.
    InvalidPriority,
}

impl From<ZramError> for SwapAreaError {
    fn from(err: ZramError) -> Self {
        match err {
            ZramError::DoubleCompressionDisallowed => Self::DoubleCompressionDisallowed,
            _ => Self::InvalidSize,
        }
    }
}

/// Classifies a swap device/file path into its backing kind and optional ZFS dataset name.
#[must_use]
pub fn classify_swap_path(path: &str) -> (BackingDeviceKind, Option<String>) {
    if path.starts_with("/dev/zram") {
        (BackingDeviceKind::Zram, None)
    } else if let Some(ds) = path.strip_prefix("/dev/zvol/") {
        (BackingDeviceKind::Nvme, Some(String::from(ds)))
    } else if path.starts_with("/dev/nvme") {
        (BackingDeviceKind::Nvme, None)
    } else if path.starts_with("/dev/vd") {
        (BackingDeviceKind::VirtioBlk, None)
    } else {
        (BackingDeviceKind::ZfsFile, None)
    }
}

/// Checks whether a ZFS target name (`target`) matches or is an ancestor/snapshot
/// of a pinned swap dataset (`pinned`), e.g.:
/// - `tank/swap` matches `tank/swap` and `tank/swap@snap1`
/// - `tank` matches `tank/swap` (pool destroy protection)
#[must_use]
pub fn zfs_name_conflicts_with_pinned(target: &str, pinned: &str) -> bool {
    if target.is_empty() || pinned.is_empty() {
        return false;
    }
    if target == pinned {
        return true;
    }
    // Snapshot of the pinned dataset (`<pinned>@<snap>`).
    if let Some(rest) = target.strip_prefix(pinned)
        && rest.starts_with('@')
    {
        return true;
    }
    // Ancestor pool or parent dataset (`<target>/<child>`).
    if let Some(rest) = pinned.strip_prefix(target)
        && rest.starts_with('/')
    {
        return true;
    }
    false
}

/// Fixed-capacity table tracking active swap areas and ZFS dataset pins.
#[derive(Debug, Clone, Default)]
pub struct SwapAreaTable {
    slots: [Option<SwapAreaEntry>; MAX_SWAP_AREAS],
}

impl SwapAreaTable {
    /// Creates an empty [`SwapAreaTable`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [const { None }; MAX_SWAP_AREAS],
        }
    }

    /// Validates and activates a new swap area, returning its assigned `swap_type`.
    pub fn swapon(&mut self, spec: SwapAreaSpec) -> Result<u8, SwapAreaError> {
        if spec.path.is_empty() || spec.path.len() > 4096 || spec.path.as_bytes().contains(&0) {
            return Err(SwapAreaError::InvalidPath);
        }
        if spec.total_pages == 0 || spec.total_pages > MAX_SWAP_OFFSET {
            return Err(SwapAreaError::InvalidSize);
        }
        if !(-1..=32767).contains(&spec.priority) {
            return Err(SwapAreaError::InvalidPriority);
        }
        check_swap_backing_allowed(spec.kind)?;

        for entry in self.slots.iter().flatten() {
            if entry.path == spec.path {
                return Err(SwapAreaError::AlreadyActive);
            }
        }
        let Some((idx, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, slot)| slot.is_none())
        else {
            return Err(SwapAreaError::TableFull);
        };
        let swap_type = idx as u8;
        *slot = Some(SwapAreaEntry {
            swap_type,
            path: spec.path,
            kind: spec.kind,
            total_pages: spec.total_pages,
            used_pages: 0,
            priority: spec.priority,
            zfs_dataset: spec.zfs_dataset,
            next_offset: 0,
        });
        Ok(swap_type)
    }

    /// Disables the swap area at `path` iff `used_pages == 0`.
    pub fn swapoff(&mut self, path: &str) -> Result<SwapAreaEntry, SwapAreaError> {
        let Some(idx) = self
            .slots
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|e| e.path == path))
        else {
            return Err(SwapAreaError::NotFound);
        };
        if self.slots[idx].as_ref().is_some_and(|e| e.used_pages > 0) {
            return Err(SwapAreaError::Busy);
        }
        self.slots[idx].take().ok_or(SwapAreaError::NotFound)
    }

    /// Looks up an active swap area by `swap_type`.
    #[must_use]
    pub fn get(&self, swap_type: u8) -> Option<&SwapAreaEntry> {
        self.slots.get(usize::from(swap_type))?.as_ref()
    }

    /// Looks up a mutable active swap area by `swap_type`.
    pub fn get_mut(&mut self, swap_type: u8) -> Option<&mut SwapAreaEntry> {
        self.slots.get_mut(usize::from(swap_type))?.as_mut()
    }

    /// Allocates one logical page offset from the highest-priority active area with free space.
    pub fn alloc_slot(&mut self) -> Result<(u8, u64), SwapAreaError> {
        let best_idx = self
            .slots
            .iter()
            .enumerate()
            .filter_map(|(idx, slot)| {
                let entry = slot.as_ref()?;
                (entry.free_pages() > 0).then_some((entry.priority, idx))
            })
            .max_by_key(|(prio, idx)| (*prio, core::cmp::Reverse(*idx)))
            .map(|(_, idx)| idx)
            .ok_or(SwapAreaError::NoSpace)?;
        let entry = self.slots[best_idx]
            .as_mut()
            .ok_or(SwapAreaError::NotFound)?;
        let offset = entry.next_offset;
        entry.next_offset = (entry.next_offset + 1) % entry.total_pages;
        entry.used_pages += 1;
        Ok((entry.swap_type, offset))
    }

    /// Releases one previously allocated logical slot back to `swap_type`.
    pub fn free_slot(&mut self, swap_type: u8) -> Result<(), SwapAreaError> {
        let entry = self.get_mut(swap_type).ok_or(SwapAreaError::NotFound)?;
        entry.used_pages = entry.used_pages.saturating_sub(1);
        Ok(())
    }

    /// Returns `true` iff any active swap area pins a ZFS dataset conflicting with `target`.
    #[must_use]
    pub fn is_zfs_dataset_pinned(&self, target: &str) -> bool {
        self.slots.iter().flatten().any(|entry| {
            entry
                .zfs_dataset
                .as_deref()
                .is_some_and(|ds| zfs_name_conflicts_with_pinned(target, ds))
        })
    }

    /// Returns the total count of active swap areas.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.slots.iter().flatten().count()
    }

    /// Evaluates whether an anonymous page may be swapped out under `meta`.
    #[inline]
    pub const fn page_swappable(meta: AnonSwapMeta) -> Result<(), ZramError> {
        anon_page_swappable(meta)
    }

    /// Renders Linux-compatible `/proc/swaps` output (`KiB` units).
    #[must_use]
    pub fn format_proc_swaps(&self) -> Vec<u8> {
        let mut out = String::from("Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n");
        let page_kib = (PAGE_SIZE / 1024) as u64;
        for entry in self.slots.iter().flatten() {
            let kind = match entry.kind {
                BackingDeviceKind::Nvme
                | BackingDeviceKind::VirtioBlk
                | BackingDeviceKind::Ahci
                | BackingDeviceKind::Zram => "partition",
                BackingDeviceKind::LoopFile | BackingDeviceKind::ZfsFile => "file",
            };
            let size_kib = entry.total_pages.saturating_mul(page_kib);
            let used_kib = entry.used_pages.saturating_mul(page_kib);
            let _ = writeln!(
                out,
                "{}\t\t\t\t{}\t\t{}\t\t{}\t\t{}",
                entry.path, kind, size_kib, used_kib, entry.priority
            );
        }
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::zram::PageSensitivity;

    #[test]
    fn swapon_rejects_zram_and_pins_zfs_dataset() {
        let mut table = SwapAreaTable::new();
        assert_eq!(
            table.swapon(SwapAreaSpec {
                path: String::from("/dev/zram0"),
                kind: BackingDeviceKind::Zram,
                total_pages: 64,
                priority: 100,
                zfs_dataset: None,
            }),
            Err(SwapAreaError::DoubleCompressionDisallowed)
        );

        let t = table
            .swapon(SwapAreaSpec {
                path: String::from("/dev/zvol/tank/swap"),
                kind: BackingDeviceKind::Nvme,
                total_pages: 16,
                priority: 10,
                zfs_dataset: Some(String::from("tank/swap")),
            })
            .expect("swapon tank/swap");
        assert_eq!(t, 0);
        assert!(table.is_zfs_dataset_pinned("tank/swap"));
        assert!(table.is_zfs_dataset_pinned("tank/swap@snap1"));
        assert!(table.is_zfs_dataset_pinned("tank"));
        assert!(!table.is_zfs_dataset_pinned("tank/data"));
        assert!(!table.is_zfs_dataset_pinned("tank/swap2"));

        let (slot_t, off) = table.alloc_slot().expect("alloc slot");
        assert_eq!((slot_t, off), (0, 0));
        assert_eq!(
            table.swapoff("/dev/zvol/tank/swap"),
            Err(SwapAreaError::Busy)
        );
        table.free_slot(slot_t).expect("free slot");

        let swaps = String::from_utf8(table.format_proc_swaps()).expect("utf8");
        assert!(swaps.starts_with("Filename\t"));
        assert!(swaps.contains("/dev/zvol/tank/swap"));

        let removed = table.swapoff("/dev/zvol/tank/swap").expect("swapoff");
        assert_eq!(removed.swap_type, 0);
        assert!(!table.is_zfs_dataset_pinned("tank/swap"));
    }

    #[test]
    fn sensitivity_guard_refuses_protected_pages() {
        let base = AnonSwapMeta {
            sensitivity: None,
            vma_name: None,
            mlocked: false,
            is_hard_rt: false,
            is_dma_pinned: false,
            is_vtl1_private: false,
        };
        assert!(SwapAreaTable::page_swappable(base).is_ok());
        assert_eq!(
            SwapAreaTable::page_swappable(AnonSwapMeta {
                vma_name: Some(crate::MEMFD_SECRET_VMA_NAME),
                ..base
            }),
            Err(ZramError::NonSwappable)
        );
        assert_eq!(
            SwapAreaTable::page_swappable(AnonSwapMeta {
                is_vtl1_private: true,
                ..base
            }),
            Err(ZramError::NonSwappable)
        );
        assert_eq!(
            SwapAreaTable::page_swappable(AnonSwapMeta {
                is_dma_pinned: true,
                ..base
            }),
            Err(ZramError::NonSwappable)
        );
        assert_eq!(
            SwapAreaTable::page_swappable(AnonSwapMeta {
                is_hard_rt: true,
                ..base
            }),
            Err(ZramError::NonSwappable)
        );
        assert_eq!(
            SwapAreaTable::page_swappable(AnonSwapMeta {
                sensitivity: Some(PageSensitivity::MemfdSecret),
                ..base
            }),
            Err(ZramError::NonSwappable)
        );
    }
}
