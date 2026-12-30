//! Pure-safe kernel-independent swap subsystem state machine (`DAB-3517`).
//!
//! Keeps swap-area management (`swapon`/`swapoff`), ZFS dataset pin matching,
//! slot allocation, sensitivity gating, and `/proc/swaps` formatting outside
//! `crates/kernel/src/` so the kernel module stays a thin facade.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::PAGE_SIZE;
use crate::mglru::{MglruReclaimer, ReclaimConfig, ReclaimPolicy};
use crate::pool::{Compressor, ZswapPool};
use crate::shrinker::{ShrinkerConfig, ZswapShrinker};
use crate::uapi::{AnonSwapMeta, anon_page_swappable};
use crate::watermark::{
    MemoryTelemetry, ReclaimDirective, WatermarkConfig, WatermarkCoordinator, used_permille,
};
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
    /// Next monotonic unused allocation cursor (`0..=total_pages`).
    pub next_offset: u64,
    /// Set of currently occupied logical offsets (prevents wrap aliasing).
    in_use: BTreeSet<u64>,
    /// Reusable offsets freed before `next_offset`.
    free_list: Vec<u64>,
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
    /// Attempted to release an offset that is not currently allocated.
    InvalidOffset,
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

/// Classifies a swap device/file path into its backing kind and optional ZFS dataset name,
/// collapsing repeated slashes (e.g. `/dev/zvol//tank/swap` -> `tank/swap`).
#[must_use]
pub fn classify_swap_path(path: &str) -> (BackingDeviceKind, Option<String>) {
    let mut normalized = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                normalized.push('/');
            }
            prev_slash = true;
        } else {
            normalized.push(ch);
            prev_slash = false;
        }
    }
    if normalized.starts_with("/dev/zram") {
        (BackingDeviceKind::Zram, None)
    } else if let Some(ds) = normalized.strip_prefix("/dev/zvol/") {
        let trimmed = ds.trim_end_matches('/');
        if trimmed.is_empty() {
            (BackingDeviceKind::RawBlock, None)
        } else {
            (BackingDeviceKind::RawBlock, Some(String::from(trimmed)))
        }
    } else if normalized.starts_with("/dev/nvme") {
        (BackingDeviceKind::Nvme, None)
    } else {
        (BackingDeviceKind::RawBlock, None)
    }
}

/// Result of one cooperative reclaim evaluation and optional shrink pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReclaimPlan {
    /// Cooperative ARC/`zswap`/writeback directive emitted by [`WatermarkCoordinator`].
    pub directive: ReclaimDirective,
    /// Logical pool keys selected by [`ZswapShrinker`] for direct bypass writeback.
    pub writeback_keys: Vec<u64>,
    /// Number of entries aged by [`MglruReclaimer`] during this pass.
    pub aged_entries: usize,
}

/// Pure-safe cooperative reclaim pipeline unifying [`WatermarkCoordinator`],
/// [`MglruReclaimer`], and [`ZswapShrinker`] (`DAB-3517` Batch 2).
#[derive(Debug, Clone)]
pub struct SwapReclaimPipeline {
    /// Cooperative ARC / `zswap` watermark coordinator.
    pub watermark: WatermarkCoordinator,
    /// Multi-generational LRU tracker over compressed swap entries.
    pub mglru: MglruReclaimer,
    /// Hysteresis-gated proactive writeback shrinker.
    pub shrinker: ZswapShrinker,
}

impl SwapReclaimPipeline {
    /// Constructs a pipeline using validated default configs for `pool_capacity_bytes`.
    pub fn with_pool_capacity(pool_capacity_bytes: u64) -> Result<Self, crate::ZswapError> {
        let shrink_cfg = ShrinkerConfig {
            pool_capacity_bytes,
            ..ShrinkerConfig::default()
        };
        Ok(Self {
            watermark: WatermarkCoordinator::new(WatermarkConfig::default())?,
            mglru: MglruReclaimer::new(ReclaimConfig::default())?,
            shrinker: ZswapShrinker::new(shrink_cfg)?,
        })
    }

    /// Cheap lock-free check indicating whether free RAM crossed the elevated watermark.
    #[must_use]
    pub const fn should_reclaim(&self, total_pages: usize, free_pages: usize) -> bool {
        if total_pages == 0 {
            return false;
        }
        used_permille(total_pages as u64, free_pages as u64)
            >= self.watermark.config().elevated_water_permille
    }

    /// Evaluates `telemetry` and, when pressured, runs a bounded `ZswapShrinker` +
    /// `MglruReclaimer` pass returning the logical keys due for bypass writeback.
    pub fn evaluate_and_plan(
        &mut self,
        telemetry: MemoryTelemetry,
        now_ms: u64,
    ) -> Result<ReclaimPlan, crate::ZswapError> {
        let directive = self.watermark.evaluate(telemetry);
        let emergency = matches!(directive.level, crate::watermark::PressureLevel::Critical);
        if directive.zswap_writeback_pages == 0 && !emergency {
            return Ok(ReclaimPlan {
                directive,
                writeback_keys: Vec::new(),
                aged_entries: 0,
            });
        }
        let report = self
            .shrinker
            .run_if_pressured(&mut self.mglru, now_ms, emergency)?;
        Ok(ReclaimPlan {
            directive,
            writeback_keys: report.evicted_offsets,
            aged_entries: report.aged_entries,
        })
    }

    /// Stores an anonymous page through the sensitivity guard into `pool`, tracks
    /// it in `mglru`, updates shrinker occupancy, and returns the encoded pool key.
    pub fn admit_anon_page<C: Compressor>(
        &mut self,
        areas: &mut SwapAreaTable,
        pool: &mut ZswapPool<C>,
        page: &[u8],
        meta: AnonSwapMeta,
        now_ms: u64,
    ) -> Result<(u8, u64), SwapAreaError> {
        anon_page_swappable(meta).map_err(|_| SwapAreaError::InvalidOffset)?;
        let (swap_type, offset) = areas.alloc_slot()?;
        let pool_key = ((swap_type as u64) << 46) | offset;
        if pool.store(pool_key, page).is_err() {
            let _ = areas.free_slot(swap_type, offset);
            return Err(SwapAreaError::NoSpace);
        }
        let compressed = pool
            .stats()
            .slab
            .allocated_bytes
            .min(crate::PAGE_SIZE)
            .max(1);
        let _ = self.mglru.insert(pool_key, offset, compressed, now_ms);
        self.shrinker.record_store_bytes(compressed as u64);
        Ok((swap_type, offset))
    }

    /// Removes a swapped slot from `mglru` and updates shrinker occupancy on free/swap-in.
    pub fn release_tracked_key(&mut self, pool_key: u64) {
        if let Some(ev) = self.mglru.remove(pool_key) {
            self.shrinker.record_free_bytes(ev.compressed_bytes as u64);
        }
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
            in_use: BTreeSet::new(),
            free_list: Vec::new(),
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
        let offset = if let Some(recycled) = entry.free_list.pop() {
            recycled
        } else if entry.next_offset < entry.total_pages {
            let off = entry.next_offset;
            entry.next_offset += 1;
            off
        } else {
            return Err(SwapAreaError::NoSpace);
        };
        if !entry.in_use.insert(offset) {
            return Err(SwapAreaError::InvalidOffset);
        }
        entry.used_pages += 1;
        Ok((entry.swap_type, offset))
    }

    /// Releases a previously allocated logical `offset` back to `swap_type`,
    /// rejecting unknown or double-freed offsets.
    pub fn free_slot(&mut self, swap_type: u8, offset: u64) -> Result<(), SwapAreaError> {
        let entry = self.get_mut(swap_type).ok_or(SwapAreaError::NotFound)?;
        if !entry.in_use.remove(&offset) {
            return Err(SwapAreaError::InvalidOffset);
        }
        entry.free_list.push(offset);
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
                BackingDeviceKind::Nvme | BackingDeviceKind::RawBlock | BackingDeviceKind::Zram => {
                    if entry.zfs_dataset.is_some() || entry.path.starts_with("/dev/") {
                        "partition"
                    } else {
                        "file"
                    }
                }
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
        assert_eq!(
            table.free_slot(slot_t, 99),
            Err(SwapAreaError::InvalidOffset)
        );
        table.free_slot(slot_t, off).expect("free slot");
        assert_eq!(
            table.free_slot(slot_t, off),
            Err(SwapAreaError::InvalidOffset)
        );

        let swaps = String::from_utf8(table.format_proc_swaps()).expect("utf8");
        assert!(swaps.starts_with("Filename\t"));
        assert!(swaps.contains("/dev/zvol/tank/swap"));

        let removed = table.swapoff("/dev/zvol/tank/swap").expect("swapoff");
        assert_eq!(removed.swap_type, 0);
        assert!(!table.is_zfs_dataset_pinned("tank/swap"));
    }

    #[test]
    fn alloc_slot_never_aliases_live_offsets_and_normalizes_paths() {
        assert_eq!(
            classify_swap_path("/dev//zram0"),
            (BackingDeviceKind::Zram, None)
        );
        assert_eq!(
            classify_swap_path("/dev/zvol//tank/swap/"),
            (BackingDeviceKind::RawBlock, Some(String::from("tank/swap")))
        );

        let mut table = SwapAreaTable::new();
        table
            .swapon(SwapAreaSpec {
                path: String::from("/swapfile"),
                kind: BackingDeviceKind::Nvme,
                total_pages: 3,
                priority: 1,
                zfs_dataset: None,
            })
            .unwrap();
        let (t0, o0) = table.alloc_slot().unwrap();
        let (_, o1) = table.alloc_slot().unwrap();
        let (_, o2) = table.alloc_slot().unwrap();
        assert_eq!((o0, o1, o2), (0, 1, 2));
        assert_eq!(table.alloc_slot(), Err(SwapAreaError::NoSpace));

        // Free only middle slot; next alloc MUST reuse slot 1 without touching 0 or 2.
        table.free_slot(t0, o1).unwrap();
        let (_, o_reused) = table.alloc_slot().unwrap();
        assert_eq!(o_reused, o1);
        assert_eq!(table.alloc_slot(), Err(SwapAreaError::NoSpace));
        table.free_slot(t0, o0).unwrap();
        table.free_slot(t0, o_reused).unwrap();
        table.free_slot(t0, o2).unwrap();
        assert!(table.swapoff("/swapfile").is_ok());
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

    #[test]
    fn reclaim_pipeline_admits_normal_refuses_secret_and_plans_writeback() {
        let mut areas = SwapAreaTable::new();
        areas
            .swapon(SwapAreaSpec {
                path: String::from("/dev/zvol/tank/swap"),
                kind: BackingDeviceKind::RawBlock,
                total_pages: 16,
                priority: 10,
                zfs_dataset: Some(String::from("tank/swap")),
            })
            .unwrap();
        let mut pool = ZswapPool::with_rle(crate::pool::ZswapConfig {
            max_pages: 64,
            max_bytes: 64 * PAGE_SIZE,
            reject_incompressible: false,
        });
        let mut pipe = SwapReclaimPipeline::with_pool_capacity(4 * PAGE_SIZE as u64).unwrap();
        assert!(!pipe.should_reclaim(1000, 500));
        assert!(pipe.should_reclaim(1000, 100));

        let secret = AnonSwapMeta {
            vma_name: Some(crate::MEMFD_SECRET_VMA_NAME),
            ..AnonSwapMeta::default()
        };
        let page = [0x42u8; PAGE_SIZE];
        assert!(
            pipe.admit_anon_page(&mut areas, &mut pool, &page, secret, 10)
                .is_err()
        );
        let (st, off) = pipe
            .admit_anon_page(&mut areas, &mut pool, &page, AnonSwapMeta::default(), 10)
            .expect("normal page admitted");
        let plan = pipe
            .evaluate_and_plan(
                MemoryTelemetry {
                    total_pages: 1000,
                    free_pages: 50,
                    arc_pages: 300,
                    arc_clean_pages: 200,
                    anon_cold_pages: 200,
                    zswap_pages: 1,
                    zswap_max_pages: 64,
                    swap_backing_free_pages: 512,
                },
                10_000,
            )
            .expect("plan ok");
        assert!(plan.directive.zswap_writeback_pages > 0 || plan.directive.arc_shrink_pages > 0);
        let key = ((st as u64) << 46) | off;
        pipe.release_tracked_key(key);
        pool.free(key).unwrap();
        areas.free_slot(st, off).unwrap();
        assert!(areas.swapoff("/dev/zvol/tank/swap").is_ok());
    }
}
