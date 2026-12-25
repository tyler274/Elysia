//! Pure-safe `#![no_std]` RDMA On-Demand Paging (ODP) control plane:
//! explicit and implicit ODP memory regions, lock-free `mmu_notifier`
//! invalidation sequencing, bounded page-fault batching, and interval
//! invalidation trimming (`DAB-180`).

extern crate alloc;

use crate::RdmaError;
use crate::access::Access;
use alloc::sync::Arc;
use alloc::vec::Vec;

#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

/// Base ODP page granularity in bytes (4 KiB).
pub const ODP_PAGE_SIZE: u64 = 4096;
/// Shift matching [`ODP_PAGE_SIZE`].
pub const ODP_PAGE_SHIFT: u32 = 12;
/// Maximum pages materialized in a single ODP page-fault batch.
pub const ODP_MAX_FAULT_PAGES: u64 = 512;
/// Maximum resident half-open intervals tracked per [`OdpMr`].
pub const ODP_MAX_RANGES: usize = 64;

const SEQ_SHIFT: u32 = 16;
const ACTIVE_MASK: u64 = (1u64 << SEQ_SHIFT) - 1;

/// Packs `(invalidation_seq, active_invalidations)` into one atomic word.
pub const fn pack_odp_seq(seq: u64, active: u64) -> u64 {
    (seq << SEQ_SHIFT) | (active & ACTIVE_MASK)
}

/// Unpacks `(invalidation_seq, active_invalidations)` from a packed atomic word.
pub const fn unpack_odp_seq(word: u64) -> (u64, u64) {
    (word >> SEQ_SHIFT, word & ACTIVE_MASK)
}

/// Lock-free `mmu_notifier` invalidation sequence coordinating concurrent
/// page-fault resolution and range revocation.
#[derive(Debug)]
pub struct OdpInvalidationSeq {
    word: AtomicU64,
}

impl Default for OdpInvalidationSeq {
    fn default() -> Self {
        Self::new()
    }
}

impl OdpInvalidationSeq {
    /// Creates an idle invalidation sequence at epoch `0`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_odp_seq(0, 0)),
        }
    }

    /// Creates an idle invalidation sequence at epoch `0`.
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(pack_odp_seq(0, 0)),
        }
    }

    /// Begins a concurrent `mmu_notifier` invalidation, atomically bumping the
    /// sequence counter and incrementing the active invalidation count.
    pub fn begin_invalidation(&self) -> Result<u64, RdmaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (seq, active) = unpack_odp_seq(cur);
            if active >= ACTIVE_MASK {
                return Err(RdmaError::Busy);
            }
            let next_seq = seq.checked_add(1).ok_or(RdmaError::QuotaExceeded)?;
            let next = pack_odp_seq(next_seq, active + 1);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_seq),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Ends one in-flight `mmu_notifier` invalidation.
    pub fn end_invalidation(&self) -> Result<(), RdmaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (seq, active) = unpack_odp_seq(cur);
            let next_active = active.checked_sub(1).ok_or(RdmaError::InvalidTransition)?;
            let next = pack_odp_seq(seq, next_active);
            match self
                .word
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Captures the current sequence only if no invalidation is in progress.
    /// Returns `None` when a fault handler must back off and retry.
    pub fn read_begin(&self) -> Option<u64> {
        let (seq, active) = unpack_odp_seq(self.word.load(Ordering::Acquire));
        if active == 0 { Some(seq) } else { None }
    }

    /// Returns `true` if an invalidation ran or is still active since `observed_seq`.
    pub fn read_retry(&self, observed_seq: u64) -> bool {
        let (seq, active) = unpack_odp_seq(self.word.load(Ordering::Acquire));
        active != 0 || seq != observed_seq
    }
}

/// Addressing mode of an ODP memory region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OdpMode {
    /// Explicit page-aligned virtual address range `[start, start + len)`.
    Explicit {
        /// Page-aligned base virtual address.
        start: u64,
        /// Non-zero, page-aligned length in bytes.
        len: u64,
    },
    /// Implicit ODP spanning the entire user canonical address space (`len = 0` at register time).
    Implicit,
}

/// Incoming hardware or software ODP page-fault descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OdpFaultRequest {
    /// Faulting virtual address.
    pub addr: u64,
    /// Access length in bytes.
    pub len: u64,
    /// `true` if the DMA access writes into the faulting range.
    pub write: bool,
    /// Sequence captured from [`OdpInvalidationSeq::read_begin`] before walking page tables.
    pub observed_seq: u64,
}

/// Result of resolving an ODP page fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OdpFaultOutcome {
    /// First page index (`addr >> 12`) materialized.
    pub start_page: u64,
    /// Number of pages materialized in this fault batch.
    pub page_count: u64,
    /// Sequence verified to still be current upon commit.
    pub committed_seq: u64,
}

/// Pure-safe On-Demand Paging memory region tracking resident half-open page
/// intervals `[start_page, end_page)` fenced by [`OdpInvalidationSeq`].
#[derive(Debug)]
pub struct OdpMr {
    mr_id: u32,
    access: Access,
    mode: OdpMode,
    seq: Arc<OdpInvalidationSeq>,
    /// Disjoint half-open `[start_page, end_page)` intervals sorted ascending.
    resident: Vec<(u64, u64)>,
}

impl OdpMr {
    /// Registers an explicit or implicit ODP MR. Requires [`Access::ON_DEMAND`].
    pub fn new(
        mr_id: u32,
        access: Access,
        mode: OdpMode,
        seq: Arc<OdpInvalidationSeq>,
    ) -> Result<Self, RdmaError> {
        if !access.contains(Access::ON_DEMAND) {
            return Err(RdmaError::AccessDenied);
        }
        if let OdpMode::Explicit { start, len } = mode {
            if len == 0 || (start & (ODP_PAGE_SIZE - 1)) != 0 || (len & (ODP_PAGE_SIZE - 1)) != 0 {
                return Err(RdmaError::InvalidArgument);
            }
            if start.checked_add(len).is_none() {
                return Err(RdmaError::OutOfBounds);
            }
        }
        Ok(Self {
            mr_id,
            access,
            mode,
            seq,
            resident: Vec::new(),
        })
    }

    /// Memory region identifier.
    pub const fn mr_id(&self) -> u32 {
        self.mr_id
    }

    /// Converts a byte range `[addr, addr + len)` to a bounded half-open page interval.
    pub fn byte_range_to_pages(&self, addr: u64, len: u64) -> Result<(u64, u64), RdmaError> {
        if len == 0 {
            return Err(RdmaError::InvalidArgument);
        }
        let end = addr.checked_add(len).ok_or(RdmaError::OutOfBounds)?;
        if let OdpMode::Explicit { start, len: mr_len } = self.mode {
            let mr_end = start.checked_add(mr_len).ok_or(RdmaError::OutOfBounds)?;
            if addr < start || end > mr_end {
                return Err(RdmaError::OutOfBounds);
            }
        }
        let start_page = addr >> ODP_PAGE_SHIFT;
        let last_page = (end - 1) >> ODP_PAGE_SHIFT;
        let end_page = last_page.checked_add(1).ok_or(RdmaError::OutOfBounds)?;
        Ok((start_page, end_page))
    }

    /// Resolves one page-fault request and installs the interval only if no
    /// concurrent `mmu_notifier` invalidation raced since `req.observed_seq`.
    pub fn resolve_page_fault(
        &mut self,
        req: OdpFaultRequest,
    ) -> Result<OdpFaultOutcome, RdmaError> {
        if req.write && !self.access.contains(Access::LOCAL_WRITE) {
            return Err(RdmaError::AccessDenied);
        }
        let (start_page, end_page) = self.byte_range_to_pages(req.addr, req.len)?;
        let count = end_page - start_page;
        if count > ODP_MAX_FAULT_PAGES {
            return Err(RdmaError::QuotaExceeded);
        }
        if self.seq.read_retry(req.observed_seq) {
            return Err(RdmaError::Busy);
        }
        self.insert_interval(start_page, end_page)?;
        Ok(OdpFaultOutcome {
            start_page,
            page_count: count,
            committed_seq: req.observed_seq,
        })
    }

    /// Trims or removes every resident interval overlapping byte range `[addr, addr + len)`.
    ///
    /// Fails closed under interval-table pressure: if splitting an interval would
    /// exceed [`ODP_MAX_RANGES`], the entire split interval is evicted so invalidated
    /// pages are never left resident. Returns the number of pages evicted.
    pub fn invalidate_range(&mut self, addr: u64, len: u64) -> Result<u64, RdmaError> {
        if len == 0 {
            return Ok(0);
        }
        let end = addr.checked_add(len).ok_or(RdmaError::OutOfBounds)?;
        let inv_start = addr >> ODP_PAGE_SHIFT;
        let inv_end = ((end - 1) >> ODP_PAGE_SHIFT)
            .checked_add(1)
            .ok_or(RdmaError::OutOfBounds)?;

        let total = self.resident.len();
        let mut evicted = 0u64;
        let mut next = Vec::with_capacity(total);
        for (idx, &(a, b)) in self.resident.iter().enumerate() {
            let (left, right) = trim_interval(a, b, inv_start, inv_end);
            let old_len = b - a;
            let remaining_input = total - idx - 1;
            match (left, right) {
                (Some(l), Some(r)) => {
                    if next.len() + 2 + remaining_input <= ODP_MAX_RANGES {
                        let kept = (l.1 - l.0) + (r.1 - r.0);
                        evicted = evicted.saturating_add(old_len - kept);
                        next.push(l);
                        next.push(r);
                    } else {
                        // Fail closed: over-invalidate the entire split interval so no
                        // invalidated page can remain resident when the range table is full.
                        evicted = evicted.saturating_add(old_len);
                    }
                }
                (Some(seg), None) | (None, Some(seg)) => {
                    evicted = evicted.saturating_add(old_len - (seg.1 - seg.0));
                    next.push(seg);
                }
                (None, None) => {
                    evicted = evicted.saturating_add(old_len);
                }
            }
        }
        debug_assert!(next.len() <= ODP_MAX_RANGES);
        self.resident = next;
        Ok(evicted)
    }

    /// Total number of resident ODP pages currently installed.
    pub fn resident_page_count(&self) -> u64 {
        self.resident
            .iter()
            .fold(0u64, |acc, &(a, b)| acc.saturating_add(b - a))
    }

    fn insert_interval(&mut self, mut start: u64, mut end: u64) -> Result<(), RdmaError> {
        let mut merged = Vec::with_capacity(self.resident.len() + 1);
        let mut placed = false;
        for &(a, b) in &self.resident {
            if b < start {
                merged.push((a, b));
            } else if end < a {
                if !placed {
                    merged.push((start, end));
                    placed = true;
                }
                merged.push((a, b));
            } else {
                start = start.min(a);
                end = end.max(b);
            }
        }
        if !placed {
            merged.push((start, end));
        }
        if merged.len() > ODP_MAX_RANGES {
            return Err(RdmaError::TableFull);
        }
        self.resident = merged;
        Ok(())
    }
}

/// Half-open page interval `[start_page, end_page)`.
pub type PageInterval = (u64, u64);

/// Trims half-open interval `[a, b)` by removing overlap with `[inv_start, inv_end)`.
/// Returns up to two disjoint surviving sub-intervals.
pub const fn trim_interval(
    a: u64,
    b: u64,
    inv_start: u64,
    inv_end: u64,
) -> (Option<PageInterval>, Option<PageInterval>) {
    if inv_end <= a || inv_start >= b {
        return (Some((a, b)), None);
    }
    let left = if a < inv_start {
        Some((a, inv_start))
    } else {
        None
    };
    let right = if inv_end < b {
        Some((inv_end, b))
    } else {
        None
    };
    (left, right)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn odp_explicit_fault_merge_and_invalidation_trim() {
        let seq = Arc::new(OdpInvalidationSeq::new());
        let mut mr = OdpMr::new(
            1,
            Access::LOCAL_WRITE | Access::ON_DEMAND,
            OdpMode::Explicit {
                start: 0x10000,
                len: 0x10000,
            },
            Arc::clone(&seq),
        )
        .expect("explicit odp");

        let s0 = seq.read_begin().expect("idle");
        let o1 = mr
            .resolve_page_fault(OdpFaultRequest {
                addr: 0x11000,
                len: 0x4000,
                write: true,
                observed_seq: s0,
            })
            .expect("fault 1");
        assert_eq!(o1.page_count, 4);
        assert_eq!(mr.resident_page_count(), 4);

        // Concurrent invalidation forces retry.
        let _inv_seq = seq.begin_invalidation().expect("begin inv");
        assert!(seq.read_begin().is_none());
        assert_eq!(
            mr.resolve_page_fault(OdpFaultRequest {
                addr: 0x15000,
                len: 0x1000,
                write: false,
                observed_seq: s0,
            }),
            Err(RdmaError::Busy)
        );
        // Trim the middle 2 pages of [0x11000, 0x15000).
        let evicted = mr.invalidate_range(0x12000, 0x2000).expect("trim");
        assert_eq!(evicted, 2);
        assert_eq!(mr.resident_page_count(), 2);
        seq.end_invalidation().expect("end inv");

        // Old sequence still fails retry even after invalidation ends.
        assert!(seq.read_retry(s0));
        let s1 = seq.read_begin().expect("idle after inv");
        assert!(s1 > s0);
    }

    #[test]
    fn odp_implicit_and_access_checks() {
        let seq = Arc::new(OdpInvalidationSeq::new());
        // Missing ON_DEMAND flag must fail closed.
        assert_eq!(
            OdpMr::new(2, Access::LOCAL_WRITE, OdpMode::Implicit, Arc::clone(&seq))
                .expect_err("must fail"),
            RdmaError::AccessDenied
        );
        let mut ro_mr = OdpMr::new(3, Access::ON_DEMAND, OdpMode::Implicit, Arc::clone(&seq))
            .expect("implicit ro");
        let s = seq.read_begin().expect("idle");
        assert_eq!(
            ro_mr.resolve_page_fault(OdpFaultRequest {
                addr: 0x7000_0000,
                len: 4096,
                write: true,
                observed_seq: s,
            }),
            Err(RdmaError::AccessDenied)
        );
        assert_eq!(
            ro_mr.resolve_page_fault(OdpFaultRequest {
                addr: 0x7000_0000,
                len: (ODP_MAX_FAULT_PAGES + 1) * ODP_PAGE_SIZE,
                write: false,
                observed_seq: s,
            }),
            Err(RdmaError::QuotaExceeded)
        );
        let ok = ro_mr
            .resolve_page_fault(OdpFaultRequest {
                addr: 0x7000_0000,
                len: 4096,
                write: false,
                observed_seq: s,
            })
            .expect("ro fault");
        assert_eq!(ok.page_count, 1);
    }

    #[test]
    fn odp_invalidate_range_fails_closed_at_max_ranges() {
        let seq = Arc::new(OdpInvalidationSeq::new());
        let mut mr = OdpMr::new(4, Access::ON_DEMAND, OdpMode::Implicit, Arc::clone(&seq))
            .expect("implicit odp");
        let s = seq.read_begin().expect("idle");
        // Install ODP_MAX_RANGES (64) disjoint 3-page intervals separated by 1-page gaps.
        for i in 0..ODP_MAX_RANGES {
            let base = (i as u64) * 4 * ODP_PAGE_SIZE;
            mr.resolve_page_fault(OdpFaultRequest {
                addr: base,
                len: 3 * ODP_PAGE_SIZE,
                write: false,
                observed_seq: s,
            })
            .expect("install interval");
        }
        assert_eq!(mr.resident.len(), ODP_MAX_RANGES);
        assert_eq!(mr.resident_page_count(), (ODP_MAX_RANGES as u64) * 3);

        // Punch a hole in the middle page of interval 0. Splitting would need 65 entries,
        // so invalidate_range must over-invalidate the whole interval and never leave the
        // middle page resident.
        let evicted = mr
            .invalidate_range(ODP_PAGE_SIZE, ODP_PAGE_SIZE)
            .expect("fail-closed over-invalidation");
        assert_eq!(evicted, 3);
        assert_eq!(mr.resident.len(), ODP_MAX_RANGES - 1);
        assert_eq!(mr.resident_page_count(), ((ODP_MAX_RANGES - 1) as u64) * 3);
        assert!(mr.resident.iter().all(|&(a, _b)| a >= 3));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::atomic::AtomicBool;
    use loom::thread;

    #[test]
    fn loom_odp_invalidation_forces_fault_retry() {
        loom::model(|| {
            let seq = Arc::new(OdpInvalidationSeq::new());
            let page_dropped = Arc::new(AtomicBool::new(false));
            let s_inv = Arc::clone(&seq);
            let d_inv = Arc::clone(&page_dropped);
            let s_flt = Arc::clone(&seq);
            let d_flt = Arc::clone(&page_dropped);
            let t_inv = thread::spawn(move || {
                let _ = s_inv.begin_invalidation().expect("begin");
                d_inv.store(true, Ordering::Release);
                s_inv.end_invalidation().expect("end");
            });
            let t_flt = thread::spawn(move || {
                if let Some(obs) = s_flt.read_begin() {
                    let dropped = d_flt.load(Ordering::Acquire);
                    if obs == 0 && dropped {
                        // Fault started before invalidation and observed its effect: must retry.
                        assert!(s_flt.read_retry(obs));
                    } else if obs == 1 {
                        // Post-invalidation epoch must observe the invalidation's Release write.
                        assert!(dropped);
                    }
                }
            });
            t_inv.join().expect("inv join");
            t_flt.join().expect("flt join");
            assert!(seq.read_begin().is_some());
        });
    }
}

#[cfg(kani)]
mod odp_kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_odp_seq_pack_roundtrip() {
        let raw_seq: u64 = kani::any();
        let seq = raw_seq & ((1u64 << 48) - 1);
        let raw_active: u64 = kani::any();
        let active = raw_active & ACTIVE_MASK;
        let (us, ua) = unpack_odp_seq(pack_odp_seq(seq, active));
        assert_eq!(us, seq);
        assert_eq!(ua, active);
    }

    #[kani::proof]
    fn kani_trim_interval_never_grows_and_excludes_inv() {
        let a: u64 = kani::any();
        let b: u64 = kani::any();
        let inv_s: u64 = kani::any();
        let inv_e: u64 = kani::any();
        if a < b && inv_s < inv_e {
            let (left, right) = trim_interval(a, b, inv_s, inv_e);
            let kept = left.map_or(0, |(x, y)| y - x) + right.map_or(0, |(x, y)| y - x);
            assert!(kept <= b - a);
            if let Some((x, y)) = left {
                assert!(x >= a && y <= b && x < y);
                assert!(y <= inv_s || x >= inv_e);
            }
            if let Some((x, y)) = right {
                assert!(x >= a && y <= b && x < y);
                assert!(y <= inv_s || x >= inv_e);
            }
        }
    }
}
