//! Stateful model-to-implementation refinement tests for `zswap` against
//! `formal/verus/zswap_slab_invariants.rs` and `formal/verus/zswap_mglru_invariants.rs`.

use std::collections::BTreeMap;

use model_refinement::{RefinementPair, const_matches_u64, run_refinement_trace};
use zswap::mglru::{
    DEFAULT_NR_GENS, MAX_NR_GENS, MIN_NR_GENS, can_advance_max_seq, gen_ring_index,
    is_ttl_protected,
};
use zswap::pool::{ZswapConfig, ZswapPool};
use zswap::swap_slot::SwapEntryKind;
use zswap::zsmalloc::{Handle, ZsPool};
use zswap::{PAGE_SIZE, SwapOffset};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotKind {
    SameFilled,
    Compressed,
}

#[derive(Clone, Debug)]
struct ZswapPoolModel {
    max_pages: usize,
    max_bytes: usize,
    entries: BTreeMap<SwapOffset, SlotKind>,
    same_filled_count: usize,
    compressed_count: usize,
}

impl ZswapPoolModel {
    fn new(max_pages: usize, max_bytes: usize) -> Self {
        Self {
            max_pages,
            max_bytes,
            entries: BTreeMap::new(),
            same_filled_count: 0,
            compressed_count: 0,
        }
    }

    fn record_store(&mut self, offset: SwapOffset, kind: SlotKind) {
        if let Some(prev) = self.entries.insert(offset, kind) {
            match prev {
                SlotKind::SameFilled => self.same_filled_count -= 1,
                SlotKind::Compressed => self.compressed_count -= 1,
            }
        }
        match kind {
            SlotKind::SameFilled => self.same_filled_count += 1,
            SlotKind::Compressed => self.compressed_count += 1,
        }
    }

    fn record_free(&mut self, offset: SwapOffset) -> bool {
        let Some(prev) = self.entries.remove(&offset) else {
            return false;
        };
        match prev {
            SlotKind::SameFilled => self.same_filled_count -= 1,
            SlotKind::Compressed => self.compressed_count -= 1,
        }
        true
    }
}

enum PoolOp {
    StoreSame { offset: SwapOffset, fill: u8 },
    StoreCompressible { offset: SwapOffset, tag: u8 },
    Load { offset: SwapOffset },
    Free { offset: SwapOffset },
    Compact,
}

struct ZswapRefinementPair {
    model: ZswapPoolModel,
    imp: ZswapPool,
    last_model_ok: bool,
}

impl ZswapRefinementPair {
    fn new(max_pages: usize, max_bytes: usize) -> Self {
        let cfg = ZswapConfig {
            max_pages,
            max_bytes,
            reject_incompressible: false,
        };
        Self {
            model: ZswapPoolModel::new(max_pages, max_bytes),
            imp: ZswapPool::with_rle(cfg),
            last_model_ok: true,
        }
    }
}

impl RefinementPair<PoolOp> for ZswapRefinementPair {
    fn model_invariant(&self) -> bool {
        self.model.same_filled_count + self.model.compressed_count == self.model.entries.len()
    }

    fn impl_invariant(&self) -> bool {
        let stats = self.imp.stats();
        self.imp.check_invariants()
            && stats.slab.allocated_pages <= self.model.max_pages
            && stats.slab.allocated_bytes <= self.model.max_bytes
    }

    fn refines(&self) -> bool {
        let stats = self.imp.stats();
        if stats.same_filled_entries != self.model.same_filled_count {
            return false;
        }
        for (&offset, &kind) in &self.model.entries {
            let Some(entry) = self.imp.entry(offset) else {
                return false;
            };
            match (kind, entry.kind) {
                (SlotKind::SameFilled, SwapEntryKind::SameFilled { .. }) => {}
                (SlotKind::Compressed, SwapEntryKind::Compressed { .. }) => {}
                _ => return false,
            }
        }
        true
    }

    fn step_model(&mut self, op: &PoolOp) -> bool {
        let ok = match *op {
            PoolOp::StoreSame { offset, .. } => {
                self.model.record_store(offset, SlotKind::SameFilled);
                true
            }
            PoolOp::StoreCompressible { offset, .. } => {
                self.model.record_store(offset, SlotKind::Compressed);
                true
            }
            PoolOp::Load { offset } => self.model.entries.contains_key(&offset),
            PoolOp::Free { offset } => self.model.record_free(offset),
            PoolOp::Compact => true,
        };
        self.last_model_ok = ok;
        ok
    }

    fn step_impl(&mut self, op: &PoolOp) -> bool {
        match *op {
            PoolOp::StoreSame { offset, fill } => {
                let page = [fill; PAGE_SIZE];
                self.imp.store(offset, &page).is_ok()
            }
            PoolOp::StoreCompressible { offset, tag } => {
                let mut page = [0u8; PAGE_SIZE];
                for (i, b) in page.iter_mut().enumerate() {
                    *b = if i < 64 { tag } else { 0xA5 };
                }
                self.imp.store(offset, &page).is_ok()
            }
            PoolOp::Load { offset } => {
                let mut out = [0u8; PAGE_SIZE];
                self.imp.load(offset, &mut out).is_ok()
            }
            PoolOp::Free { offset } => self.imp.free(offset).is_ok(),
            PoolOp::Compact => {
                let _ = self.imp.compact();
                true
            }
        }
    }
}

#[test]
fn zswap_constant_parity_matches_verus_specs() {
    // Matches `formal/verus/zswap_mglru_invariants.rs`: `PAGE_SIZE_BYTES = 4096`.
    assert!(const_matches_u64(4096, PAGE_SIZE as u64));
    assert!(const_matches_u64(2, MIN_NR_GENS as u64));
    assert!(const_matches_u64(4, MAX_NR_GENS as u64));
    const {
        assert!(DEFAULT_NR_GENS >= MIN_NR_GENS && DEFAULT_NR_GENS <= MAX_NR_GENS);
    }
}

#[test]
fn zswap_pool_trace_refines_slab_protocol() {
    let mut pair = ZswapRefinementPair::new(16, 16 * PAGE_SIZE);
    let trace = [
        // Double-free on empty pool fails closed.
        PoolOp::Free { offset: 0 },
        // Same-filled entries never allocate backing slab pages.
        PoolOp::StoreSame {
            offset: 1,
            fill: 0x00,
        },
        PoolOp::StoreSame {
            offset: 2,
            fill: 0xFF,
        },
        // Compressed stores allocate backing storage.
        PoolOp::StoreCompressible { offset: 3, tag: 1 },
        PoolOp::StoreCompressible { offset: 4, tag: 2 },
        PoolOp::Load { offset: 1 },
        PoolOp::Load { offset: 3 },
        PoolOp::Load { offset: 99 },
        // Overwrite compressed with same-filled must reclaim slab entry.
        PoolOp::StoreSame {
            offset: 3,
            fill: 0x42,
        },
        PoolOp::Free { offset: 1 },
        // Repeated free fails closed.
        PoolOp::Free { offset: 1 },
        PoolOp::Compact,
        PoolOp::Free { offset: 2 },
        PoolOp::Free { offset: 3 },
        PoolOp::Free { offset: 4 },
    ];
    let stats = run_refinement_trace(&mut pair, &trace).expect("zswap trace refines");
    assert_eq!(stats.steps, trace.len());
    assert_eq!(stats.rejected, 3);
    assert_eq!(pair.imp.stats().slab.allocated_pages, 0);
    assert_eq!(pair.imp.stats().same_filled_entries, 0);
}

#[test]
fn zswap_same_filled_uses_zero_slab_pages() {
    let mut pool = ZswapPool::with_rle(ZswapConfig {
        max_pages: 0,
        max_bytes: 0,
        reject_incompressible: true,
    });
    let zero_page = [0u8; PAGE_SIZE];
    pool.store(7, &zero_page)
        .expect("same_filled requires zero slab quota");
    assert_eq!(pool.stats().slab.allocated_pages, 0);
    assert_eq!(pool.stats().same_filled_entries, 1);
    let mut out = [1u8; PAGE_SIZE];
    let n = pool.load(7, &mut out).expect("load same_filled");
    assert_eq!(n, PAGE_SIZE);
    assert_eq!(out, zero_page);
    assert!(pool.check_invariants());
}

#[test]
fn zsmalloc_stale_handle_and_quota_refinement() {
    let mut pool = ZsPool::new(2, 2 * PAGE_SIZE);
    let mut live: Vec<Handle> = Vec::new();
    let payload = [0x5Au8; 64];

    for _ in 0..4 {
        let h = pool.alloc_and_write(&payload).expect("alloc fits");
        live.push(h);
        assert!(pool.check_invariants());
    }
    let h0 = live.remove(0);
    assert_eq!(pool.free(h0).expect("first free"), 64);
    assert!(pool.free(h0).is_err(), "stale generation handle rejected");
    assert!(pool.check_invariants());
    for h in live {
        let _ = pool.free(h).expect("free live handle");
        assert!(pool.check_invariants());
    }
    assert_eq!(pool.live_objects(), 0);
}

#[test]
fn zswap_mglru_ring_and_ttl_match_verus_spec() {
    // Mirrors `lemma_gen_ring_no_aliasing` in `formal/verus/zswap_mglru_invariants.rs`.
    for nr_gens in MIN_NR_GENS..=MAX_NR_GENS {
        for min_seq in 0u64..8 {
            let max_seq = min_seq + (nr_gens as u64 - 1);
            assert!(
                !can_advance_max_seq(max_seq, min_seq, nr_gens),
                "cannot collide with min_seq"
            );
            for a in min_seq..=max_seq {
                for b in min_seq..=max_seq {
                    if a != b {
                        assert_ne!(
                            gen_ring_index(a, nr_gens),
                            gen_ring_index(b, nr_gens),
                            "zero modular aliasing in active window"
                        );
                    }
                }
            }
            if max_seq > min_seq {
                assert!(can_advance_max_seq(max_seq - 1, min_seq, nr_gens));
            }
        }
    }

    // Mirrors `is_ttl_protected_spec` in `formal/verus/zswap_mglru_invariants.rs`.
    for birth_ms in [0u64, 50, 1000] {
        for now_ms in [0u64, 49, 50, 500, 1000, 1500, 2000] {
            for min_ttl_ms in [0u64, 100, 1000] {
                for emergency in [false, true] {
                    let spec = !emergency
                        && min_ttl_ms > 0
                        && now_ms.saturating_sub(birth_ms) < min_ttl_ms;
                    let imp = is_ttl_protected(birth_ms, now_ms, min_ttl_ms, emergency);
                    assert_eq!(spec, imp);
                }
            }
        }
    }
}
