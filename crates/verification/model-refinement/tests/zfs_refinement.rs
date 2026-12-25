//! Stateful model-to-implementation refinement tests for `elysia-zfs` against
//! `formal/verus/zfs_txg_protocol.rs` and `formal/verus/zfs_arc_txg_invariants.rs`.

use elysia_zfs::blkptr::{BLKPTR_SIZE, BPE_PAYLOAD_SIZE, SPA_DVAS_PER_BP};
use elysia_zfs::txg::{AtomicTxgCrashModel, should_free_replaced_bp};
use elysia_zfs::uberblock::{
    MMP_MAGIC, SPA_VERSION_FEATURES, UBERBLOCK_MAGIC, UBERBLOCK_PAYLOAD_SIZE, Uberblock,
    elect_best_uberblock,
};
use model_refinement::{RefinementPair, const_matches_u64, run_refinement_trace};

#[derive(Clone, Debug)]
struct TxgModel {
    old_txg: u64,
    new_txg: u64,
    stage: u8, // 0=idle, 1=cow, 2=flushed, 3=updating, 4=committed
    disjoint: bool,
    labels_stamped: u8,
}

enum TxgOp {
    WriteCow { disjoint: bool },
    Flush,
    StampLabel,
}

struct TxgPair {
    model: TxgModel,
    imp: AtomicTxgCrashModel,
}

impl TxgPair {
    fn new(old_txg: u64) -> Self {
        Self {
            model: TxgModel {
                old_txg,
                new_txg: old_txg + 1,
                stage: 0,
                disjoint: false,
                labels_stamped: 0,
            },
            imp: AtomicTxgCrashModel::new(old_txg),
        }
    }

    fn model_elected(&self) -> u64 {
        if self.model.labels_stamped > 0 {
            self.model.new_txg
        } else {
            self.model.old_txg
        }
    }
}

impl RefinementPair<TxgOp> for TxgPair {
    fn model_invariant(&self) -> bool {
        let elected = self.model_elected();
        if elected == self.model.old_txg {
            self.model.labels_stamped == 0
        } else {
            elected == self.model.new_txg && self.model.stage >= 3 && self.model.disjoint
        }
    }

    fn impl_invariant(&self) -> bool {
        self.imp.crash_recovery_is_consistent()
    }

    fn refines(&self) -> bool {
        self.imp.elected_txg() == self.model_elected()
    }

    fn step_model(&mut self, op: &TxgOp) -> bool {
        match *op {
            TxgOp::WriteCow { disjoint } => {
                if self.model.stage != 0 || !disjoint {
                    return false;
                }
                self.model.disjoint = disjoint;
                self.model.stage = 1;
                true
            }
            TxgOp::Flush => {
                if self.model.stage != 1 || !self.model.disjoint {
                    return false;
                }
                self.model.stage = 2;
                true
            }
            TxgOp::StampLabel => {
                if !(self.model.stage == 2 || self.model.stage == 3) || !self.model.disjoint {
                    return false;
                }
                if self.model.labels_stamped < 4 {
                    self.model.labels_stamped += 1;
                }
                self.model.stage = if self.model.labels_stamped == 4 { 4 } else { 3 };
                true
            }
        }
    }

    fn step_impl(&mut self, op: &TxgOp) -> bool {
        match *op {
            TxgOp::WriteCow { disjoint } => self.imp.write_cow_payloads(disjoint).is_ok(),
            TxgOp::Flush => self.imp.flush_payloads().is_ok(),
            TxgOp::StampLabel => self.imp.stamp_uberblock_label().is_ok(),
        }
    }
}

#[test]
fn zfs_constant_parity_matches_on_disk_spec() {
    assert!(const_matches_u64(128, BLKPTR_SIZE as u64));
    assert!(const_matches_u64(3, SPA_DVAS_PER_BP as u64));
    assert!(const_matches_u64(112, BPE_PAYLOAD_SIZE as u64));
    assert!(const_matches_u64(0x00ba_b10c, UBERBLOCK_MAGIC));
    assert!(const_matches_u64(0xa11c_ea11, MMP_MAGIC));
    assert!(const_matches_u64(216, UBERBLOCK_PAYLOAD_SIZE as u64));
    assert!(const_matches_u64(5000, SPA_VERSION_FEATURES));
}

#[test]
fn zfs_txg_crash_model_refines_atomic_uberblock_commit() {
    let mut pair = TxgPair::new(41);
    let trace = [
        // Cannot flush or stamp before CoW payload write.
        TxgOp::Flush,
        TxgOp::StampLabel,
        TxgOp::WriteCow { disjoint: true },
        // Duplicate CoW write rejected.
        TxgOp::WriteCow { disjoint: true },
        // Stamp before flush barrier rejected.
        TxgOp::StampLabel,
        TxgOp::Flush,
        // Stamp all 4 vdev labels L0..L3 sequentially.
        TxgOp::StampLabel,
        TxgOp::StampLabel,
        TxgOp::StampLabel,
        TxgOp::StampLabel,
        // Extra stamp after commit rejected.
        TxgOp::StampLabel,
    ];
    let stats = run_refinement_trace(&mut pair, &trace).expect("zfs txg trace refines");
    assert_eq!(stats.rejected, 5);
    assert_eq!(pair.imp.elected_txg(), 42);
    assert!(pair.imp.crash_recovery_is_consistent());

    // Non-disjoint write must fail closed immediately and keep old TXG elected.
    let mut bad = TxgPair::new(99);
    let bad_trace = [
        TxgOp::WriteCow { disjoint: false },
        TxgOp::Flush,
        TxgOp::StampLabel,
    ];
    let stats = run_refinement_trace(&mut bad, &bad_trace).expect("non-disjoint fails closed");
    assert_eq!(stats.rejected, 3);
    assert_eq!(bad.imp.elected_txg(), 99);
}

#[test]
fn zfs_snapshot_block_retention_matches_spec() {
    for bp_birth in 0u64..10 {
        for prev_snap in 0u64..10 {
            assert_eq!(
                bp_birth > prev_snap,
                should_free_replaced_bp(bp_birth, prev_snap)
            );
        }
    }
}

#[test]
fn zfs_uberblock_election_selects_highest_valid_txg() {
    let mk = |txg: u64, ts: u64| Uberblock {
        magic: UBERBLOCK_MAGIC,
        version: SPA_VERSION_FEATURES,
        txg,
        guid_sum: 0x1234_5678,
        timestamp: ts,
        rootbp: elysia_zfs::blkptr::Blkptr::default(),
        software_version: 0,
        mmp_magic: 0,
        mmp_delay: 0,
        mmp_config: 0,
        checkpoint_txg: 0,
        raidz_reflow_info: 0,
    };
    let ubs = [mk(10, 100), mk(12, 120), mk(11, 200)];
    let elected = elect_best_uberblock(&ubs, None).expect("elect highest txg");
    assert_eq!(elected.txg, 12);
    assert_eq!(elected.timestamp, 120);
    assert_eq!(
        elect_best_uberblock(&ubs, Some(11)).expect("cap txg").txg,
        11
    );

    // Round-trip serialization preserves layout and election fields.
    let raw = ubs[1].to_bytes(elysia_zfs::Endianness::Little);
    let parsed = Uberblock::from_bytes(&raw, elysia_zfs::Endianness::Little).expect("decode");
    assert_eq!(parsed.txg, 12);
    assert_eq!(parsed.magic, UBERBLOCK_MAGIC);
}
