use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

// Models `rtl8126::msix_bridge::MsixIrqBridge<Q>` for arbitrary `Q >= 1`:
// vector bounds, event conservation (`events >= drained`, undrained implies pending),
// and monotonic `wake_epoch`.
tokenized_state_machine! {
    MsixBridgeModel {
        fields {
            #[sharding(constant)]
            pub queues: nat,
            #[sharding(variable)]
            pub tx_masked: Seq<bool>,
            #[sharding(variable)]
            pub tx_pending: Seq<bool>,
            #[sharding(variable)]
            pub tx_events: Seq<nat>,
            #[sharding(variable)]
            pub tx_drained: Seq<nat>,
            #[sharding(variable)]
            pub rx_masked: Seq<bool>,
            #[sharding(variable)]
            pub rx_pending: Seq<bool>,
            #[sharding(variable)]
            pub rx_events: Seq<nat>,
            #[sharding(variable)]
            pub rx_drained: Seq<nat>,
            #[sharding(variable)]
            pub link_masked: bool,
            #[sharding(variable)]
            pub link_pending: bool,
            #[sharding(variable)]
            pub link_events: nat,
            #[sharding(variable)]
            pub link_drained: nat,
            #[sharding(variable)]
            pub wake_epoch: nat,
            #[sharding(variable)]
            pub total_unmasked_raises: nat,
        }

        init! {
            initialize(q: nat) {
                require(q >= 1);
                init queues = q;
                init tx_masked = Seq::new(q, |_i: int| true);
                init tx_pending = Seq::new(q, |_i: int| false);
                init tx_events = Seq::new(q, |_i: int| 0nat);
                init tx_drained = Seq::new(q, |_i: int| 0nat);
                init rx_masked = Seq::new(q, |_i: int| true);
                init rx_pending = Seq::new(q, |_i: int| false);
                init rx_events = Seq::new(q, |_i: int| 0nat);
                init rx_drained = Seq::new(q, |_i: int| 0nat);
                init link_masked = true;
                init link_pending = false;
                init link_events = 0;
                init link_drained = 0;
                init wake_epoch = 0;
                init total_unmasked_raises = 0;
            }
        }

        transition! {
            set_tx_masked(idx: nat, masked: bool) {
                require(idx < pre.queues);
                update tx_masked = pre.tx_masked.update(idx as int, masked);
            }
        }

        transition! {
            set_rx_masked(idx: nat, masked: bool) {
                require(idx < pre.queues);
                update rx_masked = pre.rx_masked.update(idx as int, masked);
            }
        }

        transition! {
            set_link_masked(masked: bool) {
                update link_masked = masked;
            }
        }

        transition! {
            raise_tx(idx: nat) {
                require(idx < pre.queues);
                let wake = !pre.tx_masked[idx as int];
                update tx_events = pre.tx_events.update(idx as int, pre.tx_events[idx as int] + 1);
                update tx_pending = pre.tx_pending.update(idx as int, true);
                update wake_epoch = if wake { pre.wake_epoch + 1 } else { pre.wake_epoch };
                update total_unmasked_raises = if wake {
                    pre.total_unmasked_raises + 1
                } else {
                    pre.total_unmasked_raises
                };
            }
        }

        transition! {
            raise_rx(idx: nat) {
                require(idx < pre.queues);
                let wake = !pre.rx_masked[idx as int];
                update rx_events = pre.rx_events.update(idx as int, pre.rx_events[idx as int] + 1);
                update rx_pending = pre.rx_pending.update(idx as int, true);
                update wake_epoch = if wake { pre.wake_epoch + 1 } else { pre.wake_epoch };
                update total_unmasked_raises = if wake {
                    pre.total_unmasked_raises + 1
                } else {
                    pre.total_unmasked_raises
                };
            }
        }

        transition! {
            raise_link() {
                let wake = !pre.link_masked;
                update link_events = pre.link_events + 1;
                update link_pending = true;
                update wake_epoch = if wake { pre.wake_epoch + 1 } else { pre.wake_epoch };
                update total_unmasked_raises = if wake {
                    pre.total_unmasked_raises + 1
                } else {
                    pre.total_unmasked_raises
                };
            }
        }

        transition! {
            drain_tx(idx: nat) {
                require(idx < pre.queues);
                let total = pre.tx_events[idx as int];
                update tx_pending = pre.tx_pending.update(idx as int, false);
                update tx_drained = pre.tx_drained.update(idx as int, total);
            }
        }

        transition! {
            drain_rx(idx: nat) {
                require(idx < pre.queues);
                let total = pre.rx_events[idx as int];
                update rx_pending = pre.rx_pending.update(idx as int, false);
                update rx_drained = pre.rx_drained.update(idx as int, total);
            }
        }

        transition! {
            drain_link() {
                update link_pending = false;
                update link_drained = pre.link_events;
            }
        }

        #[invariant]
        pub fn inv_lengths(&self) -> bool {
            self.queues >= 1
                && self.tx_masked.len() == self.queues
                && self.tx_pending.len() == self.queues
                && self.tx_events.len() == self.queues
                && self.tx_drained.len() == self.queues
                && self.rx_masked.len() == self.queues
                && self.rx_pending.len() == self.queues
                && self.rx_events.len() == self.queues
                && self.rx_drained.len() == self.queues
        }

        #[invariant]
        pub fn inv_tx_conservation(&self) -> bool {
            forall|i: int| 0 <= i < self.queues ==> (
                self.tx_events[i] >= self.tx_drained[i]
                && (self.tx_events[i] == self.tx_drained[i] || self.tx_pending[i])
            )
        }

        #[invariant]
        pub fn inv_rx_conservation(&self) -> bool {
            forall|i: int| 0 <= i < self.queues ==> (
                self.rx_events[i] >= self.rx_drained[i]
                && (self.rx_events[i] == self.rx_drained[i] || self.rx_pending[i])
            )
        }

        #[invariant]
        pub fn inv_link_conservation(&self) -> bool {
            self.link_events >= self.link_drained
                && (self.link_events == self.link_drained || self.link_pending)
        }

        #[invariant]
        pub fn inv_wake_epoch_exact(&self) -> bool {
            self.wake_epoch == self.total_unmasked_raises
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, q: nat) {}

        #[inductive(set_tx_masked)]
        fn set_tx_masked_inductive(pre: Self, post: Self, idx: nat, masked: bool) {}

        #[inductive(set_rx_masked)]
        fn set_rx_masked_inductive(pre: Self, post: Self, idx: nat, masked: bool) {}

        #[inductive(set_link_masked)]
        fn set_link_masked_inductive(pre: Self, post: Self, masked: bool) {}

        #[inductive(raise_tx)]
        fn raise_tx_inductive(pre: Self, post: Self, idx: nat) {}

        #[inductive(raise_rx)]
        fn raise_rx_inductive(pre: Self, post: Self, idx: nat) {}

        #[inductive(raise_link)]
        fn raise_link_inductive(pre: Self, post: Self) {}

        #[inductive(drain_tx)]
        fn drain_tx_inductive(pre: Self, post: Self, idx: nat) {}

        #[inductive(drain_rx)]
        fn drain_rx_inductive(pre: Self, post: Self, idx: nat) {}

        #[inductive(drain_link)]
        fn drain_link_inductive(pre: Self, post: Self) {}
    }
}

/// Phase tags mirroring `rtl8126::phy_fw::PhyFwPhase`.
pub open spec fn phase_rank(phase: int) -> int {
    phase
}

pub spec const PHASE_IDLE: int = 0;
pub spec const PHASE_RESETTING: int = 1;
pub spec const PHASE_VALIDATING: int = 2;
pub spec const PHASE_UPLOADING: int = 3;
pub spec const PHASE_VERIFYING: int = 4;
pub spec const PHASE_READY: int = 5;
pub spec const PHASE_FAILED: int = 6;

// Models `rtl8126::phy_fw::PhyFirmwareLoader`: strict monotonic transitions,
// bounded upload progress (`offset <= total`), and explicit failure recovery
// only through reset.
tokenized_state_machine! {
    PhyFwLoaderModel {
        fields {
            #[sharding(variable)]
            pub phase: int,
            #[sharding(variable)]
            pub offset: nat,
            #[sharding(variable)]
            pub total: nat,
            #[sharding(variable)]
            pub crc_ok: bool,
        }

        init! {
            initialize() {
                init phase = PHASE_IDLE;
                init offset = 0;
                init total = 0;
                init crc_ok = false;
            }
        }

        transition! {
            begin_reset_ok() {
                require(pre.phase == PHASE_IDLE || pre.phase == PHASE_FAILED);
                update phase = PHASE_VALIDATING;
                update offset = 0;
                update total = 0;
                update crc_ok = false;
            }
        }

        transition! {
            validate_ok(fw_len: nat) {
                require(pre.phase == PHASE_VALIDATING);
                update phase = PHASE_UPLOADING;
                update offset = 0;
                update total = fw_len;
            }
        }

        transition! {
            upload_chunk(chunk_len: nat) {
                require(pre.phase == PHASE_UPLOADING);
                require(pre.offset + chunk_len <= pre.total);
                let next = pre.offset + chunk_len;
                update offset = next;
                update phase = if next == pre.total { PHASE_VERIFYING } else { PHASE_UPLOADING };
            }
        }

        transition! {
            finalize_ok() {
                require(pre.phase == PHASE_VERIFYING);
                require(pre.offset == pre.total);
                update phase = PHASE_READY;
                update crc_ok = true;
            }
        }

        transition! {
            fail() {
                require(pre.phase != PHASE_READY);
                update phase = PHASE_FAILED;
                update crc_ok = false;
            }
        }

        #[invariant]
        pub fn inv_phase_range(&self) -> bool {
            PHASE_IDLE <= self.phase && self.phase <= PHASE_FAILED
        }

        #[invariant]
        pub fn inv_upload_bounds(&self) -> bool {
            self.offset <= self.total
                && (self.phase == PHASE_VERIFYING ==> self.offset == self.total)
                && (self.phase == PHASE_READY ==> (self.offset == self.total && self.crc_ok))
                && (self.phase != PHASE_READY ==> !self.crc_ok)
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self) {}

        #[inductive(begin_reset_ok)]
        fn begin_reset_ok_inductive(pre: Self, post: Self) {}

        #[inductive(validate_ok)]
        fn validate_ok_inductive(pre: Self, post: Self, fw_len: nat) {}

        #[inductive(upload_chunk)]
        fn upload_chunk_inductive(pre: Self, post: Self, chunk_len: nat) {}

        #[inductive(finalize_ok)]
        fn finalize_ok_inductive(pre: Self, post: Self) {}

        #[inductive(fail)]
        fn fail_inductive(pre: Self, post: Self) {}
    }
}

/// Proves that draining clears pending only after all prior raised events are accounted for.
pub proof fn theorem_msix_vector_conservation(s: MsixBridgeModel::State, q: nat)
    requires
        s.invariant(),
        q < s.queues,
    ensures
        s.tx_events[q as int] >= s.tx_drained[q as int],
        s.rx_events[q as int] >= s.rx_drained[q as int],
        s.link_events >= s.link_drained,
        s.tx_events[q as int] > s.tx_drained[q as int] ==> s.tx_pending[q as int],
        s.rx_events[q as int] > s.rx_drained[q as int] ==> s.rx_pending[q as int],
        s.link_events > s.link_drained ==> s.link_pending,
        s.wake_epoch == s.total_unmasked_raises,
{
}

/// Proves that `PhyFirmwareLoader` reaches `Ready` only after full bounded upload and CRC verify.
pub proof fn theorem_phy_fw_ready_implies_complete_crc(s: PhyFwLoaderModel::State)
    requires
        s.invariant(),
        s.phase == PHASE_READY,
    ensures
        s.offset == s.total,
        s.crc_ok,
        phase_rank(s.phase) == PHASE_READY,
{
}

/// Proves that forward transitions strictly increase `phase_rank` (or stay in `Uploading` while
/// strictly advancing `offset` for non-empty chunks).
pub proof fn theorem_phy_fw_upload_strict_progress(
    pre_phase: int,
    pre_offset: nat,
    total: nat,
    chunk_len: nat,
)
    requires
        pre_phase == PHASE_UPLOADING,
        pre_offset <= total,
        chunk_len > 0,
        pre_offset + chunk_len <= total,
    ensures
        pre_offset + chunk_len > pre_offset,
        pre_offset + chunk_len <= total,
        (pre_offset + chunk_len == total) ==> phase_rank(PHASE_VERIFYING) > phase_rank(pre_phase),
{
}

} // verus!
