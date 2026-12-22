use vstd::prelude::*;

verus! {

/// Logical state of `sync::early_init::TakeOnceCell`.
#[derive(PartialEq, Eq)]
pub enum SpecTakeOnceState {
    Uninit,
    Initializing,
    Ready,
    Taking,
    Taken,
}

pub struct SpecTakeOnceCell {
    pub state: SpecTakeOnceState,
    pub value: nat,
    pub wiped: bool,
}

pub open spec fn spec_try_init(c: SpecTakeOnceCell, val: nat) -> (SpecTakeOnceCell, bool) {
    if c.state == SpecTakeOnceState::Uninit {
        (SpecTakeOnceCell { state: SpecTakeOnceState::Ready, value: val, wiped: false }, true)
    } else {
        (c, false)
    }
}

pub open spec fn spec_take_zeroed(c: SpecTakeOnceCell) -> (SpecTakeOnceCell, Option<nat>) {
    if c.state == SpecTakeOnceState::Ready {
        (
            SpecTakeOnceCell { state: SpecTakeOnceState::Taken, value: 0, wiped: true },
            Some(c.value),
        )
    } else {
        (c, None)
    }
}

/// Proves `TakeOnceCell` publishes at most once, yields the value at most once,
/// wipes the slot on `take_zeroed`, and never accepts re-initialization.
proof fn lemma_take_once_single_consume_and_wipe(v1: nat, v2: nat)
    ensures
        ({
            let c0 = SpecTakeOnceCell { state: SpecTakeOnceState::Uninit, value: 0, wiped: false };
            let (c1, ok1) = spec_try_init(c0, v1);
            let (c2, ok2) = spec_try_init(c1, v2);
            let (c3, r1) = spec_take_zeroed(c2);
            let (c4, r2) = spec_take_zeroed(c3);
            let (_, ok3) = spec_try_init(c4, v2);
            ok1
                && !ok2
                && !ok3
                && r1 == Some(v1)
                && r2.is_none()
                && c3.wiped
                && c3.value == 0
        }),
{
}

/// Proves `MmioRegion::zero_bytes` stays strictly inside the region window.
proof fn lemma_mmio_zero_bytes_in_bounds(region_len: nat, offset: nat, len: nat, i: nat)
    requires
        offset + len <= region_len,
        i < len,
    ensures
        offset + i < region_len,
{
}

fn main() {}

} // verus!
