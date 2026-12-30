use vstd::prelude::*;

verus! {

// ============================================================================
// elysian-cyrene-av-stack: UAC2, HDA CORB/RIRB, UVC DMA & v4l2loopback proofs
// ============================================================================

pub open spec fn spec_ring_next(idx: nat, cap: nat) -> nat {
    if idx + 1 >= cap { 0 } else { idx + 1 }
}

pub open spec fn spec_ring_len(head: nat, tail: nat, cap: nat) -> nat {
    if head >= tail {
        (head - tail) as nat
    } else {
        (cap - (tail - head)) as nat
    }
}

pub proof fn lemma_ring_produce_bounded(head: nat, tail: nat, cap: nat)
    requires
        cap >= 2,
        head < cap,
        tail < cap,
        spec_ring_next(head, cap) != tail,
    ensures
        spec_ring_next(head, cap) < cap,
        spec_ring_len(head, tail, cap) < cap - 1,
        spec_ring_len(spec_ring_next(head, cap), tail, cap) == spec_ring_len(head, tail, cap) + 1,
{
}

pub proof fn lemma_hda_ring_size_valid_set(n: nat)
    requires
        n == 2 || n == 16 || n == 256,
    ensures
        n >= 2 && n <= 256,
{
}

pub open spec fn spec_uvc_dma_safe(cur: nat, add: nat, max_bytes: nat) -> bool {
    cur + add <= max_bytes
}

pub proof fn lemma_uvc_dma_checked_add(cur: nat, add: nat, max_bytes: nat)
    requires
        cur <= max_bytes,
        spec_uvc_dma_safe(cur, add, max_bytes),
    ensures
        cur + add <= max_bytes,
{
}

pub open spec fn spec_slot_next(state: nat, op: nat) -> Option<nat> {
    if state == 0 && op == 0 {
        Some(1)
    } else if state == 1 && op == 1 {
        Some(2)
    } else if state == 2 && op == 2 {
        Some(3)
    } else if state == 3 && op == 3 {
        Some(0)
    } else {
        None
    }
}

pub proof fn lemma_slot_double_release_rejected()
    ensures
        spec_slot_next(0, 3) is None,
        spec_slot_next(1, 3) is None,
        spec_slot_next(2, 3) is None,
        spec_slot_next(3, 3) == Some(0),
{
}

pub proof fn witness_av_stack_cycle_reachable()
    ensures
        spec_slot_next(0, 0) == Some(1),
        spec_slot_next(1, 1) == Some(2),
        spec_slot_next(2, 2) == Some(3),
        spec_slot_next(3, 3) == Some(0),
        spec_ring_len(2, 0, 4) == 2,
{
}

fn main() {}

} // verus!
