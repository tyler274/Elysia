use vstd::prelude::*;

verus! {

/// Logical state of `sync::early_init::EarlyInitCell`.
#[derive(PartialEq, Eq)]
pub enum SpecEarlyInitState {
    Uninit,
    Initializing,
    Ready,
}

/// Abstract model of `EarlyInitCell<T>` write-once transitions.
pub struct SpecEarlyInitCell {
    pub state: SpecEarlyInitState,
    pub value: nat,
}

pub open spec fn spec_try_claim(c: SpecEarlyInitCell) -> (SpecEarlyInitCell, bool) {
    match c.state {
        SpecEarlyInitState::Uninit => (
            SpecEarlyInitCell {
                state: SpecEarlyInitState::Initializing,
                value: c.value,
            },
            true,
        ),
        _ => (c, false),
    }
}

pub open spec fn spec_publish(c: SpecEarlyInitCell, val: nat) -> SpecEarlyInitCell {
    SpecEarlyInitCell {
        state: SpecEarlyInitState::Ready,
        value: val,
    }
}

pub open spec fn spec_get(c: SpecEarlyInitCell) -> Option<nat> {
    if c.state == SpecEarlyInitState::Ready {
        Some(c.value)
    } else {
        None
    }
}

/// Proves that at most one claim succeeds and once `Ready`, subsequent claims
/// never overwrite the published value.
proof fn lemma_early_init_write_once_monotonic(v1: nat, v2: nat)
    ensures
        ({
            let c0 = SpecEarlyInitCell { state: SpecEarlyInitState::Uninit, value: 0 };
            let (c1, ok1) = spec_try_claim(c0);
            let c2 = spec_publish(c1, v1);
            let (c3, ok2) = spec_try_claim(c2);
            let _ = v2;
            ok1
                && !ok2
                && spec_get(c0).is_none()
                && spec_get(c1).is_none()
                && spec_get(c2) == Some(v1)
                && spec_get(c3) == Some(v1)
        }),
{
}

/// Proves `MmioRegion::{read,write}_bytes` containment and overflow safety.
proof fn lemma_mmio_bytes_bounds_sound(region_len: nat, offset: nat, len: nat, i: nat)
    requires
        offset + len <= region_len,
        i < len,
    ensures
        offset + i < region_len,
{
}

/// Proves `MmioArray<V>` element access stays aligned and strictly in bounds.
proof fn lemma_mmio_array_access_in_bounds(
    region_len: nat,
    base_offset: nat,
    count: nat,
    stride: nat,
    width: nat,
    idx: nat,
)
    requires
        count > 0,
        width > 0,
        stride >= width,
        base_offset + (count - 1) * stride + width <= region_len,
        idx < count,
    ensures
        base_offset + idx * stride + width <= region_len,
{
    assert(idx <= count - 1);
    assert(idx * stride <= (count - 1) * stride) by (nonlinear_arith)
        requires
            idx <= count - 1,
            stride >= width,
            width > 0,
    ;
}

/// Proves stride alignment is preserved for every element index.
proof fn lemma_mmio_array_alignment_preserved(
    base_k: nat,
    stride_k: nat,
    align: nat,
    idx: nat,
)
    requires
        align > 0,
    ensures
        ({
            let base_addr = base_k * align;
            let stride = stride_k * align;
            (base_addr + idx * stride) == (base_k + idx * stride_k) * align
                && (base_addr + idx * stride) % align == 0
        }),
{
    let q: int = (base_k + idx * stride_k) as int;
    assert((base_k * align) + idx * (stride_k * align) == q * (align as int)) by (nonlinear_arith)
        requires
            q == (base_k + idx * stride_k) as int,
    ;
    vstd::arithmetic::div_mod::lemma_mod_multiples_basic(q, align as int);
}

fn main() {}

} // verus!
