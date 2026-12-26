//! Zero-`kani::assume` bounded proofs for `igpu_guard`.

use crate::igpu_guard::{
    AMD_MMIO_POISON_U32, AMD_MMIO_POISON_U64, MAX_AMD_DOORBELL_OFFSET, MAX_AMD_RING_BYTES,
    validate_amd_doorbell, validate_amd_ring_window,
};

#[kani::proof]
fn kani_amd_doorbell_and_ring_window_safe() {
    let depth: u32 = kani::any();
    let rptr: u32 = kani::any();
    let wptr: u32 = kani::any();
    let off: u32 = kani::any();
    if validate_amd_doorbell(depth, rptr, wptr, off).is_ok() {
        assert!(depth >= 2 && depth.is_power_of_two());
        assert!(rptr != AMD_MMIO_POISON_U32 && wptr != AMD_MMIO_POISON_U32);
        assert!(rptr < depth && wptr < depth);
        assert!((off & 3) == 0 && off < MAX_AMD_DOORBELL_OFFSET);
    }

    let rb: u64 = kani::any();
    let rl: u64 = kani::any();
    let bb: u64 = kani::any();
    let bl: u64 = kani::any();
    if validate_amd_ring_window(rb, rl, bb, bl).is_ok() {
        assert!(rb != AMD_MMIO_POISON_U64 && bb != AMD_MMIO_POISON_U64);
        assert!(rl > 0 && rl <= MAX_AMD_RING_BYTES);
        let be = bb.checked_add(bl).unwrap();
        let re = rb.checked_add(rl).unwrap();
        assert!(rb >= bb && re <= be);
    }
}
