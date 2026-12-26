//! Zero-`kani::assume` Kani proofs for `elysia-hotswap-ctrl` (`DAB-1431`).

use crate::{
    HotswapPhase, is_poison_mmio_u32, is_poison_mmio_u64, is_valid_hotswap_transition,
    validate_devpath_bytes, validate_subsystem_bytes,
};

#[kani::proof]
fn kani_hotswap_transition_faulted_absorbing() {
    let cur: u8 = kani::any();
    let next: u8 = kani::any();
    assert!(!is_valid_hotswap_transition(
        HotswapPhase::Faulted as u8,
        next
    ));
    if cur > HotswapPhase::Faulted as u8 || next > HotswapPhase::Faulted as u8 {
        assert!(!is_valid_hotswap_transition(cur, next));
    }
    if cur < HotswapPhase::Faulted as u8 {
        assert!(is_valid_hotswap_transition(
            cur,
            HotswapPhase::Faulted as u8
        ));
    }
}

#[kani::proof]
fn kani_hotswap_poison_checks_exact() {
    let v32: u32 = kani::any();
    let v64: u64 = kani::any();
    assert_eq!(is_poison_mmio_u32(v32), v32 == u32::MAX);
    assert_eq!(is_poison_mmio_u64(v64), v64 == u64::MAX);
}

#[kani::proof]
fn kani_devpath_and_subsystem_reject_nul_and_dotdot() {
    let s: [u8; 2] = kani::any();
    if s[0] == b'.' && s[1] == b'.' {
        assert!(!validate_subsystem_bytes(&s, 32));
    }
    let p: [u8; 4] = kani::any();
    if p[0] != b'/' || p[3] == b'/' {
        assert!(!validate_devpath_bytes(&p));
    }
    if p[0] == b'/' && p[1] == b'.' && p[2] == b'.' && p[3] == b'/' {
        assert!(!validate_devpath_bytes(&p));
    }
}
