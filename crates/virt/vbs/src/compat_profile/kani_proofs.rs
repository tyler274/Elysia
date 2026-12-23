//! Zero-`kani::assume` bounded model-checking proofs for `elysian-compat-vbs`.

use crate::compat_profile::binary_compat::{
    parse_elf64_header, parse_macho_header, parse_pe_header,
};
use crate::compat_profile::vbs_profile::{
    NptMapping, PolicyViolation, VbsProfile, VtlLevel, validate_dma_window, validate_npt_mapping,
    validate_profile_transition,
};

#[kani::proof]
fn kani_npt_validator_enforces_wx_and_vtl1_boundary() {
    let gpa_start: u64 = kani::any();
    let len: u64 = kani::any();
    let write: bool = kani::any();
    let execute: bool = kani::any();
    let vtl_is_zero: bool = kani::any();
    let vtl1_protected: bool = kani::any();

    let cfg = VbsProfile::Strict.config();
    let mapping = NptMapping {
        vtl: if vtl_is_zero {
            VtlLevel::Vtl0
        } else {
            VtlLevel::Vtl1
        },
        gpa_start,
        len,
        read: true,
        write,
        execute,
        vtl1_protected,
    };
    if let Ok(end) = validate_npt_mapping(&cfg, &mapping) {
        assert!(end > gpa_start);
        assert!(!(write && execute));
        if vtl_is_zero && vtl1_protected {
            assert!(!write && !execute);
        }
    }
}

#[kani::proof]
fn kani_profile_transition_blocks_locked_downgrade() {
    let cur_tag: u8 = kani::any();
    let next_tag: u8 = kani::any();
    let pick = |t: u8| match t % 4 {
        0 => VbsProfile::Strict,
        1 => VbsProfile::Balanced,
        2 => VbsProfile::Gaming,
        _ => VbsProfile::RtDeterministic,
    };
    let cur = pick(cur_tag);
    let next = pick(next_tag);
    let res = validate_profile_transition(cur, next);
    if cur.config().lock_no_downgrade && next.security_rank() < cur.security_rank() {
        assert_eq!(res, Err(PolicyViolation::DowngradeForbidden));
    }
}

#[kani::proof]
fn kani_dma_window_strictly_bounded() {
    let dma_start: u64 = kani::any();
    let dma_len: u64 = kani::any();
    let win_start: u64 = kani::any();
    let win_len: u64 = kani::any();
    let cfg = VbsProfile::Strict.config();
    if validate_dma_window(&cfg, dma_start, dma_len, win_start, win_len).is_ok() {
        assert!(dma_len > 0 && win_len > 0);
        let dma_end = dma_start.checked_add(dma_len).unwrap();
        let win_end = win_start.checked_add(win_len).unwrap();
        assert!(dma_start >= win_start && dma_end <= win_end);
    }
}

#[kani::proof]
fn kani_binary_header_parsers_never_panic_on_arbitrary_bytes() {
    let buf: [u8; 96] = kani::any();
    let _ = parse_elf64_header(&buf);
    let _ = parse_pe_header(&buf);
    let _ = parse_macho_header(&buf);
}
