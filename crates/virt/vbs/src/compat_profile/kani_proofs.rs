//! Zero-`kani::assume` bounded model-checking proofs for `elysian-compat-vbs`.

use crate::compat_profile::binary_compat::{
    BinaryArch, BinaryFormat, HostArch, TranslationPath, evaluate_compat, parse_elf_header,
    parse_elf32_header, parse_elf64_header, parse_macho_header, parse_pe_header,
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
    let _ = parse_elf32_header(&buf);
    let _ = parse_elf64_header(&buf);
    let _ = parse_elf_header(&buf);
    let _ = parse_pe_header(&buf);
    let _ = parse_macho_header(&buf);
}

#[kani::proof]
fn kani_elf_header_bounds_and_ia32_compat() {
    let buf: [u8; 120] = kani::any();
    if let Ok(parsed) = parse_elf32_header(&buf) {
        assert_eq!(parsed.format, BinaryFormat::Elf32);
        assert_eq!(parsed.arch, BinaryArch::X86);
        let phoff = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]) as u64;
        if parsed.entry_count > 0 {
            assert!(phoff >= 52);
            let end = phoff.checked_add((parsed.entry_count as u64) * 32).unwrap();
            assert!(end <= buf.len() as u64);
        }
        let strict_signed = evaluate_compat(parsed, HostArch::X86_64, VbsProfile::Strict, true);
        assert_eq!(strict_signed.path, TranslationPath::Ia32Compat);
        assert!(strict_signed.vbs_allowed);
        let strict_unsigned = evaluate_compat(parsed, HostArch::X86_64, VbsProfile::Strict, false);
        assert!(!strict_unsigned.vbs_allowed);
        let arm_strict = evaluate_compat(parsed, HostArch::Aarch64, VbsProfile::Strict, true);
        assert!(!arm_strict.vbs_allowed);
    }
    if let Ok(parsed) = parse_elf64_header(&buf) {
        assert_eq!(parsed.format, BinaryFormat::Elf64);
        let phoff = u64::from_le_bytes([
            buf[32], buf[33], buf[34], buf[35], buf[36], buf[37], buf[38], buf[39],
        ]);
        if parsed.entry_count > 0 {
            assert!(phoff >= 64);
            let end = phoff.checked_add((parsed.entry_count as u64) * 56).unwrap();
            assert!(end <= buf.len() as u64);
        }
    }
}
