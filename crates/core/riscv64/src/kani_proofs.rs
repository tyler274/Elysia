//! Bounded Kani formal verification proofs for `riscv64` (`M11`).

use crate::RiscvMmuError;
use crate::pmp::{PmpAccess, PmpAddrMode, PmpCfg, PmpTable, decode_napot};
use crate::sbi::HartMask;
use crate::sv_mmu::{
    PTE_R, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode, is_canonical_va,
};

#[kani::proof]
fn kani_satp_roundtrip_and_mode_validation() {
    let mode_raw: u8 = kani::any();
    let asid: u16 = kani::any();
    let ppn: u64 = kani::any();
    if let Ok(mode) = SatpMode::from_raw(mode_raw) {
        if let Ok(satp) = Satp::new(mode, asid, ppn) {
            assert_eq!(satp.mode(), Ok(mode));
            assert_eq!(satp.asid(), asid);
            assert_eq!(satp.ppn(), ppn);
        }
    } else {
        assert!(mode_raw != 0 && mode_raw != 8 && mode_raw != 9 && mode_raw != 10);
    }
}

#[kani::proof]
fn kani_pte64_enforces_wx_reserved_rw_and_hugepage_align() {
    let raw: u64 = kani::any();
    let lvl_idx: u8 = kani::any();
    let level = match lvl_idx & 3 {
        0 => PageLevel::L0_4K,
        1 => PageLevel::L1_2M,
        2 => PageLevel::L2_1G,
        _ => PageLevel::L3_512G,
    };
    let pte = Pte64::from_raw(raw);
    if pte.validate(level).is_ok() {
        assert!((raw & PTE_V) != 0);
        assert!(!((raw & PTE_R) == 0 && (raw & PTE_W) != 0));
        assert!(!((raw & PTE_W) != 0 && (raw & PTE_X) != 0));
        if pte.is_leaf() && !matches!(level, PageLevel::L0_4K) {
            let shift = (level as u32) * 9;
            assert_eq!(pte.ppn() & ((1u64 << shift) - 1), 0);
        }
    }
}

#[kani::proof]
fn kani_canonical_va_sign_extension() {
    let va: u64 = kani::any();
    if is_canonical_va(SatpMode::Sv39, va) {
        let sign = (va >> 38) & 1;
        let high = va >> 39;
        if sign == 0 {
            assert_eq!(high, 0);
        } else {
            assert_eq!(high, (1u64 << 25) - 1);
        }
    }
    if is_canonical_va(SatpMode::Sv48, va) {
        let sign = (va >> 47) & 1;
        let high = va >> 48;
        if sign == 0 {
            assert_eq!(high, 0);
        } else {
            assert_eq!(high, 0xFFFF);
        }
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_pmp_napot_no_overflow_and_lowest_wins() {
    let pmpaddr: u64 = kani::any();
    let (base, size) = decode_napot(pmpaddr);
    assert!(size >= 8);
    assert!(base.checked_add(size).is_some());

    let mut pmp = PmpTable::<2>::new();
    let ro = PmpCfg::new(true, false, false, PmpAddrMode::Napot, true).unwrap();
    let rw = PmpCfg::new(true, true, false, PmpAddrMode::Napot, true).unwrap();
    pmp.set(0, ro, (0x1000u64 >> 2) | 0xFF).unwrap();
    pmp.set(1, rw, u64::MAX).unwrap();
    assert_eq!(
        pmp.check_pmp_access(0x1000, 8, PmpAccess::Write, false),
        Err(RiscvMmuError::PmpDenied)
    );
    let probe_addr: u64 = kani::any();
    let probe_size: u64 = kani::any();
    if probe_addr.checked_add(probe_size).is_none() || probe_size == 0 {
        assert_eq!(
            pmp.check_pmp_access(probe_addr, probe_size, PmpAccess::Read, false),
            Err(RiscvMmuError::PmpDenied)
        );
    }
    if probe_addr == 0 || probe_addr == 0xFFFF_FFFF || probe_addr == u64::MAX {
        assert_eq!(
            pmp.check_pmp_dma_range(probe_addr, probe_size, PmpAccess::Read),
            Err(RiscvMmuError::PmpDenied)
        );
    }
    assert_eq!(pmp.set(0, rw, 0), Err(RiscvMmuError::InvalidPmpConfig));
}

#[kani::proof]
fn kani_hart_mask_contains_iff_in_window() {
    let h0: u64 = kani::any();
    let h1: u64 = kani::any();
    let probe: u64 = kani::any();
    if let Ok(mask) = HartMask::from_harts(&[h0, h1]) {
        assert_eq!(mask.contains(probe), probe == h0 || probe == h1);
    }
}

#[kani::proof]
fn kani_sud_state_configure_and_bypass_sound() {
    use crate::sud::{
        PR_SYS_DISPATCH_OFF, PR_SYS_DISPATCH_ON, SYSCALL_DISPATCH_FILTER_ALLOW,
        SYSCALL_DISPATCH_FILTER_BLOCK, SelectorVerdict, SudState,
    };

    let mut sud = SudState::new();
    let op: u64 = kani::any();
    let offset: u64 = kani::any();
    let len: u64 = kani::any();
    let sel: u64 = kani::any();
    let sepc: u64 = kani::any();

    let res = sud.configure(op, offset, len, sel);
    match res {
        Ok(()) => {
            if op == PR_SYS_DISPATCH_OFF {
                assert!(!sud.is_active());
                assert!(sud.bypasses(sepc));
            } else {
                assert!(op == PR_SYS_DISPATCH_ON);
                assert!(sud.is_active());
                assert!(offset.checked_add(len).is_some());
                if len == 0 {
                    assert!(!sud.bypasses(sepc));
                }
            }
        }
        Err(_) => {
            assert!(!sud.is_active());
        }
    }

    let b: u8 = kani::any();
    let v = SudState::selector_verdict(b);
    if b == SYSCALL_DISPATCH_FILTER_ALLOW {
        assert!(v == SelectorVerdict::Allow);
    } else if b == SYSCALL_DISPATCH_FILTER_BLOCK {
        assert!(v == SelectorVerdict::Block);
    } else {
        assert!(v == SelectorVerdict::Kill);
    }
}

#[kani::proof]
#[kani::unwind(129)]
fn kani_sigsys_wire_roundtrip_and_zero_tail() {
    use crate::sud::{
        AUDIT_ARCH_RISCV64, RiscvSigsysInfo, SI_MAX_SIZE, SIGSYS, SIGSYS_INFO_PREFIX_BYTES,
        SYSCALL_DISPATCH_FILTER_ALLOW, SYSCALL_DISPATCH_FILTER_BLOCK, SudState, SudTrapDecision,
    };

    let call_addr: u64 = kani::any();
    let nr: i32 = kani::any();
    let is_seccomp: bool = kani::any();
    let info = if is_seccomp {
        RiscvSigsysInfo::for_seccomp(call_addr, nr)
    } else {
        RiscvSigsysInfo::for_sud(call_addr, nr)
    };
    let raw = info.to_siginfo_bytes();
    assert_eq!(raw.len(), SI_MAX_SIZE);
    assert_eq!(RiscvSigsysInfo::from_siginfo_bytes(&raw), Some(info));
    assert_eq!(info.si_signo, SIGSYS);
    assert_eq!(info.si_arch, AUDIT_ARCH_RISCV64);

    // Ensure no uninitialized padding or tail bytes leak.
    let mut i = 4usize;
    while i < 8 {
        assert_eq!(raw[i], 0);
        i += 1;
    }
    i = 12;
    while i < 16 {
        assert_eq!(raw[i], 0);
        i += 1;
    }
    i = SIGSYS_INFO_PREFIX_BYTES;
    while i < SI_MAX_SIZE {
        assert_eq!(raw[i], 0);
        i += 1;
    }

    let mut sud = SudState::new();
    let sepc: u64 = kani::any();
    let faulted: bool = kani::any();
    let sel_byte: u8 = kani::any();
    let sel = if faulted { Err(()) } else { Ok(sel_byte) };
    if sud.configure(1, 0x1000, 0x1000, 0x2000).is_ok() {
        let decision = sud.evaluate_syscall_trap(sepc, nr, sel);
        if sepc >= 0x1000 && sepc < 0x2000 {
            assert_eq!(decision, SudTrapDecision::Allow);
        } else if faulted
            || (sel_byte != SYSCALL_DISPATCH_FILTER_ALLOW
                && sel_byte != SYSCALL_DISPATCH_FILTER_BLOCK)
        {
            assert!(matches!(decision, SudTrapDecision::ForceKillSigsys(_)));
        } else if sel_byte == SYSCALL_DISPATCH_FILTER_BLOCK {
            assert!(matches!(decision, SudTrapDecision::TrapSigsys(_)));
        } else {
            assert_eq!(decision, SudTrapDecision::Allow);
        }
    }
}

#[kani::proof]
fn kani_segment_page_end_never_overflows() {
    use crate::elf::{Segment, SegmentPerms};
    let vaddr: u64 = kani::any();
    let mem_len: u64 = kani::any();
    let seg = Segment {
        vaddr,
        mem_len,
        file_offset: 0,
        file_len: 0,
        perms: SegmentPerms {
            read: kani::any(),
            write: kani::any(),
            exec: kani::any(),
        },
    };
    let page_end = seg.page_end();
    assert!(page_end >= seg.page_start());
    if let Some(end) = vaddr.checked_add(mem_len) {
        if let Some(aligned) = end.checked_next_multiple_of(4096) {
            assert_eq!(page_end, aligned);
            assert!(page_end >= end);
        } else {
            assert_eq!(page_end, u64::MAX);
        }
    } else {
        assert_eq!(page_end, u64::MAX);
    }
}

#[kani::proof]
fn kani_hwprobe_fail_closed_and_bounds() {
    use crate::hwprobe::{
        IMA_EXT_0_V, IMA_EXT_0_ZICBOZ, KEY_VECTOR_UNALIGNED_PERF, KEY_ZICBOZ_BLOCK_SIZE,
        MAX_HWPROBE_PAIRS, RISCV_HWPROBE_WHICH_CPUS, RiscvHwprobeInfo, RiscvHwprobePair,
        validate_hwprobe_args,
    };

    let info = RiscvHwprobeInfo {
        mvendorid: kani::any(),
        marchid: kani::any(),
        mimpid: kani::any(),
        base_behavior: kani::any(),
        ima_ext_0: kani::any(),
        misaligned_scalar: kani::any(),
        misaligned_vector: kani::any(),
        zicbop_block_size: kani::any(),
        zicboz_block_size: kani::any(),
        zicbom_block_size: kani::any(),
    };
    let key: i64 = kani::any();
    let mut pair = [RiscvHwprobePair::query(key)];
    info.evaluate_pairs(&mut pair);
    if key == KEY_ZICBOZ_BLOCK_SIZE && (info.ima_ext_0 & IMA_EXT_0_ZICBOZ) == 0 {
        assert_eq!(pair[0].key, -1);
        assert_eq!(pair[0].value, 0);
    }
    if key == KEY_VECTOR_UNALIGNED_PERF && (info.ima_ext_0 & IMA_EXT_0_V) == 0 {
        assert_eq!(pair[0].key, -1);
        assert_eq!(pair[0].value, 0);
    }
    if pair[0].key == -1 {
        assert_eq!(pair[0].value, 0);
    }

    let n: usize = kani::any();
    let cpusetsize: usize = kani::any();
    let has_cpus: bool = kani::any();
    let flags: u32 = kani::any();
    if validate_hwprobe_args(n, cpusetsize, has_cpus, flags).is_ok() {
        assert!(n <= MAX_HWPROBE_PAIRS);
        assert_eq!(flags & !RISCV_HWPROBE_WHICH_CPUS, 0);
        assert_eq!(cpusetsize != 0, has_cpus);
        if (flags & RISCV_HWPROBE_WHICH_CPUS) != 0 {
            assert!(has_cpus);
        }
    }
}

#[kani::proof]
fn kani_plic_clint_no_overflow_and_bounds() {
    use crate::irq::{ClintLayout, PlicLayout, next_timer_deadline, priority_is_masked};

    let base: u64 = kani::any();
    let nsrc: u32 = kani::any();
    let nctx: u32 = kani::any();
    let src: u32 = kani::any();
    let ctx: u32 = kani::any();
    if let Ok(plic) = PlicLayout::new(base, nsrc, nctx) {
        assert_eq!(base & 0xFFF, 0);
        if plic.priority_addr(src).is_ok() {
            assert!(src >= 1 && src <= nsrc);
        }
        if let Ok((_addr, bit)) = plic.enable_bit(ctx, src) {
            assert!(ctx < nctx && src >= 1 && src <= nsrc && bit < 32);
        }
    }

    let prio: u32 = kani::any();
    let thresh: u32 = kani::any();
    if prio == 0 || prio <= thresh {
        assert!(priority_is_masked(prio, thresh));
    } else {
        assert!(!priority_is_masked(prio, thresh));
    }

    let harts: u32 = kani::any();
    let hart: u32 = kani::any();
    if let Ok(clint) = ClintLayout::new(base, harts) {
        if clint.mtimecmp_addr(hart).is_ok() {
            assert!(hart < harts);
        }
    }

    let now: u64 = kani::any();
    let delta: u64 = kani::any();
    if let Some(dl) = next_timer_deadline(now, delta) {
        assert!(delta > 0 && dl > now);
    }
}

#[kani::proof]
fn kani_trap_sstatus_and_rvv_soundness() {
    use crate::rvv::{RvvConfig, Vtype, validate_vl};
    use crate::sbi::{HsmState, validate_hart_start_addr};
    use crate::trap::{Sstatus, TrapCause};

    let scause: u64 = kani::any();
    let cause = TrapCause::from_scause(scause);
    assert_eq!(cause.is_interrupt(), (scause >> 63) != 0);

    let raw_sstatus: u64 = kani::any();
    let prep = Sstatus::from_raw(raw_sstatus).prepare_user_return();
    assert!(prep.is_valid_user_return());

    let vlen: u32 = kani::any();
    let elen: u32 = kani::any();
    let raw_vt: u64 = kani::any();
    let vl: u32 = kani::any();
    if let Ok(cfg) = RvvConfig::new(vlen, elen) {
        assert!(cfg.context_bytes().is_some());
        if let Ok(vt) = Vtype::from_raw(raw_vt) {
            if validate_vl(cfg, vt, vl) {
                assert!(!vt.vill);
                assert!(vt.vsew.bits() <= elen);
                assert!(vl <= vt.vlmax(cfg).unwrap());
            }
        }
    }

    let hsm_raw: u64 = kani::any();
    if let Ok(st) = HsmState::from_raw(hsm_raw) {
        assert_eq!(st.can_start(), matches!(st, HsmState::Stopped));
        assert_eq!(st.can_stop(), matches!(st, HsmState::Started));
    }

    let addr: u64 = kani::any();
    if validate_hart_start_addr(addr).is_ok() {
        assert!(addr != 0 && (addr & 0x3) == 0 && addr < (1u64 << 56));
    }
}
