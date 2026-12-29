//! Pure-safe `#![no_std]` RISC-V 64 ISA foundation (`M11`):
//! - [`sv_mmu`]: Privileged Spec v1.12 `Sv39`/`Sv48`/`Sv57` `Satp`, `Pte64`, `W^X`, hugepage alignment, and canonical VA checks.
//! - [`pmp`]: Physical Memory Protection (`pmpcfg`, overflow-safe `NAPOT` decoder, lowest-index-wins `check_pmp_access`).
//! - [`sbi`]: `SBI v2.0` Extension IDs, `Sbiret` error mapping, and `hart_mask` / `hart_mask_base` builder.
//! - [`elf`]: overflow-checked static `ELF64` executable validation (user window, `W^X`, disjoint pages).
//! - [`hwprobe`]: Linux `riscv_hwprobe(2)` ABI types, keys, flags, and fail-closed evaluator.
//! - [`irq`]: `PLIC` and `CLINT` MMIO register layout calculators and timer deadline helpers.
//! - [`trap`]: S-mode `scause` decoding and `sstatus` user-return / `SD` helpers.
//! - [`rvv`]: `RVV 1.0` `VLEN`/`ELEN`, `vtype`, `vl`, and `VS`/`FS` context-state validation.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod elf;
pub mod hwprobe;
pub mod irq;
pub mod pmp;
pub mod rvv;
pub mod sbi;
pub mod sud;
pub mod sv_mmu;
pub mod trap;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

#[cfg(all(test, not(miri)))]
mod proptest_tests;

/// Unified error type for RISC-V 64 MMU, PMP, and SBI validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RiscvMmuError {
    /// Invalid or reserved `satp.MODE` encoding.
    InvalidSatpMode,
    /// Invalid or non-valid (`V=0`) page-table entry, or reserved PTE bits set.
    InvalidPte,
    /// Reserved `R=0 && W=1` encoding in PTE or `pmpcfg`.
    ReservedRwEncoding,
    /// `W^X` violation (`W=1 && X=1`).
    WxViolation,
    /// Hugepage physical address (`PPN`) is misaligned for the given page level.
    MisalignedHugepage,
    /// Virtual address is not canonically sign-extended for the active `satp.MODE`.
    NonCanonicalVa,
    /// PMP access denied, partial-overlap fault, or zero/overflowing access range.
    PmpDenied,
    /// Invalid PMP configuration or `NAPOT` encoding.
    InvalidPmpConfig,
    /// Invalid SBI parameter or `hart_mask` span (`> 64` harts from base).
    InvalidSbiParam,
    /// Invalid `riscv_hwprobe(2)` flags, buffer count, or CPU-set arguments.
    InvalidHwprobeParam,
    /// Invalid PLIC or CLINT base address, source ID, context ID, or hart ID.
    InvalidIrqParam,
    /// Invalid `RVV 1.0` `VLEN`/`ELEN` configuration.
    InvalidRvvConfig,
    /// Invalid `RVV 1.0` `vtype` encoding.
    InvalidVtype,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pmp::{PmpAccess, PmpAddrMode, PmpCfg, PmpTable, decode_napot};
    use crate::sbi::{HartMask, SbiError, SbiExtensionId, Sbiret};
    use crate::sv_mmu::{
        PTE_A, PTE_D, PTE_R, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode, is_canonical_va,
    };

    #[test]
    fn sv_mmu_satp_pte_and_canonical_va() {
        let satp = Satp::new(SatpMode::Sv48, 0x1234, 0x80200).unwrap();
        assert_eq!(satp.mode(), Ok(SatpMode::Sv48));
        assert_eq!(satp.asid(), 0x1234);
        assert_eq!(satp.ppn(), 0x80200);

        // Reserved R=0 && W=1 rejected.
        let rw_bad = Pte64::from_raw((0x1000 << 10) | PTE_V | PTE_W);
        assert_eq!(
            rw_bad.validate(PageLevel::L0_4K),
            Err(RiscvMmuError::ReservedRwEncoding)
        );

        // W^X rejected.
        let wx_bad = Pte64::from_raw((0x1000 << 10) | PTE_V | PTE_R | PTE_W | PTE_X);
        assert_eq!(
            wx_bad.validate(PageLevel::L0_4K),
            Err(RiscvMmuError::WxViolation)
        );

        // Misaligned 2 MiB hugepage rejected; aligned accepted.
        let mis_2m = Pte64::from_raw((0x1001 << 10) | PTE_V | PTE_R | PTE_A);
        assert_eq!(
            mis_2m.validate(PageLevel::L1_2M),
            Err(RiscvMmuError::MisalignedHugepage)
        );
        let ok_2m = Pte64::from_raw(((1u64 << 9) << 10) | PTE_V | PTE_R | PTE_W | PTE_A | PTE_D);
        assert_eq!(ok_2m.validate(PageLevel::L1_2M), Ok(()));

        assert!(is_canonical_va(SatpMode::Sv39, 0x0000_003F_FFFF_FFFF));
        assert!(is_canonical_va(SatpMode::Sv39, 0xFFFF_FFC0_0000_0000));
        assert!(!is_canonical_va(SatpMode::Sv39, 0x0000_0040_0000_0000));
        assert!(is_canonical_va(SatpMode::Sv48, 0xFFFF_8000_0000_0000));
        assert!(!is_canonical_va(SatpMode::Sv48, 0x0000_8000_0000_0000));
        assert!(is_canonical_va(SatpMode::Sv57, 0xFF00_0000_0000_0000));
        assert!(!is_canonical_va(SatpMode::Sv57, 0x0100_0000_0000_0000));
    }

    #[test]
    fn pmp_napot_and_lowest_index_wins() {
        // 4 KiB NAPOT at 0x8000_0000: pmpaddr = (0x8000_0000 >> 2) | 0x1FF.
        let addr = (0x8000_0000u64 >> 2) | 0x1FF;
        assert_eq!(decode_napot(addr), (0x8000_0000u128, 4096u128));
        assert_eq!(decode_napot(u64::MAX), (0u128, 1u128 << 67));

        let mut pmp = PmpTable::<16>::new();
        // Entry 0: deny write on [0x8000_0000, 0x8000_1000), R+X only.
        pmp.set(
            0,
            PmpCfg::new(true, false, true, PmpAddrMode::Napot, true).unwrap(),
            addr,
        )
        .unwrap();
        // Entry 1: allow R+W everywhere (NAPOT all).
        pmp.set(
            1,
            PmpCfg::new(true, true, false, PmpAddrMode::Napot, true).unwrap(),
            u64::MAX,
        )
        .unwrap();

        // Lowest-index-wins: entry 0 denies Write at 0x8000_0100 despite entry 1 allowing it.
        assert_eq!(
            pmp.check_pmp_access(0x8000_0100, 8, PmpAccess::Read, false),
            Ok(())
        );
        assert_eq!(
            pmp.check_pmp_access(0x8000_0100, 8, PmpAccess::Write, false),
            Err(RiscvMmuError::PmpDenied)
        );
        // Outside entry 0, entry 1 allows Write.
        assert_eq!(
            pmp.check_pmp_access(0x8000_2000, 8, PmpAccess::Write, false),
            Ok(())
        );
        // Overflowing range rejected even against NAPOT-all entry 1.
        assert_eq!(
            pmp.check_pmp_access(u64::MAX, 16, PmpAccess::Write, false),
            Err(RiscvMmuError::PmpDenied)
        );
        // Poison DMA bases rejected even against NAPOT-all entry 1.
        assert_eq!(
            pmp.check_pmp_dma_range(0, 8, PmpAccess::Read),
            Err(RiscvMmuError::PmpDenied)
        );
        assert_eq!(
            pmp.check_pmp_dma_range(0xFFFF_FFFF, 8, PmpAccess::Read),
            Err(RiscvMmuError::PmpDenied)
        );
        assert_eq!(
            pmp.check_pmp_dma_range(u64::MAX, 8, PmpAccess::Read),
            Err(RiscvMmuError::PmpDenied)
        );
        assert_eq!(
            pmp.check_pmp_dma_range(0x8000_2000, 8, PmpAccess::Write),
            Ok(())
        );
        // Locked entry 0 cannot be overwritten.
        assert_eq!(
            pmp.set(
                0,
                PmpCfg::new(true, true, false, PmpAddrMode::Off, false).unwrap(),
                0,
            ),
            Err(RiscvMmuError::InvalidPmpConfig)
        );
        // Entry preceding a locked TOR entry cannot be overwritten.
        let mut tor_pmp = PmpTable::<4>::new();
        tor_pmp
            .set(
                1,
                PmpCfg::new(true, false, false, PmpAddrMode::Tor, true).unwrap(),
                0x2000 >> 2,
            )
            .unwrap();
        assert_eq!(
            tor_pmp.set(
                0,
                PmpCfg::new(true, false, false, PmpAddrMode::Off, false).unwrap(),
                0x1000 >> 2,
            ),
            Err(RiscvMmuError::InvalidPmpConfig)
        );
    }

    #[test]
    fn sbi_v2_ret_and_hart_mask() {
        assert_eq!(SbiExtensionId::Timer.raw(), 0x5449_4D45);
        assert_eq!(
            Sbiret {
                error: 0,
                value: 42
            }
            .into_result(),
            Ok(42)
        );
        assert_eq!(
            Sbiret {
                error: -3,
                value: 0
            }
            .into_result(),
            Err(SbiError::InvalidParam)
        );

        let mask = HartMask::from_harts(&[5, 7, 68]).unwrap();
        assert_eq!(mask.hart_mask_base, 5);
        assert!(mask.contains(5));
        assert!(mask.contains(7));
        assert!(mask.contains(68));
        assert!(!mask.contains(6));
        assert_eq!(
            HartMask::from_harts(&[0, 64]),
            Err(RiscvMmuError::InvalidSbiParam)
        );
    }

    #[test]
    fn sbi_spec_version_decode() {
        use crate::sbi::SbiSpecVersion;

        // OpenSBI reporting SBI v3.0 and v0.2.
        let v3 = SbiSpecVersion::from_raw(0x0300_0000).unwrap();
        assert_eq!((v3.major, v3.minor), (3, 0));
        assert!(v3.at_least(2, 0));
        assert!(v3.at_least(3, 0));
        assert!(!v3.at_least(3, 1));
        let v02 = SbiSpecVersion::from_raw(0x0000_0002).unwrap();
        assert_eq!((v02.major, v02.minor), (0, 2));
        assert!(!v02.at_least(1, 0));
        // Bit 31 is reserved and must be zero.
        assert_eq!(
            SbiSpecVersion::from_raw(0x8000_0000),
            Err(RiscvMmuError::InvalidSbiParam)
        );
        assert_eq!(
            SbiSpecVersion::from_raw(1 << 40),
            Err(RiscvMmuError::InvalidSbiParam)
        );
        assert_eq!(SbiExtensionId::DebugConsole.raw(), 0x4442_434E);
        assert_eq!(SbiExtensionId::Srst.raw(), 0x5352_5354);
    }

    #[test]
    fn hwprobe_keys_and_fail_closed() {
        use crate::hwprobe::{
            BASE_BEHAVIOR_IMA, IMA_EXT_0_C, IMA_EXT_0_FD, IMA_EXT_0_V, KEY_BASE_BEHAVIOR,
            KEY_IMA_EXT_0, KEY_MVENDORID, KEY_VECTOR_UNALIGNED_PERF, KEY_ZICBOZ_BLOCK_SIZE,
            MAX_HWPROBE_PAIRS, RISCV_HWPROBE_WHICH_CPUS, RiscvHwprobeInfo, RiscvHwprobePair,
            validate_hwprobe_args,
        };

        let mut info = RiscvHwprobeInfo::rv64gc_default();
        info.mvendorid = 0x5b7;
        let mut pairs = [
            RiscvHwprobePair::query(KEY_MVENDORID),
            RiscvHwprobePair::query(KEY_BASE_BEHAVIOR),
            RiscvHwprobePair::query(KEY_IMA_EXT_0),
            RiscvHwprobePair::query(KEY_ZICBOZ_BLOCK_SIZE),
            RiscvHwprobePair::query(KEY_VECTOR_UNALIGNED_PERF),
            RiscvHwprobePair::query(999),
        ];
        info.evaluate_pairs(&mut pairs);
        assert_eq!(
            pairs[0],
            RiscvHwprobePair {
                key: KEY_MVENDORID,
                value: 0x5b7
            }
        );
        assert_eq!(pairs[1].value, BASE_BEHAVIOR_IMA);
        assert_eq!(pairs[2].value, IMA_EXT_0_FD | IMA_EXT_0_C);
        assert_eq!(pairs[3], RiscvHwprobePair { key: -1, value: 0 });
        assert_eq!(pairs[4], RiscvHwprobePair { key: -1, value: 0 });
        assert_eq!(pairs[5], RiscvHwprobePair { key: -1, value: 0 });

        info.ima_ext_0 |= IMA_EXT_0_V;
        assert_eq!(
            info.evaluate_key(KEY_VECTOR_UNALIGNED_PERF),
            Some(info.misaligned_vector)
        );
        assert_eq!(validate_hwprobe_args(4, 0, false, 0), Ok(()));
        assert_eq!(
            validate_hwprobe_args(4, 8, true, RISCV_HWPROBE_WHICH_CPUS),
            Ok(())
        );
        assert_eq!(
            validate_hwprobe_args(MAX_HWPROBE_PAIRS + 1, 0, false, 0),
            Err(RiscvMmuError::InvalidHwprobeParam)
        );
        assert_eq!(
            validate_hwprobe_args(1, 0, false, RISCV_HWPROBE_WHICH_CPUS),
            Err(RiscvMmuError::InvalidHwprobeParam)
        );
        assert_eq!(
            validate_hwprobe_args(1, 0, false, 1 << 5),
            Err(RiscvMmuError::InvalidHwprobeParam)
        );
    }

    #[test]
    fn plic_and_clint_offsets_and_bounds() {
        use crate::irq::{
            ClintLayout, PlicLayout, VIRT_CLINT_BASE, VIRT_PLIC_BASE, deadline_expired,
            next_timer_deadline, priority_is_masked,
        };

        let plic = PlicLayout::qemu_virt(4).unwrap();
        assert_eq!(plic.priority_addr(10), Ok(VIRT_PLIC_BASE + 40));
        assert_eq!(plic.priority_addr(0), Err(RiscvMmuError::InvalidIrqParam));
        assert_eq!(plic.priority_addr(97), Err(RiscvMmuError::InvalidIrqParam));
        assert_eq!(plic.pending_bit(33), Ok((VIRT_PLIC_BASE + 0x1004, 1)));
        assert_eq!(plic.supervisor_context(0), Ok(1));
        assert_eq!(plic.supervisor_context(3), Ok(7));
        assert_eq!(
            plic.supervisor_context(4),
            Err(RiscvMmuError::InvalidIrqParam)
        );
        assert_eq!(plic.enable_bit(1, 10), Ok((VIRT_PLIC_BASE + 0x2080, 10)));
        assert_eq!(plic.threshold_addr(1), Ok(VIRT_PLIC_BASE + 0x20_1000));
        assert_eq!(plic.claim_complete_addr(1), Ok(VIRT_PLIC_BASE + 0x20_1004));
        assert!(priority_is_masked(0, 0));
        assert!(priority_is_masked(2, 2));
        assert!(!priority_is_masked(3, 2));

        let clint = ClintLayout::qemu_virt(4).unwrap();
        assert_eq!(clint.msip_addr(2), Ok(VIRT_CLINT_BASE + 8));
        assert_eq!(clint.mtimecmp_addr(2), Ok(VIRT_CLINT_BASE + 0x4010));
        assert_eq!(clint.mtime_addr(), Ok(VIRT_CLINT_BASE + 0xBFF8));
        assert_eq!(clint.msip_addr(4), Err(RiscvMmuError::InvalidIrqParam));
        assert_eq!(next_timer_deadline(100, 0), None);
        assert_eq!(next_timer_deadline(u64::MAX, 1), None);
        assert_eq!(next_timer_deadline(100, 50), Some(150));
        assert!(!deadline_expired(149, 150));
        assert!(deadline_expired(150, 150));
    }

    #[test]
    fn trap_scause_and_sstatus_helpers() {
        use crate::trap::{
            SCAUSE_INTERRUPT_BIT, SException, SInterrupt, SSTATUS_SPP, SSTATUS_SUM, Sstatus,
            TrapCause,
        };

        assert_eq!(
            TrapCause::from_scause(SCAUSE_INTERRUPT_BIT | 5),
            TrapCause::Interrupt(SInterrupt::SupervisorTimer)
        );
        assert_eq!(
            TrapCause::from_scause(SCAUSE_INTERRUPT_BIT | 9),
            TrapCause::Interrupt(SInterrupt::SupervisorExternal)
        );
        assert!(TrapCause::from_scause(8).is_user_ecall());
        assert!(TrapCause::from_scause(15).is_store_page_fault());
        assert!(TrapCause::from_scause(12).is_page_fault());
        assert_eq!(
            TrapCause::from_scause(19),
            TrapCause::Exception(SException::HardwareError)
        );

        let dirty = Sstatus::from_raw(SSTATUS_SPP | SSTATUS_SUM).with_vs(3);
        assert!(!dirty.is_valid_user_return());
        let prepared = dirty.prepare_user_return();
        assert!(prepared.is_valid_user_return());
        assert_eq!(prepared.vs_raw(), 3);
        let clean = prepared.with_vs(2);
        assert!(clean.is_valid_user_return());
        assert_eq!(clean.raw() >> 63, 0);
    }

    #[test]
    fn rvv_config_vtype_vl_and_hsm_state() {
        use crate::rvv::{ExtContextState, RvvConfig, Vlmul, Vsew, Vtype, validate_vl};
        use crate::sbi::{AtomicHsmLatch, HsmState, validate_hart_start_addr};

        let cfg = RvvConfig::new(128, 64).unwrap();
        assert_eq!(cfg.vlenb(), 16);
        assert_eq!(cfg.context_bytes(), Some(512));
        assert_eq!(RvvConfig::new(96, 64), Err(RiscvMmuError::InvalidRvvConfig));
        assert_eq!(
            RvvConfig::new(64, 128),
            Err(RiscvMmuError::InvalidRvvConfig)
        );

        let vt = Vtype::from_raw((1 << 3) | 1).unwrap(); // E16, M2
        assert_eq!((vt.vsew, vt.vlmul), (Vsew::E16, Vlmul::M2));
        assert_eq!(vt.vlmax(cfg), Some(16));
        assert!(validate_vl(cfg, vt, 16));
        assert!(!validate_vl(cfg, vt, 17));

        let bad_frac = Vtype::from_raw((3 << 3) | 5).unwrap(); // E64, Mf8 (illegal with ELEN=64)
        assert_eq!(bad_frac.vlmax(cfg), None);
        assert_eq!(Vtype::from_raw(4), Err(RiscvMmuError::InvalidVtype));
        assert_eq!(
            Vtype::from_raw((1u64 << 63) | 1),
            Err(RiscvMmuError::InvalidVtype)
        );
        assert!(Vtype::from_raw(1u64 << 63).unwrap().vill);
        assert!(!validate_vl(cfg, Vtype::from_raw(1u64 << 63).unwrap(), 0));

        assert!(ExtContextState::Dirty.needs_save());
        assert_eq!(ExtContextState::Dirty.after_save(), ExtContextState::Clean);
        assert_eq!(ExtContextState::Off.after_restore(), ExtContextState::Off);

        assert_eq!(HsmState::from_raw(1), Ok(HsmState::Stopped));
        assert!(HsmState::Stopped.can_start());
        assert!(!HsmState::Started.can_start());
        assert!(HsmState::Started.can_stop());
        assert_eq!(HsmState::from_raw(99), Err(RiscvMmuError::InvalidSbiParam));
        assert_eq!(validate_hart_start_addr(0x8020_0000), Ok(()));
        assert_eq!(
            validate_hart_start_addr(0x8020_0002),
            Err(RiscvMmuError::InvalidSbiParam)
        );
        assert_eq!(
            validate_hart_start_addr(0),
            Err(RiscvMmuError::InvalidSbiParam)
        );

        let latch = AtomicHsmLatch::new();
        assert!(!latch.is_claimed());
        assert!(latch.try_claim_start());
        assert!(!latch.try_claim_start());
        assert!(latch.is_claimed());
    }
}
