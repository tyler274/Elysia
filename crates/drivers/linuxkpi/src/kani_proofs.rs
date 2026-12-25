//! Zero-`kani::assume` Kani verification harnesses for `linuxkpi`.

use crate::chrdev::{DevT, IOC_SIZE_MASK, IocCmd, IocDir, MAX_MAJOR, MINOR_MASK};
use crate::dma::{DmaDirection, SgEntry, SgTable};
use crate::errno::{LinuxErrno, MAX_ERRNO, is_err_value, ptr_err};
use crate::mmio::{BarCacheMode, MmioWindow};
use crate::sync::{COMPLETION_ALL_DONE, Completion, MutexState};
use crate::workqueue::{WorkQueue, WorkState};

#[kani::proof]
fn linuxkpi_err_ptr_round_trip() {
    let mag: u16 = kani::any();
    if mag >= 1 && (mag as usize) <= MAX_ERRNO {
        let err = LinuxErrno::from_positive(mag).unwrap();
        let val = err.to_err_ptr_val();
        assert!(is_err_value(val));
        assert_eq!(ptr_err(val), Some(err));
        assert_eq!(err.magnitude(), mag);
    } else {
        assert!(LinuxErrno::from_positive(mag).is_none());
    }
}

#[kani::proof]
fn linuxkpi_devt_mkdev_round_trip() {
    let major: u32 = kani::any();
    let minor: u32 = kani::any();
    if major <= MAX_MAJOR && minor <= MINOR_MASK {
        let dev = DevT::mkdev(major, minor).unwrap();
        assert_eq!(dev.major(), major);
        assert_eq!(dev.minor(), minor);
    } else {
        assert!(DevT::mkdev(major, minor).is_none());
    }
}

#[kani::proof]
fn linuxkpi_ioc_encode_decode_round_trip() {
    let dir_bits: u8 = kani::any();
    let magic: u8 = kani::any();
    let nr: u8 = kani::any();
    let size: u16 = kani::any();
    let dir = match dir_bits & 0x3 {
        1 => IocDir::Write,
        2 => IocDir::Read,
        3 => IocDir::ReadWrite,
        _ => IocDir::None,
    };
    let cmd = IocCmd {
        dir,
        magic,
        nr,
        size,
    };
    if size <= IOC_SIZE_MASK {
        let raw = cmd.encode().unwrap();
        assert_eq!(IocCmd::decode(raw), cmd);
    } else {
        assert!(cmd.encode().is_none());
    }
}

#[kani::proof]
fn linuxkpi_completion_complete_all_and_reinit() {
    let mut c = Completion::new();
    let n: u8 = kani::any();
    if n <= 4 {
        let mut i = 0;
        while i < n {
            c.complete();
            i += 1;
        }
        assert!(c.done_count() <= COMPLETION_ALL_DONE);
        c.complete_all();
        assert_eq!(c.done_count(), COMPLETION_ALL_DONE);
        assert!(c.try_wait());
        assert_eq!(c.done_count(), COMPLETION_ALL_DONE);
        c.reinit();
        assert!(!c.is_done());
        assert!(!c.try_wait());
    }
}

#[kani::proof]
fn linuxkpi_mutex_excludes_double_lock_and_foreign_unlock() {
    let a: u32 = kani::any();
    let b: u32 = kani::any();
    let mut m = MutexState::new();
    if a != 0 && b != 0 && a != b {
        assert!(m.try_lock(a).is_ok());
        assert!(m.try_lock(a).is_err());
        assert!(m.try_lock(b).is_err());
        assert!(m.unlock(b).is_err());
        assert_eq!(m.owner(), Some(a));
        assert!(m.unlock(a).is_ok());
        assert_eq!(m.owner(), None);
        assert!(m.try_lock(b).is_ok());
    }
}

#[kani::proof]
fn linuxkpi_sg_table_no_overflow_and_bounded_len() {
    let a0: u64 = kani::any();
    let l0: u64 = kani::any();
    let a1: u64 = kani::any();
    let l1: u64 = kani::any();
    let mut sg: SgTable<2> = SgTable::new();
    let ok0 = sg
        .push(
            SgEntry {
                dma_addr: a0,
                length: l0,
            },
            false,
        )
        .is_ok();
    if ok0 {
        assert!(a0.checked_add(l0).is_some());
        assert!(l0 > 0);
    }
    let ok1 = sg
        .push(
            SgEntry {
                dma_addr: a1,
                length: l1,
            },
            false,
        )
        .is_ok();
    assert!(sg.len() <= 2);
    if ok0 && ok1 {
        assert_eq!(sg.total_bytes(), l0 + l1);
        assert!(sg.map(DmaDirection::ToDevice).is_ok());
        assert!(sg.unmap(DmaDirection::ToDevice).is_ok());
    }
}

#[kani::proof]
fn linuxkpi_mmio_window_range_within_bounds() {
    let base: u64 = kani::any();
    let size: u64 = kani::any();
    let off: u64 = kani::any();
    let len: u64 = kani::any();
    if let Ok(win) = MmioWindow::new(base, size, BarCacheMode::Uncached) {
        if let Ok(pfn) = win.remap_pfn(off, len) {
            assert!(len > 0);
            assert!(off + len <= size);
            assert_eq!(pfn, (base + off) >> 12);
        }
    }
}

#[kani::proof]
fn linuxkpi_workqueue_no_duplicate_and_cancel() {
    let id: u32 = kani::any();
    let mut wq: WorkQueue<2> = WorkQueue::new();
    if id != 0 {
        assert_eq!(wq.schedule(id), Ok(true));
        assert_eq!(wq.schedule(id), Ok(false));
        assert_eq!(wq.pending_len(), 1);
        assert_eq!(wq.state_of(id), WorkState::Pending);
        assert_eq!(wq.cancel(id), Ok(true));
        assert_eq!(wq.state_of(id), WorkState::Idle);
        assert_eq!(wq.pending_len(), 0);
    } else {
        assert!(wq.schedule(id).is_err());
    }
}

#[kani::proof]
fn linuxkpi_loader_hook_rejects_rwx_and_oob_reloc() {
    use crate::loader_hook::{
        ModuleReloc, RelocKind, SectionDesc, SectionPerm, validate_module_plan,
    };
    use crate::module_abi::{
        ContextRule, LinuxKpiSymbol, MODULE_ABI_MAGIC, MODULE_ABI_VERSION, ModuleExportTable,
        SymbolCategory,
    };

    let mut exports: ModuleExportTable<1> = ModuleExportTable::new();
    let sym = LinuxKpiSymbol::new(
        1,
        MODULE_ABI_VERSION,
        SymbolCategory::Irq,
        ContextRule::AnyContext,
        b"request_irq",
    )
    .unwrap();
    exports.register(sym).unwrap();

    let perm = match kani::any::<u8>() & 3 {
        0 => SectionPerm::ReadExec,
        1 => SectionPerm::ReadOnly,
        2 => SectionPerm::ReadWrite,
        _ => SectionPerm::ReadWriteExec,
    };
    let size: u64 = kani::any();
    let off: u64 = kani::any();
    let sec = SectionDesc {
        offset: 0x1000,
        size,
        align: 0x1000,
        perm,
    };
    let rel = ModuleReloc {
        section_index: 0,
        offset: off,
        kind: RelocKind::X86Abs64,
        symbol_id: 1,
        expected_category: SymbolCategory::Irq,
        addend: 0,
    };
    if let Ok(res) = validate_module_plan(
        MODULE_ABI_MAGIC,
        MODULE_ABI_VERSION,
        &[sec],
        &[rel],
        &exports,
    ) {
        assert!(perm.is_wx_safe());
        assert!(size > 0);
        assert!(off.checked_add(8).is_some());
        assert!(off + 8 <= size);
        assert_eq!(res.section_count, 1);
        assert_eq!(res.reloc_count, 1);
    }
}

#[kani::proof]
fn linuxkpi_irq_spinlock_and_free_guard() {
    use crate::contracts::IrqSpinlockContract;

    let caller: u32 = kani::any();
    let prev_irq: bool = kani::any();
    let mut lock = IrqSpinlockContract::new();
    if caller != 0 {
        let flags = lock.try_lock_irqsave(caller, prev_irq).unwrap();
        assert!(lock.assert_can_sleep().is_err());
        assert!(lock.try_lock_irqsave(caller, !prev_irq).is_err());
        assert_eq!(lock.unlock_irqrestore(flags), Ok(prev_irq));
        assert!(lock.assert_can_sleep().is_ok());
    } else {
        assert!(lock.try_lock_irqsave(0, prev_irq).is_err());
    }
}

#[kani::proof]
fn linuxkpi_dma_coherent_pool_bounds_and_leak_free() {
    use crate::contracts::DmaCoherentPool;

    let mut pool: DmaCoherentPool<1> = DmaCoherentPool::new((1u64 << 32) - 1).unwrap();
    let addr: u64 = kani::any();
    let bytes: u64 = kani::any();
    if let Ok(slot) = pool.alloc(addr, bytes, DmaDirection::Bidirectional) {
        assert!(bytes > 0);
        assert_eq!(addr & 4095, 0);
        assert_eq!(bytes & 4095, 0);
        assert!(addr.checked_add(bytes).is_some());
        assert!(addr + bytes - 1 <= (1u64 << 32) - 1);
        assert_eq!(pool.live_bytes(), bytes);
        assert!(pool.free(slot, addr, bytes).is_ok());
        assert!(pool.is_clean());
    }
}

#[kani::proof]
fn linuxkpi_kref_no_double_free_no_uaf_no_overflow() {
    use crate::dma::Kref;

    let mut k = Kref::new();
    let do_get: bool = kani::any();
    if do_get {
        assert_eq!(k.get(), Ok(2));
        assert_eq!(k.put(), Ok(false));
    }
    assert_eq!(k.put(), Ok(true));
    assert!(k.put().is_err());
    assert!(k.get().is_err());
}

#[kani::proof]
#[kani::unwind(3)]
fn linuxkpi_sg_disjoint_rejects_overlap() {
    use crate::dma::{SgEntry, SgTable};

    let mut sg: SgTable<2> = SgTable::new();
    let a = SgEntry {
        dma_addr: kani::any(),
        length: kani::any(),
    };
    let b = SgEntry {
        dma_addr: kani::any(),
        length: kani::any(),
    };
    if sg.push_disjoint(a, true).is_ok() && sg.push_disjoint(b, true).is_ok() {
        let a_end = a.end().unwrap();
        let b_end = b.end().unwrap();
        assert!(a_end <= b.dma_addr || b_end <= a.dma_addr);
    }
}
