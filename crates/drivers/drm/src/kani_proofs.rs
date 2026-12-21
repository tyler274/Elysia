//! Zero-`kani::assume` Kani verification harnesses for Elysia `drm`.

use crate::dma_buf::{DMA_BUF_SYNC_VALID_FLAGS_MASK, DmaBufObject, validate_sync_flags};
use crate::exec::{DrmExecCtx, WwLockOutcome, WwMutex};
use crate::gem::{DRM_PAGE_SIZE, GemTable};
use crate::gpuvm::{GpuVaMapping, GpuVm, GpuVmFlags};
use crate::sched::{GpuScheduler, SchedPriority};
use crate::syncobj::{
    DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED, EventfdWaiter, SyncobjError, TimelineSyncobj,
    WaitStatus,
};

#[kani::proof]
fn drm_gem_pages_outlive_either_ref() {
    let mut tbl: GemTable<2> = GemTable::new(1024 * 1024);
    let obj = tbl.create(DRM_PAGE_SIZE).unwrap();
    assert!(tbl.inc_export(obj.handle).is_ok());
    let close_handle_first: bool = kani::any();
    if close_handle_first {
        assert_eq!(tbl.close_handle(obj.handle), Ok(true));
        assert!(tbl.get(obj.handle).unwrap().pages_alive());
        assert_eq!(tbl.dec_export(obj.handle), Ok(false));
    } else {
        assert_eq!(tbl.dec_export(obj.handle), Ok(true));
        assert!(tbl.get(obj.handle).unwrap().pages_alive());
        assert_eq!(tbl.close_handle(obj.handle), Ok(false));
    }
    assert!(tbl.is_empty());
}

#[kani::proof]
fn drm_dmabuf_sync_flags_exact() {
    let flags: u64 = kani::any();
    assert_eq!(
        validate_sync_flags(flags).is_ok(),
        (flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK) == 0
    );
}

#[kani::proof]
fn drm_dmabuf_attachment_keeps_pages_alive() {
    let mut db: DmaBufObject<2, 1> = DmaBufObject::export(1, DRM_PAGE_SIZE, false).unwrap();
    assert!(db.attach(7).is_ok());
    assert_eq!(db.close_gem(), Ok(true));
    assert_eq!(db.close_fd(), Ok(true));
    assert!(db.pages_alive());
    assert_eq!(db.detach(7), Ok(false));
    assert!(!db.pages_alive());
}

#[kani::proof]
fn drm_gpuvm_rejects_overlap_and_overflow() {
    let va_start: u64 = kani::any();
    let va_len: u64 = kani::any();
    let mut vm: GpuVm<2> = GpuVm::new(0x1_0000, 0x10_0000).unwrap();
    let m = GpuVaMapping {
        va_start,
        va_len,
        gem_handle: 1,
        gem_offset: 0,
        flags: GpuVmFlags::RW,
    };
    if vm.map(m).is_ok() {
        assert!(va_len > 0);
        assert_eq!(va_start & (DRM_PAGE_SIZE - 1), 0);
        assert_eq!(va_len & (DRM_PAGE_SIZE - 1), 0);
        assert!(va_start >= 0x1_0000);
        assert!(va_start.checked_add(va_len).unwrap() <= 0x10_0000);
        assert!(vm.is_disjoint());
        assert!(vm.map(m).is_err());
    }
}

#[kani::proof]
fn drm_gpuvm_split_and_merge_preserves_disjointness() {
    let mut vm: GpuVm<2> = GpuVm::new(0x1_0000, 0x10_0000).unwrap();
    let m = GpuVaMapping {
        va_start: 0x2_0000,
        va_len: 0x4000,
        gem_handle: 1,
        gem_offset: 0,
        flags: GpuVmFlags::RW,
    };
    assert!(vm.map(m).is_ok());
    let split_va: u64 = kani::any();
    if let Ok((left, right)) = vm.split_at(split_va) {
        assert!(vm.is_disjoint());
        assert_eq!(left.va_len + right.va_len, m.va_len);
        assert_eq!(right.gem_offset, left.va_len);
        let merged = vm.merge_adjacent(m.va_start).unwrap();
        assert_eq!(merged, m);
    }
}

#[kani::proof]
fn drm_exec_ww_mutex_ticket_ordering() {
    let t1: u64 = kani::any();
    let t2: u64 = kani::any();
    let mut m = WwMutex::new();
    let mut c1 = match DrmExecCtx::<2>::begin(t1) {
        Ok(c) => c,
        Err(_) => {
            assert_eq!(t1, 0);
            return;
        }
    };
    if t2 != 0 && t1 != t2 {
        assert_eq!(c1.lock_obj(0, &mut m), Ok(WwLockOutcome::Acquired));
        let res = m.lock(t2).unwrap();
        if t2 < t1 {
            assert_eq!(res, WwLockOutcome::WoundHolder);
            assert!(m.is_wounded());
        } else {
            assert_eq!(res, WwLockOutcome::BackOff);
        }
    }
}

#[kani::proof]
fn drm_sched_credit_accounting_bounded() {
    let c0: u32 = kani::any();
    let mut sched: GpuScheduler<2> = GpuScheduler::new(4, 1000).unwrap();
    if let Ok(seq) = sched.submit(1, SchedPriority::Normal, c0, 0, 10) {
        assert!(c0 > 0 && c0 <= 4);
        assert_eq!(sched.used_credits(), c0);
        let _ = sched.pop_next_ready(20).unwrap();
        assert!(sched.signal_fence(seq).is_ok());
        assert_eq!(sched.used_credits(), 0);
    }
}

#[kani::proof]
fn drm_syncobj_timeline_monotonic() {
    let p1: u64 = kani::any();
    let p2: u64 = kani::any();
    let mut so: TimelineSyncobj<2> = TimelineSyncobj::new(false);
    let _ = so.signal(p1);
    let after1 = so.query(0).unwrap();
    let _ = so.signal(p2);
    let after2 = so.query(0).unwrap();
    assert!(after2 >= after1);
    assert!(so.query(DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED).unwrap() >= after2);
}

#[kani::proof]
fn drm_syncobj_transfer_preserves_ready_point() {
    let src_pt: u64 = kani::any();
    let dst_pt: u64 = kani::any();
    let mut src: TimelineSyncobj<1> = TimelineSyncobj::new(false);
    let mut dst: TimelineSyncobj<1> = TimelineSyncobj::new(false);
    let _ = src.signal(src_pt);
    let _ = src.transfer_to(&mut dst, src_pt, dst_pt);
    let expected = if dst_pt == 0 { 1 } else { dst_pt };
    assert!(dst.query(0).unwrap() >= expected);
}

#[kani::proof]
fn drm_syncobj_wait_timeout_cancel() {
    let timeout_ns: i64 = kani::any();
    let now_ns: u64 = kani::any();
    let mut so: TimelineSyncobj<1> = TimelineSyncobj::new(false);
    assert_eq!(
        so.register_eventfd(EventfdWaiter {
            fd: 3,
            point: 5,
            wait_available: false,
        }),
        Ok(false)
    );
    let st = so.check_wait_deadline(5, 0, timeout_ns, now_ns);
    if timeout_ns <= 0 || now_ns >= timeout_ns as u64 {
        assert_eq!(st, Err(SyncobjError::TimedOut));
        assert!(so.cancel_eventfd(3).is_ok());
        assert_eq!(so.pending_eventfds(), 0);
    } else {
        assert_eq!(st, Ok(WaitStatus::Pending));
    }
}
