//! Kernel async task `Waker` backed by an `Arc<Work>` strong reference.

#![deny(clippy::undocumented_unsafe_blocks)]

use alloc::sync::Arc;
use core::task::{RawWaker, RawWakerVTable, Waker};

use super::{
    insert_work_cross_cpu,
    sched_task::{Work, state::WakerAction},
};

unsafe fn clone_waker(data: *const ()) -> RawWaker {
    let data: *const Work = data.cast();

    // SAFETY: `RawWaker` holds a valid strong reference obtained from `Arc::into_raw`.
    unsafe { Arc::increment_strong_count(data) };

    RawWaker::new(data.cast(), &VTABLE)
}

/// Wakes the task. This does not consume the waker.
unsafe fn wake_waker_no_consume(data: *const ()) {
    let data: *const Work = data.cast();

    // SAFETY: Increment the strong count first so that `Arc::from_raw` does not
    // consume the waker's own reference while waking the task.
    unsafe { Arc::increment_strong_count(data) };
    // SAFETY: Matching strong reference was just incremented above.
    let work = unsafe { Arc::from_raw(data) };

    match work.state.wake() {
        WakerAction::Enqueue => {
            insert_work_cross_cpu(work);
        }
        WakerAction::PreventedSleep | WakerAction::None => {}
    }
}

unsafe fn wake_waker_consume(data: *const ()) {
    // SAFETY: `data` owns one `Arc<Work>` strong reference; wake without
    // consuming it and then drop the owned reference exactly once.
    unsafe {
        wake_waker_no_consume(data);
        drop_waker(data);
    }
}

unsafe fn drop_waker(data: *const ()) {
    let data: *const Work = data.cast();
    // SAFETY: Matches the strong reference owned by this `RawWaker`.
    unsafe { Arc::decrement_strong_count(data) };
}

static VTABLE: RawWakerVTable = RawWakerVTable::new(
    clone_waker,
    wake_waker_consume,
    wake_waker_no_consume,
    drop_waker,
);

/// Creates a `Waker` for a given `Work`.
pub fn create_waker(work: Arc<Work>) -> Waker {
    let raw_waker = RawWaker::new(Arc::into_raw(work).cast(), &VTABLE);

    // SAFETY: All four vtable functions uphold `Arc<Work>` strong-count invariants.
    unsafe { Waker::from_raw(raw_waker) }
}
