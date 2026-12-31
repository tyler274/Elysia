//! Audited fault-fixup ABI and polling state machine for architecture `uaccess`
//! assembly routines (`x86_64` and `aarch64`).
//!
//! This module centralizes the single `unsafe` reconstruction site for a boxed
//! deferred page-fault future returned by `.exception_fixups` handlers across
//! architectures, while keeping [`super::uaccess`] strictly
//! `#![forbid(unsafe_code)]`.

#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

use alloc::boxed::Box;
use core::{
    future::Future,
    mem::transmute,
    pin::Pin,
    task::{Context, Poll},
};

use elysia_core::error::{KernelError, Result};

/// Type-erased deferred page-fault future produced by assembly fault fixups.
pub type DeferredFaultFuture = dyn Future<Output = Result<()>> + Send;

/// Exit status returned by architecture `uaccess` assembly helpers.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UAccessResult {
    /// Transfer completed cleanly.
    Ok = 0,
    /// Access faulted permanently (unmapped/denied user address).
    AbortDenied = 1,
    /// Access hit a demand/deferred page fault; a boxed [`DeferredFaultFuture`]
    /// was returned in `(work_ptr, work_vtable)`.
    AbortDeferred = 2,
}

impl UAccessResult {
    /// Decodes a raw ABI status register into [`UAccessResult`], returning
    /// `None` for any unknown status code so callers fail closed.
    #[inline]
    pub const fn from_status(value: u64) -> Option<Self> {
        match value {
            0 => Some(Self::Ok),
            1 => Some(Self::AbortDenied),
            2 => Some(Self::AbortDeferred),
            _ => None,
        }
    }
}

/// Reconstructs a boxed deferred page-fault future from raw fat-pointer
/// components while preserving caller provenance (strict-provenance clean).
///
/// # Safety
///
/// `(data, vtable)` must encode a live, uniquely owned
/// `Box<DeferredFaultFuture>` fat pointer with valid provenance produced by a
/// deferred fault handler. It must be reclaimed at most once.
#[inline]
pub unsafe fn reclaim_deferred_fault_ptrs(
    data: *mut (),
    vtable: *const (),
) -> Pin<Box<DeferredFaultFuture>> {
    // SAFETY: Caller guarantees `(data, vtable)` carries a live
    // `Box<DeferredFaultFuture>` fat pointer with valid provenance.
    let ptr: *mut DeferredFaultFuture = unsafe { transmute((data, vtable)) };
    // SAFETY: Ownership transfers uniquely back from the fault fixup once.
    unsafe { Box::into_pin(Box::from_raw(ptr)) }
}

/// Reconstructs a boxed deferred page-fault future returned by an assembly
/// fault fixup in integer GPRs `(work_ptr, work_vtable)`.
///
/// This exposed-provenance bridge exists strictly for the hardware
/// `.exception_fixups` ABI (`arch/{arm64,x86_64}/memory/uaccess.rs`), where
/// pointers arrive as integer GPRs. Host tests and `-Zmiri-strict-provenance`
/// callers must use [`reclaim_deferred_fault_ptrs`].
///
/// # Safety
///
/// `(work_ptr, work_vtable)` must encode a live, uniquely owned, previously
/// exposed `Box<DeferredFaultFuture>` fat pointer produced by an assembly fault
/// fixup returning [`UAccessResult::AbortDeferred`]. It must be reclaimed at
/// most once.
#[inline]
pub unsafe fn reclaim_deferred_fault(
    work_ptr: usize,
    work_vtable: usize,
) -> Pin<Box<DeferredFaultFuture>> {
    let data = core::ptr::with_exposed_provenance_mut::<()>(work_ptr);
    let vtable = core::ptr::with_exposed_provenance::<()>(work_vtable);
    // SAFETY: Forwarded directly from the caller's exposed fat-pointer contract.
    unsafe { reclaim_deferred_fault_ptrs(data, vtable) }
}

/// Reclaims and drops a deferred fault future returned by a synchronous
/// `try_copy_*` helper when returning [`UAccessResult::AbortDeferred`].
///
/// # Safety
///
/// Same preconditions as [`reclaim_deferred_fault`].
#[inline]
pub unsafe fn drop_deferred_fault(work_ptr: usize, work_vtable: usize) {
    // SAFETY: Forwarded directly from caller's `AbortDeferred` contract.
    drop(unsafe { reclaim_deferred_fault(work_ptr, work_vtable) });
}

/// Outcome of a single architecture copy attempt fed into [`poll_uaccess`].
pub enum UAccessOutcome {
    /// Transfer finished with the total number of bytes copied.
    Ok(usize),
    /// Transfer failed permanently with [`KernelError::Fault`].
    AbortDenied,
    /// Transfer paused on a deferred page fault after `bytes_copied` bytes.
    AbortDeferred {
        /// Bytes already copied before the faulting address.
        bytes_copied: usize,
        /// Deferred fault future to poll to completion before retrying.
        fault: Pin<Box<DeferredFaultFuture>>,
    },
}

/// Drives an async fault-catching `uaccess` copy loop to completion.
///
/// Polls any pending deferred page-fault future first, then invokes `do_copy`
/// with the current progress offset. Pure-safe because callers convert raw
/// fixup registers into [`UAccessOutcome`] at the architecture FFI boundary.
pub fn poll_uaccess<F>(
    deferred_fault: &mut Option<Pin<Box<DeferredFaultFuture>>>,
    bytes_copied: &mut usize,
    cx: &mut Context<'_>,
    mut do_copy: F,
) -> Poll<Result<usize>>
where
    F: FnMut(usize) -> UAccessOutcome,
{
    loop {
        if let Some(mut fut) = deferred_fault.take() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Err(_)) => return Poll::Ready(Err(KernelError::Fault)),
                Poll::Ready(Ok(())) => {}
                Poll::Pending => {
                    *deferred_fault = Some(fut);
                    return Poll::Pending;
                }
            }
        }

        match do_copy(*bytes_copied) {
            UAccessOutcome::Ok(total) => return Poll::Ready(Ok(total)),
            UAccessOutcome::AbortDenied => return Poll::Ready(Err(KernelError::Fault)),
            UAccessOutcome::AbortDeferred {
                bytes_copied: progress,
                fault,
            } => {
                *bytes_copied = progress;
                *deferred_fault = Some(fault);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use core::task::{RawWaker, RawWakerVTable, Waker};

    fn noop_waker() -> Waker {
        const VTABLE: RawWakerVTable =
            RawWakerVTable::new(|p| RawWaker::new(p, &VTABLE), |_| {}, |_| {}, |_| {});
        // SAFETY: The vtable functions are pure no-ops that never dereference `p`.
        unsafe { Waker::from_raw(RawWaker::new(core::ptr::null(), &VTABLE)) }
    }

    struct FlipFuture {
        ready: bool,
        result: Result<()>,
    }

    impl Future for FlipFuture {
        type Output = Result<()>;

        fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
            if self.ready {
                Poll::Ready(self.result.clone())
            } else {
                self.ready = true;
                Poll::Pending
            }
        }
    }

    fn box_to_raw_ptrs(fut: Box<DeferredFaultFuture>) -> (*mut (), *const ()) {
        let raw: *mut DeferredFaultFuture = Box::into_raw(fut);
        // SAFETY: Fat pointer decomposition into `(data, vtable)` preserves provenance.
        unsafe { transmute(raw) }
    }

    #[test]
    fn from_status_exact_and_fail_closed() {
        assert_eq!(UAccessResult::from_status(0), Some(UAccessResult::Ok));
        assert_eq!(
            UAccessResult::from_status(1),
            Some(UAccessResult::AbortDenied)
        );
        assert_eq!(
            UAccessResult::from_status(2),
            Some(UAccessResult::AbortDeferred)
        );
        assert_eq!(UAccessResult::from_status(3), None);
        assert_eq!(UAccessResult::from_status(u64::MAX), None);
    }

    #[test]
    fn reclaim_and_drop_roundtrip_without_leak() {
        let dropped = alloc::sync::Arc::new(AtomicBool::new(false));
        let flag = alloc::sync::Arc::clone(&dropped);
        struct Guard(alloc::sync::Arc<AtomicBool>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        impl Future for Guard {
            type Output = Result<()>;
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                Poll::Ready(Ok(()))
            }
        }
        let (data, vtable) = box_to_raw_ptrs(Box::new(Guard(flag)));
        assert!(!dropped.load(Ordering::Acquire));
        // SAFETY: Parts came directly from `box_to_raw_ptrs` above and are reclaimed once.
        drop(unsafe { reclaim_deferred_fault_ptrs(data, vtable) });
        assert!(dropped.load(Ordering::Acquire));
    }

    #[test]
    fn poll_uaccess_deferred_then_ok() {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut deferred = None;
        let mut copied = 0usize;
        let calls = AtomicUsize::new(0);

        let mut step = |offset: usize| match calls.fetch_add(1, Ordering::Relaxed) {
            0 => {
                assert_eq!(offset, 0);
                let (data, vtable) = box_to_raw_ptrs(Box::new(FlipFuture {
                    ready: false,
                    result: Ok(()),
                }));
                // SAFETY: Reclaiming the freshly created fat pointer with live provenance once.
                let fault = unsafe { reclaim_deferred_fault_ptrs(data, vtable) };
                UAccessOutcome::AbortDeferred {
                    bytes_copied: 16,
                    fault,
                }
            }
            _ => {
                assert_eq!(offset, 16);
                UAccessOutcome::Ok(32)
            }
        };

        assert_eq!(
            poll_uaccess(&mut deferred, &mut copied, &mut cx, &mut step),
            Poll::Pending
        );
        assert_eq!(copied, 16);
        assert_eq!(
            poll_uaccess(&mut deferred, &mut copied, &mut cx, &mut step),
            Poll::Ready(Ok(32))
        );
        assert!(deferred.is_none());
    }

    #[test]
    fn poll_uaccess_deferred_error_returns_fault() {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut deferred = None;
        let mut copied = 0usize;
        let mut issued = false;

        let mut step = |_offset: usize| {
            if !issued {
                issued = true;
                UAccessOutcome::AbortDeferred {
                    bytes_copied: 8,
                    fault: Box::pin(FlipFuture {
                        ready: true,
                        result: Err(KernelError::NoMemory),
                    }),
                }
            } else {
                panic!("do_copy must not be re-invoked after failed deferred fault");
            }
        };

        assert_eq!(
            poll_uaccess(&mut deferred, &mut copied, &mut cx, &mut step),
            Poll::Ready(Err(KernelError::Fault))
        );
    }

    #[test]
    fn poll_uaccess_abort_denied_returns_fault() {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut deferred = None;
        let mut copied = 0usize;
        assert_eq!(
            poll_uaccess(&mut deferred, &mut copied, &mut cx, |_| {
                UAccessOutcome::AbortDenied
            }),
            Poll::Ready(Err(KernelError::Fault))
        );
    }
}
