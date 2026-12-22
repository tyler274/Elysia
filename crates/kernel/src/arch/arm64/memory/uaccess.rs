//! ARM64 async fault-catching `uaccess` (`copy_from_user`, `copy_to_user`,
//! `copy_strn_from_user`, `try_copy_from_user`) backed by exception fixups.

#![deny(clippy::undocumented_unsafe_blocks)]

use alloc::boxed::Box;
use core::{
    arch::{asm, global_asm},
    future::Future,
    mem::transmute,
    pin::Pin,
    task::{Context, Poll},
};
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::UA,
};
use log::error;

global_asm!(include_str!("uaccess.s"));

type Fut = dyn Future<Output = Result<()>> + Send;

// SAFETY: Only the raw kernel buffer pointers prevent auto-`Send`; each future
// holds `deferred_fault: Option<Pin<Box<dyn Future + Send>>>` and is polled
// exclusively by its owning task across executor migrations.
unsafe impl Send for Arm64CopyFromUser {}
// SAFETY: See `Arm64CopyFromUser`.
unsafe impl Send for Arm64CopyToUser {}
// SAFETY: See `Arm64CopyFromUser`.
unsafe impl Send for Arm64CopyStrnFromUser {}

#[derive(Debug)]
pub enum UAccessResult {
    Ok,
    AbortDenied,
    AbortDeferred,
}

impl From<u64> for UAccessResult {
    fn from(value: u64) -> Self {
        match value {
            0 => UAccessResult::Ok,
            1 => UAccessResult::AbortDenied,
            2 => UAccessResult::AbortDeferred,
            v => {
                error!("Unknown exit status from uaccess fault handler: {v}");
                UAccessResult::AbortDenied
            }
        }
    }
}

/// Reconstructs a boxed deferred page-fault future returned by the ARM64 fault
/// fixup in `(work_ptr, work_vtable)`.
///
/// # Safety
/// `(work_ptr, work_vtable)` must be a live, uniquely owned `Box<Fut>` fat pointer
/// produced by the assembly fault fixup returning `UAccessResult::AbortDeferred`.
#[inline]
unsafe fn reclaim_deferred_fault(work_ptr: usize, work_vtable: usize) -> Pin<Box<Fut>> {
    // SAFETY: Caller guarantees `(work_ptr, work_vtable)` encodes a valid
    // `Box<Fut>` fat pointer allocated by the fault handler.
    let ptr: *mut Fut = unsafe { transmute((work_ptr as *mut (), work_vtable as *const ())) };
    // SAFETY: Unique ownership is transferred back from the fault fixup once.
    unsafe { Box::into_pin(Box::from_raw(ptr)) }
}

/// A helper function to handle the common polling logic for uaccess operations.
fn poll_uaccess<F>(
    deferred_fault: &mut Option<Pin<Box<Fut>>>,
    bytes_coped: &mut usize,
    cx: &mut Context<'_>,
    mut do_copy: F,
) -> Poll<Result<usize>>
where
    F: FnMut(usize) -> (UAccessResult, usize, usize, usize),
{
    // First, if a deferred fault has been set, poll that.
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

        // Let's move some data. The let bindings here are the return values
        // from the assmebly call.
        let (status, work_ptr, work_vtable, new_bytes_copied) = do_copy(*bytes_coped);

        match status {
            UAccessResult::Ok => return Poll::Ready(Ok(new_bytes_copied)),
            UAccessResult::AbortDenied => return Poll::Ready(Err(KernelError::Fault)),
            UAccessResult::AbortDeferred => {
                *bytes_coped = new_bytes_copied;
                // SAFETY: `AbortDeferred` guarantees the fixup returned a live `Box<Fut>`.
                *deferred_fault = Some(unsafe { reclaim_deferred_fault(work_ptr, work_vtable) });
            }
        }
    }
}

fn do_copy_from_user(
    src: UA,
    dst: *const (),
    len: usize,
    mut bytes_copied: usize,
) -> (UAccessResult, usize, usize, usize) {
    let mut status: u64;
    let mut work_ptr: usize;
    let mut work_vtable: usize;

    // SAFETY: Caller supplies a valid destination kernel buffer of `len` bytes;
    // `__do_copy_from_user` handles user-space faults via the exception table.
    unsafe {
        asm!(
            "bl __do_copy_from_user",
            in("x0") src.value(),
            in("x1") dst,
            inout("x2") bytes_copied,
            in("x3") len,
            lateout("x0") status,
            lateout("x1") work_ptr,
            lateout("x3") work_vtable,
            // Clobbers
            out("lr") _, out("x4") _
        );
    }

    (
        UAccessResult::from(status),
        work_ptr,
        work_vtable,
        bytes_copied,
    )
}

pub fn try_copy_from_user(src: UA, dst: *const (), len: usize) -> Result<()> {
    match do_copy_from_user(src, dst, len, 0).0 {
        UAccessResult::Ok => Ok(()),
        UAccessResult::AbortDenied => Err(KernelError::Fault),
        UAccessResult::AbortDeferred => Err(KernelError::Fault),
    }
}

pub struct Arm64CopyFromUser {
    src: UA,
    dst: *const (),
    len: usize,
    bytes_coped: usize,
    deferred_fault: Option<Pin<Box<Fut>>>,
}

impl Arm64CopyFromUser {
    pub fn new(src: UA, dst: *const (), len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_coped: 0,
            deferred_fault: None,
        }
    }
}

impl Future for Arm64CopyFromUser {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_coped,
            cx,
            |bytes_copied| do_copy_from_user(this.src, this.dst, this.len, bytes_copied),
        )
        .map(|x| x.map(|_| ()))
    }
}

pub struct Arm64CopyStrnFromUser {
    src: UA,
    dst: *mut u8,
    len: usize,
    bytes_coped: usize,
    deferred_fault: Option<Pin<Box<Fut>>>,
}

impl Arm64CopyStrnFromUser {
    pub fn new(src: UA, dst: *mut u8, len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_coped: 0,
            deferred_fault: None,
        }
    }
}

impl Future for Arm64CopyStrnFromUser {
    type Output = Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_coped,
            cx,
            |mut bytes_copied| {
                let mut status: u64;
                let mut work_ptr: usize;
                let mut work_vtable: usize;

                // SAFETY: Caller supplies a valid destination buffer of `this.len`
                // bytes; `__do_copy_from_user_halt_nul` catches user faults.
                unsafe {
                    asm!(
                        "bl __do_copy_from_user_halt_nul",
                        in("x0") this.src.value(),
                        in("x1") this.dst,
                        inout("x2") bytes_copied,
                        in("x3") this.len,
                        lateout("x0") status,
                        lateout("x1") work_ptr,
                        lateout("x3") work_vtable,
                        // Clobbers
                        out("lr") _, out("x4") _
                    );
                }

                (
                    UAccessResult::from(status),
                    work_ptr,
                    work_vtable,
                    bytes_copied,
                )
            },
        )
    }
}

pub struct Arm64CopyToUser {
    src: *const (),
    dst: UA,
    len: usize,
    bytes_coped: usize,
    deferred_fault: Option<Pin<Box<Fut>>>,
}

impl Arm64CopyToUser {
    pub fn new(src: *const (), dst: UA, len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_coped: 0,
            deferred_fault: None,
        }
    }
}

impl Future for Arm64CopyToUser {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_coped,
            cx,
            |mut bytes_copied| {
                let mut status: u64;
                let mut work_ptr: usize;
                let mut work_vtable: usize;

                // SAFETY: Caller supplies a valid kernel source buffer of `this.len`
                // bytes; `__do_copy_to_user` catches user faults.
                unsafe {
                    asm!(
                        "bl __do_copy_to_user",
                        in("x0") this.src,
                        in("x1") this.dst.value(),
                        inout("x2") bytes_copied,
                        in("x3") this.len,
                        lateout("x0") status,
                        lateout("x1") work_ptr,
                        lateout("x3") work_vtable,
                        // Clobbers
                        out("lr") _, out("x4") _
                    );
                }
                (
                    UAccessResult::from(status),
                    work_ptr,
                    work_vtable,
                    bytes_copied,
                )
            },
        )
        .map(|x| x.map(|_| ()))
    }
}
