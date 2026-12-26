//! ARM64 async fault-catching `uaccess` (`copy_from_user`, `copy_to_user`,
//! `copy_strn_from_user`, `try_copy_from_user`) backed by exception fixups.

#![deny(clippy::undocumented_unsafe_blocks)]

use alloc::boxed::Box;
use core::{
    arch::{asm, global_asm},
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::UA,
};
pub use elysia_ostd::uaccess_fixup::UAccessResult;
use elysia_ostd::uaccess_fixup::{
    DeferredFaultFuture, UAccessOutcome, drop_deferred_fault, poll_uaccess, reclaim_deferred_fault,
};
use log::error;

global_asm!(include_str!("uaccess.s"));

// SAFETY: Only the raw kernel buffer pointers prevent auto-`Send`; each future
// holds `deferred_fault: Option<Pin<Box<dyn Future + Send>>>` and is polled
// exclusively by its owning task across executor migrations.
unsafe impl Send for Arm64CopyFromUser {}
// SAFETY: See `Arm64CopyFromUser`.
unsafe impl Send for Arm64CopyToUser {}
// SAFETY: See `Arm64CopyFromUser`.
unsafe impl Send for Arm64CopyStrnFromUser {}

fn decode_uaccess_outcome(
    status: u64,
    work_ptr: usize,
    work_vtable: usize,
    bytes_copied: usize,
) -> UAccessOutcome {
    match UAccessResult::from_status(status) {
        Some(UAccessResult::Ok) => UAccessOutcome::Ok(bytes_copied),
        Some(UAccessResult::AbortDenied) => UAccessOutcome::AbortDenied,
        Some(UAccessResult::AbortDeferred) => UAccessOutcome::AbortDeferred {
            bytes_copied,
            // SAFETY: `AbortDeferred` guarantees the fixup returned a live,
            // exposed `Box<DeferredFaultFuture>` in `(work_ptr, work_vtable)`.
            fault: unsafe { reclaim_deferred_fault(work_ptr, work_vtable) },
        },
        None => {
            error!("Unknown exit status from uaccess fault handler: {status}");
            UAccessOutcome::AbortDenied
        }
    }
}

fn do_copy_from_user(
    src: UA,
    dst: *const (),
    len: usize,
    mut bytes_copied: usize,
) -> (Option<UAccessResult>, usize, usize, usize) {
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

    let decoded = UAccessResult::from_status(status);
    if decoded.is_none() {
        error!("Unknown exit status from uaccess fault handler: {status}");
    }
    (decoded, work_ptr, work_vtable, bytes_copied)
}

pub fn try_copy_from_user(src: UA, dst: *const (), len: usize) -> Result<()> {
    let (status, work_ptr, work_vtable, _) = do_copy_from_user(src, dst, len, 0);
    match status {
        Some(UAccessResult::Ok) => Ok(()),
        Some(UAccessResult::AbortDenied) | None => Err(KernelError::Fault),
        Some(UAccessResult::AbortDeferred) => {
            // SAFETY: Reclaim and drop the deferred fault future allocated by
            // the fixup so synchronous callers never leak it.
            unsafe { drop_deferred_fault(work_ptr, work_vtable) };
            Err(KernelError::Fault)
        }
    }
}

pub struct Arm64CopyFromUser {
    src: UA,
    dst: *const (),
    len: usize,
    bytes_coped: usize,
    deferred_fault: Option<Pin<Box<DeferredFaultFuture>>>,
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
            |bytes_copied| {
                let (status, work_ptr, work_vtable, progress) =
                    do_copy_from_user(this.src, this.dst, this.len, bytes_copied);
                match status {
                    Some(UAccessResult::Ok) => UAccessOutcome::Ok(progress),
                    Some(UAccessResult::AbortDenied) | None => UAccessOutcome::AbortDenied,
                    Some(UAccessResult::AbortDeferred) => UAccessOutcome::AbortDeferred {
                        bytes_copied: progress,
                        // SAFETY: `AbortDeferred` guarantees a live exposed fat pointer.
                        fault: unsafe { reclaim_deferred_fault(work_ptr, work_vtable) },
                    },
                }
            },
        )
        .map(|x| x.map(|_| ()))
    }
}

pub struct Arm64CopyStrnFromUser {
    src: UA,
    dst: *mut u8,
    len: usize,
    bytes_coped: usize,
    deferred_fault: Option<Pin<Box<DeferredFaultFuture>>>,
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

                decode_uaccess_outcome(status, work_ptr, work_vtable, bytes_copied)
            },
        )
    }
}

pub struct Arm64CopyToUser {
    src: *const (),
    dst: UA,
    len: usize,
    bytes_coped: usize,
    deferred_fault: Option<Pin<Box<DeferredFaultFuture>>>,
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
                decode_uaccess_outcome(status, work_ptr, work_vtable, bytes_copied)
            },
        )
        .map(|x| x.map(|_| ()))
    }
}
