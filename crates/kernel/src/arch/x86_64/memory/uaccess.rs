//! x86_64 async fault-catching `uaccess` (`copy_from_user`, `copy_to_user`,
//! `copy_strn_from_user`, `try_copy_from_user`) backed by `.exception_fixups`.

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

global_asm!(include_str!("uaccess.S"), options(att_syntax));

/// Exclusive upper bound of canonical 48-bit lower-half user virtual addresses.
pub const USER_VA_LIMIT: usize = 0x0000_8000_0000_0000;

/// Returns `true` iff `[addr, addr + len)` lies completely within canonical user space.
#[inline]
pub fn user_range_valid(addr: usize, len: usize) -> bool {
    if addr == 0 && len == 0 {
        return true;
    }
    security::uaccess::validate_user_slice(addr as u64, len).is_ok()
}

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
            // SAFETY: `AbortDeferred` guarantees `.exception_fixups` returned a
            // live, exposed `Box<DeferredFaultFuture>` in `(work_ptr, work_vtable)`.
            fault: unsafe { reclaim_deferred_fault(work_ptr, work_vtable) },
        },
        None => {
            error!("Unknown exit status from x86_64 uaccess fault handler: {status}");
            UAccessOutcome::AbortDenied
        }
    }
}

fn do_copy_from_user(
    src: UA,
    dst: *mut (),
    len: usize,
    mut bytes_copied: usize,
) -> (Option<UAccessResult>, usize, usize, usize) {
    if !user_range_valid(src.value(), len) {
        return (Some(UAccessResult::AbortDenied), 0, 0, bytes_copied);
    }

    super::tlb::flush_if_pending();

    let status: u64;
    let work_ptr: usize;
    let work_vtable: usize;

    // SAFETY: `src` was validated as a canonical user range of `len` bytes and
    // `__x86_64_copy_from_user` catches user faults via `.exception_fixups`.
    unsafe {
        asm!(
            "call __x86_64_copy_from_user",
            inout("rdi") src.value() => work_ptr,
            inout("rsi") dst.addr() => work_vtable,
            inout("rdx") bytes_copied,
            inout("rcx") len => _,
            lateout("rax") status,
            out("r8") _,
            out("r9") _,
            out("r10") _,
        );
    }

    let decoded = UAccessResult::from_status(status);
    if decoded.is_none() {
        error!("Unknown exit status from x86_64 uaccess fault handler: {status}");
    }
    (decoded, work_ptr, work_vtable, bytes_copied)
}

pub fn try_copy_from_user(src: UA, dst: *mut (), len: usize) -> Result<()> {
    let (status, work_ptr, work_vtable, _) = do_copy_from_user(src, dst, len, 0);
    match status {
        Some(UAccessResult::Ok) => Ok(()),
        Some(UAccessResult::AbortDenied) | None => Err(KernelError::Fault),
        Some(UAccessResult::AbortDeferred) => {
            // SAFETY: When the page-fault fixup returns `AbortDeferred`, it boxed a
            // deferred fault `DeferredFaultFuture` and returned its raw pointer +
            // vtable in `(work_ptr, work_vtable)`. Reconstruct and drop it so it never leaks.
            unsafe { drop_deferred_fault(work_ptr, work_vtable) };
            Err(KernelError::Fault)
        }
    }
}

pub struct X86_64CopyFromUser {
    src: UA,
    dst: *mut (),
    len: usize,
    bytes_copied: usize,
    deferred_fault: Option<Pin<Box<DeferredFaultFuture>>>,
}

// SAFETY: Only the raw destination pointer prevents auto-`Send`; the future
// owns no non-`Send` state (`deferred_fault` is `Pin<Box<dyn Future + Send>>`)
// and is polled exclusively by the owning task across executor migrations.
unsafe impl Send for X86_64CopyFromUser {}

impl X86_64CopyFromUser {
    pub fn new(src: UA, dst: *mut (), len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_copied: 0,
            deferred_fault: None,
        }
    }
}

impl Future for X86_64CopyFromUser {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_copied,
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
        .map(|r| r.map(|_| ()))
    }
}

pub struct X86_64CopyStrnFromUser {
    src: UA,
    dst: *mut u8,
    len: usize,
    bytes_copied: usize,
    deferred_fault: Option<Pin<Box<DeferredFaultFuture>>>,
}

// SAFETY: Only the raw destination pointer prevents auto-`Send`; the future
// owns no non-`Send` state (`deferred_fault` is `Pin<Box<dyn Future + Send>>`)
// and is polled exclusively by the owning task across executor migrations.
unsafe impl Send for X86_64CopyStrnFromUser {}

impl X86_64CopyStrnFromUser {
    pub fn new(src: UA, dst: *mut u8, len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_copied: 0,
            deferred_fault: None,
        }
    }
}

impl Future for X86_64CopyStrnFromUser {
    type Output = Result<usize>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_copied,
            cx,
            |mut bytes_copied| {
                // Clamp max copy length to stay strictly inside lower-half user space.
                if this.src.value() == 0 || this.src.value() >= USER_VA_LIMIT {
                    return UAccessOutcome::AbortDenied;
                }
                super::tlb::flush_if_pending();
                let max_len = this.len.min(USER_VA_LIMIT - this.src.value());
                let status: u64;
                let work_ptr: usize;
                let work_vtable: usize;

                // SAFETY: `this.src` was clamped inside lower-half user space and
                // `__x86_64_copy_from_user_halt_nul` handles faults via `.exception_fixups`.
                unsafe {
                    asm!(
                        "call __x86_64_copy_from_user_halt_nul",
                        inout("rdi") this.src.value() => work_ptr,
                        inout("rsi") this.dst.addr() => work_vtable,
                        inout("rdx") bytes_copied,
                        inout("rcx") max_len => _,
                        lateout("rax") status,
                        out("r8") _,
                        out("r9") _,
                        out("r10") _,
                    );
                }

                decode_uaccess_outcome(status, work_ptr, work_vtable, bytes_copied)
            },
        )
    }
}

pub struct X86_64CopyToUser {
    src: *const (),
    dst: UA,
    len: usize,
    bytes_copied: usize,
    deferred_fault: Option<Pin<Box<DeferredFaultFuture>>>,
}

// SAFETY: Only the raw source pointer prevents auto-`Send`; the future owns
// no non-`Send` state (`deferred_fault` is `Pin<Box<dyn Future + Send>>`) and
// is polled exclusively by the owning task across executor migrations.
unsafe impl Send for X86_64CopyToUser {}

impl X86_64CopyToUser {
    pub fn new(src: *const (), dst: UA, len: usize) -> Self {
        Self {
            src,
            dst,
            len,
            bytes_copied: 0,
            deferred_fault: None,
        }
    }
}

impl Future for X86_64CopyToUser {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        poll_uaccess(
            &mut this.deferred_fault,
            &mut this.bytes_copied,
            cx,
            |mut bytes_copied| {
                if !user_range_valid(this.dst.value(), this.len) {
                    return UAccessOutcome::AbortDenied;
                }

                super::tlb::flush_if_pending();

                let status: u64;
                let work_ptr: usize;
                let work_vtable: usize;

                // SAFETY: `this.dst` was validated as a canonical user range of
                // `this.len` bytes and `__x86_64_copy_to_user` catches faults.
                unsafe {
                    asm!(
                        "call __x86_64_copy_to_user",
                        inout("rdi") this.src.addr() => work_ptr,
                        inout("rsi") this.dst.value() => work_vtable,
                        inout("rdx") bytes_copied,
                        inout("rcx") this.len => _,
                        lateout("rax") status,
                        out("r8") _,
                        out("r9") _,
                        out("r10") _,
                    );
                }

                decode_uaccess_outcome(status, work_ptr, work_vtable, bytes_copied)
            },
        )
        .map(|r| r.map(|_| ()))
    }
}
