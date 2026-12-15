//! x86_64 POSIX signal delivery (`do_signal`) and `rt_sigreturn` (`do_signal_return`).

use core::mem::size_of;

use libkernel::{
    error::Result,
    memory::address::{TUA, UA},
};

use crate::{
    arch::x86_64::{
        cpu_ops::RFLAGS_IF,
        exceptions::X86_64ExceptionState,
        gdt::{USER_CS, USER_DS},
    },
    memory::uaccess::{UserCopyable, copy_from_user, copy_to_user},
    process::thread_group::signal::{
        SigId, ksigaction::UserspaceSigAction, sigaction::SigActionFlags,
    },
    sched::syscall_ctx::ProcessCtx,
};

use super::SIGTRAMP_VA;

/// x86_64 System V ABI red zone below user RSP (128 bytes) that signal delivery
/// must never clobber.
const SYSV_RED_ZONE: usize = 128;

#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct RtSigFrame {
    uctx: X86_64ExceptionState,
    alt_stack_prev_addr: UA,
    reserved: u64,
}

const _: () = {
    assert!(size_of::<RtSigFrame>().is_multiple_of(16));
};

// SAFETY: `RtSigFrame` is `#[repr(C, align(16))]` with initialized POD fields only.
unsafe impl UserCopyable for RtSigFrame {}

/// Layout pushed onto the user stack: `[restorer_ret_addr: u64][RtSigFrame]`.
/// When `restorer_slot % 16 == 8`, SysV ABI stack alignment on handler entry is
/// satisfied and `ret` pops `restorer` leaving `RSP == &RtSigFrame`.
pub async fn do_signal(
    ctx: ProcessCtx,
    id: SigId,
    sa: UserspaceSigAction,
) -> Result<X86_64ExceptionState> {
    let task = ctx.task();
    let mut signal = task.process.signals.lock_save_irq();

    let saved_state = *task.ctx.user();
    let mut new_state = saved_state;
    let mut frame = RtSigFrame {
        uctx: saved_state,
        alt_stack_prev_addr: UA::null(),
        reserved: 0,
    };

    let restorer = sa
        .restorer
        .map(|va| va.value() as u64)
        .unwrap_or_else(|| SIGTRAMP_VA.value() as u64);

    let frame_addr: TUA<RtSigFrame> = if sa.flags.contains(SigActionFlags::SA_ONSTACK)
        && let Some(alt_stack) = signal.alt_stack.as_mut()
        && let Some(alloc) = alt_stack.alloc_alt_stack::<RtSigFrame>()
    {
        frame.alt_stack_prev_addr = alloc.old_ptr;
        alloc.data_ptr.cast()
    } else {
        // Skip the 128-byte SysV red zone, reserve space for `RtSigFrame`, and 16-byte align.
        let sp = (new_state.rsp as usize)
            .saturating_sub(SYSV_RED_ZONE)
            .saturating_sub(size_of::<RtSigFrame>())
            & !0xF;
        TUA::from_value(sp)
    };

    drop(signal);

    // Push `RtSigFrame` at `frame_addr` (16-byte aligned) and `restorer` at `frame_addr - 8`.
    let restorer_slot: TUA<u64> = TUA::from_value(frame_addr.value().saturating_sub(8));
    copy_to_user(frame_addr, frame).await?;
    copy_to_user(restorer_slot, restorer).await?;

    new_state.rsp = restorer_slot.value() as u64;
    new_state.rip = sa.action.value() as u64;
    new_state.rdi = id.user_id();
    new_state.rsi = 0;
    new_state.rdx = 0;
    new_state.cs = USER_CS as u64;
    new_state.ss = USER_DS as u64;
    new_state.rflags = (saved_state.rflags & !0x400) | RFLAGS_IF | 0x2; // Clear DF, ensure IF=1

    Ok(new_state)
}

/// Restores the pre-signal user register state on `SYS_rt_sigreturn` (nr 15).
pub async fn do_signal_return(ctx: ProcessCtx) -> Result<X86_64ExceptionState> {
    let task = ctx.task();

    // After the signal handler executed `ret` into the restorer trampoline,
    // `RSP` points directly at `RtSigFrame`.
    let sig_frame_addr: TUA<RtSigFrame> = TUA::from_value(task.ctx.user().rsp as usize);
    let sig_frame = copy_from_user(sig_frame_addr).await?;

    if !sig_frame.alt_stack_prev_addr.is_null() {
        task.process
            .signals
            .lock_save_irq()
            .alt_stack
            .as_mut()
            .expect("Alt stack disappeared during use")
            .restore_alt_stack(sig_frame.alt_stack_prev_addr);
    }

    Ok(sig_frame.uctx)
}
