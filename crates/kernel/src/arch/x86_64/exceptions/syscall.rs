//! Linux `x86_64` syscall MSR setup (`SYSCALL`/`SYSRET`) and full syscall
//! dispatch table wired into Elysia's arch-independent syscall implementations.

use alloc::boxed::Box;
use core::sync::atomic::Ordering;

use elysia_lib::{
    error::{KernelError, Result, syscall_error::kern_err_to_syscall},
    fs::OpenFlags,
    memory::address::{TUA, UA, VA},
};
use log::debug;
use security::{
    seccomp::AUDIT_ARCH_X86_64,
    sud::{SYS_USER_DISPATCH, SelectorVerdict, selector_verdict},
};

use crate::{
    arch::{
        Arch, ArchImpl,
        x86_64::{
            cpu_ops::{
                self, EFER_SCE, IA32_EFER, IA32_FMASK, IA32_LSTAR, IA32_STAR, RFLAGS_AC, RFLAGS_DF,
                RFLAGS_IF, RFLAGS_TF,
            },
            gdt::{KERNEL_CS, USER_CS, USER_DS},
        },
    },
    clock::{
        syscalls::{
            gettime::{sys_clock_getres, sys_clock_gettime, sys_getrusage, sys_time},
            itimer::{
                sys_alarm, sys_getitimer, sys_setitimer, sys_timer_create, sys_timer_delete,
                sys_timer_getoverrun, sys_timer_gettime, sys_timer_settime,
            },
            settime::sys_clock_settime,
            timeofday::{sys_gettimeofday, sys_settimeofday},
        },
        timerfd::{sys_timerfd_create, sys_timerfd_gettime, sys_timerfd_settime},
    },
    fs::{
        dir::sys_getdents64,
        eventfd::sys_eventfd2,
        memfd::sys_memfd_create,
        pipe::sys_pipe2,
        syscalls::{
            at::{
                access::{sys_faccessat, sys_faccessat2},
                chmod::{sys_fchmodat, sys_fchmodat2},
                chown::sys_fchownat,
                handle::sys_name_to_handle_at,
                link::sys_linkat,
                mkdir::{sys_mkdirat, sys_mknodat},
                open::{sys_openat, sys_openat2},
                readlink::sys_readlinkat,
                rename::{sys_renameat, sys_renameat2},
                stat::sys_newfstatat,
                statx::sys_statx,
                symlink::sys_symlinkat,
                unlink::sys_unlinkat,
                utime::sys_utimensat,
            },
            chdir::{sys_chdir, sys_chroot, sys_fchdir, sys_getcwd},
            chmod::sys_fchmod,
            chown::sys_fchown,
            close::{sys_close, sys_close_range},
            copy_file_range::sys_copy_file_range,
            flock::sys_flock,
            getxattr::{sys_fgetxattr, sys_getxattr, sys_getxattrat, sys_lgetxattr},
            ioctl::sys_ioctl,
            iov::{sys_preadv, sys_preadv2, sys_pwritev, sys_pwritev2, sys_readv, sys_writev},
            listxattr::{sys_flistxattr, sys_listxattr, sys_llistxattr},
            mount::{
                sys_fsconfig, sys_fsmount, sys_fsopen, sys_fspick, sys_listmount, sys_mount,
                sys_mount_setattr, sys_move_mount, sys_open_tree, sys_pivot_root, sys_umount2,
            },
            removexattr::{sys_fremovexattr, sys_lremovexattr, sys_removexattr},
            rw::{sys_pread64, sys_pwrite64, sys_read, sys_write},
            seek::sys_lseek,
            setxattr::{sys_fsetxattr, sys_lsetxattr, sys_setxattr, sys_setxattrat},
            splice::{sys_sendfile, sys_splice},
            stat::sys_fstat,
            statfs::{sys_fstatfs, sys_statfs},
            sync::{sys_fdatasync, sys_fsync, sys_sync, sys_syncfs},
            trunc::{sys_fallocate, sys_ftruncate, sys_truncate},
        },
    },
    kernel::{
        getcpu::sys_getcpu,
        hostname::{sys_setdomainname, sys_sethostname},
        power::sys_reboot,
        rand::sys_getrandom,
        sysinfo::sys_sysinfo,
        uname::sys_uname,
    },
    memory::{
        brk::sys_brk,
        memfd_secret::sys_memfd_secret,
        mincore::sys_mincore,
        mmap::{
            sys_madvise, sys_mlockall, sys_mmap, sys_mprotect, sys_mremap, sys_mseal, sys_msync,
            sys_munlockall, sys_munmap, sys_pkey_alloc, sys_pkey_free, sys_pkey_mprotect,
        },
        process_vm::{sys_process_vm_readv, sys_process_vm_writev},
        swap::{sys_swapoff, sys_swapon},
        uaccess::{copy_from_user, copy_to_user},
        userfaultfd::sys_userfaultfd,
    },
    net::syscalls::{
        accept::{sys_accept, sys_accept4},
        bind::sys_bind,
        connect::sys_connect,
        listen::sys_listen,
        msg::{sys_recvmsg, sys_sendmmsg, sys_sendmsg},
        recv::sys_recvfrom,
        send::sys_sendto,
        shutdown::sys_shutdown,
        socket::{sys_socket, sys_socketpair},
        sockopt::{sys_getpeername, sys_getsockname, sys_getsockopt, sys_setsockopt},
    },
    process::{
        caps::{sys_capget, sys_capset},
        clone::{CloneFlags, sys_clone},
        creds::{
            sys_getegid, sys_geteuid, sys_getgid, sys_getresgid, sys_getresuid, sys_getsid,
            sys_gettid, sys_getuid, sys_setfsgid, sys_setfsuid, sys_setgid, sys_setregid,
            sys_setresgid, sys_setresuid, sys_setreuid, sys_setsid, sys_setuid,
        },
        epoll::{sys_epoll_create1, sys_epoll_ctl, sys_epoll_pwait, sys_epoll_pwait2},
        exec::sys_execve,
        exit::{sys_exit, sys_exit_group},
        fd_table::{
            Fd,
            dup::{sys_dup, sys_dup3},
            fcntl::sys_fcntl,
            select::{sys_poll, sys_ppoll, sys_pselect6, sys_select},
        },
        inotify::{sys_inotify_add_watch, sys_inotify_init1, sys_inotify_rm_watch},
        ns::{sys_setns, sys_unshare},
        pidfd::{sys_pidfd_open, sys_pidfd_send_signal},
        prctl::sys_prctl,
        ptrace::{TracePoint, ptrace_stop, sys_ptrace},
        seccomp::{SeccompData, SeccompVerdict, evaluate as evaluate_seccomp, sys_seccomp},
        sleep::{sys_clock_nanosleep, sys_nanosleep},
        sysv_ipc::{
            sys_semctl, sys_semget, sys_semop, sys_semtimedop, sys_shmat, sys_shmctl, sys_shmdt,
            sys_shmget,
        },
        thread_group::{
            Pgid,
            pid::{sys_getpgid, sys_getpid, sys_getppid, sys_setpgid},
            rsrc_lim::sys_prlimit64,
            signal::{
                SigId,
                kill::{
                    sys_kill, sys_pause, sys_rt_sigqueueinfo, sys_rt_tgsigqueueinfo, sys_tgkill,
                    sys_tkill,
                },
                sigaction::sys_rt_sigaction,
                sigaltstack::sys_sigaltstack,
                signalfd::{sys_rt_sigtimedwait, sys_signalfd4},
                sigprocmask::{sys_rt_sigpending, sys_rt_sigprocmask},
            },
            umask::sys_umask,
            wait::{sys_wait4, sys_waitid},
        },
        threading::{
            futex::futex2::{sys_futex_requeue, sys_futex_wait, sys_futex_waitv, sys_futex_wake},
            futex::sys_futex,
            sys_get_robust_list, sys_set_robust_list, sys_set_tid_address,
        },
    },
    sched::{
        self,
        sched_task::state::TaskState,
        syscall_ctx::ProcessCtx,
        syscalls::{
            sys_sched_get_priority_max, sys_sched_get_priority_min, sys_sched_getaffinity,
            sys_sched_getattr, sys_sched_getparam, sys_sched_getscheduler, sys_sched_setaffinity,
            sys_sched_setattr, sys_sched_setparam, sys_sched_setscheduler, sys_sched_yield,
        },
    },
};

const AT_FDCWD_RAW: u64 = (-100_i32) as i64 as u64;
const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
const AT_REMOVEDIR: u32 = 0x200;

// Linux x86_64 `arch_prctl` sub-codes.
const ARCH_SET_GS: u64 = 0x1001;
const ARCH_SET_FS: u64 = 0x1002;
const ARCH_GET_FS: u64 = 0x1003;
const ARCH_GET_GS: u64 = 0x1004;

unsafe extern "C" {
    fn __x86_64_syscall_entry();
}

const _: () = {
    // Verify GDT selector order matches Intel `SYSRET` requirements:
    //   STAR[63:48] = 0x13 => SS = (0x10 + 8) | 3 = 0x1b (USER_DS), CS = (0x10 + 16) | 3 = 0x23 (USER_CS).
    assert!(KERNEL_CS == 0x08);
    assert!(USER_DS == (0x10 + 8) | 3);
    assert!(USER_CS == (0x10 + 16) | 3);
};

/// Enables `SYSCALL`/`SYSRET` on the current CPU by programming `IA32_EFER.SCE`,
/// `IA32_STAR`, `IA32_LSTAR`, and `IA32_FMASK`.
pub fn init_for_current_cpu() {
    unsafe {
        let efer = cpu_ops::rdmsr(IA32_EFER);
        cpu_ops::wrmsr(IA32_EFER, efer | EFER_SCE);

        // STAR[47:32] = KERNEL_CS (0x08 -> CS=0x08, SS=0x10 on SYSCALL)
        // STAR[63:48] = 0x10 | 3  (0x13 -> SS=0x1b, CS=0x23 on SYSRET)
        let star = ((0x13_u64) << 48) | ((KERNEL_CS as u64) << 32);
        cpu_ops::wrmsr(IA32_STAR, star);

        let lstar = (__x86_64_syscall_entry as *const ()).addr() as u64;
        cpu_ops::wrmsr(IA32_LSTAR, lstar);

        // Mask IF, DF, TF, and AC on SYSCALL entry so the stub runs with interrupts
        // disabled and user code cannot enter Ring 0 with the SMAP override set.
        cpu_ops::wrmsr(IA32_FMASK, RFLAGS_IF | RFLAGS_DF | RFLAGS_TF | RFLAGS_AC);
    }
}

async fn sys_arch_prctl(ctx: &mut ProcessCtx, code: u64, addr: u64) -> Result<usize> {
    match code {
        ARCH_SET_FS => {
            if elysia_lib::hybrid_abi::validate_user_fs_base(addr).is_err()
                || (addr as usize) >= crate::arch::x86_64::memory::uaccess::USER_VA_LIMIT
            {
                return Err(KernelError::InvalidValue);
            }
            ctx.task_mut().ctx.user_mut().fs_base = addr;
            cpu_ops::write_fs_base(addr);
            Ok(0)
        }
        ARCH_GET_FS => {
            let fs = ctx.task().ctx.user().fs_base;
            copy_to_user(TUA::<u64>::from_value(addr as usize), fs).await?;
            Ok(0)
        }
        ARCH_SET_GS | ARCH_GET_GS => Err(KernelError::NotSupported),
        _ => Err(KernelError::InvalidValue),
    }
}

fn sys_dup2(ctx: &ProcessCtx, oldfd: Fd, newfd: Fd) -> Result<usize> {
    if oldfd == newfd {
        // POSIX dup2(fd, fd): verify `oldfd` is open and return it without closing.
        let exists = ctx
            .task()
            .fd_table
            .shared()
            .lock_save_irq()
            .get(oldfd)
            .is_some();
        if exists {
            return Ok(newfd.as_raw() as usize);
        }
        return Err(KernelError::BadFd);
    }
    sys_dup3(ctx, oldfd, newfd, 0)
}

/// Applies Syscall User Dispatch to the syscall being entered. Returns `true`
/// when the syscall must not run, because `SIGSYS` was raised or the process
/// was killed.
async fn syscall_user_dispatch(ctx: &ProcessCtx) -> bool {
    let Some(sud) = ctx.shared().sud() else {
        return false;
    };
    let (nr, ip) = {
        let state = ctx.task().ctx.user();
        (state.orig_rax, state.rip)
    };
    if sud.bypasses(ip) {
        return false;
    }
    // Elysia's default restorer always returns, like Linux's vDSO sigreturn.
    const SYS_RT_SIGRETURN: u64 = 15;
    const SIGTRAMP_RET: u64 = crate::arch::x86_64::proc::SIGTRAMP_VA.value() as u64 + 7;
    if nr == SYS_RT_SIGRETURN && ip == SIGTRAMP_RET {
        return false;
    }

    let task = ctx.shared();
    if let Some(selector) = sud.selector() {
        let Ok(state) = copy_from_user(TUA::<u8>::from_value(selector as usize)).await else {
            crate::process::exit::kernel_exit_with_signal(task.clone(), SigId::SIGSEGV, true);
            return true;
        };
        match selector_verdict(state) {
            SelectorVerdict::Run => return false,
            SelectorVerdict::Dispatch => {}
            SelectorVerdict::Kill => {
                crate::process::exit::kernel_exit_with_signal(task.clone(), SigId::SIGSYS, true);
                return true;
            }
        }
    }

    // `rax` still holds the syscall number, as after Linux's rollback. The
    // signal is forced: a blocked or ignored `SIGSYS` kills the process.
    let blocked = task.sig_mask.load().contains(SigId::SIGSYS.into());
    let ignored = task
        .process
        .signals
        .lock_save_irq()
        .is_ignored(SigId::SIGSYS);
    if blocked || ignored {
        crate::process::exit::kernel_exit_with_signal(task.clone(), SigId::SIGSYS, true);
        return true;
    }
    let sigsys = u64::from(nr as u32) | (u64::from(AUDIT_ARCH_X86_64) << 32);
    *task.last_fault_info.lock_save_irq() = Some((SigId::SIGSYS, SYS_USER_DISPATCH, ip, sigsys));
    task.raise_task_signal(SigId::SIGSYS);
    true
}

/// Asynchronous Linux `x86_64` syscall dispatcher.
pub async fn handle_syscall(mut ctx: ProcessCtx) {
    let sc_start_tsc = crate::arch::x86_64::cpu_ops::rdtsc();
    ctx.task_mut().update_accounting(None);
    ctx.task_mut().in_syscall = true;
    // Dispatched syscalls are invisible to ptrace and seccomp, as on Linux.
    if syscall_user_dispatch(&ctx).await {
        ctx.task_mut().update_accounting(None);
        ctx.task_mut().in_syscall = false;
        return;
    }
    ptrace_stop(&ctx, TracePoint::SyscallEntry).await;

    let (nr, ip, arg1, arg2, arg3, arg4, arg5, arg6) = {
        let state = ctx.task().ctx.user();
        (
            state.orig_rax,
            state.rip,
            state.rdi,
            state.rsi,
            state.rdx,
            state.r10,
            state.r8,
            state.r9,
        )
    };

    let verdict = evaluate_seccomp(
        &ctx,
        SeccompData {
            raw_nr: nr,
            arch: AUDIT_ARCH_X86_64,
            ip,
            args: [arg1, arg2, arg3, arg4, arg5, arg6],
        },
    );
    match verdict {
        SeccompVerdict::Allow => {}
        SeccompVerdict::Errno(e) => {
            let ret_val = -(e as isize);
            ctx.task_mut().ctx.user_mut().rax = ret_val.cast_unsigned() as u64;
            ptrace_stop(&ctx, TracePoint::SyscallExit).await;
            ctx.task_mut().update_accounting(None);
            ctx.task_mut().in_syscall = false;
            return;
        }
        SeccompVerdict::Trap => {
            ctx.task()
                .process
                .deliver_signal(crate::process::thread_group::signal::SigId::SIGSYS);
            let ret_val = kern_err_to_syscall(KernelError::NotPermitted);
            ctx.task_mut().ctx.user_mut().rax = ret_val.cast_unsigned() as u64;
            ptrace_stop(&ctx, TracePoint::SyscallExit).await;
            ctx.task_mut().update_accounting(None);
            ctx.task_mut().in_syscall = false;
            return;
        }
        SeccompVerdict::KillThread | SeccompVerdict::KillProcess => {
            crate::process::exit::kernel_exit_with_signal(
                ctx.shared().clone(),
                crate::process::thread_group::signal::SigId::SIGSYS,
                true,
            );
            ctx.task_mut().update_accounting(None);
            ctx.task_mut().in_syscall = false;
            return;
        }
    }

    let res = match nr {
        // --- Core file I/O & descriptors ---
        0 => sys_read(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        1 => sys_write(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        2 => {
            sys_openat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
            )
            .await
        }
        3 => sys_close(&ctx, arg1.into()).await,
        4 => {
            sys_newfstatat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                0,
            )
            .await
        }
        5 => sys_fstat(&ctx, arg1.into(), TUA::from_value(arg2 as _)).await,
        6 => {
            sys_newfstatat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                AT_SYMLINK_NOFOLLOW,
            )
            .await
        }
        7 => sys_poll(&ctx, TUA::from_value(arg1 as _), arg2 as _, arg3 as _).await,
        8 => sys_lseek(&ctx, arg1.into(), arg2 as _, arg3 as _).await,
        9 => sys_mmap(&ctx, arg1, arg2, arg3, arg4, arg5.into(), arg6).await,
        10 => sys_mprotect(&ctx, VA::from_value(arg1 as _), arg2 as _, arg3 as _).await,
        11 => sys_munmap(&ctx, VA::from_value(arg1 as usize), arg2 as _).await,
        12 => sys_brk(&ctx, VA::from_value(arg1 as _))
            .await
            .map_err(|e| match e {}),
        13 => {
            sys_rt_sigaction(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        14 => {
            sys_rt_sigprocmask(
                &mut ctx,
                arg1 as _,
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        15 => {
            // Special case: sys_rt_sigreturn restores the pre-signal context directly.
            let ctx2 = unsafe { ctx.clone() };
            ctx.task_mut()
                .ctx
                .put_signal_work(Box::pin(ArchImpl::do_signal_return(ctx2)));
            return;
        }
        16 => sys_ioctl(&ctx, arg1.into(), arg2 as _, arg3 as _).await,
        17 => {
            sys_pread64(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        18 => {
            sys_pwrite64(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        19 => sys_readv(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        20 => sys_writev(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        21 => {
            sys_faccessat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                arg2 as _,
            )
            .await
        }
        22 => sys_pipe2(&ctx, TUA::from_value(arg1 as _), 0).await,
        23 => {
            sys_select(
                &ctx,
                arg1 as _,
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
                TUA::from_value(arg5 as _),
            )
            .await
        }
        24 => sys_sched_yield(&ctx).await,
        25 => {
            sys_mremap(
                &ctx,
                VA::from_value(arg1 as usize),
                arg2 as _,
                arg3 as _,
                arg4,
                VA::from_value(arg5 as usize),
            )
            .await
        }
        26 => sys_msync(&ctx, VA::from_value(arg1 as _), arg2 as _, arg3).await,
        27 => sys_mincore(&ctx, arg1, arg2 as _, TUA::from_value(arg3 as _)).await,
        28 => sys_madvise(&ctx, VA::from_value(arg1 as _), arg2 as _, arg3 as _).await,
        29 => sys_shmget(&ctx, arg1 as _, arg2 as _, arg3 as _),
        30 => sys_shmat(&ctx, arg1 as _, arg2 as _, arg3 as _),
        31 => sys_shmctl(&ctx, arg1 as _, arg2 as _, UA::from_value(arg3 as _)).await,
        32 => sys_dup(&ctx, arg1.into()),
        33 => sys_dup2(&ctx, arg1.into(), arg2.into()),
        34 => sys_pause(&ctx).await,
        35 => sys_nanosleep(TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        36 => sys_getitimer(&ctx, arg1 as _, TUA::from_value(arg2 as _)).await,
        37 => sys_alarm(&ctx, arg1 as _).await,
        38 => {
            sys_setitimer(
                &ctx,
                arg1 as _,
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        39 => sys_getpid(&ctx).map_err(|e| match e {}),
        40 => {
            sys_sendfile(
                &ctx,
                arg1.into(),
                arg2.into(),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        // --- Networking ---
        41 => sys_socket(&ctx, arg1 as _, arg2 as _, arg3 as _).await,
        42 => sys_connect(&ctx, arg1.into(), UA::from_value(arg2 as _), arg3 as _).await,
        43 => {
            sys_accept(
                &ctx,
                arg1.into(),
                UA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        44 => {
            sys_sendto(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                UA::from_value(arg5 as _),
                arg6 as _,
            )
            .await
        }
        45 => {
            sys_recvfrom(
                &ctx,
                arg1.into(),
                UA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                UA::from_value(arg5 as _),
                TUA::from_value(arg6 as _),
            )
            .await
        }
        46 => sys_sendmsg(&ctx, arg1.into(), UA::from_value(arg2 as _), arg3 as _).await,
        47 => sys_recvmsg(&ctx, arg1.into(), UA::from_value(arg2 as _), arg3 as _).await,
        48 => sys_shutdown(&ctx, arg1.into(), arg2 as _).await,
        49 => sys_bind(&ctx, arg1.into(), UA::from_value(arg2 as _), arg3 as _).await,
        50 => sys_listen(&ctx, arg1.into(), arg2 as _).await,
        51 => {
            sys_getsockname(
                &ctx,
                arg1.into(),
                UA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        52 => {
            sys_getpeername(
                &ctx,
                arg1.into(),
                UA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        53 => {
            sys_socketpair(
                &ctx,
                arg1 as _,
                arg2 as _,
                arg3 as _,
                UA::from_value(arg4 as _),
            )
            .await
        }
        54 => {
            sys_setsockopt(
                &ctx,
                arg1.into(),
                arg2 as _,
                arg3 as _,
                UA::from_value(arg4 as _),
                arg5 as _,
            )
            .await
        }
        55 => {
            sys_getsockopt(
                &ctx,
                arg1.into(),
                arg2 as _,
                arg3 as _,
                UA::from_value(arg4 as _),
                TUA::from_value(arg5 as _),
            )
            .await
        }
        // --- Process lifecycle ---
        56 => {
            // Linux x86_64 clone(flags=rdi, newsp=rsi, ptid=rdx, ctid=r10, tls=r8).
            sys_clone(
                &ctx,
                arg1 as _,
                UA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
                arg5 as _,
            )
            .await
        }
        57 => {
            // fork() -> clone(SIGCHLD, 0, 0, 0, 0)
            sys_clone(
                &ctx,
                SigId::SIGCHLD.user_id() as u32,
                UA::null(),
                TUA::from_value(0),
                TUA::from_value(0),
                0,
            )
            .await
        }
        58 => {
            // vfork() -> clone(CLONE_VFORK | CLONE_VM | SIGCHLD, 0, 0, 0, 0)
            let flags = (CloneFlags::CLONE_VFORK | CloneFlags::CLONE_VM).bits()
                | (SigId::SIGCHLD.user_id() as u32);
            sys_clone(
                &ctx,
                flags,
                UA::null(),
                TUA::from_value(0),
                TUA::from_value(0),
                0,
            )
            .await
        }
        59 => {
            sys_execve(
                &mut ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        60 => {
            sys_exit(&mut ctx, arg1 as _).await;
            assert!(sched::current_work().state.load(Ordering::Acquire) == TaskState::Finished);
            return;
        }
        61 => {
            sys_wait4(
                &ctx,
                arg1.cast_signed() as _,
                TUA::from_value(arg2 as _),
                arg3 as _,
                TUA::from_value(arg4 as _),
            )
            .await
        }
        62 => sys_kill(&ctx, arg1 as _, arg2.into()),
        63 => sys_uname(&ctx, TUA::from_value(arg1 as _)).await,
        64 => sys_semget(&ctx, arg1 as _, arg2 as _, arg3 as _),
        65 => sys_semop(&ctx, arg1 as _, UA::from_value(arg2 as _), arg3 as _).await,
        66 => sys_semctl(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _).await,
        67 => sys_shmdt(&ctx, arg1 as _).await,
        // --- Filesystem & metadata ---
        72 => sys_fcntl(&ctx, arg1.into(), arg2 as _, arg3 as _).await,
        73 => sys_flock(&ctx, arg1.into(), arg2 as _).await,
        74 => sys_fsync(&ctx, arg1.into()).await,
        75 => sys_fdatasync(&ctx, arg1.into()).await,
        76 => sys_truncate(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        77 => sys_ftruncate(&ctx, arg1.into(), arg2 as _).await,
        79 => sys_getcwd(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        80 => sys_chdir(&ctx, TUA::from_value(arg1 as _)).await,
        81 => sys_fchdir(&ctx, arg1.into()).await,
        82 => {
            sys_renameat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg2 as _),
            )
            .await
        }
        83 => {
            sys_mkdirat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                arg2 as _,
            )
            .await
        }
        84 => {
            sys_unlinkat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                AT_REMOVEDIR,
            )
            .await
        }
        85 => {
            let flags = (OpenFlags::O_CREAT | OpenFlags::O_WRONLY | OpenFlags::O_TRUNC).bits();
            sys_openat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                flags,
                arg2 as _,
            )
            .await
        }
        86 => {
            sys_linkat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg2 as _),
                0,
            )
            .await
        }
        87 => sys_unlinkat(&ctx, AT_FDCWD_RAW.into(), TUA::from_value(arg1 as _), 0).await,
        88 => {
            sys_symlinkat(
                &ctx,
                TUA::from_value(arg1 as _),
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg2 as _),
            )
            .await
        }
        89 => {
            sys_readlinkat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                arg3 as _,
            )
            .await
        }
        90 => {
            sys_fchmodat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                arg2 as _,
                0,
            )
            .await
        }
        91 => sys_fchmod(&ctx, arg1.into(), arg2 as _).await,
        92 => {
            sys_fchownat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
                0,
            )
            .await
        }
        93 => sys_fchown(&ctx, arg1.into(), arg2 as _, arg3 as _).await,
        94 => {
            sys_fchownat(
                &ctx,
                AT_FDCWD_RAW.into(),
                TUA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
                AT_SYMLINK_NOFOLLOW,
            )
            .await
        }
        95 => sys_umask(&ctx, arg1 as _).map_err(|e| match e {}),
        96 => sys_gettimeofday(TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        98 => sys_getrusage(&ctx, arg1.cast_signed() as _, TUA::from_value(arg2 as _)).await,
        99 => sys_sysinfo(TUA::from_value(arg1 as _)).await,
        101 => {
            sys_ptrace(
                &ctx,
                arg1 as _,
                arg2 as _,
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
            )
            .await
        }
        // --- Credentials & sessions ---
        102 => sys_getuid(&ctx).map_err(|e| match e {}),
        103 => {
            crate::kernel::kmsg::sys_syslog(
                &ctx,
                arg1 as _,
                elysia_lib::memory::address::UA::from_value(arg2 as _),
                arg3 as _,
            )
            .await
        }
        104 => sys_getgid(&ctx).map_err(|e| match e {}),
        105 => sys_setuid(&ctx, arg1 as _),
        106 => sys_setgid(&ctx, arg1 as _),
        107 => sys_geteuid(&ctx).map_err(|e| match e {}),
        108 => sys_getegid(&ctx).map_err(|e| match e {}),
        109 => sys_setpgid(&ctx, arg1 as _, Pgid(arg2 as _)),
        110 => sys_getppid(&ctx).map_err(|e| match e {}),
        111 => sys_getpgid(&ctx, 0),
        112 => sys_setsid(&ctx).await,
        113 => sys_setreuid(&ctx, arg1 as _, arg2 as _),
        114 => sys_setregid(&ctx, arg1 as _, arg2 as _),
        115 => {
            crate::process::creds::sys_getgroups(&ctx, arg1 as i32, TUA::from_value(arg2 as _))
                .await
        }
        116 => {
            crate::process::creds::sys_setgroups(&ctx, arg1 as i32, TUA::from_value(arg2 as _))
                .await
        }
        117 => sys_setresuid(&ctx, arg1 as _, arg2 as _, arg3 as _),
        118 => {
            sys_getresuid(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        119 => sys_setresgid(&ctx, arg1 as _, arg2 as _, arg3 as _),
        120 => {
            sys_getresgid(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        121 => sys_getpgid(&ctx, arg1 as _),
        122 => sys_setfsuid(&ctx, arg1 as _).map_err(|e| match e {}),
        123 => sys_setfsgid(&ctx, arg1 as _).map_err(|e| match e {}),
        124 => sys_getsid(&ctx).await,
        125 => sys_capget(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        126 => sys_capset(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        127 => sys_rt_sigpending(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        128 => {
            sys_rt_sigtimedwait(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        129 => sys_rt_sigqueueinfo(&ctx, arg1 as _, arg2.into(), UA::from_value(arg3 as _)).await,
        131 => sys_sigaltstack(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        135 => crate::process::prctl::sys_personality(&ctx, arg1),
        137 => sys_statfs(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        138 => sys_fstatfs(&ctx, arg1.into(), TUA::from_value(arg2 as _)).await,
        142 => sys_sched_setparam(&ctx, arg1 as _, TUA::from_value(arg2 as _)).await,
        143 => sys_sched_getparam(&ctx, arg1 as _, TUA::from_value(arg2 as _)).await,
        144 => sys_sched_setscheduler(&ctx, arg1 as _, arg2 as _, TUA::from_value(arg3 as _)).await,
        145 => sys_sched_getscheduler(arg1 as _),
        140 => crate::process::prctl::sys_getpriority(&ctx, arg1 as _, arg2 as _),
        141 => crate::process::prctl::sys_setpriority(&ctx, arg1 as _, arg2 as _, arg3 as _),
        146 => sys_sched_get_priority_max(arg1 as _),
        147 => sys_sched_get_priority_min(arg1 as _),
        151 => sys_mlockall(&ctx, arg1 as _),
        152 => sys_munlockall(&ctx),
        155 => sys_pivot_root(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        157 => sys_prctl(&mut ctx, arg1 as _, arg2, arg3, arg4, arg5).await,
        158 => sys_arch_prctl(&mut ctx, arg1, arg2).await,
        160 => {
            sys_prlimit64(
                &ctx,
                0,
                arg1 as _,
                TUA::from_value(arg2 as _),
                TUA::from_value(0),
            )
            .await
        }
        161 => sys_chroot(&ctx, TUA::from_value(arg1 as _)).await,
        162 => sys_sync(&ctx).await,
        164 => sys_settimeofday(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        165 => {
            sys_mount(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
                TUA::from_value(arg5 as _),
            )
            .await
        }
        166 => sys_umount2(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        167 => sys_swapon(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        168 => sys_swapoff(&ctx, TUA::from_value(arg1 as _)).await,
        169 => sys_reboot(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _).await,
        170 => sys_sethostname(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        171 => sys_setdomainname(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        186 => sys_gettid(&ctx).map_err(|e| match e {}),
        // --- Extended attributes ---
        188 => {
            sys_setxattr(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        189 => {
            sys_lsetxattr(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        190 => {
            sys_fsetxattr(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        191 => {
            sys_getxattr(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        192 => {
            sys_lgetxattr(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        193 => {
            sys_fgetxattr(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        194 => {
            sys_listxattr(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                arg3 as _,
            )
            .await
        }
        195 => {
            sys_llistxattr(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                arg3 as _,
            )
            .await
        }
        196 => sys_flistxattr(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        197 => sys_removexattr(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        198 => sys_lremovexattr(&ctx, TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        199 => sys_fremovexattr(&ctx, arg1.into(), TUA::from_value(arg2 as _)).await,
        // --- Signals, futex, scheduling, clocks ---
        200 => sys_tkill(&ctx, arg1 as _, arg2.into()),
        201 => sys_time(TUA::from_value(arg1 as _)).await,
        202 => {
            sys_futex(
                &ctx,
                TUA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
                TUA::from_value(arg4 as _),
                TUA::from_value(arg5 as _),
                arg6 as _,
            )
            .await
        }
        203 => sys_sched_setaffinity(&ctx, arg1 as _, arg2 as _, TUA::from_value(arg3 as _)).await,
        204 => sys_sched_getaffinity(&ctx, arg1 as _, arg2 as _, TUA::from_value(arg3 as _)).await,
        213 => sys_epoll_create1(&ctx, 0).await, // epoll_create
        217 => sys_getdents64(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        218 => sys_set_tid_address(&mut ctx, TUA::from_value(arg1 as _)),
        220 => {
            sys_semtimedop(
                &ctx,
                arg1 as _,
                UA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        221 => Ok(0), // fadvise64 no-op
        222 => sys_timer_create(&ctx, arg1 as _, arg2 as _, arg3 as _).await,
        223 => sys_timer_settime(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _).await,
        224 => sys_timer_gettime(&ctx, arg1 as _, UA::from_value(arg2 as _)).await,
        225 => sys_timer_getoverrun(&ctx, arg1 as _),
        226 => sys_timer_delete(&ctx, arg1 as _),
        227 => sys_clock_settime(arg1 as _, TUA::from_value(arg2 as _)).await,
        228 => sys_clock_gettime(&ctx, arg1 as _, TUA::from_value(arg2 as _)).await,
        229 => sys_clock_getres(arg1 as _, TUA::from_value(arg2 as _)).await,
        230 => {
            sys_clock_nanosleep(
                arg1 as _,
                arg2 as _,
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
            )
            .await
        }
        231 => {
            sys_exit_group(&ctx, arg1 as _).await;
            assert!(sched::current_work().state.load(Ordering::Acquire) == TaskState::Finished);
            return;
        }
        232 => {
            sys_epoll_pwait(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                TUA::from_value(0),
                0,
            )
            .await
        }
        233 => {
            sys_epoll_ctl(
                &ctx,
                arg1.into(),
                arg2 as _,
                arg3.into(),
                TUA::from_value(arg4 as _),
            )
            .await
        }
        234 => sys_tgkill(&ctx, arg1 as _, arg2 as _, arg3.into()),
        239 => {
            crate::memory::mempolicy::sys_get_mempolicy(
                &ctx,
                TUA::from_value(arg1 as _),
                UA::from_value(arg2 as _),
                arg3 as _,
                UA::from_value(arg4 as _),
                arg5,
            )
            .await
        }
        247 => {
            sys_waitid(
                &ctx,
                arg1 as _,
                arg2 as _,
                TUA::from_value(arg3 as _),
                arg4 as _,
                TUA::from_value(arg5 as _),
            )
            .await
        }
        253 => sys_inotify_init1(&ctx, 0).await,
        254 => {
            sys_inotify_add_watch(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await
        }
        255 => sys_inotify_rm_watch(&ctx, arg1.into(), arg2 as i32).await,
        // --- Modern *at syscalls ---
        257 => {
            sys_openat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        248 => {
            crate::process::prctl::sys_add_key(
                &ctx,
                TUA::from_value(arg1 as _),
                TUA::from_value(arg2 as _),
                UA::from_value(arg3 as _),
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        250 => {
            crate::process::prctl::sys_keyctl(
                &ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _, arg5 as _,
            )
            .await
        }
        251 => Ok(0), // ioprio_set no-op
        252 => Ok(0), // ioprio_get -> IOPRIO_CLASS_NONE
        258 => sys_mkdirat(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        259 => {
            sys_mknodat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        260 => {
            sys_fchownat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        262 => {
            sys_newfstatat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        263 => sys_unlinkat(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        264 => {
            sys_renameat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3.into(),
                TUA::from_value(arg4 as _),
            )
            .await
        }
        265 => {
            sys_linkat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3.into(),
                TUA::from_value(arg4 as _),
                arg5 as _,
            )
            .await
        }
        266 => {
            sys_symlinkat(
                &ctx,
                TUA::from_value(arg1 as _),
                arg2.into(),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        267 => {
            sys_readlinkat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        268 => {
            sys_fchmodat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        269 => sys_faccessat(&ctx, arg1.into(), TUA::from_value(arg2 as _), arg3 as _).await,
        270 => {
            sys_pselect6(
                &ctx,
                arg1 as _,
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
                TUA::from_value(arg5 as _),
                TUA::from_value(arg6 as _),
            )
            .await
        }
        271 => {
            sys_ppoll(
                &ctx,
                TUA::from_value(arg1 as _),
                arg2 as _,
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
                arg5 as _,
            )
            .await
        }
        272 => sys_unshare(&ctx, arg1 as _).await,
        273 => sys_set_robust_list(&mut ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        274 => {
            sys_get_robust_list(
                &ctx,
                arg1 as _,
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
            )
            .await
        }
        275 => {
            sys_splice(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3.into(),
                TUA::from_value(arg4 as _),
                arg5 as _,
                arg6 as _,
            )
            .await
        }
        280 => {
            sys_utimensat(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        281 => {
            sys_epoll_pwait(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                TUA::from_value(arg5 as _),
                arg6 as _,
            )
            .await
        }
        283 => sys_timerfd_create(&ctx, arg1 as _, arg2 as _).await,
        284 => sys_eventfd2(&ctx, arg1 as _, 0).await,
        285 => sys_fallocate(&ctx, arg1.into(), arg2 as _, arg3 as _, arg4 as _).await,
        286 => {
            sys_timerfd_settime(
                &ctx,
                arg1.into(),
                arg2 as _,
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
            )
            .await
        }
        287 => sys_timerfd_gettime(&ctx, arg1.into(), TUA::from_value(arg2 as _)).await,
        288 => {
            sys_accept4(
                &ctx,
                arg1.into(),
                UA::from_value(arg2 as _),
                TUA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        289 => {
            sys_signalfd4(
                &ctx,
                arg1 as _,
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        290 => sys_eventfd2(&ctx, arg1 as _, arg2 as _).await,
        291 => sys_epoll_create1(&ctx, arg1 as _).await,
        292 => sys_dup3(&ctx, arg1.into(), arg2.into(), arg3 as _),
        293 => sys_pipe2(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        294 => sys_inotify_init1(&ctx, arg1 as _).await,
        295 => {
            sys_preadv(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        296 => {
            sys_pwritev(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        297 => sys_rt_tgsigqueueinfo(
            &ctx,
            arg1 as _,
            arg2 as _,
            arg3.into(),
            UA::from_value(arg4 as _),
        ),
        298 => {
            crate::kernel::perf::sys_perf_event_open(
                &ctx,
                TUA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        302 => {
            sys_prlimit64(
                &ctx,
                arg1 as _,
                arg2 as _,
                TUA::from_value(arg3 as _),
                TUA::from_value(arg4 as _),
            )
            .await
        }
        303 => sys_name_to_handle_at(),
        306 => sys_syncfs(&ctx, arg1.into()).await,
        307 => {
            sys_sendmmsg(
                &ctx,
                arg1.into(),
                UA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        308 => sys_setns(&ctx, arg1.into(), arg2 as _).await,
        309 => sys_getcpu(TUA::from_value(arg1 as _), TUA::from_value(arg2 as _)).await,
        310 => {
            sys_process_vm_readv(
                arg1 as _,
                TUA::from_value(arg2 as _),
                arg3 as _,
                TUA::from_value(arg4 as _),
                arg5 as _,
                arg6 as _,
            )
            .await
        }
        311 => {
            sys_process_vm_writev(
                arg1 as _,
                TUA::from_value(arg2 as _),
                arg3 as _,
                TUA::from_value(arg4 as _),
                arg5 as _,
                arg6 as _,
            )
            .await
        }
        314 => sys_sched_setattr(&ctx, arg1 as _, TUA::from_value(arg2 as _), arg3 as _).await,
        315 => {
            sys_sched_getattr(
                &ctx,
                arg1 as _,
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        316 => {
            sys_renameat2(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3.into(),
                TUA::from_value(arg4 as _),
                arg5 as _,
            )
            .await
        }
        317 => sys_seccomp(&ctx, arg1 as _, arg2 as _, arg3 as _).await,
        318 => sys_getrandom(TUA::from_value(arg1 as _), arg2 as _, arg3 as _).await,
        319 => sys_memfd_create(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        321 => {
            crate::kernel::bpf::sys_bpf(&ctx, arg1 as _, UA::from_value(arg2 as _), arg3 as _).await
        }
        323 => sys_userfaultfd(&ctx, arg1 as _),
        326 => {
            sys_copy_file_range(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3.into(),
                TUA::from_value(arg4 as _),
                arg5 as _,
                arg6 as _,
            )
            .await
        }
        327 => {
            sys_preadv2(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        328 => {
            sys_pwritev2(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                arg5 as _,
            )
            .await
        }
        329 => {
            sys_pkey_mprotect(
                &ctx,
                VA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        330 => sys_pkey_alloc(arg1 as _, arg2 as _),
        331 => sys_pkey_free(arg1 as _),
        332 => {
            sys_statx(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
                TUA::from_value(arg5 as _),
            )
            .await
        }
        334 => Err(KernelError::NotSupported), // rseq -> glibc falls back cleanly
        424 => {
            sys_pidfd_send_signal(
                &ctx,
                arg1.into(),
                arg2.into(),
                UA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        312 | 425..=427 | 443 => Err(KernelError::NotSupported), // kcmp, io_uring_*, quotactl_fd
        429 => sys_move_mount(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _, arg5 as _).await,
        430 => sys_fsopen(&ctx, TUA::from_value(arg1 as _), arg2 as _).await,
        431 => sys_fsconfig(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _, arg5 as _).await,
        432 => sys_fsmount(&ctx, arg1 as _, arg2 as _, arg3 as _).await,
        433 => sys_fspick(&ctx, arg1 as _, arg2 as _, arg3 as _).await,
        434 => sys_pidfd_open(&ctx, arg1 as _, arg2 as _).await,
        435 => Err(KernelError::NotSupported), // clone3 -> libc falls back to clone(2)
        436 => sys_close_range(&ctx, arg1.into(), arg2.into(), arg3 as _).await,
        439 => {
            sys_faccessat2(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        440 => Ok(0), // process_madvise no-op
        441 => {
            sys_epoll_pwait2(
                &ctx,
                arg1.into(),
                TUA::from_value(arg2 as _),
                arg3 as _,
                TUA::from_value(arg4 as _),
                TUA::from_value(arg5 as _),
                arg6 as _,
            )
            .await
        }
        444 => {
            crate::process::landlock::create(&ctx, UA::from_value(arg1 as _), arg2 as _, arg3 as _)
                .await
        }
        445 => {
            crate::process::landlock::add(
                &ctx,
                arg1.into(),
                arg2 as _,
                UA::from_value(arg3 as _),
                arg4 as _,
            )
            .await
        }
        446 => crate::process::landlock::restrict(&ctx, arg1.into(), arg2 as _).await,
        449 => {
            sys_futex_waitv(
                &ctx,
                TUA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
                TUA::from_value(arg4 as _),
                arg5 as _,
            )
            .await
        }
        428 => sys_open_tree(&ctx, arg1 as _, arg2 as _, arg3 as _).await,
        437 => sys_openat2(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _).await,
        442 => sys_mount_setattr(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _, arg5 as _).await,
        447 => sys_memfd_secret(&ctx, arg1 as _),
        452 => sys_fchmodat2(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _).await,
        454 => sys_futex_wake(&ctx, arg1, arg2, arg3 as _, arg4 as _),
        455 => {
            sys_futex_wait(
                &ctx,
                arg1,
                arg2,
                arg3,
                arg4 as _,
                TUA::from_value(arg5 as _),
                arg6 as _,
            )
            .await
        }
        456 => {
            sys_futex_requeue(
                &ctx,
                TUA::from_value(arg1 as _),
                arg2 as _,
                arg3 as _,
                arg4 as _,
            )
            .await
        }
        457 => sys_listmount(&ctx, arg1 as _, arg2 as _, arg3 as _, arg4 as _).await,
        462 => sys_mseal(&ctx, VA::from_value(arg1 as _), arg2 as _, arg3 as _),
        463 => {
            sys_setxattrat(
                &ctx,
                [
                    arg1 as _, arg2 as _, arg3 as _, arg4 as _, arg5 as _, arg6 as _,
                ],
            )
            .await
        }
        464 => {
            sys_getxattrat(
                &ctx,
                [
                    arg1 as _, arg2 as _, arg3 as _, arg4 as _, arg5 as _, arg6 as _,
                ],
            )
            .await
        }
        _ => {
            use core::sync::atomic::{AtomicU64, Ordering};
            const TRACKED_SYSCALLS: usize = 512;
            const UNHANDLED_INITIAL_BURST: u64 = 5;
            const UNHANDLED_SUMMARY_INTERVAL: u64 = 1000;
            static UNHANDLED_COUNTS: [AtomicU64; TRACKED_SYSCALLS + 1] =
                [const { AtomicU64::new(0) }; TRACKED_SYSCALLS + 1];
            let slot = (nr as usize).min(TRACKED_SYSCALLS);
            let count = UNHANDLED_COUNTS[slot].fetch_add(1, Ordering::Relaxed) + 1;
            if count <= UNHANDLED_INITIAL_BURST {
                debug!(
                    "Unhandled x86_64 syscall nr={nr} at RIP=0x{:x}",
                    ctx.task().ctx.user().rip
                );
            } else if (count - UNHANDLED_INITIAL_BURST).is_multiple_of(UNHANDLED_SUMMARY_INTERVAL) {
                debug!(
                    "Unhandled x86_64 syscall nr={nr} suppressed {} repeats (total={count}, last RIP=0x{:x})",
                    UNHANDLED_SUMMARY_INTERVAL - 1,
                    ctx.task().ctx.user().rip
                );
            }
            Err(KernelError::NotSupported)
        }
    };

    let ret_val = match res {
        Ok(v) => v as isize,
        Err(e) => kern_err_to_syscall(e),
    };

    if crate::arch::x86_64::debug::trace_syscalls_enabled() {
        log::info!(
            "[trace-syscalls] pid={} tid={} cpu={} nr={} (0x{:x}, 0x{:x}, 0x{:x}) -> {}",
            ctx.task().process.tgid.value(),
            ctx.task().tid.value(),
            <crate::arch::x86_64::X86_64 as elysia_lib::CpuOps>::id(),
            nr,
            arg1,
            arg2,
            arg3,
            ret_val,
        );
    }

    ctx.task_mut().ctx.user_mut().rax = ret_val.cast_unsigned() as u64;
    let sc_elapsed_ns = elysia_lib::arch::x86_64::tsc::cycles_to_ns_sat(
        crate::arch::x86_64::cpu_ops::rdtsc().saturating_sub(sc_start_tsc),
        crate::drivers::timer::x86_64_apic::tsc_freq_hz(),
    );
    crate::kernel::perf::record_syscall_latency_ns(sc_elapsed_ns);
    ptrace_stop(&ctx, TracePoint::SyscallExit).await;
    ctx.task_mut().update_accounting(None);
    ctx.task_mut().in_syscall = false;
}
