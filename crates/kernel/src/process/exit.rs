use super::{
    TASK_LIST, Task,
    ptrace::{TracePoint, ptrace_stop},
    thread_group::{ProcessState, Tgid, ThreadGroup, signal::SigId, wait::ChildState},
    threading::futex::{self, key::FutexKey},
};
use crate::clock::syscalls::itimer::cleanup_itimers;
use crate::memory::uaccess::copy_to_user;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sched::{self};
use alloc::vec::Vec;
use exit_state::{
    ExitParentStep, GroupExitDecision, ThreadExitDecision, decide_group_exit, decide_thread_exit,
    is_live_peer_task, next_exit_parent_step,
};
use log::{debug, warn};
use ringbuf::Arc;

pub fn do_exit_group(task: &Arc<Task>, exit_code: ChildState) {
    let process = Arc::clone(&task.process);

    if process.tgid.is_init() {
        crate::drivers::fs::zfs::sync_all_mounted_zfs();
        #[cfg(target_arch = "x86_64")]
        if let ChildState::NormalExit { code } = exit_code {
            log::info!("Init process (PID 1) exited cleanly with status {code}");
            crate::arch::x86_64::serial::write_fmt(format_args!("ELYSIA_EXIT={code}\n"));
            <crate::arch::ArchImpl as crate::arch::Arch>::power_off();
        }
        #[cfg(target_arch = "aarch64")]
        if let ChildState::NormalExit { code: 0 } = exit_code {
            log::info!("Init process (PID 1) exited cleanly with status 0");
            <crate::arch::ArchImpl as crate::arch::Arch>::power_off();
        }
        panic!("Attempted to kill init: {exit_code:?}");
    }

    let parent = process
        .parent
        .lock_save_irq()
        .as_ref()
        .and_then(|x| x.upgrade())
        .unwrap();

    {
        let mut process_state = process.state.lock_save_irq();

        // Check if we're already exiting (e.g., two threads call exit_group at
        // once)
        if decide_group_exit(*process_state == ProcessState::Running)
            == GroupExitDecision::FinishThreadOnly
        {
            // We're already on our way out. Just kill this thread.
            drop(process_state);
            drop(task.fd_table.release_and_drain());
            sched::current_work().state.finish();
            return;
        }

        // It's our job to tear it all down. Mark the process as exiting.
        *process_state = ProcessState::Exiting;
    }

    // Detach all group threads from TASK_LIST so Waker-pinned tasks never show `<defunct>`,
    // and wake siblings with SIGKILL while still non-Finished so their executors drop
    // `kernel_work` (releasing WaitGuards, mutexes, and open-file refs) on their own CPUs.
    let (group_tids, siblings_to_wake): (Vec<_>, Vec<_>) = {
        let mut tasks = process.tasks.lock_save_irq();
        let tids: Vec<_> = tasks.keys().copied().collect();
        let mut others = Vec::new();
        for other in tasks.values().filter_map(|w| w.upgrade()) {
            cleanup_itimers(&other);
            if other.tid != task.tid {
                other
                    .pending_signals
                    .insert(crate::process::thread_group::signal::SigSet::SIGKILL);
                others.push(other);
            }
        }
        tasks.clear();
        (tids, others)
    };
    let mut list = TASK_LIST.lock_save_irq();
    for tid in &group_tids {
        list.remove(tid);
    }
    list.remove(&task.descriptor().tid());
    drop(list);
    if let Some(ns) = task.pid_ns.as_ref() {
        let mut ns_guard = ns.lock_save_irq();
        for tid in &group_tids {
            ns_guard.unregister_task(tid.value());
        }
        ns_guard.unregister_task(task.descriptor().tid().value());
    }
    // Detach from cgroup.procs / populated / pids.current immediately on exit so
    // a lingering Arc<ThreadGroup> never pins dead PIDs in systemd/nix-daemon views.
    crate::drivers::fs::cgroup::unregister_thread_group(process.tgid);
    // Wake signaled siblings so executors promptly drop their futures and pinned refs.
    for other in &siblings_to_wake {
        crate::sched::waker::create_waker(Arc::clone(other)).wake();
    }

    // Close the exiting thread group's fd table immediately (outside the lock) so
    // pipe/socket peers observe EOF/POLLHUP even if a sibling Task Arc is still
    // pinned in a Waker queue.
    if process
        .has_posix_locks
        .load(core::sync::atomic::Ordering::Acquire)
    {
        crate::fs::syscalls::flock::release_process_locks(process.tgid.value().into());
    }
    let closed_files = task.fd_table.release_and_drain();
    drop(closed_files);
    for other in &siblings_to_wake {
        let sibling_files = other.fd_table.release_and_drain();
        drop(sibling_files);
    }

    // If this process was created with `CLONE_VFORK`, the parent may resume as
    // soon as we are guaranteed not to run in the shared address space again.
    process.complete_vfork();

    // Auto-reap any ephemeral Elysia-ZFS container DatasetLeases and OCI sandboxes held by this TGID.
    crate::kernel::security_wire::reap_owner_leases(process.tgid.value());
    crate::kernel::security_wire::reap_owner_sandboxes(process.tgid.value());

    // Reparent children to `init`
    {
        let mut our_children = process.children.lock_save_irq();

        let init = ThreadGroup::get(Tgid::init()).expect("Could not find init process");

        let mut init_children = init.children.lock_save_irq();

        let mut our_children: Vec<_> = core::mem::take(&mut *our_children).into_iter().collect();

        for (tgid, our_child) in our_children.drain(..) {
            *our_child.parent.lock_save_irq() = Some(Arc::downgrade(&init));

            init_children.insert(tgid, our_child);
        }
    }

    // Notify before unlink so wait4 never observes empty children with no exit event.
    let _ = (
        ExitParentStep::NotifyChildState,
        next_exit_parent_step(false),
    );
    let exit_ticks = crate::clock::syscalls::gettime::load_tg_cpu_ticks(&process)
        .saturating_add(process.child_notifiers.reaped_children_ticks());
    parent.child_notifiers.child_update_with_rusage(
        task.descriptor().tgid(),
        exit_code,
        exit_ticks,
    );
    let _ = next_exit_parent_step(true);
    parent.children.lock_save_irq().remove(&process.tgid);

    process.exited.update(|exited| {
        *exited = true;
        elysia_lib::sync::condvar::WakeupType::All
    });

    parent.deliver_signal(SigId::SIGCHLD);

    // 5. This thread is now finished.
    sched::current_work().state.finish();

    // NOTE: that the scheduler will never execute the task again since it's
    // state is set to Finished.
}

pub fn kernel_exit_with_signal(task: Arc<Task>, signal: SigId, core: bool) {
    do_exit_group(&task, ChildState::SignalExit { signal, core });
}

pub async fn sys_exit_group(ctx: &ProcessCtx, exit_code: usize) {
    ptrace_stop(ctx, TracePoint::Exit).await;

    let proc_vm = ctx.shared().vm.shared_vm();
    if let Err(err) = crate::memory::mmap::sync_all_shared_file_vmas(&proc_vm).await {
        warn!("exit_group: MAP_SHARED writeback failed: {err:?}");
    }

    do_exit_group(
        ctx.shared(),
        ChildState::NormalExit {
            code: exit_code as _,
        },
    );
}

pub async fn sys_exit(ctx: &mut ProcessCtx, exit_code: usize) {
    // Honour CLONE_CHILD_CLEARTID: clear the user TID word and futex-wake any waiters.
    let ptr = ctx.task_mut().child_tid_ptr.take();

    ptrace_stop(ctx, TracePoint::Exit).await;

    if let Some(ptr) = ptr {
        // Best-effort clear matching Linux mm_release(): an unmapped or invalid
        // user address must never abort task exit before TaskState::Finished.
        if copy_to_user(ptr, 0u32).await.is_err() {
            debug!("Failed to clear child_tid_ptr on sys_exit");
        } else if let Ok(key) = FutexKey::new_shared(ctx, ptr) {
            futex::wake_key(1, key, u32::MAX);
        } else {
            warn!("Failed to get futex wake key on sys_exit");
        }
    }

    let task = ctx.shared();
    let process = Arc::clone(&task.process);
    // Scope `tasks_lock` strictly inside a block so the `!Send`
    // `SpinLockIrqGuard` cannot be captured across `.await` below.
    let escalate_to_group_exit = {
        let mut tasks_lock = process.tasks.lock_save_irq();

        let live_tasks = tasks_lock
            .values()
            .filter(|t| {
                t.upgrade()
                    .is_some_and(|w| is_live_peer_task(true, w.state.is_finished()))
            })
            .count();

        let exiting_tid = task.descriptor().tid();
        TASK_LIST.lock_save_irq().remove(&exiting_tid);
        if let Some(ns) = task.pid_ns.as_ref() {
            ns.lock_save_irq().unregister_task(exiting_tid.value());
        }

        let escalate =
            elysia_lib::memory::proc_vm::shared_writeback::shared_file_flush_needed_for_exit(
                decide_thread_exit(live_tasks) == ThreadExitDecision::EscalateToGroupExit,
            );
        if !escalate {
            // Mark our own state as finished.
            sched::current_work().state.finish();

            // Remove ourself from the process's thread list.
            tasks_lock.remove(&task.tid);
        }
        escalate
    };

    if escalate_to_group_exit {
        // We are the last task. This is equivalent to an exit_group. The exit
        // code for an implicit exit_group is often 0.
        let proc_vm = task.vm.shared_vm();
        if let Err(err) = crate::memory::mmap::sync_all_shared_file_vmas(&proc_vm).await {
            warn!("exit: MAP_SHARED writeback failed: {err:?}");
        }

        // NOTE: We don't need to worry about a race condition here. Since
        // we've established we're the only thread and we're executing a
        // sys_exit, there can absolutely be no way that a new thread can be
        // spawned on this process while the thread_lock is released.
        do_exit_group(
            task,
            ChildState::NormalExit {
                code: exit_code as _,
            },
        );
    } else {
        // Release this exiting thread's descriptor table ownership (idempotent).
        drop(task.fd_table.release_and_drain());

        // 3. This thread stops executing forever. The task struct will be
        // deallocated when the last Arc<Task> is dropped (e.g., by the
        // scheduler).
    }
}
