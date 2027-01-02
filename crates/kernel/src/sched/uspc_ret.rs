use super::{current_work, current_work_waker, schedule, yield_requested};
use crate::{
    arch::{Arch, ArchImpl},
    process::{
        ctx::UserCtx,
        exit::kernel_exit_with_signal,
        thread_group::{
            ProcessState,
            signal::{SigId, SigSet, ksigaction::KSignalAction},
            wait::ChildState,
        },
    },
    sched::syscall_ctx::ProcessCtx,
};
use core::{ptr, sync::atomic::Ordering, task::Poll};

enum State {
    PickNewTask,
    ProcessKernelWork,
    ReturnToUserspace,
}

fn has_pending_signals(task: &crate::process::Task, signals: SigSet) -> bool {
    task.pending_signals.load().intersects(signals)
        || task.process.pending_signals.load().intersects(signals)
}

/// Prepares return to userspace with a valid `frame`; halts idle CPUs in-kernel.
pub fn dispatch_userspace_task(frame: *mut UserCtx) {
    let mut state = State::PickNewTask;
    let mut process_checked_running = false;

    // SAFETY: Access is exclusive since we're not polling any futures.
    let mut ctx = unsafe { ProcessCtx::from_current() };

    'dispatch: loop {
        match state {
            State::PickNewTask => {
                // Drain deferred network IRQ polling outside hard-IRQ context before scheduling.
                crate::net::poll_if_pending();
                // Pick a new task, potentially context switching to a new task.
                schedule();
                // SAFETY: As above.
                ctx = unsafe { ProcessCtx::from_current() };
                process_checked_running = false;
                state = State::ProcessKernelWork;
            }
            State::ProcessKernelWork => {
                // First, let's handle signals. If there is any scheduled signal
                // work (this has to be async to handle faults, etc).
                let signal_work = ctx.task_mut().ctx.take_signal_work();
                let is_idle = ctx.task().is_idle_task();

                if let Some(mut signal_work) = signal_work {
                    if is_idle {
                        panic!("Signal processing for idle task");
                    }

                    match signal_work
                        .as_mut()
                        .poll(&mut core::task::Context::from_waker(&current_work_waker()))
                    {
                        Poll::Ready(Ok(restored)) => {
                            // Signal actioning is complete. Return to userspace.
                            unsafe { ptr::copy_nonoverlapping(&raw const restored, frame, 1) };
                            return;
                        }
                        Poll::Ready(Err(_)) => {
                            // If we errored, then we *cannot* progress the task.
                            // Delivery of the signal failed. Force the process to
                            // terminate.
                            kernel_exit_with_signal(ctx.shared().clone(), SigId::SIGSEGV, true);

                            // Look for another task, this one is now dead.
                            state = State::PickNewTask;
                            continue;
                        }
                        Poll::Pending => {
                            ctx.task_mut().ctx.put_signal_work(signal_work);
                            state = if current_work().state.try_pending_sleep() {
                                State::PickNewTask
                            } else {
                                State::ProcessKernelWork
                            };
                            continue;
                        }
                    }
                }

                // Now let's handle any kernel work that's been spawned for this task.
                let kern_work = ctx.task_mut().ctx.take_kernel_work();
                if let Some(mut kern_work) = kern_work {
                    if is_idle {
                        panic!("Idle process should never have kernel work");
                    }

                    match kern_work
                        .as_mut()
                        .poll(&mut core::task::Context::from_waker(&current_work_waker()))
                    {
                        Poll::Ready(()) => {
                            if current_work().state.load(Ordering::Acquire).is_finished()
                                || *ctx.task().process.state.lock_save_irq()
                                    == ProcessState::Exiting
                            {
                                current_work().state.finish();
                                state = State::PickNewTask;
                                continue;
                            }
                            process_checked_running = true;
                            state = if yield_requested() {
                                State::PickNewTask
                            } else {
                                State::ProcessKernelWork
                            };
                            continue;
                        }
                        Poll::Pending => {
                            if *ctx.task().process.state.lock_save_irq()
                                == crate::process::thread_group::ProcessState::Exiting
                            {
                                // Drop `kern_work` immediately to release WaitGuards/mutexes.
                                drop(kern_work);
                                current_work().state.finish();
                                state = State::PickNewTask;
                                continue;
                            }
                            ctx.task_mut().ctx.put_kernel_work(kern_work);
                            state = if current_work().state.try_pending_sleep() {
                                State::PickNewTask
                            } else {
                                State::ProcessKernelWork
                            };
                            continue;
                        }
                    }
                }
                if !is_idle
                    && !process_checked_running
                    && *ctx.task().process.state.lock_save_irq()
                        == crate::process::thread_group::ProcessState::Exiting
                {
                    current_work().state.finish();
                    state = State::PickNewTask;
                    continue;
                }
                match sched_state::decide_idle_step(
                    is_idle,
                    crate::sched::has_pending_runnable_work(),
                ) {
                    sched_state::IdleAction::SleepUntilIrq => {
                        ArchImpl::idle_wait_for_irq();
                        state = State::PickNewTask;
                        continue;
                    }
                    sched_state::IdleAction::Reschedule => {
                        state = State::PickNewTask;
                        continue;
                    }
                    sched_state::IdleAction::ReturnToUser => {}
                }

                let recovered = if ctx.shared().has_recovered_ctx.is_set() {
                    let mut fr = ctx.shared().fault_recovery.lock_save_irq();
                    let r = fr.pending_recovered_ctx.take();
                    ctx.shared().has_recovered_ctx.clear();
                    r
                } else {
                    None
                };
                if let Some(recovered) = recovered {
                    *ctx.task_mut().ctx.user_mut() = recovered;
                }

                while let Some(signal) = ctx.task().take_signal() {
                    process_checked_running = false;
                    let mut ptrace = ctx.task().ptrace.lock_save_irq();
                    if ptrace.trace_signal(signal, ctx.task().ctx.user()) {
                        ptrace.set_waker(current_work_waker());
                        ptrace.notify_tracer_of_trap(ctx.shared());
                        drop(ptrace);

                        while !current_work().state.try_pending_stop() {
                            let still_stopped = ctx.task().ptrace.lock_save_irq().is_stopped();
                            let exiting =
                                *ctx.task().process.state.lock_save_irq() == ProcessState::Exiting;
                            if !still_stopped
                                || exiting
                                || has_pending_signals(ctx.shared(), SigSet::SIGKILL)
                            {
                                state = State::ProcessKernelWork;
                                continue 'dispatch;
                            }
                        }
                        state = State::PickNewTask;
                        continue 'dispatch;
                    }
                    drop(ptrace);

                    let sigaction = ctx
                        .task()
                        .process
                        .signals
                        .lock_save_irq()
                        .action_signal(signal);

                    match sigaction {
                        // Signal ignored, look for another.
                        None => continue,
                        Some(KSignalAction::Term | KSignalAction::Core) => {
                            // Terminate the process, and find a new task.
                            kernel_exit_with_signal(ctx.shared().clone(), signal, false);

                            state = State::PickNewTask;
                            continue 'dispatch;
                        }
                        Some(KSignalAction::Stop) => {
                            // Default action: stop (suspend) the entire process.
                            let process = &ctx.task().process;

                            // Notify the parent that we have stopped (SIGCHLD).
                            if let Some(parent) = process
                                .parent
                                .lock_save_irq()
                                .as_ref()
                                .and_then(|p| p.upgrade())
                            {
                                parent
                                    .child_notifiers
                                    .child_update(process.tgid, ChildState::Stop { signal });

                                parent.deliver_signal(SigId::SIGCHLD);
                            }

                            let stop_abort = SigSet::SIGKILL.union(SigSet::SIGCONT);
                            let tasks: alloc::vec::Vec<_> = process
                                .tasks
                                .lock_save_irq()
                                .values()
                                .filter_map(|w| w.upgrade())
                                .collect();
                            let mut aborted = false;
                            for thr in tasks {
                                while !thr.state.try_pending_stop() {
                                    if *process.state.lock_save_irq() == ProcessState::Exiting
                                        || thr.pending_signals.load().intersects(stop_abort)
                                        || has_pending_signals(ctx.shared(), stop_abort)
                                    {
                                        aborted = true;
                                        break;
                                    }
                                }
                                if aborted {
                                    break;
                                }
                            }

                            state = if aborted {
                                State::ProcessKernelWork
                            } else {
                                State::PickNewTask
                            };
                            continue 'dispatch;
                        }
                        Some(KSignalAction::Continue) => {
                            let process = &ctx.task().process;

                            // Wake up all stopped/sleeping threads in the process.
                            for thr_weak in process.tasks.lock_save_irq().values() {
                                if let Some(thr) = thr_weak.upgrade() {
                                    crate::sched::waker::create_waker(thr).wake();
                                }
                            }

                            // Notify the parent that we have continued (SIGCHLD).
                            if let Some(parent) = process
                                .parent
                                .lock_save_irq()
                                .as_ref()
                                .and_then(|p| p.upgrade())
                            {
                                parent
                                    .child_notifiers
                                    .child_update(process.tgid, ChildState::Continue);

                                parent.deliver_signal(SigId::SIGCHLD);
                            }

                            // Re-process kernel work for this task (there may be more to do).
                            state = State::ProcessKernelWork;
                            continue 'dispatch;
                        }
                        Some(KSignalAction::Userspace(id, action)) => {
                            // SAFETY: Signal work will be polled indepdently of
                            // kernel work. Therefore there will be no
                            // concurrent accesses of the ctx.
                            let ctx2 = unsafe { ctx.clone() };
                            let fut = ArchImpl::do_signal(ctx2, id, action);

                            ctx.task_mut().ctx.set_signal_future(fut);

                            state = State::ProcessKernelWork;
                            continue 'dispatch;
                        }
                    }
                }

                state = State::ReturnToUserspace;
            }

            State::ReturnToUserspace => {
                // Real user-space return now.
                ctx.task().ctx.restore_user_ctx(frame);
                return;
            }
        }
    }
}
