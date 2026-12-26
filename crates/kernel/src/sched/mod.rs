use crate::arch::{Arch, ArchImpl};
use crate::drivers::timer::now;
#[cfg(feature = "smp")]
use crate::interrupts::cpu_messenger::{Message, message_cpu};
use crate::kernel::cpu_id::CpuId;
use crate::process::owned::OwnedTask;
use crate::sched::sched_task::{CPU_MASK_SIZE, CpuMask};
use crate::{per_cpu_private, per_cpu_shared, process::TASK_LIST};
use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::fmt::Debug;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::Waker;
use core::time::Duration;
use log::warn;
use runqueue::RunQueue;
use sched_task::{RunnableTask, Work};
use syscall_ctx::ProcessCtx;
use waker::create_waker;

pub mod asym;
pub mod rt_maf;
mod runqueue;
pub mod sched_task;
pub mod syscall_ctx;
pub mod syscalls;
pub mod uspc_ret;
pub mod waker;

pub static NUM_CONTEXT_SWITCHES: AtomicUsize = AtomicUsize::new(0);

/// Bitmask of CPUs reserved for hard-RT / safety-isolated workloads (`RT-M3`).
static RT_ISOLATED_CPU_MASK: AtomicU64 = AtomicU64::new(0);

/// Returns the bitmask of CPUs currently reserved for hard-RT workloads (`RT-M3`).
pub fn rt_isolated_cpu_mask() -> u64 {
    RT_ISOLATED_CPU_MASK.load(Ordering::Acquire)
}

/// Updates the bitmask of CPUs reserved for hard-RT workloads (`RT-M3`).
#[allow(dead_code)]
pub fn set_rt_isolated_cpu_mask(mask: u64) {
    RT_ISOLATED_CPU_MASK.store(mask, Ordering::Release);
}

#[derive(Debug, Default)]
pub struct CpuStat<T>
where
    T: Debug + Default,
{
    pub user: T,
    pub nice: T,
    pub system: T,
    pub idle: T,
    pub iowait: T,
    pub irq: T,
    pub softirq: T,
    pub steal: T,
    pub guest: T,
    pub guest_nice: T,
}

impl CpuStat<AtomicUsize> {
    pub fn to_usize(&self) -> CpuStat<usize> {
        CpuStat {
            user: self.user.load(Ordering::Relaxed),
            nice: self.nice.load(Ordering::Relaxed),
            system: self.system.load(Ordering::Relaxed),
            idle: self.idle.load(Ordering::Relaxed),
            iowait: self.iowait.load(Ordering::Relaxed),
            irq: self.irq.load(Ordering::Relaxed),
            softirq: self.softirq.load(Ordering::Relaxed),
            steal: self.steal.load(Ordering::Relaxed),
            guest: self.guest.load(Ordering::Relaxed),
            guest_nice: self.guest_nice.load(Ordering::Relaxed),
        }
    }
}

per_cpu_shared! {
    pub static CPU_STAT: CpuStat<AtomicUsize> = CpuStat::default;
}

pub fn get_cpu_stat(cpu_id: CpuId) -> CpuStat<usize> {
    CPU_STAT.get_by_cpu(cpu_id.value()).to_usize()
}

per_cpu_private! {
    static SCHED_STATE: SchedState = SchedState::new;
}

per_cpu_shared! {
    pub static SHARED_SCHED_STATE: SharedSchedState = SharedSchedState::new;
}

/// Default time-slice assigned to runnable tasks.
const DEFAULT_TIME_SLICE: Duration = Duration::from_millis(4);

pub use sched_state::{SCHED_WEIGHT_BASE, VT_FIXED_SHIFT};

/// Schedule a new task.
///
/// This function is the core of the kernel's scheduler. It is responsible for
/// deciding which process to run next.
///
/// # Logic:
/// 1. Finds the highest-priority, `Runnable` process in the system.
/// 2. The idle task (PID 0, lowest priority) serves as a fallback if no other
///    process is runnable.
/// 3. If the selected process is the same as the currently running one, no
///    switch occurs.
/// 4. If a new process is selected, it handles the state transitions (`Running`
///   > `Runnable` for the old task, `Runnable` > `Running` for the new task)
///   > and performs the architecture-specific context switch.
///
/// # Returns
///
/// Nothing, but the CPU context will be set to the next runnable task. See
/// `userspace_return` for how this is invoked.
fn schedule() {
    // Reentrancy Check
    if SCHED_STATE.try_borrow_mut().is_none() {
        warn!(
            "Scheduler reentrancy detected on CPU {}",
            CpuId::this().value()
        );
        return;
    }

    let deferred = SCHED_STATE.borrow_mut().do_schedule();

    // Drop the old RunnableTask outside the SCHED_STATE borrow. This ensures
    // that any destructors that may be called by dropping the task will be
    // called without SCHED_STATE borrowed, e.g. closeing the other end of a
    // pipe.
    drop(deferred);
}

/// Request a voluntary yield without switching the in-flight syscall's task.
pub(crate) fn request_yield() {
    SCHED_STATE.borrow_mut().run_q.request_yield();
}

/// Checked by the dispatcher only after it has finished polling kernel work.
fn yield_requested() -> bool {
    SCHED_STATE.borrow().run_q.yield_requested()
}

/// Returns the CPU affinity mask of the currently running task on this CPU.
pub fn current_cpu_mask() -> Option<CpuMask> {
    SCHED_STATE
        .borrow()
        .run_q
        .running_task
        .as_ref()
        .map(|t| t.cpu_mask)
}

/// Updates the CPU affinity mask of the currently running task on this CPU.
pub fn set_current_cpu_mask(mask: CpuMask) -> bool {
    if let Some(running) = SCHED_STATE.borrow_mut().run_q.running_task.as_mut() {
        running.cpu_mask = mask;
        true
    } else {
        false
    }
}

pub fn spawn_kernel_work(ctx: &mut ProcessCtx, fut: impl Future<Output = ()> + 'static + Send) {
    ctx.task_mut().ctx.set_kernel_future(fut);
}

/// Bounds-checked test for whether `cpu` is set in `mask` (`CWE-125`).
pub(crate) const fn cpu_mask_has_cpu(mask: &CpuMask, cpu: usize) -> bool {
    if cpu >= CPU_MASK_SIZE * 8 {
        return false;
    }
    (mask[cpu / 8] & (1 << (cpu % 8))) != 0
}

#[cfg(feature = "smp")]
fn get_best_cpu(cpu_mask: CpuMask) -> CpuId {
    let rt_isolated = rt_isolated_cpu_mask();
    let max_cpus = core::cmp::min(ArchImpl::cpu_count(), CPU_MASK_SIZE * 8);
    let pick = |skip_rt: bool| {
        (0..max_cpus)
            .filter(|&i| {
                let in_mask = cpu_mask_has_cpu(&cpu_mask, i);
                let is_rt = i < 64 && (rt_isolated & (1u64 << i)) != 0;
                in_mask && !(skip_rt && is_rt)
            })
            // Find optimal CPU based on least run queue weight
            .min_by(|&x, &y| {
                let info_x = SHARED_SCHED_STATE.get_by_cpu(x);
                let info_y = SHARED_SCHED_STATE.get_by_cpu(y);
                let weight_x = info_x.total_runq_weight.load(Ordering::Relaxed);
                let weight_y = info_y.total_runq_weight.load(Ordering::Relaxed);
                weight_x.cmp(&weight_y)
            })
    };
    let first = pick(true);
    let chosen = if first.is_some() || rt_isolated == 0 {
        first
    } else {
        pick(false)
    };
    chosen.map(CpuId::from_value).unwrap_or_else(|| {
        warn!("No CPUs found when trying to get best CPU! Defaulting to CPU 0");
        CpuId::from_value(0)
    })
}

/// Insert the given task onto a CPU's run queue.
pub fn insert_work(work: Arc<Work>) {
    SCHED_STATE.borrow_mut().run_q.add_work(work);
}

#[cfg(feature = "smp")]
pub fn insert_work_cross_cpu(work: Arc<Work>) {
    let sched_data = work.sched_data.lock_save_irq();
    let last_cpu = sched_data
        .as_ref()
        .map(|s| s.last_cpu)
        .unwrap_or(usize::MAX);
    let mask = sched_data
        .as_ref()
        .map(|s| s.cpu_mask)
        .unwrap_or([u8::MAX; CPU_MASK_SIZE]);
    let cpu = if last_cpu == usize::MAX {
        get_best_cpu(mask)
    } else {
        // Check if the last CPU is still in the affinity mask, and if so, prefer it to improve cache locality.
        if cpu_mask_has_cpu(&mask, last_cpu) {
            CpuId::from_value(last_cpu)
        } else {
            get_best_cpu(mask)
        }
    };
    drop(sched_data);
    if cpu == CpuId::this() {
        SCHED_STATE.borrow_mut().run_q.add_work(work);
    } else {
        message_cpu(cpu, Message::EnqueueWork(work)).expect("Failed to send task to CPU");
    }
}

#[cfg(not(feature = "smp"))]
pub fn insert_work_cross_cpu(task: Arc<Work>) {
    insert_work(task);
}

pub struct SchedState {
    run_q: RunQueue,
}

unsafe impl Send for SchedState {}

impl SchedState {
    pub fn new() -> Self {
        Self {
            run_q: RunQueue::new(),
        }
    }

    /// Update the global least-tasked CPU info atomically.
    #[cfg(feature = "smp")]
    fn update_global_least_tasked_cpu_info(&self) {
        let weight = self.run_q.weight();
        SHARED_SCHED_STATE
            .get()
            .total_runq_weight
            .store(weight, Ordering::Relaxed);
    }

    #[cfg(not(feature = "smp"))]
    fn update_global_least_tasked_cpu_info(&self) {
        // No-op on single-core systems.
    }

    pub fn do_schedule(&mut self) -> Vec<RunnableTask> {
        self.update_global_least_tasked_cpu_info();

        let now_inst = now().expect("System timer not initialised");

        {
            let current = self.run_q.current_mut();

            current.work.task.update_accounting(Some(now_inst));

            // Reset accounting baseline after updating stats to avoid double-counting
            // the same time interval on the next scheduler tick.
            current.work.reset_last_account(now_inst);
        }

        self.run_q.schedule(now_inst)
    }
}

/// Only the owning CPU may inspect its deferred queue. Publish the request
/// before waking an idle CPU; IRQ return runs the dispatcher even with no mail.
pub(crate) fn recheck_cbs(waiters: CpuMask) {
    let max_cpus = core::cmp::min(ArchImpl::cpu_count(), CPU_MASK_SIZE * 8);
    for cpu in 0..max_cpus {
        if !cpu_mask_has_cpu(&waiters, cpu) {
            continue;
        }
        SHARED_SCHED_STATE
            .get_by_cpu(cpu)
            .cbs_changed
            .store(true, Ordering::Release);
        if cpu == CpuId::this().value() {
            request_yield();
        } else {
            #[cfg(feature = "smp")]
            crate::interrupts::get_interrupt_root()
                .expect("online CPU without interrupt controller")
                .raise_ipi(cpu);
        }
    }
}

pub struct SharedSchedState {
    pub total_runq_weight: AtomicU64,
    cbs_changed: AtomicBool,
}

impl SharedSchedState {
    pub fn new() -> Self {
        Self {
            total_runq_weight: AtomicU64::new(0),
            cbs_changed: AtomicBool::new(false),
        }
    }
}

pub fn sched_init() {
    let init_task = OwnedTask::create_init_task();

    let init_work = Work::new(Box::new(init_task));

    {
        let mut task_list = TASK_LIST.lock_save_irq();

        task_list.insert(
            init_work.task.descriptor().tid(),
            Arc::downgrade(&init_work),
        );
    }

    init_work
        .process
        .tasks
        .lock_save_irq()
        .insert(init_work.task.tid, Arc::downgrade(&init_work));

    insert_work(init_work);

    schedule();
}

pub fn sched_init_secondary() {
    // Force update_global_least_tasked_cpu_info
    SCHED_STATE.borrow().update_global_least_tasked_cpu_info();

    schedule();
}

pub fn current_work() -> Arc<Work> {
    SCHED_STATE.borrow().run_q.current().work.clone()
}

pub fn current_work_waker() -> Waker {
    create_waker(current_work())
}

/// Returns `true` iff `cpu_id` is online and eligible for scheduler placement.
#[allow(dead_code)]
#[inline]
pub fn cpu_is_online_for_sched(cpu_id: usize) -> bool {
    crate::kernel::cpu_hotplug::is_cpu_online(cpu_id)
}

/// Drains all non-running queued tasks from the calling CPU's runqueue and
/// forwards them to `target_cpu` during CPU hot-remove quiesce.
#[allow(dead_code)]
#[cfg(feature = "smp")]
pub fn drain_current_runqueue_to(target_cpu: usize) -> usize {
    let this_cpu = CpuId::this().value();
    if target_cpu == this_cpu || !crate::kernel::cpu_hotplug::is_cpu_online(target_cpu) {
        return 0;
    }
    let drained = {
        let mut state = SCHED_STATE.borrow_mut();
        let tasks = state.run_q.drain_pending_work();
        state.update_global_least_tasked_cpu_info();
        tasks
    };
    let count = drained.len();
    let dst = CpuId::from_value(target_cpu);
    for task in drained {
        let work = task.work.clone();
        // Drop `task` strictly before forwarding `work` so `RunnableTask::drop`
        // restores `sched_data` before `target_cpu` calls `into_runnable()`.
        drop(task);
        if let Err(err) = message_cpu(dst, Message::EnqueueWork(work)) {
            warn!("CPU {this_cpu} offline migration to CPU {target_cpu} failed: {err:?}");
            break;
        }
    }
    count
}

/// Non-SMP stub returning `0` migrated tasks.
#[cfg(not(feature = "smp"))]
pub fn drain_current_runqueue_to(_target_cpu: usize) -> usize {
    0
}
