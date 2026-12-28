use crate::arch::{Arch, ArchImpl};
use crate::drivers::timer::uptime;
use crate::kernel::cpu_id::CpuId;
use crate::process::TASK_LIST;
use crate::process::clone::NUM_FORKS;
use crate::sched::sched_task::state::TaskState;
use crate::sched::{NUM_CONTEXT_SWITCHES, get_cpu_stat};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

pub fn read_stat() -> Vec<u8> {
    let cpu_rows: Vec<[usize; 10]> = (0..ArchImpl::cpu_count())
        .map(|id| {
            let s = get_cpu_stat(CpuId::from_value(id));
            [
                s.user,
                s.nice,
                s.system,
                s.idle,
                s.iowait,
                s.irq,
                s.softirq,
                s.steal,
                s.guest,
                s.guest_nice,
            ]
        })
        .collect();
    let (mut running, mut blocked) = (0usize, 0usize);
    for task in TASK_LIST
        .lock_save_irq()
        .values()
        .filter_map(|t| t.upgrade())
    {
        match task.state.load(Ordering::Relaxed) {
            TaskState::Running | TaskState::Runnable | TaskState::Woken => running += 1,
            TaskState::Sleeping
            | TaskState::Stopped
            | TaskState::PendingSleep
            | TaskState::PendingStop => blocked += 1,
            _ => {}
        }
    }
    proc_fmt::format_proc_stat(
        &cpu_rows,
        NUM_CONTEXT_SWITCHES.load(Ordering::Relaxed),
        uptime().as_secs(),
        NUM_FORKS.load(Ordering::Relaxed),
        running,
        blocked,
    )
}
