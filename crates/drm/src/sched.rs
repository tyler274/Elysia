//! `drm_sched`: multi-priority GPU job scheduler with fence dependencies and TDR.

/// Priority levels matching Linux `enum drm_sched_priority`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum SchedPriority {
    /// Low-priority background compute.
    Low = 0,
    /// Normal desktop/graphics workloads.
    Normal = 1,
    /// High-priority compositor/interactive queues.
    High = 2,
    /// Kernel-internal paging/reset jobs.
    Kernel = 3,
}

/// Errors returned by [`GpuScheduler`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedError {
    /// Invalid job ID or zero timeout.
    InvalidJob,
    /// Submission credit limit exceeded.
    NoCredits,
    /// Run-queue full.
    QueueFull,
    /// Fence sequence regressed.
    FenceRegression,
}

/// One queued GPU command submission job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SchedJob {
    /// Unique non-zero job identifier.
    pub job_id: u64,
    /// Scheduling priority.
    pub priority: SchedPriority,
    /// Ring credits consumed while queued/running.
    pub credits: u32,
    /// Dependency fence sequence (`0` = no dependency).
    pub dep_fence: u64,
    /// Output fence sequence assigned on submission.
    pub fence_seq: u64,
    /// Monotonic submission timestamp (nanoseconds).
    pub submit_ns: u64,
}

/// Bounded multi-priority GPU scheduler with credit accounting and monotonic TDR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuScheduler<const MAX_JOBS: usize> {
    jobs: [Option<SchedJob>; MAX_JOBS],
    running: Option<SchedJob>,
    max_credits: u32,
    used_credits: u32,
    completed_fence: u64,
    next_fence_seq: u64,
    tdr_timeout_ns: u64,
}

impl<const MAX_JOBS: usize> GpuScheduler<MAX_JOBS> {
    /// Creates a scheduler with `max_credits` and `tdr_timeout_ns` timeout budget.
    pub const fn new(max_credits: u32, tdr_timeout_ns: u64) -> Result<Self, SchedError> {
        if max_credits == 0 || tdr_timeout_ns == 0 {
            return Err(SchedError::InvalidJob);
        }
        Ok(Self {
            jobs: [None; MAX_JOBS],
            running: None,
            max_credits,
            used_credits: 0,
            completed_fence: 0,
            next_fence_seq: 1,
            tdr_timeout_ns,
        })
    }

    /// Currently used ring credits.
    #[must_use]
    pub const fn used_credits(&self) -> u32 {
        self.used_credits
    }

    /// Highest signaled hardware fence sequence.
    #[must_use]
    pub const fn completed_fence(&self) -> u64 {
        self.completed_fence
    }

    /// Currently executing job, if any.
    #[must_use]
    pub const fn running_job(&self) -> Option<SchedJob> {
        self.running
    }

    /// Submits a job consuming `credits` and returns its assigned output fence sequence.
    pub fn submit(
        &mut self,
        job_id: u64,
        priority: SchedPriority,
        credits: u32,
        dep_fence: u64,
        submit_ns: u64,
    ) -> Result<u64, SchedError> {
        if job_id == 0 || credits == 0 {
            return Err(SchedError::InvalidJob);
        }
        let new_credits = self
            .used_credits
            .checked_add(credits)
            .ok_or(SchedError::NoCredits)?;
        if new_credits > self.max_credits {
            return Err(SchedError::NoCredits);
        }
        let mut free_idx = None;
        let mut i = 0;
        while i < MAX_JOBS {
            if self.jobs[i].is_none() {
                free_idx = Some(i);
                break;
            }
            i += 1;
        }
        let idx = free_idx.ok_or(SchedError::QueueFull)?;
        let fence_seq = self.next_fence_seq;
        self.next_fence_seq = fence_seq.checked_add(1).ok_or(SchedError::QueueFull)?;
        self.jobs[idx] = Some(SchedJob {
            job_id,
            priority,
            credits,
            dep_fence,
            fence_seq,
            submit_ns,
        });
        self.used_credits = new_credits;
        Ok(fence_seq)
    }

    /// Dispatches the highest-priority ready job (oldest fence breaks ties).
    pub fn pop_next_ready(&mut self, start_ns: u64) -> Option<SchedJob> {
        if self.running.is_some() {
            return None;
        }
        let mut best_idx: Option<usize> = None;
        let mut best_prio = SchedPriority::Low;
        let mut best_seq = u64::MAX;
        let mut i = 0;
        while i < MAX_JOBS {
            if let Some(job) = self.jobs[i]
                && job.dep_fence <= self.completed_fence
            {
                let better = match best_idx {
                    None => true,
                    Some(_) => {
                        job.priority > best_prio
                            || (job.priority == best_prio && job.fence_seq < best_seq)
                    }
                };
                if better {
                    best_idx = Some(i);
                    best_prio = job.priority;
                    best_seq = job.fence_seq;
                }
            }
            i += 1;
        }
        let idx = best_idx?;
        let mut job = self.jobs[idx].take()?;
        job.submit_ns = start_ns;
        self.running = Some(job);
        Some(job)
    }

    /// Signals hardware completion through `seq`, freeing credits of the running job if finished.
    pub fn signal_fence(&mut self, seq: u64) -> Result<(), SchedError> {
        if seq < self.completed_fence {
            return Err(SchedError::FenceRegression);
        }
        self.completed_fence = seq;
        if let Some(job) = self.running
            && job.fence_seq <= seq
        {
            self.used_credits = self.used_credits.saturating_sub(job.credits);
            self.running = None;
        }
        Ok(())
    }

    /// Returns the timed-out job when `now_ns` reaches or passes `submit_ns + tdr_timeout_ns`.
    #[must_use]
    pub fn check_tdr_timeout(&self, now_ns: u64) -> Option<SchedJob> {
        let job = self.running?;
        let deadline = job.submit_ns.saturating_add(self.tdr_timeout_ns);
        if now_ns >= deadline { Some(job) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sched_priority_dep_credits_and_tdr() {
        let mut sched: GpuScheduler<4> = GpuScheduler::new(4, 1_000_000).unwrap();
        let f_low = sched.submit(1, SchedPriority::Low, 2, 0, 100).unwrap();
        let f_hi = sched.submit(2, SchedPriority::High, 2, 0, 101).unwrap();
        assert_eq!(sched.used_credits(), 4);
        assert_eq!(
            sched.submit(3, SchedPriority::Normal, 1, 0, 102),
            Err(SchedError::NoCredits)
        );
        // High priority dispatches before Low.
        let run1 = sched.pop_next_ready(200).unwrap();
        assert_eq!(run1.fence_seq, f_hi);
        assert_eq!(sched.check_tdr_timeout(1_000_199), None);
        assert_eq!(sched.check_tdr_timeout(1_000_200), Some(run1));
        sched.signal_fence(f_hi).unwrap();
        assert_eq!(sched.used_credits(), 2);
        let run2 = sched.pop_next_ready(300).unwrap();
        assert_eq!(run2.fence_seq, f_low);
        assert_eq!(sched.signal_fence(0), Err(SchedError::FenceRegression));
    }
}
