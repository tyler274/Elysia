//! Hardware channel and Time Slice Group (TSG) fair scheduler.
//!
//! Enforces bounded timeslices, per-tenant runtime quota accounting,
//! deterministic max-min fairness across runnable TSGs, and preemptive
//! hang-reset/teardown cleanup.

use alloc::vec::Vec;

use crate::VgspError;
use crate::handle_table::TenantId;

/// Minimum allowed TSG timeslice in microseconds (100 us).
pub const MIN_TIMESLICE_US: u32 = 100;
/// Maximum allowed TSG timeslice in microseconds (20 ms).
pub const MAX_TIMESLICE_US: u32 = 20_000;
/// Default TSG timeslice in microseconds (2 ms).
pub const DEFAULT_TIMESLICE_US: u32 = 2_000;
/// Maximum concurrent TSGs tracked by the scheduler.
pub const MAX_TSGS: usize = 64;
/// Maximum concurrent TSGs owned by a single tenant (prevents slot monopolization).
pub const MAX_TSGS_PER_TENANT: usize = 8;
/// Maximum execution time before a slice triggers hang detection (100 ms).
pub const MAX_HANG_TIMEOUT_US: u64 = 100_000;
/// Maximum per-TSG cumulative runtime quota in microseconds (10 s).
pub const MAX_TENANT_QUOTA_US: u64 = 10_000_000;
/// Maximum aggregate cumulative runtime quota across all TSGs of one tenant (20 s).
pub const MAX_TENANT_AGG_QUOTA_US: u64 = 20_000_000;

/// Lifecycle state of a scheduled TSG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TsgState {
    /// Registered and awaiting work submission.
    Idle,
    /// Eligible to run on the next scheduling quantum.
    Runnable,
    /// Currently dispatched onto a hardware engine.
    Running,
    /// Preempted at timeslice boundary and eligible for fair reschedule.
    Preempted,
    /// Exceeded [`MAX_HANG_TIMEOUT_US`] and pending reset/teardown.
    Hung,
    /// Terminated cleanly after hang reset or quota exhaustion.
    TornDown,
}

/// Scheduler entry for a single hardware channel TSG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TsgEntry {
    /// Non-zero unique TSG identifier.
    pub tsg_id: u32,
    /// Owning tenant.
    pub tenant: TenantId,
    /// Bounded scheduling quantum in microseconds (`MIN..=MAX`).
    pub timeslice_us: u32,
    /// Maximum cumulative runtime budget for this TSG in microseconds.
    pub quota_us: u64,
    /// Cumulative runtime charged against `quota_us`.
    pub consumed_us: u64,
    /// Current lifecycle state.
    pub state: TsgState,
}

/// Decision returned by [`TsgScheduler::pick_next`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduleDecision {
    /// Selected TSG ID.
    pub tsg_id: u32,
    /// Owning tenant of the selected TSG.
    pub tenant: TenantId,
    /// Granted bounded timeslice in microseconds (clamped to remaining quota).
    pub granted_us: u32,
}

/// Deterministic fair TSG scheduler enforcing bounded slices and quotas.
#[derive(Clone, Debug, Default)]
pub struct TsgScheduler {
    tsgs: Vec<TsgEntry>,
}

impl TsgScheduler {
    /// Creates an empty TSG scheduler.
    pub const fn new() -> Self {
        Self { tsgs: Vec::new() }
    }

    /// Returns the number of registered TSGs.
    pub fn tsg_count(&self) -> usize {
        self.tsgs.len()
    }

    /// Returns a snapshot of a TSG entry if registered.
    pub fn get(&self, tsg_id: u32) -> Option<TsgEntry> {
        self.tsgs.iter().copied().find(|t| t.tsg_id == tsg_id)
    }

    /// Registers a new TSG after validating timeslice, quota, and ID bounds.
    pub fn register_tsg(
        &mut self,
        tsg_id: u32,
        tenant: TenantId,
        timeslice_us: u32,
        quota_us: u64,
    ) -> Result<(), VgspError> {
        if tenant.0 == 0 {
            return Err(VgspError::InvalidTenant);
        }
        if tsg_id == 0 || self.tsgs.iter().any(|t| t.tsg_id == tsg_id) {
            return Err(VgspError::InvalidTsgId);
        }
        if !(MIN_TIMESLICE_US..=MAX_TIMESLICE_US).contains(&timeslice_us) {
            return Err(VgspError::InvalidTimeslice);
        }
        if quota_us == 0 || quota_us > MAX_TENANT_QUOTA_US {
            return Err(VgspError::InvalidTimeslice);
        }
        if self.tsgs.len() >= MAX_TSGS {
            return Err(VgspError::TsgFull);
        }
        let mut tenant_tsgs = 0usize;
        let mut tenant_agg_quota = 0u64;
        for t in &self.tsgs {
            if t.tenant == tenant {
                tenant_tsgs += 1;
                tenant_agg_quota = tenant_agg_quota
                    .checked_add(t.quota_us)
                    .ok_or(VgspError::ArithmeticOverflow)?;
            }
        }
        if tenant_tsgs >= MAX_TSGS_PER_TENANT {
            return Err(VgspError::TenantTsgLimitExceeded);
        }
        let new_agg = tenant_agg_quota
            .checked_add(quota_us)
            .ok_or(VgspError::ArithmeticOverflow)?;
        if new_agg > MAX_TENANT_AGG_QUOTA_US {
            return Err(VgspError::QuotaExceeded);
        }
        self.tsgs.push(TsgEntry {
            tsg_id,
            tenant,
            timeslice_us,
            quota_us,
            consumed_us: 0,
            state: TsgState::Runnable,
        });
        Ok(())
    }

    /// Picks the fairest runnable TSG (lowest `consumed_us`, tie-broken by `tsg_id`).
    pub fn pick_next(&mut self) -> Option<ScheduleDecision> {
        let mut best_idx: Option<usize> = None;
        for (idx, t) in self.tsgs.iter().enumerate() {
            let eligible = matches!(t.state, TsgState::Runnable | TsgState::Preempted)
                && t.consumed_us < t.quota_us;
            if !eligible {
                continue;
            }
            match best_idx {
                None => best_idx = Some(idx),
                Some(b) => {
                    let cur = &self.tsgs[b];
                    if t.consumed_us < cur.consumed_us
                        || (t.consumed_us == cur.consumed_us && t.tsg_id < cur.tsg_id)
                    {
                        best_idx = Some(idx);
                    }
                }
            }
        }
        let idx = best_idx?;
        let t = &mut self.tsgs[idx];
        t.state = TsgState::Running;
        let remaining = t.quota_us - t.consumed_us;
        let granted_us = if (t.timeslice_us as u64) < remaining {
            t.timeslice_us
        } else {
            remaining as u32
        };
        Some(ScheduleDecision {
            tsg_id: t.tsg_id,
            tenant: t.tenant,
            granted_us,
        })
    }

    /// Charges runtime against a TSG and enforces hang timeout and quota caps.
    pub fn charge_runtime(&mut self, tsg_id: u32, elapsed_us: u64) -> Result<TsgState, VgspError> {
        let t = self
            .tsgs
            .iter_mut()
            .find(|e| e.tsg_id == tsg_id)
            .ok_or(VgspError::TsgNotFound)?;
        t.consumed_us = t.consumed_us.saturating_add(elapsed_us);
        if elapsed_us > MAX_HANG_TIMEOUT_US {
            t.state = TsgState::Hung;
            return Ok(TsgState::Hung);
        }
        if t.consumed_us >= t.quota_us {
            t.state = TsgState::TornDown;
            return Err(VgspError::QuotaExceeded);
        }
        t.state = TsgState::Preempted;
        Ok(TsgState::Preempted)
    }

    /// Preemptively resets a hung TSG and marks it torn down for safe cleanup.
    pub fn preempt_and_reset_hang(&mut self, tsg_id: u32) -> Result<(), VgspError> {
        let t = self
            .tsgs
            .iter_mut()
            .find(|e| e.tsg_id == tsg_id)
            .ok_or(VgspError::TsgNotFound)?;
        t.state = TsgState::TornDown;
        Ok(())
    }

    /// Removes all TSGs owned by `tenant` and returns the count reclaimed.
    pub fn teardown_tenant(&mut self, tenant: TenantId) -> usize {
        let before = self.tsgs.len();
        self.tsgs.retain(|t| t.tenant != tenant);
        before - self.tsgs.len()
    }
}
