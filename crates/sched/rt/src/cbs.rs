//! Overflow-safe integer EDF + Constant Bandwidth Server (CBS) admission
//! control and runtime budget replenishment (`RT-M4`).

use crate::RtError;

/// Fixed-point utilization scale (`1_000_000` = 100.0000% CPU bandwidth).
pub const CBS_BANDWIDTH_SCALE: u64 = 1_000_000;

/// Validated Constant Bandwidth Server task parameters `(runtime_ns, period_ns)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CbsParams {
    /// Maximum execution budget per period in nanoseconds (`> 0`).
    pub runtime_ns: u64,
    /// Server replenishment period / relative deadline in nanoseconds (`>= runtime_ns`).
    pub period_ns: u64,
}

impl CbsParams {
    /// Validates `runtime_ns` and `period_ns`.
    #[inline]
    pub const fn validate(self) -> Result<Self, RtError> {
        if self.runtime_ns == 0 || self.period_ns == 0 || self.runtime_ns > self.period_ns {
            Err(RtError::InvalidCbsParams)
        } else {
            Ok(self)
        }
    }
}

/// Computes `ceil(runtime_ns * CBS_BANDWIDTH_SCALE / period_ns)` using `u128`
/// with zero floating point.
#[inline]
pub const fn task_util_ppm_ceil(params: CbsParams) -> Result<u64, RtError> {
    if let Err(e) = params.validate() {
        return Err(e);
    }
    let num = (params.runtime_ns as u128) * (CBS_BANDWIDTH_SCALE as u128);
    let den = params.period_ns as u128;
    let ceil_ppm = num.div_ceil(den);
    if ceil_ppm > (u64::MAX as u128) {
        Err(RtError::InvalidCbsParams)
    } else {
        Ok(ceil_ppm as u64)
    }
}

/// Exact `u128` cross-multiplication admission test for two CBS tasks without
/// rounding loss: `r1/p1 + r2/p2 <= max_util_ppm / CBS_BANDWIDTH_SCALE`.
pub const fn pair_fits_exact(
    a: CbsParams,
    b: CbsParams,
    max_util_ppm: u64,
) -> Result<bool, RtError> {
    if max_util_ppm == 0 || max_util_ppm > CBS_BANDWIDTH_SCALE {
        return Err(RtError::BandwidthExceeded);
    }
    if let Err(e) = a.validate() {
        return Err(e);
    }
    if let Err(e) = b.validate() {
        return Err(e);
    }

    let Some(lhs1) = (a.runtime_ns as u128).checked_mul(b.period_ns as u128) else {
        return Err(RtError::InvalidCbsParams);
    };
    let Some(lhs2) = (b.runtime_ns as u128).checked_mul(a.period_ns as u128) else {
        return Err(RtError::InvalidCbsParams);
    };
    let Some(lhs_sum) = lhs1.checked_add(lhs2) else {
        return Err(RtError::InvalidCbsParams);
    };
    let Some(lhs) = lhs_sum.checked_mul(CBS_BANDWIDTH_SCALE as u128) else {
        return Err(RtError::InvalidCbsParams);
    };

    let Some(p_prod) = (a.period_ns as u128).checked_mul(b.period_ns as u128) else {
        return Err(RtError::InvalidCbsParams);
    };
    let Some(rhs) = p_prod.checked_mul(max_util_ppm as u128) else {
        return Err(RtError::InvalidCbsParams);
    };

    Ok(lhs <= rhs)
}

/// Sound integer CBS admission test: sums `ceil(runtime_i * scale / period_i)`
/// and rejects if total exceeds `max_util_ppm` (`<= CBS_BANDWIDTH_SCALE`).
pub fn admission_check(tasks: &[CbsParams], max_util_ppm: u64) -> Result<u64, RtError> {
    if max_util_ppm == 0 || max_util_ppm > CBS_BANDWIDTH_SCALE {
        return Err(RtError::BandwidthExceeded);
    }
    let mut total_ppm = 0u64;
    for &t in tasks {
        let util = task_util_ppm_ceil(t)?;
        total_ppm = total_ppm
            .checked_add(util)
            .ok_or(RtError::BandwidthExceeded)?;
        if total_ppm > max_util_ppm {
            return Err(RtError::BandwidthExceeded);
        }
    }
    Ok(total_ppm)
}

/// Per-server CBS runtime budget and deadline state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CbsServerState {
    /// Immutable validated CBS parameters.
    pub params: CbsParams,
    /// Remaining execution budget in nanoseconds for the current period.
    pub remaining_budget_ns: u64,
    /// Current absolute EDF deadline in nanoseconds.
    pub deadline_ns: u64,
    /// `true` when budget reached zero before `deadline_ns`.
    pub throttled: bool,
    /// Total number of budget replenishments performed.
    pub replenishments: u64,
}

impl CbsServerState {
    /// Initializes a CBS server at `now_ns` with full budget and `deadline = now_ns + period`.
    #[inline]
    pub const fn new(params: CbsParams, now_ns: u64) -> Result<Self, RtError> {
        if let Err(e) = params.validate() {
            return Err(e);
        }
        Ok(Self {
            params,
            remaining_budget_ns: params.runtime_ns,
            deadline_ns: now_ns.saturating_add(params.period_ns),
            throttled: false,
            replenishments: 0,
        })
    }

    /// CBS job-arrival rule: replenishes and postpones deadline when `now_ns >= deadline_ns`
    /// or when `remaining_budget_ns / (deadline_ns - now_ns) > runtime_ns / period_ns`
    /// (checked via `u128` cross-multiplication).
    pub fn on_job_arrival(&mut self, now_ns: u64) {
        let need_postpone = if now_ns >= self.deadline_ns {
            true
        } else {
            let rem_time = (self.deadline_ns - now_ns) as u128;
            let lhs = (self.remaining_budget_ns as u128) * (self.params.period_ns as u128);
            let rhs = (self.params.runtime_ns as u128) * rem_time;
            lhs > rhs
        };

        if need_postpone {
            self.deadline_ns = now_ns.saturating_add(self.params.period_ns);
            self.remaining_budget_ns = self.params.runtime_ns;
            self.throttled = false;
            self.replenishments = self.replenishments.saturating_add(1);
        }
    }

    /// Consumes `elapsed_ns` of runtime at `now_ns` and returns `true` if the server
    /// is now throttled (hard-isolation guarantee: never exceeds `runtime_ns` per period).
    pub fn consume_and_check_throttle(&mut self, elapsed_ns: u64, now_ns: u64) -> bool {
        self.remaining_budget_ns = self.remaining_budget_ns.saturating_sub(elapsed_ns);
        if self.remaining_budget_ns == 0 {
            if now_ns >= self.deadline_ns {
                let next_from_deadline = self.deadline_ns.saturating_add(self.params.period_ns);
                let next_from_now = now_ns.saturating_add(self.params.period_ns);
                self.deadline_ns = if next_from_deadline >= next_from_now {
                    next_from_deadline
                } else {
                    next_from_now
                };
                self.remaining_budget_ns = self.params.runtime_ns;
                self.throttled = false;
                self.replenishments = self.replenishments.saturating_add(1);
            } else {
                self.throttled = true;
            }
        }
        self.throttled
    }
}
