//! Overflow-safe Constant Bandwidth Server (CBS) accounting.
//!
//! Uses fixed-point integer arithmetic scaled by [`CBS_BANDWIDTH_SCALE`] so
//! admission control and budget enforcement remain deterministic across all
//! targets without floating-point rounding drift.

/// Fixed-point utilization scale representing `100.0000%` CPU bandwidth.
pub const CBS_BANDWIDTH_SCALE: u64 = 1_000_000;

/// Static parameters for a Constant Bandwidth Server reservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CbsParams {
    /// Maximum runtime budget granted per period in nanoseconds (`> 0`).
    pub runtime_ns: u64,
    /// Server period in nanoseconds (`>= runtime_ns`).
    pub period_ns: u64,
}

/// Errors produced by CBS parameter validation or admission control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CbsError {
    /// `runtime_ns` must be strictly positive.
    ZeroRuntime,
    /// `period_ns` must be greater than or equal to `runtime_ns`.
    PeriodShorterThanRuntime,
    /// Intermediate bandwidth calculation overflowed.
    Overflow,
    /// Adding the server would exceed [`CBS_BANDWIDTH_SCALE`].
    BandwidthExceeded,
}

/// Outcome of debiting execution time from a [`CbsState`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CbsChargeOutcome {
    /// `true` if budget exhaustion triggered virtual deadline postponement and throttling.
    pub throttled: bool,
    /// Remaining budget in nanoseconds after the debit (replenished if throttled).
    pub remaining_budget_ns: u64,
    /// Updated virtual deadline in nanoseconds.
    pub virtual_deadline_ns: u64,
    /// Earliest timestamp in nanoseconds at which the task is eligible again.
    pub next_release_ns: u64,
}

impl CbsParams {
    /// Creates validated CBS parameters.
    #[inline]
    pub const fn new(runtime_ns: u64, period_ns: u64) -> Result<Self, CbsError> {
        if runtime_ns == 0 {
            return Err(CbsError::ZeroRuntime);
        }
        if period_ns < runtime_ns {
            return Err(CbsError::PeriodShorterThanRuntime);
        }
        Ok(Self {
            runtime_ns,
            period_ns,
        })
    }

    /// Computes ceiling utilization in parts-per-million (`1..=CBS_BANDWIDTH_SCALE`).
    ///
    /// Widens operands to `u128` and rounds up so admission control never
    /// under-accounts fractional bandwidth.
    #[inline]
    pub const fn utilization_ppm(self) -> Result<u64, CbsError> {
        if self.runtime_ns == 0 {
            return Err(CbsError::ZeroRuntime);
        }
        if self.period_ns < self.runtime_ns {
            return Err(CbsError::PeriodShorterThanRuntime);
        }
        let num = (self.runtime_ns as u128).checked_mul(CBS_BANDWIDTH_SCALE as u128);
        let Some(num) = num else {
            return Err(CbsError::Overflow);
        };
        // Keep explicit `q`/`rem` form to avoid `u128::div_ceil` CBMC blowup.
        let den = self.period_ns as u128;
        let q = num / den;
        let rem = num % den;
        let ceil = if rem != 0 {
            match q.checked_add(1) {
                Some(v) => v,
                None => return Err(CbsError::Overflow),
            }
        } else {
            q
        };
        if ceil > u64::MAX as u128 || ceil > CBS_BANDWIDTH_SCALE as u128 {
            return Err(CbsError::BandwidthExceeded);
        }
        Ok(ceil as u64)
    }
}

/// Checks whether a set of CBS servers fits within `limit_ppm`.
///
/// Fails closed if any server is invalid, `limit_ppm > CBS_BANDWIDTH_SCALE`,
/// or the accumulated sum overflows or exceeds `limit_ppm`.
pub fn admit_total_bandwidth(servers: &[CbsParams], limit_ppm: u64) -> Result<u64, CbsError> {
    if limit_ppm > CBS_BANDWIDTH_SCALE {
        return Err(CbsError::BandwidthExceeded);
    }
    let mut total: u64 = 0;
    let mut i = 0;
    while i < servers.len() {
        let ppm = servers[i].utilization_ppm()?;
        let next = total.checked_add(ppm).ok_or(CbsError::Overflow)?;
        if next > limit_ppm {
            return Err(CbsError::BandwidthExceeded);
        }
        total = next;
        i += 1;
    }
    Ok(total)
}

/// Runtime accounting state for one Constant Bandwidth Server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CbsState {
    /// Static reservation parameters.
    pub params: CbsParams,
    /// Remaining runtime budget in nanoseconds for the active server job.
    pub budget_ns: u64,
    /// Current CBS virtual deadline in nanoseconds.
    pub virtual_deadline_ns: u64,
    /// Earliest timestamp in nanoseconds when execution may resume after throttling.
    pub next_release_ns: u64,
    /// Cumulative number of budget-exhaustion throttle events.
    pub throttled_count: u64,
}

impl CbsState {
    /// Initializes a CBS state starting at `now_ns`.
    #[inline]
    pub const fn new(params: CbsParams, now_ns: u64) -> Self {
        Self {
            params,
            budget_ns: params.runtime_ns,
            virtual_deadline_ns: now_ns.saturating_add(params.period_ns),
            next_release_ns: now_ns,
            throttled_count: 0,
        }
    }

    /// Returns `true` if the server is currently throttled at `now_ns`.
    #[inline]
    pub const fn is_throttled(&self, now_ns: u64) -> bool {
        now_ns < self.next_release_ns
    }

    /// Applies the CBS arrival/unblocking rule when a task transitions from
    /// waiting to ready at `now_ns`.
    ///
    /// Resets the virtual deadline and replenishes full budget if keeping the
    /// old deadline would exceed the reserved bandwidth ratio:
    /// `budget_ns * period_ns > (virtual_deadline_ns - now_ns) * runtime_ns`.
    #[inline]
    pub fn on_arrival(&mut self, now_ns: u64) {
        if now_ns >= self.virtual_deadline_ns {
            self.virtual_deadline_ns = now_ns.saturating_add(self.params.period_ns);
            self.budget_ns = self.params.runtime_ns;
            if self.next_release_ns < now_ns {
                self.next_release_ns = now_ns;
            }
            return;
        }
        let slack_ns = self.virtual_deadline_ns - now_ns;
        let lhs = (self.budget_ns as u128).saturating_mul(self.params.period_ns as u128);
        let rhs = (slack_ns as u128).saturating_mul(self.params.runtime_ns as u128);
        if lhs > rhs {
            self.virtual_deadline_ns = now_ns.saturating_add(self.params.period_ns);
            self.budget_ns = self.params.runtime_ns;
        }
    }

    /// Debits `elapsed_ns` from the active CBS budget at timestamp `now_ns`.
    ///
    /// On budget exhaustion, increments `throttled_count`, postpones the
    /// virtual deadline by one period (or from `now_ns` if already overdue),
    /// sets `next_release_ns` so runaway tasks yield until their next window,
    /// and replenishes `budget_ns` to `params.runtime_ns`.
    #[inline]
    pub fn charge(&mut self, elapsed_ns: u64, now_ns: u64) -> CbsChargeOutcome {
        if elapsed_ns < self.budget_ns {
            self.budget_ns -= elapsed_ns;
            return CbsChargeOutcome {
                throttled: false,
                remaining_budget_ns: self.budget_ns,
                virtual_deadline_ns: self.virtual_deadline_ns,
                next_release_ns: self.next_release_ns,
            };
        }

        // Budget exhausted: postpone virtual deadline and throttle until the
        // start of the new server window.
        let prev_deadline = self.virtual_deadline_ns;
        let release_base = if prev_deadline > now_ns {
            prev_deadline
        } else {
            now_ns.saturating_add(self.params.period_ns)
        };
        let next_deadline = release_base.saturating_add(self.params.period_ns);
        self.next_release_ns = release_base;
        self.virtual_deadline_ns = next_deadline;
        self.budget_ns = self.params.runtime_ns;
        self.throttled_count = self.throttled_count.saturating_add(1);

        CbsChargeOutcome {
            throttled: true,
            remaining_budget_ns: self.budget_ns,
            virtual_deadline_ns: self.virtual_deadline_ns,
            next_release_ns: self.next_release_ns,
        }
    }
}
