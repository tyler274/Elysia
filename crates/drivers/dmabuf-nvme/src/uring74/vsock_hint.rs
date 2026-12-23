// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! `vsock` RX buffer-hint credit controller with checked arithmetic and
//! bounded replenishment guarantees.

/// Errors returned by [`VsockRxHintController`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockHintError {
    InsufficientCredit,
    InvalidConfig,
}

/// Tracks posted RX buffer credits and advertises safe replenishment hints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockRxHintController {
    max_credits: u32,
    low_watermark: u32,
    available: u32,
    consumed_total: u64,
}

impl VsockRxHintController {
    /// Creates a controller with `max_credits > 0` and `low_watermark <= max_credits`.
    pub const fn new(max_credits: u32, low_watermark: u32) -> Result<Self, VsockHintError> {
        if max_credits == 0 || low_watermark > max_credits {
            return Err(VsockHintError::InvalidConfig);
        }
        Ok(Self {
            max_credits,
            low_watermark,
            available: max_credits,
            consumed_total: 0,
        })
    }

    /// Consumes `n` RX credits on packet arrival; fails closed if insufficient.
    pub const fn consume(&mut self, n: u32) -> Result<u32, VsockHintError> {
        if n > self.available {
            return Err(VsockHintError::InsufficientCredit);
        }
        self.available -= n;
        self.consumed_total = self.consumed_total.saturating_add(n as u64);
        Ok(self.available)
    }

    /// Returns the number of RX buffer credits to post back when below watermark.
    #[must_use]
    pub const fn refill_hint(&self) -> u32 {
        if self.available <= self.low_watermark {
            self.max_credits - self.available
        } else {
            0
        }
    }

    /// Replenishes up to `n` credits without ever exceeding `max_credits`.
    pub const fn replenish(&mut self, n: u32) -> u32 {
        let room = self.max_credits - self.available;
        let add = if n > room { room } else { n };
        self.available += add;
        self.available
    }

    /// Currently available RX buffer credits.
    #[must_use]
    pub const fn available(&self) -> u32 {
        self.available
    }

    /// Configured ceiling.
    #[must_use]
    pub const fn max_credits(&self) -> u32 {
        self.max_credits
    }

    /// Cumulative consumed credits.
    #[must_use]
    pub const fn consumed_total(&self) -> u64 {
        self.consumed_total
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn enforces_credit_bounds_and_watermark_hints() {
        assert_eq!(
            VsockRxHintController::new(0, 0),
            Err(VsockHintError::InvalidConfig)
        );
        let mut ctrl = VsockRxHintController::new(16, 4).unwrap();
        assert_eq!(ctrl.refill_hint(), 0);
        assert_eq!(ctrl.consume(12), Ok(4));
        assert_eq!(ctrl.refill_hint(), 12);
        assert_eq!(ctrl.consume(5), Err(VsockHintError::InsufficientCredit));
        assert_eq!(ctrl.replenish(100), 16);
        assert_eq!(ctrl.available(), 16);
        assert_eq!(ctrl.consumed_total(), 12);
    }
}
