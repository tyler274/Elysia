//! TCP ROCCET congestion-window, pacing-rate, and ECN backoff state machine.

/// Errors returned by TCP ROCCET updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoCcetError {
    /// Configuration bounds were invalid (`min_cwnd == 0`, `min_cwnd > max_cwnd`, or `max_rate == 0`).
    InvalidConfig,
    /// ACK regression or invalid sequence progression.
    AckRegression,
}

/// Static congestion/pacing bounds for TCP ROCCET.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoCcetConfig {
    /// Minimum congestion window in bytes.
    pub min_cwnd: u64,
    /// Maximum congestion window in bytes.
    pub max_cwnd: u64,
    /// Maximum pacing rate in bytes per second.
    pub max_pacing_bps: u64,
}

/// Mutable TCP ROCCET congestion-control state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RoCcetState {
    cfg: RoCcetConfig,
    cwnd: u64,
    pacing_bps: u64,
    snd_una: u64,
    snd_nxt: u64,
}

impl RoCcetState {
    /// Constructs an initialized state within `cfg` bounds.
    pub const fn new(cfg: RoCcetConfig, initial_cwnd: u64) -> Result<Self, RoCcetError> {
        if cfg.min_cwnd == 0 || cfg.min_cwnd > cfg.max_cwnd || cfg.max_pacing_bps == 0 {
            return Err(RoCcetError::InvalidConfig);
        }
        let cwnd = if initial_cwnd < cfg.min_cwnd {
            cfg.min_cwnd
        } else if initial_cwnd > cfg.max_cwnd {
            cfg.max_cwnd
        } else {
            initial_cwnd
        };
        Ok(Self {
            cfg,
            cwnd,
            pacing_bps: cfg.max_pacing_bps / 2,
            snd_una: 0,
            snd_nxt: 0,
        })
    }

    /// Current congestion window in bytes.
    #[must_use]
    pub const fn cwnd(&self) -> u64 {
        self.cwnd
    }

    /// Current pacing rate in bytes/second.
    #[must_use]
    pub const fn pacing_bps(&self) -> u64 {
        self.pacing_bps
    }

    /// Records bytes sent, bounded by available window.
    pub fn on_send(&mut self, bytes: u64) -> u64 {
        let inflight = self.snd_nxt.saturating_sub(self.snd_una);
        let avail = self.cwnd.saturating_sub(inflight);
        let sent = bytes.min(avail);
        self.snd_nxt = self.snd_nxt.saturating_add(sent);
        sent
    }

    /// Handles an ACK update with optional ECN CE congestion mark.
    pub fn on_ack(&mut self, new_una: u64, ecn_ce: bool) -> Result<(), RoCcetError> {
        if new_una < self.snd_una || new_una > self.snd_nxt {
            return Err(RoCcetError::AckRegression);
        }
        let acked = new_una - self.snd_una;
        self.snd_una = new_una;
        if ecn_ce {
            // Multiplicative decrease (halve), clamped to `min_cwnd`.
            let reduced = self.cwnd / 2;
            self.cwnd = reduced.max(self.cfg.min_cwnd);
            self.pacing_bps = (self.pacing_bps / 2).max(1);
        } else if acked > 0 {
            // Additive increase capped at `max_cwnd`.
            self.cwnd = self
                .cwnd
                .saturating_add(acked / 2 + 1)
                .min(self.cfg.max_cwnd);
            self.pacing_bps = self
                .pacing_bps
                .saturating_add(self.cfg.max_pacing_bps / 16)
                .min(self.cfg.max_pacing_bps);
        }
        Ok(())
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn roccet_enforces_cwnd_bounds_ecn_backoff_and_ack_order() {
        let cfg = RoCcetConfig {
            min_cwnd: 1460,
            max_cwnd: 65536,
            max_pacing_bps: 100_000_000,
        };
        let mut st = RoCcetState::new(cfg, 8192).unwrap();
        assert_eq!(st.on_send(4096), 4096);
        assert_eq!(st.on_ack(4096, false), Ok(()));
        assert!(st.cwnd() > 8192 && st.cwnd() <= cfg.max_cwnd);
        assert!(st.pacing_bps() <= cfg.max_pacing_bps);

        let before = st.cwnd();
        assert_eq!(st.on_send(2048), 2048);
        assert_eq!(st.on_ack(6144, true), Ok(()));
        assert!(st.cwnd() < before && st.cwnd() >= cfg.min_cwnd);
        assert_eq!(st.on_ack(100, false), Err(RoCcetError::AckRegression));
    }
}
