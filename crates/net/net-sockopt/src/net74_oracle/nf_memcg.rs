//! Netfilter per-table `memcg` byte-accounting budget invariants.

/// Errors emitted by netfilter `memcg` charge/uncharge accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemcgError {
    /// Charge would exceed the configured per-table byte hard limit.
    LimitExceeded,
    /// Uncharge exceeded currently charged bytes (underflow).
    Underflow,
    /// Arithmetic overflow computing updated charge.
    Overflow,
}

/// Per-table netfilter `memcg` byte budget enforcing `0 <= used <= limit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemcgBudget {
    used: u64,
    limit: u64,
}

impl MemcgBudget {
    /// Creates an empty budget with hard byte ceiling `limit`.
    #[must_use]
    pub const fn new(limit: u64) -> Self {
        Self { used: 0, limit }
    }

    /// Currently charged bytes (`<= limit`).
    #[must_use]
    pub const fn used(&self) -> u64 {
        self.used
    }

    /// Configured hard ceiling in bytes.
    #[must_use]
    pub const fn limit(&self) -> u64 {
        self.limit
    }

    /// Atomically charges `bytes` if `used + bytes <= limit`.
    pub fn charge(&mut self, bytes: u64) -> Result<(), MemcgError> {
        let next = self.used.checked_add(bytes).ok_or(MemcgError::Overflow)?;
        if next > self.limit {
            return Err(MemcgError::LimitExceeded);
        }
        self.used = next;
        Ok(())
    }

    /// Releases `bytes` if `bytes <= used`.
    pub fn uncharge(&mut self, bytes: u64) -> Result<(), MemcgError> {
        let next = self.used.checked_sub(bytes).ok_or(MemcgError::Underflow)?;
        self.used = next;
        Ok(())
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn memcg_budget_conserves_bytes_and_fails_closed() {
        let mut b = MemcgBudget::new(4096);
        assert_eq!(b.charge(2048), Ok(()));
        assert_eq!(b.charge(2049), Err(MemcgError::LimitExceeded));
        assert_eq!(b.used(), 2048);
        assert_eq!(b.uncharge(3000), Err(MemcgError::Underflow));
        assert_eq!(b.uncharge(2048), Ok(()));
        assert_eq!(b.used(), 0);
    }
}
