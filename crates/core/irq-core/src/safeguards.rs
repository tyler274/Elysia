//! Storm rate-limiting, spurious-vector containment, and lock-free atomic
//! pending/mask state machine for `irq-core` (`DAB-1297`, `DAB-1213`).

use core::sync::atomic::{AtomicU64, Ordering};

/// Highest architectural x86/ARM/RISC-V vector byte index accepted.
pub const IRQ_MAX_VECTOR: u32 = 255;
/// PCIe/MMIO 32-bit all-ones poison vector value.
pub const IRQ_POISON_VECTOR_U32: u32 = 0xFFFF_FFFF;
/// PCIe/MMIO 64-bit all-ones poison timestamp value.
pub const IRQ_POISON_TS_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Local APIC spurious interrupt vector.
pub const IRQ_SPURIOUS_APIC_VECTOR: u8 = 0xFF;
/// Master 8259 PIC spurious IRQ7 vector.
pub const IRQ_SPURIOUS_PIC7_VECTOR: u8 = 0x27;
/// Slave 8259 PIC spurious IRQ15 vector.
pub const IRQ_SPURIOUS_PIC15_VECTOR: u8 = 0x2F;
/// Default ceiling of interrupts permitted within one storm window.
pub const IRQ_STORM_THRESHOLD: u32 = 1000;
/// Default storm detection window length in microseconds (1 ms).
pub const IRQ_STORM_WINDOW_US: u64 = 1000;

/// Bit 0: interrupt is currently pending delivery.
pub const IRQ_BIT_PENDING: u64 = 1;
/// Bit 1: interrupt line is masked.
pub const IRQ_BIT_MASKED: u64 = 2;
/// Bit 2: absorbing hardware-storm latch; normal `unmask()` cannot clear it.
pub const IRQ_BIT_STORM_LATCH: u64 = 4;

/// Error returned by interrupt safeguard checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqSafeguardError {
    /// Vector or timestamp carried an all-ones MMIO poison sentinel.
    PoisonedValue,
    /// Vector number exceeded [`IRQ_MAX_VECTOR`].
    VectorOutOfRange,
    /// Vector matched a known spurious APIC/PIC vector and must be dropped.
    SpuriousVector,
    /// Line exceeded its storm rate limit and was throttled.
    StormThrottled,
}

/// Validates a raw interrupt vector read from hardware, rejecting poison values,
/// out-of-range numbers, and spurious APIC/PIC vectors.
pub const fn classify_irq_vector(raw: u32) -> Result<u8, IrqSafeguardError> {
    if raw == IRQ_POISON_VECTOR_U32 {
        return Err(IrqSafeguardError::PoisonedValue);
    }
    if raw > IRQ_MAX_VECTOR {
        return Err(IrqSafeguardError::VectorOutOfRange);
    }
    let vec = raw as u8;
    if vec == IRQ_SPURIOUS_APIC_VECTOR
        || vec == IRQ_SPURIOUS_PIC7_VECTOR
        || vec == IRQ_SPURIOUS_PIC15_VECTOR
    {
        return Err(IrqSafeguardError::SpuriousVector);
    }
    Ok(vec)
}

/// Fixed-window interrupt storm rate limiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqStormLimiter {
    window_start_us: u64,
    count: u32,
    threshold: u32,
    window_us: u64,
    throttled: bool,
}

impl IrqStormLimiter {
    /// Creates a limiter allowing up to `threshold` IRQs per `window_us`.
    /// Clamps zero values to 1 so division/empty windows cannot bypass limits.
    #[must_use]
    pub const fn new(threshold: u32, window_us: u64) -> Self {
        Self {
            window_start_us: 0,
            count: 0,
            threshold: if threshold == 0 { 1 } else { threshold },
            window_us: if window_us == 0 { 1 } else { window_us },
            throttled: false,
        }
    }

    /// Creates a limiter with [`IRQ_STORM_THRESHOLD`] and [`IRQ_STORM_WINDOW_US`].
    #[must_use]
    pub const fn with_defaults() -> Self {
        Self::new(IRQ_STORM_THRESHOLD, IRQ_STORM_WINDOW_US)
    }

    /// Returns `true` if the line is currently storm-throttled.
    #[must_use]
    pub const fn is_throttled(self) -> bool {
        self.throttled
    }

    /// Records an interrupt occurrence at monotonic timestamp `now_us`.
    pub fn record_irq(&mut self, now_us: u64) -> Result<(), IrqSafeguardError> {
        if now_us == IRQ_POISON_TS_U64 {
            self.throttled = true;
            return Err(IrqSafeguardError::PoisonedValue);
        }
        if self.throttled {
            return Err(IrqSafeguardError::StormThrottled);
        }
        if self.count == 0 || now_us.saturating_sub(self.window_start_us) >= self.window_us {
            self.window_start_us = now_us;
            self.count = 1;
            return Ok(());
        }
        if self.count >= self.threshold {
            self.throttled = true;
            return Err(IrqSafeguardError::StormThrottled);
        }
        self.count = self.count.saturating_add(1);
        Ok(())
    }

    /// Clears the throttle latch after an explicit administrator or quiet-period reset.
    pub fn reset(&mut self, now_us: u64) {
        self.window_start_us = if now_us == IRQ_POISON_TS_U64 {
            0
        } else {
            now_us
        };
        self.count = 0;
        self.throttled = false;
    }
}

/// Pure transition: mark pending bit set.
#[must_use]
pub const fn irq_fsm_raise(word: u64) -> u64 {
    word | IRQ_BIT_PENDING
}

/// Pure transition: mask interrupt delivery.
#[must_use]
pub const fn irq_fsm_mask(word: u64) -> u64 {
    word | IRQ_BIT_MASKED
}

/// Pure transition: unmask only when storm latch is NOT set.
#[must_use]
pub const fn irq_fsm_unmask(word: u64) -> u64 {
    if (word & IRQ_BIT_STORM_LATCH) != 0 {
        word | IRQ_BIT_MASKED
    } else {
        word & !IRQ_BIT_MASKED
    }
}

/// Pure transition: latch storm fault and force mask bit set.
#[must_use]
pub const fn irq_fsm_latch_storm(word: u64) -> u64 {
    word | IRQ_BIT_STORM_LATCH | IRQ_BIT_MASKED
}

/// Pure predicate: deliverable iff pending and neither masked nor storm-latched.
#[must_use]
pub const fn irq_fsm_should_deliver(word: u64) -> bool {
    (word & IRQ_BIT_PENDING) != 0
        && (word & IRQ_BIT_MASKED) == 0
        && (word & IRQ_BIT_STORM_LATCH) == 0
}

/// Pure transition: acknowledge and clear pending iff deliverable.
#[must_use]
pub const fn irq_fsm_ack_if_deliverable(word: u64) -> (u64, bool) {
    if irq_fsm_should_deliver(word) {
        (word & !IRQ_BIT_PENDING, true)
    } else {
        (word, false)
    }
}

/// Lock-free atomic pending/mask/storm-latch state machine for one IRQ line.
pub struct IrqPendingMaskFsm {
    word: AtomicU64,
}

impl Default for IrqPendingMaskFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl IrqPendingMaskFsm {
    /// Creates an unmasked, non-pending, non-latched IRQ state machine.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Reads the raw packed state word with `Acquire` ordering.
    #[must_use]
    pub fn state(&self) -> u64 {
        self.word.load(Ordering::Acquire)
    }

    /// Marks the line pending.
    pub fn raise(&self) {
        self.word.fetch_or(IRQ_BIT_PENDING, Ordering::Release);
    }

    /// Masks delivery on the line.
    pub fn mask(&self) {
        self.word.fetch_or(IRQ_BIT_MASKED, Ordering::AcqRel);
    }

    /// Unmasks delivery unless the absorbing storm latch is active.
    pub fn unmask(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = irq_fsm_unmask(cur);
            if next == cur {
                return;
            }
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Irreversibly latches storm suppression and masks the line.
    pub fn latch_storm(&self) {
        self.word
            .fetch_or(IRQ_BIT_STORM_LATCH | IRQ_BIT_MASKED, Ordering::AcqRel);
    }

    /// Atomically acknowledges a pending IRQ if and only if unmasked and not storm-latched.
    #[must_use]
    pub fn ack_if_deliverable(&self) -> bool {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let (next, ok) = irq_fsm_ack_if_deliverable(cur);
            if !ok {
                return false;
            }
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_classification_and_storm_limiter() {
        assert_eq!(classify_irq_vector(32), Ok(32));
        assert_eq!(
            classify_irq_vector(IRQ_POISON_VECTOR_U32),
            Err(IrqSafeguardError::PoisonedValue)
        );
        assert_eq!(
            classify_irq_vector(256),
            Err(IrqSafeguardError::VectorOutOfRange)
        );
        assert_eq!(
            classify_irq_vector(u32::from(IRQ_SPURIOUS_APIC_VECTOR)),
            Err(IrqSafeguardError::SpuriousVector)
        );
        assert_eq!(
            classify_irq_vector(u32::from(IRQ_SPURIOUS_PIC7_VECTOR)),
            Err(IrqSafeguardError::SpuriousVector)
        );
        assert_eq!(
            classify_irq_vector(u32::from(IRQ_SPURIOUS_PIC15_VECTOR)),
            Err(IrqSafeguardError::SpuriousVector)
        );

        let mut lim = IrqStormLimiter::new(2, 100);
        assert_eq!(lim.record_irq(10), Ok(()));
        assert_eq!(lim.record_irq(20), Ok(()));
        assert_eq!(lim.record_irq(30), Err(IrqSafeguardError::StormThrottled));
        assert!(lim.is_throttled());
        lim.reset(200);
        assert!(!lim.is_throttled());
        assert_eq!(lim.record_irq(200), Ok(()));
        assert_eq!(
            lim.record_irq(IRQ_POISON_TS_U64),
            Err(IrqSafeguardError::PoisonedValue)
        );
        assert!(lim.is_throttled());
    }

    #[test]
    fn pending_mask_fsm_storm_latch_is_absorbing() {
        let fsm = IrqPendingMaskFsm::new();
        assert!(!fsm.ack_if_deliverable());
        fsm.raise();
        assert!(fsm.ack_if_deliverable());
        assert!(!fsm.ack_if_deliverable());

        fsm.mask();
        fsm.raise();
        assert!(!fsm.ack_if_deliverable());
        fsm.unmask();
        assert!(fsm.ack_if_deliverable());

        fsm.latch_storm();
        fsm.raise();
        fsm.unmask();
        assert!(!fsm.ack_if_deliverable());
        assert_ne!(fsm.state() & IRQ_BIT_MASKED, 0);
        assert_ne!(fsm.state() & IRQ_BIT_STORM_LATCH, 0);
    }
}
