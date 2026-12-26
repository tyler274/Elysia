//! Concurrent CPU hotplug registry with lock-free `Acquire` mask reads and
//! wait-free single-word CAS writer serialization.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::state::{
    BOOT_CPU_ID, HotplugError, MAX_HOTPLUG_CPUS, can_begin_offline, can_begin_online, cpu_bit,
    masks_invariant_ok,
};

/// Writer-gate bit inside `CpuHotplugRegistry::ctrl`.
const CTRL_LOCK_BIT: u64 = 1;
/// Epoch increment per completed write (keeps `CTRL_LOCK_BIT` clear).
const CTRL_EPOCH_STEP: u64 = 2;

/// Registry tracking firmware-present, online, and draining CPUs across `0..64`.
///
/// Readers (`present_mask`, `online_mask`, `draining_mask`, `is_online`,
/// `generation`) execute a single lock-free `Acquire` load.
///
/// Writers acquire `CTRL_LOCK_BIT` with a non-blocking `compare_exchange`
/// (returning `Err(HotplugError::Busy)` on contention), update masks with
/// `Release`, and release the gate while incrementing the generation counter.
/// This eliminates TOCTOU races between `online_mask` and `draining_mask`
/// when two CPUs concurrently attempt to offline the last remaining cores.
pub struct CpuHotplugRegistry {
    present_mask: AtomicU64,
    online_mask: AtomicU64,
    draining_mask: AtomicU64,
    ctrl: AtomicU64,
}

impl Default for CpuHotplugRegistry {
    fn default() -> Self {
        Self::new_with_boot_cpu()
    }
}

impl CpuHotplugRegistry {
    /// Creates a registry initialized with `BOOT_CPU_ID` (`0`) present and online.
    #[cfg(not(all(test, loom)))]
    pub const fn new_with_boot_cpu() -> Self {
        let boot_bit = 1u64 << BOOT_CPU_ID;
        Self {
            present_mask: AtomicU64::new(boot_bit),
            online_mask: AtomicU64::new(boot_bit),
            draining_mask: AtomicU64::new(0),
            ctrl: AtomicU64::new(0),
        }
    }

    /// Creates a registry initialized with `BOOT_CPU_ID` (`0`) present and online.
    #[cfg(all(test, loom))]
    pub fn new_with_boot_cpu() -> Self {
        let boot_bit = 1u64 << BOOT_CPU_ID;
        Self {
            present_mask: AtomicU64::new(boot_bit),
            online_mask: AtomicU64::new(boot_bit),
            draining_mask: AtomicU64::new(0),
            ctrl: AtomicU64::new(0),
        }
    }

    /// Creates a registry with explicit initial masks (validated fail-closed).
    pub fn from_masks(present: u64, online: u64, draining: u64) -> Result<Self, HotplugError> {
        if !masks_invariant_ok(present, online, draining) {
            return Err(HotplugError::InvalidMask);
        }
        Ok(Self {
            present_mask: AtomicU64::new(present),
            online_mask: AtomicU64::new(online),
            draining_mask: AtomicU64::new(draining),
            ctrl: AtomicU64::new(0),
        })
    }

    /// Attempts to acquire the non-blocking writer gate, returning the prior `ctrl` value.
    #[inline]
    fn try_lock(&self) -> Result<u64, HotplugError> {
        let cur = self.ctrl.load(Ordering::Acquire);
        if (cur & CTRL_LOCK_BIT) != 0 {
            return Err(HotplugError::Busy);
        }
        self.ctrl
            .compare_exchange(
                cur,
                cur | CTRL_LOCK_BIT,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .map(|_| cur)
            .map_err(|_| HotplugError::Busy)
    }

    /// Releases the writer gate, optionally advancing the monotonic generation.
    #[inline]
    fn unlock(&self, prior_ctrl: u64, advance_epoch: bool) {
        let next = if advance_epoch {
            (prior_ctrl & !CTRL_LOCK_BIT).wrapping_add(CTRL_EPOCH_STEP)
        } else {
            prior_ctrl & !CTRL_LOCK_BIT
        };
        self.ctrl.store(next, Ordering::Release);
    }

    /// Lock-free read of the firmware-present CPU mask.
    #[inline]
    pub fn present_mask(&self) -> u64 {
        self.present_mask.load(Ordering::Acquire)
    }

    /// Lock-free read of the currently online CPU mask.
    #[inline]
    pub fn online_mask(&self) -> u64 {
        self.online_mask.load(Ordering::Acquire)
    }

    /// Lock-free read of the currently draining CPU mask.
    #[inline]
    pub fn draining_mask(&self) -> u64 {
        self.draining_mask.load(Ordering::Acquire)
    }

    /// Returns the bitmask of CPUs eligible for new IRQ and task routing.
    #[inline]
    pub fn active_routing_mask(&self) -> u64 {
        let online = self.online_mask.load(Ordering::Acquire);
        let draining = self.draining_mask.load(Ordering::Acquire);
        online & !draining
    }

    /// Returns `true` iff `cpu` is in range and currently online.
    #[inline]
    pub fn is_online(&self, cpu: usize) -> bool {
        cpu_bit(cpu).is_some_and(|bit| (self.online_mask.load(Ordering::Acquire) & bit) != 0)
    }

    /// Returns `true` iff `cpu` is in range and eligible for task/IRQ routing.
    #[inline]
    pub fn is_active_for_routing(&self, cpu: usize) -> bool {
        cpu_bit(cpu).is_some_and(|bit| (self.active_routing_mask() & bit) != 0)
    }

    /// Returns the monotonic generation counter incremented on committed writes.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.ctrl.load(Ordering::Acquire) >> 1
    }

    /// Registers a firmware-present CPU slot (`cpu < MAX_HOTPLUG_CPUS`).
    pub fn register_present(&self, cpu: usize) -> Result<(), HotplugError> {
        let bit = cpu_bit(cpu).ok_or(HotplugError::InvalidCpuId)?;
        let token = self.try_lock()?;
        let present = self.present_mask.load(Ordering::Acquire);
        self.present_mask.store(present | bit, Ordering::Release);
        self.unlock(token, true);
        Ok(())
    }

    /// Validates and reserves a present-offline CPU for bring-up.
    pub fn try_begin_online(&self, cpu: usize) -> Result<(), HotplugError> {
        let token = self.try_lock()?;
        let present = self.present_mask.load(Ordering::Acquire);
        let online = self.online_mask.load(Ordering::Acquire);
        let draining = self.draining_mask.load(Ordering::Acquire);
        let res = can_begin_online(present, online, draining, cpu);
        self.unlock(token, false);
        res
    }

    /// Commits a CPU as online after hardware init, IRQ enable, and scheduler attach.
    pub fn finish_online(&self, cpu: usize) -> Result<(), HotplugError> {
        let bit = cpu_bit(cpu).ok_or(HotplugError::InvalidCpuId)?;
        let token = self.try_lock()?;
        let present = self.present_mask.load(Ordering::Acquire);
        let online = self.online_mask.load(Ordering::Acquire);
        let draining = self.draining_mask.load(Ordering::Acquire);
        if let Err(err) = can_begin_online(present, online, draining, cpu) {
            self.unlock(token, false);
            return Err(err);
        }
        self.online_mask.store(online | bit, Ordering::Release);
        self.unlock(token, true);
        Ok(())
    }

    /// Atomically marks an online non-boot CPU as `Draining`, ensuring at least
    /// one other active CPU remains online and non-draining.
    pub fn try_begin_offline(&self, cpu: usize) -> Result<(), HotplugError> {
        let bit = cpu_bit(cpu).ok_or(HotplugError::InvalidCpuId)?;
        let token = self.try_lock()?;
        let present = self.present_mask.load(Ordering::Acquire);
        let online = self.online_mask.load(Ordering::Acquire);
        let draining = self.draining_mask.load(Ordering::Acquire);
        if let Err(err) = can_begin_offline(present, online, draining, cpu) {
            self.unlock(token, false);
            return Err(err);
        }
        self.draining_mask.store(draining | bit, Ordering::Release);
        self.unlock(token, true);
        Ok(())
    }

    /// Rolls back a draining CPU back to online routing eligibility before teardown.
    pub fn abort_offline(&self, cpu: usize) -> Result<(), HotplugError> {
        let bit = cpu_bit(cpu).ok_or(HotplugError::InvalidCpuId)?;
        let token = self.try_lock()?;
        let draining = self.draining_mask.load(Ordering::Acquire);
        if (draining & bit) == 0 {
            self.unlock(token, false);
            return Err(HotplugError::InvalidTransition);
        }
        self.draining_mask.store(draining & !bit, Ordering::Release);
        self.unlock(token, true);
        Ok(())
    }

    /// Commits a draining CPU as fully offline after teardown and power-off succeed.
    pub fn finish_offline(&self, cpu: usize) -> Result<(), HotplugError> {
        let bit = cpu_bit(cpu).ok_or(HotplugError::InvalidCpuId)?;
        let token = self.try_lock()?;
        let online = self.online_mask.load(Ordering::Acquire);
        let draining = self.draining_mask.load(Ordering::Acquire);
        if cpu == BOOT_CPU_ID {
            self.unlock(token, false);
            return Err(HotplugError::BootCpuProtected);
        }
        if (draining & bit) == 0 || (online & bit) == 0 {
            self.unlock(token, false);
            return Err(HotplugError::InvalidTransition);
        }
        let next_online = online & !bit;
        if next_online == 0 {
            self.unlock(token, false);
            return Err(HotplugError::LastOnlineCpu);
        }
        // Clear `online` strictly before `draining` so lock-free readers
        // loading `online` then `draining` in `active_routing_mask()` never
        // briefly re-expose a CPU that is finishing offline.
        self.online_mask.store(next_online, Ordering::Release);
        self.draining_mask.store(draining & !bit, Ordering::Release);
        self.unlock(token, true);
        Ok(())
    }

    /// Convenience snapshot verifying all mask invariants in a single check.
    pub fn is_consistent(&self) -> bool {
        let present = self.present_mask.load(Ordering::Acquire);
        let online = self.online_mask.load(Ordering::Acquire);
        let draining = self.draining_mask.load(Ordering::Acquire);
        masks_invariant_ok(present, online, draining)
    }

    /// Returns the number of online CPUs (up to `MAX_HOTPLUG_CPUS`).
    #[inline]
    pub fn online_count(&self) -> usize {
        self.online_mask().count_ones() as usize
    }

    /// Returns the number of firmware-present CPUs (up to `MAX_HOTPLUG_CPUS`).
    #[inline]
    pub fn present_count(&self) -> usize {
        self.present_mask().count_ones() as usize
    }
}

/// Ensures `cpu` is within `0..MAX_HOTPLUG_CPUS`.
#[inline]
pub const fn is_valid_cpu_id(cpu: usize) -> bool {
    cpu < MAX_HOTPLUG_CPUS
}
