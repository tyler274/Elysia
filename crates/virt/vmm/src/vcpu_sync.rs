//! Concurrent vCPU state and NPT memory-slot generation coordination.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const STATE_SHIFT: u32 = 60;
const STATE_MASK: u64 = 0b11 << STATE_SHIFT;
const GEN_MASK: u64 = (1u64 << STATE_SHIFT) - 1;

/// Sentinel stored in `running_cpu` / `running_on_cpu` when a vCPU is not in `VMRUN`.
pub const NO_RUNNING_CPU: u32 = u32::MAX;

/// Packed control bit: pending Non-Maskable Interrupt (`NMI`).
pub const CTRL_PENDING_NMI: u64 = 1 << 0;
/// Packed control bit: pending `INIT` reset signal.
pub const CTRL_PENDING_INIT: u64 = 1 << 1;
/// Packed control bit: `CTRL_SIPI_VEC_MASK` holds a valid pending `SIPI` vector.
pub const CTRL_PENDING_SIPI_VALID: u64 = 1 << 2;
/// Bit shift of the 8-bit `SIPI` startup vector inside `VcpuIrqMailbox::ctrl`.
pub const CTRL_SIPI_VEC_SHIFT: u32 = 8;
/// Bitmask of the 8-bit `SIPI` startup vector inside `VcpuIrqMailbox::ctrl`.
pub const CTRL_SIPI_VEC_MASK: u64 = 0xFF << CTRL_SIPI_VEC_SHIFT;

/// Snapshot of drained non-maskable / SMP control events from [`VcpuIrqMailbox`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PendingCtrl {
    /// Pending `NMI` delivery request.
    pub nmi: bool,
    /// Pending `INIT` reset request (must be applied before `sipi_vector` if both are set).
    pub init: bool,
    /// Pending `SIPI` startup vector when valid.
    pub sipi_vector: Option<u8>,
}

/// Packs `(nmi, init, sipi_vector)` into a single 64-bit mailbox control word.
#[inline]
#[must_use]
pub const fn pack_ctrl(nmi: bool, init: bool, sipi_vector: Option<u8>) -> u64 {
    let mut word = 0u64;
    if nmi {
        word |= CTRL_PENDING_NMI;
    }
    if init {
        word |= CTRL_PENDING_INIT;
    }
    if let Some(vec) = sipi_vector {
        word |= CTRL_PENDING_SIPI_VALID | ((vec as u64) << CTRL_SIPI_VEC_SHIFT);
    }
    word
}

/// Unpacks a 64-bit mailbox control word into [`PendingCtrl`].
#[inline]
#[must_use]
pub const fn unpack_ctrl(raw: u64) -> PendingCtrl {
    let sipi_vector = if (raw & CTRL_PENDING_SIPI_VALID) != 0 {
        Some(((raw & CTRL_SIPI_VEC_MASK) >> CTRL_SIPI_VEC_SHIFT) as u8)
    } else {
        None
    };
    PendingCtrl {
        nmi: (raw & CTRL_PENDING_NMI) != 0,
        init: (raw & CTRL_PENDING_INIT) != 0,
        sipi_vector,
    }
}

/// Wait-free cross-vCPU interrupt and SMP control mailbox.
///
/// Allows any sender (IOAPIC, IPI router, `KVM_NMI`, timer) to post pending
/// vectors or `NMI`/`INIT`/`SIPI` events without acquiring the target vCPU's
/// state lock, preventing mutual simultaneous IPI deadlocks.
pub struct VcpuIrqMailbox {
    pending_irr: [AtomicU64; 4],
    ctrl: AtomicU64,
    running_on_cpu: AtomicU32,
}

impl VcpuIrqMailbox {
    /// Creates an empty mailbox with `running_on_cpu` set to [`NO_RUNNING_CPU`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            pending_irr: [
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
                AtomicU64::new(0),
            ],
            ctrl: AtomicU64::new(0),
            running_on_cpu: AtomicU32::new(NO_RUNNING_CPU),
        }
    }

    /// Sets `vector` (`0..=255`) in the pending 256-bit IRR bitmap.
    ///
    /// Returns `true` if the vector transitioned from clear to pending.
    pub fn post_vector(&self, vector: u8) -> bool {
        let word = (vector >> 6) as usize;
        let bit = 1u64 << (vector & 63);
        (self.pending_irr[word].fetch_or(bit, Ordering::AcqRel) & bit) == 0
    }

    /// Posts a pending `NMI` (wait-free).
    pub fn post_nmi(&self) {
        self.ctrl.fetch_or(CTRL_PENDING_NMI, Ordering::AcqRel);
    }

    /// Posts a pending `INIT` reset request (wait-free).
    pub fn post_init(&self) {
        self.ctrl.fetch_or(CTRL_PENDING_INIT, Ordering::AcqRel);
    }

    /// Posts a pending `SIPI` startup vector while preserving concurrent `NMI`/`INIT` bits.
    pub fn post_sipi(&self, vector: u8) {
        let mut cur = self.ctrl.load(Ordering::Acquire);
        loop {
            let next = (cur & !CTRL_SIPI_VEC_MASK)
                | CTRL_PENDING_SIPI_VALID
                | (u64::from(vector) << CTRL_SIPI_VEC_SHIFT);
            match self
                .ctrl
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically drains all pending control requests (`NMI`, `INIT`, `SIPI`).
    #[must_use]
    pub fn drain_ctrl(&self) -> PendingCtrl {
        unpack_ctrl(self.ctrl.swap(0, Ordering::AcqRel))
    }

    /// Atomically claims and clears the highest pending IRR vector (`255` down to `0`).
    #[must_use]
    pub fn take_highest_vector(&self) -> Option<u8> {
        let mut word = 4usize;
        while word > 0 {
            word -= 1;
            let mut cur = self.pending_irr[word].load(Ordering::Acquire);
            while cur != 0 {
                let bit_idx = 63u32 - cur.leading_zeros();
                let next = cur & !(1u64 << bit_idx);
                match self.pending_irr[word].compare_exchange_weak(
                    cur,
                    next,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => return Some(((word as u8) << 6) | (bit_idx as u8)),
                    Err(actual) => cur = actual,
                }
            }
        }
        None
    }

    /// Clears all pending IRR bits (e.g. on `INIT` reset).
    pub fn clear_irr(&self) {
        for slot in &self.pending_irr {
            slot.store(0, Ordering::Release);
        }
    }

    /// Returns a snapshot of the 256-bit pending IRR words.
    #[must_use]
    pub fn peek_pending_irr(&self) -> [u64; 4] {
        [
            self.pending_irr[0].load(Ordering::Acquire),
            self.pending_irr[1].load(Ordering::Acquire),
            self.pending_irr[2].load(Ordering::Acquire),
            self.pending_irr[3].load(Ordering::Acquire),
        ]
    }

    /// Returns `true` if any vector or control event is currently pending.
    #[must_use]
    pub fn has_pending(&self) -> bool {
        if self.ctrl.load(Ordering::Acquire) != 0 {
            return true;
        }
        for slot in &self.pending_irr {
            if slot.load(Ordering::Acquire) != 0 {
                return true;
            }
        }
        false
    }

    /// Records the host CPU currently executing this vCPU inside `VMRUN`.
    pub fn set_running_on_cpu(&self, cpu: u32) {
        self.running_on_cpu.store(cpu, Ordering::Release);
    }

    /// Clears `running_on_cpu` to [`NO_RUNNING_CPU`] upon exiting `VMRUN`.
    pub fn clear_running_on_cpu(&self) {
        self.running_on_cpu.store(NO_RUNNING_CPU, Ordering::Release);
    }

    /// Returns the host CPU executing this vCPU inside `VMRUN`, or `None`.
    #[must_use]
    pub fn running_on_cpu(&self) -> Option<u32> {
        let cpu = self.running_on_cpu.load(Ordering::Acquire);
        (cpu != NO_RUNNING_CPU).then_some(cpu)
    }
}

impl Default for VcpuIrqMailbox {
    fn default() -> Self {
        Self::new()
    }
}

/// Execution lifecycle state of a single KVM vCPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VcpuState {
    /// Idle / ready to enter `KVM_RUN`.
    Idle = 0,
    /// Actively executing inside `VMRUN`.
    Running = 1,
    /// Halted (`HLT`) waiting for interrupt injection.
    Halted = 2,
    /// Destroyed / torn down.
    Stopped = 3,
}

impl VcpuState {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Idle,
            1 => Self::Running,
            2 => Self::Halted,
            3 => Self::Stopped,
            _ => unreachable!("invalid VcpuState"),
        }
    }
}

#[inline]
const fn pack(state: VcpuState, epoch: u64) -> u64 {
    ((state as u64) << STATE_SHIFT) | (epoch & GEN_MASK)
}

#[inline]
fn unpack(raw: u64) -> (VcpuState, u64) {
    (
        VcpuState::from_u8(((raw & STATE_MASK) >> STATE_SHIFT) as u8),
        raw & GEN_MASK,
    )
}

/// Atomic vCPU run-state & NPT slot generation coordinator.
///
/// Packs `(VcpuState, npt_gen)` into a single `AtomicU64` so a concurrent
/// `bump_npt_and_kick` racing with `exit_guest(true, observed_gen)` can never
/// strand a vCPU in `Halted` with a missed NPT update.
pub struct VcpuRunCoordinator {
    packed: AtomicU64,
    running_cpu: AtomicU32,
}

impl VcpuRunCoordinator {
    /// Creates a new `VcpuRunCoordinator` in `Idle` state at generation `1`.
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(pack(VcpuState::Idle, 1)),
            running_cpu: AtomicU32::new(NO_RUNNING_CPU),
        }
    }

    /// Loads current `VcpuState`.
    pub fn state(&self) -> VcpuState {
        unpack(self.packed.load(Ordering::Acquire)).0
    }

    /// Loads current NPT generation.
    pub fn npt_generation(&self) -> u64 {
        unpack(self.packed.load(Ordering::Acquire)).1
    }

    /// Transitions `Idle -> Running` and returns the observed generation.
    pub fn try_enter_guest(&self) -> Option<u64> {
        self.try_enter_guest_on_cpu(NO_RUNNING_CPU)
    }

    /// Transitions `Idle -> Running`, records the host `cpu`, and returns the
    /// observed generation.
    pub fn try_enter_guest_on_cpu(&self, cpu: u32) -> Option<u64> {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (st, epoch) = unpack(cur);
            if st != VcpuState::Idle {
                return None;
            }
            let next = pack(VcpuState::Running, epoch);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    self.running_cpu.store(cpu, Ordering::Release);
                    return Some(epoch);
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Exits guest execution (`Running -> Halted` only if `npt_gen == observed_gen`,
    /// otherwise `Running -> Idle` so no concurrent NPT or IRQ kick is lost).
    pub fn exit_guest(&self, halted: bool, observed_gen: u64) {
        self.running_cpu.store(NO_RUNNING_CPU, Ordering::Release);
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (st, epoch) = unpack(cur);
            if st != VcpuState::Running {
                return;
            }
            let next_state = if halted && epoch == observed_gen {
                VcpuState::Halted
            } else {
                VcpuState::Idle
            };
            let next = pack(next_state, epoch);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Publishes an NPT slot update by bumping `npt_gen` and waking a `Halted` vCPU.
    pub fn bump_npt_and_kick(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (st, epoch) = unpack(cur);
            let next_gen = epoch.wrapping_add(1) & GEN_MASK;
            let next_state = if st == VcpuState::Halted {
                VcpuState::Idle
            } else {
                st
            };
            let next = pack(next_state, next_gen);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_gen,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically bumps the generation and wakes a `Halted` vCPU for a pending IRQ.
    ///
    /// Returns `Some(host_cpu)` when the target vCPU is actively `Running` on a
    /// known host CPU (so the caller should deliver a physical kick IPI), or
    /// `None` if it was `Idle`/`Halted`/`Stopped` (a halted vCPU is already
    /// transitioned to `Idle` and cannot miss the wakeup).
    #[must_use]
    pub fn kick_for_irq(&self) -> Option<u32> {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let (st, epoch) = unpack(cur);
            let next_gen = epoch.wrapping_add(1) & GEN_MASK;
            let next_state = if st == VcpuState::Halted {
                VcpuState::Idle
            } else {
                st
            };
            let next = pack(next_state, next_gen);
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => {
                    return if st == VcpuState::Running {
                        let cpu = self.running_cpu.load(Ordering::Acquire);
                        (cpu != NO_RUNNING_CPU).then_some(cpu)
                    } else {
                        None
                    };
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Default for VcpuRunCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

const NESTED_ACTIVE_BIT: u64 = 1 << 63;
const NESTED_FLUSH_BIT: u64 = 1 << 62;
const NESTED_EPOCH_MASK: u64 = (1u64 << 62) - 1;

/// Atomic coordinator synchronizing L0 NPT invalidations with nested L2
/// `VMRUN` entries and `ShadowNptTable` TLB flushes.
///
/// Packs `(l2_active, pending_flush, l0_epoch)` into a single `AtomicU64` so
/// a concurrent `invalidate_l0_mapping()` can never race silently across an L2
/// entry/exit transition without either forcing a TLB flush on entry or
/// reporting staleness on exit.
pub struct NestedTlbCoordinator {
    packed: AtomicU64,
}

impl NestedTlbCoordinator {
    /// Creates a new `NestedTlbCoordinator` at epoch `1` with no pending flush.
    #[must_use]
    pub fn new() -> Self {
        Self {
            packed: AtomicU64::new(1),
        }
    }

    /// Attempts to enter L2 guest mode (`l2_active: false -> true`).
    ///
    /// Atomically clears and returns `pending_flush` along with the observed
    /// `l0_epoch`, or returns `None` if L2 is already active.
    pub fn try_enter_l2(&self) -> Option<(u64, bool)> {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & NESTED_ACTIVE_BIT) != 0 {
                return None;
            }
            let epoch = cur & NESTED_EPOCH_MASK;
            let need_flush = (cur & NESTED_FLUSH_BIT) != 0;
            let next = NESTED_ACTIVE_BIT | epoch;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some((epoch, need_flush)),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Exits L2 guest mode (`l2_active: true -> false`).
    ///
    /// Returns `true` if `l0_epoch` advanced during L2 execution (requiring a
    /// `ShadowNptTable::sync_with_l0` before the next nested `VMRUN`).
    pub fn exit_l2(&self, observed_l0_epoch: u64) -> bool {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            if (cur & NESTED_ACTIVE_BIT) == 0 {
                return false;
            }
            let epoch = cur & NESTED_EPOCH_MASK;
            let flush_bit = cur & NESTED_FLUSH_BIT;
            let next = flush_bit | epoch;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return epoch != observed_l0_epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Publishes an L0 NPT mapping change, bumping `l0_epoch` and marking a
    /// mandatory TLB flush (`pending_flush = true`).
    pub fn invalidate_l0_mapping(&self) -> u64 {
        let mut cur = self.packed.load(Ordering::Acquire);
        loop {
            let active_bit = cur & NESTED_ACTIVE_BIT;
            let next_epoch = ((cur & NESTED_EPOCH_MASK) + 1) & NESTED_EPOCH_MASK;
            let next = active_bit | NESTED_FLUSH_BIT | next_epoch;
            match self
                .packed
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return next_epoch,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns `true` if a shadow TLB flush is pending.
    pub fn pending_flush(&self) -> bool {
        (self.packed.load(Ordering::Acquire) & NESTED_FLUSH_BIT) != 0
    }

    /// Returns `true` if L2 is currently executing.
    pub fn l2_active(&self) -> bool {
        (self.packed.load(Ordering::Acquire) & NESTED_ACTIVE_BIT) != 0
    }

    /// Returns the current L0 epoch.
    pub fn l0_epoch(&self) -> u64 {
        self.packed.load(Ordering::Acquire) & NESTED_EPOCH_MASK
    }
}

impl Default for NestedTlbCoordinator {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn mailbox_vector_priority_ctrl_and_running_cpu() {
        let mb = VcpuIrqMailbox::new();
        assert!(!mb.has_pending());
        assert_eq!(mb.running_on_cpu(), None);

        mb.set_running_on_cpu(3);
        assert_eq!(mb.running_on_cpu(), Some(3));
        mb.clear_running_on_cpu();
        assert_eq!(mb.running_on_cpu(), None);

        assert!(mb.post_vector(0));
        assert!(!mb.post_vector(0));
        assert!(mb.post_vector(64));
        assert!(mb.post_vector(192));
        assert!(mb.post_vector(255));
        assert!(mb.has_pending());
        assert_eq!(mb.take_highest_vector(), Some(255));
        assert_eq!(mb.take_highest_vector(), Some(192));
        assert_eq!(mb.take_highest_vector(), Some(64));
        assert_eq!(mb.take_highest_vector(), Some(0));
        assert_eq!(mb.take_highest_vector(), None);
        assert!(!mb.has_pending());

        mb.post_vector(0x30);
        mb.clear_irr();
        assert_eq!(mb.peek_pending_irr(), [0; 4]);

        mb.post_init();
        mb.post_sipi(0x08);
        mb.post_nmi();
        assert!(mb.has_pending());
        let drained = mb.drain_ctrl();
        assert_eq!(
            drained,
            PendingCtrl {
                nmi: true,
                init: true,
                sipi_vector: Some(0x08),
            }
        );
        assert_eq!(mb.drain_ctrl(), PendingCtrl::default());
        assert!(!mb.has_pending());

        assert_eq!(
            unpack_ctrl(pack_ctrl(true, false, Some(0xAB))),
            PendingCtrl {
                nmi: true,
                init: false,
                sipi_vector: Some(0xAB),
            }
        );
    }

    #[test]
    fn coordinator_kick_for_irq_returns_running_cpu_and_wakes_halted() {
        let coord = VcpuRunCoordinator::new();
        assert_eq!(coord.kick_for_irq(), None);
        assert_eq!(coord.npt_generation(), 2);

        let g = coord.try_enter_guest_on_cpu(5).unwrap();
        assert_eq!(coord.kick_for_irq(), Some(5));
        // Concurrent kick bumped generation so exit_guest(true, g) stays Idle.
        coord.exit_guest(true, g);
        assert_eq!(coord.state(), VcpuState::Idle);

        let g2 = coord.try_enter_guest_on_cpu(2).unwrap();
        coord.exit_guest(true, g2);
        assert_eq!(coord.state(), VcpuState::Halted);
        assert_eq!(coord.kick_for_irq(), None);
        assert_eq!(coord.state(), VcpuState::Idle);
    }
}
