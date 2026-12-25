//! Clean-room LinuxKPI DMA, IRQ, workqueue, and IRQ-safe spinlock contracts.

use crate::dma::{DMA_PAGE_SIZE, DmaDirection};
use crate::errno::{EBUSY, EEXIST, EINVAL, ENOENT, ENOSPC, LinuxErrno};
use crate::workqueue::WorkQueue;

/// Return value from a LinuxKPI interrupt handler (`irqreturn_t`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqReturn {
    /// Interrupt was not from this device (`IRQ_NONE`).
    None,
    /// Interrupt handled synchronously (`IRQ_HANDLED`).
    Handled,
    /// Interrupt acknowledged; wake threaded bottom-half handler (`IRQ_WAKE_THREAD`).
    WakeThread,
}

/// Execution context enforced by spinlock and workqueue contracts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutionContext {
    /// Preemptible process/thread context where sleeping is allowed.
    Process,
    /// Hard IRQ or spinlock-held atomic context where sleeping is forbidden.
    Atomic,
}

/// IRQ-safe spinlock guard token recording the saved interrupt-enable flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqFlags {
    /// Holder context identifier (non-zero).
    pub holder: u32,
    /// Previous interrupt-enable state restored on unlock.
    pub prev_irq_enabled: bool,
}

/// Non-reentrant IRQ-safe spinlock contract (`spin_lock_irqsave`/`unlock_irqrestore`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct IrqSpinlockContract {
    holder: Option<u32>,
    saved_irq_enabled: bool,
}

impl IrqSpinlockContract {
    /// Creates an unlocked IRQ-safe spinlock contract.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            holder: None,
            saved_irq_enabled: true,
        }
    }

    /// Returns the current holder ID, if locked.
    #[must_use]
    pub const fn holder(self) -> Option<u32> {
        self.holder
    }

    /// Acquires the lock and records `prev_irq_enabled`.
    pub fn try_lock_irqsave(
        &mut self,
        caller: u32,
        prev_irq_enabled: bool,
    ) -> Result<IrqFlags, LinuxErrno> {
        if caller == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if self.holder.is_some() {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        self.holder = Some(caller);
        self.saved_irq_enabled = prev_irq_enabled;
        Ok(IrqFlags {
            holder: caller,
            prev_irq_enabled,
        })
    }

    /// Releases the lock and returns the exact saved interrupt-enable flag.
    pub fn unlock_irqrestore(&mut self, flags: IrqFlags) -> Result<bool, LinuxErrno> {
        if self.holder != Some(flags.holder) || self.saved_irq_enabled != flags.prev_irq_enabled {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        self.holder = None;
        Ok(self.saved_irq_enabled)
    }

    /// Checks whether sleeping is permitted; always `Err(EINVAL)` while held.
    pub const fn assert_can_sleep(self) -> Result<(), LinuxErrno> {
        if self.holder.is_some() {
            Err(LinuxErrno::new(EINVAL).unwrap())
        } else {
            Ok(())
        }
    }
}

/// One registered IRQ line entry in [`IrqHandlerTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IrqSlot {
    vector: u32,
    dev_id: u32,
    shared: bool,
    disable_depth: u32,
    in_handler: bool,
    threaded_pending: bool,
}

/// Bounded IRQ registration and masking table (`request_irq`/`free_irq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrqHandlerTable<const N: usize> {
    slots: [Option<IrqSlot>; N],
}

impl<const N: usize> Default for IrqHandlerTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IrqHandlerTable<N> {
    /// Creates an empty IRQ handler table.
    #[must_use]
    pub const fn new() -> Self {
        Self { slots: [None; N] }
    }

    /// Registers an IRQ handler for `(vector, dev_id)`. Non-shared vectors
    /// reject duplicate registration with `EBUSY`.
    pub fn request_irq(
        &mut self,
        vector: u32,
        dev_id: u32,
        shared: bool,
    ) -> Result<(), LinuxErrno> {
        if dev_id == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let mut free_idx = None;
        let mut i = 0;
        while i < N {
            match self.slots[i] {
                Some(s) if s.vector == vector => {
                    if s.dev_id == dev_id {
                        return Err(LinuxErrno::new(EEXIST).unwrap());
                    }
                    if !s.shared || !shared {
                        return Err(LinuxErrno::new(EBUSY).unwrap());
                    }
                }
                None if free_idx.is_none() => free_idx = Some(i),
                _ => {}
            }
            i += 1;
        }
        let idx = free_idx.ok_or_else(|| LinuxErrno::new(ENOSPC).unwrap())?;
        self.slots[idx] = Some(IrqSlot {
            vector,
            dev_id,
            shared,
            disable_depth: 0,
            in_handler: false,
            threaded_pending: false,
        });
        Ok(())
    }

    fn slot_mut(&mut self, vector: u32, dev_id: u32) -> Result<&mut IrqSlot, LinuxErrno> {
        let mut i = 0;
        while i < N {
            if let Some(slot) = self.slots[i].as_mut()
                && slot.vector == vector
                && slot.dev_id == dev_id
            {
                return Ok(slot);
            }
            i += 1;
        }
        Err(LinuxErrno::new(ENOENT).unwrap())
    }

    /// Increments the balanced `disable_irq` nesting counter.
    pub fn disable_irq(&mut self, vector: u32, dev_id: u32) -> Result<u32, LinuxErrno> {
        let slot = self.slot_mut(vector, dev_id)?;
        slot.disable_depth = slot
            .disable_depth
            .checked_add(1)
            .ok_or_else(|| LinuxErrno::new(ENOSPC).unwrap())?;
        Ok(slot.disable_depth)
    }

    /// Decrements `disable_irq`; rejects unbalanced enables with `EINVAL`.
    pub fn enable_irq(&mut self, vector: u32, dev_id: u32) -> Result<u32, LinuxErrno> {
        let slot = self.slot_mut(vector, dev_id)?;
        if slot.disable_depth == 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        slot.disable_depth -= 1;
        Ok(slot.disable_depth)
    }

    /// Marks handler entry; rejects disabled or already-running handlers.
    pub fn enter_handler(&mut self, vector: u32, dev_id: u32) -> Result<(), LinuxErrno> {
        let slot = self.slot_mut(vector, dev_id)?;
        if slot.disable_depth > 0 || slot.in_handler {
            return Err(LinuxErrno::new(EBUSY).unwrap());
        }
        slot.in_handler = true;
        Ok(())
    }

    /// Marks handler exit and records threaded wake requests.
    pub fn exit_handler(
        &mut self,
        vector: u32,
        dev_id: u32,
        ret: IrqReturn,
    ) -> Result<(), LinuxErrno> {
        let slot = self.slot_mut(vector, dev_id)?;
        if !slot.in_handler {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        slot.in_handler = false;
        if ret == IrqReturn::WakeThread {
            slot.threaded_pending = true;
        }
        Ok(())
    }

    /// Consumes a pending threaded bottom-half wake for `(vector, dev_id)`.
    pub fn take_threaded_wake(&mut self, vector: u32, dev_id: u32) -> Result<bool, LinuxErrno> {
        let slot = self.slot_mut(vector, dev_id)?;
        let pending = slot.threaded_pending;
        slot.threaded_pending = false;
        Ok(pending)
    }

    /// Releases an IRQ registration; blocked with `EBUSY` while running or pending.
    pub fn free_irq(&mut self, vector: u32, dev_id: u32) -> Result<(), LinuxErrno> {
        let mut i = 0;
        while i < N {
            if let Some(slot) = self.slots[i]
                && slot.vector == vector
                && slot.dev_id == dev_id
            {
                if slot.in_handler || slot.threaded_pending {
                    return Err(LinuxErrno::new(EBUSY).unwrap());
                }
                self.slots[i] = None;
                return Ok(());
            }
            i += 1;
        }
        Err(LinuxErrno::new(ENOENT).unwrap())
    }

    /// Number of currently registered IRQ handlers.
    #[must_use]
    pub fn len(&self) -> usize {
        let mut n = 0;
        let mut i = 0;
        while i < N {
            if self.slots[i].is_some() {
                n += 1;
            }
            i += 1;
        }
        n
    }

    /// Returns `true` when no handlers are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Validated coherent DMA allocation record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaAllocation {
    /// Device bus address aligned to `DMA_PAGE_SIZE`.
    pub dma_addr: u64,
    /// Allocation length in bytes (page-aligned, non-zero).
    pub bytes: u64,
    /// Mapping direction.
    pub direction: DmaDirection,
}

/// Bounded coherent DMA pool enforcing DMA mask bounds, overflow safety, and
/// leak-free teardown (`dma_alloc_coherent` / `dma_free_coherent`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaCoherentPool<const N: usize> {
    dma_mask: u64,
    slots: [Option<DmaAllocation>; N],
    live_bytes: u64,
}

impl<const N: usize> DmaCoherentPool<N> {
    /// Creates a coherent DMA pool bounded by `dma_mask` (e.g. `u64::MAX` or `(1u64 << 32) - 1`).
    pub const fn new(dma_mask: u64) -> Result<Self, LinuxErrno> {
        if dma_mask < DMA_PAGE_SIZE - 1 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        Ok(Self {
            dma_mask,
            slots: [None; N],
            live_bytes: 0,
        })
    }

    /// Returns total bytes currently allocated and unfreed.
    #[must_use]
    pub const fn live_bytes(&self) -> u64 {
        self.live_bytes
    }

    /// Returns `true` when every allocation has been freed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.live_bytes == 0
    }

    /// Registers a validated coherent DMA allocation, returning its slot index.
    pub fn alloc(
        &mut self,
        dma_addr: u64,
        bytes: u64,
        direction: DmaDirection,
    ) -> Result<usize, LinuxErrno> {
        if bytes == 0 || direction == DmaDirection::None {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if (dma_addr & (DMA_PAGE_SIZE - 1)) != 0 || (bytes & (DMA_PAGE_SIZE - 1)) != 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let end = dma_addr
            .checked_add(bytes)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        if end - 1 > self.dma_mask {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let new_total = self
            .live_bytes
            .checked_add(bytes)
            .ok_or_else(|| LinuxErrno::new(ENOSPC).unwrap())?;
        let mut i = 0;
        while i < N {
            if self.slots[i].is_none() {
                self.slots[i] = Some(DmaAllocation {
                    dma_addr,
                    bytes,
                    direction,
                });
                self.live_bytes = new_total;
                return Ok(i);
            }
            i += 1;
        }
        Err(LinuxErrno::new(ENOSPC).unwrap())
    }

    /// Frees a live coherent allocation slot, rejecting double-free or mismatched size.
    pub fn free(&mut self, slot: usize, dma_addr: u64, bytes: u64) -> Result<(), LinuxErrno> {
        if slot >= N {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        match self.slots[slot] {
            Some(a) if a.dma_addr == dma_addr && a.bytes == bytes => {
                self.slots[slot] = None;
                self.live_bytes -= bytes;
                Ok(())
            }
            _ => Err(LinuxErrno::new(EINVAL).unwrap()),
        }
    }
}

/// Context-enforcing wrapper around [`WorkQueue`] guaranteeing worker execution
/// occurs only in [`ExecutionContext::Process`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkqueueContract<const N: usize> {
    queue: WorkQueue<N>,
}

impl<const N: usize> Default for WorkqueueContract<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> WorkqueueContract<N> {
    /// Creates an empty workqueue contract.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            queue: WorkQueue::new(),
        }
    }

    /// Queues work from either process or atomic/IRQ context.
    pub fn queue_from_any(&mut self, item_id: u32) -> Result<bool, LinuxErrno> {
        self.queue.schedule(item_id)
    }

    /// Dispatches the next work item only in process context.
    pub fn run_next(&mut self, ctx: ExecutionContext) -> Result<Option<u32>, LinuxErrno> {
        if ctx != ExecutionContext::Process {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        self.queue.pop_next()
    }

    /// Completes the running work item.
    pub fn finish(&mut self, item_id: u32) -> Result<(), LinuxErrno> {
        self.queue.complete(item_id)
    }

    /// Synchronous cancel (`cancel_work_sync`) forbidden in atomic context.
    pub fn cancel_sync(&mut self, ctx: ExecutionContext, item_id: u32) -> Result<bool, LinuxErrno> {
        if ctx != ExecutionContext::Process {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        self.queue.cancel(item_id)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn irq_spinlock_and_sleep_guard() {
        let mut lock = IrqSpinlockContract::new();
        assert_eq!(lock.assert_can_sleep(), Ok(()));
        let f = lock.try_lock_irqsave(7, true).unwrap();
        assert_eq!(
            lock.assert_can_sleep(),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            lock.try_lock_irqsave(8, false),
            Err(LinuxErrno::new(EBUSY).unwrap())
        );
        assert_eq!(lock.unlock_irqrestore(f), Ok(true));
        assert_eq!(lock.assert_can_sleep(), Ok(()));
    }

    #[test]
    fn irq_table_balance_and_free_guard() {
        let mut tbl: IrqHandlerTable<4> = IrqHandlerTable::new();
        tbl.request_irq(33, 1, false).unwrap();
        assert_eq!(
            tbl.request_irq(33, 2, true),
            Err(LinuxErrno::new(EBUSY).unwrap())
        );
        assert_eq!(tbl.enable_irq(33, 1), Err(LinuxErrno::new(EINVAL).unwrap()));
        assert_eq!(tbl.disable_irq(33, 1), Ok(1));
        assert_eq!(
            tbl.enter_handler(33, 1),
            Err(LinuxErrno::new(EBUSY).unwrap())
        );
        assert_eq!(tbl.enable_irq(33, 1), Ok(0));
        tbl.enter_handler(33, 1).unwrap();
        assert_eq!(tbl.free_irq(33, 1), Err(LinuxErrno::new(EBUSY).unwrap()));
        tbl.exit_handler(33, 1, IrqReturn::WakeThread).unwrap();
        assert_eq!(tbl.free_irq(33, 1), Err(LinuxErrno::new(EBUSY).unwrap()));
        assert_eq!(tbl.take_threaded_wake(33, 1), Ok(true));
        assert_eq!(tbl.free_irq(33, 1), Ok(()));
        assert!(tbl.is_empty());
    }

    #[test]
    fn dma_coherent_pool_mask_and_leak_free_teardown() {
        let mut pool: DmaCoherentPool<4> = DmaCoherentPool::new((1u64 << 32) - 1).unwrap();
        assert_eq!(
            pool.alloc(1u64 << 32, 4096, DmaDirection::Bidirectional),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        let slot = pool
            .alloc(0x10_0000, 8192, DmaDirection::Bidirectional)
            .unwrap();
        assert_eq!(pool.live_bytes(), 8192);
        assert!(!pool.is_clean());
        pool.free(slot, 0x10_0000, 8192).unwrap();
        assert_eq!(
            pool.free(slot, 0x10_0000, 8192),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert!(pool.is_clean());
    }

    #[test]
    fn workqueue_contract_forbids_atomic_run_and_sync_cancel() {
        let mut wq: WorkqueueContract<4> = WorkqueueContract::new();
        assert_eq!(wq.queue_from_any(5), Ok(true));
        assert_eq!(
            wq.run_next(ExecutionContext::Atomic),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(
            wq.cancel_sync(ExecutionContext::Atomic, 5),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );
        assert_eq!(wq.run_next(ExecutionContext::Process), Ok(Some(5)));
        assert_eq!(wq.finish(5), Ok(()));
    }
}
