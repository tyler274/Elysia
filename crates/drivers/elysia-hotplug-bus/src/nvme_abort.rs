//! NVMe surprise-pull queue abort coordinator (`DAB-1429`, `M23.2`).
//!
//! Ensures that on `0xFFFF_FFFF` `CSTS` read or bus disconnect:
//! - new submissions are rejected immediately,
//! - every in-flight command ID is aborted with [`NVME_STATUS_ABORTED_SURPRISE`],
//! - DMA buffers cannot be reclaimed until the IOMMU completion-wait fence is acked.

use alloc::vec::Vec;

use crate::pcie_slot::is_surprise_removed_u32;

/// Maximum number of tracked in-flight NVMe command IDs per queue pair.
pub const MAX_INFLIGHT_CMDS: usize = 1024;
/// Synthetic completion status returned to waiters on surprise pull (NVMe `0x0007` abort).
pub const NVME_STATUS_ABORTED_SURPRISE: u16 = 0x0007;

/// Lifecycle state of an NVMe I/O queue pair during hotplug/surprise removal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmeQueueState {
    /// Queue accepts submissions and completions.
    Active,
    /// Surprise pull or disconnect detected; submissions blocked, aborting in-flight I/O.
    Poisoned,
    /// All in-flight commands completed/aborted; awaiting IOMMU fence ack.
    Aborted,
    /// IOMMU invalidation fence acknowledged; queue DMA pages reclaimed.
    Reclaimed,
}

/// Errors emitted by [`NvmeQueueAbortTracker`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvmeAbortError {
    /// In-flight queue reached [`MAX_INFLIGHT_CMDS`].
    QueueFull,
    /// Duplicate command ID submitted while already in flight.
    DuplicateCommandId,
    /// Command ID not found in the in-flight table.
    UnknownCommandId,
    /// Queue is poisoned/aborted/reclaimed and rejects new submissions.
    QueueUnavailable(NvmeQueueState),
    /// DMA buffer reclamation requested before IOMMU fence acknowledgement or abort completion.
    ReclaimNotPermitted,
}

/// Pure-safe tracker for NVMe in-flight commands and surprise-pull abort.
#[derive(Clone, Debug)]
pub struct NvmeQueueAbortTracker {
    state: NvmeQueueState,
    inflight: Vec<u16>,
    aborted_count: u64,
    iommu_fence_acked: bool,
}

impl Default for NvmeQueueAbortTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl NvmeQueueAbortTracker {
    /// Creates an active empty queue abort tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: NvmeQueueState::Active,
            inflight: Vec::new(),
            aborted_count: 0,
            iommu_fence_acked: false,
        }
    }

    /// Returns current queue lifecycle state.
    #[inline]
    #[must_use]
    pub const fn state(&self) -> NvmeQueueState {
        self.state
    }

    /// Returns number of currently in-flight command IDs.
    #[inline]
    #[must_use]
    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    /// Returns cumulative count of commands aborted due to surprise pull.
    #[inline]
    #[must_use]
    pub const fn aborted_count(&self) -> u64 {
        self.aborted_count
    }

    /// Records a newly submitted command ID while the queue is `Active`.
    pub fn submit(&mut self, cid: u16) -> Result<(), NvmeAbortError> {
        if self.state != NvmeQueueState::Active {
            return Err(NvmeAbortError::QueueUnavailable(self.state));
        }
        if self.inflight.len() >= MAX_INFLIGHT_CMDS {
            return Err(NvmeAbortError::QueueFull);
        }
        if self.inflight.contains(&cid) {
            return Err(NvmeAbortError::DuplicateCommandId);
        }
        self.inflight.push(cid);
        Ok(())
    }

    /// Marks a command ID completed normally.
    pub fn complete(&mut self, cid: u16) -> Result<(), NvmeAbortError> {
        let pos = self
            .inflight
            .iter()
            .position(|&c| c == cid)
            .ok_or(NvmeAbortError::UnknownCommandId)?;
        self.inflight.swap_remove(pos);
        Ok(())
    }

    /// Checks an NVMe `CSTS` register read; if poisoned (`0xFFFF_FFFF`), latches
    /// `Poisoned` immediately so further submissions fail closed.
    pub fn observe_csts_read(&mut self, csts: u32) -> bool {
        if is_surprise_removed_u32(csts) && self.state == NvmeQueueState::Active {
            self.state = NvmeQueueState::Poisoned;
            return true;
        }
        false
    }

    /// Triggers surprise-pull abort, draining every in-flight command ID and
    /// returning `(cid, NVME_STATUS_ABORTED_SURPRISE)` pairs.
    pub fn abort_all_inflight(&mut self) -> Vec<(u16, u16)> {
        self.state = NvmeQueueState::Aborted;
        let drained = core::mem::take(&mut self.inflight);
        self.aborted_count = self.aborted_count.saturating_add(drained.len() as u64);
        drained
            .into_iter()
            .map(|cid| (cid, NVME_STATUS_ABORTED_SURPRISE))
            .collect()
    }

    /// Marks the IOMMU completion-wait invalidation fence as acknowledged.
    pub fn ack_iommu_fence(&mut self) {
        self.iommu_fence_acked = true;
    }

    /// Permits queue DMA buffer reclaim strictly after all commands are aborted
    /// and the IOMMU invalidation fence is acknowledged.
    pub fn reclaim_buffers(&mut self) -> Result<(), NvmeAbortError> {
        if self.state != NvmeQueueState::Aborted
            || !self.inflight.is_empty()
            || !self.iommu_fence_acked
        {
            return Err(NvmeAbortError::ReclaimNotPermitted);
        }
        self.state = NvmeQueueState::Reclaimed;
        Ok(())
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn surprise_pull_blocks_submit_aborts_all_and_gates_reclaim() {
        let mut q = NvmeQueueAbortTracker::new();
        q.submit(10).unwrap();
        q.submit(20).unwrap();
        q.submit(30).unwrap();
        q.complete(20).unwrap();
        assert_eq!(q.inflight_len(), 2);

        assert!(!q.observe_csts_read(0x0000_0001));
        assert!(q.observe_csts_read(0xFFFF_FFFF));
        assert_eq!(q.state(), NvmeQueueState::Poisoned);
        assert_eq!(
            q.submit(40),
            Err(NvmeAbortError::QueueUnavailable(NvmeQueueState::Poisoned))
        );
        assert_eq!(
            q.reclaim_buffers(),
            Err(NvmeAbortError::ReclaimNotPermitted)
        );

        let aborted = q.abort_all_inflight();
        assert_eq!(aborted.len(), 2);
        assert_eq!(q.aborted_count(), 2);
        assert!(
            aborted
                .iter()
                .all(|&(_, st)| st == NVME_STATUS_ABORTED_SURPRISE)
        );
        assert_eq!(
            q.reclaim_buffers(),
            Err(NvmeAbortError::ReclaimNotPermitted)
        );

        q.ack_iommu_fence();
        assert_eq!(q.reclaim_buffers(), Ok(()));
        assert_eq!(q.state(), NvmeQueueState::Reclaimed);
    }
}
