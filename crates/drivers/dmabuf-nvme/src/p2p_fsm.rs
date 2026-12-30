//! Zero-`alloc` Linux `v7.4` `io_uring` `REQ_DMABUF` / `bi_dmabuf_map` <->
//! `nvme-pci` P2P DMA lifecycle state machine and Loom-checked atomic refcount.
//!
//! Models `struct dma_buf_io_ctx`, `struct dma_buf_io_map`, and
//! `struct nvme_dma_buf_list` (`drivers/nvme/host/pci-dmabuf.h`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::uapi::{
    DmaDirection, DmabufError, IO_REGBUF_IMPORT_ALLOW_DMABUF, REQ_DMABUF, SgEntry,
    validate_sg_table,
};

/// Maximum tracked `dma-buf` I/O contexts per NVMe controller list.
pub const MAX_NVME_DMABUF_CTXS: usize = 32;

/// Lifecycle state of a `DmaBufIoCtx` mapping.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaBufIoState {
    /// Context registered, no active `bi_dmabuf_map`.
    Unmapped = 0,
    /// Active scatter-gather map ready for `REQ_DMABUF` attachments.
    Mapped = 1,
    /// Invalidation received while `inflight_refs > 0`; new submissions denied
    /// and unmap deferred until the last reference drops.
    Invalidating = 2,
    /// Device removed or context released; terminal state (never resurrects).
    Dead = 3,
}

/// Active driver-specific mapping attached via `bio->bi_dmabuf_map`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BiDmabufMap {
    /// Monotonic generation number preventing stale `REQ_DMABUF` reuse.
    pub generation: u64,
    /// Total mapped length in bytes.
    pub size_bytes: u64,
    /// Number of validated scatter-gather segments.
    pub sg_count: usize,
    /// DMA direction.
    pub dir: DmaDirection,
    /// Number of live requests referencing this mapping.
    pub inflight_refs: u32,
}

/// Validated `REQ_DMABUF` handle attached to a single block I/O request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReqDmabufToken {
    /// Context slot index in `NvmeDmaBufList`.
    pub ctx_id: usize,
    /// Generation of the attached `BiDmabufMap`.
    pub generation: u64,
    /// Always has `REQ_DMABUF` set.
    pub blk_opf: u64,
}

/// Per-registration `dma-buf` <-> `nvme-pci` I/O context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufIoCtx {
    /// Current FSM state.
    pub state: DmaBufIoState,
    /// Monotonically incremented on each `create_map`.
    pub next_generation: u64,
    /// Active map (`Some` iff `state` is `Mapped` or `Invalidating`, or `Dead`
    /// while draining remaining references).
    pub active_map: Option<BiDmabufMap>,
    /// Owner sandbox container ID (`0` for host root).
    pub owner_container_id: u64,
    /// Buffer byte size (4 KiB-aligned, `<= u32::MAX`).
    pub size_bytes: u64,
    /// DMA direction.
    pub dir: DmaDirection,
    /// Number of completed unmap operations (monotonic audit counter).
    pub unmap_count: u64,
}

impl DmaBufIoCtx {
    /// Creates a new unmapped context.
    #[must_use]
    pub const fn new(owner_container_id: u64, size_bytes: u64, dir: DmaDirection) -> Self {
        Self {
            state: DmaBufIoState::Unmapped,
            next_generation: 1,
            active_map: None,
            owner_container_id,
            size_bytes,
            dir,
            unmap_count: 0,
        }
    }

    /// Creates a new `BiDmabufMap` after validating the scatter-gather table.
    pub fn create_map(&mut self, sg_table: &[SgEntry]) -> Result<u64, DmabufError> {
        if self.state == DmaBufIoState::Dead {
            return Err(DmabufError::NoDev);
        }
        if self.state != DmaBufIoState::Unmapped {
            return Err(DmabufError::Busy);
        }
        validate_sg_table(sg_table, self.size_bytes)?;
        let generation = self.next_generation;
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .ok_or(DmabufError::Overflow)?;
        self.active_map = Some(BiDmabufMap {
            generation,
            size_bytes: self.size_bytes,
            sg_count: sg_table.len(),
            dir: self.dir,
            inflight_refs: 0,
        });
        self.state = DmaBufIoState::Mapped;
        Ok(generation)
    }

    /// Checks whether a `REQ_DMABUF` request may attach to `active_map`,
    /// enforcing `IO_REGBUF_IMPORT_ALLOW_DMABUF` and live state.
    pub fn acquire_req(
        &mut self,
        ctx_id: usize,
        import_flags: u32,
        req_offset: u64,
        req_len: u64,
    ) -> Result<ReqDmabufToken, DmabufError> {
        if (import_flags & IO_REGBUF_IMPORT_ALLOW_DMABUF) == 0 {
            return Err(DmabufError::Invalid);
        }
        if self.state == DmaBufIoState::Dead {
            return Err(DmabufError::NoDev);
        }
        if self.state != DmaBufIoState::Mapped {
            return Err(DmabufError::Canceled);
        }
        let end = req_offset
            .checked_add(req_len)
            .ok_or(DmabufError::Overflow)?;
        if req_len == 0 || end > self.size_bytes {
            return Err(DmabufError::Invalid);
        }
        let Some(map) = self.active_map.as_mut() else {
            return Err(DmabufError::Invalid);
        };
        map.inflight_refs = map
            .inflight_refs
            .checked_add(1)
            .ok_or(DmabufError::Overflow)?;
        Ok(ReqDmabufToken {
            ctx_id,
            generation: map.generation,
            blk_opf: REQ_DMABUF,
        })
    }

    /// Releases a previously acquired `REQ_DMABUF` token. Unmaps immediately if
    /// the last in-flight reference drops while `Invalidating` or `Dead`.
    pub fn release_req(&mut self, tok: ReqDmabufToken) -> Result<bool, DmabufError> {
        if (tok.blk_opf & REQ_DMABUF) == 0 {
            return Err(DmabufError::Invalid);
        }
        let Some(map) = self.active_map.as_mut() else {
            return Err(DmabufError::Invalid);
        };
        if map.generation != tok.generation || map.inflight_refs == 0 {
            return Err(DmabufError::Invalid);
        }
        map.inflight_refs -= 1;
        if map.inflight_refs == 0
            && matches!(
                self.state,
                DmaBufIoState::Invalidating | DmaBufIoState::Dead
            )
        {
            self.active_map = None;
            self.unmap_count = self.unmap_count.saturating_add(1);
            if self.state == DmaBufIoState::Invalidating {
                self.state = DmaBufIoState::Unmapped;
            }
            return Ok(true);
        }
        Ok(false)
    }

    /// Handles exporter `invalidate_mappings` (`nvme_dmabuf_invalidate_mappings`).
    ///
    /// Returns `Ok(true)` if the mapping was immediately unmapped, or
    /// `Ok(false)` if unmapping is deferred pending in-flight drain.
    pub fn invalidate_mappings(&mut self) -> Result<bool, DmabufError> {
        match self.state {
            DmaBufIoState::Unmapped | DmaBufIoState::Dead => Ok(true),
            DmaBufIoState::Invalidating => Ok(false),
            DmaBufIoState::Mapped => {
                let refs = self.active_map.map_or(0, |m| m.inflight_refs);
                if refs == 0 {
                    self.active_map = None;
                    self.unmap_count = self.unmap_count.saturating_add(1);
                    self.state = DmaBufIoState::Unmapped;
                    Ok(true)
                } else {
                    self.state = DmaBufIoState::Invalidating;
                    Ok(false)
                }
            }
        }
    }

    /// Permanently marks the context dead (device unplug or container kill).
    /// Returns remaining in-flight references that must still drain.
    pub fn kill(&mut self) -> u32 {
        let refs = self.active_map.map_or(0, |m| m.inflight_refs);
        if refs == 0 && self.active_map.is_some() {
            self.active_map = None;
            self.unmap_count = self.unmap_count.saturating_add(1);
        }
        self.state = DmaBufIoState::Dead;
        refs
    }

    /// Returns `true` if no safety invariant is violated (safe to inspect in
    /// tests, Kani, and Verus models).
    #[must_use]
    pub const fn invariant_holds(&self) -> bool {
        match self.state {
            DmaBufIoState::Unmapped => self.active_map.is_none(),
            DmaBufIoState::Mapped => self.active_map.is_some(),
            DmaBufIoState::Invalidating => match self.active_map {
                Some(m) => m.inflight_refs > 0,
                None => false,
            },
            DmaBufIoState::Dead => match self.active_map {
                Some(m) => m.inflight_refs > 0,
                None => true,
            },
        }
    }
}

/// Bounded zero-`alloc` NVMe controller list (`struct nvme_dma_buf_list`).
#[derive(Debug)]
pub struct NvmeDmaBufList {
    dead: bool,
    slots: [Option<DmaBufIoCtx>; MAX_NVME_DMABUF_CTXS],
}

impl Default for NvmeDmaBufList {
    fn default() -> Self {
        Self::new()
    }
}

impl NvmeDmaBufList {
    /// Creates an empty live controller list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            dead: false,
            slots: [None; MAX_NVME_DMABUF_CTXS],
        }
    }

    /// Returns whether `remove_device` has marked this list dead.
    #[must_use]
    pub const fn is_dead(&self) -> bool {
        self.dead
    }

    /// Registers a new `DmaBufIoCtx` slot on this controller.
    pub fn register(&mut self, ctx: DmaBufIoCtx) -> Result<usize, DmabufError> {
        if self.dead {
            return Err(DmabufError::NoDev);
        }
        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(ctx);
                return Ok(i);
            }
        }
        Err(DmabufError::NoMem)
    }

    /// Mutable reference to a live slot.
    pub fn get_mut(&mut self, id: usize) -> Option<&mut DmaBufIoCtx> {
        self.slots.get_mut(id)?.as_mut()
    }

    /// Handles `nvme_pci_remove_dmabuf`: marks the list and every attached
    /// context dead and returns the total number of still-draining references.
    pub fn remove_device(&mut self) -> u32 {
        self.dead = true;
        let mut draining = 0u32;
        for ctx in self.slots.iter_mut().flatten() {
            draining = draining.saturating_add(ctx.kill());
        }
        draining
    }
}

/// Bit 63 in `AtomicMapRef::state` marks invalidation / drain started (no new
/// live acquisitions allowed once set — modeled after Linux `percpu_ref_tryget_live_rcu`).
const REF_DEAD_BIT: u64 = 1u64 << 63;
const REF_COUNT_MASK: u64 = !REF_DEAD_BIT;

/// Lock-free atomic mapping refcount with fail-closed invalidation drain.
///
/// Uses `core::sync::atomic::AtomicU64` in production and
/// `loom::sync::atomic::AtomicU64` under `--cfg loom`.
#[derive(Debug)]
pub struct AtomicMapRef {
    state: AtomicU64,
}

impl AtomicMapRef {
    /// Creates a new live reference counter initialized with `0` active refs.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Attempts to acquire a live reference. Fails (`false`) once
    /// [`begin_invalidate`](Self::begin_invalidate) has been called.
    pub fn try_get_live(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & REF_DEAD_BIT) != 0 {
                return false;
            }
            let count = cur & REF_COUNT_MASK;
            if count == REF_COUNT_MASK {
                return false;
            }
            match self.state.compare_exchange_weak(
                cur,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Drops one active reference. Returns `true` for **exactly one** caller
    /// when `REF_DEAD_BIT` is set and the count transitions `1 -> 0` (safe to
    /// unmap DMA pages).
    pub fn put(&self) -> bool {
        let prev = self.state.fetch_sub(1, Ordering::AcqRel);
        let prev_count = prev & REF_COUNT_MASK;
        (prev & REF_DEAD_BIT) != 0 && prev_count == 1
    }

    /// Permanently disables future `try_get_live` calls. Returns `true` if
    /// active count was already `0` (safe to unmap immediately).
    pub fn begin_invalidate(&self) -> bool {
        let prev = self.state.fetch_or(REF_DEAD_BIT, Ordering::AcqRel);
        (prev & REF_DEAD_BIT) == 0 && (prev & REF_COUNT_MASK) == 0
    }
}

impl Default for AtomicMapRef {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn p2p_fsm_defers_unmap_until_inflight_drains() {
        let sg = [SgEntry {
            dma_addr: 0x4000_0000,
            len: 8192,
        }];
        let mut list = NvmeDmaBufList::new();
        let id = list
            .register(DmaBufIoCtx::new(7, 8192, DmaDirection::Bidirectional))
            .unwrap();
        let ctx = list.get_mut(id).unwrap();
        let gen1 = ctx.create_map(&sg).unwrap();
        assert!(ctx.invariant_holds());

        let t1 = ctx
            .acquire_req(id, IO_REGBUF_IMPORT_ALLOW_DMABUF, 0, 4096)
            .unwrap();
        assert_eq!(t1.generation, gen1);
        assert_ne!(t1.blk_opf & REQ_DMABUF, 0);

        // Invalidation while t1 is live defers unmap and blocks new requests.
        assert_eq!(ctx.invalidate_mappings(), Ok(false));
        assert_eq!(ctx.state, DmaBufIoState::Invalidating);
        assert!(ctx.invariant_holds());
        assert_eq!(
            ctx.acquire_req(id, IO_REGBUF_IMPORT_ALLOW_DMABUF, 0, 4096),
            Err(DmabufError::Canceled)
        );

        // Last put unmaps and transitions back to Unmapped.
        assert_eq!(ctx.release_req(t1), Ok(true));
        assert_eq!(ctx.state, DmaBufIoState::Unmapped);
        assert_eq!(ctx.unmap_count, 1);
        assert!(ctx.invariant_holds());

        // Device removal marks everything dead permanently.
        let gen2 = ctx.create_map(&sg).unwrap();
        assert!(gen2 > gen1);
        let t2 = ctx
            .acquire_req(id, IO_REGBUF_IMPORT_ALLOW_DMABUF, 4096, 4096)
            .unwrap();
        assert_eq!(list.remove_device(), 1);
        assert!(list.is_dead());
        assert_eq!(
            list.register(DmaBufIoCtx::new(7, 4096, DmaDirection::ToDevice)),
            Err(DmabufError::NoDev)
        );
        let ctx = list.get_mut(id).unwrap();
        assert_eq!(ctx.state, DmaBufIoState::Dead);
        assert_eq!(ctx.create_map(&sg), Err(DmabufError::NoDev));
        assert_eq!(ctx.release_req(t2), Ok(true));
        assert_eq!(ctx.state, DmaBufIoState::Dead);
        assert_eq!(ctx.unmap_count, 2);
        assert!(ctx.invariant_holds());
    }
}
