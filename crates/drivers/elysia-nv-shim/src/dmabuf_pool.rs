//! Bounded zero-allocation DMA-BUF export/import handle lifecycle pool.

use linuxkpi::errno::{EINVAL, ENOSPC, LinuxErrno};

use crate::prime::{NvidiaPrimeMeta, PrimeLifecycle, validate_export, validate_import};

/// Slot state inside [`DmaBufPool`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DmaBufSlot {
    lifecycle: Option<PrimeLifecycle>,
    meta: NvidiaPrimeMeta,
    size_bytes: u64,
}

impl DmaBufSlot {
    const EMPTY: Self = Self {
        lifecycle: None,
        meta: NvidiaPrimeMeta {
            gpu_index: 0,
            width: 0,
            height: 0,
            pitch: 0,
            fourcc: 0,
        },
        size_bytes: 0,
    };
}

/// Fixed-capacity DMA-BUF export/import handle table ensuring leak-free teardown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufPool<const N: usize> {
    slots: [DmaBufSlot; N],
    max_bo_bytes: u64,
}

impl<const N: usize> DmaBufPool<N> {
    /// Creates an empty pool with the maximum permitted BO size.
    #[must_use]
    pub const fn new(max_bo_bytes: u64) -> Self {
        Self {
            slots: [DmaBufSlot::EMPTY; N],
            max_bo_bytes,
        }
    }

    /// Number of slots whose backing pages are still alive.
    #[must_use]
    pub fn live_count(&self) -> usize {
        self.slots
            .iter()
            .filter(|s| s.lifecycle.is_some_and(PrimeLifecycle::pages_alive))
            .count()
    }

    /// Allocates a new GEM object slot ready for export.
    pub fn alloc_gem(
        &mut self,
        gpu_count: usize,
        size_bytes: u64,
        meta: NvidiaPrimeMeta,
    ) -> Result<usize, LinuxErrno> {
        validate_export(gpu_count, size_bytes, self.max_bo_bytes, meta)
            .map_err(|_| LinuxErrno::new(EINVAL).unwrap())?;
        let Some((idx, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.lifecycle.is_none())
        else {
            return Err(LinuxErrno::new(ENOSPC).unwrap());
        };
        *slot = DmaBufSlot {
            lifecycle: Some(PrimeLifecycle::new_gem()),
            meta,
            size_bytes,
        };
        Ok(idx)
    }

    /// Exports an active GEM slot as a PRIME `dma-buf` fd.
    pub fn export_fd(&mut self, slot_idx: usize) -> Result<(), LinuxErrno> {
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        let lc = slot
            .lifecycle
            .as_mut()
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        if !lc.export_fd() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        Ok(())
    }

    /// Imports an existing exported `dma-buf` fd into a new GEM handle reference.
    pub fn import_gem(&mut self, slot_idx: usize) -> Result<(), LinuxErrno> {
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        validate_import(slot.size_bytes, self.max_bo_bytes, Some(slot.meta))
            .map_err(|_| LinuxErrno::new(EINVAL).unwrap())?;
        let lc = slot
            .lifecycle
            .as_mut()
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        if !lc.import_gem() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        Ok(())
    }

    /// Closes one GEM handle on `slot_idx`; frees the slot when all refs drop.
    pub fn close_gem(&mut self, slot_idx: usize) -> Result<bool, LinuxErrno> {
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        let lc = slot
            .lifecycle
            .as_mut()
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        if !lc.close_gem() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let alive = lc.pages_alive();
        if !alive {
            *slot = DmaBufSlot::EMPTY;
        }
        Ok(alive)
    }

    /// Closes one PRIME `dma-buf` fd reference on `slot_idx`.
    pub fn close_fd(&mut self, slot_idx: usize) -> Result<bool, LinuxErrno> {
        let slot = self
            .slots
            .get_mut(slot_idx)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        let lc = slot
            .lifecycle
            .as_mut()
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        if !lc.close_fd() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let alive = lc.pages_alive();
        if !alive {
            *slot = DmaBufSlot::EMPTY;
        }
        Ok(alive)
    }

    /// Returns `true` if backing pages for `slot_idx` remain alive.
    #[must_use]
    pub fn pages_alive(&self, slot_idx: usize) -> bool {
        self.slots
            .get(slot_idx)
            .and_then(|s| s.lifecycle)
            .is_some_and(PrimeLifecycle::pages_alive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmabuf_pool_enforces_refcounts_and_clean_teardown() {
        let mut pool: DmaBufPool<2> = DmaBufPool::new(64 << 20);
        let meta = NvidiaPrimeMeta {
            gpu_index: 0,
            width: 0,
            height: 0,
            pitch: 0,
            fourcc: 0,
        };
        let id = pool.alloc_gem(1, 4096, meta).unwrap();
        assert_eq!(pool.live_count(), 1);
        pool.export_fd(id).unwrap();
        pool.import_gem(id).unwrap();
        // Close initial GEM, then fd, then imported GEM: pages survive until the last ref drops.
        assert!(pool.close_gem(id).unwrap());
        assert!(pool.close_fd(id).unwrap());
        assert!(pool.close_fd(id).is_err()); // double close rejected
        assert!(!pool.close_gem(id).unwrap());
        assert_eq!(pool.live_count(), 0);
        assert!(!pool.pages_alive(id));
    }
}
