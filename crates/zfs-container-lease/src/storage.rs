//! Delegated Elysia-ZFS content-addressed image layer & CoW rootfs store
//! (`M8.7c`, `DAB-602`).

use crate::delegation::{
    DelegatedDatasetGrant, PERM_CLONE, PERM_CREATE, PERM_DESTROY, PERM_MOUNT, PERM_SNAPSHOT,
    validate_dataset_rel_path,
};
use crate::lease_fsm::LeaseError;

/// Immutable content-addressed base image layer slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LayerEntry {
    /// Content-addressed digest identifier (caller-derived 64-bit key over verified SHA-256).
    pub digest_id: u64,
    /// Owning delegated UID.
    pub owner_uid: u32,
    /// Accounted layer byte size charged against the delegated grant quota.
    pub size_bytes: u64,
    /// Whether the layer has been snapshotted read-only and may be cloned.
    pub snapshotted: bool,
    /// Number of active container rootfs clones referencing this layer.
    pub clone_refs: u32,
    /// Whether this slot is occupied.
    pub active: bool,
}

impl LayerEntry {
    const EMPTY: Self = Self {
        digest_id: 0,
        owner_uid: 0,
        size_bytes: 0,
        snapshotted: false,
        clone_refs: 0,
        active: false,
    };
}

/// Active container rootfs CoW clone backed by a pinned read-only layer snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootfsClone {
    /// Logical container identifier.
    pub container_id: u64,
    /// Index of the backing [`LayerEntry`] in [`ZfsContainerStore`].
    pub layer_idx: usize,
    /// Owning delegated UID.
    pub owner_uid: u32,
    /// Writable delta bytes reserved against the delegated grant quota.
    pub delta_bytes: u64,
    /// Whether this slot is occupied.
    pub active: bool,
}

impl RootfsClone {
    const EMPTY: Self = Self {
        container_id: 0,
        layer_idx: 0,
        owner_uid: 0,
        delta_bytes: 0,
        active: false,
    };
}

/// Fixed-capacity, `#![no_std]`, zero-`alloc` Elysia-ZFS container storage driver.
pub struct ZfsContainerStore<const MAX_LAYERS: usize, const MAX_ROOTFS: usize> {
    layers: [LayerEntry; MAX_LAYERS],
    rootfs: [RootfsClone; MAX_ROOTFS],
}

impl<const MAX_LAYERS: usize, const MAX_ROOTFS: usize> Default
    for ZfsContainerStore<MAX_LAYERS, MAX_ROOTFS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_LAYERS: usize, const MAX_ROOTFS: usize> ZfsContainerStore<MAX_LAYERS, MAX_ROOTFS> {
    /// Creates an empty container storage table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            layers: [LayerEntry::EMPTY; MAX_LAYERS],
            rootfs: [RootfsClone::EMPTY; MAX_ROOTFS],
        }
    }

    /// Imports an image layer under `grant`, validating path, permissions, and quota.
    pub fn import_layer(
        &mut self,
        grant: &mut DelegatedDatasetGrant,
        caller_uid: u32,
        rel_path: &[u8],
        digest_id: u64,
        size_bytes: u64,
    ) -> Result<usize, LeaseError> {
        grant.authorize(caller_uid, PERM_CREATE)?;
        validate_dataset_rel_path(rel_path)?;

        let mut free_idx: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_LAYERS {
            let entry = self.layers[i];
            if entry.active && entry.owner_uid == caller_uid && entry.digest_id == digest_id {
                return Err(LeaseError::LayerAlreadyExists);
            }
            if !entry.active && free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }
        let idx = free_idx.ok_or(LeaseError::CapacityExceeded)?;
        grant.quota.try_reserve(size_bytes)?;
        self.layers[idx] = LayerEntry {
            digest_id,
            owner_uid: caller_uid,
            size_bytes,
            snapshotted: false,
            clone_refs: 0,
            active: true,
        };
        Ok(idx)
    }

    /// Marks an imported layer as snapshotted read-only so CoW clones may reference it.
    pub fn snapshot_layer(
        &mut self,
        grant: &DelegatedDatasetGrant,
        caller_uid: u32,
        layer_idx: usize,
    ) -> Result<(), LeaseError> {
        grant.authorize(caller_uid, PERM_SNAPSHOT)?;
        let layer = self
            .layers
            .get_mut(layer_idx)
            .ok_or(LeaseError::LayerNotFound)?;
        if !layer.active || layer.owner_uid != caller_uid {
            return Err(LeaseError::LayerNotFound);
        }
        layer.snapshotted = true;
        Ok(())
    }

    /// Clones a snapshotted read-only base layer into a writable container rootfs.
    pub fn create_container_rootfs(
        &mut self,
        grant: &mut DelegatedDatasetGrant,
        caller_uid: u32,
        rel_path: &[u8],
        container_id: u64,
        layer_idx: usize,
        delta_bytes: u64,
    ) -> Result<usize, LeaseError> {
        grant.authorize(caller_uid, PERM_CLONE | PERM_MOUNT)?;
        validate_dataset_rel_path(rel_path)?;

        let layer = self
            .layers
            .get(layer_idx)
            .ok_or(LeaseError::LayerNotFound)?;
        if !layer.active || layer.owner_uid != caller_uid {
            return Err(LeaseError::LayerNotFound);
        }
        if !layer.snapshotted {
            return Err(LeaseError::LayerNotSnapshotted);
        }
        let next_refs = layer
            .clone_refs
            .checked_add(1)
            .ok_or(LeaseError::CapacityExceeded)?;

        let mut free_idx: Option<usize> = None;
        let mut i = 0usize;
        while i < MAX_ROOTFS {
            if !self.rootfs[i].active {
                free_idx = Some(i);
                break;
            }
            i += 1;
        }
        let ridx = free_idx.ok_or(LeaseError::CapacityExceeded)?;
        grant.quota.try_reserve(delta_bytes)?;
        self.layers[layer_idx].clone_refs = next_refs;
        self.rootfs[ridx] = RootfsClone {
            container_id,
            layer_idx,
            owner_uid: caller_uid,
            delta_bytes,
            active: true,
        };
        Ok(ridx)
    }

    /// Destroys a container rootfs clone, decrementing its parent layer refcount
    /// and releasing its delta quota.
    pub fn destroy_container_rootfs(
        &mut self,
        grant: &mut DelegatedDatasetGrant,
        caller_uid: u32,
        rootfs_idx: usize,
    ) -> Result<(), LeaseError> {
        grant.authorize(caller_uid, PERM_DESTROY)?;
        let clone = *self.rootfs.get(rootfs_idx).ok_or(LeaseError::InvalidSlot)?;
        if !clone.active || clone.owner_uid != caller_uid {
            return Err(LeaseError::PermissionDenied);
        }
        let layer = self
            .layers
            .get_mut(clone.layer_idx)
            .ok_or(LeaseError::LayerNotFound)?;
        layer.clone_refs = layer
            .clone_refs
            .checked_sub(1)
            .ok_or(LeaseError::InvalidTransition)?;
        grant.quota.try_release(clone.delta_bytes)?;
        self.rootfs[rootfs_idx] = RootfsClone::EMPTY;
        Ok(())
    }

    /// Destroys a base image layer, failing closed with [`LeaseError::LayerInUse`]
    /// while any container rootfs clone still references it.
    pub fn destroy_layer(
        &mut self,
        grant: &mut DelegatedDatasetGrant,
        caller_uid: u32,
        layer_idx: usize,
    ) -> Result<(), LeaseError> {
        grant.authorize(caller_uid, PERM_DESTROY)?;
        let layer = *self
            .layers
            .get(layer_idx)
            .ok_or(LeaseError::LayerNotFound)?;
        if !layer.active || layer.owner_uid != caller_uid {
            return Err(LeaseError::LayerNotFound);
        }
        if layer.clone_refs > 0 {
            return Err(LeaseError::LayerInUse);
        }
        grant.quota.try_release(layer.size_bytes)?;
        self.layers[layer_idx] = LayerEntry::EMPTY;
        Ok(())
    }

    /// Returns a read-only view of a layer slot.
    #[must_use]
    pub fn layer(&self, idx: usize) -> Option<&LayerEntry> {
        self.layers.get(idx).filter(|l| l.active)
    }

    /// Returns a read-only view of a rootfs clone slot.
    #[must_use]
    pub fn rootfs(&self, idx: usize) -> Option<&RootfsClone> {
        self.rootfs.get(idx).filter(|r| r.active)
    }

    /// Checks refcount conservation: total `clone_refs` across all active layers
    /// equals the exact number of active rootfs clones.
    #[must_use]
    pub fn refcounts_balanced(&self) -> bool {
        let mut layer_refs = 0u64;
        let mut i = 0usize;
        while i < MAX_LAYERS {
            if self.layers[i].active {
                layer_refs = layer_refs.saturating_add(u64::from(self.layers[i].clone_refs));
            }
            i += 1;
        }
        let mut active_clones = 0u64;
        let mut j = 0usize;
        while j < MAX_ROOTFS {
            if self.rootfs[j].active {
                active_clones = active_clones.saturating_add(1);
            }
            j += 1;
        }
        layer_refs == active_clones
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delegation::PERM_ALL;

    #[test]
    fn layer_snapshot_clone_refcount_and_destroy_lifecycle() {
        let mut grant = DelegatedDatasetGrant::new(1000, PERM_ALL, 7, 4096).unwrap();
        let mut store = ZfsContainerStore::<4, 4>::new();

        let l0 = store
            .import_layer(&mut grant, 1000, b"layers/base", 0xAAAA, 1000)
            .unwrap();
        assert_eq!(
            store.import_layer(&mut grant, 1000, b"layers/base2", 0xAAAA, 1000),
            Err(LeaseError::LayerAlreadyExists)
        );
        // Must snapshot before cloning.
        assert_eq!(
            store.create_container_rootfs(&mut grant, 1000, b"ctr/c1", 1, l0, 200),
            Err(LeaseError::LayerNotSnapshotted)
        );
        store.snapshot_layer(&grant, 1000, l0).unwrap();

        let c1 = store
            .create_container_rootfs(&mut grant, 1000, b"ctr/c1", 1, l0, 200)
            .unwrap();
        assert!(store.refcounts_balanced());
        assert_eq!(store.layer(l0).unwrap().clone_refs, 1);
        assert_eq!(grant.quota.used_bytes, 1200);

        // Cross-UID access denied.
        assert_eq!(
            store.destroy_container_rootfs(&mut grant, 1001, c1),
            Err(LeaseError::PermissionDenied)
        );
        // Base layer cannot be destroyed while cloned.
        assert_eq!(
            store.destroy_layer(&mut grant, 1000, l0),
            Err(LeaseError::LayerInUse)
        );

        store
            .destroy_container_rootfs(&mut grant, 1000, c1)
            .unwrap();
        assert!(store.refcounts_balanced());
        assert_eq!(store.layer(l0).unwrap().clone_refs, 0);
        store.destroy_layer(&mut grant, 1000, l0).unwrap();
        assert_eq!(grant.quota.used_bytes, 0);
        assert!(store.refcounts_balanced());
    }
}
