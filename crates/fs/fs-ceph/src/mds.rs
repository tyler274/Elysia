//! `MDS` POSIX inode tree and capability lease revocation manager.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::CephError;

/// Root directory inode ID (matches CephFS `CEPH_INO_ROOT = 1`).
pub const ROOT_INODE: u64 = 1;
/// Maximum inodes permitted in one `MdsServer` instance.
pub const MAX_INODES: usize = 4096;

/// All-ones 32-bit bus/media poison marker (`DAB-1213`).
pub const CEPH_POISON_U32: u32 = 0xFFFF_FFFF;
/// All-ones 64-bit bus/media poison marker (`DAB-1213`).
pub const CEPH_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// CephFS capability lease bit flags.
pub mod cap_bits {
    pub const READ: u8 = 0x01;
    pub const WRITE: u8 = 0x02;
    pub const CACHE: u8 = 0x04;
    pub const VALID_MASK: u8 = READ | WRITE | CACHE;
}

/// POSIX inode type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InodeKind {
    Dir,
    File,
}

/// Metadata stored per CephFS inode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InodeMeta {
    pub ino: u64,
    pub parent: u64,
    pub kind: InodeKind,
    pub mode: u16,
    pub size: u64,
    pub version: u64,
    pub children: BTreeMap<String, u64>,
}

/// One client's active capability grant on an inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapGrant {
    pub client_id: u64,
    pub ino: u64,
    pub caps: u8,
    pub seq: u64,
}

/// Pending revocation notice emitted to a client whose lease conflicts with a new request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevokeNotice {
    pub client_id: u64,
    pub ino: u64,
    pub old_caps: u8,
    pub new_caps: u8,
}

/// Minimal fixed-size cap table helper used for both runtime and Kani proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapLeaseSlot {
    pub active: bool,
    pub client_id: u64,
    pub caps: u8,
}

impl CapLeaseSlot {
    pub const EMPTY: Self = Self {
        active: false,
        client_id: 0,
        caps: 0,
    };
}

/// Grant `requested` caps to `client_id` on a bounded slot table, revoking conflicting caps first.
///
/// Guarantees:
/// - After granting `cap_bits::WRITE`, no other client holds `READ`, `WRITE`, or `CACHE`.
/// - After granting `cap_bits::READ`, no other client holds `WRITE` (downgraded to `READ`).
pub fn apply_cap_grant(
    slots: &mut [CapLeaseSlot],
    client_id: u64,
    requested: u8,
) -> Result<(), CephError> {
    if client_id == 0
        || client_id == CEPH_POISON_U64
        || requested == 0
        || (requested & !cap_bits::VALID_MASK) != 0
    {
        return Err(CephError::InvalidArgument);
    }
    let want_write = (requested & cap_bits::WRITE) != 0;
    let mut existing_idx: Option<usize> = None;
    let mut free_idx: Option<usize> = None;

    for (idx, slot) in slots.iter_mut().enumerate() {
        if slot.active && slot.client_id == client_id {
            existing_idx = Some(idx);
        } else if !slot.active && free_idx.is_none() {
            free_idx = Some(idx);
        } else if slot.active {
            if want_write {
                // Exclusive writer revokes all other clients' R/W/CACHE leases.
                *slot = CapLeaseSlot::EMPTY;
            } else if (slot.caps & cap_bits::WRITE) != 0 {
                // Incoming reader revokes competing writer down to READ.
                slot.caps = cap_bits::READ;
            }
        }
    }

    if let Some(idx) = existing_idx {
        slots[idx].caps |= requested;
        Ok(())
    } else if let Some(idx) = free_idx {
        slots[idx] = CapLeaseSlot {
            active: true,
            client_id,
            caps: requested,
        };
        Ok(())
    } else {
        Err(CephError::CapacityExceeded)
    }
}

/// Check mutual-exclusion coherence across all active cap leases for one inode.
#[must_use]
pub fn caps_are_coherent(slots: &[CapLeaseSlot]) -> bool {
    let mut writers = 0usize;
    let mut active_clients = 0usize;
    for slot in slots {
        if !slot.active {
            continue;
        }
        active_clients += 1;
        if (slot.caps & cap_bits::WRITE) != 0 {
            writers += 1;
        }
    }
    writers == 0 || (writers == 1 && active_clients == 1)
}

/// Validate a single POSIX path component (no slashes, backslashes, empty, `.`, or `..`).
pub fn validate_name(name: &str) -> Result<(), CephError> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.len() > 255
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(CephError::InvalidArgument);
    }
    Ok(())
}

/// Authoritative in-process CephFS `MDS` server daemon.
#[derive(Clone, Debug)]
pub struct MdsServer {
    pub epoch: u64,
    next_ino: u64,
    next_seq: u64,
    inodes: BTreeMap<u64, InodeMeta>,
    caps: BTreeMap<u64, Vec<CapGrant>>,
    revoke_log: Vec<RevokeNotice>,
}

impl MdsServer {
    #[must_use]
    pub fn new(initial_epoch: u64) -> Self {
        let mut inodes = BTreeMap::new();
        inodes.insert(
            ROOT_INODE,
            InodeMeta {
                ino: ROOT_INODE,
                parent: ROOT_INODE,
                kind: InodeKind::Dir,
                mode: 0o755,
                size: 0,
                version: 1,
                children: BTreeMap::new(),
            },
        );
        Self {
            epoch: initial_epoch,
            next_ino: ROOT_INODE + 1,
            next_seq: 1,
            inodes,
            caps: BTreeMap::new(),
            revoke_log: Vec::new(),
        }
    }

    pub fn advance_epoch(&mut self, epoch: u64) -> Result<(), CephError> {
        if epoch == CEPH_POISON_U64 {
            return Err(CephError::InvalidArgument);
        }
        if epoch < self.epoch {
            return Err(CephError::StaleEpoch);
        }
        self.epoch = epoch;
        Ok(())
    }

    fn check_epoch(&self, req_epoch: u64) -> Result<(), CephError> {
        if req_epoch < self.epoch {
            Err(CephError::StaleEpoch)
        } else {
            Ok(())
        }
    }

    /// Create a directory under `parent_ino`.
    pub fn mkdir(
        &mut self,
        req_epoch: u64,
        parent_ino: u64,
        name: &str,
        mode: u16,
    ) -> Result<u64, CephError> {
        self.check_epoch(req_epoch)?;
        validate_name(name)?;
        if self.inodes.len() >= MAX_INODES {
            return Err(CephError::CapacityExceeded);
        }
        let parent = self.inodes.get(&parent_ino).ok_or(CephError::NotFound)?;
        if parent.kind != InodeKind::Dir {
            return Err(CephError::NotDirectory);
        }
        if parent.children.contains_key(name) {
            return Err(CephError::AlreadyExists);
        }

        let ino = self.next_ino;
        self.next_ino += 1;
        self.inodes.insert(
            ino,
            InodeMeta {
                ino,
                parent: parent_ino,
                kind: InodeKind::Dir,
                mode,
                size: 0,
                version: 1,
                children: BTreeMap::new(),
            },
        );
        let parent_mut = self
            .inodes
            .get_mut(&parent_ino)
            .ok_or(CephError::NotFound)?;
        parent_mut.children.insert(name.to_string(), ino);
        parent_mut.version += 1;
        Ok(ino)
    }

    /// Create a regular file under `parent_ino` and return its new inode ID.
    pub fn create_file(
        &mut self,
        req_epoch: u64,
        parent_ino: u64,
        name: &str,
        mode: u16,
    ) -> Result<u64, CephError> {
        self.check_epoch(req_epoch)?;
        validate_name(name)?;
        if self.inodes.len() >= MAX_INODES {
            return Err(CephError::CapacityExceeded);
        }
        let parent = self.inodes.get(&parent_ino).ok_or(CephError::NotFound)?;
        if parent.kind != InodeKind::Dir {
            return Err(CephError::NotDirectory);
        }
        if parent.children.contains_key(name) {
            return Err(CephError::AlreadyExists);
        }

        let ino = self.next_ino;
        self.next_ino += 1;
        self.inodes.insert(
            ino,
            InodeMeta {
                ino,
                parent: parent_ino,
                kind: InodeKind::File,
                mode,
                size: 0,
                version: 1,
                children: BTreeMap::new(),
            },
        );
        let parent_mut = self
            .inodes
            .get_mut(&parent_ino)
            .ok_or(CephError::NotFound)?;
        parent_mut.children.insert(name.to_string(), ino);
        parent_mut.version += 1;
        Ok(ino)
    }

    /// Look up a single child entry under `parent_ino`.
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<u64, CephError> {
        validate_name(name)?;
        let parent = self.inodes.get(&parent_ino).ok_or(CephError::NotFound)?;
        if parent.kind != InodeKind::Dir {
            return Err(CephError::NotDirectory);
        }
        parent
            .children
            .get(name)
            .copied()
            .ok_or(CephError::NotFound)
    }

    /// List sorted `(name, ino)` entries in directory `dir_ino`.
    pub fn readdir(&self, dir_ino: u64) -> Result<Vec<(String, u64)>, CephError> {
        let dir = self.inodes.get(&dir_ino).ok_or(CephError::NotFound)?;
        if dir.kind != InodeKind::Dir {
            return Err(CephError::NotDirectory);
        }
        Ok(dir.children.iter().map(|(k, &v)| (k.clone(), v)).collect())
    }

    /// Return inode metadata.
    pub fn stat(&self, ino: u64) -> Result<&InodeMeta, CephError> {
        self.inodes.get(&ino).ok_or(CephError::NotFound)
    }

    /// Update file size and version after an `OSD` quorum write completes.
    pub fn update_file_size(
        &mut self,
        req_epoch: u64,
        client_id: u64,
        ino: u64,
        new_size: u64,
    ) -> Result<u64, CephError> {
        self.check_epoch(req_epoch)?;
        if !self.client_has_cap(client_id, ino, cap_bits::WRITE) {
            return Err(CephError::PermissionDenied);
        }
        let meta = self.inodes.get_mut(&ino).ok_or(CephError::NotFound)?;
        if meta.kind != InodeKind::File {
            return Err(CephError::IsDirectory);
        }
        meta.size = new_size;
        meta.version += 1;
        Ok(meta.version)
    }

    /// Remove a file or empty directory under `parent_ino`.
    pub fn unlink(
        &mut self,
        req_epoch: u64,
        parent_ino: u64,
        name: &str,
    ) -> Result<InodeMeta, CephError> {
        self.check_epoch(req_epoch)?;
        validate_name(name)?;
        let parent = self.inodes.get(&parent_ino).ok_or(CephError::NotFound)?;
        if parent.kind != InodeKind::Dir {
            return Err(CephError::NotDirectory);
        }
        let child_ino = parent
            .children
            .get(name)
            .copied()
            .ok_or(CephError::NotFound)?;
        let child = self.inodes.get(&child_ino).ok_or(CephError::NotFound)?;
        if child.kind == InodeKind::Dir && !child.children.is_empty() {
            return Err(CephError::DirectoryNotEmpty);
        }
        let parent_mut = self
            .inodes
            .get_mut(&parent_ino)
            .ok_or(CephError::NotFound)?;
        parent_mut.children.remove(name);
        parent_mut.version += 1;
        self.caps.remove(&child_ino);
        self.inodes.remove(&child_ino).ok_or(CephError::NotFound)
    }

    /// Request capability bits for `(client_id, ino)`, returning revocations emitted.
    pub fn acquire_cap(
        &mut self,
        req_epoch: u64,
        client_id: u64,
        ino: u64,
        requested: u8,
    ) -> Result<(CapGrant, Vec<RevokeNotice>), CephError> {
        self.check_epoch(req_epoch)?;
        if client_id == 0
            || client_id == CEPH_POISON_U64
            || requested == 0
            || (requested & !cap_bits::VALID_MASK) != 0
        {
            return Err(CephError::InvalidArgument);
        }
        if !self.inodes.contains_key(&ino) {
            return Err(CephError::NotFound);
        }

        let want_write = (requested & cap_bits::WRITE) != 0;
        let list = self.caps.entry(ino).or_default();
        let mut emitted = Vec::new();
        let mut retained = Vec::with_capacity(list.len() + 1);
        let mut updated_existing: Option<CapGrant> = None;

        for mut grant in list.drain(..) {
            if grant.client_id == client_id {
                grant.caps |= requested;
                grant.seq = self.next_seq;
                self.next_seq += 1;
                updated_existing = Some(grant);
                retained.push(grant);
            } else if want_write {
                let notice = RevokeNotice {
                    client_id: grant.client_id,
                    ino,
                    old_caps: grant.caps,
                    new_caps: 0,
                };
                emitted.push(notice);
                self.revoke_log.push(notice);
            } else if (grant.caps & cap_bits::WRITE) != 0 {
                let notice = RevokeNotice {
                    client_id: grant.client_id,
                    ino,
                    old_caps: grant.caps,
                    new_caps: cap_bits::READ,
                };
                emitted.push(notice);
                self.revoke_log.push(notice);
                grant.caps = cap_bits::READ;
                grant.seq = self.next_seq;
                self.next_seq += 1;
                retained.push(grant);
            } else {
                retained.push(grant);
            }
        }

        let final_grant = match updated_existing {
            Some(g) => g,
            None => {
                let g = CapGrant {
                    client_id,
                    ino,
                    caps: requested,
                    seq: self.next_seq,
                };
                self.next_seq += 1;
                retained.push(g);
                g
            }
        };
        *list = retained;
        Ok((final_grant, emitted))
    }

    /// Return whether `client_id` currently holds all bits in `required` on `ino`.
    #[must_use]
    pub fn client_has_cap(&self, client_id: u64, ino: u64, required: u8) -> bool {
        self.caps.get(&ino).is_some_and(|list| {
            list.iter()
                .any(|g| g.client_id == client_id && (g.caps & required) == required)
        })
    }

    /// Drain recorded revocation notices (used by integration assertions).
    #[must_use]
    pub fn revoke_history(&self) -> &[RevokeNotice] {
        &self.revoke_log
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_revocation_enforces_writer_exclusivity() {
        let mut mds = MdsServer::new(1);
        let dir = mds.mkdir(1, ROOT_INODE, "data", 0o755).expect("mkdir");
        let file = mds.create_file(1, dir, "a.bin", 0o644).expect("create");

        // Client 1 gets exclusive WRITE+READ+CACHE.
        let (_g1, rev1) = mds
            .acquire_cap(
                1,
                1,
                file,
                cap_bits::READ | cap_bits::WRITE | cap_bits::CACHE,
            )
            .expect("cap1");
        assert!(rev1.is_empty());
        assert!(mds.client_has_cap(1, file, cap_bits::WRITE));

        // Client 2 reads: client 1 is downgraded from RW+CACHE -> READ.
        let (_g2, rev2) = mds.acquire_cap(1, 2, file, cap_bits::READ).expect("cap2");
        assert_eq!(rev2.len(), 1);
        assert_eq!(rev2[0].client_id, 1);
        assert_eq!(rev2[0].new_caps, cap_bits::READ);
        assert!(!mds.client_has_cap(1, file, cap_bits::WRITE));
        assert!(mds.client_has_cap(1, file, cap_bits::READ));
        assert!(mds.client_has_cap(2, file, cap_bits::READ));

        // Client 2 escalates to WRITE: client 1 loses all caps.
        let (_g2w, rev3) = mds
            .acquire_cap(1, 2, file, cap_bits::READ | cap_bits::WRITE)
            .expect("cap2w");
        assert_eq!(rev3.len(), 1);
        assert_eq!(rev3[0].client_id, 1);
        assert_eq!(rev3[0].new_caps, 0);
        assert!(!mds.client_has_cap(1, file, cap_bits::READ));
        assert!(mds.client_has_cap(2, file, cap_bits::WRITE));

        // Non-empty directory cannot be removed.
        assert_eq!(
            mds.unlink(1, ROOT_INODE, "data"),
            Err(CephError::DirectoryNotEmpty)
        );
    }
}
