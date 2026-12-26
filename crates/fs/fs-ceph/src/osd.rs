//! `OSD` PG object store with CRC32C payload integrity and replicated WAL quorum.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::CephError;
use crate::crc32c;
use crate::crush::PgId;
use crate::mon::quorum_threshold;

/// Maximum replication log entries retained per PG replica.
pub const MAX_PG_LOG_ENTRIES: usize = 512;

/// Unique RADOS object identifier within a pool.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId {
    pub pool_id: u32,
    pub name: String,
}

impl ObjectId {
    #[must_use]
    pub fn pg_id(&self, pg_count: u32) -> PgId {
        let seed = if pg_count == 0 {
            0
        } else {
            crc32c::checksum(self.name.as_bytes()) % pg_count
        };
        PgId {
            pool_id: self.pool_id,
            seed,
        }
    }
}

/// Monotonic Ceph object version pair `(epoch, version)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ObjectVersion {
    pub epoch: u64,
    pub version: u64,
}

/// Object mutation kind recorded in the PG replication log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PgOpKind {
    Write,
    Delete,
}

/// Single write-ahead PG log entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgLogEntry {
    pub version: ObjectVersion,
    pub op: PgOpKind,
    pub object: ObjectId,
    pub crc32c: u32,
    pub size: u64,
}

/// Stored RADOS object payload protected by Castagnoli CRC32C.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    pub data: Vec<u8>,
    pub crc32c: u32,
    pub version: ObjectVersion,
}

/// Read-only object metadata returned by `stat`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectStat {
    pub size: u64,
    pub crc32c: u32,
    pub version: ObjectVersion,
}

/// Per-OSD placement group replica state.
#[derive(Clone, Debug)]
pub struct OsdReplica {
    pub osd_id: u32,
    pub current_epoch: u64,
    pub online: bool,
    pub committed_version: u64,
    pub objects: BTreeMap<ObjectId, StoredObject>,
    pub log: Vec<PgLogEntry>,
}

impl OsdReplica {
    #[must_use]
    pub fn new(osd_id: u32, initial_epoch: u64) -> Self {
        Self {
            osd_id,
            current_epoch: initial_epoch,
            online: true,
            committed_version: 0,
            objects: BTreeMap::new(),
            log: Vec::new(),
        }
    }

    /// Reject stale epochs and advance OSD epoch monotonically.
    pub fn advance_epoch(&mut self, epoch: u64) -> Result<(), CephError> {
        if epoch < self.current_epoch {
            return Err(CephError::StaleEpoch);
        }
        self.current_epoch = epoch;
        Ok(())
    }

    /// Apply a replicated write locally after epoch fencing and capacity checks.
    pub fn apply_write(
        &mut self,
        obj: ObjectId,
        data: Vec<u8>,
        version: ObjectVersion,
    ) -> Result<u32, CephError> {
        if !self.online {
            return Err(CephError::NotFound);
        }
        if version.epoch < self.current_epoch {
            return Err(CephError::StaleEpoch);
        }
        if version.version <= self.committed_version {
            return Err(CephError::StaleEpoch);
        }
        if version.epoch == crate::mds::CEPH_POISON_U64
            || version.version == crate::mds::CEPH_POISON_U64
            || obj.pool_id == crate::mds::CEPH_POISON_U32
        {
            return Err(CephError::InvalidArgument);
        }
        if data.len() > crate::msgr2::MAX_FRAME_PAYLOAD_BYTES {
            return Err(CephError::FrameTooLarge);
        }
        if self.log.len() >= MAX_PG_LOG_ENTRIES {
            return Err(CephError::CapacityExceeded);
        }
        let crc = crc32c::checksum(&data);
        let size = data.len() as u64;
        self.current_epoch = version.epoch;
        self.committed_version = version.version;
        self.objects.insert(
            obj.clone(),
            StoredObject {
                data,
                crc32c: crc,
                version,
            },
        );
        self.log.push(PgLogEntry {
            version,
            op: PgOpKind::Write,
            object: obj,
            crc32c: crc,
            size,
        });
        Ok(crc)
    }

    /// Apply a replicated delete locally.
    pub fn apply_delete(
        &mut self,
        obj: &ObjectId,
        version: ObjectVersion,
    ) -> Result<(), CephError> {
        if !self.online {
            return Err(CephError::NotFound);
        }
        if version.epoch < self.current_epoch || version.version <= self.committed_version {
            return Err(CephError::StaleEpoch);
        }
        if version.epoch == crate::mds::CEPH_POISON_U64
            || version.version == crate::mds::CEPH_POISON_U64
            || obj.pool_id == crate::mds::CEPH_POISON_U32
        {
            return Err(CephError::InvalidArgument);
        }
        if self.log.len() >= MAX_PG_LOG_ENTRIES {
            return Err(CephError::CapacityExceeded);
        }
        self.current_epoch = version.epoch;
        self.committed_version = version.version;
        self.objects.remove(obj);
        self.log.push(PgLogEntry {
            version,
            op: PgOpKind::Delete,
            object: obj.clone(),
            crc32c: 0,
            size: 0,
        });
        Ok(())
    }

    /// Read and CRC32C-verify an object stored on this replica.
    pub fn read_verified(&self, obj: &ObjectId) -> Result<&[u8], CephError> {
        if !self.online {
            return Err(CephError::NotFound);
        }
        let stored = self.objects.get(obj).ok_or(CephError::NotFound)?;
        if crc32c::checksum(&stored.data) != stored.crc32c {
            return Err(CephError::CrcMismatch);
        }
        Ok(&stored.data)
    }

    /// Return object metadata after verifying stored CRC32C.
    pub fn stat_verified(&self, obj: &ObjectId) -> Result<ObjectStat, CephError> {
        if !self.online {
            return Err(CephError::NotFound);
        }
        let stored = self.objects.get(obj).ok_or(CephError::NotFound)?;
        if crc32c::checksum(&stored.data) != stored.crc32c {
            return Err(CephError::CrcMismatch);
        }
        Ok(ObjectStat {
            size: stored.data.len() as u64,
            crc32c: stored.crc32c,
            version: stored.version,
        })
    }

    /// Catch up a lagging replica from an authoritative source replica.
    pub fn recover_from(&mut self, primary: &OsdReplica) -> Result<usize, CephError> {
        if !self.online || !primary.online {
            return Err(CephError::NotFound);
        }
        if primary.current_epoch < self.current_epoch {
            return Err(CephError::StaleEpoch);
        }
        let mut applied = 0usize;
        for entry in &primary.log {
            if entry.version.version <= self.committed_version {
                continue;
            }
            if self.log.len() >= MAX_PG_LOG_ENTRIES {
                return Err(CephError::CapacityExceeded);
            }
            match entry.op {
                PgOpKind::Write => {
                    if let Some(obj) = primary.objects.get(&entry.object) {
                        if crc32c::checksum(&obj.data) != obj.crc32c {
                            return Err(CephError::CrcMismatch);
                        }
                        self.objects.insert(entry.object.clone(), obj.clone());
                    }
                    self.committed_version = entry.version.version;
                    self.log.push(entry.clone());
                }
                PgOpKind::Delete => {
                    self.objects.remove(&entry.object);
                    self.committed_version = entry.version.version;
                    self.log.push(entry.clone());
                }
            }
            applied += 1;
        }
        self.current_epoch = primary.current_epoch;
        Ok(applied)
    }
}

/// Pure quorum-commit state tracker used by replication coordinator and formal proofs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumCommitState {
    pub acting_count: usize,
    pub committed_epoch: u64,
    pub committed_version: u64,
}

impl QuorumCommitState {
    #[must_use]
    pub const fn new(acting_count: usize, initial_epoch: u64) -> Self {
        Self {
            acting_count,
            committed_epoch: initial_epoch,
            committed_version: 0,
        }
    }

    #[must_use]
    pub const fn required_acks(&self) -> usize {
        quorum_threshold(self.acting_count)
    }

    /// Commit `(epoch, version)` only when `acks` meets strict majority and fences stale epochs.
    pub fn try_commit(
        &mut self,
        version: ObjectVersion,
        acks: usize,
    ) -> Result<ObjectVersion, CephError> {
        if self.acting_count == 0 {
            return Err(CephError::NoEligibleOsd);
        }
        if version.epoch < self.committed_epoch || version.version <= self.committed_version {
            return Err(CephError::StaleEpoch);
        }
        if acks < self.required_acks() || acks > self.acting_count {
            return Err(CephError::NoQuorum);
        }
        self.committed_epoch = version.epoch;
        self.committed_version = version.version;
        Ok(version)
    }
}

/// Multi-OSD replicated storage cluster coordinating quorum writes, reads, and recovery.
#[derive(Clone, Debug)]
pub struct OsdCluster {
    pub osds: BTreeMap<u32, OsdReplica>,
    pub next_version: u64,
    pub committed_epoch: u64,
}

impl OsdCluster {
    #[must_use]
    pub fn new(osd_ids: &[u32], initial_epoch: u64) -> Self {
        let mut osds = BTreeMap::new();
        for &id in osd_ids {
            osds.insert(id, OsdReplica::new(id, initial_epoch));
        }
        Self {
            osds,
            next_version: 1,
            committed_epoch: initial_epoch,
        }
    }

    /// Replicate a write to `acting_set`, committing only if strict majority acks.
    pub fn replicated_write(
        &mut self,
        acting_set: &[u32],
        epoch: u64,
        obj: ObjectId,
        data: Vec<u8>,
    ) -> Result<(ObjectVersion, usize), CephError> {
        if acting_set.is_empty() {
            return Err(CephError::NoEligibleOsd);
        }
        // Reject poison OSD IDs and duplicates that would inflate quorum counts.
        for (i, &id) in acting_set.iter().enumerate() {
            if id == crate::mds::CEPH_POISON_U32 {
                return Err(CephError::InvalidArgument);
            }
            if acting_set[i + 1..].contains(&id) {
                return Err(CephError::InvalidArgument);
            }
        }
        if epoch == crate::mds::CEPH_POISON_U64 {
            return Err(CephError::InvalidArgument);
        }
        if epoch < self.committed_epoch {
            return Err(CephError::StaleEpoch);
        }
        let online_count = acting_set
            .iter()
            .filter(|id| self.osds.get(id).is_some_and(|r| r.online))
            .count();
        let needed = quorum_threshold(acting_set.len());
        if online_count < needed {
            return Err(CephError::NoQuorum);
        }

        let ver = ObjectVersion {
            epoch,
            version: self.next_version,
        };
        let mut acks = 0usize;
        for &osd_id in acting_set {
            if let Some(replica) = self.osds.get_mut(&osd_id)
                && replica.online
            {
                replica.apply_write(obj.clone(), data.clone(), ver)?;
                acks += 1;
            }
        }
        if acks < needed {
            return Err(CephError::NoQuorum);
        }
        self.committed_epoch = epoch;
        self.next_version += 1;
        Ok((ver, acks))
    }

    /// Replicate a delete to `acting_set` under strict-majority quorum.
    pub fn replicated_delete(
        &mut self,
        acting_set: &[u32],
        epoch: u64,
        obj: &ObjectId,
    ) -> Result<(ObjectVersion, usize), CephError> {
        if acting_set.is_empty() {
            return Err(CephError::NoEligibleOsd);
        }
        for (i, &id) in acting_set.iter().enumerate() {
            if id == crate::mds::CEPH_POISON_U32 {
                return Err(CephError::InvalidArgument);
            }
            if acting_set[i + 1..].contains(&id) {
                return Err(CephError::InvalidArgument);
            }
        }
        if epoch == crate::mds::CEPH_POISON_U64 {
            return Err(CephError::InvalidArgument);
        }
        if epoch < self.committed_epoch {
            return Err(CephError::StaleEpoch);
        }
        let online_count = acting_set
            .iter()
            .filter(|id| self.osds.get(id).is_some_and(|r| r.online))
            .count();
        let needed = quorum_threshold(acting_set.len());
        if online_count < needed {
            return Err(CephError::NoQuorum);
        }

        let ver = ObjectVersion {
            epoch,
            version: self.next_version,
        };
        let mut acks = 0usize;
        for &osd_id in acting_set {
            if let Some(replica) = self.osds.get_mut(&osd_id)
                && replica.online
            {
                replica.apply_delete(obj, ver)?;
                acks += 1;
            }
        }
        if acks < needed {
            return Err(CephError::NoQuorum);
        }
        self.committed_epoch = epoch;
        self.next_version += 1;
        Ok((ver, acks))
    }

    /// Read an object from the highest-version online CRC-verified replica in `acting_set`.
    pub fn read_object(&self, acting_set: &[u32], obj: &ObjectId) -> Result<Vec<u8>, CephError> {
        let mut best: Option<(ObjectVersion, Vec<u8>)> = None;
        let mut saw_crc_error = false;
        for &osd_id in acting_set {
            let Some(replica) = self.osds.get(&osd_id) else {
                continue;
            };
            if !replica.online {
                continue;
            }
            match replica.objects.get(obj) {
                Some(stored) => {
                    if crc32c::checksum(&stored.data) != stored.crc32c {
                        saw_crc_error = true;
                        continue;
                    }
                    let replace = match best.as_ref() {
                        Some((v, _)) => stored.version > *v,
                        None => true,
                    };
                    if replace {
                        best = Some((stored.version, stored.data.clone()));
                    }
                }
                None => continue,
            }
        }
        if let Some((_, data)) = best {
            Ok(data)
        } else if saw_crc_error {
            Err(CephError::CrcMismatch)
        } else {
            Err(CephError::NotFound)
        }
    }

    /// Recover a lagging OSD replica from a healthy peer replica.
    pub fn recover_osd(&mut self, lagging_id: u32, source_id: u32) -> Result<usize, CephError> {
        if lagging_id == source_id {
            return Err(CephError::InvalidArgument);
        }
        let source = self
            .osds
            .get(&source_id)
            .cloned()
            .ok_or(CephError::NotFound)?;
        let target = self.osds.get_mut(&lagging_id).ok_or(CephError::NotFound)?;
        target.recover_from(&source)
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    #[test]
    fn quorum_write_tamper_and_recovery() {
        let mut cluster = OsdCluster::new(&[0, 1, 2], 1);
        let obj = ObjectId {
            pool_id: 1,
            name: "inode-2.0".to_string(),
        };
        let (ver, acks) = cluster
            .replicated_write(&[0, 1, 2], 1, obj.clone(), b"hello-ceph".to_vec())
            .expect("write");
        assert_eq!(acks, 3);
        assert_eq!(ver.version, 1);

        // Take OSD 2 offline; 2/3 still commits.
        cluster.osds.get_mut(&2).unwrap().online = false;
        let (_ver2, acks2) = cluster
            .replicated_write(&[0, 1, 2], 2, obj.clone(), b"hello-v2".to_vec())
            .expect("write v2");
        assert_eq!(acks2, 2);

        // Take OSD 1 offline too; 1/3 loses quorum and fails closed.
        cluster.osds.get_mut(&1).unwrap().online = false;
        assert_eq!(
            cluster.replicated_write(&[0, 1, 2], 2, obj.clone(), b"blocked".to_vec()),
            Err(CephError::NoQuorum)
        );

        // Bring OSD 2 back and recover from OSD 0.
        cluster.osds.get_mut(&2).unwrap().online = true;
        let recovered = cluster.recover_osd(2, 0).expect("recover");
        assert_eq!(recovered, 1);
        assert_eq!(
            cluster.osds.get(&2).unwrap().read_verified(&obj),
            Ok(b"hello-v2".as_slice())
        );

        // Corrupt OSD 0 payload directly; strict single-replica read detects CRC mismatch.
        cluster
            .osds
            .get_mut(&0)
            .unwrap()
            .objects
            .get_mut(&obj)
            .unwrap()
            .data[0] ^= 0xFF;
        assert_eq!(
            cluster.osds.get(&0).unwrap().read_verified(&obj),
            Err(CephError::CrcMismatch)
        );
        // Cluster read transparently serves uncorrupted data from OSD 2.
        assert_eq!(
            cluster.read_object(&[0, 1, 2], &obj),
            Ok(b"hello-v2".to_vec())
        );

        // Duplicate OSD IDs and poison OSD/pool IDs must fail closed.
        assert_eq!(
            cluster.replicated_write(&[0, 0, 1], 3, obj.clone(), b"dup".to_vec()),
            Err(CephError::InvalidArgument)
        );
        assert_eq!(
            cluster.replicated_write(
                &[0, 1, crate::mds::CEPH_POISON_U32],
                3,
                obj.clone(),
                b"poison".to_vec()
            ),
            Err(CephError::InvalidArgument)
        );
        let poison_obj = ObjectId {
            pool_id: crate::mds::CEPH_POISON_U32,
            name: "bad".to_string(),
        };
        assert_eq!(
            cluster.replicated_write(&[0, 1, 2], 3, poison_obj, b"x".to_vec()),
            Err(CephError::InvalidArgument)
        );
    }
}
