//! `MON` quorum consensus and epoch-versioned `ClusterMap` state machine.

use alloc::vec::Vec;

use crate::CephError;
use crate::crush::CrushMap;

/// Maximum monitor nodes in a single quorum group.
pub const MAX_MONS: usize = 7;

/// Active `MDS` rank state tracked inside the cluster map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MdsMap {
    pub active_mds_id: u32,
    pub epoch: u64,
}

/// Authoritative cluster state committed by `MON` quorum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterMap {
    pub fsid: [u8; 16],
    pub epoch: u64,
    pub crush: CrushMap,
    pub mds: MdsMap,
}

/// In-flight monitor proposal awaiting strict-majority acknowledgment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapProposal {
    pub map: ClusterMap,
    pub acked_mons: Vec<u32>,
}

/// Strict-majority quorum threshold for `n` monitor nodes.
#[must_use]
pub const fn quorum_threshold(n: usize) -> usize {
    (n / 2) + 1
}

/// `MON` quorum cluster enforcing matching `fsid`, monotonic epochs, and majority commit.
#[derive(Clone, Debug)]
pub struct MonQuorum {
    pub mon_ids: Vec<u32>,
    pub committed: ClusterMap,
    pending: Option<MapProposal>,
}

impl MonQuorum {
    /// Construct a `MON` quorum from distinct monitor IDs and an initial committed map.
    pub fn new(mon_ids: Vec<u32>, initial: ClusterMap) -> Result<Self, CephError> {
        if mon_ids.is_empty() || mon_ids.len() > MAX_MONS {
            return Err(CephError::InvalidArgument);
        }
        for i in 0..mon_ids.len() {
            for j in (i + 1)..mon_ids.len() {
                if mon_ids[i] == mon_ids[j] {
                    return Err(CephError::InvalidArgument);
                }
            }
        }
        Ok(Self {
            mon_ids,
            committed: initial,
            pending: None,
        })
    }

    #[must_use]
    pub fn threshold(&self) -> usize {
        quorum_threshold(self.mon_ids.len())
    }

    #[must_use]
    pub fn committed_map(&self) -> &ClusterMap {
        &self.committed
    }

    /// Begin proposing a new `ClusterMap`. Rejects wrong `fsid` or non-monotonic epoch.
    pub fn propose(&mut self, leader_id: u32, next: ClusterMap) -> Result<(), CephError> {
        if !self.mon_ids.contains(&leader_id) {
            return Err(CephError::NotFound);
        }
        if next.fsid != self.committed.fsid {
            return Err(CephError::FsidMismatch);
        }
        if next.epoch <= self.committed.epoch {
            return Err(CephError::StaleEpoch);
        }
        if next.crush.epoch != next.epoch {
            return Err(CephError::InvalidArgument);
        }
        self.pending = Some(MapProposal {
            map: next,
            acked_mons: alloc::vec![leader_id],
        });
        Ok(())
    }

    /// Record a monitor vote for `epoch`. Rejects unknown monitors, stale epochs, and duplicates.
    pub fn vote(&mut self, mon_id: u32, epoch: u64) -> Result<usize, CephError> {
        if !self.mon_ids.contains(&mon_id) {
            return Err(CephError::NotFound);
        }
        let prop = self.pending.as_mut().ok_or(CephError::NotFound)?;
        if epoch != prop.map.epoch {
            return Err(CephError::StaleEpoch);
        }
        if prop.acked_mons.contains(&mon_id) {
            return Err(CephError::DuplicateAck);
        }
        prop.acked_mons.push(mon_id);
        Ok(prop.acked_mons.len())
    }

    /// Commit the pending proposal only when strict-majority votes are recorded.
    pub fn try_commit(&mut self) -> Result<&ClusterMap, CephError> {
        let needed = self.threshold();
        let has_quorum = match self.pending.as_ref() {
            Some(prop) => prop.acked_mons.len() >= needed,
            None => return Err(CephError::NotFound),
        };
        if !has_quorum {
            return Err(CephError::NoQuorum);
        }
        let prop = self.pending.take().ok_or(CephError::NotFound)?;
        self.committed = prop.map;
        Ok(&self.committed)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use crate::crush::OsdEntry;

    fn sample_map(fsid: [u8; 16], epoch: u64) -> ClusterMap {
        let crush = CrushMap::new(
            epoch,
            vec![OsdEntry {
                osd_id: 0,
                host_id: 1,
                rack_id: 1,
                weight: 100,
                up: true,
                in_cluster: true,
            }],
        )
        .expect("crush");
        ClusterMap {
            fsid,
            epoch,
            crush,
            mds: MdsMap {
                active_mds_id: 1,
                epoch,
            },
        }
    }

    #[test]
    fn quorum_requires_strict_majority_and_monotonic_epoch() {
        let fsid = [0x42; 16];
        let mut mon = MonQuorum::new(vec![1, 2, 3], sample_map(fsid, 1)).expect("mon");
        assert_eq!(mon.threshold(), 2);

        // Wrong fsid rejected.
        assert_eq!(
            mon.propose(1, sample_map([0x99; 16], 2)),
            Err(CephError::FsidMismatch)
        );
        // Non-monotonic epoch rejected.
        assert_eq!(
            mon.propose(1, sample_map(fsid, 1)),
            Err(CephError::StaleEpoch)
        );

        // 1/3 votes fails commit.
        mon.propose(1, sample_map(fsid, 2)).expect("propose");
        assert_eq!(mon.try_commit(), Err(CephError::NoQuorum));
        assert_eq!(mon.committed_map().epoch, 1);

        // Duplicate vote rejected.
        assert_eq!(mon.vote(1, 2), Err(CephError::DuplicateAck));

        // 2/3 votes achieves strict majority and commits.
        assert_eq!(mon.vote(2, 2), Ok(2));
        let committed = mon.try_commit().expect("commit");
        assert_eq!(committed.epoch, 2);
    }
}
