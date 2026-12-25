//! Guest-VM replica connection ring adapter bridging `ftmr::replica_ring`
//! into the `#![no_std]` `#![forbid(unsafe_code)]` `vmm` crate (`DAB-267`, `DAB-270`).
//!
//! Each redundant guest VM (`GuestId`) is mapped to a single dedicated SPSC
//! producer slot on a [`ftmr::replica_ring::TmrReplicaGroup`] or
//! [`ftmr::replica_ring::ComMonReplicaPair`]. Unmapped guest IDs fail closed
//! with [`FtmrChannelError::UnmappedGuest`].

use ftmr::channel::ChannelId;
use ftmr::exact::ExactVote;
use ftmr::inexact::{ComMonComparator, ComMonVerdict};
use ftmr::quorum::{QuorumMode, QuorumState};
use ftmr::replica_ring::{ComMonReplicaPair, ReplicaRingError, TmrReplicaGroup};

/// Errors returned by the guest-VM FTMR replica channel adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FtmrChannelError {
    /// Guest ID is not assigned to any redundant replica lane.
    UnmappedGuest,
    /// Replica ring configuration error or backpressure (`Full`).
    Ring(ReplicaRingError),
}

impl From<ReplicaRingError> for FtmrChannelError {
    fn from(err: ReplicaRingError) -> Self {
        Self::Ring(err)
    }
}

/// Maps three distinct guest VM IDs to redundant TMR lanes `A`, `B`, and `C`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TmrGuestMap {
    /// Guest IDs bound to `[ChannelId::A, ChannelId::B, ChannelId::C]`.
    guests: [u16; 3],
}

impl TmrGuestMap {
    /// Builds a validated guest-to-channel mapping, rejecting duplicate guest IDs.
    pub const fn new(a: u16, b: u16, c: u16) -> Option<Self> {
        if a == b || a == c || b == c {
            return None;
        }
        Some(Self { guests: [a, b, c] })
    }

    /// Resolves `guest_id` to its dedicated [`ChannelId`], failing closed if unmapped.
    pub const fn channel_for(&self, guest_id: u16) -> Option<ChannelId> {
        if guest_id == self.guests[0] {
            Some(ChannelId::A)
        } else if guest_id == self.guests[1] {
            Some(ChannelId::B)
        } else if guest_id == self.guests[2] {
            Some(ChannelId::C)
        } else {
            None
        }
    }
}

/// Triple-redundant (`2oo3`) typed guest-VM channel backed by [`TmrReplicaGroup`].
pub struct TmrGuestChannel<const CAP: usize> {
    map: TmrGuestMap,
    group: TmrReplicaGroup<u64, CAP>,
}

impl<const CAP: usize> TmrGuestChannel<CAP> {
    /// Creates a new TMR guest channel for three distinct guest VM IDs.
    pub fn new(map: TmrGuestMap) -> Result<Self, FtmrChannelError> {
        Ok(Self {
            map,
            group: TmrReplicaGroup::new()?,
        })
    }

    /// Enqueues a word produced by `guest_id` on its dedicated replica ring.
    pub fn send_from_guest(&self, guest_id: u16, word: u64) -> Result<(), FtmrChannelError> {
        let ch = self
            .map
            .channel_for(guest_id)
            .ok_or(FtmrChannelError::UnmappedGuest)?;
        self.group.push(ch, word)?;
        Ok(())
    }

    /// Pops one sample per healthy guest lane and runs the `2oo3` quorum voter.
    pub fn poll_vote(&self, quorum: &mut QuorumState) -> Option<(ExactVote<u64>, QuorumMode)> {
        self.group.vote_and_update_quorum(quorum)
    }

    /// Returns the guest-to-channel mapping.
    #[inline]
    pub const fn map(&self) -> TmrGuestMap {
        self.map
    }
}

/// Dual-channel (`COM/MON`) typed guest-VM lockstep pair backed by [`ComMonReplicaPair`].
pub struct ComMonGuestChannel<const CAP: usize> {
    com_guest: u16,
    mon_guest: u16,
    pair: ComMonReplicaPair<CAP>,
}

impl<const CAP: usize> ComMonGuestChannel<CAP> {
    /// Creates a `COM/MON` guest pair, rejecting identical `com_guest == mon_guest`.
    pub fn new(com_guest: u16, mon_guest: u16) -> Result<Self, FtmrChannelError> {
        if com_guest == mon_guest {
            return Err(FtmrChannelError::UnmappedGuest);
        }
        Ok(Self {
            com_guest,
            mon_guest,
            pair: ComMonReplicaPair::new()?,
        })
    }

    /// Enqueues a sample from either the `COM` or `MON` guest VM.
    pub fn send_from_guest(&self, guest_id: u16, sample: i64) -> Result<(), FtmrChannelError> {
        if guest_id == self.com_guest {
            self.pair.push_com(sample)?;
            Ok(())
        } else if guest_id == self.mon_guest {
            self.pair.push_mon(sample)?;
            Ok(())
        } else {
            Err(FtmrChannelError::UnmappedGuest)
        }
    }

    /// Pops one sample from each guest channel and updates `comparator`.
    pub fn poll_compare(&self, comparator: &mut ComMonComparator) -> Option<ComMonVerdict> {
        self.pair.compare_next(comparator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ftmr::inexact::{InexactConfig, Tolerance};
    use ftmr::quorum::DegradationPolicy;

    #[test]
    fn tmr_guest_channel_masks_single_faulty_guest_and_rejects_unmapped() {
        let map = TmrGuestMap::new(10, 11, 12).expect("distinct guests");
        assert!(TmrGuestMap::new(10, 10, 12).is_none());
        let ch = TmrGuestChannel::<4>::new(map).expect("channel");

        assert_eq!(
            ch.send_from_guest(99, 1),
            Err(FtmrChannelError::UnmappedGuest)
        );
        ch.send_from_guest(10, 0xcafe).expect("A");
        ch.send_from_guest(11, 0xcafe).expect("B");
        ch.send_from_guest(12, 0xbad0).expect("C");

        let mut quorum = QuorumState::new(DegradationPolicy::STRICT).expect("quorum");
        let (vote, mode) = ch.poll_vote(&mut quorum).expect("vote");
        assert!(matches!(vote, ExactVote::Agreed { value: 0xcafe, .. }));
        assert_eq!(mode, QuorumMode::TwoOutOfTwo);
    }

    #[test]
    fn com_mon_guest_channel_detects_divergence_and_rejects_alias() {
        assert!(ComMonGuestChannel::<2>::new(7, 7).is_err());
        let ch = ComMonGuestChannel::<2>::new(7, 8).expect("pair");
        let cfg = InexactConfig {
            tolerance: Tolerance {
                absolute: 5,
                relative_ppm: 0,
            },
            persistence: 1,
        };
        let mut cmp = ComMonComparator::new(cfg).expect("cmp");

        ch.send_from_guest(7, 100).expect("com");
        ch.send_from_guest(8, 103).expect("mon");
        assert_eq!(
            ch.poll_compare(&mut cmp),
            Some(ComMonVerdict::Pass { value: 100 })
        );

        ch.send_from_guest(7, 100).expect("com");
        ch.send_from_guest(8, 200).expect("mon");
        assert_eq!(ch.poll_compare(&mut cmp), Some(ComMonVerdict::FailSafe));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_tmr_guest_map_rejects_duplicates_and_injective() {
        let a: u16 = kani::any();
        let b: u16 = kani::any();
        let c: u16 = kani::any();
        let q: u16 = kani::any();
        match TmrGuestMap::new(a, b, c) {
            None => assert!(a == b || a == c || b == c),
            Some(map) => {
                assert_eq!(map.channel_for(a), Some(ChannelId::A));
                assert_eq!(map.channel_for(b), Some(ChannelId::B));
                assert_eq!(map.channel_for(c), Some(ChannelId::C));
                if q != a && q != b && q != c {
                    assert_eq!(map.channel_for(q), None);
                }
            }
        }
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use ftmr::quorum::DegradationPolicy;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_tmr_guest_channel_concurrent_send_and_vote() {
        loom::model(|| {
            let map = TmrGuestMap::new(1, 2, 3).unwrap();
            let ch = Arc::new(TmrGuestChannel::<2>::new(map).unwrap());
            let c1 = Arc::clone(&ch);
            let t1 = thread::spawn(move || {
                c1.send_from_guest(1, 55).unwrap();
            });
            let c2 = Arc::clone(&ch);
            let t2 = thread::spawn(move || {
                c2.send_from_guest(2, 55).unwrap();
            });
            ch.send_from_guest(3, 99).unwrap();
            t1.join().unwrap();
            t2.join().unwrap();

            let mut quorum = QuorumState::new(DegradationPolicy::STRICT).unwrap();
            let (vote, _) = ch.poll_vote(&mut quorum).unwrap();
            assert!(matches!(vote, ExactVote::Agreed { value: 55, .. }));
        });
    }
}
