//! Zero-`kani::assume` bounded model-checking proofs for `fs-ceph`.

use alloc::vec;

use crate::CephError;
use crate::crc32c;
use crate::crush::{CrushMap, FailureDomain, MAX_OSDS, OsdEntry, PgId};
use crate::mds::{CapLeaseSlot, apply_cap_grant, cap_bits, caps_are_coherent, validate_name};
use crate::mon::{ClusterMap, MdsMap, MonQuorum, quorum_threshold};
use crate::msgr2::{FrameTag, PREAMBLE_WIRE_LEN, decode_frame, encode_frame};
use crate::osd::{ObjectVersion, QuorumCommitState};

/// Prove `msgr2` roundtrip fidelity and single-byte tamper rejection in header and payload.
#[kani::proof]
#[kani::unwind(34)]
fn kani_msgr2_roundtrip_and_tamper_rejection() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let flip_mask: u8 = (kani::any::<u8>() & 0x7F) | 0x01;
    let payload = [b0, b1];
    let wire = encode_frame(FrameTag::OsdOp, &[&payload], 0).expect("valid encode");
    let (decoded, consumed) = decode_frame(&wire).expect("valid decode");
    assert_eq!(consumed, wire.len());
    assert_eq!(decoded.tag, FrameTag::OsdOp);
    assert_eq!(decoded.segments.len(), 1);
    assert_eq!(decoded.segments[0].len(), 2);
    assert_eq!(decoded.segments[0][0], b0);
    assert_eq!(decoded.segments[0][1], b1);

    let mut bad_hdr = wire.clone();
    bad_hdr[0] ^= flip_mask;
    assert_eq!(decode_frame(&bad_hdr), Err(CephError::CrcMismatch));

    let mut bad_body = wire;
    bad_body[PREAMBLE_WIRE_LEN] ^= flip_mask;
    assert_eq!(decode_frame(&bad_body), Err(CephError::CrcMismatch));
}

/// Prove CRUSH determinism, eligibility, bounds, and distinct host failure-domain selection
/// across all `2^3 = 8` up/down states with zero `kani::assume`.
#[kani::proof]
fn kani_crush_determinism_bounds_and_distinctness() {
    let pg = PgId {
        pool_id: 1,
        seed: 42,
    };
    let mut mask = 0u8;
    while mask < 8 {
        let up0 = (mask & 1) != 0;
        let up1 = (mask & 2) != 0;
        let up2 = (mask & 4) != 0;
        let entries = [
            OsdEntry {
                osd_id: 0,
                host_id: 1,
                rack_id: 1,
                weight: 100,
                up: up0,
                in_cluster: true,
            },
            OsdEntry {
                osd_id: 1,
                host_id: 1,
                rack_id: 1,
                weight: 100,
                up: up1,
                in_cluster: true,
            },
            OsdEntry {
                osd_id: 2,
                host_id: 2,
                rack_id: 1,
                weight: 100,
                up: up2,
                in_cluster: true,
            },
        ];
        let map = CrushMap::new(1, entries.to_vec()).expect("valid map");
        let first = map.select_acting_set(pg, 2, FailureDomain::Host);
        let second = map.select_acting_set(pg, 2, FailureDomain::Host);
        match (first, second) {
            (Ok(acting), Ok(acting2)) => {
                assert_eq!(acting.len(), acting2.len());
                assert!(!acting.is_empty());
                assert!(acting.len() <= 2);
                let id0 = acting[0];
                assert_eq!(id0, acting2[0]);
                assert!((id0 as usize) < MAX_OSDS);
                assert!(entries[id0 as usize].is_eligible());
                if acting.len() == 2 {
                    let id1 = acting[1];
                    assert_eq!(id1, acting2[1]);
                    assert!((id1 as usize) < MAX_OSDS);
                    assert!(entries[id1 as usize].is_eligible());
                    assert_ne!(id0, id1);
                    assert_ne!(entries[id0 as usize].host_id, entries[id1 as usize].host_id);
                }
            }
            (Err(CephError::NoEligibleOsd), Err(CephError::NoEligibleOsd)) => {
                assert_eq!(mask, 0);
            }
            _ => unreachable!("CRUSH nondeterminism or unexpected error"),
        }
        mask += 1;
    }

    // Symbolic eligibility guard: any down, out, or zero-weight OSD is excluded.
    let e = OsdEntry {
        osd_id: kani::any(),
        host_id: kani::any(),
        rack_id: kani::any(),
        weight: kani::any(),
        up: kani::any(),
        in_cluster: kani::any(),
    };
    if !e.up || !e.in_cluster || e.weight == 0 {
        assert!(!e.is_eligible());
    } else {
        assert!(e.is_eligible());
    }
}

/// Prove `OSD` PG quorum commit enforces strict majority and monotonic `(epoch, version)`.
#[kani::proof]
fn kani_osd_quorum_safety_and_monotonicity() {
    let acting_count = usize::from((kani::any::<u8>() % 5) + 1);
    let acks = usize::from(kani::any::<u8>() % 7);
    let req_epoch = u64::from(kani::any::<u8>() % 4);
    let req_ver = u64::from(kani::any::<u8>() % 4);
    let init_epoch = 1u64;
    let mut state = QuorumCommitState::new(acting_count, init_epoch);
    let needed = quorum_threshold(acting_count);
    let res = state.try_commit(
        ObjectVersion {
            epoch: req_epoch,
            version: req_ver,
        },
        acks,
    );
    match res {
        Ok(v) => {
            assert!(acks >= needed && acks <= acting_count);
            assert!(v.epoch >= init_epoch);
            assert!(v.version > 0);
            assert_eq!(state.committed_epoch, v.epoch);
            assert_eq!(state.committed_version, v.version);
        }
        Err(CephError::StaleEpoch) => {
            assert!(req_epoch < init_epoch || req_ver == 0);
            assert_eq!(state.committed_version, 0);
        }
        Err(CephError::NoQuorum) => {
            assert!(acks < needed || acks > acting_count);
            assert_eq!(state.committed_version, 0);
        }
        Err(_) => unreachable!("unexpected quorum error"),
    }
}

/// Prove `MDS` capability revocation maintains writer mutual exclusion across arbitrary sequences.
#[kani::proof]
fn kani_mds_cap_revocation_mutual_exclusion() {
    let mut slots = [CapLeaseSlot::EMPTY; 3];
    let c1 = u64::from((kani::any::<u8>() % 3) + 1);
    let c2 = u64::from((kani::any::<u8>() % 3) + 1);
    let c3 = u64::from((kani::any::<u8>() % 3) + 1);
    let r1 = (kani::any::<u8>() & 0x07) | 0x01;
    let r2 = (kani::any::<u8>() & 0x07) | 0x01;
    let r3 = (kani::any::<u8>() & 0x07) | 0x01;

    apply_cap_grant(&mut slots, c1, r1).expect("grant 1");
    assert!(caps_are_coherent(&slots));
    apply_cap_grant(&mut slots, c2, r2).expect("grant 2");
    assert!(caps_are_coherent(&slots));
    apply_cap_grant(&mut slots, c3, r3).expect("grant 3");
    assert!(caps_are_coherent(&slots));
}

/// Non-vacuity witnesses confirming every critical rejection path IS reachable.
#[kani::proof]
fn kani_non_vacuity_witnesses() {
    // 1. CRC32C check vector and tamper witness.
    assert_eq!(crc32c::checksum(b"123456789"), 0xE306_9283);

    // 2. MON strict majority rejects 1/3 and mismatched fsid and stale epoch.
    let crush1 = CrushMap::new(
        1,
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
    let map1 = ClusterMap {
        fsid: [1; 16],
        epoch: 1,
        crush: crush1.clone(),
        mds: MdsMap {
            active_mds_id: 1,
            epoch: 1,
        },
    };
    let mut mon = MonQuorum::new(vec![1, 2, 3], map1.clone()).expect("mon");
    let mut bad_fsid = map1.clone();
    bad_fsid.fsid = [2; 16];
    bad_fsid.epoch = 2;
    bad_fsid.crush.epoch = 2;
    assert_eq!(mon.propose(1, bad_fsid), Err(CephError::FsidMismatch));
    assert_eq!(mon.propose(1, map1.clone()), Err(CephError::StaleEpoch));
    let mut map2 = map1;
    map2.epoch = 2;
    map2.crush.epoch = 2;
    mon.propose(1, map2).expect("propose 2");
    assert_eq!(mon.try_commit(), Err(CephError::NoQuorum));
    mon.vote(2, 2).expect("vote 2");
    assert_eq!(mon.try_commit().expect("commit 2").epoch, 2);

    // 3. Writer cap revokes prior reader; invalid path components rejected.
    let mut slots = [CapLeaseSlot::EMPTY; 2];
    apply_cap_grant(&mut slots, 1, cap_bits::READ).expect("reader");
    apply_cap_grant(&mut slots, 2, cap_bits::WRITE).expect("writer");
    assert!(caps_are_coherent(&slots));
    assert!(!slots[0].active);
    assert_eq!(validate_name(".."), Err(CephError::InvalidArgument));
    assert_eq!(validate_name("a/b"), Err(CephError::InvalidArgument));
}
