//! Loom DPOR concurrency models for Ceph `MON` quorum/epoch lease and `OSD`
//! PG commit vs recovery epoch fencing (`DAB-759`, ref `#49`).
//!
//! Run with:
//! `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --manifest-path crates/fs/fs-ceph/Cargo.toml --lib loom_tests`

use alloc::string::String;
use alloc::vec;

use loom::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;

use crate::CephError;
use crate::crush::{CrushMap, OsdEntry};
use crate::mon::{ClusterMap, MdsMap, MonQuorum};
use crate::osd::{ObjectId, ObjectVersion, OsdReplica};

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

/// Proves concurrent `MON` quorum voting and competing commit attempts advance
/// the committed cluster map epoch **exactly once** once strict majority (`2/3`)
/// is reached, rejecting duplicate votes and stale-epoch proposals.
#[test]
fn loom_ceph_mon_quorum_epoch_monotonic_and_single_commit() {
    loom::model(|| {
        let fsid = [0x24; 16];
        let mut init = MonQuorum::new(vec![1, 2, 3], sample_map(fsid, 1)).expect("mon init");
        init.propose(1, sample_map(fsid, 2)).expect("propose 2");
        assert_eq!(init.threshold(), 2);

        let mon = Arc::new(Mutex::new(init));
        let commits = Arc::new(AtomicUsize::new(0));

        let m1 = Arc::clone(&mon);
        let c1 = Arc::clone(&commits);
        let voter2 = thread::spawn(move || {
            let mut g = m1.lock().expect("mon lock");
            let v = g.vote(2, 2);
            if let Ok(votes) = v {
                assert!(votes >= 2);
                assert_eq!(g.vote(2, 2), Err(CephError::DuplicateAck));
                if g.try_commit().is_ok() {
                    c1.fetch_add(1, Ordering::AcqRel);
                }
            }
        });

        let m2 = Arc::clone(&mon);
        let c2 = Arc::clone(&commits);
        let voter3 = thread::spawn(move || {
            let mut g = m2.lock().expect("mon lock");
            // Stale epoch vote must never succeed.
            assert!(matches!(
                g.vote(3, 1),
                Err(CephError::StaleEpoch) | Err(CephError::NotFound)
            ));
            if g.vote(3, 2).is_ok() && g.try_commit().is_ok() {
                c2.fetch_add(1, Ordering::AcqRel);
            }
        });

        voter2.join().expect("voter2 join");
        voter3.join().expect("voter3 join");

        assert_eq!(commits.load(Ordering::Acquire), 1);
        let final_m = mon.lock().expect("mon lock");
        assert_eq!(final_m.committed_map().epoch, 2);
    });
}

/// Proves concurrent `OSD` PG writes vs epoch advance / recovery fence out
/// stale-epoch writes strictly and preserve monotonic `current_epoch`.
#[test]
fn loom_ceph_osd_pg_commit_vs_recovery_epoch_fence() {
    loom::model(|| {
        let osd = Arc::new(Mutex::new(OsdReplica::new(0, 1)));
        let max_seen_epoch = Arc::new(AtomicU64::new(1));

        let o1 = Arc::clone(&osd);
        let writer_old = thread::spawn(move || {
            let mut g = o1.lock().expect("osd lock");
            let obj = ObjectId {
                pool_id: 1,
                name: String::from("obj-a"),
            };
            let res = g.apply_write(
                obj,
                vec![0xAA; 8],
                ObjectVersion {
                    epoch: 1,
                    version: 1,
                },
            );
            // If epoch already advanced to 2, stale epoch-1 write MUST be rejected.
            if g.current_epoch > 1 {
                assert_eq!(res, Err(CephError::StaleEpoch));
            } else {
                assert!(res.is_ok());
            }
        });

        let o2 = Arc::clone(&osd);
        let ep2 = Arc::clone(&max_seen_epoch);
        let recovery = thread::spawn(move || {
            let mut g = o2.lock().expect("osd lock");
            g.advance_epoch(2).expect("advance to 2");
            assert_eq!(g.advance_epoch(1), Err(CephError::StaleEpoch));
            ep2.store(g.current_epoch, Ordering::Release);
            let obj = ObjectId {
                pool_id: 1,
                name: String::from("obj-b"),
            };
            let next_ver = g.committed_version + 1;
            g.apply_write(
                obj,
                vec![0xBB; 8],
                ObjectVersion {
                    epoch: 2,
                    version: next_ver,
                },
            )
            .expect("epoch-2 write");
        });

        writer_old.join().expect("writer_old join");
        recovery.join().expect("recovery join");

        assert_eq!(max_seen_epoch.load(Ordering::Acquire), 2);
        let final_o = osd.lock().expect("osd lock");
        assert_eq!(final_o.current_epoch, 2);
        let obj_b = ObjectId {
            pool_id: 1,
            name: String::from("obj-b"),
        };
        assert!(final_o.objects.contains_key(&obj_b));
    });
}
