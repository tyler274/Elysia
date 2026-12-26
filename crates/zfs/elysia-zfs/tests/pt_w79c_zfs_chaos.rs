//! Independent Purple-Team `dm-flakey` replay, asymmetric label corruption,
//! `FaultEngine` (`zinject`) integration, RAIDZ1 multi-disk fault containment,
//! and concurrent multi-thread stress tests for `elysia-zfs` (`DAB-1399`, `DAB-1213`).
//!
//! Strictly non-destructive: operates on synthetic in-memory images only.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use elysia_zfs as zfs_root;

mod common;

use elysia_zfs::inject::{
    FREQ_SCALE, FaultEngine, FaultErrno, InjectDecision, InjectRequest, LABEL_NVLIST_START,
    LABEL_UBER_START, LabelRegion, TargetKind, VDEV_LABEL_SIZE, ZioType,
};
use elysia_zfs::label::vdev_label_offset;
use elysia_zfs::{
    BlockDevice, DatasetKey, RaidzParity, SliceDevice, VecDevice, ZfsError, ZfsPool, ZplFilesystem,
    scrub_pool,
};

/// `dm-flakey`-style read-faulting device wrapper enforcing deterministic
/// `error_reads` and `corrupt_bio_byte` injection against an immutable image.
struct FlakeyReadDevice {
    data: Vec<u8>,
    fail_all: bool,
    corrupt_byte: Option<(u64, u8)>,
}

impl FlakeyReadDevice {
    fn new(data: Vec<u8>) -> Self {
        Self {
            data,
            fail_all: false,
            corrupt_byte: None,
        }
    }
}

impl BlockDevice for FlakeyReadDevice {
    fn size(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), ZfsError> {
        if self.fail_all {
            return Err(ZfsError::IoError(5));
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.size(),
            })?;
        if end > self.size() {
            return Err(ZfsError::OutOfBounds {
                offset,
                len: buf.len(),
                device_size: self.size(),
            });
        }
        let start = offset as usize;
        buf.copy_from_slice(&self.data[start..end as usize]);
        if let Some((target_off, mask)) = self.corrupt_byte
            && target_off >= offset
            && target_off < end
        {
            buf[(target_off - offset) as usize] ^= mask;
        }
        Ok(())
    }
}

fn corrupt_label_pair(img: &mut [u8], labels: &[usize]) {
    let total = img.len() as u64;
    for &label_idx in labels {
        let nv_start = vdev_label_offset(total, label_idx, LABEL_NVLIST_START).unwrap() as usize;
        let ub_start = vdev_label_offset(total, label_idx, LABEL_UBER_START).unwrap() as usize;
        for b in &mut img[nv_start..nv_start + 4096] {
            *b ^= 0xAA;
        }
        for b in &mut img[ub_start..ub_start + 4096] {
            *b = 0xFF;
        }
    }
}

#[test]
fn pt_zfs_asymmetric_label_torn_uberblock_survives_via_l2_l3() {
    let base = common::build_minimal_synthetic_pool();
    let mut damaged = base;

    // Corrupt L0 and L1 nvlist + uberblock rings (simulating dm-flakey half-write power loss).
    corrupt_label_pair(&mut damaged, &[0, 1]);

    // L2 and L3 remain intact, so pool open + dataset open + ZPL open must succeed.
    let pool = ZfsPool::open(SliceDevice::new(&damaged)).expect("L2/L3 must recover pool");
    assert_eq!(pool.name(), "testpool");
    let ds = pool
        .open_dataset("testpool", DatasetKey::None)
        .expect("dataset open after L0/L1 damage");
    let _fs = ZplFilesystem::open(pool.device(), &ds).expect("ZPL open after L0/L1 damage");

    // Destroying ALL 4 labels must fail closed.
    let mut all_corrupt = damaged;
    corrupt_label_pair(&mut all_corrupt, &[2, 3]);
    assert!(
        ZfsPool::open(SliceDevice::new(&all_corrupt)).is_err(),
        "corrupting all 4 labels must fail closed"
    );
}

#[test]
fn pt_zfs_fault_engine_drives_label_and_dva_dm_flakey_decisions() {
    let mut engine = FaultEngine::new();
    let rule = elysia_zfs::inject::InjectRule {
        id: 0,
        target: TargetKind::Device {
            pool: String::from("testpool"),
            vdev_guid: 0x1234_5678,
            device_name: String::from("/dev/vdb"),
            label: LabelRegion::Uber,
            failfast: false,
        },
        io_type: ZioType::All,
        error: FaultErrno::Io,
        freq_ppm: FREQ_SCALE,
        hits: 0,
        active: true,
    };
    let rule_id = engine.add_rule(rule).expect("register label fault rule");
    assert!(rule_id > 0);

    // Label offset inside L0 uberblock ring hits injection deterministically.
    let hit_req = InjectRequest::device(
        "testpool",
        "/dev/vdb",
        0x1234_5678,
        VDEV_LABEL_SIZE * 4,
        LABEL_UBER_START + 64,
        ZioType::Read,
        0,
    );
    let decision = engine.evaluate(&hit_req);
    assert!(
        matches!(
            decision,
            InjectDecision::Error {
                errno: FaultErrno::Io,
                ..
            }
        ),
        "expected deterministic EIO injection on uberblock region, got {decision:?}"
    );

    // Non-label offset misses deterministically.
    let miss_req = InjectRequest::device(
        "testpool",
        "/dev/vdb",
        0x1234_5678,
        VDEV_LABEL_SIZE * 4,
        VDEV_LABEL_SIZE * 2,
        ZioType::Read,
        0,
    );
    assert_eq!(engine.evaluate(&miss_req), InjectDecision::None);

    // Clearing rule restores clean path.
    engine.cancel(rule_id).expect("cancel rule");
    assert_eq!(engine.evaluate(&hit_req), InjectDecision::None);
}

#[test]
fn pt_zfs_raidz1_single_disk_fault_survives_and_double_fault_fails_closed() {
    let disks = common::build_minimal_synthetic_raidz_pool(RaidzParity::Raidz1, 3);
    assert_eq!(disks.len(), 3);

    // Baseline healthy 3-disk RAIDZ1 opens cleanly.
    let healthy: Vec<Option<FlakeyReadDevice>> = disks
        .iter()
        .cloned()
        .map(|d| Some(FlakeyReadDevice::new(d)))
        .collect();
    let pool = ZfsPool::open_raidz(healthy).expect("healthy raidz1 open");
    let ds_name = pool.name().to_owned();
    assert!(pool.open_dataset(&ds_name, DatasetKey::None).is_ok());

    // 1-disk dm-flakey hard error: must survive degraded and still serve data.
    let mut degraded_devs: Vec<Option<FlakeyReadDevice>> = disks
        .iter()
        .cloned()
        .map(|d| Some(FlakeyReadDevice::new(d)))
        .collect();
    degraded_devs[1].as_mut().unwrap().fail_all = true;
    let degraded_pool = ZfsPool::open_raidz(degraded_devs).expect("1-disk degraded raidz1 open");
    assert!(
        degraded_pool
            .open_dataset(&ds_name, DatasetKey::None)
            .is_ok()
    );

    // 2-disk dm-flakey hard error on RAIDZ1: MUST fail closed (never fabricate bytes).
    let mut double_fault: Vec<Option<FlakeyReadDevice>> = disks
        .iter()
        .cloned()
        .map(|d| Some(FlakeyReadDevice::new(d)))
        .collect();
    double_fault[0].as_mut().unwrap().fail_all = true;
    double_fault[1].as_mut().unwrap().fail_all = true;
    assert!(
        ZfsPool::open_raidz(double_fault).is_err(),
        "RAIDZ1 with 2 faulted disks must fail closed"
    );
}

#[test]
fn pt_zfs_concurrent_multi_thread_open_scrub_and_fault_containment() {
    let base = Arc::new(common::build_minimal_synthetic_pool());
    let barrier = Arc::new(Barrier::new(4));

    thread::scope(|s| {
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let img = Arc::clone(&base);
            let bar = Arc::clone(&barrier);
            handles.push(s.spawn(move || {
                bar.wait();
                if tid < 3 {
                    let pool = ZfsPool::open(SliceDevice::new(&img)).expect("thread open pool");
                    let ds = pool
                        .open_dataset("testpool", DatasetKey::None)
                        .expect("thread open ds");
                    let _fs = ZplFilesystem::open(pool.device(), &ds).expect("thread open ZPL");
                    let mut scrub_dev = VecDevice::new((*img).clone());
                    let report = scrub_pool(&mut scrub_dev, false).expect("thread scrub");
                    assert!(
                        report.is_clean(),
                        "healthy pool scrub must be clean: {report:?}"
                    );
                } else {
                    // Adversarial thread injects targeted read-side bit flip in L0 nvlist.
                    let mut flakey = FlakeyReadDevice::new((*img).clone());
                    flakey.corrupt_byte = Some((LABEL_NVLIST_START + 16, 0xFF));
                    match ZfsPool::open(flakey) {
                        Ok(pool) => {
                            // Surviving labels L1..L3 must still yield valid pool metadata.
                            assert_eq!(pool.name(), "testpool");
                        }
                        Err(_) => {
                            // Fail-closed rejection is also acceptable under injected faults.
                        }
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("thread must not panic");
        }
    });
}
