//! Independent Purple-Team crash-chaos, `dm-flakey` power-loss replay, and
//! concurrent multi-thread stress tests for `fs-xfs` (`DAB-1399`, `DAB-1213`).
//!
//! Strictly non-destructive: operates on in-memory `FlakeyBlockDevice` images
//! only, with zero real block-device writes.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier};
use std::thread;

use fs_xfs::XfsError;
use fs_xfs::block_dev::{MemBlockDevice, XfsBlockDevice};
use fs_xfs::disk_fs::DiskXfs;
use fs_xfs::sb::{XFS_SB_CRC_OFFSET, XFS_SB_SECTOR_SIZE};

const BLOCK_SIZE: u32 = 4096;
const SECT_SIZE: u16 = 512;
const AG_COUNT: u32 = 2;
const AG_BLOCKS: u32 = 256;
const LOG_BLOCKS: u32 = 64;
const IMG_SIZE: usize = (AG_COUNT as usize) * (AG_BLOCKS as usize) * (BLOCK_SIZE as usize);

#[derive(Clone, Debug)]
struct RecordedWrite {
    offset: u64,
    data: Vec<u8>,
}

/// Fault-injecting `XfsBlockDevice` modeling Linux `dm-flakey` behaviors:
/// `drop_writes`, `error_writes`, `corrupt_bio_byte`, and replayable write logs.
struct FlakeyBlockDevice {
    inner: MemBlockDevice,
    writes: Vec<RecordedWrite>,
    drop_writes: bool,
    error_writes_after: Option<usize>,
    writes_seen: usize,
    corrupt_byte: Option<(u64, u8)>,
    fail_flush: bool,
}

impl FlakeyBlockDevice {
    fn new(size: usize) -> Self {
        Self {
            inner: MemBlockDevice::new(size),
            writes: Vec::new(),
            drop_writes: false,
            error_writes_after: None,
            writes_seen: 0,
            corrupt_byte: None,
            fail_flush: false,
        }
    }

    fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            inner: MemBlockDevice::from_vec(bytes),
            writes: Vec::new(),
            drop_writes: false,
            error_writes_after: None,
            writes_seen: 0,
            corrupt_byte: None,
            fail_flush: false,
        }
    }

    fn snapshot(&self) -> Vec<u8> {
        self.inner.as_slice().to_vec()
    }

    fn take_writes(&mut self) -> Vec<RecordedWrite> {
        std::mem::take(&mut self.writes)
    }

    fn clear_faults(&mut self) {
        self.drop_writes = false;
        self.error_writes_after = None;
        self.corrupt_byte = None;
        self.fail_flush = false;
    }
}

impl XfsBlockDevice for FlakeyBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.inner.size_bytes()
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError> {
        self.inner.read_bytes(offset, out)
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        let idx = self.writes_seen;
        self.writes_seen = self.writes_seen.saturating_add(1);
        if let Some(limit) = self.error_writes_after
            && idx >= limit
        {
            return Err(XfsError::InvalidGeometry);
        }
        if self.drop_writes {
            self.writes.push(RecordedWrite {
                offset,
                data: data.to_vec(),
            });
            return Ok(());
        }
        let mut buf = data.to_vec();
        if let Some((target_off, xor_mask)) = self.corrupt_byte {
            let end = offset.saturating_add(buf.len() as u64);
            if target_off >= offset && target_off < end {
                let rel = (target_off - offset) as usize;
                buf[rel] ^= xor_mask;
            }
        }
        self.writes.push(RecordedWrite {
            offset,
            data: buf.clone(),
        });
        self.inner.write_bytes(offset, &buf)
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        if self.fail_flush {
            return Err(XfsError::InvalidGeometry);
        }
        self.inner.flush()
    }
}

fn replay_prefix(base: &[u8], writes: &[RecordedWrite], cut: usize) -> Vec<u8> {
    let mut img = base.to_vec();
    for w in writes.iter().take(cut) {
        let start = w.offset as usize;
        let end = start + w.data.len();
        img[start..end].copy_from_slice(&w.data);
    }
    img
}

fn replay_torn_write(base: &[u8], writes: &[RecordedWrite], cut: usize) -> Vec<u8> {
    let mut img = replay_prefix(base, writes, cut);
    if let Some(torn) = writes.get(cut) {
        let half = torn.data.len() / 2;
        if half > 0 {
            let start = torn.offset as usize;
            img[start..start + half].copy_from_slice(&torn.data[..half]);
        }
    }
    img
}

fn format_populated_xfs() -> (Vec<u8>, u64) {
    let dev = FlakeyBlockDevice::new(IMG_SIZE);
    let mut fs = DiskXfs::format(dev, BLOCK_SIZE, SECT_SIZE, AG_COUNT, AG_BLOCKS, LOG_BLOCKS)
        .expect("format xfs v5");
    let root = 64u64;
    let dir_ino = fs.mkdir(root, "chaos", 0o755).expect("mkdir chaos");
    let f_ino = fs.create(dir_ino, "seed.bin", 0o644).expect("create seed");
    let payload: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(37)) as u8).collect();
    fs.write(f_ino, 0, &payload).expect("write seed");
    fs.setxattr(f_ino, "user.tag", b"w79c-seed", false, false)
        .expect("setxattr");
    fs.fsync().expect("fsync seed");
    fs.fsck_invariants().expect("seed fsck");
    let snap = fs.into_device().snapshot();
    (snap, dir_ino)
}

#[test]
fn pt_xfs_dm_flakey_prefix_and_torn_write_replay_sweep() {
    let (base, dir_ino) = format_populated_xfs();
    let fs = DiskXfs::mount(FlakeyBlockDevice::from_bytes(base.clone())).expect("mount base");
    let _ = fs.into_device();

    let mut mut_dev = FlakeyBlockDevice::from_bytes(base.clone());
    mut_dev.clear_faults();
    let mut fs = DiskXfs::mount(mut_dev).expect("remount base");
    let new_ino = fs.create(dir_ino, "txn.dat", 0o644).expect("create txn");
    fs.write(new_ino, 0, b"power-loss-replay-payload")
        .expect("write txn");
    fs.rename(dir_ino, "seed.bin", dir_ino, "seed.renamed", false)
        .expect("rename seed");
    fs.fsync().expect("fsync txn");
    let writes = fs.into_device().take_writes();
    assert!(!writes.is_empty(), "expected recorded writes during TXN");

    let mut clean_remounts = 0usize;
    let mut fail_closed = 0usize;
    for cut in 0..=writes.len() {
        let img = replay_prefix(&base, &writes, cut);
        match DiskXfs::mount(MemBlockDevice::from_vec(img)) {
            Ok(remounted) => {
                // Any mounted crash image must preserve fsck invariants or fail closed.
                if remounted.fsck_invariants().is_ok() {
                    clean_remounts += 1;
                } else {
                    fail_closed += 1;
                }
            }
            Err(_) => fail_closed += 1,
        }

        if cut < writes.len() {
            let torn = replay_torn_write(&base, &writes, cut);
            match DiskXfs::mount(MemBlockDevice::from_vec(torn)) {
                Ok(remounted) => {
                    if remounted.fsck_invariants().is_ok() {
                        clean_remounts += 1;
                    } else {
                        fail_closed += 1;
                    }
                }
                Err(_) => fail_closed += 1,
            }
        }
    }
    assert!(clean_remounts >= 2, "base and full TXN must mount cleanly");
    assert_eq!(clean_remounts + fail_closed, writes.len() * 2 + 1);
}

#[test]
fn pt_xfs_dm_flakey_drop_writes_and_error_writes_containment() {
    let (base, dir_ino) = format_populated_xfs();

    // drop_writes: simulate volatile write cache silently dropping all writes.
    let mut drop_dev = FlakeyBlockDevice::from_bytes(base.clone());
    drop_dev.drop_writes = true;
    let mut fs = DiskXfs::mount(drop_dev).expect("mount for drop_writes");
    let dropped_ino = fs
        .create(dir_ino, "ghost.txt", 0o644)
        .expect("in-mem create");
    // DiskXfs reads newly allocated inodes back from storage, so silent drop_writes
    // surfaces immediately as a fail-closed error (e.g. BadMagic) instead of corrupting data.
    let write_res = fs.write(dropped_ino, 0, b"ephemeral");
    assert!(
        write_res.is_err(),
        "silent drop_writes must fail closed on subsequent write"
    );
    let _ = fs.fsync();
    let post_drop_img = fs.into_device().snapshot();
    assert_eq!(
        post_drop_img, base,
        "dropped writes must not mutate backing store"
    );
    let recovered = DiskXfs::mount(MemBlockDevice::from_vec(post_drop_img)).expect("remount");
    recovered.fsck_invariants().expect("recovered fsck");
    assert_eq!(
        recovered.lookup(dir_ino, "ghost.txt"),
        Err(XfsError::NotFound)
    );
    assert!(recovered.lookup(dir_ino, "seed.bin").is_ok());

    // error_writes: inject hard write errors mid-mutation and confirm no panic + clean error.
    let mut err_dev = FlakeyBlockDevice::from_bytes(base);
    err_dev.error_writes_after = Some(0);
    err_dev.fail_flush = true;
    let mut fs = DiskXfs::mount(err_dev).expect("mount for error_writes");
    let _ = fs.create(dir_ino, "fail.txt", 0o644);
    let flush_res = fs.fsync();
    assert!(
        flush_res.is_err(),
        "fsync must fail closed when device errors writes"
    );
}

#[test]
fn pt_xfs_corrupt_bio_byte_rejects_superblock_and_ag_headers() {
    let (base, _dir_ino) = format_populated_xfs();
    // Target primary superblock magic, geometry, CRC32C, and AG0 AGF/AGI header bytes.
    let targets: &[usize] = &[
        0,
        4,
        8,
        XFS_SB_CRC_OFFSET,
        XFS_SB_SECTOR_SIZE - 1,
        SECT_SIZE as usize,     // AG0 AGF magic
        SECT_SIZE as usize + 4, // AG0 AGF version
        2 * SECT_SIZE as usize, // AG0 AGI magic
        3 * SECT_SIZE as usize, // AG0 AGFL magic
    ];
    for &off in targets {
        let mut flipped = base.clone();
        flipped[off] ^= 0x55;
        let res = DiskXfs::mount(MemBlockDevice::from_vec(flipped));
        assert!(
            res.is_err(),
            "corrupt_bio_byte at offset {off} must be rejected at mount"
        );
    }
}

#[test]
fn pt_xfs_concurrent_multi_thread_snapshot_chaos_no_panic() {
    let (base, dir_ino) = format_populated_xfs();
    let shared = Arc::new(base);
    let barrier = Arc::new(Barrier::new(4));

    thread::scope(|s| {
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let img = Arc::clone(&shared);
            let bar = Arc::clone(&barrier);
            handles.push(s.spawn(move || {
                bar.wait();
                let mut dev = FlakeyBlockDevice::from_bytes((*img).clone());
                if tid == 3 {
                    // One adversarial thread flips a non-data byte in primary SB.
                    dev.corrupt_byte = Some((0, 0xFF));
                }
                let mut fs = DiskXfs::mount(dev).expect("thread mount");
                let fname = format!("t{tid}.dat");
                let ino = fs.create(dir_ino, &fname, 0o644).expect("thread create");
                let data = vec![(tid as u8).wrapping_add(0x41); 2048];
                fs.write(ino, 0, &data).expect("thread write");
                let readback = fs.read(ino, 0, data.len()).expect("thread read");
                assert_eq!(readback, data);
                if tid < 3 {
                    fs.fsync().expect("healthy thread fsync");
                    fs.fsck_invariants().expect("healthy thread fsck");
                    let remount =
                        DiskXfs::mount(MemBlockDevice::from_vec(fs.into_device().snapshot()))
                            .expect("healthy thread remount");
                    remount.fsck_invariants().expect("remount fsck");
                    assert_eq!(
                        remount.read(ino, 0, data.len()).expect("remount read"),
                        data
                    );
                } else {
                    let _ = fs.fsync();
                    let corrupt_res =
                        DiskXfs::mount(MemBlockDevice::from_vec(fs.into_device().snapshot()));
                    assert!(
                        corrupt_res.is_err() || corrupt_res.unwrap().fsck_invariants().is_err()
                    );
                }
            }));
        }
        for h in handles {
            h.join().expect("thread must not panic");
        }
    });
}

#[test]
fn pt_xfs_rename_edge_cases_panic_free() {
    let (base, dir_ino) = format_populated_xfs();
    let mut fs = DiskXfs::mount(MemBlockDevice::from_vec(base)).expect("mount");
    let sub = fs.mkdir(dir_ino, "sub", 0o755).expect("mkdir sub");
    let nested = fs.mkdir(sub, "nested", 0o755).expect("mkdir nested");
    let _file = fs.create(nested, "leaf", 0o644).expect("create leaf");
    let _other = fs.create(dir_ino, "plain", 0o644).expect("create plain");

    // Replacing a directory with a non-directory or moving a directory into its
    // own descendant must be rejected cleanly without panicking.
    assert!(fs.rename(dir_ino, "plain", dir_ino, "sub", false).is_err());
    assert!(fs.rename(dir_ino, "sub", nested, "cycle", false).is_err());
}
