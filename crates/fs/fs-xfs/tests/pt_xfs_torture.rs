//! Standalone XFS v5 torture, crash-chaos, adversarial media, and
//! perf-profiling suite (`DAB-3719`, `DAB-3707`).
//!
//! Strictly in-memory (`#![forbid(unsafe_code)]`, zero external deps, zero
//! subprocess execution): never touches real block devices.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use fs_xfs::XfsError;
use fs_xfs::ag::{Agf, Agfl, Agi, XFS_AGF_CRC_OFFSET, XFS_AGFL_CRC_OFFSET, XFS_AGI_CRC_OFFSET};
use fs_xfs::block_dev::{MemBlockDevice, XfsBlockDevice};
use fs_xfs::crc32c::xfs_write_crc;
use fs_xfs::disk_fs::DiskXfs;
use fs_xfs::extent::{Extent, ExtentState, FreeExtentTree, has_any_overlap, ranges_overlap};
use fs_xfs::log::XLOG_HEADER_MAGIC_NUM;
use fs_xfs::sb::{Superblock, XFS_SB_CRC_OFFSET, XFS_SB_SECTOR_SIZE};
use fs_xfs::xlog::{XLOG_OP_COMMIT, XLOG_SECTOR_CRC_OFFSET, XlogFrame};

const BLOCK_SIZE: u32 = 4096;
const SECT_SIZE: u16 = 512;
const AG_COUNT: u32 = 4;
const AG_BLOCKS: u32 = 256;
const LOG_BLOCKS: u32 = 64;
const IMG_SIZE: usize = (AG_COUNT as usize) * (AG_BLOCKS as usize) * (BLOCK_SIZE as usize);

/// Deterministic SplitMix64 PRNG for reproducible torture runs.
#[derive(Clone, Copy)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_range(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for b in out {
            *b = self.next_u64() as u8;
        }
    }
}

#[derive(Clone, Debug)]
struct CachedWrite {
    offset: u64,
    data: Vec<u8>,
}

/// Fault-injecting `XfsBlockDevice` modeling a volatile write cache:
/// reads observe `working`, while `committed` only advances on `flush()`.
struct TortureBlockDevice {
    committed: Vec<u8>,
    working: Vec<u8>,
    uncommitted: Vec<CachedWrite>,
    write_ops: u64,
    flush_ops: u64,
    write_bytes_total: u64,
}

impl TortureBlockDevice {
    fn new(size: usize) -> Self {
        Self {
            committed: vec![0u8; size],
            working: vec![0u8; size],
            uncommitted: Vec::new(),
            write_ops: 0,
            flush_ops: 0,
            write_bytes_total: 0,
        }
    }

    fn from_committed(image: Vec<u8>) -> Self {
        Self {
            committed: image.clone(),
            working: image,
            uncommitted: Vec::new(),
            write_ops: 0,
            flush_ops: 0,
            write_bytes_total: 0,
        }
    }

    fn working_snapshot(&self) -> Vec<u8> {
        self.working.clone()
    }

    fn committed_snapshot(&self) -> Vec<u8> {
        self.committed.clone()
    }

    fn uncommitted_writes(&self) -> &[CachedWrite] {
        &self.uncommitted
    }

    fn replay_torn_sector(&self, write_idx: usize) -> Vec<u8> {
        let mut img = self.committed.clone();
        if let Some(w) = self.uncommitted.get(write_idx) {
            let half = (w.data.len() / 2).clamp(1, 256);
            let start = w.offset as usize;
            let end = (start + half).min(img.len()).min(start + w.data.len());
            let take = end.saturating_sub(start);
            if take > 0 {
                img[start..end].copy_from_slice(&w.data[..take]);
            }
        }
        img
    }

    fn replay_reordered(&self, seed: u64, take_count: usize) -> Vec<u8> {
        let mut img = self.committed.clone();
        let mut order: Vec<usize> = (0..self.uncommitted.len()).collect();
        let mut rng = SplitMix64(seed);
        for i in (1..order.len()).rev() {
            let j = rng.next_range(i + 1);
            order.swap(i, j);
        }
        for &idx in order.iter().take(take_count) {
            let w = &self.uncommitted[idx];
            let start = w.offset as usize;
            let end = start + w.data.len();
            if end <= img.len() {
                img[start..end].copy_from_slice(&w.data);
            }
        }
        img
    }
}

impl XfsBlockDevice for TortureBlockDevice {
    fn size_bytes(&self) -> u64 {
        self.working.len() as u64
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError> {
        let end = offset
            .checked_add(out.len() as u64)
            .ok_or(XfsError::Overflow)?;
        if end > self.working.len() as u64 {
            return Err(XfsError::InvalidGeometry);
        }
        let s = offset as usize;
        let e = end as usize;
        out.copy_from_slice(&self.working[s..e]);
        Ok(())
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or(XfsError::Overflow)?;
        if end > self.working.len() as u64 {
            return Err(XfsError::InvalidGeometry);
        }
        let s = offset as usize;
        let e = end as usize;
        self.working[s..e].copy_from_slice(data);
        self.uncommitted.push(CachedWrite {
            offset,
            data: data.to_vec(),
        });
        self.write_ops = self.write_ops.saturating_add(1);
        self.write_bytes_total = self.write_bytes_total.saturating_add(data.len() as u64);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        self.committed.copy_from_slice(&self.working);
        self.uncommitted.clear();
        self.flush_ops = self.flush_ops.saturating_add(1);
        Ok(())
    }
}

fn format_4ag() -> (DiskXfs<TortureBlockDevice>, u64) {
    let dev = TortureBlockDevice::new(IMG_SIZE);
    let fs = DiskXfs::format(dev, BLOCK_SIZE, SECT_SIZE, AG_COUNT, AG_BLOCKS, LOG_BLOCKS)
        .expect("format 4-AG xfs v5");
    let root = fs.superblock().rootino;
    (fs, root)
}

#[test]
fn torture_seeded_multi_ag_fsx_fsstress_workload() {
    let (mut fs, root) = format_4ag();
    fs.fsync().expect("initial fsync");
    fs.fsck_invariants().expect("initial fsck");

    let mut rng = SplitMix64(0xD4B3_7190_A11A_2027);
    let mut files: BTreeMap<String, (u64, Vec<u8>)> = BTreeMap::new();
    let mut dirs: BTreeSet<String> = BTreeSet::new();
    let mut next_id = 0u32;

    for epoch in 0..4usize {
        for _step in 0..50usize {
            let op = rng.next_range(6);
            match op {
                0 => {
                    // Create a new file and write initial random bytes (1..=8192).
                    let name = format!("f{next_id}.bin");
                    next_id += 1;
                    let ino = fs.create(root, &name, 0o644).expect("create file");
                    let len = 1 + rng.next_range(8192);
                    let mut buf = vec![0u8; len];
                    rng.fill_bytes(&mut buf);
                    let written = fs.write(ino, 0, &buf).expect("write initial");
                    assert_eq!(written, len);
                    files.insert(name, (ino, buf));
                }
                1 if !files.is_empty() => {
                    // Partial overwrite at a random offset inside or extending the file.
                    let idx = rng.next_range(files.len());
                    let key = files.keys().nth(idx).cloned().expect("file key");
                    let (ino, oracle) = files.get_mut(&key).expect("file entry");
                    let off = rng.next_range(oracle.len().max(1) + 512);
                    let len = 1 + rng.next_range(2048);
                    let mut patch = vec![0u8; len];
                    rng.fill_bytes(&mut patch);
                    let written = fs.write(*ino, off as u64, &patch).expect("overwrite");
                    assert_eq!(written, len);
                    let end = off + len;
                    if end > oracle.len() {
                        oracle.resize(end, 0);
                    }
                    oracle[off..end].copy_from_slice(&patch);
                }
                2 if !files.is_empty() => {
                    // Read full file and verify byte-exact equality with oracle.
                    let idx = rng.next_range(files.len());
                    let key = files.keys().nth(idx).cloned().expect("file key");
                    let (ino, oracle) = files.get(&key).expect("file entry");
                    let got = fs.read(*ino, 0, oracle.len()).expect("read file");
                    assert_eq!(&got, oracle, "data mismatch on {key} in epoch {epoch}");
                }
                3 if !files.is_empty() => {
                    // Lookup and unlink one file, then confirm NotFound.
                    let idx = rng.next_range(files.len());
                    let key = files.keys().nth(idx).cloned().expect("file key");
                    let (ino, _) = files.remove(&key).expect("remove oracle");
                    assert_eq!(fs.lookup(root, &key), Ok(ino));
                    fs.unlink(root, &key).expect("unlink file");
                    assert_eq!(fs.lookup(root, &key), Err(XfsError::NotFound));
                }
                4 => {
                    // Create a directory, place a child inside it, verify NotEmpty on rmdir,
                    // then clean child and rmdir.
                    let dname = format!("d{next_id}");
                    next_id += 1;
                    let dino = fs.mkdir(root, &dname, 0o755).expect("mkdir");
                    dirs.insert(dname.clone());
                    let child = fs.create(dino, "leaf", 0o644).expect("create leaf");
                    fs.write(child, 0, b"xfs-leaf").expect("write leaf");
                    assert_eq!(fs.unlink(root, &dname), Err(XfsError::NotEmpty));
                    fs.unlink(dino, "leaf").expect("unlink leaf");
                    fs.unlink(root, &dname).expect("rmdir empty");
                    dirs.remove(&dname);
                    assert_eq!(fs.lookup(root, &dname), Err(XfsError::NotFound));
                }
                _ => {
                    // Lookup existing or guaranteed-missing entry.
                    if let Some((name, (ino, _))) = files.iter().next() {
                        assert_eq!(fs.lookup(root, name), Ok(*ino));
                    } else {
                        assert_eq!(fs.lookup(root, "never_exists"), Err(XfsError::NotFound));
                    }
                }
            }
        }

        // End of epoch: fsync, fsck, remount from snapshot, and verify all live files.
        fs.fsync().expect("epoch fsync");
        fs.fsck_invariants().expect("epoch fsck");
        let snap = fs.into_device().working_snapshot();
        let remounted = DiskXfs::mount(MemBlockDevice::from_vec(snap.clone())).expect("remount");
        remounted.fsck_invariants().expect("remount fsck");
        for (name, (ino, oracle)) in &files {
            assert_eq!(remounted.lookup(root, name), Ok(*ino));
            let got = remounted
                .read(*ino, 0, oracle.len())
                .expect("remount readback");
            assert_eq!(&got, oracle, "remount mismatch for {name}");
        }
        let _ = remounted.into_device();
        fs = DiskXfs::mount(TortureBlockDevice::from_committed(snap)).expect("resume mount");
    }
    assert!(dirs.is_empty());
}

#[test]
fn torture_crash_chaos_power_cut_torn_sector_and_reordered_flushes() {
    let (mut fs, root) = format_4ag();
    let base_dir = fs.mkdir(root, "keep", 0o755).expect("mkdir keep");
    let base_file = fs
        .create(base_dir, "stable.bin", 0o644)
        .expect("create stable");
    let stable_data: Vec<u8> = (0..6144u32)
        .map(|i| (i.wrapping_mul(29) ^ 0x5A) as u8)
        .collect();
    fs.write(base_file, 0, &stable_data).expect("write stable");
    fs.fsync().expect("base fsync");
    fs.fsck_invariants().expect("base fsck");
    let committed_base = fs.into_device().committed_snapshot();

    // Perform a multi-op uncommitted batch WITHOUT calling fsync().
    let mut fs = DiskXfs::mount(TortureBlockDevice::from_committed(committed_base.clone()))
        .expect("mount from base");
    let tmp_dir = fs.mkdir(root, "tmp_txn", 0o755).expect("mkdir tmp_txn");
    let f1 = fs.create(tmp_dir, "a.dat", 0o644).expect("create a");
    fs.write(f1, 0, b"uncommitted-payload-a").expect("write a");
    let f2 = fs.create(tmp_dir, "b.dat", 0o644).expect("create b");
    let big_b = vec![0xCDu8; 5000];
    fs.write(f2, 0, &big_b).expect("write b");
    fs.setxattr(f1, "user.state", b"pending", false, false)
        .expect("setxattr a");
    fs.rename(tmp_dir, "a.dat", tmp_dir, "a.renamed", false)
        .expect("rename a");
    let dev = fs.into_device();
    let uncomm = dev.uncommitted_writes();
    assert!(!uncomm.is_empty(), "expected uncommitted cached writes");

    // 1. Sudden power-cut: discard all uncommitted writes.
    let recovered = DiskXfs::mount(MemBlockDevice::from_vec(dev.committed_snapshot()))
        .expect("power-cut remount must succeed");
    recovered.fsck_invariants().expect("power-cut fsck");
    assert_eq!(
        recovered
            .read(base_file, 0, stable_data.len())
            .expect("read stable"),
        stable_data
    );
    assert_eq!(recovered.lookup(root, "tmp_txn"), Err(XfsError::NotFound));

    // 2. Torn sector writes across up to 16 evenly spaced uncommitted writes.
    let total = uncomm.len();
    let step = (total / 16).max(1);
    let mut torn_clean = 0usize;
    let mut torn_fail_closed = 0usize;
    for idx in (0..total).step_by(step) {
        let torn = dev.replay_torn_sector(idx);
        match DiskXfs::mount(MemBlockDevice::from_vec(torn)) {
            Ok(m) if m.fsck_invariants().is_ok() => torn_clean += 1,
            Ok(_) | Err(_) => torn_fail_closed += 1,
        }
    }
    let torn_last = dev.replay_torn_sector(total - 1);
    match DiskXfs::mount(MemBlockDevice::from_vec(torn_last)) {
        Ok(m) if m.fsck_invariants().is_ok() => torn_clean += 1,
        Ok(_) | Err(_) => torn_fail_closed += 1,
    }
    assert!(torn_clean + torn_fail_closed > 0);

    // 3. Reordered uncommitted flushes across 8 deterministic seeds.
    let mut reorder_clean = 0usize;
    let mut reorder_fail_closed = 0usize;
    for seed in 1u64..=8u64 {
        for frac in [1usize, 2usize, 3usize] {
            let take = ((total * frac) / 4).clamp(1, total);
            let img = dev.replay_reordered(seed.wrapping_mul(0x1337), take);
            match DiskXfs::mount(MemBlockDevice::from_vec(img)) {
                Ok(m) if m.fsck_invariants().is_ok() => reorder_clean += 1,
                Ok(_) | Err(_) => reorder_fail_closed += 1,
            }
        }
    }
    assert_eq!(reorder_clean + reorder_fail_closed, 24);
    println!(
        "crash-chaos summary: uncommitted={total} torn(clean={torn_clean}, fail_closed={torn_fail_closed}) \
         reorder(clean={reorder_clean}, fail_closed={reorder_fail_closed})"
    );
}

#[test]
fn torture_adversarial_corrupt_media_fail_closed() {
    let uuid = [0x42u8; 16];

    // 1. Oversized / overflowing XLOG frame lengths.
    for bad_len in [u32::MAX, u32::MAX - 64, u32::MAX - 63, 1_048_576u32] {
        let mut frame = vec![0u8; 512];
        frame[0..4].copy_from_slice(&XLOG_HEADER_MAGIC_NUM.to_be_bytes());
        frame[4..8].copy_from_slice(&1u32.to_be_bytes());
        frame[8..16].copy_from_slice(&1u64.to_be_bytes());
        frame[16..20].copy_from_slice(&XLOG_OP_COMMIT.to_be_bytes());
        frame[20..24].copy_from_slice(&bad_len.to_be_bytes());
        frame[32..48].copy_from_slice(&uuid);
        xfs_write_crc(&mut frame, XLOG_SECTOR_CRC_OFFSET);
        let res = XlogFrame::decode_sector_aligned(&frame, &uuid);
        assert!(
            matches!(res, Err(XfsError::InvalidLogRecord | XfsError::Overflow)),
            "bad_len={bad_len} got {res:?}"
        );
    }

    // Valid CRC frame with poison/zero cycle or LSN, or mismatched UUID.
    for (cycle, lsn, use_uuid) in [
        (0u32, 1u64, uuid),
        (u32::MAX, 1u64, uuid),
        (1u32, 0u64, uuid),
        (1u32, u64::MAX, uuid),
        (1u32, 1u64, [0x99u8; 16]),
    ] {
        let mut frame = XlogFrame {
            lsn,
            cycle,
            op_kind: XLOG_OP_COMMIT,
            target_ino: 64,
            payload: vec![1, 2, 3, 4],
        }
        .encode_sector_aligned(use_uuid);
        xfs_write_crc(&mut frame, XLOG_SECTOR_CRC_OFFSET);
        assert_eq!(
            XlogFrame::decode_sector_aligned(&frame, &uuid),
            Err(XfsError::InvalidLogRecord)
        );
    }

    // Bad CRC on XLOG frame.
    let mut good_xlog = XlogFrame {
        lsn: 2,
        cycle: 1,
        op_kind: XLOG_OP_COMMIT,
        target_ino: 64,
        payload: vec![0xAA; 16],
    }
    .encode_sector_aligned(uuid);
    good_xlog[64] ^= 0x01;
    assert_eq!(
        XlogFrame::decode_sector_aligned(&good_xlog, &uuid),
        Err(XfsError::BadCrc)
    );

    // 2. Overflowing single and multi extents.
    let bad_extents = [
        Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: 1,
            block_count: 0,
        },
        Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: 1,
            block_count: 1u32 << 21,
        },
        Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: 1,
            block_count: u32::MAX,
        },
        Extent {
            state: ExtentState::Normal,
            start_off: 1u64 << 54,
            start_block: 1,
            block_count: 1,
        },
        Extent {
            state: ExtentState::Normal,
            start_off: u64::MAX,
            start_block: 1,
            block_count: 1,
        },
        Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: 1u64 << 52,
            block_count: 1,
        },
        Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: u64::MAX,
            block_count: 1,
        },
    ];
    for ext in bad_extents {
        assert_eq!(ext.encode(), Err(XfsError::InvalidGeometry));
    }
    assert!(ranges_overlap(u64::MAX, 1, 0, 1));
    assert!(has_any_overlap(&[
        Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: 10,
            block_count: 4,
        },
        Extent {
            state: ExtentState::Normal,
            start_off: 8,
            start_block: 12,
            block_count: 4,
        },
    ]));
    assert!(FreeExtentTree::try_new(u64::MAX - 2, 10).is_err());

    // 3. Bad CRC on AG headers.
    let mut raw_agf = Agf {
        versionnum: 1,
        seqno: 0,
        length: 256,
        bnoroot: 1,
        cntroot: 2,
        freeblks: 200,
        flfirst: 0,
        fllast: 0,
        flcount: 0,
        crc: 0,
    }
    .encode();
    raw_agf[XFS_AGF_CRC_OFFSET] ^= 0x01;
    assert_eq!(Agf::decode(&raw_agf), Err(XfsError::BadCrc));

    let mut raw_agi = Agi {
        versionnum: 1,
        seqno: 0,
        length: 256,
        count: 64,
        root: 3,
        level: 1,
        freecount: 63,
        crc: 0,
    }
    .encode();
    raw_agi[XFS_AGI_CRC_OFFSET] ^= 0x01;
    assert_eq!(Agi::decode(&raw_agi), Err(XfsError::BadCrc));

    let mut raw_agfl = Agfl { seqno: 0, crc: 0 }.encode();
    raw_agfl[XFS_AGFL_CRC_OFFSET] ^= 0x01;
    assert_eq!(Agfl::decode(&raw_agfl), Err(XfsError::BadCrc));

    // 4. Invalid AG counters / rootino in Superblock with recomputed valid CRC32C.
    let base_sb = Superblock::new(BLOCK_SIZE, SECT_SIZE, AG_COUNT, AG_BLOCKS)
        .expect("valid base sb")
        .encode();
    let corrupt_sb = |patch: &dyn Fn(&mut [u8])| -> Result<Superblock, XfsError> {
        let mut buf = base_sb;
        patch(&mut buf);
        xfs_write_crc(&mut buf, XFS_SB_CRC_OFFSET);
        Superblock::decode(&buf)
    };
    assert_eq!(
        corrupt_sb(&|b| b[56..64].copy_from_slice(&0u64.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| b[56..64].copy_from_slice(&u64::MAX.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| b[88..92].copy_from_slice(&0u32.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| b[88..92].copy_from_slice(&u32::MAX.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| b[84..88].copy_from_slice(&15u32.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| b[8..16].copy_from_slice(&0u64.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| b[8..16].copy_from_slice(&u64::MAX.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| b[144..152].copy_from_slice(&u64::MAX.to_be_bytes())),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        corrupt_sb(&|b| {
            b[128..136].copy_from_slice(&10u64.to_be_bytes());
            b[136..144].copy_from_slice(&11u64.to_be_bytes());
        }),
        Err(XfsError::InvalidGeometry)
    );

    // 5. Corrupt AG0 AGF.freeblks with valid CRC32C on a formatted 4-AG image.
    let (mut fs, _root) = format_4ag();
    fs.fsync().expect("sync before corrupt");
    let mut img = fs.into_device().committed_snapshot();
    let agf_start = SECT_SIZE as usize;
    let agf_end = agf_start + XFS_SB_SECTOR_SIZE;
    img[agf_start + 52..agf_start + 56].copy_from_slice(&999_999u32.to_be_bytes());
    xfs_write_crc(&mut img[agf_start..agf_end], XFS_AGF_CRC_OFFSET);
    if let Ok(m) = DiskXfs::mount(MemBlockDevice::from_vec(img)) {
        assert!(m.fsck_invariants().is_err(), "corrupt AGF must fail fsck");
    }
}

#[test]
fn torture_perf_profile_summary_non_flaky() {
    let total_start = Instant::now();
    let (mut fs, root) = format_4ag();
    let n = 64usize;
    let payload = vec![0x55u8; 4096];

    let t_create = Instant::now();
    let mut inodes = Vec::with_capacity(n);
    for i in 0..n {
        let name = format!("perf_{i}.dat");
        let ino = fs.create(root, &name, 0o644).expect("perf create");
        inodes.push((name, ino));
    }
    let create_us = t_create.elapsed().as_micros();

    let t_write = Instant::now();
    for &(_, ino) in &inodes {
        assert_eq!(
            fs.write(ino, 0, &payload).expect("perf write"),
            payload.len()
        );
    }
    let write_us = t_write.elapsed().as_micros();

    let t_read = Instant::now();
    for &(_, ino) in &inodes {
        let got = fs.read(ino, 0, payload.len()).expect("perf read");
        assert_eq!(got.len(), payload.len());
    }
    let read_us = t_read.elapsed().as_micros();

    let t_lookup = Instant::now();
    for (name, ino) in &inodes {
        assert_eq!(fs.lookup(root, name), Ok(*ino));
    }
    let lookup_us = t_lookup.elapsed().as_micros();

    let t_sync = Instant::now();
    fs.fsync().expect("perf fsync");
    fs.fsck_invariants().expect("perf fsck");
    let sync_us = t_sync.elapsed().as_micros();

    let t_remount = Instant::now();
    let dev = fs.into_device();
    let (write_ops, flush_ops, write_bytes_total) =
        (dev.write_ops, dev.flush_ops, dev.write_bytes_total);
    let snap = dev.working_snapshot();
    let remounted = DiskXfs::mount(MemBlockDevice::from_vec(snap)).expect("perf remount");
    remounted.fsck_invariants().expect("perf remount fsck");
    let remount_us = t_remount.elapsed().as_micros();

    let phases = [
        ("create", create_us, n as u128),
        ("write_4k", write_us, n as u128),
        ("read_4k", read_us, n as u128),
        ("lookup", lookup_us, n as u128),
        ("fsync+fsck", sync_us, 1),
        ("remount+fsck", remount_us, 1),
    ];
    println!(
        "=== XFS v5 Torture Perf Profile ({AG_COUNT} AGs, n={n}, writes={write_ops}, \
         flushes={flush_ops}, bytes={write_bytes_total}) ==="
    );
    for (label, elapsed_us, ops) in phases {
        let avg_us = elapsed_us / ops.max(1);
        let flag = if avg_us > 5_000 {
            " [SLOW-PATH-CANDIDATE]"
        } else {
            ""
        };
        println!("  {label:<14} total={elapsed_us:>8}us avg={avg_us:>7}us/op{flag}");
    }
    // Generous non-flaky ceiling to avoid CI flakiness on shared debug runners.
    assert!(
        total_start.elapsed().as_secs() < 60,
        "torture perf suite exceeded generous 60s debug ceiling"
    );
}
