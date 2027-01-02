// SPDX-License-Identifier: MIT OR Apache-2.0
//! Independent purple-team composition tests for `fs-xfs` Wave 53 Track 53B.
//!
//! Exercises the wired `RootVolume`, `DiskXfs`, `recovery`, `attrs`, `quota`,
//! `realtime`, and `mount_lazy` boundaries on adversarial and multi-AG images
//! using only public APIs and zero `unsafe`.

#![forbid(unsafe_code)]

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use fs_xfs::{
    XfsError,
    block_dev::{DeviceSet, MemBlockDevice, XfsBlockDevice},
    crc32c::{crc32c, xfs_write_crc},
    disk_fs::{DiskXfs, RootVolume, XFS_SB_FEAT_INCOMPAT_META_UUID},
    inode::{XFS_DINODE_CRC_OFFSET, XFS_DINODE_SIZE_V3},
    sb::{XFS_SB_CRC_OFFSET, XFS_SB_SECTOR_SIZE},
};

const BS: usize = 4096;
const SECTOR: usize = 512;
const AG_COUNT: u32 = 2;
const AG_BLOCKS: u32 = 128;
const LOG_BLOCKS: u32 = 32;
const NATIVE_UUID: [u8; 16] = [0x42; 16];
const XLOG_MAGIC: u32 = 0xfeed_babe;
const XLOG_TID: u32 = 0x4558_5953;
const DINODE_DFORK_OFF: usize = 176;
const SB_QFLAGS_OFF: usize = 176;
const SB_DIRBLKLOG_OFF: usize = 126;
const SB_LOG_INCOMPAT_OFF: usize = 220;
const SB_FEATURES_INCOMPAT_OFF: usize = 216;
const USER_QUOTA_ACCOUNT: u16 = 1;
const UNKNOWN_QUOTA_BIT: u16 = 1 << 15;

struct SpyDevice {
    inner: MemBlockDevice,
    writes: Vec<(u64, usize)>,
}

impl SpyDevice {
    fn new(image: Vec<u8>) -> Self {
        Self {
            inner: MemBlockDevice::from_vec(image),
            writes: Vec::new(),
        }
    }
}

impl XfsBlockDevice for &mut SpyDevice {
    fn size_bytes(&self) -> u64 {
        self.inner.size_bytes()
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError> {
        self.inner.read_bytes(offset, out)
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        self.inner.write_bytes(offset, data)?;
        self.writes.push((offset, data.len()));
        Ok(())
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        self.inner.flush()
    }
}

struct FailFlushDevice {
    inner: MemBlockDevice,
    fail_flush: Arc<AtomicBool>,
}

impl XfsBlockDevice for FailFlushDevice {
    fn size_bytes(&self) -> u64 {
        self.inner.size_bytes()
    }

    fn read_bytes(&self, offset: u64, out: &mut [u8]) -> Result<(), XfsError> {
        self.inner.read_bytes(offset, out)
    }

    fn write_bytes(&mut self, offset: u64, data: &[u8]) -> Result<(), XfsError> {
        self.inner.write_bytes(offset, data)
    }

    fn flush(&mut self) -> Result<(), XfsError> {
        if self.fail_flush.load(Ordering::Acquire) {
            return Err(XfsError::InvalidLogRecord);
        }
        self.inner.flush()
    }
}

fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    let mut b = [0u8; 4];
    b.copy_from_slice(&buf[off..off + 4]);
    u32::from_be_bytes(b)
}

fn read_be_u64(buf: &[u8], off: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    u64::from_be_bytes(b)
}

fn log_byte_offset(image: &[u8]) -> (usize, usize) {
    let blocksize = u64::from(read_be_u32(image, 4));
    let agblocks = u64::from(read_be_u32(image, 84));
    let logblocks = u64::from(read_be_u32(image, 96));
    let agblklog = image[124];
    let logstart = read_be_u64(image, 48);
    let agno = logstart >> agblklog;
    let rel = logstart & ((1u64 << agblklog) - 1);
    let start_byte = (agno * agblocks + rel) * blocksize;
    (start_byte as usize, (logblocks * blocksize) as usize)
}

fn ino_byte_offset(image: &[u8], ino: u64) -> usize {
    let blocksize = u64::from(read_be_u32(image, 4));
    let agblocks = u64::from(read_be_u32(image, 84));
    let inodesize = u64::from(u16::from_be_bytes([image[104], image[105]]));
    let inopblog = image[123];
    let agblklog = image[124];
    let shift = u32::from(agblklog) + u32::from(inopblog);
    let agno = ino >> shift;
    let agino = ino & ((1u64 << shift) - 1);
    let agblk = agino >> u32::from(inopblog);
    let off_in_blk = agino & ((1u64 << u32::from(inopblog)) - 1);
    ((agno * agblocks + agblk) * blocksize + off_in_blk * inodesize) as usize
}

fn write_all_superblocks(image: &mut [u8], sb: &[u8; XFS_SB_SECTOR_SIZE]) {
    let agblocks = read_be_u32(sb, 84) as usize;
    let agcount = read_be_u32(sb, 88) as usize;
    let bs = read_be_u32(sb, 4) as usize;
    for agno in 0..agcount {
        let off = agno * agblocks * bs;
        image[off..off + XFS_SB_SECTOR_SIZE].copy_from_slice(sb);
    }
}

fn patch_sb(image: &mut [u8], mutate: impl FnOnce(&mut [u8; XFS_SB_SECTOR_SIZE])) {
    let mut sb = [0u8; XFS_SB_SECTOR_SIZE];
    sb.copy_from_slice(&image[..XFS_SB_SECTOR_SIZE]);
    mutate(&mut sb);
    assert!(xfs_write_crc(&mut sb, XFS_SB_CRC_OFFSET));
    write_all_superblocks(image, &sb);
}

fn write_clean_unmount_record(image: &mut [u8], uuid: [u8; 16]) {
    let (log_off, log_len) = log_byte_offset(image);
    image[log_off..log_off + log_len].fill(0);

    let mut body = [0u8; SECTOR];
    body[..4].copy_from_slice(&1u32.to_be_bytes());
    body[4..8].copy_from_slice(&8u32.to_be_bytes());
    body[8..12].copy_from_slice(&[0xaa, 0x20, 0, 0]);
    body[12..20].copy_from_slice(&[0x6e, 0x55, 0, 0, 0, 0, 0, 0]);

    let mut hdr = [0u8; SECTOR];
    hdr[..4].copy_from_slice(&XLOG_MAGIC.to_be_bytes());
    hdr[4..8].copy_from_slice(&1u32.to_be_bytes());
    hdr[8..12].copy_from_slice(&2u32.to_be_bytes());
    hdr[12..16].copy_from_slice(&(SECTOR as u32).to_be_bytes());
    hdr[16..24].copy_from_slice(&(1u64 << 32).to_be_bytes());
    hdr[24..32].copy_from_slice(&(1u64 << 32).to_be_bytes());
    hdr[40..44].copy_from_slice(&1u32.to_be_bytes());
    hdr[44..48].copy_from_slice(&XLOG_TID.to_be_bytes());
    hdr[300..304].copy_from_slice(&1u32.to_be_bytes());
    hdr[304..320].copy_from_slice(&uuid);
    hdr[320..324].copy_from_slice(&32_768u32.to_be_bytes());

    let mut crc_buf = Vec::with_capacity(328 + SECTOR);
    crc_buf.extend_from_slice(&hdr[..328]);
    crc_buf.extend_from_slice(&body);
    let crc = crc32c(&crc_buf);
    hdr[32..36].copy_from_slice(&crc.to_le_bytes());

    image[log_off..log_off + SECTOR].copy_from_slice(&hdr);
    image[log_off + SECTOR..log_off + 2 * SECTOR].copy_from_slice(&body);
}

// Promote a formatted DiskXfs image to a valid native v5 volume while keeping
// `sb_meta_uuid` aligned with existing AG, B+tree, dinode, and attr CRCs.
fn promote_to_native(image: &mut [u8]) {
    patch_sb(image, |sb| {
        sb[32..48].copy_from_slice(&NATIVE_UUID);
        let incompat = read_be_u32(sb, SB_FEATURES_INCOMPAT_OFF) | XFS_SB_FEAT_INCOMPAT_META_UUID;
        sb[SB_FEATURES_INCOMPAT_OFF..SB_FEATURES_INCOMPAT_OFF + 4]
            .copy_from_slice(&incompat.to_be_bytes());
    });
    write_clean_unmount_record(image, NATIVE_UUID);
}

fn format_native_2ag() -> Vec<u8> {
    let dev = MemBlockDevice::new(BS * (AG_COUNT as usize) * (AG_BLOCKS as usize));
    let fs = DiskXfs::format(
        dev,
        BS as u32,
        SECTOR as u16,
        AG_COUNT,
        AG_BLOCKS,
        LOG_BLOCKS,
    )
    .expect("format 2-AG image");
    let mut image = fs.into_device().into_inner();
    promote_to_native(&mut image);
    image
}

#[test]
fn pt_native_root_volume_round_trip_and_fsck_clean() {
    let image = format_native_2ag();
    let mut vol = RootVolume::mount(MemBlockDevice::from_vec(image)).expect("mount native image");
    assert!(!vol.is_shutdown());
    vol.fsck_invariants().expect("initial fsck clean");

    let root = vol.superblock().expect("superblock").rootino;
    let baseline = vol.statfs().expect("statfs");
    let remote_val = [0xabu8; 5000];

    let file_ino = vol
        .transaction_at(1_700_000_000, |edit| {
            let ino = edit.create(root, "sample.bin", 0o644)?;
            edit.write(ino, 0, b"elysia-xfs-native")?;
            edit.setxattr(ino, "user.small", b"ok")?;
            edit.setxattr(ino, "user.remote", &remote_val)?;
            edit.set_times(
                ino,
                Some((1_700_000_000, 123)),
                Some((1_700_000_001, 456)),
                Some((1_700_000_002, 789)),
            )?;
            Ok(ino)
        })
        .expect("commit native transaction");

    assert_eq!(vol.lookup(root, "sample.bin"), Ok(file_ino));
    assert_eq!(
        vol.read(file_ino, 0, 17).expect("read"),
        b"elysia-xfs-native"
    );
    assert_eq!(vol.getxattr(file_ino, "user.small").expect("small"), b"ok");
    assert_eq!(
        vol.getxattr(file_ino, "user.remote").expect("remote"),
        remote_val.as_slice()
    );
    let names = vol.listxattr(file_ino).expect("listxattr");
    assert!(names.contains(&"user.small".to_string()));
    assert!(names.contains(&"user.remote".to_string()));
    assert!(vol.statfs().expect("statfs").fdblocks < baseline.fdblocks);
    vol.fsck_invariants().expect("post-commit fsck");

    let persisted = vol.unmount().expect("clean unmount");
    let remounted = RootVolume::mount(persisted).expect("remount after clean unmount");
    assert!(!remounted.is_shutdown());
    assert_eq!(remounted.lookup(root, "sample.bin"), Ok(file_ino));
    assert_eq!(
        remounted.getxattr(file_ino, "user.remote").expect("remote"),
        remote_val.as_slice()
    );
    remounted.fsck_invariants().expect("remount fsck");
}

#[test]
fn pt_fsck_invariants_rejects_overlapping_remote_attr_extent() {
    let dev = MemBlockDevice::new(BS * (AG_COUNT as usize) * (AG_BLOCKS as usize));
    let mut fs = DiskXfs::format(
        dev,
        BS as u32,
        SECTOR as u16,
        AG_COUNT,
        AG_BLOCKS,
        LOG_BLOCKS,
    )
    .expect("format");
    let root = fs.superblock().rootino;
    let data_ino = fs.create(root, "data", 0o644).expect("create data");
    fs.write(data_ino, 0, &[0x11; BS]).expect("write data");
    let attr_ino = fs.create(root, "attr", 0o644).expect("create attr");
    fs.setxattr(attr_ino, "user.big", &[0xcd; 5000], false, false)
        .expect("set remote attr");
    fs.fsync().expect("fsync");
    let mut image = fs.into_device().into_inner();

    let data_off = ino_byte_offset(&image, data_ino);
    let attr_off = ino_byte_offset(&image, attr_ino);
    let data_ext: [u8; 16] = image[data_off + DINODE_DFORK_OFF..data_off + DINODE_DFORK_OFF + 16]
        .try_into()
        .expect("16-byte data extent");

    let forkoff = usize::from(image[attr_off + 82]);
    let aformat = image[attr_off + 83];
    let anextents = u16::from_be_bytes([image[attr_off + 80], image[attr_off + 81]]);
    assert_ne!(forkoff, 0);
    assert_eq!(aformat, 2);
    assert_eq!(anextents, 1);

    let afork_off = attr_off + DINODE_DFORK_OFF + forkoff * 8;
    image[afork_off..afork_off + 16].copy_from_slice(&data_ext);
    assert!(xfs_write_crc(
        &mut image[attr_off..attr_off + XFS_DINODE_SIZE_V3],
        XFS_DINODE_CRC_OFFSET
    ));

    let mounted = DiskXfs::mount(MemBlockDevice::from_vec(image.clone())).expect("disk mount");
    assert_eq!(mounted.fsck_invariants(), Err(XfsError::ExtentOverlap));

    promote_to_native(&mut image);
    assert_eq!(
        RootVolume::mount(MemBlockDevice::from_vec(image)).err(),
        Some(XfsError::ExtentOverlap)
    );
}

#[test]
fn pt_cross_ag_undo_rollback_preserves_multi_ag_state() {
    let image = format_native_2ag();
    let mut vol = RootVolume::mount(MemBlockDevice::from_vec(image)).expect("mount native");
    let root = vol.superblock().expect("sb").rootino;
    let seed_ino = vol
        .transaction(|edit| {
            let ino = edit.create(root, "keep", 0o644)?;
            edit.write(ino, 0, b"initial-data")?;
            Ok(ino)
        })
        .expect("seed commit");
    let baseline = vol.statfs().expect("baseline statfs");

    // Force allocation spanning AG 0 into AG 1 (AG 0 has <= 120 free blocks),
    // then discard an inner error to verify sticky abort and full multi-AG undo.
    let big_payload = vec![0x5a; 125 * BS];
    let res = vol.transaction(|edit| {
        let doomed = edit.create(root, "cross_ag", 0o644)?;
        edit.write(doomed, 0, &big_payload)?;
        edit.setxattr(doomed, "user.remote", &[0x77; 5000])?;
        let _ = edit.set_times(seed_ino, Some((0, 1_000_000_000)), None, None);
        Ok(())
    });
    assert_eq!(res, Err(XfsError::InvalidGeometry));
    assert!(!vol.is_shutdown());
    assert_eq!(vol.statfs().expect("statfs after rollback"), baseline);
    assert_eq!(vol.lookup(root, "cross_ag"), Err(XfsError::NotFound));
    assert_eq!(vol.read(seed_ino, 0, 12).expect("read"), b"initial-data");
    vol.fsck_invariants().expect("fsck after multi-AG rollback");

    // Confirm a failing mid-transaction exchange rolls back without leftovers.
    let exchange_err = vol.transaction(|edit| {
        let other = edit.create(root, "other", 0o644)?;
        edit.write(other, 0, b"x")?;
        edit.exchange(root, "keep", root, "does-not-exist")
    });
    assert_eq!(exchange_err, Err(XfsError::NotFound));
    assert!(!vol.is_shutdown());
    assert_eq!(vol.statfs().expect("statfs after exchange err"), baseline);
    assert_eq!(vol.lookup(root, "other"), Err(XfsError::NotFound));
    vol.fsck_invariants().expect("fsck after exchange rollback");

    // Verify self-exchange no-op and subsequent clean commit succeed.
    vol.transaction(|edit| {
        edit.exchange(root, "keep", root, "keep")?;
        let ok = edit.create(root, "after_rollback", 0o644)?;
        edit.write(ok, 0, b"recovered")?;
        Ok(())
    })
    .expect("post-rollback commit");
    vol.fsck_invariants().expect("final fsck");
}

#[test]
fn pt_torn_log_and_partial_zero_log_rejected_without_writes() {
    let base = format_native_2ag();
    let (log_off, _log_len) = log_byte_offset(&base);

    // 1. Partially zeroed log (block 0 zero, block 1 non-zero).
    let mut partial = base.clone();
    partial[log_off..log_off + 2 * SECTOR].fill(0);
    partial[log_off + SECTOR] = 0x55;
    let mut spy = SpyDevice::new(partial);
    assert_eq!(
        RootVolume::mount(&mut spy).err(),
        Some(XfsError::InvalidLogRecord)
    );
    assert!(spy.writes.is_empty());

    // 2. Corrupted unmount record CRC (body byte flipped).
    let mut bad_crc = base.clone();
    bad_crc[log_off + SECTOR + 100] ^= 0xff;
    let mut spy = SpyDevice::new(bad_crc);
    assert!(RootVolume::mount(&mut spy).is_err());
    assert!(spy.writes.is_empty());

    // 3. Stale/wrong cycle word in record body.
    let mut bad_cycle = base.clone();
    bad_cycle[log_off + SECTOR..log_off + SECTOR + 4].copy_from_slice(&99u32.to_be_bytes());
    let mut spy = SpyDevice::new(bad_cycle);
    assert!(RootVolume::mount(&mut spy).is_err());
    assert!(spy.writes.is_empty());

    // 4. Valid CRC log record carrying a foreign UUID.
    let mut foreign_uuid = base.clone();
    write_clean_unmount_record(&mut foreign_uuid, [0x99; 16]);
    let mut spy = SpyDevice::new(foreign_uuid);
    assert!(RootVolume::mount(&mut spy).is_err());
    assert!(spy.writes.is_empty());

    // 5. Unsupported features_log_incompat bit.
    let mut bad_log_incompat = base.clone();
    patch_sb(&mut bad_log_incompat, |sb| {
        sb[SB_LOG_INCOMPAT_OFF..SB_LOG_INCOMPAT_OFF + 4].copy_from_slice(&1u32.to_be_bytes());
    });
    let mut spy = SpyDevice::new(bad_log_incompat);
    assert_eq!(
        RootVolume::mount(&mut spy).err(),
        Some(XfsError::UnsupportedVersion)
    );
    assert!(spy.writes.is_empty());

    // 6. Unsupported non-zero dirblklog.
    let mut bad_dirblklog = base;
    patch_sb(&mut bad_dirblklog, |sb| {
        sb[SB_DIRBLKLOG_OFF] = 1;
    });
    let mut spy = SpyDevice::new(bad_dirblklog);
    assert_eq!(
        RootVolume::mount(&mut spy).err(),
        Some(XfsError::UnsupportedVersion)
    );
    assert!(spy.writes.is_empty());
}

#[test]
fn pt_quota_flags_and_realtime_profile_fail_closed() {
    let base = format_native_2ag();

    // Unchecked user quota domain (account bit without checked bit).
    let mut unchecked_q = base.clone();
    patch_sb(&mut unchecked_q, |sb| {
        sb[SB_QFLAGS_OFF..SB_QFLAGS_OFF + 2].copy_from_slice(&USER_QUOTA_ACCOUNT.to_be_bytes());
    });
    assert_eq!(
        RootVolume::mount(MemBlockDevice::from_vec(unchecked_q)).err(),
        Some(XfsError::UnsupportedVersion)
    );

    // Unknown quota flag bit.
    let mut unknown_q = base.clone();
    patch_sb(&mut unknown_q, |sb| {
        sb[SB_QFLAGS_OFF..SB_QFLAGS_OFF + 2].copy_from_slice(&UNKNOWN_QUOTA_BIT.to_be_bytes());
    });
    assert_eq!(
        RootVolume::mount(MemBlockDevice::from_vec(unknown_q)).err(),
        Some(XfsError::UnsupportedVersion)
    );

    // Unexpected realtime device attached when sb_rblocks == 0.
    let set = DeviceSet {
        data: MemBlockDevice::from_vec(base),
        log: None,
        realtime: Some(MemBlockDevice::new(4 * BS)),
    };
    assert_eq!(
        RootVolume::mount(set).err(),
        Some(XfsError::InvalidGeometry)
    );
}

#[test]
fn pt_flush_failure_forces_fail_closed_shutdown() {
    let fail = Arc::new(AtomicBool::new(false));
    let dev = FailFlushDevice {
        inner: MemBlockDevice::from_vec(format_native_2ag()),
        fail_flush: Arc::clone(&fail),
    };
    let mut vol = RootVolume::mount(dev).expect("mount");
    let root = vol.superblock().expect("sb").rootino;

    vol.transaction(|edit| {
        let ino = edit.create(root, "ok", 0o644)?;
        edit.write(ino, 0, b"committed")?;
        Ok(())
    })
    .expect("initial commit");

    fail.store(true, Ordering::Release);
    let err = vol.transaction(|edit| {
        let ino = edit.create(root, "lost", 0o644)?;
        edit.write(ino, 0, b"unflushed")?;
        Ok(())
    });
    assert_eq!(err, Err(XfsError::InvalidLogRecord));
    assert!(vol.is_shutdown());
    assert_eq!(vol.getattr(root), Err(XfsError::InvalidLogRecord));
    assert_eq!(vol.lookup(root, "ok"), Err(XfsError::InvalidLogRecord));
    assert_eq!(vol.sync(), Err(XfsError::InvalidLogRecord));
    assert_eq!(vol.unmount().err(), Some(XfsError::InvalidLogRecord));

    // Also verify sync() flush failure alone enters explicit shutdown.
    let sync_fail = Arc::new(AtomicBool::new(false));
    let dev2 = FailFlushDevice {
        inner: MemBlockDevice::from_vec(format_native_2ag()),
        fail_flush: Arc::clone(&sync_fail),
    };
    let mut vol2 = RootVolume::mount(dev2).expect("mount vol2");
    sync_fail.store(true, Ordering::Release);
    assert_eq!(vol2.sync(), Err(XfsError::InvalidLogRecord));
    assert!(vol2.is_shutdown());
}

#[test]
fn pt_mount_lazy_corrupt_sb_and_remote_attr_reclaim() {
    let dev = MemBlockDevice::new(BS * (AG_COUNT as usize) * (AG_BLOCKS as usize));
    let formatted = DiskXfs::format(
        dev,
        BS as u32,
        SECTOR as u16,
        AG_COUNT,
        AG_BLOCKS,
        LOG_BLOCKS,
    )
    .expect("format");
    let rootino = formatted.superblock().rootino;
    let base = formatted.into_device().into_inner();

    let mut lazy = DiskXfs::mount_lazy(MemBlockDevice::from_vec(base.clone())).expect("mount_lazy");
    assert!(lazy.is_read_only());
    assert_eq!(lazy.getattr(rootino), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.getattr(u64::MAX), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.lookup(rootino, "a"), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.readdir(rootino), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.read(rootino, 0, 4), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.readlink(rootino), Err(XfsError::InvalidGeometry));
    assert_eq!(
        lazy.getxattr(rootino, "user.a"),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(lazy.listxattr(rootino), Err(XfsError::InvalidGeometry));
    assert_eq!(
        lazy.create(rootino, "x", 0o644),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(
        lazy.mkdir(rootino, "d", 0o755),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(
        lazy.symlink(rootino, "s", "t"),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(lazy.unlink(rootino, "x"), Err(XfsError::UnsupportedVersion));
    assert_eq!(
        lazy.rename(rootino, "a", rootino, "b", false),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(
        lazy.write(rootino, 0, b"z"),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(lazy.truncate(rootino, 0), Err(XfsError::UnsupportedVersion));
    assert_eq!(
        lazy.setxattr(rootino, "user.a", b"v", false, false),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(
        lazy.removexattr(rootino, "user.a"),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(lazy.fsck_invariants(), Err(XfsError::ConservationViolation));

    // Corrupt geometry fields with valid CRCs must fail closed without panicking.
    for (off, val) in [
        (4usize, 0u32), // blocksize = 0
        (84, 0),        // agblocks = 0
        (88, 0),        // agcount = 0
    ] {
        let mut bad = base.clone();
        patch_sb(&mut bad, |sb| {
            sb[off..off + 4].copy_from_slice(&val.to_be_bytes());
        });
        assert!(DiskXfs::mount_lazy(MemBlockDevice::from_vec(bad.clone())).is_err());
        assert!(DiskXfs::mount(MemBlockDevice::from_vec(bad)).is_err());
    }
    for bad_log in [0u8, 64u8] {
        let mut bad = base.clone();
        patch_sb(&mut bad, |sb| {
            sb[124] = bad_log;
        });
        assert!(DiskXfs::mount_lazy(MemBlockDevice::from_vec(bad.clone())).is_err());
        assert!(DiskXfs::mount(MemBlockDevice::from_vec(bad)).is_err());
    }

    // Remote attr blocks must be reclaimed on both unlink and rename overwrite.
    let mut vol = RootVolume::mount(MemBlockDevice::from_vec(format_native_2ag())).expect("mount");
    let root = vol.superblock().expect("sb").rootino;
    let empty_free = vol.statfs().expect("statfs").fdblocks;
    vol.transaction(|edit| {
        let a = edit.create(root, "attr_unlink", 0o644)?;
        edit.setxattr(a, "user.big", &[0x33; 5000])?;
        let b = edit.create(root, "attr_victim", 0o644)?;
        edit.setxattr(b, "user.big", &[0x44; 5000])?;
        let _ = edit.create(root, "replacer", 0o644)?;
        edit.unlink(root, "attr_unlink")?;
        edit.rename(root, "replacer", root, "attr_victim", false)?;
        Ok(())
    })
    .expect("reclaim txn");
    assert_eq!(vol.statfs().expect("statfs").fdblocks, empty_free);
    vol.fsck_invariants().expect("fsck after attr reclaim");
}

#[test]
fn pt_pin_bounds_and_internal_inode_guards() {
    let mut vol = RootVolume::mount(MemBlockDevice::from_vec(format_native_2ag())).expect("mount");
    let root = vol.superblock().expect("sb").rootino;
    let empty = vol.statfs().expect("empty statfs");
    let file_ino = vol
        .transaction(|edit| edit.create(root, "pinned", 0o644))
        .expect("create");

    assert!(vol.pin(0).is_err());
    assert!(vol.pin(u64::MAX).is_err());
    vol.pin(file_ino).expect("pin file");
    vol.close(file_ino).expect("close file");
    assert_eq!(vol.close(file_ino), Err(XfsError::NotFound));

    // Pinned write + unlink succeeds: data stays readable and writable while
    // pinned (nlink == 0), then final close() reclaims extents and inode.
    vol.pin(file_ino).expect("re-pin file");
    vol.transaction(|edit| {
        edit.write(file_ino, 0, b"open-unlinked")?;
        edit.unlink(root, "pinned")
    })
    .expect("write + unlink pinned inode");
    assert!(!vol.is_shutdown());
    assert_eq!(vol.lookup(root, "pinned"), Err(XfsError::NotFound));
    assert_eq!(vol.getattr(file_ino).expect("getattr").nlink, 0);
    assert_eq!(
        vol.read(file_ino, 0, 13).expect("read open-unlinked"),
        b"open-unlinked"
    );
    vol.transaction(|edit| edit.write(file_ino, 13, b"-more"))
        .expect("write while pinned orphan");
    assert_eq!(
        vol.read(file_ino, 0, 18).expect("read extended orphan"),
        b"open-unlinked-more"
    );
    vol.fsck_invariants().expect("fsck while orphan pinned");
    vol.close(file_ino).expect("close reclaims orphan");
    assert_eq!(vol.close(file_ino), Err(XfsError::NotFound));
    assert_eq!(vol.statfs().expect("statfs after reclaim"), empty);
    vol.fsck_invariants().expect("fsck after orphan reclaim");

    // Reject internal inode and illegal dot unlink mutations.
    assert!(vol.transaction(|edit| edit.unlink(root, ".")).is_err());
    assert!(
        vol.transaction(|edit| edit.set_times(0, Some((1, 0)), None, None))
            .is_err()
    );
    assert!(vol.transaction(|edit| edit.write(root, 0, b"bad")).is_err());
    assert!(!vol.is_shutdown());
    vol.fsck_invariants().expect("final fsck");
}

#[test]
fn pt_pinned_rename_overwrite_retains_victim_until_close() {
    let mut vol = RootVolume::mount(MemBlockDevice::from_vec(format_native_2ag())).expect("mount");
    let root = vol.superblock().expect("sb").rootino;
    let empty = vol.statfs().expect("empty statfs");
    let remote = [0x6au8; 5000];

    let (victim, replacer) = vol
        .transaction(|edit| {
            let v = edit.create(root, "victim", 0o644)?;
            edit.write(v, 0, b"victim-data")?;
            edit.setxattr(v, "user.big", &remote)?;
            let r = edit.create(root, "replacer", 0o644)?;
            edit.write(r, 0, b"new-data")?;
            Ok((v, r))
        })
        .expect("seed files");

    // Pin twice so first close() keeps victim alive and second reclaims it.
    vol.pin(victim).expect("pin 1");
    vol.pin(victim).expect("pin 2");
    vol.transaction(|edit| edit.rename(root, "replacer", root, "victim", false))
        .expect("rename overwrite pinned victim");
    assert_eq!(vol.lookup(root, "victim"), Ok(replacer));
    assert_eq!(vol.getattr(victim).expect("victim attr").nlink, 0);
    assert_eq!(
        vol.read(victim, 0, 11).expect("read victim"),
        b"victim-data"
    );
    assert_eq!(
        vol.getxattr(victim, "user.big").expect("victim xattr"),
        remote.as_slice()
    );
    vol.fsck_invariants().expect("fsck while victim pinned");

    vol.close(victim).expect("first close");
    assert_eq!(
        vol.read(victim, 0, 11).expect("still readable"),
        b"victim-data"
    );
    vol.close(victim).expect("second close reclaims victim");
    vol.transaction(|edit| edit.unlink(root, "victim"))
        .expect("unlink replacer");
    assert_eq!(vol.statfs().expect("statfs after full reclaim"), empty);
    vol.fsck_invariants().expect("fsck after full reclaim");

    // Also verify unmount() cleanly reclaims remaining pinned nlink == 0 inodes.
    let orphan = vol
        .transaction(|edit| {
            let o = edit.create(root, "orphan", 0o644)?;
            edit.write(o, 0, b"drain-on-unmount")?;
            Ok(o)
        })
        .expect("create orphan");
    vol.pin(orphan).expect("pin orphan 1");
    vol.pin(orphan).expect("pin orphan 2");
    vol.transaction(|edit| edit.unlink(root, "orphan"))
        .expect("unlink pinned orphan");
    assert_eq!(
        vol.read(orphan, 0, 16).expect("read orphan"),
        b"drain-on-unmount"
    );
    let dev = vol.unmount().expect("unmount drains orphan");
    let remounted = RootVolume::mount(dev).expect("remount after orphan drain");
    assert_eq!(remounted.statfs().expect("remount statfs"), empty);
    remounted.fsck_invariants().expect("remount fsck clean");
}

#[test]
fn pt_hardlink_rename_overwrite_preserves_surviving_link() {
    let mut vol = RootVolume::mount(MemBlockDevice::from_vec(format_native_2ag())).expect("mount");
    let root = vol.superblock().expect("sb").rootino;
    let empty = vol.statfs().expect("empty statfs");
    let remote = [0x99u8; 5000];

    let (orig, dir2) = vol
        .transaction(|edit| {
            let o = edit.create(root, "orig", 0o644)?;
            edit.write(o, 0, b"shared-hardlink")?;
            edit.setxattr(o, "user.tag", &remote)?;
            edit.link(o, root, "alias")?;
            let d = edit.mkdir(root, "dir2", 0o755)?;
            Ok((o, d))
        })
        .expect("setup hardlink");
    assert_eq!(vol.getattr(orig).expect("orig attr").nlink, 2);

    // Same-parent rename overwrite must decrement nlink 2 -> 1 without freeing data.
    vol.transaction(|edit| {
        let other = edit.create(root, "other", 0o644)?;
        edit.write(other, 0, b"replacement")?;
        edit.rename(root, "other", root, "orig", false)
    })
    .expect("same-parent rename over hardlink");
    assert_eq!(vol.lookup(root, "alias"), Ok(orig));
    assert_eq!(vol.getattr(orig).expect("orig after same").nlink, 1);
    assert_eq!(
        vol.read(orig, 0, 15).expect("read surviving link"),
        b"shared-hardlink"
    );
    assert_eq!(
        vol.getxattr(orig, "user.tag").expect("xattr surviving"),
        remote.as_slice()
    );
    vol.fsck_invariants().expect("fsck after same-parent");

    // Cross-parent rename overwrite must also decrement nlink 2 -> 1 safely.
    vol.transaction(|edit| {
        edit.link(orig, dir2, "cross")?;
        let other2 = edit.create(root, "other2", 0o644)?;
        edit.write(other2, 0, b"cross-repl")?;
        edit.rename(root, "other2", dir2, "cross", false)
    })
    .expect("cross-parent rename over hardlink");
    assert_eq!(vol.lookup(root, "alias"), Ok(orig));
    assert_eq!(vol.getattr(orig).expect("orig after cross").nlink, 1);
    assert_eq!(
        vol.read(orig, 0, 15).expect("read after cross"),
        b"shared-hardlink"
    );
    assert_eq!(
        vol.getxattr(orig, "user.tag").expect("xattr after cross"),
        remote.as_slice()
    );

    // Remove remaining entries and verify exact space/inode reclamation.
    vol.transaction(|edit| {
        edit.unlink(root, "alias")?;
        edit.unlink(root, "orig")?;
        edit.unlink(dir2, "cross")?;
        edit.unlink(root, "dir2")
    })
    .expect("cleanup");
    assert_eq!(vol.statfs().expect("statfs after cleanup"), empty);
    vol.fsck_invariants().expect("final fsck");
}

#[test]
fn pt_unlinked_pinned_dir_rejects_create_and_link() {
    let mut vol = RootVolume::mount(MemBlockDevice::from_vec(format_native_2ag())).expect("mount");
    let root = vol.superblock().expect("sb").rootino;
    let empty = vol.statfs().expect("empty statfs");

    let (dir, target) = vol
        .transaction(|edit| {
            let d = edit.mkdir(root, "gone", 0o755)?;
            let f = edit.create(root, "target", 0o644)?;
            Ok((d, f))
        })
        .expect("seed dir and target");

    vol.pin(dir).expect("pin dir");
    vol.transaction(|edit| edit.unlink(root, "gone"))
        .expect("unlink pinned dir");
    assert_eq!(vol.getattr(dir).expect("dir attr").nlink, 0);

    assert_eq!(
        vol.transaction(|edit| edit.create(dir, "child", 0o644)),
        Err(XfsError::NotFound)
    );
    assert_eq!(
        vol.transaction(|edit| edit.mkdir(dir, "subdir", 0o755)),
        Err(XfsError::NotFound)
    );
    assert_eq!(
        vol.transaction(|edit| edit.symlink(dir, "sym", "target")),
        Err(XfsError::NotFound)
    );
    assert_eq!(
        vol.transaction(|edit| edit.link(target, dir, "hard")),
        Err(XfsError::NotFound)
    );
    vol.fsck_invariants().expect("fsck after rejected ops");

    vol.close(dir).expect("close pinned unlinked dir");
    vol.transaction(|edit| edit.unlink(root, "target"))
        .expect("unlink target");
    assert_eq!(vol.statfs().expect("statfs after cleanup"), empty);
    vol.fsck_invariants().expect("final fsck");
}
