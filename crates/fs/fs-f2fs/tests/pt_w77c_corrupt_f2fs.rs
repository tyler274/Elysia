//! Independent non-destructive Purple-Team adversarial tests for `fs-f2fs`.
//!
//! Exercises dual-superblock fallback and poison rejection (`DAB-1213`),
//! ping-pong checkpoint pack mismatch/torn writes/bitmap overflow (`CWE-190`),
//! `NAT`/`SIT` corruption and consistency guards, `dentry`/`xattr` truncation
//! and overflow (`CWE-125`, `CWE-787`), rename/recovery cycle caps (`CWE-835`),
//! and faulty block-device I/O injection strictly in memory (zero disk I/O).

use fs_f2fs::cp::{CP_OFF_BITMAP, NR_CURSEG_DATA_TYPE, NR_CURSEG_NODE_TYPE};
use fs_f2fs::crc::{f2fs_crc32, is_valid_name};
use fs_f2fs::dir::{inline_dentry_slot_count, list_dentry_block, list_inline_dentries};
use fs_f2fs::meta::{NatEntry, SIT_ENTRY_SIZE, SitEntry};
use fs_f2fs::node::{InodeBlock, NodeFooter, S_IFREG};
use fs_f2fs::sb::{F2FS_SB_SIZE, F2FS_SUPER_OFFSET, NULL_ADDR};
use fs_f2fs::xattr::XATTR_HEADER_SIZE;
use fs_f2fs::{
    BlockDev, CP_ORPHAN_PRESENT_FLAG, Checkpoint, F2FS_BLKSIZE, F2FS_BLOCKS_PER_SEG,
    F2FS_FEATURE_CASEFOLD, F2FS_FEATURE_EXTRA_ATTR, F2FS_FEATURE_INODE_CHKSUM,
    F2FS_FEATURE_SB_CHKSUM, F2FS_XATTR_MAGIC, F2fs, F2fsError, MAX_XATTR_ENTRIES, MemBlockDev,
    NEW_ADDR, Superblock, XattrEntry, encode_xattrs, parse_xattrs,
};

const TEST_BLOCKS: u64 = 16384; // 64 MiB

fn mk_uuid() -> [u8; 16] {
    [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
        0x07,
    ]
}

fn mk_formatted(features: u32) -> F2fs<MemBlockDev> {
    let dev = MemBlockDev::new(TEST_BLOCKS).expect("alloc memdev");
    F2fs::format(dev, "pt-w77c", mk_uuid(), features).expect("format")
}

/// Fault-injecting `BlockDev` wrapper returning poisoned `0xFF` bytes or `IoError`
/// for a configured block range without touching real hardware.
struct FaultyBlockDev {
    inner: MemBlockDev,
    poison_blk: Option<u64>,
    io_err_blk: Option<u64>,
}

impl BlockDev for FaultyBlockDev {
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn read_block(&self, blkaddr: u64, out: &mut [u8; F2FS_BLKSIZE]) -> fs_f2fs::Result<()> {
        if self.io_err_blk == Some(blkaddr) {
            return Err(F2fsError::IoError);
        }
        if self.poison_blk == Some(blkaddr) {
            out.fill(0xFF);
            return Ok(());
        }
        self.inner.read_block(blkaddr, out)
    }

    fn write_block(&mut self, blkaddr: u64, data: &[u8; F2FS_BLKSIZE]) -> fs_f2fs::Result<()> {
        if self.io_err_blk == Some(blkaddr) {
            return Err(F2fsError::IoError);
        }
        self.inner.write_block(blkaddr, data)
    }

    fn flush(&mut self) -> fs_f2fs::Result<()> {
        self.inner.flush()
    }
}

#[test]
fn pt_f2fs_superblock_poison_truncation_overflow_and_dual_fallback() {
    // Reject invalid/empty/unaligned device images and overflowing allocations.
    assert_eq!(
        MemBlockDev::new(u64::MAX).err(),
        Some(F2fsError::BoundsOverflow)
    );
    assert_eq!(
        MemBlockDev::from_bytes(vec![]).err(),
        Some(F2fsError::InvalidGeometry)
    );
    assert_eq!(
        MemBlockDev::from_bytes(vec![0u8; F2FS_BLKSIZE + 1]).err(),
        Some(F2fsError::InvalidGeometry)
    );
    let dev = MemBlockDev::new(4).expect("small dev");
    let mut blk = [0u8; F2FS_BLKSIZE];
    assert_eq!(
        dev.read_block(u64::MAX, &mut blk).err(),
        Some(F2fsError::BoundsOverflow)
    );
    assert_eq!(
        dev.read_block(4, &mut blk).err(),
        Some(F2fsError::BoundsOverflow)
    );

    // Direct Superblock::decode adversarial inputs.
    assert_eq!(
        Superblock::decode(&[]).err(),
        Some(F2fsError::BufferTooShort)
    );
    assert_eq!(
        Superblock::decode(&vec![0xFFu8; F2FS_SB_SIZE]).err(),
        Some(F2fsError::PoisonedRead)
    );
    assert_eq!(
        Superblock::decode(&vec![0x00u8; F2FS_SB_SIZE]).err(),
        Some(F2fsError::PoisonedRead)
    );

    let fs =
        mk_formatted(F2FS_FEATURE_SB_CHKSUM | F2FS_FEATURE_EXTRA_ATTR | F2FS_FEATURE_INODE_CHKSUM);
    let mut raw_sb = fs.sb.encode();
    assert!(Superblock::decode(&raw_sb).is_ok());

    // Wrong magic.
    raw_sb[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert_eq!(
        Superblock::decode(&raw_sb).err(),
        Some(F2fsError::InvalidMagic)
    );

    // Invalid blocksize (log_blocksize != 12).
    let mut bad_bs = fs.sb.encode();
    bad_bs[16..20].copy_from_slice(&13u32.to_le_bytes());
    assert_eq!(
        Superblock::decode(&bad_bs).err(),
        Some(F2fsError::InvalidBlockSize)
    );

    // Invalid blocks_per_seg.
    let mut bad_bps = fs.sb.encode();
    bad_bps[20..24].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(
        Superblock::decode(&bad_bps).err(),
        Some(F2fsError::InvalidGeometry)
    );

    // Zero segs_per_sec.
    let mut zero_sec = fs.sb.encode();
    zero_sec[24..28].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(
        Superblock::decode(&zero_sec).err(),
        Some(F2fsError::InvalidGeometry)
    );

    // Segment count sum overflow (CWE-190).
    let mut seg_ovf = fs.sb.encode();
    seg_ovf[56..60].copy_from_slice(&u32::MAX.to_le_bytes());
    seg_ovf[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Superblock::decode(&seg_ovf).err(),
        Some(F2fsError::InvalidGeometry)
    );

    // Main block bounds helpers reject reserved/out-of-range addresses.
    assert_eq!(fs.sb.blkaddr_to_segno(NULL_ADDR), None);
    assert_eq!(fs.sb.blkaddr_to_segno(NEW_ADDR), None);
    assert_eq!(fs.sb.seg_off_to_blkaddr(u32::MAX, 0), None);
    assert_eq!(fs.sb.seg_off_to_blkaddr(0, u16::MAX), None);

    // Corrupt primary SB -> mounts via backup; corrupt both -> InvalidSuperblock.
    let mut dev = fs.into_dev();
    dev.as_bytes_mut()[F2FS_SUPER_OFFSET..F2FS_SUPER_OFFSET + 8].fill(0xAA);
    let remounted = F2fs::mount(dev, false).expect("backup sb fallback");
    let mut dev2 = remounted.into_dev();
    dev2.as_bytes_mut()[F2FS_BLKSIZE + F2FS_SUPER_OFFSET..F2FS_BLKSIZE + F2FS_SUPER_OFFSET + 8]
        .fill(0x55);
    assert_eq!(
        F2fs::mount(dev2, false).err(),
        Some(F2fsError::InvalidMagic)
    );
}

#[test]
fn pt_f2fs_checkpoint_torn_mismatch_bitmap_overflow_and_rollback() {
    let fs = mk_formatted(F2FS_FEATURE_SB_CHKSUM);
    let sb = fs.sb.clone();
    let (hdr, ftr) = fs.cp.encode_pair().expect("encode cp");
    assert!(Checkpoint::decode_with_footer(&hdr, &ftr, &sb).is_ok());

    // All-ones and all-zeros poisoned CP headers.
    let ones = [0xFFu8; F2FS_BLKSIZE];
    let zeros = [0x00u8; F2FS_BLKSIZE];
    assert_eq!(
        Checkpoint::decode_with_footer(&ones, &ftr, &sb).err(),
        Some(F2fsError::PoisonedRead)
    );
    assert_eq!(
        Checkpoint::decode_with_footer(&zeros, &ftr, &sb).err(),
        Some(F2fsError::PoisonedRead)
    );

    // Checksum offset out of bounds.
    let mut bad_off = hdr;
    bad_off[164..168].copy_from_slice(&(CP_OFF_BITMAP as u32 - 1).to_le_bytes());
    assert_eq!(
        Checkpoint::decode_with_footer(&bad_off, &ftr, &sb).err(),
        Some(F2fsError::InvalidCheckpoint)
    );
    bad_off[164..168].copy_from_slice(&((F2FS_BLKSIZE - 3) as u32).to_le_bytes());
    assert_eq!(
        Checkpoint::decode_with_footer(&bad_off, &ftr, &sb).err(),
        Some(F2fsError::InvalidCheckpoint)
    );

    // Single-bit CRC flip.
    let mut bad_crc = hdr;
    bad_crc[8] ^= 0x01;
    assert_eq!(
        Checkpoint::decode_with_footer(&bad_crc, &ftr, &sb).err(),
        Some(F2fsError::ChecksumMismatch)
    );

    // Torn checkpoint (header version != footer version).
    let mut bad_ftr = ftr;
    bad_ftr[0] ^= 0x01;
    assert_eq!(
        Checkpoint::decode_with_footer(&hdr, &bad_ftr, &sb).err(),
        Some(F2fsError::InvalidCheckpoint)
    );

    // Helper to resign a tampered CP header at its default checksum offset.
    let resign = |h: &mut [u8; F2FS_BLKSIZE]| {
        let off = u32::from_le_bytes([h[164], h[165], h[166], h[167]]) as usize;
        let crc = f2fs_crc32(&h[..off]);
        h[off..off + 4].copy_from_slice(&crc.to_le_bytes());
    };

    // Invalid cp_pack_total_block_count.
    for total in [0u32, 1, F2FS_BLOCKS_PER_SEG + 1] {
        let mut h = hdr;
        h[136..140].copy_from_slice(&total.to_le_bytes());
        resign(&mut h);
        assert_eq!(
            Checkpoint::decode_with_footer(&h, &ftr, &sb).err(),
            Some(F2fsError::InvalidCheckpoint)
        );
    }

    // Oversized SIT + NAT version bitmap lengths (CWE-190 / CWE-125).
    let mut bm_ovf = hdr;
    bm_ovf[156..160].copy_from_slice(&u32::MAX.to_le_bytes());
    bm_ovf[160..164].copy_from_slice(&u32::MAX.to_le_bytes());
    resign(&mut bm_ovf);
    assert_eq!(
        Checkpoint::decode_with_footer(&bm_ovf, &ftr, &sb).err(),
        Some(F2fsError::InvalidCheckpoint)
    );

    // valid_block_count > user_block_count.
    let mut bad_cnt = hdr;
    let user_cnt = u64::from_le_bytes(bad_cnt[8..16].try_into().unwrap());
    bad_cnt[16..24].copy_from_slice(&(user_cnt + 1).to_le_bytes());
    resign(&mut bad_cnt);
    assert_eq!(
        Checkpoint::decode_with_footer(&bad_cnt, &ftr, &sb).err(),
        Some(F2fsError::InvalidCheckpoint)
    );

    // Out-of-range active node/data segment numbers.
    for i in 0..NR_CURSEG_NODE_TYPE {
        let mut h = hdr;
        let off = 36 + i * 4;
        h[off..off + 4].copy_from_slice(&sb.segment_count_main.to_le_bytes());
        resign(&mut h);
        assert_eq!(
            Checkpoint::decode_with_footer(&h, &ftr, &sb).err(),
            Some(F2fsError::InvalidCheckpoint)
        );
    }
    for i in 0..NR_CURSEG_DATA_TYPE {
        let mut h = hdr;
        let off = 84 + i * 4;
        h[off..off + 4].copy_from_slice(&sb.segment_count_main.to_le_bytes());
        resign(&mut h);
        assert_eq!(
            Checkpoint::decode_with_footer(&h, &ftr, &sb).err(),
            Some(F2fsError::InvalidCheckpoint)
        );
    }

    // Corrupt both ping-pong CP packs -> NoValidCheckpoint.
    let mut dev = fs.into_dev();
    let cp0 = sb.cp_blkaddr as usize * F2FS_BLKSIZE;
    let cp1 = (sb.cp_blkaddr + F2FS_BLOCKS_PER_SEG) as usize * F2FS_BLKSIZE;
    dev.as_bytes_mut()[cp0..cp0 + F2FS_BLKSIZE].fill(0xFF);
    dev.as_bytes_mut()[cp1..cp1 + F2FS_BLKSIZE].fill(0xFF);
    assert_eq!(
        F2fs::mount(dev, false).err(),
        Some(F2fsError::NoValidCheckpoint)
    );

    // Orphan flag set with no valid orphan blocks must not panic on mount.
    let mut fs2 = mk_formatted(F2FS_FEATURE_SB_CHKSUM);
    fs2.cp.ckpt_flags |= CP_ORPHAN_PRESENT_FLAG;
    fs2.sync_checkpoint(true).expect("sync with orphan flag");
    let dev2 = fs2.into_dev();
    let _ = F2fs::mount(dev2, false);
}

#[test]
fn pt_f2fs_nat_sit_dentry_xattr_and_node_bounds_fail_closed() {
    // NAT / SIT truncation and popcount mismatch.
    assert_eq!(
        NatEntry::decode(&[0u8; 8]).err(),
        Some(F2fsError::BufferTooShort)
    );
    assert_eq!(
        SitEntry::decode(&[0u8; SIT_ENTRY_SIZE - 1]).err(),
        Some(F2fsError::BufferTooShort)
    );

    let mut sit_raw = [0u8; SIT_ENTRY_SIZE];
    // Claim 5 valid blocks while valid_map is all zeroes.
    sit_raw[0..2].copy_from_slice(&5u16.to_le_bytes());
    assert_eq!(
        SitEntry::decode(&sit_raw).err(),
        Some(F2fsError::InvalidSit)
    );

    let mut sit = SitEntry::default();
    assert_eq!(
        sit.set_valid(F2FS_BLOCKS_PER_SEG as u16, true).err(),
        Some(F2fsError::InvalidSit)
    );
    assert_eq!(sit.set_valid(0, true), Ok(true));
    assert_eq!(sit.set_valid(0, true), Ok(false)); // idempotent
    assert_eq!(sit.valid_blocks(), 1);
    assert_eq!(sit.set_valid(0, false), Ok(true));
    assert_eq!(sit.set_valid(0, false), Ok(false)); // no underflow
    assert_eq!(sit.valid_blocks(), 0);

    // Name validation rejects traversal, delimiters, empty, and overlong names.
    for bad in [b"".as_slice(), b".", b"..", b"a/b", b"a\0b"] {
        assert!(!is_valid_name(bad), "name should fail: {bad:?}");
    }
    assert!(!is_valid_name(&vec![b'a'; 256]));
    assert!(is_valid_name(&vec![b'a'; 255]));

    // Dentry block / inline dentry malformed inputs do not panic.
    let garbage_dentry = [0xFFu8; F2FS_BLKSIZE];
    assert!(
        list_dentry_block(&garbage_dentry).is_err() || list_dentry_block(&garbage_dentry).is_ok()
    );
    assert!(inline_dentry_slot_count(0).is_err());
    assert!(list_inline_dentries(&[0xFFu8; 8]).is_err());

    // Xattr parser & encoder adversarial bounds (CWE-125, CWE-787, CWE-835).
    assert_eq!(
        parse_xattrs(&[1, 2, 3]).err(),
        Some(F2fsError::InvalidXattr)
    );
    let mut bad_x = vec![0u8; 64];
    bad_x[0..4].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    assert_eq!(parse_xattrs(&bad_x).err(), Some(F2fsError::InvalidXattr));

    // Valid magic, zero name_len.
    bad_x[0..4].copy_from_slice(&F2FS_XATTR_MAGIC.to_le_bytes());
    bad_x[XATTR_HEADER_SIZE] = 1; // name_index = user
    bad_x[XATTR_HEADER_SIZE + 1] = 0; // name_len = 0
    bad_x[XATTR_HEADER_SIZE + 2..XATTR_HEADER_SIZE + 4].copy_from_slice(&4u16.to_le_bytes());
    assert_eq!(parse_xattrs(&bad_x).err(), Some(F2fsError::InvalidXattr));

    // Valid magic, truncated value payload exceeding buffer.
    bad_x[XATTR_HEADER_SIZE + 1] = 4;
    bad_x[XATTR_HEADER_SIZE + 2..XATTR_HEADER_SIZE + 4].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(parse_xattrs(&bad_x).err(), Some(F2fsError::InvalidXattr));

    // Encoder rejects > MAX_XATTR_ENTRIES and undersized buffers.
    let many: Vec<XattrEntry> = (0..=MAX_XATTR_ENTRIES)
        .map(|i| XattrEntry {
            name_index: 1,
            name: format!("k{i}").into_bytes(),
            value: vec![1],
        })
        .collect();
    let mut out = vec![0u8; 4096];
    assert_eq!(
        encode_xattrs(&many, &mut out).err(),
        Some(F2fsError::NoSpace)
    );
    assert_eq!(
        encode_xattrs(&many[..1], &mut [0u8; 8]).err(),
        Some(F2fsError::NoSpace)
    );

    // NodeFooter & InodeBlock poisoned/mismatch decode.
    let node_blk = [0xFFu8; F2FS_BLKSIZE];
    assert_eq!(
        InodeBlock::decode(node_blk, 3).err(),
        Some(F2fsError::PoisonedRead)
    );
    assert_eq!(
        InodeBlock::decode([0u8; F2FS_BLKSIZE], 3).err(),
        Some(F2fsError::PoisonedRead)
    );
    let mut inode = InodeBlock::new(3, S_IFREG | 0o644, 1);
    let mut f = NodeFooter::decode(&inode.raw);
    f.nid = 99;
    f.ino = 99;
    f.encode_into(&mut inode.raw);
    assert_eq!(
        InodeBlock::decode(inode.raw, 3).err(),
        Some(F2fsError::InvalidNode)
    );
}

#[test]
fn pt_f2fs_faulty_block_device_and_rename_cycle_fail_closed() {
    let mut fs = mk_formatted(F2FS_FEATURE_SB_CHKSUM | F2FS_FEATURE_CASEFOLD);
    let root = fs.root_ino();
    let a = fs.mkdir(root, "parent", 0o755).expect("mkdir parent");
    let b = fs.mkdir(a, "child", 0o755).expect("mkdir child");
    assert_eq!(
        fs.rename(root, "parent", b, "loop").err(),
        Some(F2fsError::InvalidName)
    );
    fs.sync_checkpoint(true).expect("checkpoint");

    let dev = fs.into_dev();
    // Faulty device returning I/O error on superblock block 0 falls back or fails cleanly.
    let io_err_both = FaultyBlockDev {
        inner: dev.clone(),
        poison_blk: Some(1),
        io_err_blk: Some(0),
    };
    assert!(F2fs::mount(io_err_both, true).is_err());

    // Faulty device returning poisoned 0xFF on block 0 still mounts via backup block 1.
    let poison_primary = FaultyBlockDev {
        inner: dev,
        poison_blk: Some(0),
        io_err_blk: None,
    };
    let mounted = F2fs::mount(poison_primary, true).expect("backup sb survives poisoned block 0");
    assert_eq!(mounted.readdir(root).expect("readdir").len(), 3);
}
