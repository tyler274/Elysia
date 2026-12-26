//! Non-destructive Purple-Team adversarial tests for `fs-xfs` parsers,
//! allocation-group accounting, extent codecs, directory validation, and
//! journal log framing. Runs strictly in memory with zero disk I/O.

use fs_xfs::XfsError;
use fs_xfs::ag::{
    Agf, Agfl, Agi, XFS_AGF_CRC_OFFSET, XFS_AGF_MAGIC, XFS_AGFL_MAGIC, XFS_AGI_MAGIC,
    ag_alloc_blocks, ag_free_blocks,
};
use fs_xfs::dir::{XFS_MAX_NAME_LEN, validate_name};
use fs_xfs::extent::{Extent, ExtentState, FreeExtentTree, has_any_overlap, ranges_overlap};
use fs_xfs::inode::{DinodeV3, InodeFormat, XFS_DINODE_SIZE_V3};
use fs_xfs::log::{LogRecord, XLOG_HEADER_MAGIC_NUM, XLOG_REC_HEADER_SIZE, records_to_replay};
use fs_xfs::sb::{Superblock, XFS_SB_CRC_OFFSET, XFS_SB_SECTOR_SIZE};

#[test]
fn pt_superblock_rejects_truncation_bad_magic_v4_crc_and_bad_geometry() {
    let valid = Superblock::new(4096, 512, 2, 1024).unwrap();
    let raw = valid.encode();
    assert!(Superblock::decode(&raw).is_ok());

    // Truncation across boundary lengths.
    for len in [0usize, 1, 4, 100, 224, XFS_SB_SECTOR_SIZE - 1] {
        assert_eq!(
            Superblock::decode(&raw[..len]),
            Err(XfsError::BufferTooShort)
        );
    }

    // Bad magic.
    let mut bad_magic = raw;
    bad_magic[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
    assert_eq!(Superblock::decode(&bad_magic), Err(XfsError::BadMagic));

    // Unsupported v4 superblock version nibble.
    let mut v4 = raw;
    v4[101] = (v4[101] & 0xf0) | 4;
    assert_eq!(Superblock::decode(&v4), Err(XfsError::UnsupportedVersion));

    // Single-bit flips across metadata header bytes must fail CRC32C.
    for off in [4usize, 8, 56, 84, 88, 104, 128, 144, 208, XFS_SB_CRC_OFFSET] {
        let mut flipped = raw;
        flipped[off] ^= 0x01;
        assert_eq!(
            Superblock::decode(&flipped),
            Err(XfsError::BadCrc),
            "bit flip at offset {off} should fail CRC"
        );
    }

    // Invalid geometry rejected by constructor.
    assert_eq!(
        Superblock::new(0, 512, 1, 16),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        Superblock::new(3000, 512, 1, 16),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        Superblock::new(512, 512, 1, 16),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        Superblock::new(4096, 256, 1, 16),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        Superblock::new(4096, 512, 0, 16),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        Superblock::new(4096, 512, 1, 15),
        Err(XfsError::InvalidGeometry)
    );

    // Valid CRC with corrupt non-power-of-two blocksize or zero agcount fails decode.
    let mut bad_bs = raw;
    bad_bs[4..8].copy_from_slice(&3000u32.to_be_bytes());
    fs_xfs::crc32c::xfs_write_crc(&mut bad_bs, XFS_SB_CRC_OFFSET);
    assert_eq!(Superblock::decode(&bad_bs), Err(XfsError::InvalidGeometry));

    let mut bad_ag = raw;
    bad_ag[88..92].copy_from_slice(&0u32.to_be_bytes());
    fs_xfs::crc32c::xfs_write_crc(&mut bad_ag, XFS_SB_CRC_OFFSET);
    assert_eq!(Superblock::decode(&bad_ag), Err(XfsError::InvalidGeometry));
}

#[test]
fn pt_ag_headers_and_conservation_fail_closed() {
    let agf = Agf {
        versionnum: 1,
        seqno: 0,
        length: 1024,
        bnoroot: 1,
        cntroot: 2,
        freeblks: 1000,
        flfirst: 0,
        fllast: 0,
        flcount: 0,
        crc: 0,
    };
    let mut raw_agf = agf.encode();
    assert_eq!(Agf::decode(&raw_agf[..64]), Err(XfsError::BufferTooShort));
    assert_eq!(
        Agf::decode(&raw_agf).unwrap().magic_free_check(),
        (XFS_AGF_MAGIC, 1000)
    );
    raw_agf[XFS_AGF_CRC_OFFSET] ^= 0x80;
    assert_eq!(Agf::decode(&raw_agf), Err(XfsError::BadCrc));
    raw_agf[0..4].copy_from_slice(&0u32.to_be_bytes());
    assert_eq!(Agf::decode(&raw_agf), Err(XfsError::BadMagic));

    let agi = Agi {
        versionnum: 1,
        seqno: 0,
        length: 1024,
        count: 64,
        root: 3,
        level: 1,
        freecount: 63,
        crc: 0,
    };
    let mut raw_agi = agi.encode();
    assert_eq!(Agi::decode(&raw_agi[..16]), Err(XfsError::BufferTooShort));
    assert_eq!(Agi::decode(&raw_agi).unwrap().count, 64);
    raw_agi[20] ^= 0x04;
    assert_eq!(Agi::decode(&raw_agi), Err(XfsError::BadCrc));
    raw_agi[0..4].copy_from_slice(&XFS_AGF_MAGIC.to_be_bytes());
    assert_eq!(Agi::decode(&raw_agi), Err(XfsError::BadMagic));

    let agfl = Agfl { seqno: 0, crc: 0 };
    let mut raw_agfl = agfl.encode();
    assert_eq!(Agfl::decode(&raw_agfl[..4]), Err(XfsError::BufferTooShort));
    assert_eq!(Agfl::decode(&raw_agfl).unwrap().seqno, 0);
    raw_agfl[4] ^= 1;
    assert_eq!(Agfl::decode(&raw_agfl), Err(XfsError::BadCrc));
    raw_agfl[0..4].copy_from_slice(&XFS_AGI_MAGIC.to_be_bytes());
    assert_eq!(Agfl::decode(&raw_agfl), Err(XfsError::BadMagic));
    assert_ne!(XFS_AGFL_MAGIC, XFS_AGI_MAGIC);

    // Conservation & overflow guards.
    assert_eq!(ag_alloc_blocks(1024, 4, 20, 1000, 10), Ok((30, 990)));
    assert_eq!(
        ag_alloc_blocks(1024, 4, 20, 1000, 1001),
        Err(XfsError::NoSpace)
    );
    assert_eq!(
        ag_alloc_blocks(1024, 4, 20, 999, 1),
        Err(XfsError::ConservationViolation)
    );
    assert_eq!(
        ag_alloc_blocks(1024, u64::MAX, 1, 0, 0),
        Err(XfsError::Overflow)
    );
    assert_eq!(
        ag_free_blocks(1024, 4, 20, 1000, 21),
        Err(XfsError::NoSpace)
    );
    assert_eq!(ag_free_blocks(1024, 4, 20, 1000, 20), Ok((0, 1020)));
    assert_eq!(
        ag_free_blocks(1024, u64::MAX, 0, 1, 0),
        Err(XfsError::Overflow)
    );
}

trait AgfCheck {
    fn magic_free_check(&self) -> (u32, u32);
}

impl AgfCheck for Agf {
    fn magic_free_check(&self) -> (u32, u32) {
        (XFS_AGF_MAGIC, self.freeblks)
    }
}

#[test]
fn pt_extent_overflow_overlap_and_double_free_guards() {
    let zero_len = Extent {
        state: ExtentState::Normal,
        start_off: 0,
        start_block: 10,
        block_count: 0,
    };
    assert_eq!(zero_len.encode(), Err(XfsError::InvalidGeometry));
    assert_eq!(Extent::decode([0u8; 16]), Err(XfsError::InvalidGeometry));

    let too_wide_count = Extent {
        block_count: 1u32 << 21,
        ..zero_len
    };
    assert_eq!(too_wide_count.encode(), Err(XfsError::InvalidGeometry));

    let too_wide_off = Extent {
        start_off: 1u64 << 54,
        block_count: 1,
        ..zero_len
    };
    assert_eq!(too_wide_off.encode(), Err(XfsError::InvalidGeometry));

    let too_wide_blk = Extent {
        start_block: 1u64 << 52,
        block_count: 1,
        ..zero_len
    };
    assert_eq!(too_wide_blk.encode(), Err(XfsError::InvalidGeometry));

    // Overflowing intervals conservatively report overlap.
    assert!(ranges_overlap(u64::MAX - 2, 10, 0, 1));
    assert!(ranges_overlap(0, 1, u64::MAX - 2, 10));
    assert!(!ranges_overlap(10, 5, 15, 5));
    assert!(ranges_overlap(10, 6, 15, 5));

    let e1 = Extent {
        state: ExtentState::Normal,
        start_off: 0,
        start_block: 100,
        block_count: 4,
    };
    let e2_phys_overlap = Extent {
        state: ExtentState::Normal,
        start_off: 10,
        start_block: 103,
        block_count: 4,
    };
    let e3_log_overlap = Extent {
        state: ExtentState::Unwritten,
        start_off: 2,
        start_block: 200,
        block_count: 4,
    };
    assert!(has_any_overlap(&[e1, e2_phys_overlap]));
    assert!(has_any_overlap(&[e1, e3_log_overlap]));

    let mut tree = FreeExtentTree::new(10, 20);
    assert_eq!(tree.alloc(0), Err(XfsError::InvalidGeometry));
    assert_eq!(tree.alloc(21), Err(XfsError::NoSpace));
    let a = tree.alloc(5).unwrap();
    assert_eq!(a, 10);
    tree.free(a, 5).unwrap();
    // Double free must fail closed with ExtentOverlap.
    assert_eq!(tree.free(a, 5), Err(XfsError::ExtentOverlap));
    // Overflowing free range rejected before mutating tree.
    assert_eq!(tree.free(u64::MAX - 1, 5), Err(XfsError::ExtentOverlap));
    assert_eq!(tree.free_blocks(), 20);
}

#[test]
fn pt_dinode_v3_dir_and_log_record_reject_adversarial_inputs() {
    let dino = DinodeV3 {
        mode: 0o100644,
        format: InodeFormat::Extents,
        uid: 0,
        gid: 0,
        nlink: 1,
        size: 123,
        nblocks: 1,
        nextents: 1,
        ino: 128,
        crc: 0,
    };
    let raw = dino.encode();
    assert_eq!(
        DinodeV3::decode(&raw[..XFS_DINODE_SIZE_V3 - 1]),
        Err(XfsError::BufferTooShort)
    );
    let mut bad_magic = raw;
    bad_magic[0..2].copy_from_slice(&0x1234u16.to_be_bytes());
    assert_eq!(DinodeV3::decode(&bad_magic), Err(XfsError::BadMagic));
    let mut v2 = raw;
    v2[4] = 2;
    assert_eq!(DinodeV3::decode(&v2), Err(XfsError::UnsupportedVersion));
    let mut bad_fmt = raw;
    bad_fmt[5] = 9;
    fs_xfs::crc32c::xfs_write_crc(&mut bad_fmt, 100);
    assert_eq!(
        DinodeV3::decode(&bad_fmt),
        Err(XfsError::UnsupportedVersion)
    );
    let mut bad_crc = raw;
    bad_crc[152] ^= 1;
    assert_eq!(DinodeV3::decode(&bad_crc), Err(XfsError::BadCrc));

    // Directory name traversal and delimiter rejections.
    for bad in ["", ".", "..", "a/b", "foo\0bar"] {
        assert_eq!(
            validate_name(bad),
            Err(XfsError::InvalidName),
            "name={bad:?}"
        );
    }
    let too_long = "x".repeat(XFS_MAX_NAME_LEN + 1);
    assert_eq!(validate_name(&too_long), Err(XfsError::InvalidName));
    let max_ok = "y".repeat(XFS_MAX_NAME_LEN);
    assert_eq!(validate_name(&max_ok), Ok(()));

    // Log record truncation, magic mismatch, payload overflow, CRC tamper, LSN monotonicity.
    let mut buf = [0u8; XLOG_REC_HEADER_SIZE];
    assert_eq!(
        LogRecord::decode(&buf[..XLOG_REC_HEADER_SIZE - 1]),
        Err(XfsError::InvalidLogRecord)
    );
    assert_eq!(LogRecord::decode(&buf), Err(XfsError::InvalidLogRecord));
    buf[0..4].copy_from_slice(&XLOG_HEADER_MAGIC_NUM.to_be_bytes());
    buf[16..20].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(LogRecord::decode(&buf), Err(XfsError::InvalidLogRecord));

    let r1 = LogRecord {
        lsn: 5,
        cycle: 1,
        target_ino: 128,
        payload: vec![0xAA, 0xBB],
    };
    let mut encoded = r1.encode();
    assert_eq!(LogRecord::decode(&encoded).unwrap(), r1);
    assert_eq!(
        LogRecord::decode(&encoded[..encoded.len() - 1]),
        Err(XfsError::InvalidLogRecord)
    );
    encoded[XLOG_REC_HEADER_SIZE + 1] ^= 0x01;
    assert_eq!(LogRecord::decode(&encoded), Err(XfsError::BadCrc));

    let dup = LogRecord {
        lsn: 5,
        ..r1.clone()
    };
    let rev = LogRecord {
        lsn: 4,
        ..r1.clone()
    };
    assert_eq!(
        records_to_replay(&[r1.clone(), dup], 0),
        Err(XfsError::InvalidLogRecord)
    );
    assert_eq!(
        records_to_replay(&[r1, rev], 0),
        Err(XfsError::InvalidLogRecord)
    );
}
