// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 52 Track 52A (DAB-3716, DAB-3707).
//! Boundary cases for XFS btree records and sparse inode masks.

use fs_xfs::{
    XfsError,
    btree::*,
    crc32c::xfs_write_crc,
    extent::{Extent, ExtentState},
};

const UUID: [u8; 16] = [9; 16];

#[test]
fn last_free_slot_and_sparse_holes() {
    let mut i = InobtRec {
        startino: 64,
        holemask: 2,
        count: 60,
        freecount: 1,
        free_bitmap: 0xf0 | (1u64 << 63),
    };
    for id in 0..=192 {
        assert_eq!(
            i.is_allocated(id),
            (64..127).contains(&id) && !(68..72).contains(&id)
        );
    }
    assert_eq!(i.alloc_one(), Some(127));
    assert!(i.is_allocated(127));
    assert_eq!(i.alloc_one(), None);
    for id in [63, 68, 71, 128] {
        assert_eq!(i.free_one(id), Err(XfsError::InvalidGeometry));
    }
    i.free_one(127).unwrap();
    assert_eq!(i.free_one(127), Err(XfsError::ExtentOverlap));
    i.free_bitmap = 0;
    assert_eq!(i.alloc_one(), None);
}

#[test]
fn exact_leaf_lengths_and_addresses() {
    let mut free = [
        AllocRec {
            startblock: 5,
            blockcount: 2,
        },
        AllocRec {
            startblock: 7,
            blockcount: 1,
        },
    ];
    assert!(alloc_recs_valid_bnobt(&free));
    let magic = XFS_ABTB_CRC_MAGIC;
    assert_eq!(
        encode_alloc_btree_leaf(71, magic, 80, 2, UUID, 4, &free),
        Err(XfsError::NoSpace)
    );
    let mut buf = encode_alloc_btree_leaf(72, magic, 80, 2, UUID, 4, &free).unwrap();
    assert_eq!(
        decode_alloc_btree_leaf(&buf, magic, 4, &UUID).unwrap(),
        free
    );
    free[1].startblock = 6;
    assert!(!alloc_recs_valid_bnobt(&free));
    free[0].blockcount = 0;
    assert!(!alloc_recs_valid_bnobt(&free));
    buf[6..8].copy_from_slice(&3u16.to_be_bytes());
    xfs_write_crc(&mut buf, 52);
    assert_eq!(
        decode_alloc_btree_leaf(&buf, magic, 4, &UUID),
        Err(XfsError::BufferTooShort)
    );
    let empty = encode_alloc_btree_leaf(56, magic, 80, 2, UUID, 4, &[]).unwrap();
    assert_eq!(
        decode_alloc_btree_leaf(&empty, magic, 4, &UUID),
        Ok(Vec::new())
    );
    let chunk = InobtRec {
        startino: 128,
        holemask: 0x00ff,
        count: 32,
        freecount: 1,
        free_bitmap: 0x1_ffff_ffff,
    };
    let ino = encode_inobt_leaf(72, XFS_IBT_CRC_MAGIC, 5, 1, UUID, 3, &[chunk]).unwrap();
    assert_eq!(
        decode_inobt_leaf(&ino, XFS_IBT_CRC_MAGIC, 3, &UUID).unwrap(),
        [chunk]
    );
    assert_eq!(
        encode_inobt_leaf(71, XFS_IBT_CRC_MAGIC, 5, 1, UUID, 3, &[chunk]),
        Err(XfsError::NoSpace)
    );
    let ext = Extent {
        start_off: 1,
        start_block: 20,
        block_count: 2,
        state: ExtentState::Unwritten,
    };
    let long = encode_bmbt_leaf(88, 256, 7, UUID, 132, &[ext]).unwrap();
    assert_eq!(decode_bmbt_leaf(&long, 132, &UUID).unwrap(), [ext]);
    assert!(decode_bmbt_leaf(&long, 133, &UUID).is_err());
    assert!(decode_bmbt_leaf(&long, 132, &[8; 16]).is_err());
    assert_eq!(
        encode_bmbt_leaf(87, 256, 7, UUID, 132, &[ext]),
        Err(XfsError::NoSpace)
    );
}

#[test]
fn internal_nodes_use_full_key_area_and_checked_height() {
    for (magic, key) in [(XFS_ABTB_CRC_MAGIC, 8usize), (XFS_IBT_CRC_MAGIC, 4)] {
        let size = 56 + 3 * (key + 4);
        let mut b = encode_alloc_btree_leaf(size, magic, 8, 2, UUID, 0, &[]).unwrap();
        let decode = if key == 8 {
            decode_alloc_btree_ptrs
        } else {
            decode_inobt_ptrs
        };
        for (index, n) in [10u32, 20, 30].into_iter().enumerate() {
            let at = 56 + 3 * key + 4 * index;
            b[at..at + 4].copy_from_slice(&n.to_be_bytes());
        }
        for (height, count, ok) in [
            (1u16, 2u16, true),
            (8, 3, true),
            (0, 2, false),
            (9, 2, false),
            (1, 4, false),
            (1, 0, false),
        ] {
            b[4..6].copy_from_slice(&height.to_be_bytes());
            b[6..8].copy_from_slice(&count.to_be_bytes());
            xfs_write_crc(&mut b, 52);
            let result = decode(&b, magic, 0, &UUID, size);
            if ok {
                assert_eq!(
                    result,
                    Ok((height, vec![10, 20, 30][..count as usize].to_vec()))
                );
            } else {
                assert_eq!(result, Err(XfsError::InvalidGeometry));
            }
            assert!(decode(&b, magic, 0, &UUID, size + 1).is_err());
        }
    }
}

#[test]
fn distinct_inode_records_and_empty_extent_list() {
    let mut i = InobtRec {
        startino: 64,
        holemask: 0x00ff,
        count: 32,
        freecount: 0,
        free_bitmap: 0xffff_ffff,
    };
    assert_eq!(i.alloc_one(), None);
    assert!(!i.is_allocated(77));
    assert!(i.is_allocated(96));
    let j = InobtRec {
        startino: 128,
        holemask: 0,
        count: 64,
        freecount: 64,
        free_bitmap: u64::MAX,
    };
    let raw = encode_inobt_leaf(88, XFS_IBT_CRC_MAGIC, 8, 2, UUID, 3, &[i, j]).unwrap();
    assert_eq!(
        decode_inobt_leaf(&raw, XFS_IBT_CRC_MAGIC, 3, &UUID).unwrap(),
        [i, j]
    );
    let raw = encode_bmbt_leaf(72, 512, 1, UUID, 67, &[]).unwrap();
    assert_eq!(decode_bmbt_leaf(&raw, 67, &UUID), Ok(Vec::new()));
}

#[test]
fn malformed_free_mask_does_not_allocate_a_hidden_slot() {
    let mut rec = InobtRec {
        startino: 0,
        holemask: 1,
        count: 60,
        freecount: 0,
        free_bitmap: 16,
    };
    assert_eq!(rec.alloc_one(), None);
    assert!(!rec.is_allocated(0));
    rec.freecount = 1;
    rec.free_bitmap = 1;
    assert_eq!(rec.alloc_one(), None);
    rec.holemask = 0;
    assert_eq!(rec.alloc_one(), Some(0));
}

#[test]
fn maximum_record_count_fits_exactly() {
    let count = usize::from(u16::MAX);
    let free = vec![
        AllocRec {
            startblock: 1,
            blockcount: 1,
        };
        count
    ];
    let bytes = 56 + 8 * count;
    let raw = encode_alloc_btree_leaf(bytes, XFS_ABTB_CRC_MAGIC, 8, 2, UUID, 0, &free).unwrap();
    assert_eq!(&raw[6..8], &[255, 255]);
    let runs = vec![
        Extent {
            state: ExtentState::Normal,
            start_block: 1,
            start_off: 0,
            block_count: 1,
        };
        count
    ];
    let raw = encode_bmbt_leaf(72 + count * 16, 8, 2, UUID, 0, &runs).unwrap();
    assert_eq!(&raw[6..8], &[255, 255]);
}

#[test]
fn unused_slots_are_zero_filled_and_covered_by_the_checksum() {
    let magic = XFS_ABTC_CRC_MAGIC;
    let rec = AllocRec {
        startblock: 23,
        blockcount: 9,
    };
    let mut short = encode_alloc_btree_leaf(96, magic, 12, 3, UUID, 4, &[rec]).unwrap();
    assert_eq!(&short[56..64], &[0, 0, 0, 23, 0, 0, 0, 9]);
    assert_eq!(&short[64..], &[0; 32]);
    short[95] = 1;
    assert_eq!(
        decode_alloc_btree_leaf(&short, magic, 4, &UUID),
        Err(XfsError::BadCrc)
    );

    let mut long = encode_bmbt_leaf(96, 12, 3, UUID, 45, &[]).unwrap();
    assert_eq!(&long[68..], &[0; 28]);
    long[95] = 1;
    assert_eq!(decode_bmbt_leaf(&long, 45, &UUID), Err(XfsError::BadCrc));
}

#[test]
fn oversized_record_counts_are_rejected_even_when_space_is_available() {
    let count = usize::from(u16::MAX) + 1;
    let records = vec![
        AllocRec {
            startblock: 3,
            blockcount: 2,
        };
        count
    ];
    assert_eq!(
        encode_alloc_btree_leaf(56 + 8 * count, XFS_ABTB_CRC_MAGIC, 12, 3, UUID, 4, &records),
        Err(XfsError::NoSpace)
    );
    let extents = vec![
        Extent {
            state: ExtentState::Normal,
            start_block: 3,
            start_off: 4,
            block_count: 2,
        };
        count
    ];
    assert_eq!(
        encode_bmbt_leaf(72 + 16 * count, 12, 3, UUID, 45, &extents),
        Err(XfsError::NoSpace)
    );
}
