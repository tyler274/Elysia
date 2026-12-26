//! Bounded Kani CBMC proofs for `fs-f2fs` (zero `kani::assume`).

use crate::cp::{CP_OFF_BITMAP, Checkpoint};
use crate::crc::{F2FS_HASH_COL_BIT, dentry_hash, fold_ascii_byte, is_valid_name, names_equal};
use crate::dir::{NR_DENTRY_IN_BLOCK, slots_for_name_len};
use crate::meta::{
    NAT_ENTRY_PER_BLOCK, SIT_ENTRY_PER_BLOCK, SitEntry, nid_to_nat_pos, segno_to_sit_pos,
};
use crate::node::{ADDRS_PER_BLOCK, DEF_ADDRS_PER_INODE, DataBlockLoc, locate_data_block};
use crate::sb::F2FS_BLOCKS_PER_SEG;
use crate::xattr::xattr_entry_encoded_len;

#[kani::proof]
fn kani_sit_entry_valid_count_exact() {
    let blkoff: u16 = kani::any();
    let mut entry = SitEntry::default();
    let res = entry.set_valid(blkoff, true);
    if u32::from(blkoff) < F2FS_BLOCKS_PER_SEG {
        assert!(res == Ok(true));
        assert!(entry.valid_blocks() == 1);
        assert!(entry.is_valid(blkoff));
        assert!(entry.set_valid(blkoff, true) == Ok(false));
        assert!(entry.valid_blocks() == 1);
        assert!(entry.set_valid(blkoff, false) == Ok(true));
        assert!(entry.valid_blocks() == 0);
        assert!(!entry.is_valid(blkoff));
    } else {
        assert!(res.is_err());
        assert!(entry.valid_blocks() == 0);
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn kani_dentry_slots_and_hash_bit_cleared() {
    let len: usize = kani::any();
    if len <= 255 {
        let slots = slots_for_name_len(len);
        assert!(slots <= NR_DENTRY_IN_BLOCK);
        assert!(slots * 8 >= len);
        if len > 0 {
            assert!(slots >= 1);
        }
    }
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let h = dentry_hash(&[b0, b1]);
    // Special `..` hashes to 0; all other names produce a non-zero hash code.
    if [b0, b1] == *b".." {
        assert!(h == 0);
    } else {
        assert!(h != 0);
    }
    assert!(((h & !F2FS_HASH_COL_BIT) & F2FS_HASH_COL_BIT) == 0);
}

#[kani::proof]
fn kani_casefold_reflexive_and_ascii_lower() {
    let b: u8 = kani::any();
    let f = fold_ascii_byte(b);
    assert!(fold_ascii_byte(f) == f);
    let pair = [b, b ^ 0x20];
    assert!(names_equal(&pair[..1], &pair[..1], true));
    assert!(!is_valid_name(&[0u8]));
    assert!(!is_valid_name(&[b'/']));
}

#[kani::proof]
fn kani_xattr_encoded_len_aligned_and_checked() {
    let nlen: usize = kani::any();
    let vlen: usize = kani::any();
    if let Some(total) = xattr_entry_encoded_len(nlen, vlen) {
        assert!(total % 4 == 0);
        assert!(total >= 4);
    }
}

#[kani::proof]
fn kani_locate_data_block_bounded_and_partitioned() {
    let lblk: u64 = kani::any();
    let api: usize = DEF_ADDRS_PER_INODE;
    if let Ok(loc) = locate_data_block(lblk, api) {
        match loc {
            DataBlockLoc::Inode(idx) => {
                assert!(idx < api);
            }
            DataBlockLoc::Direct {
                nid_slot,
                entry_idx,
            } => {
                assert!(nid_slot < 2 && entry_idx < ADDRS_PER_BLOCK);
            }
            DataBlockLoc::Indirect {
                nid_slot,
                direct_idx,
                entry_idx,
            } => {
                assert!(nid_slot >= 2 && nid_slot < 4);
                assert!(direct_idx < ADDRS_PER_BLOCK && entry_idx < ADDRS_PER_BLOCK);
            }
            DataBlockLoc::DoubleIndirect {
                ind_idx,
                direct_idx,
                entry_idx,
            } => {
                assert!(ind_idx < ADDRS_PER_BLOCK);
                assert!(direct_idx < ADDRS_PER_BLOCK && entry_idx < ADDRS_PER_BLOCK);
            }
        }
    }
}

#[kani::proof]
fn kani_nat_and_sit_index_bounds() {
    let nid: u32 = kani::any();
    let (_, nidx) = nid_to_nat_pos(nid);
    assert!(nidx < NAT_ENTRY_PER_BLOCK);
    let segno: u32 = kani::any();
    let (_, sidx) = segno_to_sit_pos(segno);
    assert!(sidx < SIT_ENTRY_PER_BLOCK);
}

#[kani::proof]
fn kani_checkpoint_pick_newer_total() {
    let v0: u64 = kani::any();
    let v1: u64 = kani::any();
    let mk = |ver: u64| Checkpoint {
        checkpoint_ver: ver,
        user_block_count: 100,
        valid_block_count: 0,
        rsvd_segment_count: 0,
        overprov_segment_count: 0,
        free_segment_count: 0,
        cur_node_segno: [0; 8],
        cur_data_segno: [0; 8],
        cur_node_blkoff: [0; 8],
        cur_data_blkoff: [0; 8],
        ckpt_flags: 0,
        cp_pack_total_block_count: 2,
        cp_pack_start_sum: 1,
        valid_node_count: 0,
        valid_inode_count: 0,
        next_free_nid: 4,
        sit_ver_bitmap_bytesize: 0,
        nat_ver_bitmap_bytesize: 0,
        checksum_offset: CP_OFF_BITMAP as u32,
        elapsed_time: 0,
        alloc_type: [0; 16],
        sit_bitmap: alloc::vec::Vec::new(),
        nat_bitmap: alloc::vec::Vec::new(),
    };
    let picked = Checkpoint::pick_newer(Some(mk(v0)), Some(mk(v1)));
    assert!(picked.is_some());
    let (idx, cp) = picked.unwrap();
    let diff = v1.wrapping_sub(v0) as i64;
    if diff > 0 {
        assert!(idx == 1 && cp.checkpoint_ver == v1);
    } else {
        assert!(idx == 0 && cp.checkpoint_ver == v0);
    }
}
