// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 51 Track 51B (DAB-3714, DAB-3707).
//! Exercise the native writer against on-disk bytes, including valid-CRC corruption
//! and audit regressions (overlap bomb, namespace exclusivity, NUL, duplicates, caps).

use super::*;
use crate::block_dev::MemBlockDevice;
use XfsError::{InvalidGeometry, InvalidName, NoSpace, Overflow, UnsupportedVersion};

struct Image {
    fs: DiskXfs<MemBlockDevice>,
    di: RawDinode,
}

impl Image {
    fn new() -> Self {
        let dev = MemBlockDevice::new(128 * BS);
        let fs = DiskXfs::format(dev, 4096, 512, 1, 128, 32).unwrap();
        let di = fs.read_inode(fs.sb.rootino).unwrap();
        Self { fs, di }
    }

    fn store(&mut self, attrs: &Attrs) {
        self.fs.store_attrs(&mut self.di, attrs).unwrap();
        self.fs.write_inode(&self.di).unwrap();
        self.di = self.fs.read_inode(self.di.ino).unwrap();
        assert_eq!(&self.fs.read_attrs(&self.di).unwrap(), attrs);
    }

    fn offset(&self, n: u64) -> u64 {
        // This fixture has a single allocation group.
        let ext = self.di.attr_mapping().unwrap().unwrap();
        (ext.start_block + n) * 4096
    }

    fn block(&self, n: u64) -> Vec<u8> {
        let mut b = alloc::vec![0; BS];
        self.fs.dev.read_bytes(self.offset(n), &mut b).unwrap();
        assert!(xfs_check_crc(&b, 12));
        b
    }

    fn rewrite(&mut self, n: u64, mut b: Vec<u8>) {
        assert!(xfs_write_crc(&mut b, 12));
        self.fs.dev.write_bytes(self.offset(n), &b).unwrap();
    }

    fn reject(&mut self, n: u64, error: XfsError, edit: impl FnOnce(&mut [u8])) {
        let original = self.block(n);
        let mut b = original.clone();
        edit(&mut b);
        self.rewrite(n, b);
        assert_eq!(self.fs.read_attrs(&self.di).unwrap_err(), error);
        self.rewrite(n, original);
    }

    fn reject_header_corruption(&mut self, n: u64, offsets: &[usize]) {
        for &at in offsets {
            self.reject(n, InvalidGeometry, |b| b[at] ^= 1);
        }
        let off = self.offset(n);
        let mut stale = self.block(n);
        stale[12] ^= 1;
        self.fs.dev.write_bytes(off, &stale).unwrap();
        assert_eq!(self.fs.read_attrs(&self.di).unwrap_err(), InvalidGeometry);
        self.rewrite(n, stale);
    }
}

fn one(len: usize) -> Attrs {
    Attrs::from([("user.a".into(), alloc::vec![0x5a; len])])
}

#[test]
fn extent_mapping_requires_a_single_written_record_at_logical_zero() {
    let mut di = Image::new().di;
    assert_eq!(di.attr_blocks(), Ok(0));
    di.anextents = 1;
    di.aformat = 2;
    let valid = Extent {
        state: ExtentState::Normal,
        start_off: 0,
        start_block: 50,
        block_count: 7,
    };
    for e in [
        Extent {
            state: ExtentState::Unwritten,
            ..valid
        },
        Extent {
            start_off: 1,
            ..valid
        },
    ] {
        di.afork = e.encode().unwrap().into();
        assert_eq!(di.attr_mapping(), Err(UnsupportedVersion));
    }
    di.afork = valid.encode().unwrap().into();
    assert_eq!(di.attr_mapping(), Ok(Some(valid)));
    assert_eq!(di.attr_blocks(), Ok(7));
    for (count, format, bytes) in [(2, 2, 16), (1, 3, 16), (1, 2, 15)] {
        di.anextents = count;
        di.aformat = format;
        di.afork.truncate(bytes);
        assert_eq!(di.attr_mapping(), Err(UnsupportedVersion));
    }
}

#[test]
fn shortform_uses_the_remaining_literal_area_and_reclaims_extents() {
    let mut image = Image::new();
    let free = image.fs.statfs().fdblocks;
    let blocks = image.di.nblocks;
    // 320 bytes of data leave exactly 16 for a shortform header, one entry and eight bytes.
    image.di.forkoff = 40;
    image.store(&one(8));
    assert_eq!(image.di.aformat, 1);
    assert_eq!(image.di.attr_blocks(), Ok(0));
    image.store(&one(9));
    assert_eq!(image.di.nblocks, blocks + 1);
    assert_eq!(image.di.attr_blocks(), Ok(1));
    image.store(&one(8));
    assert_eq!(image.fs.statfs().fdblocks, free);
    assert_eq!(image.di.nblocks, blocks);
    image.store(&Attrs::new());
    assert_eq!(image.di.forkoff, 0);
    image.di.forkoff = 41;
    assert_eq!(image.fs.store_attrs(&mut image.di, &one(8)), Err(NoSpace));
}

#[test]
fn btree_retains_its_fork_boundary_when_the_last_attribute_is_removed() {
    let mut image = Image::new();
    image.di.format = 3;
    assert_eq!(image.fs.store_attrs(&mut image.di, &one(8)), Err(NoSpace));
    image.di.forkoff = 8;
    image.fs.store_attrs(&mut image.di, &Attrs::new()).unwrap();
    assert_eq!((image.di.forkoff, image.di.aformat), (8, 2));
    assert!(image.di.afork.is_empty());
    assert_eq!(image.fs.read_attrs(&image.di), Ok(Attrs::new()));
}

#[test]
fn no_fork_ignores_stale_shortform_bytes() {
    let mut image = Image::new();
    image.di.aformat = 1;
    image.di.afork = alloc::vec![0, 8, 1, 0, 1, 0, 0, b'a'];
    image.di.forkoff = 0;
    assert_eq!(image.fs.read_attrs(&image.di), Ok(Attrs::new()));
    image.di.forkoff = 1;
    assert_eq!(image.fs.read_attrs(&image.di), Ok(one(0)));
}

#[test]
fn equal_hashes_in_different_namespaces_fill_one_leaf_exactly() {
    let mut image = Image::new();
    let mut attrs = one(1996);
    attrs.insert("security.a".into(), alloc::vec![9; 1996]);
    image.store(&attrs);
    assert_eq!(image.di.attr_blocks(), Ok(1));
    let leaf = image.block(0);
    // Two 2000-byte payloads start immediately after the two 8-byte index slots.
    assert_eq!(read_be_u16(&leaf, 8), 0x3bee);
    assert_eq!(read_be_u16(&leaf, 58), 4000);
    assert_eq!(read_be_u16(&leaf, 60), 96);
    assert_eq!(read_be_u16(&leaf, 64), 96);
    assert_eq!(read_be_u16(&leaf, 66), 0);
    image.reject(0, InvalidName, |b| b[94] = b[86]);
    image.reject(0, UnsupportedVersion, |b| {
        b[92..94].copy_from_slice(&95u16.to_be_bytes())
    });
}

#[test]
fn leaf_rejects_overlapping_local_payload_ranges() {
    let mut image = Image::new();
    // Force extent/leaf storage instead of shortform inline attrs.
    image.di.forkoff = 40;
    let mut attrs = one(100);
    attrs.insert("security.a".into(), alloc::vec![9; 100]);
    image.store(&attrs);
    assert_eq!(image.di.aformat, 2);
    let orig = image.block(0);
    let at0 = read_be_u16(&orig, 84);
    let at1 = read_be_u16(&orig, 92);
    let (low, high, high_slot) = if at0 < at1 {
        (at0, at1, 84)
    } else {
        (at1, at0, 92)
    };
    let low_slot = if high_slot == 84 { 92 } else { 84 };
    // Identical payload offset (classic amplification bomb).
    image.reject(0, InvalidGeometry, |b| {
        b[high_slot..high_slot + 2].copy_from_slice(&low.to_be_bytes());
    });
    // Partial overlap: move `high` down to `low + 4`, inside `low`'s 104-byte entry.
    let mut partial = orig.clone();
    let ov = low + 4;
    partial[high_slot..high_slot + 2].copy_from_slice(&ov.to_be_bytes());
    partial[ov as usize..ov as usize + 104]
        .copy_from_slice(&orig[high as usize..high as usize + 104]);
    // Ensure `low`'s offset remains distinct from `ov` and its header stays intact.
    assert_ne!(read_be_u16(&partial, low_slot), ov);
    image.rewrite(0, partial);
    assert_eq!(image.fs.read_attrs(&image.di), Err(InvalidGeometry));
    image.rewrite(0, orig);
}

#[test]
fn namespace_exclusivity_nul_and_budget_caps_enforced() {
    assert_eq!(validate_attr_flags(0), Ok(false));
    assert_eq!(validate_attr_flags(ATTR_LOCAL | XFS_ATTR_ROOT), Ok(true));
    assert_eq!(validate_attr_flags(ATTR_LOCAL | XFS_ATTR_SECURE), Ok(true));
    assert_eq!(
        validate_attr_flags(XFS_ATTR_ROOT | XFS_ATTR_SECURE),
        Err(InvalidName)
    );
    assert_eq!(
        validate_attr_flags(ATTR_LOCAL | XFS_ATTR_ROOT | XFS_ATTR_SECURE),
        Err(InvalidName)
    );
    assert_eq!(validate_attr_flags(0x08), Err(UnsupportedVersion));

    let bad_name = b"a\0b";
    assert_eq!(
        decode_key(ATTR_LOCAL, xfs_da_hashname(bad_name), bad_name),
        Err(InvalidName)
    );
    assert_eq!(
        decode_key(ATTR_LOCAL | ATTR_NS_MASK, xfs_da_hashname(b"a"), b"a"),
        Err(InvalidName)
    );

    let mut image = Image::new();
    image.store(&one(3067));
    assert_eq!(image.di.aformat, 2);
    image.reject(0, InvalidName, |b| b[86] |= ATTR_NS_MASK);

    let mut budget = AttrBudget::new();
    assert_eq!(
        budget.charge(MAX_ATTR_ENTRIES, MAX_TOTAL_ATTR_BYTES),
        Ok(())
    );
    assert_eq!(budget.charge(1, 0), Err(NoSpace));
    assert_eq!(budget.charge(0, 1), Err(NoSpace));
    assert_eq!(budget.charge(usize::MAX, 0), Err(Overflow));
    assert_eq!(budget.charge(0, usize::MAX), Err(Overflow));

    let mut mask = LeafByteMask::new();
    assert_eq!(mask.claim(0, 64), Ok(()));
    assert_eq!(mask.claim(63, 2), Err(InvalidGeometry));
    assert_eq!(mask.claim(64, 64), Ok(()));
    assert_eq!(mask.claim(BS - 1, 2), Err(InvalidGeometry));
    assert_eq!(mask.claim(BS + 1, 0), Err(InvalidGeometry));
}

#[test]
fn leaf_checks_header_index_and_payload_before_decoding() {
    let mut image = Image::new();
    image.store(&one(3067));
    let leaf = image.block(0);
    assert_eq!(image.di.attr_blocks(), Ok(1));
    assert_eq!(leaf[86], 1);
    assert_eq!(read_be_u16(&leaf, 66), 936);
    image.reject_header_corruption(0, &[0, 4, 16, 32, 48]);
    image.reject(0, UnsupportedVersion, |b| b[8] ^= 1);
    image.reject(0, UnsupportedVersion, |b| b[86] |= 8);
    image.reject(0, InvalidGeometry, |b| {
        b[56..58].copy_from_slice(&503u16.to_be_bytes())
    });
    image.reject(0, InvalidGeometry, |b| b[84..86].fill(255));
    image.reject(0, InvalidName, |b| b[83] ^= 1);
    image.reject(0, InvalidName, |b| {
        b[84..86].copy_from_slice(&4093u16.to_be_bytes());
        b[4095] = 1;
    });
    // Name is empty, with the correct hash for an empty name.
    image.reject(0, InvalidName, |b| {
        b[80..84].fill(0);
        b[1026] = 0;
    });
    image.reject(0, InvalidName, |b| {
        b[83] = 255;
        b[1027] = 255;
    });
    image.reject(0, InvalidGeometry, |b| b[1024..1026].fill(255));
}

#[test]
fn index_links_and_hash_boundaries_must_match_each_child() {
    let mut image = Image::new();
    let mut attrs = one(2000);
    attrs.insert("trusted.b".into(), alloc::vec![1; 2000]);
    image.store(&attrs);
    assert_eq!(image.di.attr_blocks(), Ok(3));
    image.reject_header_corruption(1, &[0, 4, 8, 32]);
    image.reject_header_corruption(2, &[0, 4, 48]);
    image.reject(0, InvalidGeometry, |b| b[67] ^= 1);
    image.reject(0, UnsupportedVersion, |b| b[59] = 2);
    for count in [0u16, 505] {
        image.reject(0, InvalidGeometry, |b| {
            b[56..58].copy_from_slice(&count.to_be_bytes())
        });
    }
    image.reject(0, InvalidGeometry, |b| b[71] = 0);
    image.reject(0, InvalidGeometry, |b| b[79] = 1);
    // A lower hash in a later leaf violates global ordering.
    image.reject(2, InvalidGeometry, |b| b[83] = 0);
    // Unused slots need not be zero and must never be treated as links.
    let mut node = image.block(0);
    node[84..88].fill(255);
    image.rewrite(0, node);
    assert_eq!(image.fs.read_attrs(&image.di), Ok(attrs));
}

#[test]
fn remote_threshold_identity_and_chunk_boundaries() {
    let mut image = Image::new();
    image.store(&one(3068));
    assert_eq!(image.di.attr_blocks(), Ok(2));
    let leaf = image.block(0);
    assert_eq!(leaf[86], 0);
    let at = usize::from(read_be_u16(&leaf, 84));
    assert_eq!(read_be_u32(&leaf, at), 1);
    let mut remote = image.block(1);
    assert_eq!(&remote[..4], b"XARM");
    assert_eq!(&remote[48..56], &[255; 8]);
    assert!(remote[3124..].iter().all(|&x| x == 0));
    image.reject_header_corruption(1, &[0, 4, 8, 16, 32, 40]);
    image.reject(0, InvalidGeometry, |b| b[at..at + 4].fill(0));
    for len in [0u32, 65537] {
        image.reject(0, InvalidGeometry, |b| {
            b[at + 4..at + 8].copy_from_slice(&len.to_be_bytes())
        });
    }
    // A non-canonical one-byte remote value is still a valid read.
    let mut short = leaf;
    short[at + 4..at + 8].copy_from_slice(&1u32.to_be_bytes());
    remote[8..12].copy_from_slice(&1u32.to_be_bytes());
    image.rewrite(0, short);
    image.rewrite(1, remote);
    assert_eq!(image.fs.read_attrs(&image.di), Ok(one(1)));
    image.store(&one(65536));
    assert_eq!(image.di.attr_blocks(), Ok(18));
    image.reject_header_corruption(17, &[4, 8]);
    assert_eq!(
        image.fs.store_attrs(&mut image.di, &one(65537)),
        Err(NoSpace)
    );
}

#[test]
fn extent_limits_are_checked_before_following_a_remote_pointer() {
    let mut image = Image::new();
    image.store(&one(4041));
    let mut ext = image.di.attr_mapping().unwrap().unwrap();
    // The last remote block remains readable on disk, but is outside the shortened fork.
    for (count, error) in [(2, InvalidGeometry), (4, UnsupportedVersion)] {
        ext.block_count = count;
        image.di.afork = ext.encode().unwrap().into();
        assert_eq!(image.fs.read_attrs(&image.di).unwrap_err(), error);
    }

    // A bad UUID is observable at the limit. Unsupported formats and larger
    // forks must be rejected before the first block is inspected.
    for (size, count, error) in [
        (4096, 4096, InvalidGeometry),
        (4096, 4097, UnsupportedVersion),
        (2048, 3, UnsupportedVersion),
    ] {
        image.fs.sb.blocksize = size;
        ext.block_count = count;
        image.di.afork = ext.encode().unwrap().into();
        image.reject(0, error, |b| b[32] ^= 1);
    }
}

#[test]
fn packing_never_overlaps_the_index_or_overflows_one_node() {
    let value = alloc::vec![9; 2000];
    let entry = (97, 0, &b"a"[..], &value);
    assert_eq!(pack_leaf(&[entry; 2], 1, &mut Vec::new()), Err(NoSpace));
    assert_eq!(split_leaves(&[entry; 504]).unwrap().len(), 504);
    assert_eq!(split_leaves(&[entry; 505]), Err(NoSpace));
}

#[test]
fn full_attribute_extent_counts_node_leaves_and_remote_blocks() {
    // At 24 bytes per entry, 241 two-byte names span two leaves and one node.
    // 240 values use 17 remote blocks each. The last can use exactly 13 more.
    let full = alloc::vec![0; 65536];
    let last = alloc::vec![1; 13 * 4040];
    let names: Vec<_> = (0..241).map(|i| alloc::format!("{i:02x}")).collect();
    let mut entries: Vec<_> = names
        .iter()
        .map(|name| {
            let bytes = name.as_bytes();
            (xfs_da_hashname(bytes), 0, bytes, &full)
        })
        .collect();
    entries[240].3 = &last;
    let packed = PackedAttrs::pack(&entries).unwrap();
    assert_eq!(packed.block_count(), Ok(4096));
    entries[240].3 = &full;
    assert_eq!(
        PackedAttrs::pack(&entries).unwrap().block_count(),
        Err(NoSpace)
    );
}

#[test]
fn remote_values_have_disjoint_chunks_and_restart_at_offset_zero() {
    let mut image = Image::new();
    let mut attrs = Attrs::new();
    for (name, seed) in [("trusted.b", 31), ("user.a", 7)] {
        let bytes = (0..4041).map(|i| (i * seed) as u8).collect();
        attrs.insert(name.into(), bytes);
    }
    image.store(&attrs);
    let leaf = image.block(0);
    let first = usize::from(read_be_u16(&leaf, 84));
    let second = usize::from(read_be_u16(&leaf, 92));
    assert_eq!(read_be_u32(&leaf, first), 1);
    assert_eq!(read_be_u32(&leaf, second), 3);
    for (block, offset, length) in [(1, 0, 4040), (2, 4040, 1), (3, 0, 4040), (4, 4040, 1)] {
        let chunk = image.block(block);
        assert_eq!(read_be_u32(&chunk, 4), offset);
        assert_eq!(read_be_u32(&chunk, 8), length);
    }
    // Both headers in the first chain match the expected chunk sizes even
    // when the second value is redirected there. Reuse itself is invalid.
    image.reject(0, InvalidGeometry, |b| {
        b[second..second + 4].copy_from_slice(&1u32.to_be_bytes());
    });
}

#[test]
fn remote_name_size_and_hash_order_are_independent_of_namespace() {
    // Hash order is a, z, aa. Both namespace order and lexical order differ.
    let attrs = Attrs::from([
        ("trusted.z".into(), alloc::vec![0; 4096]),
        ("user.a".into(), alloc::vec![1; 4096]),
        ("user.aa".into(), alloc::vec![2; 4096]),
    ]);
    let entries = sorted_entries(&attrs).unwrap();
    assert_eq!(entries[0].2, b"a");
    assert_eq!(entries[1].2, b"z");
    assert_eq!(entries[2].2, b"aa");
    assert_eq!(entry_len(b"abcd", &entries[0].3[..]), Ok((false, 15)));
    let mut image = Image::new();
    image.store(&attrs);
    let leaf = image.block(0);
    assert_eq!(read_be_u32(&leaf, 80), xfs_da_hashname(b"a"));
    assert_eq!(read_be_u32(&leaf, 88), xfs_da_hashname(b"z"));
    assert_eq!(read_be_u32(&leaf, 96), xfs_da_hashname(b"aa"));
}
