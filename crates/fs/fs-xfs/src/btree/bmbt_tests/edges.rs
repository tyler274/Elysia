use super::*;

#[test]
fn full_slot_array_and_invalid_frontiers() {
    let mut pending = Vec::new();
    let mut slots = [0; 32];
    slots[15] = 4;
    let level = 1;
    let remaining = 1;
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 0, level, None, remaining),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 3, level, None, 4),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 2, level, None, remaining),
        Err(XfsError::InvalidGeometry)
    );
    push_bmbt_children(&mut pending, &slots, 1, level, None, remaining).unwrap();
    assert_eq!(pending.pop().unwrap().key, 0);
    push_bmbt_children(&mut pending, &slots, 2, level, Some(0), 2).unwrap();
    assert_eq!(pending.len(), 2);
    pending.clear();
    slots[15] = 0;
    assert_eq!(
        push_bmbt_children(&mut pending, &slots, 2, level, None, 2),
        Err(XfsError::InvalidGeometry)
    );
}

#[test]
fn inclusive_device_and_logical_limits() {
    let mut dev = MemBlockDevice::new(44 * 1024);
    let last = (1u64 << 54) - 2;
    let mut root = inode_root::<36>(1, &[(0, 9), (last, 40)]);
    let expected = [extent(0, 22), extent(last, 50)];
    for (block, rec) in [(9, expected[0]), (32, expected[1])] {
        put(&mut dev, block, block_data(block, &[rec]));
    }
    assert_eq!(read(&dev, &root, 2).unwrap(), expected);

    let short = MemBlockDevice::from_vec(dev.as_slice()[..44 * 1024 - 1].to_vec());
    assert_eq!(read(&short, &root, 2), Err(XfsError::InvalidGeometry));
    let mut sb = Superblock::new(1024, 512, 2, 24).unwrap();
    sb.dblocks = 43;
    assert_eq!(
        read_bmbt(&dev, &sb, 5, &root, INO, &UUID, 2),
        Err(XfsError::InvalidGeometry)
    );
    sb.agcount = 1;
    let first = inode_root::<20>(1, &[(0, 9)]);
    assert_eq!(
        read_bmbt(&dev, &sb, 5, &first, INO, &UUID, 1).unwrap(),
        [expected[0]]
    );
    assert_eq!(
        read_bmbt(&dev, &sb, 5, &root, INO, &UUID, 2),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(read(&dev, &root[..4], 2), Err(XfsError::InvalidGeometry));

    for (start, block) in [(last + 1, 50), (last, 51)] {
        root[12..20].copy_from_slice(&start.to_be_bytes());
        put(&mut dev, 32, block_data(32, &[extent(start, block)]));
        assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
    }
}

#[test]
fn geometry_is_validated_before_traversal() {
    let (dev, root) = tree();
    let mut sb = Superblock::new(1024, 512, 2, 24).unwrap();
    let valid_root = |sb: &Superblock, agblklog| {
        BmbtReader {
            dev: &dev,
            sb,
            agblklog,
            ino: INO,
            uuid: &UUID,
        }
        .root_children(&root, 2)
        .is_ok()
    };
    assert!(valid_root(&sb, 5));
    assert!(!valid_root(&sb, 4));
    for size in [256, 768, 1536, 131_072] {
        sb.blocksize = size;
        assert!(!valid_root(&sb, 5));
    }
    sb.blocksize = XFS_MAX_BLOCKSIZE;
    assert!(valid_root(&sb, 5));
    sb.agblocks = 1;
    assert!(!valid_root(&sb, sb.agblocks.ilog2() as u8));
}

#[test]
fn record_budget_reserves_space_for_unvisited_and_processed_leaves() {
    let (dev, root) = tree();
    for block in [9, 32] {
        let mut image = dev.clone();
        let mut bad = block_data(block, &[]);
        bad[6..8].copy_from_slice(&60u16.to_be_bytes());
        put(&mut image, block, bad);
        assert_eq!(read(&image, &root, 60), Err(XfsError::InvalidGeometry));
        assert_eq!(read(&image, &root, 61), Err(XfsError::BufferTooShort));
    }
}

#[test]
fn empty_or_oversubscribed_leaves_fail_before_decode() {
    let (mut dev, root) = tree();
    let single = inode_root::<20>(1, &[(1, 9)]);
    let count = 1;
    let original = read(&dev, &single, count).unwrap();
    assert_eq!(original, [extent(1, 12)]);
    let mut leaf = block_data(9, &original);
    leaf[6..8].copy_from_slice(&0u16.to_be_bytes());
    put(&mut dev, 9, leaf);
    assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
    assert_eq!(read(&dev, &single, count), Err(XfsError::InvalidGeometry));
    let records = [extent(1, 12), extent(3, 14)];
    put(&mut dev, 9, block_data(9, &records));
    assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
    assert_eq!(read(&dev, &single, 2).unwrap(), records);
}

#[test]
fn minimum_group_geometry_and_two_internal_levels() {
    let mut dev = MemBlockDevice::new(8 * 1024);
    let mut sb = Superblock::new(1024, 512, 4, 16).unwrap();
    sb.agblocks = 2;
    sb.dblocks = 8;
    let root = inode_root::<36>(2, &[(0, 1), (2, 3)]);
    for (i, key, leaf) in [(1, 0, 5), (3, 2, 7)] {
        let mut node = block_data(i, &[]);
        branch(&mut node, 1, &[(key, leaf)]);
        put(&mut dev, i, node);
        let rec = Extent {
            block_count: 1,
            ..extent(key, 1)
        };
        put(&mut dev, leaf, block_data(leaf, &[rec]));
    }
    let (extents, blocks) = walk_bmbt(&dev, &sb, 1, &root, INO, &UUID, 2).unwrap();
    assert_eq!(blocks, [1, 3, 5, 7]);
    assert_eq!(extents.len(), 2);
}

#[test]
fn ag_count_bounds_apply_even_if_device_and_dblocks_are_larger() {
    let dev = MemBlockDevice::new(48 * 1024);
    let mut sb = Superblock::new(1024, 512, 2, 24).unwrap();
    sb.agcount = 1;
    let reader = BmbtReader {
        dev: &dev,
        sb: &sb,
        agblklog: 5,
        ino: INO,
        uuid: &UUID,
    };
    assert_eq!(reader.byte_offset(23, 1), Ok(23 * 1024));
    assert_eq!(reader.byte_offset(33, 1), Err(XfsError::InvalidGeometry));
    assert_eq!(reader.byte_offset(23, 0), Err(XfsError::InvalidGeometry));
}

#[test]
fn independent_extent_budget_and_zero_length_guard() {
    let (dev, root) = tree();
    let over = (MAX_BMBT_EXTENTS as u32) + 1;
    assert_eq!(read(&dev, &root, over), Err(XfsError::NoSpace));
    assert_eq!(
        check_bmbt_count(1, usize::MAX, 10),
        Err(XfsError::InvalidGeometry)
    );
}
