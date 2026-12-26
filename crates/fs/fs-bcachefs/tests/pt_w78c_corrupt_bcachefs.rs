//! Non-destructive Purple-Team adversarial test suite for `fs-bcachefs`
//! (`Refs DAB-1395`, `Refs DAB-1213`).
//!
//! Exercises malformed superblocks, `bch_sb_layout`, TLV extension tables,
//! journal (`jset`) framing and replay ordering, btree (`bset`) nodes, `bkey`
//! bounds, bucket allocator invariants, and faulty block devices.

use fs_bcachefs::{
    BCH_BLKSIZE, BCH_BSET_MAGIC, BCH_JSET_MAGIC, BCH_ROOT_INO, BCH_SB_BACKUP_SECTOR,
    BCH_SB_FIXED_HEADER_SIZE, BCH_SB_LAYOUT_MAX_SLOTS, BCH_SB_LAYOUT_OFFSET, BCH_SB_MAGIC,
    BCH_SB_MAX_FIELDS, BCH_SB_SECTOR, BCH_SECTOR_SIZE, BKEY_HDR_SIZE, BSET_HDR_SIZE, Bcachefs,
    BchBkey, BchCsum, BchError, BchKeyType, BlockDev, Bpos, BtreeId, BtreeNode, BucketAllocator,
    BucketDataType, DEFAULT_BLOCKS_PER_BUCKET, JSET_HDR_SIZE, JsetEntry, JsetRecord,
    MAX_BKEY_PAYLOAD_BYTES, MAX_BTREE_LEVELS, MAX_JOURNAL_REPLAY_ENTRIES, MemBlockDev, SbLayout,
    Superblock, crc32c, filter_replay_entries, is_valid_name, validate_replay_seqs,
};

const TEST_BLOCKS: u64 = 4096;
const SB_PRIMARY_BLK: u64 = BCH_SB_SECTOR / (BCH_BLKSIZE as u64 / BCH_SECTOR_SIZE as u64);
const SB_BACKUP_BLK: u64 = BCH_SB_BACKUP_SECTOR / (BCH_BLKSIZE as u64 / BCH_SECTOR_SIZE as u64);

fn test_uuid() -> [u8; 16] {
    [
        0x10, 0x22, 0x34, 0x46, 0x58, 0x6A, 0x7C, 0x8E, 0x91, 0xA3, 0xB5, 0xC7, 0xD9, 0xEB, 0x0D,
        0x2F,
    ]
}

fn resign_sb(raw: &mut [u8], total: usize) {
    let csum = BchCsum::from_crc32c(&raw[16..total]);
    raw[0..16].copy_from_slice(&csum.encode());
}

fn resign_jset(raw: &mut [u8], total: usize) {
    let csum = BchCsum::from_crc32c(&raw[16..total]);
    raw[0..16].copy_from_slice(&csum.encode());
}

fn resign_bset(raw: &mut [u8], total: usize) {
    let csum = BchCsum::from_crc32c(&raw[16..total]);
    raw[0..16].copy_from_slice(&csum.encode());
}

/// Fault-injecting wrapper around `MemBlockDev` for non-destructive I/O tests.
struct FaultyBlockDev {
    inner: MemBlockDev,
    fail_reads: bool,
    fail_writes: bool,
    fail_flushes: bool,
    poison_blk: Option<(u64, u8)>,
}

impl FaultyBlockDev {
    fn new(inner: MemBlockDev) -> Self {
        Self {
            inner,
            fail_reads: false,
            fail_writes: false,
            fail_flushes: false,
            poison_blk: None,
        }
    }
}

impl BlockDev for FaultyBlockDev {
    fn block_count(&self) -> u64 {
        self.inner.block_count()
    }

    fn read_block(&self, blkaddr: u64, out: &mut [u8; BCH_BLKSIZE]) -> fs_bcachefs::Result<()> {
        if self.fail_reads {
            return Err(BchError::IoError);
        }
        if let Some((target, fill)) = self.poison_blk
            && blkaddr == target
        {
            out.fill(fill);
            return Ok(());
        }
        self.inner.read_block(blkaddr, out)
    }

    fn write_block(&mut self, blkaddr: u64, data: &[u8; BCH_BLKSIZE]) -> fs_bcachefs::Result<()> {
        if self.fail_writes {
            return Err(BchError::IoError);
        }
        self.inner.write_block(blkaddr, data)
    }

    fn flush(&mut self) -> fs_bcachefs::Result<()> {
        if self.fail_flushes {
            return Err(BchError::IoError);
        }
        self.inner.flush()
    }
}

#[test]
fn pt_bcachefs_superblock_poison_tlv_overflow_and_dual_fallback() {
    // Short and poisoned reads fail closed.
    assert_eq!(
        Superblock::decode(&[0u8; BCH_SB_FIXED_HEADER_SIZE - 1]).err(),
        Some(BchError::BufferTooShort)
    );
    assert_eq!(
        Superblock::decode(&[0x00u8; BCH_SB_FIXED_HEADER_SIZE]).err(),
        Some(BchError::PoisonedRead)
    );
    assert_eq!(
        Superblock::decode(&[0xFFu8; BCH_SB_FIXED_HEADER_SIZE]).err(),
        Some(BchError::PoisonedRead)
    );

    // Baseline valid superblock.
    let base_sb = Superblock::build_new(TEST_BLOCKS, "pt-bch", test_uuid()).expect("build_new");
    let valid_raw = base_sb.encode().expect("encode");
    assert_eq!(
        Superblock::decode(&valid_raw).expect("decode").label,
        "pt-bch"
    );

    // Bad magic.
    let mut bad_magic = valid_raw.clone();
    bad_magic[24] ^= 0x01;
    resign_sb(&mut bad_magic, BCH_SB_FIXED_HEADER_SIZE);
    assert_eq!(
        Superblock::decode(&bad_magic).err(),
        Some(BchError::InvalidMagic)
    );

    // CRC32C bit flip in header.
    let mut bad_crc = valid_raw.clone();
    bad_crc[112] ^= 0x80;
    assert_eq!(
        Superblock::decode(&bad_crc).err(),
        Some(BchError::ChecksumMismatch)
    );

    // Invalid checksum algorithm tag (>= 5).
    let mut bad_csum_type = valid_raw.clone();
    let f0 = (u64::from_le_bytes(bad_csum_type[144..152].try_into().unwrap()) & !(0x0Fu64 << 40))
        | (7u64 << 40);
    bad_csum_type[144..152].copy_from_slice(&f0.to_le_bytes());
    resign_sb(&mut bad_csum_type, BCH_SB_FIXED_HEADER_SIZE);
    assert_eq!(
        Superblock::decode(&bad_csum_type).err(),
        Some(BchError::InvalidSuperblock)
    );

    // u64s overflow / past buffer end.
    let mut bad_u64s = valid_raw.clone();
    bad_u64s[124..128].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Superblock::decode(&bad_u64s).err(),
        Some(BchError::InvalidSuperblock)
    );

    // Invalid block_size_sectors (not 8 == 4096 B).
    let mut bad_blk = valid_raw.clone();
    bad_blk[120..122].copy_from_slice(&4u16.to_le_bytes());
    resign_sb(&mut bad_blk, BCH_SB_FIXED_HEADER_SIZE);
    assert_eq!(
        Superblock::decode(&bad_blk).err(),
        Some(BchError::InvalidBlockSize)
    );

    // Invalid device geometry: nr_devices == 0 and dev_idx >= nr_devices.
    let mut bad_geo = valid_raw.clone();
    bad_geo[123] = 0;
    resign_sb(&mut bad_geo, BCH_SB_FIXED_HEADER_SIZE);
    assert_eq!(
        Superblock::decode(&bad_geo).err(),
        Some(BchError::InvalidGeometry)
    );

    let mut bad_dev_idx = valid_raw.clone();
    bad_dev_idx[122] = 1;
    bad_dev_idx[123] = 1;
    resign_sb(&mut bad_dev_idx, BCH_SB_FIXED_HEADER_SIZE);
    assert_eq!(
        Superblock::decode(&bad_dev_idx).err(),
        Some(BchError::InvalidGeometry)
    );

    // Invalid UTF-8 in label.
    let mut bad_utf8 = valid_raw.clone();
    bad_utf8[72] = 0xFF;
    bad_utf8[73] = 0xFE;
    resign_sb(&mut bad_utf8, BCH_SB_FIXED_HEADER_SIZE);
    assert_eq!(
        Superblock::decode(&bad_utf8).err(),
        Some(BchError::InvalidSuperblock)
    );

    // SbLayout validation: truncated, bad magic, 0 slots, > MAX slots.
    assert_eq!(
        SbLayout::decode(&[0u8; 10]).err(),
        Some(BchError::BufferTooShort)
    );
    let mut bad_layout = [0u8; 512];
    bad_layout[0..16].copy_from_slice(&BCH_SB_MAGIC);
    bad_layout[18] = 0;
    assert_eq!(
        SbLayout::decode(&bad_layout).err(),
        Some(BchError::InvalidGeometry)
    );
    bad_layout[18] = (BCH_SB_LAYOUT_MAX_SLOTS + 1) as u8;
    assert_eq!(
        SbLayout::decode(&bad_layout).err(),
        Some(BchError::InvalidGeometry)
    );

    // Corrupt embedded layout inside superblock.
    let mut bad_sb_layout = valid_raw.clone();
    bad_sb_layout[BCH_SB_LAYOUT_OFFSET + 18] = 0;
    resign_sb(&mut bad_sb_layout, BCH_SB_FIXED_HEADER_SIZE);
    assert_eq!(
        Superblock::decode(&bad_sb_layout).err(),
        Some(BchError::InvalidGeometry)
    );

    // TLV field with fu64s == 0.
    let mut tlv_zero = valid_raw.clone();
    tlv_zero[124..128].copy_from_slice(&1u32.to_le_bytes());
    tlv_zero[BCH_SB_FIXED_HEADER_SIZE..BCH_SB_FIXED_HEADER_SIZE + 4]
        .copy_from_slice(&0u32.to_le_bytes());
    resign_sb(&mut tlv_zero, BCH_SB_FIXED_HEADER_SIZE + 8);
    assert_eq!(
        Superblock::decode(&tlv_zero).err(),
        Some(BchError::InvalidField)
    );

    // TLV field extending past `total`.
    let mut tlv_oob = valid_raw.clone();
    tlv_oob[124..128].copy_from_slice(&1u32.to_le_bytes());
    tlv_oob[BCH_SB_FIXED_HEADER_SIZE..BCH_SB_FIXED_HEADER_SIZE + 4]
        .copy_from_slice(&2u32.to_le_bytes());
    resign_sb(&mut tlv_oob, BCH_SB_FIXED_HEADER_SIZE + 8);
    assert_eq!(
        Superblock::decode(&tlv_oob).err(),
        Some(BchError::InvalidField)
    );

    // Too many TLV fields (> BCH_SB_MAX_FIELDS).
    let field_count = BCH_SB_MAX_FIELDS + 1;
    let total = BCH_SB_FIXED_HEADER_SIZE + field_count * 8;
    let mut tlv_flood = vec![0u8; total];
    tlv_flood[..BCH_SB_FIXED_HEADER_SIZE].copy_from_slice(&valid_raw[..BCH_SB_FIXED_HEADER_SIZE]);
    tlv_flood[124..128].copy_from_slice(&(field_count as u32).to_le_bytes());
    for i in 0..field_count {
        let off = BCH_SB_FIXED_HEADER_SIZE + i * 8;
        tlv_flood[off..off + 4].copy_from_slice(&1u32.to_le_bytes());
        tlv_flood[off + 4..off + 8].copy_from_slice(&9u32.to_le_bytes());
    }
    resign_sb(&mut tlv_flood, total);
    assert_eq!(
        Superblock::decode(&tlv_flood).err(),
        Some(BchError::InvalidField)
    );

    // Dual-copy selection: higher-seq corrupt copy is ignored in favor of valid older copy.
    let mut older = base_sb.clone();
    older.seq = 10;
    let older_raw = older.encode().expect("encode older");
    let mut newer_bad = base_sb;
    newer_bad.seq = 99;
    let mut newer_bad_raw = newer_bad.encode().expect("encode newer");
    newer_bad_raw[20] ^= 0x55;
    let selected = Superblock::select_valid(&[&newer_bad_raw, &older_raw]).expect("select");
    assert_eq!(selected.seq, 10);

    // Checksum calculation sanity (matches RFC 3720).
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
}

#[test]
fn pt_bcachefs_journal_corruption_non_monotonic_and_replay_bounds() {
    // Short / poisoned headers fail closed.
    assert_eq!(
        JsetEntry::decode(&[0u8; JSET_HDR_SIZE - 1]).err(),
        Some(BchError::BufferTooShort)
    );
    assert_eq!(
        JsetEntry::decode(&[0x00u8; JSET_HDR_SIZE]).err(),
        Some(BchError::PoisonedRead)
    );
    assert_eq!(
        JsetEntry::decode(&[0xFFu8; JSET_HDR_SIZE]).err(),
        Some(BchError::PoisonedRead)
    );

    // Build a valid baseline journal entry.
    let key = BchBkey::new(
        Bpos {
            inode: BCH_ROOT_INO,
            offset: 1,
            snapshot: 0,
        },
        BchKeyType::InodeV3 as u8,
        0,
        5,
        vec![0xAB; 16],
    )
    .expect("bkey");
    let entry = JsetEntry {
        seq: 5,
        last_seq: 3,
        version: 1,
        flags: 0,
        records: vec![JsetRecord {
            btree_id: BtreeId::Inodes as u8,
            is_delete: false,
            key,
        }],
    };
    let valid = entry.encode().expect("encode jset");
    assert_eq!(JsetEntry::decode(&valid).expect("decode jset"), entry);

    // Wrong magic.
    let mut bad_magic = valid.clone();
    bad_magic[16..24].copy_from_slice(&(BCH_JSET_MAGIC ^ 1).to_le_bytes());
    assert_eq!(
        JsetEntry::decode(&bad_magic).err(),
        Some(BchError::InvalidJournal)
    );

    // Excessive rec_count (> MAX_JOURNAL_REPLAY_ENTRIES).
    let mut bad_cnt = valid.clone();
    let over = (MAX_JOURNAL_REPLAY_ENTRIES as u32) + 1;
    bad_cnt[52..56].copy_from_slice(&over.to_le_bytes());
    assert_eq!(
        JsetEntry::decode(&bad_cnt).err(),
        Some(BchError::InvalidJournal)
    );

    // body_len past buffer / overflow.
    let mut bad_len = valid.clone();
    bad_len[48..52].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        JsetEntry::decode(&bad_len).err(),
        Some(BchError::InvalidJournal)
    );

    // Checksum mismatch.
    let mut bad_crc = valid.clone();
    bad_crc[40] ^= 0x01;
    assert_eq!(
        JsetEntry::decode(&bad_crc).err(),
        Some(BchError::ChecksumMismatch)
    );

    // last_seq > seq (re-signed with valid CRC).
    let body_len = u32::from_le_bytes(valid[48..52].try_into().unwrap()) as usize;
    let total = JSET_HDR_SIZE + body_len;
    let mut bad_seq_order = valid.clone();
    bad_seq_order[32..40].copy_from_slice(&99u64.to_le_bytes());
    resign_jset(&mut bad_seq_order, total);
    assert_eq!(
        JsetEntry::decode(&bad_seq_order).err(),
        Some(BchError::InvalidJournal)
    );

    // Trailing unconsumed byte inside body_len (pos != total).
    let mut trailing = valid.clone();
    let new_body_len = body_len + 1;
    trailing[48..52].copy_from_slice(&(new_body_len as u32).to_le_bytes());
    resign_jset(&mut trailing, JSET_HDR_SIZE + new_body_len);
    assert_eq!(
        JsetEntry::decode(&trailing).err(),
        Some(BchError::InvalidJournal)
    );

    // Truncated record payload inside body_len.
    let mut trunc_rec = valid.clone();
    trunc_rec[52..56].copy_from_slice(&2u32.to_le_bytes());
    resign_jset(&mut trunc_rec, total);
    assert_eq!(
        JsetEntry::decode(&trunc_rec).err(),
        Some(BchError::InvalidJournal)
    );

    // Replay sequence validators reject duplicate, decreasing, and oversized chains.
    assert_eq!(validate_replay_seqs(10, &[8, 10, 11, 12]), Ok(2));
    assert_eq!(
        validate_replay_seqs(10, &[11, 11]),
        Err(BchError::InvalidJournal)
    );
    assert_eq!(
        validate_replay_seqs(10, &[12, 11]),
        Err(BchError::InvalidJournal)
    );
    let too_many_seqs: Vec<u64> = (0..=(MAX_JOURNAL_REPLAY_ENTRIES as u64)).collect();
    assert_eq!(
        validate_replay_seqs(0, &too_many_seqs),
        Err(BchError::NodeCycle)
    );

    let e1 = JsetEntry {
        seq: 11,
        last_seq: 10,
        version: 1,
        flags: 0,
        records: Vec::new(),
    };
    let e2 = JsetEntry {
        seq: 11,
        last_seq: 10,
        version: 1,
        flags: 0,
        records: Vec::new(),
    };
    assert_eq!(
        filter_replay_entries(10, &[e1.clone(), e2]).err(),
        Some(BchError::InvalidJournal)
    );
    let e_older = JsetEntry {
        seq: 9,
        last_seq: 8,
        version: 1,
        flags: 0,
        records: Vec::new(),
    };
    assert_eq!(
        filter_replay_entries(10, &[e1, e_older]).err(),
        Some(BchError::InvalidJournal)
    );
}

#[test]
fn pt_bcachefs_btree_node_and_bkey_bounds_fail_closed() {
    // Bpos / BchBkey truncation and oversized payload rejection.
    assert_eq!(
        Bpos::decode(&[0u8; 19]).err(),
        Some(BchError::BufferTooShort)
    );
    assert_eq!(
        BchBkey::decode(&[0u8; BKEY_HDR_SIZE - 1]).err(),
        Some(BchError::BufferTooShort)
    );
    assert_eq!(
        BchBkey::new(
            Bpos::MIN,
            BchKeyType::Extent as u8,
            0,
            1,
            vec![0u8; MAX_BKEY_PAYLOAD_BYTES + 1]
        )
        .err(),
        Some(BchError::InvalidKey)
    );
    let mut bad_kbuf = vec![0u8; BKEY_HDR_SIZE + 8];
    let over_payload = (MAX_BKEY_PAYLOAD_BYTES + 1) as u16;
    bad_kbuf[22..24].copy_from_slice(&over_payload.to_le_bytes());
    assert_eq!(BchBkey::decode(&bad_kbuf).err(), Some(BchError::InvalidKey));

    // Declared payload length past slice end.
    let mut short_kbuf = vec![0u8; BKEY_HDR_SIZE + 4];
    short_kbuf[22..24].copy_from_slice(&16u16.to_le_bytes());
    assert_eq!(
        BchBkey::decode(&short_kbuf).err(),
        Some(BchError::BufferTooShort)
    );

    // BtreeNode short / poisoned headers.
    assert_eq!(
        BtreeNode::decode(&[0u8; BSET_HDR_SIZE - 1]).err(),
        Some(BchError::BufferTooShort)
    );
    assert_eq!(
        BtreeNode::decode(&[0x00u8; BSET_HDR_SIZE]).err(),
        Some(BchError::PoisonedRead)
    );
    assert_eq!(
        BtreeNode::decode(&[0xFFu8; BSET_HDR_SIZE]).err(),
        Some(BchError::PoisonedRead)
    );

    // Build a valid bounded leaf node.
    let mut node = BtreeNode::new_leaf(BtreeId::Inodes as u8, 7);
    node.min_key = Bpos {
        inode: 10,
        offset: 0,
        snapshot: 0,
    };
    node.max_key = Bpos {
        inode: 20,
        offset: 0,
        snapshot: 0,
    };
    let k1 = BchBkey::new(
        Bpos {
            inode: 12,
            offset: 0,
            snapshot: 0,
        },
        BchKeyType::InodeV3 as u8,
        0,
        7,
        vec![1, 2, 3, 4],
    )
    .unwrap();
    let k2 = BchBkey::new(
        Bpos {
            inode: 15,
            offset: 0,
            snapshot: 0,
        },
        BchKeyType::InodeV3 as u8,
        0,
        7,
        vec![5, 6, 7, 8],
    )
    .unwrap();
    // Out-of-bounds upsert rejected.
    assert_eq!(
        node.upsert(
            BchBkey::new(
                Bpos {
                    inode: 25,
                    offset: 0,
                    snapshot: 0,
                },
                BchKeyType::InodeV3 as u8,
                0,
                7,
                vec![],
            )
            .unwrap()
        )
        .err(),
        Some(BchError::InvalidBtree)
    );
    node.upsert(k1.clone()).expect("upsert k1");
    node.upsert(k2.clone()).expect("upsert k2");
    let valid = node.encode().expect("encode btree");
    assert_eq!(BtreeNode::decode(&valid).expect("decode btree"), node);

    // Bad magic.
    let mut bad_magic = valid.clone();
    bad_magic[16..24].copy_from_slice(&(BCH_BSET_MAGIC ^ 0xFF).to_le_bytes());
    assert_eq!(
        BtreeNode::decode(&bad_magic).err(),
        Some(BchError::InvalidBtree)
    );

    // Level >= MAX_BTREE_LEVELS rejected on encode and decode (cycle guard).
    let mut too_deep = node.clone();
    too_deep.level = MAX_BTREE_LEVELS;
    assert_eq!(too_deep.encode().err(), Some(BchError::NodeCycle));

    let body_len = u32::from_le_bytes(valid[28..32].try_into().unwrap()) as usize;
    let total = BSET_HDR_SIZE + body_len;
    let mut bad_lvl = valid.clone();
    bad_lvl[25] = MAX_BTREE_LEVELS;
    assert_eq!(BtreeNode::decode(&bad_lvl).err(), Some(BchError::NodeCycle));

    // body_len past buffer.
    let mut bad_blen = valid.clone();
    bad_blen[28..32].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        BtreeNode::decode(&bad_blen).err(),
        Some(BchError::InvalidBtree)
    );

    // CRC32C mismatch.
    let mut bad_crc = valid.clone();
    bad_crc[32] ^= 0x01;
    assert_eq!(
        BtreeNode::decode(&bad_crc).err(),
        Some(BchError::ChecksumMismatch)
    );

    // min_key > max_key.
    let mut inverted = valid.clone();
    inverted[40..60].copy_from_slice(
        &Bpos {
            inode: 30,
            offset: 0,
            snapshot: 0,
        }
        .encode(),
    );
    resign_bset(&mut inverted, total);
    assert_eq!(
        BtreeNode::decode(&inverted).err(),
        Some(BchError::InvalidBtree)
    );

    // Unsorted / duplicate keys inside node body.
    let mut dup_node = valid.clone();
    let mut body = Vec::new();
    k2.encode_into(&mut body).unwrap();
    k1.encode_into(&mut body).unwrap();
    dup_node[BSET_HDR_SIZE..BSET_HDR_SIZE + body.len()].copy_from_slice(&body);
    dup_node[28..32].copy_from_slice(&(body.len() as u32).to_le_bytes());
    resign_bset(&mut dup_node, BSET_HDR_SIZE + body.len());
    assert_eq!(
        BtreeNode::decode(&dup_node).err(),
        Some(BchError::InvalidBtree)
    );

    // Key outside [min_key, max_key].
    let mut oob_key_node = valid.clone();
    let mut bad_key = k1;
    bad_key.p.inode = 9;
    let mut bad_body = Vec::new();
    bad_key.encode_into(&mut bad_body).unwrap();
    oob_key_node[BSET_HDR_SIZE..BSET_HDR_SIZE + bad_body.len()].copy_from_slice(&bad_body);
    oob_key_node[28..32].copy_from_slice(&(bad_body.len() as u32).to_le_bytes());
    resign_bset(&mut oob_key_node, BSET_HDR_SIZE + bad_body.len());
    assert_eq!(
        BtreeNode::decode(&oob_key_node).err(),
        Some(BchError::InvalidBtree)
    );
}

#[test]
fn pt_bcachefs_alloc_bucket_invariants_faulty_dev_and_rename_guards() {
    // Allocator geometry and state-machine invariants.
    assert!(BucketAllocator::new(0, 8, 0).is_err());
    assert!(BucketAllocator::new(16, 0, 1).is_err());
    assert!(BucketAllocator::new(16, 8, 16).is_err());

    let mut alloc = BucketAllocator::new(4, DEFAULT_BLOCKS_PER_BUCKET, 2).expect("alloc");
    assert_eq!(
        alloc.alloc_bucket(BucketDataType::Free).err(),
        Some(BchError::InvalidBucket)
    );
    assert_eq!(alloc.free_bucket(0).err(), Some(BchError::InvalidBucket));
    assert_eq!(alloc.free_bucket(1).err(), Some(BchError::InvalidBucket));
    assert_eq!(alloc.free_bucket(99).err(), Some(BchError::InvalidBucket));

    let (b1, g1, blk1) = alloc.alloc_bucket(BucketDataType::User).expect("alloc b1");
    assert_eq!(b1, 2);
    assert_eq!(g1, 1);
    assert_eq!(blk1, u64::from(2 * DEFAULT_BLOCKS_PER_BUCKET));
    let (b2, _, _) = alloc.alloc_bucket(BucketDataType::Btree).expect("alloc b2");
    assert_eq!(b2, 3);
    assert_eq!(
        alloc.alloc_bucket(BucketDataType::User).err(),
        Some(BchError::NoSpace)
    );

    alloc.free_bucket(b1).expect("free b1");
    assert_eq!(alloc.free_bucket(b1).err(), Some(BchError::InvalidBucket));
    assert_eq!(alloc.take_discards().len(), 1);

    // Generation counter wraps cleanly (255 -> 0) across reuse.
    alloc.buckets[b1 as usize].generation = u8::MAX;
    let (b1_again, g_wrap, _) = alloc.alloc_bucket(BucketDataType::User).expect("reuse");
    assert_eq!(b1_again, b1);
    assert_eq!(g_wrap, 0);

    // MemBlockDev rejects misaligned / empty buffers and out-of-bounds access.
    assert_eq!(
        MemBlockDev::from_bytes(vec![]).err(),
        Some(BchError::InvalidBlockSize)
    );
    assert_eq!(
        MemBlockDev::from_bytes(vec![0u8; BCH_BLKSIZE + 1]).err(),
        Some(BchError::InvalidBlockSize)
    );
    let tiny = MemBlockDev::new(4).expect("tiny");
    let mut blk = [0u8; BCH_BLKSIZE];
    assert_eq!(
        tiny.read_block(u64::MAX, &mut blk).err(),
        Some(BchError::BoundsOverflow)
    );

    // Name validation rejects empty, dot, dotdot, NUL, slash, and >255 bytes.
    assert!(!is_valid_name(b""));
    assert!(!is_valid_name(b"."));
    assert!(!is_valid_name(b".."));
    assert!(!is_valid_name(b"a\0b"));
    assert!(!is_valid_name(b"a/b"));
    assert!(!is_valid_name(&[b'x'; 256]));
    assert!(is_valid_name(&[b'x'; 255]));

    // Format a live FS, then inject I/O faults and poisoned superblocks.
    let dev = MemBlockDev::new(TEST_BLOCKS).expect("memdev");
    let mut fs = Bcachefs::format(dev, "pt-live", test_uuid()).expect("format");
    let root = fs.root_ino();
    let d1 = fs.mkdir(root, "d1", 0o755).expect("mkdir d1");
    let d2 = fs.mkdir(d1, "d2", 0o755).expect("mkdir d2");
    assert_eq!(
        fs.rename(root, "d1", d2, "loop"),
        Err(BchError::InvalidName)
    );
    assert_eq!(
        fs.set_xattr(root, 1, b"", b"val").err(),
        Some(BchError::InvalidXattr)
    );
    assert_eq!(
        fs.set_xattr(root, 1, &[b'k'; 256], b"val").err(),
        Some(BchError::InvalidXattr)
    );
    let f = fs.create_file(root, "keep.txt", 0o644).expect("create");
    fs.write_at(f, 0, b"durable").expect("write");
    fs.sync_checkpoint(true).expect("checkpoint");
    let clean_img = fs.into_dev();

    // Primary poisoned (0xFF), backup valid -> mounts cleanly via backup copy.
    let mut fdev = FaultyBlockDev::new(clean_img.clone());
    fdev.poison_blk = Some((SB_PRIMARY_BLK, 0xFF));
    let mut remounted = Bcachefs::mount(fdev, true).expect("backup mount");
    assert_eq!(remounted.sb.label, "pt-live");
    assert_eq!(remounted.read_only_check(), Err(BchError::ReadOnly));

    // Both superblocks unreadable -> fails closed with IoError.
    let mut read_fail = FaultyBlockDev::new(clean_img.clone());
    read_fail.fail_reads = true;
    assert_eq!(
        Bcachefs::mount(read_fail, true).err(),
        Some(BchError::IoError)
    );

    // Write/flush failure during sync_checkpoint fails closed with IoError.
    let write_fail = FaultyBlockDev::new(clean_img.clone());
    let mut mounted_wf = Bcachefs::mount(write_fail, false).expect("mount wf");
    mounted_wf.dev_mut().fail_writes = true;
    assert_eq!(
        mounted_wf.sync_checkpoint(true).err(),
        Some(BchError::IoError)
    );

    let flush_fail = FaultyBlockDev::new(clean_img);
    let mut mounted_ff = Bcachefs::mount(flush_fail, false).expect("mount ff");
    mounted_ff.dev_mut().fail_flushes = true;
    assert_eq!(
        mounted_ff.sync_checkpoint(true).err(),
        Some(BchError::IoError)
    );

    // Primary valid, backup poisoned (0x00) -> still mounts via primary.
    let mut dev_bp = Bcachefs::format(MemBlockDev::new(TEST_BLOCKS).unwrap(), "bp", test_uuid())
        .unwrap()
        .into_dev();
    dev_bp.as_bytes_mut()
        [(SB_BACKUP_BLK as usize) * BCH_BLKSIZE..(SB_BACKUP_BLK as usize + 1) * BCH_BLKSIZE]
        .fill(0x00);
    let bp_fs = Bcachefs::mount(dev_bp, true).expect("primary mount");
    assert_eq!(bp_fs.sb.label, "bp");
}

trait ReadOnlyProbe {
    fn read_only_check(&mut self) -> fs_bcachefs::Result<()>;
}

impl<D: BlockDev> ReadOnlyProbe for Bcachefs<D> {
    fn read_only_check(&mut self) -> fs_bcachefs::Result<()> {
        self.create_file(BCH_ROOT_INO, "ro-should-fail", 0o644)
            .map(|_| ())
    }
}
