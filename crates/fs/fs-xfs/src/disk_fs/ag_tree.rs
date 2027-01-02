// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 49 Track 49B (DAB-3712, DAB-3707).
//! Native short-format allocation-group B+tree validation and rebuilding
//! (`bnobt`, `cntbt`, `inobt`, and `finobt`).
//!
//! Performs bounded iterative traversal with cycle/DAG rejection, `blkno`/level/
//! magic/owner/UUID/CRC32C verification, checked address arithmetic, and
//! cross-leaf record validation across all four core AG trees.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::XfsError;
use crate::block_dev::XfsBlockDevice;
use crate::btree::{
    AllocRec, InobtRec, NULLAGBLOCK, ShortBtreeHeader, XFS_ABTB_CRC_MAGIC, XFS_ABTC_CRC_MAGIC,
    XFS_BTREE_MAXLEVELS, XFS_BTREE_SBLOCK_CRC_LEN, XFS_BTREE_SBLOCK_CRC_OFFSET, XFS_FIBT_CRC_MAGIC,
    XFS_IBT_CRC_MAGIC, decode_alloc_btree_leaf, decode_inobt_leaf,
};
use crate::crc32c::xfs_write_crc;
use crate::sb::{XFS_MAX_BLOCKSIZE, read_be_u32};

/// Fixed byte width of an XFS v5 short-format B+tree block header.
pub(super) const AG_TREE_HEADER_BYTES: usize = XFS_BTREE_SBLOCK_CRC_LEN;
/// Maximum unique blocks accepted while walking a single AG B+tree.
pub(super) const MAX_AG_TREE_BLOCKS: usize = 4096;
/// Maximum number of inodes in a single `inobt`/`finobt` chunk record.
const INODE_CHUNK_RECS: u32 = 64;
/// Fixed-width staging record used when encoding short-format B+tree nodes.
#[cfg_attr(not(test), allow(dead_code))]
type TreeRecord = [u8; 16];

/// Shared AG geometry and metadata UUID context for AG B+tree validation.
#[derive(Clone, Copy, Debug)]
pub(super) struct AgTreeCtx<'a> {
    pub(super) ag_base: u64,
    pub(super) ag_seqno: u32,
    pub(super) ag_length: u32,
    pub(super) blocksize: u64,
    pub(super) uuid: &'a [u8; 16],
}

/// Cross-leaf ordering cursor for allocation (`bnobt`/`cntbt`) validation.
#[derive(Default)]
struct AllocOrder {
    prev_bno_end: Option<u64>,
    prev_cnt_key: Option<(u32, u32)>,
}

/// Descriptor of one short-format AG B+tree (`bnobt`, `cntbt`, `inobt`, `finobt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct AgTreeSpec {
    pub(super) root: u32,
    pub(super) magic: u32,
    pub(super) height: u32,
}

impl AgTreeSpec {
    /// Returns `true` if this tree stores 4-byte-keyed `InobtRec` entries.
    #[must_use]
    pub(super) const fn is_inode_tree(self) -> bool {
        matches!(self.magic, XFS_IBT_CRC_MAGIC | XFS_FIBT_CRC_MAGIC)
    }

    /// Returns `true` if `magic` identifies one of the four core AG trees.
    #[must_use]
    pub(super) const fn is_supported_magic(self) -> bool {
        matches!(
            self.magic,
            XFS_ABTB_CRC_MAGIC | XFS_ABTC_CRC_MAGIC | XFS_IBT_CRC_MAGIC | XFS_FIBT_CRC_MAGIC
        )
    }

    /// Internal node key width in bytes.
    #[must_use]
    pub(super) const fn key_width(self) -> usize {
        if self.is_inode_tree() { 4 } else { 8 }
    }

    /// Leaf record width in bytes.
    #[cfg_attr(not(test), allow(dead_code))]
    #[must_use]
    pub(super) const fn record_width(self) -> usize {
        if self.is_inode_tree() { 16 } else { 8 }
    }

    /// Maximum leaf records fitting inside one `blocksize`-byte block.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) const fn leaf_capacity(self, blocksize: usize) -> Result<usize, XfsError> {
        let Some(usable) = blocksize.checked_sub(AG_TREE_HEADER_BYTES) else {
            return Err(XfsError::InvalidGeometry);
        };
        let cap = usable / self.record_width();
        if cap == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(cap)
    }

    /// Maximum `(key, ptr)` child pairs fitting inside one internal block.
    pub(super) const fn fanout(self, blocksize: usize) -> Result<usize, XfsError> {
        let Some(usable) = blocksize.checked_sub(AG_TREE_HEADER_BYTES) else {
            return Err(XfsError::InvalidGeometry);
        };
        let Some(entry_bytes) = self.key_width().checked_add(4) else {
            return Err(XfsError::Overflow);
        };
        let fanout = usable / entry_bytes;
        if fanout == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(fanout)
    }

    /// Computes non-root blocks required for `items` leaf entries (checked math).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) fn extra_blocks(self, blocksize: usize, items: usize) -> Result<usize, XfsError> {
        let leaf_cap = self.leaf_capacity(blocksize)?;
        let fanout = self.fanout(blocksize)?;
        let mut blocks = items.div_ceil(leaf_cap);
        let mut total = 0usize;
        for _ in 0..usize::from(XFS_BTREE_MAXLEVELS) {
            if blocks <= 1 {
                return Ok(total);
            }
            total = total.checked_add(blocks).ok_or(XfsError::Overflow)?;
            blocks = blocks.div_ceil(fanout);
        }
        Err(XfsError::InvalidGeometry)
    }
}

/// Validated flattened leaf records extracted from a core AG B+tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum AgTreeLeaves {
    /// Leaves from `bnobt` (`AB3B`) or `cntbt` (`AB3C`).
    Alloc(Vec<AllocRec>),
    /// Leaves from `inobt` (`IAB3`) or `finobt` (`FIB3`).
    Inode(Vec<InobtRec>),
}

/// Reserves `block` inside `pool`, rejecting `0`, out-of-range, duplicates, and cap overflow.
pub(super) fn claim_ag_block(
    pool: &mut BTreeSet<u32>,
    block: u32,
    ag_length: u32,
) -> Result<(), XfsError> {
    if block == 0 || block >= ag_length || pool.len() >= MAX_AG_TREE_BLOCKS || !pool.insert(block) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(())
}

fn validate_blocksize(blocksize: u64) -> Result<usize, XfsError> {
    if blocksize < 512 || !blocksize.is_power_of_two() || blocksize > u64::from(XFS_MAX_BLOCKSIZE) {
        return Err(XfsError::InvalidGeometry);
    }
    usize::try_from(blocksize).map_err(|_| XfsError::Overflow)
}

fn ag_block_offset(ag_base: u64, block: u32, blocksize: u64) -> Result<u64, XfsError> {
    let rel = u64::from(block)
        .checked_mul(blocksize)
        .ok_or(XfsError::Overflow)?;
    ag_base.checked_add(rel).ok_or(XfsError::Overflow)
}

fn validate_alloc_leaf(
    magic: u32,
    buf: &[u8],
    ctx: AgTreeCtx<'_>,
    order: &mut AllocOrder,
    out: &mut Vec<AllocRec>,
) -> Result<(), XfsError> {
    let recs = decode_alloc_btree_leaf(buf, magic, ctx.ag_seqno, ctx.uuid)?;
    out.try_reserve(recs.len()).map_err(|_| XfsError::NoSpace)?;
    for rec in recs {
        if rec.blockcount == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        let end = rec
            .startblock
            .checked_add(rec.blockcount)
            .ok_or(XfsError::Overflow)?;
        if end > ctx.ag_length {
            return Err(XfsError::InvalidGeometry);
        }
        if magic == XFS_ABTB_CRC_MAGIC {
            let start = u64::from(rec.startblock);
            if let Some(pe) = order.prev_bno_end
                && start < pe
            {
                return Err(XfsError::ExtentOverlap);
            }
            order.prev_bno_end = Some(u64::from(end));
        } else {
            let key = (rec.blockcount, rec.startblock);
            if let Some(pk) = order.prev_cnt_key
                && key <= pk
            {
                return Err(XfsError::InvalidGeometry);
            }
            order.prev_cnt_key = Some(key);
        }
        out.push(rec);
    }
    Ok(())
}

fn validate_inobt_leaf(
    magic: u32,
    buf: &[u8],
    ctx: AgTreeCtx<'_>,
    prev_startino: &mut Option<u32>,
    out: &mut Vec<InobtRec>,
) -> Result<(), XfsError> {
    let recs = decode_inobt_leaf(buf, magic, ctx.ag_seqno, ctx.uuid)?;
    out.try_reserve(recs.len()).map_err(|_| XfsError::NoSpace)?;
    for rec in recs {
        if rec.freecount > INODE_CHUNK_RECS as u8 {
            return Err(XfsError::InvalidGeometry);
        }
        if magic == XFS_FIBT_CRC_MAGIC && rec.freecount == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        if let Some(prev) = *prev_startino {
            let min_next = prev
                .checked_add(INODE_CHUNK_RECS)
                .ok_or(XfsError::Overflow)?;
            if rec.startino < min_next {
                return Err(XfsError::ExtentOverlap);
            }
        }
        *prev_startino = Some(rec.startino);
        out.push(rec);
    }
    Ok(())
}

/// Traverses and fully validates one short-format AG B+tree (`bnobt`, `cntbt`,
/// `inobt`, or `finobt`), decoding every leaf and checking cross-leaf order.
pub(super) fn collect_and_validate_ag_tree<D: XfsBlockDevice>(
    spec: AgTreeSpec,
    dev: &D,
    ctx: AgTreeCtx<'_>,
    pool: &mut BTreeSet<u32>,
) -> Result<AgTreeLeaves, XfsError> {
    if !spec.is_supported_magic() {
        return Err(XfsError::BadMagic);
    }
    if !(1..=u32::from(XFS_BTREE_MAXLEVELS)).contains(&spec.height) {
        return Err(XfsError::InvalidGeometry);
    }
    let bs_usize = validate_blocksize(ctx.blocksize)?;
    let fanout = spec.fanout(bs_usize)?;
    let key_width = spec.key_width();

    let mut pending = alloc::vec![(spec.root, spec.height - 1)];
    let mut buf = alloc::vec![0u8; bs_usize];
    let mut alloc_out = Vec::new();
    let mut inode_out = Vec::new();
    let mut alloc_order = AllocOrder::default();
    let mut prev_startino = None;

    while let Some((blk, expected_level)) = pending.pop() {
        claim_ag_block(pool, blk, ctx.ag_length)?;
        let off = ag_block_offset(ctx.ag_base, blk, ctx.blocksize)?;
        dev.read_bytes(off, &mut buf)?;
        let hdr = ShortBtreeHeader::decode_and_verify(&buf, spec.magic, ctx.ag_seqno, ctx.uuid)?;
        if hdr.blkno != off / 512 || u32::from(hdr.level) != expected_level {
            return Err(XfsError::InvalidGeometry);
        }

        if hdr.level != 0 {
            let count = usize::from(hdr.numrecs);
            if count == 0 || count > fanout {
                return Err(XfsError::InvalidGeometry);
            }
            let ptr_base = AG_TREE_HEADER_BYTES
                .checked_add(fanout.checked_mul(key_width).ok_or(XfsError::Overflow)?)
                .ok_or(XfsError::Overflow)?;
            let ptr_end = ptr_base
                .checked_add(count.checked_mul(4).ok_or(XfsError::Overflow)?)
                .ok_or(XfsError::Overflow)?;
            if ptr_end > buf.len() {
                return Err(XfsError::BufferTooShort);
            }
            let next_level = u32::from(hdr.level)
                .checked_sub(1)
                .ok_or(XfsError::InvalidGeometry)?;
            pending.try_reserve(count).map_err(|_| XfsError::NoSpace)?;
            for i in (0..count).rev() {
                let p_off = ptr_base
                    .checked_add(i.checked_mul(4).ok_or(XfsError::Overflow)?)
                    .ok_or(XfsError::Overflow)?;
                let child_blk = read_be_u32(&buf, p_off);
                pending.push((child_blk, next_level));
            }
        } else if spec.is_inode_tree() {
            validate_inobt_leaf(spec.magic, &buf, ctx, &mut prev_startino, &mut inode_out)?;
        } else {
            validate_alloc_leaf(spec.magic, &buf, ctx, &mut alloc_order, &mut alloc_out)?;
        }
    }

    if spec.is_inode_tree() {
        Ok(AgTreeLeaves::Inode(inode_out))
    } else {
        Ok(AgTreeLeaves::Alloc(alloc_out))
    }
}

/// Encodes one [`AllocRec`] into a fixed-width staging record.
#[cfg_attr(not(test), allow(dead_code))]
fn encode_alloc_record(rec: &AllocRec) -> TreeRecord {
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&rec.startblock.to_be_bytes());
    b[4..8].copy_from_slice(&rec.blockcount.to_be_bytes());
    b
}

/// Encodes one [`InobtRec`] into a fixed-width staging record.
#[cfg_attr(not(test), allow(dead_code))]
fn encode_inode_record(rec: &InobtRec, sparse: bool) -> TreeRecord {
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&rec.startino.to_be_bytes());
    if sparse {
        b[4..6].copy_from_slice(&rec.holemask.to_be_bytes());
        b[6] = rec.count;
        b[7] = rec.freecount;
    } else {
        b[4..8].copy_from_slice(&u32::from(rec.freecount).to_be_bytes());
    }
    b[8..16].copy_from_slice(&rec.free_bitmap.to_be_bytes());
    b
}

/// Balanced multi-level writer for short-format AG B+trees keeping the root fixed.
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct AgTreeBuilder<'a, D: XfsBlockDevice> {
    dev: &'a mut D,
    uuid: [u8; 16],
    ag_base: u64,
    ag_seqno: u32,
    blocksize: usize,
    pool: BTreeSet<u32>,
}

#[cfg_attr(not(test), allow(dead_code))]
impl<'a, D: XfsBlockDevice> AgTreeBuilder<'a, D> {
    pub(super) fn new(
        dev: &'a mut D,
        uuid: [u8; 16],
        ag_base: u64,
        ag_seqno: u32,
        blocksize: usize,
        pool: BTreeSet<u32>,
    ) -> Self {
        Self {
            dev,
            uuid,
            ag_base,
            ag_seqno,
            blocksize,
            pool,
        }
    }

    #[cfg(test)]
    pub(super) fn pool_is_empty(&self) -> bool {
        self.pool.is_empty()
    }

    fn take_level_blocks(&mut self, root: u32, count: usize) -> Result<Vec<u32>, XfsError> {
        if count == 1 {
            return Ok(alloc::vec![root]);
        }
        let mut ids = Vec::new();
        ids.try_reserve(count).map_err(|_| XfsError::NoSpace)?;
        for _ in 0..count {
            ids.push(self.pool.pop_first().ok_or(XfsError::NoSpace)?);
        }
        Ok(ids)
    }

    fn write_node(
        &mut self,
        spec: AgTreeSpec,
        level: u16,
        ids: &[u32],
        idx: usize,
        part: &[TreeRecord],
        children: Option<&[u32]>,
    ) -> Result<(), XfsError> {
        let off = ag_block_offset(self.ag_base, ids[idx], self.blocksize as u64)?;
        let mut buf = alloc::vec![0u8; self.blocksize];
        let numrecs = u16::try_from(part.len()).map_err(|_| XfsError::Overflow)?;
        ShortBtreeHeader {
            magic: spec.magic,
            level,
            numrecs,
            leftsib: if idx == 0 { NULLAGBLOCK } else { ids[idx - 1] },
            rightsib: ids.get(idx + 1).copied().unwrap_or(NULLAGBLOCK),
            blkno: off / 512,
            lsn: 0,
            uuid: self.uuid,
            owner: self.ag_seqno,
        }
        .write_into(&mut buf);

        let width = if level == 0 {
            spec.record_width()
        } else {
            spec.key_width()
        };
        let fanout = spec.fanout(self.blocksize)?;
        for (j, rec) in part.iter().enumerate() {
            let at = AG_TREE_HEADER_BYTES
                .checked_add(j.checked_mul(width).ok_or(XfsError::Overflow)?)
                .ok_or(XfsError::Overflow)?;
            let end = at.checked_add(width).ok_or(XfsError::Overflow)?;
            buf.get_mut(at..end)
                .ok_or(XfsError::BufferTooShort)?
                .copy_from_slice(&rec[..width]);
            if let Some(child_ids) = children {
                let ptr_base = AG_TREE_HEADER_BYTES
                    .checked_add(fanout.checked_mul(width).ok_or(XfsError::Overflow)?)
                    .ok_or(XfsError::Overflow)?;
                let p_at = ptr_base
                    .checked_add(j.checked_mul(4).ok_or(XfsError::Overflow)?)
                    .ok_or(XfsError::Overflow)?;
                let p_end = p_at.checked_add(4).ok_or(XfsError::Overflow)?;
                let cid = *child_ids.get(j).ok_or(XfsError::InvalidGeometry)?;
                buf.get_mut(p_at..p_end)
                    .ok_or(XfsError::BufferTooShort)?
                    .copy_from_slice(&cid.to_be_bytes());
            }
        }
        if !xfs_write_crc(&mut buf, XFS_BTREE_SBLOCK_CRC_OFFSET) {
            return Err(XfsError::InvalidGeometry);
        }
        self.dev.write_bytes(off, &buf)
    }

    /// Writes an allocation (`bnobt`/`cntbt`) tree and returns its resulting height.
    pub(super) fn write_alloc(
        &mut self,
        spec: AgTreeSpec,
        recs: &[AllocRec],
    ) -> Result<u32, XfsError> {
        if spec.is_inode_tree() || !spec.is_supported_magic() {
            return Err(XfsError::BadMagic);
        }
        let staged: Vec<TreeRecord> = recs.iter().map(encode_alloc_record).collect();
        self.write_staged(spec, staged)
    }

    /// Writes an inode (`inobt`/`finobt`) tree and returns its resulting height.
    pub(super) fn write_inobt(
        &mut self,
        spec: AgTreeSpec,
        recs: &[InobtRec],
        sparse: bool,
    ) -> Result<u32, XfsError> {
        if !spec.is_inode_tree() {
            return Err(XfsError::BadMagic);
        }
        let staged: Vec<TreeRecord> = recs
            .iter()
            .map(|r| encode_inode_record(r, sparse))
            .collect();
        self.write_staged(spec, staged)
    }

    fn write_staged(
        &mut self,
        spec: AgTreeSpec,
        mut records: Vec<TreeRecord>,
    ) -> Result<u32, XfsError> {
        let leaf_cap = spec.leaf_capacity(self.blocksize)?;
        let fanout = spec.fanout(self.blocksize)?;
        let key_width = spec.key_width();
        let mut child_ids: Option<Vec<u32>> = None;

        for level in 0..XFS_BTREE_MAXLEVELS {
            let cap = if level == 0 { leaf_cap } else { fanout };
            let n = records.len().div_ceil(cap).max(1);
            let ids = self.take_level_blocks(spec.root, n)?;
            let mut upper_keys = Vec::new();
            let mut upper_ids = Vec::new();
            let total = records.len();

            for (i, &id) in ids.iter().enumerate() {
                let start = total.checked_mul(i).ok_or(XfsError::Overflow)? / n;
                let next_i = i.checked_add(1).ok_or(XfsError::Overflow)?;
                let end = total.checked_mul(next_i).ok_or(XfsError::Overflow)? / n;
                let part = records.get(start..end).ok_or(XfsError::InvalidGeometry)?;
                let ptr_slice = child_ids.as_deref().and_then(|c| c.get(start..end));
                if level > 0 && ptr_slice.is_none() {
                    return Err(XfsError::InvalidGeometry);
                }
                self.write_node(spec, level, &ids, i, part, ptr_slice)?;
                if n > 1 {
                    let first = part.first().ok_or(XfsError::InvalidGeometry)?;
                    let mut key = [0u8; 16];
                    key[..key_width].copy_from_slice(&first[..key_width]);
                    upper_keys.push(key);
                    upper_ids.push(id);
                }
            }
            if n == 1 {
                return Ok(u32::from(level) + 1);
            }
            records = upper_keys;
            child_ids = Some(upper_ids);
        }
        Err(XfsError::NoSpace)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;
    use crate::btree::{encode_alloc_btree_leaf, to_cntbt_order};

    const BS: usize = 4096;

    #[test]
    fn multi_level_bnobt_and_cntbt_roundtrip_and_reject_bad_leaves() {
        let uuid = [0x33u8; 16];
        let ag_len = 2048u32;
        // 505 records exceed one 4096-byte leaf ((4096 - 56) / 8 = 505 max -> use 506).
        let recs: Vec<AllocRec> = (0..506u32)
            .map(|i| AllocRec {
                startblock: 10 + i * 2,
                blockcount: 1,
            })
            .collect();

        let bno_spec = AgTreeSpec {
            root: 1,
            magic: XFS_ABTB_CRC_MAGIC,
            height: 2,
        };
        assert_eq!(bno_spec.extra_blocks(BS, recs.len()), Ok(2));

        let mut dev = MemBlockDevice::new(BS * 64);
        let mut builder = AgTreeBuilder::new(&mut dev, uuid, 0, 0, BS, [2, 3].into());
        assert_eq!(builder.write_alloc(bno_spec, &recs), Ok(2));
        assert!(builder.pool_is_empty());

        let ctx = AgTreeCtx {
            ag_base: 0,
            ag_seqno: 0,
            ag_length: ag_len,
            blocksize: BS as u64,
            uuid: &uuid,
        };
        let mut visited = BTreeSet::new();
        let leaves =
            collect_and_validate_ag_tree(bno_spec, &dev, ctx, &mut visited).expect("valid bnobt");
        assert_eq!(visited, [1, 2, 3].into());
        assert_eq!(leaves, AgTreeLeaves::Alloc(recs.clone()));

        // Same blocks re-checked through cntbt order.
        let cnt_recs = to_cntbt_order(&recs);
        let cnt_spec = AgTreeSpec {
            root: 10,
            magic: XFS_ABTC_CRC_MAGIC,
            height: 2,
        };
        let mut builder = AgTreeBuilder::new(&mut dev, uuid, 0, 0, BS, [11, 12].into());
        assert_eq!(builder.write_alloc(cnt_spec, &cnt_recs), Ok(2));
        let mut visited = BTreeSet::new();
        let leaves =
            collect_and_validate_ag_tree(cnt_spec, &dev, ctx, &mut visited).expect("valid cntbt");
        assert_eq!(leaves, AgTreeLeaves::Alloc(cnt_recs));

        // Out-of-bounds extent exceeding ag_len must be rejected.
        let bad_leaf = encode_alloc_btree_leaf(
            BS,
            XFS_ABTB_CRC_MAGIC,
            (20 * BS / 512) as u64,
            0,
            uuid,
            0,
            &[AllocRec {
                startblock: ag_len - 1,
                blockcount: 2,
            }],
        )
        .expect("encode bad");
        dev.write_bytes((20 * BS) as u64, &bad_leaf).expect("write");
        let bad_spec = AgTreeSpec {
            root: 20,
            magic: XFS_ABTB_CRC_MAGIC,
            height: 1,
        };
        let mut visited = BTreeSet::new();
        assert_eq!(
            collect_and_validate_ag_tree(bad_spec, &dev, ctx, &mut visited),
            Err(XfsError::InvalidGeometry)
        );
    }

    #[test]
    fn multi_level_inobt_and_finobt_roundtrip_and_reject_zero_free() {
        let uuid = [0x44u8; 16];
        let ag_len = 2048u32;
        // 252 records fit in one 4096-byte leaf ((4096 - 56) / 16 = 252) -> 253 forces 2 levels.
        let recs: Vec<InobtRec> = (0..253u32)
            .map(|i| InobtRec {
                startino: 64 * (i + 1),
                holemask: 0,
                count: 64,
                freecount: 1 + (i % 4) as u8,
                free_bitmap: 1,
            })
            .collect();

        let ino_spec = AgTreeSpec {
            root: 1,
            magic: XFS_IBT_CRC_MAGIC,
            height: 2,
        };
        assert_eq!(ino_spec.extra_blocks(BS, recs.len()), Ok(2));

        let ctx = AgTreeCtx {
            ag_base: 0,
            ag_seqno: 0,
            ag_length: ag_len,
            blocksize: BS as u64,
            uuid: &uuid,
        };
        let mut dev = MemBlockDevice::new(BS * 64);
        let mut builder = AgTreeBuilder::new(&mut dev, uuid, 0, 0, BS, [2, 3].into());
        assert_eq!(builder.write_inobt(ino_spec, &recs, true), Ok(2));
        let mut visited = BTreeSet::new();
        assert_eq!(
            collect_and_validate_ag_tree(ino_spec, &dev, ctx, &mut visited),
            Ok(AgTreeLeaves::Inode(recs.clone()))
        );

        let fino_spec = AgTreeSpec {
            root: 10,
            magic: XFS_FIBT_CRC_MAGIC,
            height: 2,
        };
        let mut builder = AgTreeBuilder::new(&mut dev, uuid, 0, 0, BS, [11, 12].into());
        assert_eq!(builder.write_inobt(fino_spec, &recs, true), Ok(2));
        let mut visited = BTreeSet::new();
        assert_eq!(
            collect_and_validate_ag_tree(fino_spec, &dev, ctx, &mut visited),
            Ok(AgTreeLeaves::Inode(recs.clone()))
        );

        // Zero-freecount record in finobt must fail closed.
        let mut bad_recs = recs;
        bad_recs[10].freecount = 0;
        let mut builder = AgTreeBuilder::new(&mut dev, uuid, 0, 0, BS, [13, 14].into());
        assert_eq!(builder.write_inobt(fino_spec, &bad_recs, true), Ok(2));
        let mut visited = BTreeSet::new();
        assert_eq!(
            collect_and_validate_ag_tree(fino_spec, &dev, ctx, &mut visited),
            Err(XfsError::InvalidGeometry)
        );
    }

    #[test]
    fn claim_ag_block_rejects_zero_oob_and_cycles() {
        let mut pool = BTreeSet::new();
        assert_eq!(
            claim_ag_block(&mut pool, 0, 16),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            claim_ag_block(&mut pool, 16, 16),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(claim_ag_block(&mut pool, 5, 16), Ok(()));
        assert_eq!(
            claim_ag_block(&mut pool, 5, 16),
            Err(XfsError::InvalidGeometry)
        );
    }

    #[test]
    fn collect_rejects_cross_leaf_overlap_and_level_mismatch() {
        let uuid = [0x55u8; 16];
        let mut dev = MemBlockDevice::new(BS * 16);
        let spec = AgTreeSpec {
            root: 1,
            magic: XFS_ABTB_CRC_MAGIC,
            height: 2,
        };
        let overlapping = alloc::vec![
            AllocRec {
                startblock: 10,
                blockcount: 10,
            },
            AllocRec {
                startblock: 15,
                blockcount: 5,
            },
        ];
        let leaf0 = encode_alloc_btree_leaf(
            BS,
            XFS_ABTB_CRC_MAGIC,
            (2 * BS / 512) as u64,
            0,
            uuid,
            0,
            &overlapping[..1],
        )
        .unwrap();
        let leaf1 = encode_alloc_btree_leaf(
            BS,
            XFS_ABTB_CRC_MAGIC,
            (3 * BS / 512) as u64,
            0,
            uuid,
            0,
            &overlapping[1..],
        )
        .unwrap();
        let mut root_buf = alloc::vec![0u8; BS];
        ShortBtreeHeader {
            magic: XFS_ABTB_CRC_MAGIC,
            level: 1,
            numrecs: 2,
            leftsib: NULLAGBLOCK,
            rightsib: NULLAGBLOCK,
            blkno: (BS / 512) as u64,
            lsn: 0,
            uuid,
            owner: 0,
        }
        .write_into(&mut root_buf);
        let fanout = spec.fanout(BS).unwrap();
        let ptr_base = AG_TREE_HEADER_BYTES + fanout * spec.key_width();
        root_buf[AG_TREE_HEADER_BYTES..AG_TREE_HEADER_BYTES + 4]
            .copy_from_slice(&10u32.to_be_bytes());
        root_buf[AG_TREE_HEADER_BYTES + 4..AG_TREE_HEADER_BYTES + 8]
            .copy_from_slice(&10u32.to_be_bytes());
        root_buf[AG_TREE_HEADER_BYTES + 8..AG_TREE_HEADER_BYTES + 12]
            .copy_from_slice(&15u32.to_be_bytes());
        root_buf[AG_TREE_HEADER_BYTES + 12..AG_TREE_HEADER_BYTES + 16]
            .copy_from_slice(&5u32.to_be_bytes());
        root_buf[ptr_base..ptr_base + 4].copy_from_slice(&2u32.to_be_bytes());
        root_buf[ptr_base + 4..ptr_base + 8].copy_from_slice(&3u32.to_be_bytes());
        xfs_write_crc(&mut root_buf, XFS_BTREE_SBLOCK_CRC_OFFSET);
        dev.write_bytes(BS as u64, &root_buf).unwrap();
        dev.write_bytes((2 * BS) as u64, &leaf0).unwrap();
        dev.write_bytes((3 * BS) as u64, &leaf1).unwrap();

        let ctx = AgTreeCtx {
            ag_base: 0,
            ag_seqno: 0,
            ag_length: 128,
            blocksize: BS as u64,
            uuid: &uuid,
        };
        let mut visited = BTreeSet::new();
        assert_eq!(
            collect_and_validate_ag_tree(spec, &dev, ctx, &mut visited),
            Err(XfsError::ExtentOverlap)
        );
        // Wrong declared height fails closed on level check.
        let bad_height = AgTreeSpec { height: 1, ..spec };
        let mut visited = BTreeSet::new();
        assert_eq!(
            collect_and_validate_ag_tree(bad_height, &dev, ctx, &mut visited),
            Err(XfsError::InvalidGeometry)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_ag_tree_bounds_and_claim() {
        let blocksize: usize = kani::any();
        let magic_sel: u8 = kani::any();
        let magic = match magic_sel % 4 {
            0 => XFS_ABTB_CRC_MAGIC,
            1 => XFS_ABTC_CRC_MAGIC,
            2 => XFS_IBT_CRC_MAGIC,
            _ => XFS_FIBT_CRC_MAGIC,
        };
        let spec = AgTreeSpec {
            root: 1,
            magic,
            height: 1,
        };
        if let Ok(cap) = spec.leaf_capacity(blocksize) {
            assert!(cap > 0);
            assert!(blocksize >= AG_TREE_HEADER_BYTES + spec.record_width());
        }
        if let Ok(fanout) = spec.fanout(blocksize) {
            assert!(fanout > 0);
            assert!(blocksize >= AG_TREE_HEADER_BYTES + spec.key_width() + 4);
        }
        let blk: u32 = kani::any();
        let ag_len: u32 = kani::any();
        let mut pool = BTreeSet::new();
        if claim_ag_block(&mut pool, blk, ag_len).is_ok() {
            assert!(blk > 0 && blk < ag_len);
            assert!(pool.contains(&blk));
            assert!(claim_ag_block(&mut pool, blk, ag_len).is_err());
        }
    }
}
