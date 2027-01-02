//! On-disk XFS v5 B+tree codecs (`bnobt`, `cntbt`, `inobt`, `finobt`, `bmbt`) with CRC32C.

use crate::XfsError;
use crate::block_dev::XfsBlockDevice;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::extent::Extent;
use crate::sb::{Superblock, XFS_MAX_BLOCKSIZE, XFS_MIN_BLOCKSIZE};
use crate::sb::{read_be_u16, read_be_u32, read_be_u64};
use alloc::collections::BTreeSet;
use alloc::vec::Vec;

/// XFS v5 `bnobt` CRC block magic (`"AB3B"`).
pub const XFS_ABTB_CRC_MAGIC: u32 = 0x4142_3342;
/// XFS v5 `cntbt` CRC block magic (`"AB3C"`).
pub const XFS_ABTC_CRC_MAGIC: u32 = 0x4142_3343;
/// XFS v5 `inobt` CRC block magic (`"IAB3"`).
pub const XFS_IBT_CRC_MAGIC: u32 = 0x4941_4233;
/// XFS v5 `finobt` CRC block magic (`"FIB3"`).
pub const XFS_FIBT_CRC_MAGIC: u32 = 0x4649_4233;
/// XFS v5 `bmbt` CRC block magic (`"BMA3"`).
pub const XFS_BMAP_CRC_MAGIC: u32 = 0x424d_4133;

/// Size of an XFS v5 short-form B+tree header (`bnobt`, `cntbt`, `inobt`, `finobt`).
pub const XFS_BTREE_SBLOCK_CRC_LEN: usize = 56;
/// Byte offset of `bb_crc` in short-form v5 B+tree blocks (`0x34`).
pub const XFS_BTREE_SBLOCK_CRC_OFFSET: usize = 52;
/// Size of an XFS v5 long-form B+tree header (`bmbt`).
pub const XFS_BTREE_LBLOCK_CRC_LEN: usize = 72;
/// Byte offset of `bb_crc` in long-form v5 B+tree blocks (`0x40`).
pub const XFS_BTREE_LBLOCK_CRC_OFFSET: usize = 64;
/// Maximum allowed B+tree depth.
pub const XFS_BTREE_MAXLEVELS: u16 = 9;
/// Null short-form sibling/block pointer.
pub const NULLAGBLOCK: u32 = 0xffff_ffff;
/// Null long-form sibling/block pointer.
pub const NULLFSBLOCK: u64 = 0xffff_ffff_ffff_ffff;
/// Hard ceiling on extents collected during a single `bmbt` walk, independent of `nextents`.
pub const MAX_BMBT_EXTENTS: usize = 65_536;
/// Hard ceiling on metadata blocks visited during a single `bmbt` walk.
pub const MAX_BMBT_BLOCKS: usize = 16_384;

/// Allocation B+tree record (`xfs_alloc_rec_t`, 8 bytes) used by `bnobt` and `cntbt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllocRec {
    /// Starting AG-relative block number.
    pub startblock: u32,
    /// Number of contiguous free blocks.
    pub blockcount: u32,
}

/// Inode B+tree record (`xfs_inobt_rec_t`, 16 bytes) used by `inobt` and `finobt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InobtRec {
    /// Starting AG-relative inode number (64-inode chunk aligned).
    pub startino: u32,
    /// Sparse chunk hole bitmap (16 x 4-inode granules).
    pub holemask: u16,
    /// Total allocated inodes in this chunk (up to 64).
    pub count: u8,
    /// Number of free inodes in this chunk (`<= 64`).
    pub freecount: u8,
    /// Free-inode bitmask (bit `i == 1` means inode `startino + i` is free).
    pub free_bitmap: u64,
}

impl InobtRec {
    /// Mask of physically present inode slots. A sparse hole is also set
    /// in the free bitmap, but no inode may be allocated in it.
    pub(crate) fn present(&self) -> u64 {
        let mut holes = self.holemask;
        let mut mask = u64::MAX;
        while holes != 0 {
            mask &= !(15u64 << (holes.trailing_zeros() * 4));
            holes &= holes - 1;
        }
        mask
    }

    /// Allocates the lowest-numbered free inode inside this chunk.
    ///
    /// Returns the AG-relative inode number if one is available.
    pub fn alloc_one(&mut self) -> Option<u32> {
        if self.freecount == 0 {
            return None;
        }
        let bit = (self.free_bitmap & self.present()).trailing_zeros();
        if bit >= 64 {
            return None;
        }
        self.free_bitmap &= !(1u64 << bit);
        self.freecount = self.freecount.saturating_sub(1);
        self.startino.checked_add(bit)
    }

    /// Marks the inode at `agino` as free inside this chunk.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if `agino` is outside this chunk or
    /// lies in a sparse hole, or [`XfsError::ExtentOverlap`] if it is already free.
    pub fn free_one(&mut self, agino: u32) -> Result<(), XfsError> {
        let rel = agino
            .checked_sub(self.startino)
            .ok_or(XfsError::InvalidGeometry)?;
        if rel >= 64 {
            return Err(XfsError::InvalidGeometry);
        }
        let mask = 1u64 << rel;
        if self.present() & mask == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        if (self.free_bitmap & mask) != 0 {
            return Err(XfsError::ExtentOverlap);
        }
        self.free_bitmap |= mask;
        self.freecount = self.freecount.saturating_add(1);
        Ok(())
    }

    /// Returns `true` if `agino` belongs to this chunk and is currently allocated.
    #[must_use]
    pub const fn is_allocated(&self, agino: u32) -> bool {
        if agino < self.startino {
            return false;
        }
        let rel = agino - self.startino;
        if rel >= 64 {
            return false;
        }
        self.holemask & (1 << (rel / 4)) == 0 && (self.free_bitmap & (1u64 << rel)) == 0
    }
}

/// Decoded short-form XFS v5 B+tree block header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShortBtreeHeader {
    /// Block magic (`AB3B`, `AB3C`, `IAB3`, `FIB3`).
    pub magic: u32,
    /// Tree level (`0` = leaf).
    pub level: u16,
    /// Number of records or key/ptr pairs stored in this block.
    pub numrecs: u16,
    /// Left sibling AG block (or [`NULLAGBLOCK`]).
    pub leftsib: u32,
    /// Right sibling AG block (or [`NULLAGBLOCK`]).
    pub rightsib: u32,
    /// Sector address of this block (`bb_blkno`).
    pub blkno: u64,
    /// Log sequence number (`bb_lsn`).
    pub lsn: u64,
    /// Filesystem UUID (`bb_uuid`).
    pub uuid: [u8; 16],
    /// Owning AG sequence number (`bb_owner`).
    pub owner: u32,
}

impl ShortBtreeHeader {
    /// Encodes a short-form v5 B+tree header into `buf[0..56]`.
    pub(crate) fn write_into(&self, buf: &mut [u8]) {
        buf[0..4].copy_from_slice(&self.magic.to_be_bytes());
        buf[4..6].copy_from_slice(&self.level.to_be_bytes());
        buf[6..8].copy_from_slice(&self.numrecs.to_be_bytes());
        buf[8..12].copy_from_slice(&self.leftsib.to_be_bytes());
        buf[12..16].copy_from_slice(&self.rightsib.to_be_bytes());
        buf[16..24].copy_from_slice(&self.blkno.to_be_bytes());
        buf[24..32].copy_from_slice(&self.lsn.to_be_bytes());
        buf[32..48].copy_from_slice(&self.uuid);
        buf[48..52].copy_from_slice(&self.owner.to_be_bytes());
    }

    /// Parses and CRC32C-verifies a short-form v5 B+tree block.
    ///
    /// # Errors
    /// Returns [`XfsError`] if buffer is short, magic/CRC/level mismatch, or `owner != expected_owner`.
    pub fn decode_and_verify(
        buf: &[u8],
        expected_magic: u32,
        expected_owner: u32,
        expected_uuid: &[u8; 16],
    ) -> Result<Self, XfsError> {
        if buf.len() < XFS_BTREE_SBLOCK_CRC_LEN {
            return Err(XfsError::BufferTooShort);
        }
        let magic = read_be_u32(buf, 0);
        if magic != expected_magic {
            return Err(XfsError::BadMagic);
        }
        if !xfs_check_crc(buf, XFS_BTREE_SBLOCK_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        let level = read_be_u16(buf, 4);
        if level >= XFS_BTREE_MAXLEVELS {
            return Err(XfsError::InvalidGeometry);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[32..48]);
        if &uuid != expected_uuid {
            return Err(XfsError::InvalidGeometry);
        }
        let owner = read_be_u32(buf, 48);
        if owner != expected_owner {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(Self {
            magic,
            level,
            numrecs: read_be_u16(buf, 6),
            leftsib: read_be_u32(buf, 8),
            rightsib: read_be_u32(buf, 12),
            blkno: read_be_u64(buf, 16),
            lsn: read_be_u64(buf, 24),
            uuid,
            owner,
        })
    }
}

// All unused space, including reserved header bytes, is covered by the CRC.
fn btree_block(blocksize: usize) -> Result<Vec<u8>, XfsError> {
    let mut buf = Vec::new();
    buf.try_reserve_exact(blocksize)
        .map_err(|_| XfsError::NoSpace)?;
    buf.resize(blocksize, 0);
    Ok(buf)
}

// A short tree uses different widths for leaf records and internal keys.
trait ShortRecord: Sized {
    const WIDTH: usize;
    const KEY_WIDTH: usize;
    fn write(&self, dst: &mut [u8]);
    fn read(src: &[u8]) -> Self;
}

impl ShortRecord for AllocRec {
    const WIDTH: usize = 8;
    const KEY_WIDTH: usize = 8;

    fn write(&self, dst: &mut [u8]) {
        dst[..4].copy_from_slice(&self.startblock.to_be_bytes());
        dst[4..].copy_from_slice(&self.blockcount.to_be_bytes());
    }

    fn read(src: &[u8]) -> Self {
        Self {
            startblock: read_be_u32(src, 0),
            blockcount: read_be_u32(src, 4),
        }
    }
}

impl ShortRecord for InobtRec {
    const WIDTH: usize = 16;
    const KEY_WIDTH: usize = 4;

    fn write(&self, dst: &mut [u8]) {
        dst[..4].copy_from_slice(&self.startino.to_be_bytes());
        dst[4..6].copy_from_slice(&self.holemask.to_be_bytes());
        dst[6] = self.count;
        dst[7] = self.freecount;
        dst[8..].copy_from_slice(&self.free_bitmap.to_be_bytes());
    }

    fn read(src: &[u8]) -> Self {
        Self {
            startino: read_be_u32(src, 0),
            holemask: read_be_u16(src, 4),
            count: src[6],
            freecount: src[7],
            free_bitmap: read_be_u64(src, 8),
        }
    }
}

fn short_leaf<R: ShortRecord>(
    blocksize: usize,
    magic: u32,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    agno: u32,
    recs: &[R],
) -> Result<Vec<u8>, XfsError> {
    let count = recs.len();
    let needed = XFS_BTREE_SBLOCK_CRC_LEN
        .checked_add(count.checked_mul(R::WIDTH).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if needed > blocksize || count > u16::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    let mut buf = btree_block(blocksize)?;
    let hdr = ShortBtreeHeader {
        magic,
        level: 0,
        numrecs: count as u16,
        leftsib: NULLAGBLOCK,
        rightsib: NULLAGBLOCK,
        blkno,
        lsn,
        uuid,
        owner: agno,
    };
    hdr.write_into(&mut buf);
    let slots = buf[XFS_BTREE_SBLOCK_CRC_LEN..needed].chunks_exact_mut(R::WIDTH);
    for (rec, slot) in recs.iter().zip(slots) {
        rec.write(slot);
    }
    if !xfs_write_crc(&mut buf, XFS_BTREE_SBLOCK_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

fn decode_short_leaf<R: ShortRecord>(
    buf: &[u8],
    magic: u32,
    agno: u32,
    uuid: &[u8; 16],
) -> Result<Vec<R>, XfsError> {
    let hdr = ShortBtreeHeader::decode_and_verify(buf, magic, agno, uuid)?;
    if hdr.level != 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let count = usize::from(hdr.numrecs);
    let slots = buf[XFS_BTREE_SBLOCK_CRC_LEN..].chunks_exact(R::WIDTH);
    if count > slots.len() {
        return Err(XfsError::BufferTooShort);
    }
    Ok(slots.take(count).map(R::read).collect())
}

/// Encodes a leaf `bmbt` (`BMA3`) long-form B+tree block with CRC32C.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if `extents` exceeds `blocksize`.
pub fn encode_bmbt_leaf(
    blocksize: usize,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    owner_ino: u64,
    extents: &[Extent],
) -> Result<Vec<u8>, XfsError> {
    let needed = XFS_BTREE_LBLOCK_CRC_LEN
        .checked_add(extents.len().checked_mul(16).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if needed > blocksize || extents.len() > u16::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    let mut buf = btree_block(blocksize)?;
    buf[0..4].copy_from_slice(&XFS_BMAP_CRC_MAGIC.to_be_bytes());
    buf[4..6].copy_from_slice(&0u16.to_be_bytes());
    buf[6..8].copy_from_slice(&(extents.len() as u16).to_be_bytes());
    buf[8..16].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
    buf[16..24].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
    buf[24..32].copy_from_slice(&blkno.to_be_bytes());
    buf[32..40].copy_from_slice(&lsn.to_be_bytes());
    buf[40..56].copy_from_slice(&uuid);
    buf[56..64].copy_from_slice(&owner_ino.to_be_bytes());
    for (i, ext) in extents.iter().enumerate() {
        let raw = ext.encode()?;
        let off = XFS_BTREE_LBLOCK_CRC_LEN + i * 16;
        buf[off..off + 16].copy_from_slice(&raw);
    }
    if !xfs_write_crc(&mut buf, XFS_BTREE_LBLOCK_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

/// Decodes and verifies a leaf `bmbt` (`BMA3`) block.
///
/// # Errors
/// Returns [`XfsError`] if CRC, magic, owner, UUID, or record bounds fail.
pub fn decode_bmbt_leaf(
    buf: &[u8],
    expected_owner_ino: u64,
    expected_uuid: &[u8; 16],
) -> Result<Vec<Extent>, XfsError> {
    verify_bmbt_header(buf, 0, expected_owner_ino, expected_uuid)?;
    decode_bmbt_records(buf)
}

fn verify_bmbt_header(
    buf: &[u8],
    expected_level: u16,
    expected_owner_ino: u64,
    expected_uuid: &[u8; 16],
) -> Result<(), XfsError> {
    if buf.len() < XFS_BTREE_LBLOCK_CRC_LEN {
        return Err(XfsError::BufferTooShort);
    }
    if read_be_u32(buf, 0) != XFS_BMAP_CRC_MAGIC {
        return Err(XfsError::BadMagic);
    }
    if !xfs_check_crc(buf, XFS_BTREE_LBLOCK_CRC_OFFSET) {
        return Err(XfsError::BadCrc);
    }
    let level = read_be_u16(buf, 4);
    if level != expected_level {
        return Err(XfsError::InvalidGeometry);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[40..56]);
    if &uuid != expected_uuid || read_be_u64(buf, 56) != expected_owner_ino {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(())
}

fn decode_bmbt_records(buf: &[u8]) -> Result<Vec<Extent>, XfsError> {
    let count = read_be_u16(buf, 6) as usize;
    let end = XFS_BTREE_LBLOCK_CRC_LEN
        .checked_add(count.checked_mul(16).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    let mut exts = Vec::new();
    exts.try_reserve_exact(count)
        .map_err(|_| XfsError::NoSpace)?;
    for i in 0..count {
        let off = XFS_BTREE_LBLOCK_CRC_LEN + i * 16;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&buf[off..off + 16]);
        exts.push(Extent::decode(raw)?);
    }
    Ok(exts)
}

/// A pending child and the first logical block its parent key promises.
struct BmbtChild {
    level: u16,
    key: u64,
    fsb: u64,
}

// Every pending subtree must contribute at least one of the inode's extents.
fn check_bmbt_count(count: usize, pending: usize, remaining: usize) -> Result<(), XfsError> {
    if count == 0 || count.checked_add(pending).is_none_or(|n| n > remaining) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(())
}

fn push_bmbt_children(
    pending: &mut Vec<BmbtChild>,
    slots: &[u8],
    count: usize,
    level: u16,
    parent_key: Option<u64>,
    remaining: usize,
) -> Result<(), XfsError> {
    // Both bmdr and BMA3 place pointers after all available key slots.
    let capacity = slots.len() / 16;
    check_bmbt_count(count, pending.len(), remaining)?;
    if count > capacity {
        return Err(XfsError::InvalidGeometry);
    }
    if parent_key.is_some_and(|key| key != read_be_u64(slots, 0)) {
        return Err(XfsError::InvalidGeometry);
    }
    pending.try_reserve(count).map_err(|_| XfsError::NoSpace)?;
    // Reverse insertion makes the iterative traversal visit leaves in file order.
    let mut upper = 1u64 << 54;
    for i in (0..count).rev() {
        let key = read_be_u64(slots, i * 8);
        if key >= upper {
            return Err(XfsError::InvalidGeometry);
        }
        upper = key;
        pending.push(BmbtChild {
            level: level - 1,
            key,
            fsb: read_be_u64(slots, (capacity + i) * 8),
        });
    }
    Ok(())
}

/// Reads the complete data-fork BMBT without modifying any on-disk blocks.
#[allow(dead_code)]
pub(crate) fn read_bmbt<D: XfsBlockDevice>(
    dev: &D,
    sb: &Superblock,
    agblklog: u8,
    root: &[u8],
    ino: u64,
    uuid: &[u8; 16],
    nextents: u32,
) -> Result<Vec<Extent>, XfsError> {
    walk_bmbt_inner(dev, sb, agblklog, root, ino, uuid, nextents, false).map(|(exts, _)| exts)
}

#[allow(dead_code)]
pub(crate) fn walk_bmbt<D: XfsBlockDevice>(
    dev: &D,
    sb: &Superblock,
    agblklog: u8,
    root: &[u8],
    ino: u64,
    uuid: &[u8; 16],
    nextents: u32,
) -> Result<(Vec<Extent>, Vec<u64>), XfsError> {
    walk_bmbt_inner(dev, sb, agblklog, root, ino, uuid, nextents, true)
}

#[allow(clippy::too_many_arguments)]
fn walk_bmbt_inner<D: XfsBlockDevice>(
    dev: &D,
    sb: &Superblock,
    agblklog: u8,
    root: &[u8],
    ino: u64,
    uuid: &[u8; 16],
    nextents: u32,
    collect_visited: bool,
) -> Result<(Vec<Extent>, Vec<u64>), XfsError> {
    let expected = usize::try_from(nextents).map_err(|_| XfsError::NoSpace)?;
    if expected > MAX_BMBT_EXTENTS {
        return Err(XfsError::NoSpace);
    }
    let reader = BmbtReader {
        dev,
        sb,
        agblklog,
        ino,
        uuid,
    };
    let mut pending = reader.root_children(root, expected)?;
    let mut visited = BTreeSet::new();
    let mut buf = btree_block(sb.blocksize as usize)?;
    let mut out = Vec::new();
    let mut logical_end = 0u64;
    while let Some(child) = pending.pop() {
        reader.read_child(&child, &mut visited, &mut buf)?;
        let count = usize::from(read_be_u16(&buf, 6));
        let remaining = expected
            .checked_sub(out.len())
            .ok_or(XfsError::InvalidGeometry)?;
        if child.level > 0 {
            push_bmbt_children(
                &mut pending,
                &buf[XFS_BTREE_LBLOCK_CRC_LEN..],
                count,
                child.level,
                Some(child.key),
                remaining,
            )?;
        } else {
            check_bmbt_count(count, pending.len(), remaining)?;
            reader.append_leaf(&buf, child.key, &mut out, &mut logical_end)?;
        }
    }
    if out.len() != expected {
        return Err(XfsError::InvalidGeometry);
    }
    let blocks = if collect_visited {
        let mut list = Vec::new();
        list.try_reserve_exact(visited.len())
            .map_err(|_| XfsError::NoSpace)?;
        list.extend(visited);
        list
    } else {
        Vec::new()
    };
    Ok((out, blocks))
}

struct BmbtReader<'a, D> {
    dev: &'a D,
    sb: &'a Superblock,
    agblklog: u8,
    ino: u64,
    uuid: &'a [u8; 16],
}

impl<D: XfsBlockDevice> BmbtReader<'_, D> {
    fn root_children(&self, root: &[u8], expected: usize) -> Result<Vec<BmbtChild>, XfsError> {
        if root.len() < 4 {
            return Err(XfsError::BufferTooShort);
        }
        let level = read_be_u16(root, 0);
        if !(1..XFS_BTREE_MAXLEVELS).contains(&level) {
            return Err(XfsError::InvalidGeometry);
        }
        let sb = self.sb;
        if sb.agblocks < 2 || u32::from(self.agblklog) != 32 - (sb.agblocks - 1).leading_zeros() {
            return Err(XfsError::InvalidGeometry);
        }
        if !sb.blocksize.is_power_of_two()
            || !(XFS_MIN_BLOCKSIZE..=XFS_MAX_BLOCKSIZE).contains(&sb.blocksize)
        {
            return Err(XfsError::InvalidGeometry);
        }
        let mut pending = Vec::new();
        push_bmbt_children(
            &mut pending,
            &root[4..],
            usize::from(read_be_u16(root, 2)),
            level,
            None,
            expected,
        )?;
        Ok(pending)
    }

    // An XFS fsblock encodes (AG number, AG block). Padding between
    // non-power-of-two AGs is not addressable, and the final AG can be short.
    fn byte_offset(&self, fsb: u64, blocks: u32) -> Result<u64, XfsError> {
        if blocks == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        let ag = fsb >> self.agblklog;
        let rel = fsb & ((1u64 << self.agblklog) - 1);
        let width = u64::from(self.sb.agblocks);
        let len = u64::from(blocks);
        let rel_end = rel.checked_add(len).ok_or(XfsError::Overflow)?;
        if ag >= u64::from(self.sb.agcount) || rel == 0 || rel_end > width {
            return Err(XfsError::InvalidGeometry);
        }
        let start = ag
            .checked_mul(width)
            .and_then(|base| base.checked_add(rel))
            .ok_or(XfsError::Overflow)?;
        let end = start.checked_add(len).ok_or(XfsError::Overflow)?;
        if end > self.sb.dblocks {
            return Err(XfsError::InvalidGeometry);
        }
        let bs = u64::from(self.sb.blocksize);
        let end_bytes = end.checked_mul(bs).ok_or(XfsError::Overflow)?;
        if end_bytes > self.dev.size_bytes() {
            return Err(XfsError::InvalidGeometry);
        }
        start.checked_mul(bs).ok_or(XfsError::Overflow)
    }

    fn read_child(
        &self,
        child: &BmbtChild,
        visited: &mut BTreeSet<u64>,
        buf: &mut [u8],
    ) -> Result<(), XfsError> {
        if visited.len() >= MAX_BMBT_BLOCKS {
            return Err(XfsError::NoSpace);
        }
        let offset = self.byte_offset(child.fsb, 1)?;
        if !visited.insert(child.fsb) {
            return Err(XfsError::InvalidGeometry);
        }
        self.dev.read_bytes(offset, buf)?;
        verify_bmbt_header(buf, child.level, self.ino, self.uuid)?;
        if read_be_u64(buf, 24) != offset / 512 {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(())
    }

    fn append_leaf(
        &self,
        buf: &[u8],
        key: u64,
        out: &mut Vec<Extent>,
        logical_end: &mut u64,
    ) -> Result<(), XfsError> {
        let leaf = decode_bmbt_records(buf)?;
        if leaf.is_empty() || leaf[0].start_off != key {
            return Err(XfsError::InvalidGeometry);
        }
        out.try_reserve(leaf.len()).map_err(|_| XfsError::NoSpace)?;
        for extent in leaf {
            if extent.block_count == 0 {
                return Err(XfsError::InvalidGeometry);
            }
            self.byte_offset(extent.start_block, extent.block_count)?;
            if extent.start_off < *logical_end {
                return Err(XfsError::ExtentOverlap);
            }
            let next_end = extent
                .start_off
                .checked_add(u64::from(extent.block_count))
                .ok_or(XfsError::Overflow)?;
            if next_end > 1u64 << 54 {
                return Err(XfsError::InvalidGeometry);
            }
            *logical_end = next_end;
            out.push(extent);
        }
        Ok(())
    }
}

fn short_children(
    buf: &[u8],
    magic: u32,
    agno: u32,
    uuid: &[u8; 16],
    blocksize: usize,
    key: usize,
) -> Result<(u16, Vec<u32>), XfsError> {
    if blocksize != buf.len() {
        return Err(XfsError::InvalidGeometry);
    }
    let hdr = ShortBtreeHeader::decode_and_verify(buf, magic, agno, uuid)?;
    let capacity = (blocksize - XFS_BTREE_SBLOCK_CRC_LEN) / (key + 4);
    let count = usize::from(hdr.numrecs);
    if hdr.level == 0 || count == 0 || count > capacity {
        return Err(XfsError::InvalidGeometry);
    }
    let first = XFS_BTREE_SBLOCK_CRC_LEN + capacity * key;
    let children = (0..count)
        .map(|i| read_be_u32(buf, first + i * 4))
        .collect();
    Ok((hdr.level, children))
}

// Keep the public functions monomorphic, including pointer decoders whose
// return type alone cannot distinguish the two key layouts.
macro_rules! short_tree_codec {
    ($record:ty, $encode:ident, $decode:ident, $ptrs:ident, $trees:literal) => {
        #[doc = concat!("Encodes a ", $trees, " leaf block with CRC32C.")]
        ///
        /// # Errors
        /// Returns [`XfsError::NoSpace`] if the records do not fit.
        pub fn $encode(
            blocksize: usize,
            magic: u32,
            blkno: u64,
            lsn: u64,
            uuid: [u8; 16],
            agno: u32,
            recs: &[$record],
        ) -> Result<Vec<u8>, XfsError> {
            short_leaf(blocksize, magic, blkno, lsn, uuid, agno, recs)
        }

        #[doc = concat!("Decodes and verifies a ", $trees, " leaf block.")]
        ///
        /// # Errors
        /// Returns [`XfsError`] if the header or record bounds are invalid.
        pub fn $decode(
            buf: &[u8],
            expected_magic: u32,
            expected_agno: u32,
            expected_uuid: &[u8; 16],
        ) -> Result<Vec<$record>, XfsError> {
            decode_short_leaf(buf, expected_magic, expected_agno, expected_uuid)
        }

        #[doc = concat!("Decodes ", $trees, " child pointers from an internal block.")]
        ///
        /// # Errors
        /// Returns [`XfsError`] if the header or pointer bounds are invalid.
        pub fn $ptrs(
            buf: &[u8],
            expected_magic: u32,
            expected_agno: u32,
            expected_uuid: &[u8; 16],
            blocksize: usize,
        ) -> Result<(u16, Vec<u32>), XfsError> {
            short_children(
                buf,
                expected_magic,
                expected_agno,
                expected_uuid,
                blocksize,
                <$record>::KEY_WIDTH,
            )
        }
    };
}

short_tree_codec!(
    AllocRec,
    encode_alloc_btree_leaf,
    decode_alloc_btree_leaf,
    decode_alloc_btree_ptrs,
    "`bnobt`/`cntbt`"
);
short_tree_codec!(
    InobtRec,
    encode_inobt_leaf,
    decode_inobt_leaf,
    decode_inobt_ptrs,
    "`inobt`/`finobt`"
);

/// Pure helper checking that `bnobt` records are strictly sorted and non-overlapping.
#[must_use]
pub fn alloc_recs_valid_bnobt(recs: &[AllocRec]) -> bool {
    let mut prev_end: Option<u64> = None;
    for r in recs {
        if r.blockcount == 0 {
            return false;
        }
        let s = u64::from(r.startblock);
        // Both components are u32, so the exclusive end fits in u64.
        let e = s + u64::from(r.blockcount);
        if let Some(pe) = prev_end
            && s < pe
        {
            return false;
        }
        prev_end = Some(e);
    }
    true
}

/// Sorts `bnobt` records into canonical `cntbt` order `(blockcount, startblock)`.
#[must_use]
pub fn to_cntbt_order(bnobt: &[AllocRec]) -> Vec<AllocRec> {
    let mut out = bnobt.to_vec();
    out.sort_by_key(|r| (r.blockcount, r.startblock));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn btree_leaf_roundtrips_and_crc_tamper_rejected() {
        let uuid = [7u8; 16];
        let bno = alloc::vec![
            AllocRec {
                startblock: 10,
                blockcount: 50,
            },
            AllocRec {
                startblock: 100,
                blockcount: 20,
            },
        ];
        assert!(alloc_recs_valid_bnobt(&bno));
        let mut raw =
            encode_alloc_btree_leaf(4096, XFS_ABTB_CRC_MAGIC, 8, 1, uuid, 0, &bno).unwrap();
        assert_eq!(
            decode_alloc_btree_leaf(&raw, XFS_ABTB_CRC_MAGIC, 0, &uuid).unwrap(),
            bno
        );
        raw[60] ^= 1;
        assert_eq!(
            decode_alloc_btree_leaf(&raw, XFS_ABTB_CRC_MAGIC, 0, &uuid),
            Err(XfsError::BadCrc)
        );

        let mut irec = InobtRec {
            startino: 64,
            holemask: 0,
            count: 64,
            freecount: 64,
            free_bitmap: u64::MAX,
        };
        assert_eq!(irec.alloc_one(), Some(64));
        assert_eq!(irec.freecount, 63);
        assert!(irec.is_allocated(64));
        assert!(!irec.is_allocated(65));
        irec.free_one(64).unwrap();
        assert_eq!(irec.freecount, 64);
        assert_eq!(irec.free_one(64), Err(XfsError::ExtentOverlap));

        let raw_i = encode_inobt_leaf(4096, XFS_IBT_CRC_MAGIC, 24, 1, uuid, 0, &[irec]).unwrap();
        assert_eq!(
            decode_inobt_leaf(&raw_i, XFS_IBT_CRC_MAGIC, 0, &uuid).unwrap(),
            alloc::vec![irec]
        );
    }

    #[test]
    fn sparse_inobt_holemask_prevents_hole_allocation_and_free() {
        let mut irec = InobtRec {
            startino: 64,
            holemask: 0b0001,
            count: 60,
            freecount: 60,
            free_bitmap: u64::MAX,
        };
        assert!(!irec.is_allocated(64));
        assert_eq!(irec.free_one(64), Err(XfsError::InvalidGeometry));
        assert_eq!(irec.alloc_one(), Some(68));
        assert!(irec.is_allocated(68));
    }
}

#[cfg(test)]
mod bmbt_tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;
    use crate::extent::ExtentState;

    const UUID: [u8; 16] = [9; 16];
    const INO: u64 = 128;

    fn extent(start_off: u64, start_block: u64) -> Extent {
        Extent {
            state: ExtentState::Normal,
            start_off,
            start_block,
            block_count: 2,
        }
    }

    fn branch(buf: &mut [u8], level: u16, children: &[(u64, u64)]) {
        let header = if buf.len() == 1024 {
            XFS_BTREE_LBLOCK_CRC_LEN
        } else {
            4
        };
        let off = if header == 4 { 0 } else { 4 };
        buf[off..off + 2].copy_from_slice(&level.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&(children.len() as u16).to_be_bytes());
        let ptr = header + (buf.len() - header) / 16 * 8;
        for (i, (key, fsb)) in children.iter().enumerate() {
            buf[header + i * 8..header + i * 8 + 8].copy_from_slice(&key.to_be_bytes());
            buf[ptr + i * 8..ptr + i * 8 + 8].copy_from_slice(&fsb.to_be_bytes());
        }
    }

    fn put(dev: &mut MemBlockDevice, block: u64, mut buf: Vec<u8>) {
        assert!(xfs_write_crc(&mut buf, XFS_BTREE_LBLOCK_CRC_OFFSET));
        dev.write_bytes(block * 1024, &buf).unwrap();
    }

    fn block_data(block: u64, records: &[Extent]) -> Vec<u8> {
        encode_bmbt_leaf(1024, block * 2, 0, UUID, INO, records).unwrap()
    }

    fn inode_root<const N: usize>(level: u16, children: &[(u64, u64)]) -> [u8; N] {
        let mut root = [0; N];
        branch(&mut root, level, children);
        root
    }

    fn leaves() -> [(u64, u64); 2] {
        // AG 1 starts at physical block 24 but encoded fsblock 32.
        [(1, 9), (6, 40)]
    }

    fn tree() -> (MemBlockDevice, [u8; 52]) {
        let mut dev = MemBlockDevice::new(44 * 1024);
        let root = inode_root(2, &[(1, 8)]);
        let mut node = block_data(8, &[]);
        branch(&mut node, 1, &leaves());
        put(&mut dev, 8, node);
        for (block, rec) in [(9, extent(1, 12)), (32, extent(6, 45))] {
            put(&mut dev, block, block_data(block, &[rec]));
        }
        (dev, root)
    }

    fn read(dev: &MemBlockDevice, root: &[u8], count: u32) -> Result<Vec<Extent>, XfsError> {
        let mut sb = Superblock::new(1024, 512, 2, 24).unwrap();
        sb.dblocks = 44;
        read_bmbt(dev, &sb, 5, root, INO, &UUID, count)
    }

    #[path = "edges.rs"]
    mod edges;

    #[test]
    fn reads_multilevel_and_single_level_in_file_order() {
        let (dev, mut root) = tree();
        let expected = alloc::vec![extent(1, 12), extent(6, 45)];
        assert_eq!(&root[12..28], &[0; 16]);
        assert_eq!(read_be_u64(&root, 28), 8);
        assert_eq!(read_be_u64(&dev.as_slice()[8192..], 32), 0);
        assert_eq!(read(&dev, &root, 2).unwrap(), expected);
        branch(&mut root, 1, &leaves());
        assert_eq!(read(&dev, &root, 2).unwrap(), expected);
    }

    #[test]
    fn rejects_bad_levels_and_counts_before_child_io() {
        let (dev, mut root) = tree();
        assert_eq!(read(&dev, &root[..3], 2), Err(XfsError::BufferTooShort));
        let blank = MemBlockDevice::new(dev.as_slice().len());
        for (count, error) in [
            (0, XfsError::InvalidGeometry),
            (1, XfsError::BadMagic),
            (3, XfsError::BadMagic),
        ] {
            assert_eq!(read(&blank, &root, count), Err(error));
            assert_eq!(read(&dev, &root, count), Err(XfsError::InvalidGeometry));
        }
        for level in [0u16, XFS_BTREE_MAXLEVELS] {
            root[..2].copy_from_slice(&level.to_be_bytes());
            assert_eq!(read(&blank, &root, 2), Err(XfsError::InvalidGeometry));
        }
        for level in [1u16, 3] {
            root[..2].copy_from_slice(&level.to_be_bytes());
            assert_eq!(read(&blank, &root, 2), Err(XfsError::BadMagic));
            assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
        }
    }

    #[test]
    fn rejects_bad_keys_and_addresses() {
        let (dev, mut root) = tree();
        for ptr in [0, 24, 52, 64, NULLFSBLOCK] {
            root[28..36].copy_from_slice(&ptr.to_be_bytes());
            assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
        }
        branch(&mut root, 2, &[(2, 8)]);
        assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));

        branch(&mut root, 1, &leaves());
        let blank = MemBlockDevice::new(dev.as_slice().len());
        assert_eq!(read(&blank, &root, 2), Err(XfsError::BadMagic));
        root[4..20].rotate_left(8);
        assert_eq!(read(&blank, &root, 2), Err(XfsError::InvalidGeometry));
    }

    #[test]
    fn rejects_bad_crc_identity_cycles_and_shared_children() {
        let (mut dev, root) = tree();
        let original = dev.as_slice()[8192..9216].to_vec();
        dev.write_bytes(8192 + 500, &[1]).unwrap();
        assert_eq!(read(&dev, &root, 2), Err(XfsError::BadCrc));
        for off in [24, 40, 56] {
            let mut buf = original.clone();
            buf[off] ^= 1;
            put(&mut dev, 8, buf);
            assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
        }
        for ptr in [8u64, 9] {
            let mut buf = original.clone();
            buf[552..560].copy_from_slice(&ptr.to_be_bytes());
            put(&mut dev, 8, buf);
            assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
        }
    }

    #[test]
    fn rejects_extent_overrun_and_overlap_between_leaves() {
        let (mut dev, root) = tree();
        let first = read(&dev, &root, 2).unwrap().remove(0);
        for start_block in [23, 51] {
            let rec = Extent {
                start_block,
                ..first
            };
            put(&mut dev, 9, block_data(9, &[rec]));
            assert_eq!(read(&dev, &root, 2), Err(XfsError::InvalidGeometry));
        }
        let long = Extent {
            block_count: 6,
            ..first
        };
        put(&mut dev, 9, block_data(9, &[long]));
        assert_eq!(read(&dev, &root, 2), Err(XfsError::ExtentOverlap));
    }
}
