//! On-disk XFS v5 B+tree codecs (`bnobt`, `cntbt`, `inobt`, `finobt`, `bmbt`) with CRC32C.

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::extent::Extent;
use crate::sb::{read_be_u16, read_be_u32, read_be_u64};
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
    /// Allocates the lowest-numbered free inode inside this chunk.
    ///
    /// Returns the AG-relative inode number if one is available.
    pub fn alloc_one(&mut self) -> Option<u32> {
        if self.freecount == 0 || self.free_bitmap == 0 {
            return None;
        }
        let bit = self.free_bitmap.trailing_zeros();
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
    /// [`XfsError::ExtentOverlap`] if it is already marked free.
    pub fn free_one(&mut self, agino: u32) -> Result<(), XfsError> {
        let rel = agino
            .checked_sub(self.startino)
            .ok_or(XfsError::InvalidGeometry)?;
        if rel >= 64 {
            return Err(XfsError::InvalidGeometry);
        }
        let mask = 1u64 << rel;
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
        (self.free_bitmap & (1u64 << rel)) == 0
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
    fn write_into(&self, buf: &mut [u8]) {
        buf[0..4].copy_from_slice(&self.magic.to_be_bytes());
        buf[4..6].copy_from_slice(&self.level.to_be_bytes());
        buf[6..8].copy_from_slice(&self.numrecs.to_be_bytes());
        buf[8..12].copy_from_slice(&self.leftsib.to_be_bytes());
        buf[12..16].copy_from_slice(&self.rightsib.to_be_bytes());
        buf[16..24].copy_from_slice(&self.blkno.to_be_bytes());
        buf[24..32].copy_from_slice(&self.lsn.to_be_bytes());
        buf[32..48].copy_from_slice(&self.uuid);
        buf[48..52].copy_from_slice(&self.owner.to_be_bytes());
        // bytes 52..56 are bb_crc (written by xfs_write_crc)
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

/// Encodes a leaf `bnobt` (`AB3B`) or `cntbt` (`AB3C`) block with CRC32C.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if `recs` exceeds `blocksize`.
pub fn encode_alloc_btree_leaf(
    blocksize: usize,
    magic: u32,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    agno: u32,
    recs: &[AllocRec],
) -> Result<Vec<u8>, XfsError> {
    let needed = XFS_BTREE_SBLOCK_CRC_LEN
        .checked_add(recs.len().checked_mul(8).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if needed > blocksize || recs.len() > u16::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    let mut buf = alloc::vec![0u8; blocksize];
    let hdr = ShortBtreeHeader {
        magic,
        level: 0,
        numrecs: recs.len() as u16,
        leftsib: NULLAGBLOCK,
        rightsib: NULLAGBLOCK,
        blkno,
        lsn,
        uuid,
        owner: agno,
    };
    hdr.write_into(&mut buf);
    for (i, rec) in recs.iter().enumerate() {
        let off = XFS_BTREE_SBLOCK_CRC_LEN + i * 8;
        buf[off..off + 4].copy_from_slice(&rec.startblock.to_be_bytes());
        buf[off + 4..off + 8].copy_from_slice(&rec.blockcount.to_be_bytes());
    }
    if !xfs_write_crc(&mut buf, XFS_BTREE_SBLOCK_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

/// Decodes and verifies a leaf `bnobt` or `cntbt` block.
///
/// # Errors
/// Returns [`XfsError`] if CRC, magic, owner, UUID, or record bounds fail.
pub fn decode_alloc_btree_leaf(
    buf: &[u8],
    expected_magic: u32,
    expected_agno: u32,
    expected_uuid: &[u8; 16],
) -> Result<Vec<AllocRec>, XfsError> {
    let hdr =
        ShortBtreeHeader::decode_and_verify(buf, expected_magic, expected_agno, expected_uuid)?;
    if hdr.level != 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let count = hdr.numrecs as usize;
    let end = XFS_BTREE_SBLOCK_CRC_LEN
        .checked_add(count.checked_mul(8).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    let mut recs = Vec::with_capacity(count);
    for i in 0..count {
        let off = XFS_BTREE_SBLOCK_CRC_LEN + i * 8;
        recs.push(AllocRec {
            startblock: read_be_u32(buf, off),
            blockcount: read_be_u32(buf, off + 4),
        });
    }
    Ok(recs)
}

/// Encodes a leaf `inobt` (`IAB3`) or `finobt` (`FIB3`) block with CRC32C.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if `recs` exceeds `blocksize`.
pub fn encode_inobt_leaf(
    blocksize: usize,
    magic: u32,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    agno: u32,
    recs: &[InobtRec],
) -> Result<Vec<u8>, XfsError> {
    let needed = XFS_BTREE_SBLOCK_CRC_LEN
        .checked_add(recs.len().checked_mul(16).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if needed > blocksize || recs.len() > u16::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    let mut buf = alloc::vec![0u8; blocksize];
    let hdr = ShortBtreeHeader {
        magic,
        level: 0,
        numrecs: recs.len() as u16,
        leftsib: NULLAGBLOCK,
        rightsib: NULLAGBLOCK,
        blkno,
        lsn,
        uuid,
        owner: agno,
    };
    hdr.write_into(&mut buf);
    for (i, rec) in recs.iter().enumerate() {
        let off = XFS_BTREE_SBLOCK_CRC_LEN + i * 16;
        buf[off..off + 4].copy_from_slice(&rec.startino.to_be_bytes());
        buf[off + 4..off + 6].copy_from_slice(&rec.holemask.to_be_bytes());
        buf[off + 6] = rec.count;
        buf[off + 7] = rec.freecount;
        buf[off + 8..off + 16].copy_from_slice(&rec.free_bitmap.to_be_bytes());
    }
    if !xfs_write_crc(&mut buf, XFS_BTREE_SBLOCK_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

/// Decodes and verifies a leaf `inobt` or `finobt` block.
///
/// # Errors
/// Returns [`XfsError`] if CRC, magic, owner, UUID, or record bounds fail.
pub fn decode_inobt_leaf(
    buf: &[u8],
    expected_magic: u32,
    expected_agno: u32,
    expected_uuid: &[u8; 16],
) -> Result<Vec<InobtRec>, XfsError> {
    let hdr =
        ShortBtreeHeader::decode_and_verify(buf, expected_magic, expected_agno, expected_uuid)?;
    if hdr.level != 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let count = hdr.numrecs as usize;
    let end = XFS_BTREE_SBLOCK_CRC_LEN
        .checked_add(count.checked_mul(16).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    let mut recs = Vec::with_capacity(count);
    for i in 0..count {
        let off = XFS_BTREE_SBLOCK_CRC_LEN + i * 16;
        recs.push(InobtRec {
            startino: read_be_u32(buf, off),
            holemask: read_be_u16(buf, off + 4),
            count: buf[off + 6],
            freecount: buf[off + 7],
            free_bitmap: read_be_u64(buf, off + 8),
        });
    }
    Ok(recs)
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
    let mut buf = alloc::vec![0u8; blocksize];
    buf[0..4].copy_from_slice(&XFS_BMAP_CRC_MAGIC.to_be_bytes());
    buf[4..6].copy_from_slice(&0u16.to_be_bytes()); // level = 0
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
    if level != 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[40..56]);
    if &uuid != expected_uuid || read_be_u64(buf, 56) != expected_owner_ino {
        return Err(XfsError::InvalidGeometry);
    }
    let count = read_be_u16(buf, 6) as usize;
    let end = XFS_BTREE_LBLOCK_CRC_LEN
        .checked_add(count.checked_mul(16).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if end > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    let mut exts = Vec::with_capacity(count);
    for i in 0..count {
        let off = XFS_BTREE_LBLOCK_CRC_LEN + i * 16;
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&buf[off..off + 16]);
        exts.push(Extent::decode(raw)?);
    }
    Ok(exts)
}

/// Decodes a `bnobt`/`cntbt` child pointer list from an internal (level > 0) short-form block.
///
/// # Errors
/// Returns [`XfsError`] if CRC, magic, owner, UUID, or level checks fail.
pub fn decode_alloc_btree_ptrs(
    buf: &[u8],
    expected_magic: u32,
    expected_agno: u32,
    expected_uuid: &[u8; 16],
    blocksize: usize,
) -> Result<(u16, Vec<u32>), XfsError> {
    let hdr =
        ShortBtreeHeader::decode_and_verify(buf, expected_magic, expected_agno, expected_uuid)?;
    if hdr.level == 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let usable = blocksize
        .checked_sub(XFS_BTREE_SBLOCK_CRC_LEN)
        .ok_or(XfsError::InvalidGeometry)?;
    // Each key is 8 bytes and each ptr is 4 bytes (12 bytes per slot).
    let maxrecs = usable / 12;
    let numrecs = hdr.numrecs as usize;
    if numrecs > maxrecs {
        return Err(XfsError::InvalidGeometry);
    }
    let ptrs_off = XFS_BTREE_SBLOCK_CRC_LEN + maxrecs * 8;
    let mut ptrs = Vec::with_capacity(numrecs);
    for i in 0..numrecs {
        ptrs.push(read_be_u32(buf, ptrs_off + i * 4));
    }
    Ok((hdr.level, ptrs))
}

/// Decodes an `inobt`/`finobt` child pointer list from an internal (level > 0) short-form block.
///
/// # Errors
/// Returns [`XfsError`] if CRC, magic, owner, UUID, or level checks fail.
pub fn decode_inobt_ptrs(
    buf: &[u8],
    expected_magic: u32,
    expected_agno: u32,
    expected_uuid: &[u8; 16],
    blocksize: usize,
) -> Result<(u16, Vec<u32>), XfsError> {
    let hdr =
        ShortBtreeHeader::decode_and_verify(buf, expected_magic, expected_agno, expected_uuid)?;
    if hdr.level == 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let usable = blocksize
        .checked_sub(XFS_BTREE_SBLOCK_CRC_LEN)
        .ok_or(XfsError::InvalidGeometry)?;
    // Each key is 4 bytes and each ptr is 4 bytes (8 bytes per slot).
    let maxrecs = usable / 8;
    let numrecs = hdr.numrecs as usize;
    if numrecs > maxrecs {
        return Err(XfsError::InvalidGeometry);
    }
    let ptrs_off = XFS_BTREE_SBLOCK_CRC_LEN + maxrecs * 4;
    let mut ptrs = Vec::with_capacity(numrecs);
    for i in 0..numrecs {
        ptrs.push(read_be_u32(buf, ptrs_off + i * 4));
    }
    Ok((hdr.level, ptrs))
}

/// Pure helper checking that `bnobt` records are strictly sorted and non-overlapping.
#[must_use]
pub fn alloc_recs_valid_bnobt(recs: &[AllocRec]) -> bool {
    let mut prev_end: Option<u64> = None;
    for r in recs {
        if r.blockcount == 0 {
            return false;
        }
        let s = u64::from(r.startblock);
        let Some(e) = s.checked_add(u64::from(r.blockcount)) else {
            return false;
        };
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
}
