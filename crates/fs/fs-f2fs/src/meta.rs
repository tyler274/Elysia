//! F2FS metadata tables (`NAT`, `SIT`, `SSA`) and 6-log segment allocator.

use alloc::vec;
use alloc::vec::Vec;

use crate::block_dev::DiscardRange;
use crate::error::{F2fsError, Result};
use crate::sb::{F2FS_BLKSIZE, F2FS_BLOCKS_PER_SEG, NULL_ADDR, Superblock};

/// Encoded byte size of one `F2fsNatEntry`.
pub const NAT_ENTRY_SIZE: usize = 9;
/// Maximum `F2fsNatEntry` records stored per 4 KiB NAT block.
pub const NAT_ENTRY_PER_BLOCK: usize = F2FS_BLKSIZE / NAT_ENTRY_SIZE; // 455

/// Encoded byte size of one `F2fsSitEntry`.
pub const SIT_ENTRY_SIZE: usize = 74;
/// Maximum `F2fsSitEntry` records stored per 4 KiB SIT block.
pub const SIT_ENTRY_PER_BLOCK: usize = F2FS_BLKSIZE / SIT_ENTRY_SIZE; // 55
/// Valid-block bitmap bytes per segment (`512 / 8 = 64`).
pub const SIT_VBLOCK_MAP_SIZE: usize = 64;

/// Encoded byte size of one `F2fsSummary` record.
pub const SUMMARY_SIZE: usize = 7;
/// Number of summary records in one 4 KiB SSA block (one per block in segment).
pub const ENTRIES_IN_SUM: usize = 512;
/// Byte offset of summary footer inside an SSA block.
pub const SUM_FOOTER_OFFSET: usize = ENTRIES_IN_SUM * SUMMARY_SIZE; // 3584

/// Segment temperature classification for F2FS's 6 active append logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum CursegType {
    /// Directory data blocks and small frequently-updated data.
    HotData = 0,
    /// Regular file data blocks.
    WarmData = 1,
    /// Large/archival/multimedia data blocks and GCed data.
    ColdData = 2,
    /// Direct node blocks belonging to directories.
    HotNode = 3,
    /// Direct node blocks belonging to regular files (fsync roll-forward chain).
    WarmNode = 4,
    /// Indirect and double-indirect node blocks.
    ColdNode = 5,
}

/// One Node Address Table entry mapping a `nid` to its owning `ino` and physical block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NatEntry {
    /// NAT entry version counter (incremented when a NID is recycled).
    pub version: u8,
    /// Owning inode number (`ino == nid` for inode blocks).
    pub ino: u32,
    /// Physical 4 KiB block address (`NULL_ADDR` when free).
    pub block_addr: u32,
}

impl NatEntry {
    /// Decodes a 9-byte NAT entry from `src`.
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < NAT_ENTRY_SIZE {
            return Err(F2fsError::BufferTooShort);
        }
        Ok(Self {
            version: src[0],
            ino: u32::from_le_bytes([src[1], src[2], src[3], src[4]]),
            block_addr: u32::from_le_bytes([src[5], src[6], src[7], src[8]]),
        })
    }

    /// Encodes this entry into 9 bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; NAT_ENTRY_SIZE] {
        let i = self.ino.to_le_bytes();
        let b = self.block_addr.to_le_bytes();
        [self.version, i[0], i[1], i[2], i[3], b[0], b[1], b[2], b[3]]
    }
}

/// One Segment Information Table entry tracking valid blocks inside a main segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SitEntry {
    /// Packed `vblocks` (low 10 bits: 0..=512) and segment type (bits 10..16).
    pub vblocks_raw: u16,
    /// 512-bit valid-block bitmap (bit `k` is MSB-first per F2FS spec: `valid_map[k/8] & (0x80 >> (k%8))`).
    pub valid_map: [u8; SIT_VBLOCK_MAP_SIZE],
    /// Last modification time of this segment.
    pub mtime: u64,
}

impl Default for SitEntry {
    fn default() -> Self {
        Self {
            vblocks_raw: 0,
            valid_map: [0u8; SIT_VBLOCK_MAP_SIZE],
            mtime: 0,
        }
    }
}

impl SitEntry {
    /// Mask extracting the valid block count (0..=512).
    pub const VBLOCKS_MASK: u16 = 0x03FF;
    /// Shift for segment log type stored in upper 6 bits of `vblocks_raw`.
    pub const TYPE_SHIFT: u32 = 10;

    /// Returns the number of valid blocks recorded for this segment.
    #[inline]
    #[must_use]
    pub const fn valid_blocks(&self) -> u16 {
        self.vblocks_raw & Self::VBLOCKS_MASK
    }

    /// Returns the segment type stored in the upper bits of `vblocks_raw`.
    #[inline]
    #[must_use]
    pub const fn seg_type(&self) -> u8 {
        (self.vblocks_raw >> Self::TYPE_SHIFT) as u8
    }

    /// Sets the segment type while preserving the valid block count.
    pub fn set_seg_type(&mut self, seg_type: u8) {
        self.vblocks_raw =
            (self.vblocks_raw & Self::VBLOCKS_MASK) | ((u16::from(seg_type)) << Self::TYPE_SHIFT);
    }

    /// Checks whether block offset `blkoff` (0..512) is marked valid (MSB-first bit order).
    #[must_use]
    pub fn is_valid(&self, blkoff: u16) -> bool {
        if u32::from(blkoff) >= F2FS_BLOCKS_PER_SEG {
            return false;
        }
        let byte = (blkoff / 8) as usize;
        let bit = 0x80u8 >> (blkoff % 8);
        (self.valid_map[byte] & bit) != 0
    }

    /// Marks `blkoff` valid (`true`) or invalid (`false`), keeping `valid_blocks` exact.
    ///
    /// Returns `true` if the bit actually flipped.
    pub fn set_valid(&mut self, blkoff: u16, valid: bool) -> Result<bool> {
        if u32::from(blkoff) >= F2FS_BLOCKS_PER_SEG {
            return Err(F2fsError::InvalidSit);
        }
        let byte = (blkoff / 8) as usize;
        let bit = 0x80u8 >> (blkoff % 8);
        let cur = (self.valid_map[byte] & bit) != 0;
        if cur == valid {
            return Ok(false);
        }
        let mut count = self.valid_blocks();
        if valid {
            if count >= F2FS_BLOCKS_PER_SEG as u16 {
                return Err(F2fsError::InvalidSit);
            }
            self.valid_map[byte] |= bit;
            count += 1;
        } else {
            if count == 0 {
                return Err(F2fsError::InvalidSit);
            }
            self.valid_map[byte] &= !bit;
            count -= 1;
        }
        self.vblocks_raw = (self.vblocks_raw & !Self::VBLOCKS_MASK) | count;
        Ok(true)
    }

    /// Decodes a 74-byte SIT entry from `src` and validates bitmap/count consistency.
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < SIT_ENTRY_SIZE {
            return Err(F2fsError::BufferTooShort);
        }
        let vblocks_raw = u16::from_le_bytes([src[0], src[1]]);
        let mut valid_map = [0u8; SIT_VBLOCK_MAP_SIZE];
        valid_map.copy_from_slice(&src[2..2 + SIT_VBLOCK_MAP_SIZE]);
        let mtime = u64::from_le_bytes([
            src[66], src[67], src[68], src[69], src[70], src[71], src[72], src[73],
        ]);
        let count = vblocks_raw & Self::VBLOCKS_MASK;
        if u32::from(count) > F2FS_BLOCKS_PER_SEG {
            return Err(F2fsError::InvalidSit);
        }
        let pop: u32 = valid_map.iter().map(|b| b.count_ones()).sum();
        if pop != u32::from(count) {
            return Err(F2fsError::InvalidSit);
        }
        Ok(Self {
            vblocks_raw,
            valid_map,
            mtime,
        })
    }

    /// Encodes this SIT entry into 74 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; SIT_ENTRY_SIZE] {
        let mut out = [0u8; SIT_ENTRY_SIZE];
        out[0..2].copy_from_slice(&self.vblocks_raw.to_le_bytes());
        out[2..2 + SIT_VBLOCK_MAP_SIZE].copy_from_slice(&self.valid_map);
        out[66..74].copy_from_slice(&self.mtime.to_le_bytes());
        out
    }
}

/// One 7-byte SSA summary entry identifying the owner of a physical block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Owning node ID.
    pub nid: u32,
    /// Node version at the time the block was written.
    pub version: u8,
    /// Offset of this block pointer inside the owning node block.
    pub ofs_in_node: u16,
}

impl Summary {
    /// Decodes a 7-byte summary entry.
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < SUMMARY_SIZE {
            return Err(F2fsError::BufferTooShort);
        }
        Ok(Self {
            nid: u32::from_le_bytes([src[0], src[1], src[2], src[3]]),
            version: src[4],
            ofs_in_node: u16::from_le_bytes([src[5], src[6]]),
        })
    }

    /// Encodes this summary entry into 7 bytes.
    #[must_use]
    pub const fn encode(self) -> [u8; SUMMARY_SIZE] {
        let n = self.nid.to_le_bytes();
        let o = self.ofs_in_node.to_le_bytes();
        [n[0], n[1], n[2], n[3], self.version, o[0], o[1]]
    }
}

/// Decoded 4 KiB Segment Summary Area block for one main-area segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SummaryBlock {
    /// One owner record per block offset `0..512`.
    pub entries: Vec<Summary>,
    /// `0` = data segment, `1` = node segment.
    pub entry_type: u8,
}

impl SummaryBlock {
    /// Creates an empty summary block of `entry_type` (`0` = data, `1` = node).
    #[must_use]
    pub fn new(entry_type: u8) -> Self {
        Self {
            entries: vec![Summary::default(); ENTRIES_IN_SUM],
            entry_type,
        }
    }

    /// Decodes a 4 KiB SSA block.
    pub fn decode(buf: &[u8; F2FS_BLKSIZE]) -> Result<Self> {
        let mut entries = Vec::with_capacity(ENTRIES_IN_SUM);
        for i in 0..ENTRIES_IN_SUM {
            let off = i * SUMMARY_SIZE;
            entries.push(Summary::decode(&buf[off..off + SUMMARY_SIZE])?);
        }
        // Footer byte 0 (after 504-byte journal area) stores entry_type (`SUM_TYPE_NODE = 1`).
        let entry_type = buf[F2FS_BLKSIZE - 5];
        if entry_type > 1 {
            return Err(F2fsError::InvalidSsa);
        }
        Ok(Self {
            entries,
            entry_type,
        })
    }

    /// Encodes this summary block into 4096 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; F2FS_BLKSIZE] {
        let mut out = [0u8; F2FS_BLKSIZE];
        for (i, entry) in self.entries.iter().take(ENTRIES_IN_SUM).enumerate() {
            let off = i * SUMMARY_SIZE;
            out[off..off + SUMMARY_SIZE].copy_from_slice(&entry.encode());
        }
        out[F2FS_BLKSIZE - 5] = self.entry_type;
        out
    }
}

/// Active cursor tracking the append position of one of F2FS's 6 logs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CursegState {
    /// Current main-area segment number.
    pub segno: u32,
    /// Next free block offset inside `segno` (`0..=512`).
    pub next_blkoff: u16,
}

/// 6-log hot/warm/cold segment allocator backed by `SIT` validity counts and TRIM queue.
#[derive(Clone, Debug)]
pub struct SegmentAllocator {
    /// Active log cursors indexed by [`CursegType`] (`0..6`).
    pub cursegs: [CursegState; 6],
    /// Main-area SIT entries (`len == sb.segment_count_main`).
    pub sit: Vec<SitEntry>,
    /// Queued TRIM/discard ranges collected when segments become completely free.
    pub pending_discards: Vec<DiscardRange>,
}

impl SegmentAllocator {
    /// Initializes the 6-log allocator from loaded checkpoint cursors and SIT table.
    #[must_use]
    pub fn new(cursegs: [CursegState; 6], sit: Vec<SitEntry>) -> Self {
        Self {
            cursegs,
            sit,
            pending_discards: Vec::new(),
        }
    }

    /// Returns `true` if `segno` is currently pinned by any of the 6 active logs.
    #[must_use]
    pub fn is_curseg(&self, segno: u32) -> bool {
        self.cursegs.iter().any(|c| c.segno == segno)
    }

    /// Allocates one physical block from the requested log temperature.
    ///
    /// Returns `(blkaddr, segno, blkoff)`. Advances to a fresh free segment if
    /// the current segment is full.
    pub fn alloc_block(&mut self, sb: &Superblock, kind: CursegType) -> Result<(u32, u32, u16)> {
        let idx = kind as usize;
        let bps = sb.blocks_per_seg() as u16;
        let mut cursor = self.cursegs[idx];
        if cursor.next_blkoff >= bps {
            let new_seg = self.find_free_segment().ok_or(F2fsError::NoSpace)?;
            cursor = CursegState {
                segno: new_seg,
                next_blkoff: 0,
            };
            self.sit[new_seg as usize].set_seg_type(idx as u8);
            self.cursegs[idx] = cursor;
        }
        // Scan forward inside the current segment to skip already-valid blocks.
        while cursor.next_blkoff < bps
            && self.sit[cursor.segno as usize].is_valid(cursor.next_blkoff)
        {
            cursor.next_blkoff += 1;
        }
        if cursor.next_blkoff >= bps {
            let new_seg = self.find_free_segment().ok_or(F2fsError::NoSpace)?;
            cursor = CursegState {
                segno: new_seg,
                next_blkoff: 0,
            };
            self.sit[new_seg as usize].set_seg_type(idx as u8);
        }
        let blkoff = cursor.next_blkoff;
        let segno = cursor.segno;
        let blkaddr = sb
            .seg_off_to_blkaddr(segno, blkoff)
            .ok_or(F2fsError::BoundsOverflow)?;
        let _ = self.sit[segno as usize].set_valid(blkoff, true)?;
        cursor.next_blkoff = blkoff.saturating_add(1);
        self.cursegs[idx] = cursor;
        Ok((blkaddr, segno, blkoff))
    }

    /// Marks `blkaddr` invalid in `SIT` and queues TRIM/discard if its segment becomes empty.
    pub fn free_block(&mut self, sb: &Superblock, blkaddr: u32) -> Result<bool> {
        if blkaddr == NULL_ADDR {
            return Ok(false);
        }
        let (segno, blkoff) = sb
            .blkaddr_to_seg_off(blkaddr)
            .ok_or(F2fsError::BoundsOverflow)?;
        let entry = self
            .sit
            .get_mut(segno as usize)
            .ok_or(F2fsError::InvalidSit)?;
        let changed = entry.set_valid(blkoff, false)?;
        if changed && entry.valid_blocks() == 0 && !self.is_curseg(segno) {
            let start_blk = u64::from(sb.main_blkaddr)
                .checked_add(u64::from(segno) * u64::from(sb.blocks_per_seg()))
                .ok_or(F2fsError::BoundsOverflow)?;
            self.pending_discards.push(DiscardRange {
                start_blk,
                len_blks: u64::from(sb.blocks_per_seg()),
            });
        }
        Ok(changed)
    }

    /// Counts completely free segments (excluding the 6 active log cursors).
    #[must_use]
    pub fn free_segment_count(&self) -> u32 {
        let mut free = 0u32;
        for (segno, entry) in self.sit.iter().enumerate() {
            if entry.valid_blocks() == 0 && !self.is_curseg(segno as u32) {
                free += 1;
            }
        }
        free
    }

    /// Counts total valid blocks across all segments.
    #[must_use]
    pub fn total_valid_blocks(&self) -> u64 {
        self.sit.iter().map(|e| u64::from(e.valid_blocks())).sum()
    }

    /// Drains all queued TRIM/discard ranges.
    pub fn take_discards(&mut self) -> Vec<DiscardRange> {
        core::mem::take(&mut self.pending_discards)
    }

    fn find_free_segment(&self) -> Option<u32> {
        for (segno, entry) in self.sit.iter().enumerate() {
            let s = segno as u32;
            if entry.valid_blocks() == 0 && !self.is_curseg(s) {
                return Some(s);
            }
        }
        None
    }
}

/// Maps a NAT entry index `nid` to its `(nat_block_offset, entry_index_in_block)`.
#[inline]
#[must_use]
pub const fn nid_to_nat_pos(nid: u32) -> (u32, usize) {
    (
        nid / NAT_ENTRY_PER_BLOCK as u32,
        (nid as usize) % NAT_ENTRY_PER_BLOCK,
    )
}

/// Maps a main-area segment number `segno` to its `(sit_block_offset, entry_index_in_block)`.
#[inline]
#[must_use]
pub const fn segno_to_sit_pos(segno: u32) -> (u32, usize) {
    (
        segno / SIT_ENTRY_PER_BLOCK as u32,
        (segno as usize) % SIT_ENTRY_PER_BLOCK,
    )
}
