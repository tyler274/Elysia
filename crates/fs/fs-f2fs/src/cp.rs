//! F2FS ping-pong checkpoint pack parser, validator, and encoder.

use alloc::vec;
use alloc::vec::Vec;

use crate::crc::{f2fs_crc32, is_all_ones, is_all_zeros};
use crate::error::{F2fsError, Result};
use crate::sb::{F2FS_BLKSIZE, Superblock};

/// Maximum active node or data logs stored in checkpoint header.
pub const MAX_ACTIVE_LOGS: usize = 16;
/// Active node logs stored in `cur_node_segno[0..8]`.
pub const MAX_ACTIVE_NODE_LOGS: usize = 8;
/// Active data logs stored in `cur_data_segno[0..8]`.
pub const MAX_ACTIVE_DATA_LOGS: usize = 8;
/// Number of active node logs in use (`HOT`, `WARM`, `COLD`).
pub const NR_CURSEG_NODE_TYPE: usize = 3;
/// Number of active data logs in use (`HOT`, `WARM`, `COLD`).
pub const NR_CURSEG_DATA_TYPE: usize = 3;

/// Checkpoint flag: filesystem was unmounted cleanly (no roll-forward needed).
pub const CP_UMOUNT_FLAG: u32 = 0x0000_0001;
/// Checkpoint flag: orphan inodes exist in the orphan area.
pub const CP_ORPHAN_PRESENT_FLAG: u32 = 0x0000_0002;
/// Checkpoint flag: compacted summary block is used.
pub const CP_COMPACT_SUM_FLAG: u32 = 0x0000_0004;
/// Checkpoint flag: filesystem recorded an unrecoverable error.
pub const CP_ERROR_FLAG: u32 = 0x0000_0008;
/// Checkpoint flag: fastboot mode.
pub const CP_FASTBOOT_FLAG: u32 = 0x0000_0010;
/// Checkpoint flag: extended node/data checksums present.
pub const CP_CRC_RECOVERY_FLAG: u32 = 0x0000_0040;
/// Checkpoint flag: NAT bits stored in checkpoint pack.
pub const CP_NAT_BITS_FLAG: u32 = 0x0000_0080;
/// Checkpoint flag: free segments were trimmed.
pub const CP_TRIMMED_FLAG: u32 = 0x0000_0100;

/// Byte offset where `sit_nat_version_bitmap` begins inside checkpoint header.
pub const CP_OFF_BITMAP: usize = 192;
/// Default checksum offset inside checkpoint header (`4092`).
pub const CP_DEFAULT_CSUM_OFFSET: usize = 4092;
/// Byte size of one compact summary journal area (`nat_journal` or `sit_journal`).
pub const SUM_JOURNAL_SIZE: usize = 507;
/// Byte size of one compact NAT journal record (`nid: u32` + 9-byte `NatEntry`).
pub const NAT_JOURNAL_ENTRY_SIZE: usize = 13;
/// Byte size of one compact SIT journal record (`segno: u32` + 74-byte `SitEntry`).
pub const SIT_JOURNAL_ENTRY_SIZE: usize = 78;
/// Maximum NAT journal entries in a compact summary block (`(507 - 2) / 13 = 38`).
pub const NAT_JOURNAL_ENTRIES: usize = (SUM_JOURNAL_SIZE - 2) / NAT_JOURNAL_ENTRY_SIZE;
/// Maximum SIT journal entries in a compact summary block (`(507 - 2) / 78 = 6`).
pub const SIT_JOURNAL_ENTRIES: usize = (SUM_JOURNAL_SIZE - 2) / SIT_JOURNAL_ENTRY_SIZE;
/// Byte offset of compacted `HOT_DATA`/`COLD_DATA` summary entries inside compact sum block.
pub const SUM_COMPACT_DATA_OFFSET: usize = SUM_JOURNAL_SIZE * 2;
/// Maximum 7-byte summary records fitting after both journals in one 4 KiB block (`440`).
pub const SUM_COMPACT_DATA_ENTRIES: usize = (F2FS_BLKSIZE - SUM_COMPACT_DATA_OFFSET) / 7;

/// Parsed and CRC-verified F2FS checkpoint header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// Monotonically increasing checkpoint version number.
    pub checkpoint_ver: u64,
    /// Total user-allocatable blocks in main area (excluding overprovision/reserved).
    pub user_block_count: u64,
    /// Currently valid blocks in main area.
    pub valid_block_count: u64,
    /// Reserved segment count.
    pub rsvd_segment_count: u32,
    /// Overprovision segment count.
    pub overprov_segment_count: u32,
    /// Free segment count.
    pub free_segment_count: u32,
    /// Active node segment numbers (`[HOT, WARM, COLD, ...]`).
    pub cur_node_segno: [u32; MAX_ACTIVE_NODE_LOGS],
    /// Active data segment numbers (`[HOT, WARM, COLD, ...]`).
    pub cur_data_segno: [u32; MAX_ACTIVE_DATA_LOGS],
    /// Active node block offsets within each segment.
    pub cur_node_blkoff: [u16; MAX_ACTIVE_NODE_LOGS],
    /// Active data block offsets within each segment.
    pub cur_data_blkoff: [u16; MAX_ACTIVE_DATA_LOGS],
    /// Checkpoint flags (`CP_*_FLAG`).
    pub ckpt_flags: u32,
    /// Total blocks occupied by this checkpoint pack (header + orphans + summaries + footer).
    pub cp_pack_total_block_count: u32,
    /// Block offset of summary area relative to pack start.
    pub cp_pack_start_sum: u32,
    /// Valid node count across the volume.
    pub valid_node_count: u32,
    /// Valid inode count across the volume.
    pub valid_inode_count: u32,
    /// Next free node ID hint.
    pub next_free_nid: u32,
    /// Size in bytes of the SIT version bitmap.
    pub sit_ver_bitmap_bytesize: u32,
    /// Size in bytes of the NAT version bitmap.
    pub nat_ver_bitmap_bytesize: u32,
    /// Checksum offset inside checkpoint header block.
    pub checksum_offset: u32,
    /// Elapsed mount time in seconds.
    pub elapsed_time: u64,
    /// Allocation type per active log (`0` = LFS, `1` = SSR).
    pub alloc_type: [u8; MAX_ACTIVE_LOGS],
    /// SIT ping-pong version bitmap (bit `s` selects copy 0 or 1 of SIT block `s`).
    pub sit_bitmap: Vec<u8>,
    /// NAT ping-pong version bitmap (bit `n` selects copy 0 or 1 of NAT block `n`).
    pub nat_bitmap: Vec<u8>,
}

#[inline]
fn rd_u16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
#[inline]
fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn rd_u64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([
        b[o],
        b[o + 1],
        b[o + 2],
        b[o + 3],
        b[o + 4],
        b[o + 5],
        b[o + 6],
        b[o + 7],
    ])
}
#[inline]
fn wr_u16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn wr_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn wr_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

impl Checkpoint {
    /// Returns `true` if `CP_UMOUNT_FLAG` is set.
    #[inline]
    #[must_use]
    pub const fn is_clean_umount(&self) -> bool {
        (self.ckpt_flags & CP_UMOUNT_FLAG) != 0
    }

    /// Returns `true` if `CP_ERROR_FLAG` is set.
    #[inline]
    #[must_use]
    pub const fn has_error(&self) -> bool {
        (self.ckpt_flags & CP_ERROR_FLAG) != 0
    }

    /// Returns `true` if `CP_ORPHAN_PRESENT_FLAG` is set.
    #[inline]
    #[must_use]
    pub const fn has_orphans(&self) -> bool {
        (self.ckpt_flags & CP_ORPHAN_PRESENT_FLAG) != 0
    }

    /// Returns the active copy index (`0` or `1`) for a SIT block offset.
    ///
    /// F2FS version bitmaps use MSB-first bit numbering (`0x80 >> (nr % 8)`).
    #[must_use]
    pub fn sit_block_copy(&self, block_off: u32) -> u32 {
        let byte_idx = (block_off / 8) as usize;
        let bit = 0x80u8 >> (block_off % 8);
        self.sit_bitmap
            .get(byte_idx)
            .map_or(0, |&b| u32::from((b & bit) != 0))
    }

    /// Returns the active copy index (`0` or `1`) for a NAT block offset.
    ///
    /// F2FS version bitmaps use MSB-first bit numbering (`0x80 >> (nr % 8)`).
    #[must_use]
    pub fn nat_block_copy(&self, block_off: u32) -> u32 {
        let byte_idx = (block_off / 8) as usize;
        let bit = 0x80u8 >> (block_off % 8);
        self.nat_bitmap
            .get(byte_idx)
            .map_or(0, |&b| u32::from((b & bit) != 0))
    }

    /// Toggles the ping-pong copy bit for a SIT block offset.
    pub fn flip_sit_block_copy(&mut self, block_off: u32) -> Result<()> {
        let byte_idx = (block_off / 8) as usize;
        let bit = 0x80u8 >> (block_off % 8);
        let entry = self
            .sit_bitmap
            .get_mut(byte_idx)
            .ok_or(F2fsError::InvalidSit)?;
        *entry ^= bit;
        Ok(())
    }

    /// Toggles the ping-pong copy bit for a NAT block offset.
    pub fn flip_nat_block_copy(&mut self, block_off: u32) -> Result<()> {
        let byte_idx = (block_off / 8) as usize;
        let bit = 0x80u8 >> (block_off % 8);
        let entry = self
            .nat_bitmap
            .get_mut(byte_idx)
            .ok_or(F2fsError::InvalidNat)?;
        *entry ^= bit;
        Ok(())
    }

    /// Parses and verifies a checkpoint header block and its trailing footer block.
    pub fn decode_with_footer(
        header: &[u8; F2FS_BLKSIZE],
        footer: &[u8; F2FS_BLKSIZE],
        sb: &Superblock,
    ) -> Result<Self> {
        if is_all_ones(header)
            || is_all_zeros(header)
            || is_all_ones(footer)
            || is_all_zeros(footer)
        {
            return Err(F2fsError::PoisonedRead);
        }
        let cp_csum_off = rd_u32(header, 164) as usize;
        if !(CP_OFF_BITMAP..=F2FS_BLKSIZE - 4).contains(&cp_csum_off) {
            return Err(F2fsError::InvalidCheckpoint);
        }
        let stored_crc = rd_u32(header, cp_csum_off);
        let calc_crc = f2fs_crc32(&header[..cp_csum_off]);
        if stored_crc != calc_crc {
            return Err(F2fsError::ChecksumMismatch);
        }

        let checkpoint_ver = rd_u64(header, 0);
        let footer_ver = rd_u64(footer, 0);
        if footer_ver != checkpoint_ver {
            return Err(F2fsError::InvalidCheckpoint);
        }

        let cp_pack_total_block_count = rd_u32(header, 136);
        let cp_pack_start_sum = rd_u32(header, 140);
        let bps = sb.blocks_per_seg();
        if cp_pack_total_block_count < 2 || cp_pack_total_block_count > bps {
            return Err(F2fsError::InvalidCheckpoint);
        }
        if cp_pack_start_sum == 0 || cp_pack_start_sum >= cp_pack_total_block_count {
            return Err(F2fsError::InvalidCheckpoint);
        }

        let sit_ver_bitmap_bytesize = rd_u32(header, 156);
        let nat_ver_bitmap_bytesize = rd_u32(header, 160);
        let bm_total = (sit_ver_bitmap_bytesize as usize)
            .checked_add(nat_ver_bitmap_bytesize as usize)
            .ok_or(F2fsError::BoundsOverflow)?;
        let bm_end = CP_OFF_BITMAP
            .checked_add(bm_total)
            .ok_or(F2fsError::BoundsOverflow)?;
        if bm_end > cp_csum_off {
            return Err(F2fsError::InvalidCheckpoint);
        }

        let mut cur_node_segno = [0u32; MAX_ACTIVE_NODE_LOGS];
        let mut cur_data_segno = [0u32; MAX_ACTIVE_DATA_LOGS];
        let mut cur_node_blkoff = [0u16; MAX_ACTIVE_NODE_LOGS];
        let mut cur_data_blkoff = [0u16; MAX_ACTIVE_DATA_LOGS];
        for i in 0..MAX_ACTIVE_NODE_LOGS {
            cur_node_segno[i] = rd_u32(header, 36 + i * 4);
            cur_node_blkoff[i] = rd_u16(header, 68 + i * 2);
            cur_data_segno[i] = rd_u32(header, 84 + i * 4);
            cur_data_blkoff[i] = rd_u16(header, 116 + i * 2);
        }
        // Validate active log segment indices and offsets (first 3 node and 3 data logs).
        for i in 0..NR_CURSEG_NODE_TYPE {
            if cur_node_segno[i] >= sb.segment_count_main {
                return Err(F2fsError::InvalidCheckpoint);
            }
            let off = cur_node_blkoff[i];
            if off != u16::MAX && u32::from(off) > bps {
                return Err(F2fsError::InvalidCheckpoint);
            }
        }
        for i in 0..NR_CURSEG_DATA_TYPE {
            if cur_data_segno[i] >= sb.segment_count_main {
                return Err(F2fsError::InvalidCheckpoint);
            }
            let off = cur_data_blkoff[i];
            if off != u16::MAX && u32::from(off) > bps {
                return Err(F2fsError::InvalidCheckpoint);
            }
        }

        let mut alloc_type = [0u8; MAX_ACTIVE_LOGS];
        alloc_type.copy_from_slice(&header[176..192]);

        let sit_end = CP_OFF_BITMAP + sit_ver_bitmap_bytesize as usize;
        let sit_bitmap = header[CP_OFF_BITMAP..sit_end].to_vec();
        let nat_bitmap = header[sit_end..bm_end].to_vec();

        let user_block_count = rd_u64(header, 8);
        let valid_block_count = rd_u64(header, 16);
        if valid_block_count > user_block_count || user_block_count > sb.main_block_count() {
            return Err(F2fsError::InvalidCheckpoint);
        }

        Ok(Self {
            checkpoint_ver,
            user_block_count,
            valid_block_count,
            rsvd_segment_count: rd_u32(header, 24),
            overprov_segment_count: rd_u32(header, 28),
            free_segment_count: rd_u32(header, 32),
            cur_node_segno,
            cur_data_segno,
            cur_node_blkoff,
            cur_data_blkoff,
            ckpt_flags: rd_u32(header, 132),
            cp_pack_total_block_count,
            cp_pack_start_sum,
            valid_node_count: rd_u32(header, 144),
            valid_inode_count: rd_u32(header, 148),
            next_free_nid: rd_u32(header, 152),
            sit_ver_bitmap_bytesize,
            nat_ver_bitmap_bytesize,
            checksum_offset: cp_csum_off as u32,
            elapsed_time: rd_u64(header, 168),
            alloc_type,
            sit_bitmap,
            nat_bitmap,
        })
    }

    /// Encodes the checkpoint header block and matching footer block.
    pub fn encode_pair(&self) -> Result<([u8; F2FS_BLKSIZE], [u8; F2FS_BLKSIZE])> {
        let mut header = [0u8; F2FS_BLKSIZE];
        let bm_total = self
            .sit_bitmap
            .len()
            .checked_add(self.nat_bitmap.len())
            .ok_or(F2fsError::BoundsOverflow)?;
        let csum_off = self.checksum_offset as usize;
        if !(CP_OFF_BITMAP..=F2FS_BLKSIZE - 4).contains(&csum_off)
            || CP_OFF_BITMAP + bm_total > csum_off
        {
            return Err(F2fsError::InvalidCheckpoint);
        }
        wr_u64(&mut header, 0, self.checkpoint_ver);
        wr_u64(&mut header, 8, self.user_block_count);
        wr_u64(&mut header, 16, self.valid_block_count);
        wr_u32(&mut header, 24, self.rsvd_segment_count);
        wr_u32(&mut header, 28, self.overprov_segment_count);
        wr_u32(&mut header, 32, self.free_segment_count);
        for i in 0..MAX_ACTIVE_NODE_LOGS {
            wr_u32(&mut header, 36 + i * 4, self.cur_node_segno[i]);
            wr_u16(&mut header, 68 + i * 2, self.cur_node_blkoff[i]);
            wr_u32(&mut header, 84 + i * 4, self.cur_data_segno[i]);
            wr_u16(&mut header, 116 + i * 2, self.cur_data_blkoff[i]);
        }
        wr_u32(&mut header, 132, self.ckpt_flags);
        wr_u32(&mut header, 136, self.cp_pack_total_block_count);
        wr_u32(&mut header, 140, self.cp_pack_start_sum);
        wr_u32(&mut header, 144, self.valid_node_count);
        wr_u32(&mut header, 148, self.valid_inode_count);
        wr_u32(&mut header, 152, self.next_free_nid);
        wr_u32(&mut header, 156, self.sit_bitmap.len() as u32);
        wr_u32(&mut header, 160, self.nat_bitmap.len() as u32);
        wr_u32(&mut header, 164, self.checksum_offset);
        wr_u64(&mut header, 168, self.elapsed_time);
        header[176..192].copy_from_slice(&self.alloc_type);
        let sit_end = CP_OFF_BITMAP + self.sit_bitmap.len();
        header[CP_OFF_BITMAP..sit_end].copy_from_slice(&self.sit_bitmap);
        header[sit_end..sit_end + self.nat_bitmap.len()].copy_from_slice(&self.nat_bitmap);
        let crc = f2fs_crc32(&header[..csum_off]);
        wr_u32(&mut header, csum_off, crc);

        let mut footer = header;
        // Trailing footer block carries the matching checkpoint_ver and CRC.
        wr_u64(&mut footer, 0, self.checkpoint_ver);
        let fcrc = f2fs_crc32(&footer[..csum_off]);
        wr_u32(&mut footer, csum_off, fcrc);
        Ok((header, footer))
    }

    /// Selects the newer valid checkpoint pack using wrapping serial comparison.
    #[must_use]
    pub fn pick_newer(pack0: Option<Self>, pack1: Option<Self>) -> Option<(usize, Self)> {
        match (pack0, pack1) {
            (Some(a), Some(b)) => {
                // Treat b as newer iff wrapping signed delta (b - a) > 0.
                let diff = b.checkpoint_ver.wrapping_sub(a.checkpoint_ver) as i64;
                if diff > 0 { Some((1, b)) } else { Some((0, a)) }
            }
            (Some(a), None) => Some((0, a)),
            (None, Some(b)) => Some((1, b)),
            (None, None) => None,
        }
    }

    /// Creates an initial clean checkpoint structure for a freshly formatted volume.
    #[must_use]
    pub fn new_initial(sb: &Superblock) -> Self {
        let sit_bytes = ((sb.segment_count_sit / 2) * sb.blocks_per_seg())
            .div_ceil(8)
            .max(64) as usize;
        let nat_bytes = ((sb.segment_count_nat / 2) * sb.blocks_per_seg())
            .div_ceil(8)
            .max(64) as usize;
        let mut cur_node_segno = [0u32; MAX_ACTIVE_NODE_LOGS];
        let mut cur_data_segno = [0u32; MAX_ACTIVE_DATA_LOGS];
        cur_node_segno[0] = 0; // HOT_NODE
        cur_node_segno[1] = 1; // WARM_NODE
        cur_node_segno[2] = 2; // COLD_NODE
        cur_data_segno[0] = 3.min(sb.segment_count_main.saturating_sub(1)); // HOT_DATA
        cur_data_segno[1] = 4.min(sb.segment_count_main.saturating_sub(1)); // WARM_DATA
        cur_data_segno[2] = 5.min(sb.segment_count_main.saturating_sub(1)); // COLD_DATA
        let active_segs = 6u32.min(sb.segment_count_main);
        let free_segs = sb.segment_count_main.saturating_sub(active_segs);
        let overprov = (sb.segment_count_main / 4)
            .max(1)
            .min(sb.segment_count_main.saturating_sub(active_segs));
        let rsvd = overprov.saturating_sub(1).max(1).min(overprov);
        let user_block_count = u64::from(sb.segment_count_main.saturating_sub(overprov))
            * u64::from(sb.blocks_per_seg());
        Self {
            checkpoint_ver: 1,
            user_block_count,
            valid_block_count: 0,
            rsvd_segment_count: rsvd,
            overprov_segment_count: overprov,
            free_segment_count: free_segs,
            cur_node_segno,
            cur_data_segno,
            cur_node_blkoff: [0u16; MAX_ACTIVE_NODE_LOGS],
            cur_data_blkoff: [0u16; MAX_ACTIVE_DATA_LOGS],
            ckpt_flags: CP_UMOUNT_FLAG | CP_TRIMMED_FLAG,
            cp_pack_total_block_count: 8,
            cp_pack_start_sum: 1,
            valid_node_count: 0,
            valid_inode_count: 0,
            next_free_nid: 4,
            sit_ver_bitmap_bytesize: sit_bytes as u32,
            nat_ver_bitmap_bytesize: nat_bytes as u32,
            checksum_offset: CP_DEFAULT_CSUM_OFFSET as u32,
            elapsed_time: 0,
            alloc_type: [0u8; MAX_ACTIVE_LOGS],
            sit_bitmap: vec![0u8; sit_bytes],
            nat_bitmap: vec![0u8; nat_bytes],
        }
    }
}
