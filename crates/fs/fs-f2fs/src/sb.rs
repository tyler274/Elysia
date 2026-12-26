//! F2FS dual superblock parser, validator, and encoder.

use alloc::string::String;

use crate::crc::{F2FS_SUPER_MAGIC, f2fs_crc32, is_all_ones, is_all_zeros};
use crate::error::{F2fsError, Result};

/// F2FS block size in bytes (4 KiB).
pub const F2FS_BLKSIZE: usize = 4096;
/// Byte offset of primary superblock inside block 0.
pub const F2FS_SUPER_OFFSET: usize = 1024;
/// Byte size of an encoded superblock structure.
pub const F2FS_SB_SIZE: usize = 3072;
/// Offset of `crc` field inside the superblock structure (`0xBFC`).
pub const F2FS_SB_CHKSUM_OFFSET: usize = 3068;
/// Default blocks per segment (`2^9 = 512`, i.e., 2 MiB per segment).
pub const F2FS_BLOCKS_PER_SEG: u32 = 512;
/// Default `log_blocksize` (`12` for 4096-byte blocks).
pub const F2FS_LOG_BLOCKSIZE: u32 = 12;
/// Default `log_blocks_per_seg` (`9` for 512 blocks/segment).
pub const F2FS_LOG_BLOCKS_PER_SEG: u32 = 9;
/// Default `log_sectorsize` (`9` for 512-byte sectors).
pub const F2FS_LOG_SECTORSIZE: u32 = 9;
/// Default `log_sectors_per_block` (`3` for 8 sectors/block).
pub const F2FS_LOG_SECTORS_PER_BLOCK: u32 = 3;

/// Offset of UTF-16LE `volume_name[512]` inside superblock.
pub const SB_OFF_VOLUME_NAME: usize = 124;
/// Offset of `feature` (`u32`) inside superblock.
pub const SB_OFF_FEATURE: usize = 2180;
/// Offset of `s_encoding` (`u16`) inside superblock (after extension/encryption fields).
pub const SB_OFF_ENCODING: usize = 2500;
/// Offset of `s_encoding_flags` (`u16`) inside superblock.
pub const SB_OFF_ENCODING_FLAGS: usize = 2502;

/// Feature flag: extra attributes in inode (`i_extra_isize`).
pub const F2FS_FEATURE_EXTRA_ATTR: u32 = 0x0008;
/// Feature flag: inode CRC32 checksum.
pub const F2FS_FEATURE_INODE_CHKSUM: u32 = 0x0020;
/// Feature flag: flexible inline xattr size.
pub const F2FS_FEATURE_FLEXIBLE_INLINE_XATTR: u32 = 0x0040;
/// Feature flag: inode creation time (`crtime`).
pub const F2FS_FEATURE_INODE_CRTIME: u32 = 0x0100;
/// Feature flag: superblock CRC32 checksum at `checksum_offset`.
pub const F2FS_FEATURE_SB_CHKSUM: u32 = 0x0800;
/// Feature flag: casefold directory lookups.
pub const F2FS_FEATURE_CASEFOLD: u32 = 0x1000;

/// Special reserved null block address.
pub const NULL_ADDR: u32 = 0x0;
/// Special reserved address for newly allocated (not yet written) block.
pub const NEW_ADDR: u32 = 0xFFFF_FFFF;
/// Special reserved address for compressed cluster marker.
pub const COMPRESS_ADDR: u32 = 0xFFFF_FFFE;

/// Parsed and validated F2FS superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// Major format version (expected `1`).
    pub major_ver: u16,
    /// Minor format version (e.g. `16`).
    pub minor_ver: u16,
    /// Log2 sector size in bytes (9 = 512 B).
    pub log_sectorsize: u32,
    /// Log2 sectors per block (3 = 8 sectors/block).
    pub log_sectors_per_block: u32,
    /// Log2 block size in bytes (12 = 4096 B).
    pub log_blocksize: u32,
    /// Log2 blocks per segment (9 = 512 blocks/segment).
    pub log_blocks_per_seg: u32,
    /// Segments per section.
    pub segs_per_sec: u32,
    /// Sections per zone.
    pub secs_per_zone: u32,
    /// Byte offset of superblock checksum (3068 when `F2FS_FEATURE_SB_CHKSUM` is set).
    pub checksum_offset: u32,
    /// Total 4 KiB blocks in the filesystem.
    pub block_count: u64,
    /// Total sections in main area.
    pub section_count: u32,
    /// Total segments across all areas.
    pub segment_count: u32,
    /// Segments reserved for checkpoint packs.
    pub segment_count_ckpt: u32,
    /// Segments reserved for SIT.
    pub segment_count_sit: u32,
    /// Segments reserved for NAT.
    pub segment_count_nat: u32,
    /// Segments reserved for SSA.
    pub segment_count_ssa: u32,
    /// Segments available in the main area.
    pub segment_count_main: u32,
    /// Starting block address of segment 0.
    pub segment0_blkaddr: u32,
    /// Starting block address of Checkpoint pack 0.
    pub cp_blkaddr: u32,
    /// Starting block address of SIT area.
    pub sit_blkaddr: u32,
    /// Starting block address of NAT area.
    pub nat_blkaddr: u32,
    /// Starting block address of SSA area.
    pub ssa_blkaddr: u32,
    /// Starting block address of Main area.
    pub main_blkaddr: u32,
    /// Root directory inode number (typically `3`).
    pub root_ino: u32,
    /// Virtual node inode number (typically `1`).
    pub node_ino: u32,
    /// Virtual meta inode number (typically `2`).
    pub meta_ino: u32,
    /// Filesystem 128-bit UUID.
    pub uuid: [u8; 16],
    /// Decoded volume label.
    pub volume_name: String,
    /// Feature bitmask (`F2FS_FEATURE_*`).
    pub feature: u32,
    /// Encoding code (`1` = UTF-8 when casefold is enabled).
    pub encoding: u16,
    /// Encoding flags.
    pub encoding_flags: u16,
    /// Stored superblock CRC32 (valid when `F2FS_FEATURE_SB_CHKSUM` is set).
    pub crc: u32,
}

#[inline]
fn rd_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn rd_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

#[inline]
fn wr_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn wr_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

#[inline]
fn wr_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

impl Superblock {
    /// Returns the number of blocks per segment (`1 << log_blocks_per_seg`).
    #[inline]
    #[must_use]
    pub const fn blocks_per_seg(&self) -> u32 {
        1u32 << self.log_blocks_per_seg
    }

    /// Returns total blocks in the main area.
    #[inline]
    #[must_use]
    pub fn main_block_count(&self) -> u64 {
        u64::from(self.segment_count_main) * u64::from(self.blocks_per_seg())
    }

    /// Returns `true` if `F2FS_FEATURE_SB_CHKSUM` is enabled.
    #[inline]
    #[must_use]
    pub const fn has_sb_checksum(&self) -> bool {
        (self.feature & F2FS_FEATURE_SB_CHKSUM) != 0
    }

    /// Returns `true` if `F2FS_FEATURE_EXTRA_ATTR` is enabled.
    #[inline]
    #[must_use]
    pub const fn has_extra_attr(&self) -> bool {
        (self.feature & F2FS_FEATURE_EXTRA_ATTR) != 0
    }

    /// Returns `true` if `F2FS_FEATURE_INODE_CHKSUM` is enabled.
    #[inline]
    #[must_use]
    pub const fn has_inode_checksum(&self) -> bool {
        (self.feature & F2FS_FEATURE_INODE_CHKSUM) != 0
    }

    /// Returns `true` if `F2FS_FEATURE_CASEFOLD` is enabled.
    #[inline]
    #[must_use]
    pub const fn has_casefold(&self) -> bool {
        (self.feature & F2FS_FEATURE_CASEFOLD) != 0
    }

    /// Returns the F2FS metadata checksum seed (`crc32_raw(0xFFFF_FFFF, &uuid)`).
    #[inline]
    #[must_use]
    pub const fn chksum_seed(&self) -> u32 {
        crate::crc::f2fs_crc32_raw(0xFFFF_FFFF, &self.uuid)
    }

    /// Converts a main-area block address into its main-area segment number.
    #[inline]
    #[must_use]
    pub fn blkaddr_to_segno(&self, blkaddr: u32) -> Option<u32> {
        let rel = blkaddr.checked_sub(self.main_blkaddr)?;
        let segno = rel >> self.log_blocks_per_seg;
        if segno < self.segment_count_main {
            Some(segno)
        } else {
            None
        }
    }

    /// Converts a main-area block address into `(segno, blkoff)`.
    #[inline]
    #[must_use]
    pub fn blkaddr_to_seg_off(&self, blkaddr: u32) -> Option<(u32, u16)> {
        let rel = blkaddr.checked_sub(self.main_blkaddr)?;
        let bps = self.blocks_per_seg();
        let segno = rel / bps;
        let blkoff = rel % bps;
        if segno < self.segment_count_main {
            Some((segno, blkoff as u16))
        } else {
            None
        }
    }

    /// Converts `(segno, blkoff)` in the main area into a physical block address.
    #[inline]
    #[must_use]
    pub fn seg_off_to_blkaddr(&self, segno: u32, blkoff: u16) -> Option<u32> {
        let bps = self.blocks_per_seg();
        if segno >= self.segment_count_main || u32::from(blkoff) >= bps {
            return None;
        }
        segno
            .checked_mul(bps)
            .and_then(|base| base.checked_add(u32::from(blkoff)))
            .and_then(|rel| rel.checked_add(self.main_blkaddr))
    }

    /// Checks whether `blkaddr` lies inside the main data/node area.
    #[inline]
    #[must_use]
    pub fn is_valid_main_blkaddr(&self, blkaddr: u32) -> bool {
        self.blkaddr_to_segno(blkaddr).is_some()
    }

    /// Parses and validates a single superblock slice starting at offset `0` of `buf`
    /// (i.e., already offset by [`F2FS_SUPER_OFFSET`]).
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < F2FS_SB_SIZE {
            return Err(F2fsError::BufferTooShort);
        }
        let sb_slice = &buf[..F2FS_SB_SIZE];
        if is_all_ones(sb_slice) || is_all_zeros(sb_slice) {
            return Err(F2fsError::PoisonedRead);
        }

        let magic = rd_u32(sb_slice, 0);
        if magic != F2FS_SUPER_MAGIC {
            return Err(F2fsError::InvalidMagic);
        }

        let major_ver = rd_u16(sb_slice, 4);
        let minor_ver = rd_u16(sb_slice, 6);
        let log_sectorsize = rd_u32(sb_slice, 8);
        let log_sectors_per_block = rd_u32(sb_slice, 12);
        let log_blocksize = rd_u32(sb_slice, 16);
        let log_blocks_per_seg = rd_u32(sb_slice, 20);
        let segs_per_sec = rd_u32(sb_slice, 24);
        let secs_per_zone = rd_u32(sb_slice, 28);
        let checksum_offset = rd_u32(sb_slice, 32);

        if log_blocksize != F2FS_LOG_BLOCKSIZE {
            return Err(F2fsError::InvalidBlockSize);
        }
        if log_blocks_per_seg != F2FS_LOG_BLOCKS_PER_SEG {
            return Err(F2fsError::InvalidGeometry);
        }
        if !(9..=12).contains(&log_sectorsize)
            || log_sectorsize.checked_add(log_sectors_per_block) != Some(log_blocksize)
        {
            return Err(F2fsError::InvalidGeometry);
        }
        if segs_per_sec == 0 || secs_per_zone == 0 {
            return Err(F2fsError::InvalidGeometry);
        }

        let block_count = rd_u64(sb_slice, 36);
        let section_count = rd_u32(sb_slice, 44);
        let segment_count = rd_u32(sb_slice, 48);
        let segment_count_ckpt = rd_u32(sb_slice, 52);
        let segment_count_sit = rd_u32(sb_slice, 56);
        let segment_count_nat = rd_u32(sb_slice, 60);
        let segment_count_ssa = rd_u32(sb_slice, 64);
        let segment_count_main = rd_u32(sb_slice, 68);
        let segment0_blkaddr = rd_u32(sb_slice, 72);
        let cp_blkaddr = rd_u32(sb_slice, 76);
        let sit_blkaddr = rd_u32(sb_slice, 80);
        let nat_blkaddr = rd_u32(sb_slice, 84);
        let ssa_blkaddr = rd_u32(sb_slice, 88);
        let main_blkaddr = rd_u32(sb_slice, 92);
        let root_ino = rd_u32(sb_slice, 96);
        let node_ino = rd_u32(sb_slice, 100);
        let meta_ino = rd_u32(sb_slice, 104);

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&sb_slice[108..124]);

        let mut name_str = String::new();
        for i in 0..512 {
            let ch = rd_u16(sb_slice, SB_OFF_VOLUME_NAME + i * 2);
            if ch == 0 {
                break;
            }
            if let Some(c) = char::from_u32(u32::from(ch)) {
                name_str.push(c);
            }
        }

        let feature = rd_u32(sb_slice, SB_OFF_FEATURE);
        let encoding = rd_u16(sb_slice, SB_OFF_ENCODING);
        let encoding_flags = rd_u16(sb_slice, SB_OFF_ENCODING_FLAGS);
        let crc = rd_u32(sb_slice, F2FS_SB_CHKSUM_OFFSET);

        // Validate segment totals and area ordering against overflow and overlap.
        let sum_meta = segment_count_ckpt
            .checked_add(segment_count_sit)
            .and_then(|v| v.checked_add(segment_count_nat))
            .and_then(|v| v.checked_add(segment_count_ssa))
            .ok_or(F2fsError::InvalidGeometry)?;
        let total_segs = sum_meta
            .checked_add(segment_count_main)
            .ok_or(F2fsError::InvalidGeometry)?;
        if segment_count_ckpt != 2
            || segment_count_sit == 0
            || segment_count_nat == 0
            || segment_count_ssa == 0
            || segment_count_main == 0
            || total_segs != segment_count
        {
            return Err(F2fsError::InvalidGeometry);
        }

        let bps = 1u32 << log_blocks_per_seg;
        let expected_sit = cp_blkaddr
            .checked_add(
                segment_count_ckpt
                    .checked_mul(bps)
                    .ok_or(F2fsError::InvalidGeometry)?,
            )
            .ok_or(F2fsError::InvalidGeometry)?;
        let expected_nat = expected_sit
            .checked_add(
                segment_count_sit
                    .checked_mul(bps)
                    .ok_or(F2fsError::InvalidGeometry)?,
            )
            .ok_or(F2fsError::InvalidGeometry)?;
        let expected_ssa = expected_nat
            .checked_add(
                segment_count_nat
                    .checked_mul(bps)
                    .ok_or(F2fsError::InvalidGeometry)?,
            )
            .ok_or(F2fsError::InvalidGeometry)?;
        let expected_main = expected_ssa
            .checked_add(
                segment_count_ssa
                    .checked_mul(bps)
                    .ok_or(F2fsError::InvalidGeometry)?,
            )
            .ok_or(F2fsError::InvalidGeometry)?;

        if cp_blkaddr < segment0_blkaddr
            || sit_blkaddr != expected_sit
            || nat_blkaddr != expected_nat
            || ssa_blkaddr != expected_ssa
            || main_blkaddr != expected_main
        {
            return Err(F2fsError::InvalidGeometry);
        }

        let main_end = u64::from(main_blkaddr)
            .checked_add(
                u64::from(segment_count_main)
                    .checked_mul(u64::from(bps))
                    .ok_or(F2fsError::BoundsOverflow)?,
            )
            .ok_or(F2fsError::BoundsOverflow)?;
        if main_end > block_count {
            return Err(F2fsError::InvalidGeometry);
        }

        if root_ino == 0
            || node_ino == 0
            || meta_ino == 0
            || root_ino == node_ino
            || root_ino == meta_ino
        {
            return Err(F2fsError::InvalidSuperblock);
        }

        // Verify CRC32 when F2FS_FEATURE_SB_CHKSUM is active.
        if (feature & F2FS_FEATURE_SB_CHKSUM) != 0 {
            if checksum_offset as usize != F2FS_SB_CHKSUM_OFFSET {
                return Err(F2fsError::InvalidSuperblock);
            }
            let calc = f2fs_crc32(&sb_slice[..F2FS_SB_CHKSUM_OFFSET]);
            if calc != crc {
                return Err(F2fsError::ChecksumMismatch);
            }
        }

        Ok(Self {
            major_ver,
            minor_ver,
            log_sectorsize,
            log_sectors_per_block,
            log_blocksize,
            log_blocks_per_seg,
            segs_per_sec,
            secs_per_zone,
            checksum_offset,
            block_count,
            section_count,
            segment_count,
            segment_count_ckpt,
            segment_count_sit,
            segment_count_nat,
            segment_count_ssa,
            segment_count_main,
            segment0_blkaddr,
            cp_blkaddr,
            sit_blkaddr,
            nat_blkaddr,
            ssa_blkaddr,
            main_blkaddr,
            root_ino,
            node_ino,
            meta_ino,
            uuid,
            volume_name: name_str,
            feature,
            encoding,
            encoding_flags,
            crc,
        })
    }

    /// Encodes the superblock into a 3072-byte buffer (ready to be placed at
    /// offset [`F2FS_SUPER_OFFSET`] inside blocks 0 and 1).
    #[must_use]
    pub fn encode(&self) -> [u8; F2FS_SB_SIZE] {
        let mut buf = [0u8; F2FS_SB_SIZE];
        wr_u32(&mut buf, 0, F2FS_SUPER_MAGIC);
        wr_u16(&mut buf, 4, self.major_ver);
        wr_u16(&mut buf, 6, self.minor_ver);
        wr_u32(&mut buf, 8, self.log_sectorsize);
        wr_u32(&mut buf, 12, self.log_sectors_per_block);
        wr_u32(&mut buf, 16, self.log_blocksize);
        wr_u32(&mut buf, 20, self.log_blocks_per_seg);
        wr_u32(&mut buf, 24, self.segs_per_sec);
        wr_u32(&mut buf, 28, self.secs_per_zone);
        let csum_off = if self.has_sb_checksum() {
            F2FS_SB_CHKSUM_OFFSET as u32
        } else {
            self.checksum_offset
        };
        wr_u32(&mut buf, 32, csum_off);
        wr_u64(&mut buf, 36, self.block_count);
        wr_u32(&mut buf, 44, self.section_count);
        wr_u32(&mut buf, 48, self.segment_count);
        wr_u32(&mut buf, 52, self.segment_count_ckpt);
        wr_u32(&mut buf, 56, self.segment_count_sit);
        wr_u32(&mut buf, 60, self.segment_count_nat);
        wr_u32(&mut buf, 64, self.segment_count_ssa);
        wr_u32(&mut buf, 68, self.segment_count_main);
        wr_u32(&mut buf, 72, self.segment0_blkaddr);
        wr_u32(&mut buf, 76, self.cp_blkaddr);
        wr_u32(&mut buf, 80, self.sit_blkaddr);
        wr_u32(&mut buf, 84, self.nat_blkaddr);
        wr_u32(&mut buf, 88, self.ssa_blkaddr);
        wr_u32(&mut buf, 92, self.main_blkaddr);
        wr_u32(&mut buf, 96, self.root_ino);
        wr_u32(&mut buf, 100, self.node_ino);
        wr_u32(&mut buf, 104, self.meta_ino);
        buf[108..124].copy_from_slice(&self.uuid);
        for (i, unit) in self.volume_name.encode_utf16().take(511).enumerate() {
            wr_u16(&mut buf, SB_OFF_VOLUME_NAME + i * 2, unit);
        }
        wr_u32(&mut buf, SB_OFF_FEATURE, self.feature);
        wr_u16(&mut buf, SB_OFF_ENCODING, self.encoding);
        wr_u16(&mut buf, SB_OFF_ENCODING_FLAGS, self.encoding_flags);
        if self.has_sb_checksum() {
            let crc = f2fs_crc32(&buf[..F2FS_SB_CHKSUM_OFFSET]);
            wr_u32(&mut buf, F2FS_SB_CHKSUM_OFFSET, crc);
        }
        buf
    }

    /// Computes a valid superblock layout for a new volume of `block_count` 4 KiB blocks.
    pub fn build_layout(
        block_count: u64,
        volume_name: &str,
        uuid: [u8; 16],
        feature: u32,
    ) -> Result<Self> {
        let bps = u64::from(F2FS_BLOCKS_PER_SEG);
        let seg0_blkaddr: u32 = F2FS_BLOCKS_PER_SEG;
        // Minimum layout: 1 segment boot/SB + 2 CKPT + 2 SIT + 2 NAT + 1 SSA + 4 Main = 12 segs (24 MiB).
        let min_blocks = u64::from(seg0_blkaddr) + 12 * bps;
        if block_count < min_blocks {
            return Err(F2fsError::InvalidGeometry);
        }
        let usable_segs = u32::try_from((block_count - u64::from(seg0_blkaddr)) / bps)
            .map_err(|_| F2fsError::BoundsOverflow)?;
        let segment_count_ckpt = 2u32;
        let segment_count_sit = 2u32;
        let segment_count_nat = 2u32;
        let segment_count_ssa = usable_segs.div_ceil(F2FS_BLOCKS_PER_SEG).max(1);
        let meta_segs =
            segment_count_ckpt + segment_count_sit + segment_count_nat + segment_count_ssa;
        if usable_segs <= meta_segs + 2 {
            return Err(F2fsError::InvalidGeometry);
        }
        let segment_count_main = usable_segs - meta_segs;

        let cp_blkaddr = seg0_blkaddr;
        let sit_blkaddr = cp_blkaddr + segment_count_ckpt * F2FS_BLOCKS_PER_SEG;
        let nat_blkaddr = sit_blkaddr + segment_count_sit * F2FS_BLOCKS_PER_SEG;
        let ssa_blkaddr = nat_blkaddr + segment_count_nat * F2FS_BLOCKS_PER_SEG;
        let main_blkaddr = ssa_blkaddr + segment_count_ssa * F2FS_BLOCKS_PER_SEG;

        let effective_feature = feature | F2FS_FEATURE_SB_CHKSUM;
        let mut sb = Self {
            major_ver: 1,
            minor_ver: 16,
            log_sectorsize: F2FS_LOG_SECTORSIZE,
            log_sectors_per_block: F2FS_LOG_SECTORS_PER_BLOCK,
            log_blocksize: F2FS_LOG_BLOCKSIZE,
            log_blocks_per_seg: F2FS_LOG_BLOCKS_PER_SEG,
            segs_per_sec: 1,
            secs_per_zone: 1,
            checksum_offset: F2FS_SB_CHKSUM_OFFSET as u32,
            block_count,
            section_count: segment_count_main,
            segment_count: usable_segs,
            segment_count_ckpt,
            segment_count_sit,
            segment_count_nat,
            segment_count_ssa,
            segment_count_main,
            segment0_blkaddr: seg0_blkaddr,
            cp_blkaddr,
            sit_blkaddr,
            nat_blkaddr,
            ssa_blkaddr,
            main_blkaddr,
            root_ino: 3,
            node_ino: 1,
            meta_ino: 2,
            uuid,
            volume_name: String::from(volume_name),
            feature: effective_feature,
            encoding: if (effective_feature & F2FS_FEATURE_CASEFOLD) != 0 {
                1
            } else {
                0
            },
            encoding_flags: 0,
            crc: 0,
        };
        let encoded = sb.encode();
        sb.crc = rd_u32(&encoded, F2FS_SB_CHKSUM_OFFSET);
        Ok(sb)
    }

    /// Selects the first valid superblock from primary (block 0) and backup (block 1).
    pub fn select_valid(
        sb0_block: &[u8; F2FS_BLKSIZE],
        sb1_block: &[u8; F2FS_BLKSIZE],
    ) -> Result<Self> {
        match Self::decode(&sb0_block[F2FS_SUPER_OFFSET..]) {
            Ok(sb) => Ok(sb),
            Err(_) => Self::decode(&sb1_block[F2FS_SUPER_OFFSET..]),
        }
    }
}
