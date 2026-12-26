//! F2FS node blocks (`Inode`, direct, indirect) and node footer helpers.

use alloc::string::String;

use crate::crc::{f2fs_crc32_raw, is_all_ones, is_all_zeros};
use crate::error::{F2fsError, Result};
use crate::sb::F2FS_BLKSIZE;

/// Byte size of the common node footer at the end of every 4 KiB node block.
pub const NODE_FOOTER_SIZE: usize = 24;
/// Byte offset of the node footer inside a 4 KiB node block.
pub const NODE_FOOTER_OFFSET: usize = F2FS_BLKSIZE - NODE_FOOTER_SIZE; // 4072

/// Number of `i_addr` slots in a standard inode without extra_attr or inline xattr.
pub const DEF_ADDRS_PER_INODE: usize = 923;
/// Number of `i_nid` pointers (`direct[2], indirect[2], double_indirect[1]`).
pub const NIDS_PER_INODE: usize = 5;
/// Number of block addresses or child NIDs inside a direct or indirect node block.
pub const ADDRS_PER_BLOCK: usize = 1018;
/// Byte offset where `i_addr[0]` (or `i_extra_isize` with `F2FS_EXTRA_ATTR`) begins.
pub const INODE_OFF_ADDR: usize = 360;
/// Byte offset where `i_nid[0]` begins inside an inode block.
pub const INODE_OFF_NID: usize = INODE_OFF_ADDR + DEF_ADDRS_PER_INODE * 4; // 4052
/// Default inline xattr byte reservation when `F2FS_INLINE_XATTR` is set.
pub const DEFAULT_INLINE_XATTR_ADDRS: usize = 50; // 200 bytes

/// Node footer flag bit: marks a node block written during `fsync` roll-forward.
pub const FSYNC_BIT_SHIFT: u32 = 0;
/// Node footer flag bit: marks a directory-inode `fsync` entry.
pub const DENT_BIT_SHIFT: u32 = 1;
/// Node footer flag bit: marks a cold node.
pub const COLD_BIT_SHIFT: u32 = 2;

/// Inode `i_inline` flag: inline xattrs occupy the tail of `i_addr`.
pub const F2FS_INLINE_XATTR: u8 = 0x01;
/// Inode `i_inline` flag: small file contents stored inline in `i_addr[1..]`.
pub const F2FS_INLINE_DATA: u8 = 0x02;
/// Inode `i_inline` flag: small directory entries stored inline in `i_addr[1..]`.
pub const F2FS_INLINE_DENTRY: u8 = 0x04;
/// Inode `i_inline` flag: inline data contains valid non-empty bytes.
pub const F2FS_DATA_EXIST: u8 = 0x08;
/// Inode `i_inline` flag: `.` and `..` are synthesized rather than stored in dentry block.
pub const F2FS_INLINE_DOTS: u8 = 0x10;
/// Inode `i_inline` flag: extra attribute header present at `i_addr[0..]`.
pub const F2FS_EXTRA_ATTR: u8 = 0x20;

/// Inode `i_flags` bit: directory uses case-insensitive matching.
pub const F2FS_CASEFOLD_FL: u32 = 0x4000_0000;

/// POSIX file type mask for `i_mode`.
pub const S_IFMT: u16 = 0o170000;
/// POSIX directory mode bit.
pub const S_IFDIR: u16 = 0o040000;
/// POSIX regular file mode bit.
pub const S_IFREG: u16 = 0o100000;
/// POSIX symlink mode bit.
pub const S_IFLNK: u16 = 0o120000;

/// F2FS directory entry file types.
pub const F2FS_FT_UNKNOWN: u8 = 0;
/// Regular file.
pub const F2FS_FT_REG_FILE: u8 = 1;
/// Directory.
pub const F2FS_FT_DIR: u8 = 2;
/// Symbolic link.
pub const F2FS_FT_SYMLINK: u8 = 7;

/// Common 24-byte footer stored at bytes `4072..4096` of every node block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeFooter {
    /// Node ID (`== ino` for inode blocks).
    pub nid: u32,
    /// Owning inode number.
    pub ino: u32,
    /// Footer flags (`FSYNC_BIT`, `DENT_BIT`, `COLD_BIT`, offset in high bits).
    pub flag: u32,
    /// Checkpoint version when this node block was written.
    pub cp_ver: u64,
    /// Next node block address in the `WarmNode` roll-forward chain.
    pub next_blkaddr: u32,
}

impl NodeFooter {
    /// Returns `true` if `FSYNC_BIT` is set.
    #[inline]
    #[must_use]
    pub const fn is_fsync(self) -> bool {
        (self.flag & (1u32 << FSYNC_BIT_SHIFT)) != 0
    }

    /// Returns `true` if `DENT_BIT` is set.
    #[inline]
    #[must_use]
    pub const fn is_dent(self) -> bool {
        (self.flag & (1u32 << DENT_BIT_SHIFT)) != 0
    }

    /// Sets or clears `FSYNC_BIT`.
    pub fn set_fsync(&mut self, val: bool) {
        if val {
            self.flag |= 1u32 << FSYNC_BIT_SHIFT;
        } else {
            self.flag &= !(1u32 << FSYNC_BIT_SHIFT);
        }
    }

    /// Sets or clears `DENT_BIT`.
    pub fn set_dent(&mut self, val: bool) {
        if val {
            self.flag |= 1u32 << DENT_BIT_SHIFT;
        } else {
            self.flag &= !(1u32 << DENT_BIT_SHIFT);
        }
    }

    /// Decodes the footer from a 4096-byte node block.
    pub fn decode(blk: &[u8; F2FS_BLKSIZE]) -> Self {
        let f = &blk[NODE_FOOTER_OFFSET..];
        Self {
            nid: u32::from_le_bytes([f[0], f[1], f[2], f[3]]),
            ino: u32::from_le_bytes([f[4], f[5], f[6], f[7]]),
            flag: u32::from_le_bytes([f[8], f[9], f[10], f[11]]),
            cp_ver: u64::from_le_bytes([f[12], f[13], f[14], f[15], f[16], f[17], f[18], f[19]]),
            next_blkaddr: u32::from_le_bytes([f[20], f[21], f[22], f[23]]),
        }
    }

    /// Encodes the footer into bytes `4072..4096` of `blk`.
    pub fn encode_into(self, blk: &mut [u8; F2FS_BLKSIZE]) {
        let f = &mut blk[NODE_FOOTER_OFFSET..];
        f[0..4].copy_from_slice(&self.nid.to_le_bytes());
        f[4..8].copy_from_slice(&self.ino.to_le_bytes());
        f[8..12].copy_from_slice(&self.flag.to_le_bytes());
        f[12..20].copy_from_slice(&self.cp_ver.to_le_bytes());
        f[20..24].copy_from_slice(&self.next_blkaddr.to_le_bytes());
    }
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

/// Decoded F2FS inode block (preserving the full raw 4 KiB buffer for exact round-tripping).
#[derive(Clone, Debug)]
pub struct InodeBlock {
    /// Raw 4096-byte node block contents.
    pub raw: [u8; F2FS_BLKSIZE],
    /// Decoded node footer.
    pub footer: NodeFooter,
}

impl InodeBlock {
    /// Constructs a new empty inode block with default extra_attr size `0`.
    #[must_use]
    pub fn new(nid: u32, mode: u16, cp_ver: u64) -> Self {
        let mut raw = [0u8; F2FS_BLKSIZE];
        wr_u16(&mut raw, 0, mode);
        let footer = NodeFooter {
            nid,
            ino: nid,
            flag: 0,
            cp_ver,
            next_blkaddr: 0,
        };
        footer.encode_into(&mut raw);
        Self { raw, footer }
    }

    /// Decodes and validates an inode block from raw bytes.
    pub fn decode(blk: [u8; F2FS_BLKSIZE], expected_ino: u32) -> Result<Self> {
        if is_all_ones(&blk) || is_all_zeros(&blk) {
            return Err(F2fsError::PoisonedRead);
        }
        let footer = NodeFooter::decode(&blk);
        if footer.nid != expected_ino || footer.ino != expected_ino {
            return Err(F2fsError::InvalidNode);
        }
        let inline_flags = blk[3];
        if (inline_flags & F2FS_EXTRA_ATTR) != 0 {
            let extra_isize = rd_u16(&blk, INODE_OFF_ADDR) as usize;
            if extra_isize % 4 != 0 || extra_isize > 320 {
                return Err(F2fsError::InvalidNode);
            }
        }
        let namelen = rd_u32(&blk, 88) as usize;
        if namelen > 255 {
            return Err(F2fsError::InvalidNode);
        }
        Ok(Self { raw: blk, footer })
    }

    /// Returns POSIX `i_mode`.
    #[inline]
    #[must_use]
    pub fn mode(&self) -> u16 {
        rd_u16(&self.raw, 0)
    }
    /// Sets POSIX `i_mode`.
    pub fn set_mode(&mut self, mode: u16) {
        wr_u16(&mut self.raw, 0, mode);
    }

    /// Returns `true` if this inode is a directory.
    #[inline]
    #[must_use]
    pub fn is_dir(&self) -> bool {
        (self.mode() & S_IFMT) == S_IFDIR
    }
    /// Returns `true` if this inode is a regular file.
    #[inline]
    #[must_use]
    pub fn is_reg(&self) -> bool {
        (self.mode() & S_IFMT) == S_IFREG
    }
    /// Returns `true` if this inode is a symbolic link.
    #[inline]
    #[must_use]
    pub fn is_symlink(&self) -> bool {
        (self.mode() & S_IFMT) == S_IFLNK
    }

    /// Returns the `F2FS_FT_*` directory entry type matching `i_mode`.
    #[must_use]
    pub fn ftype(&self) -> u8 {
        if self.is_dir() {
            F2FS_FT_DIR
        } else if self.is_symlink() {
            F2FS_FT_SYMLINK
        } else if self.is_reg() {
            F2FS_FT_REG_FILE
        } else {
            F2FS_FT_UNKNOWN
        }
    }

    /// Returns `i_inline` flags.
    #[inline]
    #[must_use]
    pub fn inline_flags(&self) -> u8 {
        self.raw[3]
    }
    /// Sets `i_inline` flags.
    pub fn set_inline_flags(&mut self, flags: u8) {
        self.raw[3] = flags;
    }

    /// Returns `i_uid`.
    #[must_use]
    pub fn uid(&self) -> u32 {
        rd_u32(&self.raw, 4)
    }
    /// Sets `i_uid`.
    pub fn set_uid(&mut self, v: u32) {
        wr_u32(&mut self.raw, 4, v);
    }

    /// Returns `i_gid`.
    #[must_use]
    pub fn gid(&self) -> u32 {
        rd_u32(&self.raw, 8)
    }
    /// Sets `i_gid`.
    pub fn set_gid(&mut self, v: u32) {
        wr_u32(&mut self.raw, 8, v);
    }

    /// Returns hard link count `i_links`.
    #[must_use]
    pub fn links(&self) -> u32 {
        rd_u32(&self.raw, 12)
    }
    /// Sets hard link count `i_links`.
    pub fn set_links(&mut self, v: u32) {
        wr_u32(&mut self.raw, 12, v);
    }

    /// Returns file size in bytes `i_size`.
    #[must_use]
    pub fn size(&self) -> u64 {
        rd_u64(&self.raw, 16)
    }
    /// Sets file size in bytes `i_size`.
    pub fn set_size(&mut self, v: u64) {
        wr_u64(&mut self.raw, 16, v);
    }

    /// Returns allocated block count `i_blocks` (includes inode block itself).
    #[must_use]
    pub fn blocks(&self) -> u64 {
        rd_u64(&self.raw, 24)
    }
    /// Sets allocated block count `i_blocks`.
    pub fn set_blocks(&mut self, v: u64) {
        wr_u64(&mut self.raw, 24, v);
    }

    /// Returns `i_atime` seconds.
    #[must_use]
    pub fn atime(&self) -> u64 {
        rd_u64(&self.raw, 32)
    }
    /// Returns `i_ctime` seconds.
    #[must_use]
    pub fn ctime(&self) -> u64 {
        rd_u64(&self.raw, 40)
    }
    /// Returns `i_mtime` seconds.
    #[must_use]
    pub fn mtime(&self) -> u64 {
        rd_u64(&self.raw, 48)
    }
    /// Sets `i_atime`/`i_ctime`/`i_mtime` seconds.
    pub fn set_times(&mut self, sec: u64) {
        wr_u64(&mut self.raw, 32, sec);
        wr_u64(&mut self.raw, 40, sec);
        wr_u64(&mut self.raw, 48, sec);
    }

    /// Returns external xattr node ID `i_xattr_nid`.
    #[must_use]
    pub fn xattr_nid(&self) -> u32 {
        rd_u32(&self.raw, 76)
    }
    /// Sets external xattr node ID `i_xattr_nid`.
    pub fn set_xattr_nid(&mut self, nid: u32) {
        wr_u32(&mut self.raw, 76, nid);
    }

    /// Returns inode `i_flags`.
    #[must_use]
    pub fn flags(&self) -> u32 {
        rd_u32(&self.raw, 80)
    }
    /// Sets inode `i_flags`.
    pub fn set_flags(&mut self, flags: u32) {
        wr_u32(&mut self.raw, 80, flags);
    }

    /// Returns parent inode number `i_pino`.
    #[must_use]
    pub fn pino(&self) -> u32 {
        rd_u32(&self.raw, 84)
    }
    /// Sets parent inode number `i_pino`.
    pub fn set_pino(&mut self, pino: u32) {
        wr_u32(&mut self.raw, 84, pino);
    }

    /// Returns the stored entry name from `i_name`.
    #[must_use]
    pub fn name(&self) -> String {
        let len = (rd_u32(&self.raw, 88) as usize).min(255);
        String::from(core::str::from_utf8(&self.raw[92..92 + len]).unwrap_or(""))
    }

    /// Stores the entry name into `i_namelen` / `i_name`.
    pub fn set_name(&mut self, name: &[u8]) {
        let len = name.len().min(255);
        wr_u32(&mut self.raw, 88, len as u32);
        self.raw[92..92 + 255].fill(0);
        self.raw[92..92 + len].copy_from_slice(&name[..len]);
    }

    /// Returns `extra_isize` in bytes (`0` if `F2FS_EXTRA_ATTR` is clear).
    #[must_use]
    pub fn extra_isize(&self) -> usize {
        if (self.inline_flags() & F2FS_EXTRA_ATTR) != 0 {
            rd_u16(&self.raw, INODE_OFF_ADDR) as usize
        } else {
            0
        }
    }

    /// Returns inline xattr byte size (`0` if `F2FS_INLINE_XATTR` is clear).
    #[must_use]
    pub fn inline_xattr_bytes(&self) -> usize {
        if (self.inline_flags() & F2FS_INLINE_XATTR) == 0 {
            return 0;
        }
        if (self.inline_flags() & F2FS_EXTRA_ATTR) != 0 && self.extra_isize() >= 4 {
            let addrs = rd_u16(&self.raw, INODE_OFF_ADDR + 2) as usize;
            if addrs > 0 && addrs <= DEF_ADDRS_PER_INODE {
                return addrs * 4;
            }
        }
        DEFAULT_INLINE_XATTR_ADDRS * 4
    }

    /// Byte offset where effective `i_addr[0]` starts (after `extra_isize`).
    #[must_use]
    pub fn addrs_start_byte(&self) -> usize {
        INODE_OFF_ADDR + self.extra_isize()
    }

    /// Number of usable 32-bit block pointer slots in `i_addr`.
    #[must_use]
    pub fn addrs_per_inode(&self) -> usize {
        let used = self.extra_isize() + self.inline_xattr_bytes();
        let total = DEF_ADDRS_PER_INODE * 4;
        total.saturating_sub(used) / 4
    }

    /// Returns the inline data/dentry byte range inside `self.raw` (`i_addr[1..]`).
    #[must_use]
    pub fn inline_payload_range(&self) -> Option<(usize, usize)> {
        let start = self.addrs_start_byte().checked_add(4)?;
        let end = INODE_OFF_NID.checked_sub(self.inline_xattr_bytes())?;
        if start <= end && end <= F2FS_BLKSIZE {
            Some((start, end))
        } else {
            None
        }
    }

    /// Maximum inline data bytes that fit in this inode.
    #[must_use]
    pub fn max_inline_data(&self) -> usize {
        self.inline_payload_range().map_or(0, |(s, e)| e - s)
    }

    /// Returns a read-only slice covering inline data or inline dentry payload.
    #[must_use]
    pub fn inline_payload(&self) -> Option<&[u8]> {
        let (s, e) = self.inline_payload_range()?;
        Some(&self.raw[s..e])
    }

    /// Returns a mutable slice covering inline data or inline dentry payload.
    pub fn inline_payload_mut(&mut self) -> Option<&mut [u8]> {
        let (s, e) = self.inline_payload_range()?;
        Some(&mut self.raw[s..e])
    }

    /// Returns a read-only slice covering the inline xattr area, if enabled.
    #[must_use]
    pub fn inline_xattr_slice(&self) -> Option<&[u8]> {
        let xbytes = self.inline_xattr_bytes();
        if xbytes == 0 || xbytes > DEF_ADDRS_PER_INODE * 4 {
            return None;
        }
        Some(&self.raw[INODE_OFF_NID - xbytes..INODE_OFF_NID])
    }

    /// Returns a mutable slice covering the inline xattr area, if enabled.
    pub fn inline_xattr_slice_mut(&mut self) -> Option<&mut [u8]> {
        let xbytes = self.inline_xattr_bytes();
        if xbytes == 0 || xbytes > DEF_ADDRS_PER_INODE * 4 {
            return None;
        }
        Some(&mut self.raw[INODE_OFF_NID - xbytes..INODE_OFF_NID])
    }

    /// Reads `i_addr[idx]`.
    pub fn get_addr(&self, idx: usize) -> Result<u32> {
        if idx >= self.addrs_per_inode() {
            return Err(F2fsError::BoundsOverflow);
        }
        let off = self.addrs_start_byte() + idx * 4;
        Ok(rd_u32(&self.raw, off))
    }

    /// Writes `i_addr[idx]`.
    pub fn set_addr(&mut self, idx: usize, blkaddr: u32) -> Result<()> {
        if idx >= self.addrs_per_inode() {
            return Err(F2fsError::BoundsOverflow);
        }
        let off = self.addrs_start_byte() + idx * 4;
        wr_u32(&mut self.raw, off, blkaddr);
        Ok(())
    }

    /// Reads `i_nid[idx]` (`0..5`).
    pub fn get_nid(&self, idx: usize) -> Result<u32> {
        if idx >= NIDS_PER_INODE {
            return Err(F2fsError::BoundsOverflow);
        }
        Ok(rd_u32(&self.raw, INODE_OFF_NID + idx * 4))
    }

    /// Writes `i_nid[idx]` (`0..5`).
    pub fn set_nid(&mut self, idx: usize, nid: u32) -> Result<()> {
        if idx >= NIDS_PER_INODE {
            return Err(F2fsError::BoundsOverflow);
        }
        wr_u32(&mut self.raw, INODE_OFF_NID + idx * 4, nid);
        Ok(())
    }

    /// Computes and writes `i_inode_checksum` when `F2FS_EXTRA_ATTR` is active with `extra_isize >= 12`.
    pub fn update_checksum(&mut self, chksum_seed: u32) {
        if (self.inline_flags() & F2FS_EXTRA_ATTR) != 0 && self.extra_isize() >= 12 {
            // Ensure footer bytes [4072..4096] match before checksumming the full 4 KiB block.
            self.footer.encode_into(&mut self.raw);
            // Zero out i_inode_checksum (offset INODE_OFF_ADDR + 8 = 368).
            wr_u32(&mut self.raw, INODE_OFF_ADDR + 8, 0);
            let mut crc = f2fs_crc32_raw(chksum_seed, &self.footer.ino.to_le_bytes());
            // i_generation lives at byte offset 68..72.
            crc = f2fs_crc32_raw(crc, &self.raw[68..72]);
            crc = f2fs_crc32_raw(crc, &self.raw);
            wr_u32(&mut self.raw, INODE_OFF_ADDR + 8, crc);
        }
    }

    /// Serializes `self.footer` back into `self.raw` and returns the 4 KiB block.
    #[must_use]
    pub fn encode(&mut self) -> [u8; F2FS_BLKSIZE] {
        self.footer.encode_into(&mut self.raw);
        self.raw
    }
}

/// Decoded direct node block mapping 1018 data block addresses.
#[derive(Clone, Debug)]
pub struct DirectNodeBlock {
    /// Raw 4096-byte block.
    pub raw: [u8; F2FS_BLKSIZE],
    /// Decoded footer.
    pub footer: NodeFooter,
}

impl DirectNodeBlock {
    /// Creates an empty direct node block.
    #[must_use]
    pub fn new(nid: u32, ino: u32, cp_ver: u64) -> Self {
        let mut raw = [0u8; F2FS_BLKSIZE];
        let footer = NodeFooter {
            nid,
            ino,
            flag: 0,
            cp_ver,
            next_blkaddr: 0,
        };
        footer.encode_into(&mut raw);
        Self { raw, footer }
    }

    /// Decodes a direct node block and validates its footer owner.
    pub fn decode(blk: [u8; F2FS_BLKSIZE], expected_nid: u32, expected_ino: u32) -> Result<Self> {
        if is_all_ones(&blk) || is_all_zeros(&blk) {
            return Err(F2fsError::PoisonedRead);
        }
        let footer = NodeFooter::decode(&blk);
        if footer.nid != expected_nid || footer.ino != expected_ino {
            return Err(F2fsError::InvalidNode);
        }
        Ok(Self { raw: blk, footer })
    }

    /// Reads `addr[idx]`.
    pub fn get_entry(&self, idx: usize) -> Result<u32> {
        if idx >= ADDRS_PER_BLOCK {
            return Err(F2fsError::BoundsOverflow);
        }
        Ok(rd_u32(&self.raw, idx * 4))
    }

    /// Writes `addr[idx]`.
    pub fn set_entry(&mut self, idx: usize, val: u32) -> Result<()> {
        if idx >= ADDRS_PER_BLOCK {
            return Err(F2fsError::BoundsOverflow);
        }
        wr_u32(&mut self.raw, idx * 4, val);
        Ok(())
    }

    /// Serializes footer and returns the 4 KiB block.
    #[must_use]
    pub fn encode(&mut self) -> [u8; F2FS_BLKSIZE] {
        self.footer.encode_into(&mut self.raw);
        self.raw
    }
}

/// Indirect node block mapping 1018 child node IDs (same layout as direct node).
pub type IndirectNodeBlock = DirectNodeBlock;

/// Maps a logical file block offset to its location in the F2FS node tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DataBlockLoc {
    /// Directly in `inode.i_addr[idx]`.
    Inode(usize),
    /// In direct node `i_nid[dnode_slot]` at entry `entry_idx` (`dnode_slot` is 0 or 1).
    Direct {
        /// Index into `inode.i_nid` (`0` or `1`).
        nid_slot: usize,
        /// Offset within the direct node block (`0..1018`).
        entry_idx: usize,
    },
    /// In indirect node `i_nid[ind_slot]` -> direct node `direct_idx` -> `entry_idx`.
    Indirect {
        /// Index into `inode.i_nid` (`2` or `3`).
        nid_slot: usize,
        /// Index within the indirect node block (`0..1018`).
        direct_idx: usize,
        /// Offset within the direct node block (`0..1018`).
        entry_idx: usize,
    },
    /// In double-indirect node `i_nid[4]` -> indirect `ind_idx` -> direct `direct_idx` -> `entry_idx`.
    DoubleIndirect {
        /// Index inside the double-indirect node block.
        ind_idx: usize,
        /// Index inside the indirect node block.
        direct_idx: usize,
        /// Offset inside the direct node block.
        entry_idx: usize,
    },
}

/// Resolves a logical file block number into its node-tree path.
pub fn locate_data_block(lblk: u64, addrs_per_inode: usize) -> Result<DataBlockLoc> {
    let api = addrs_per_inode as u64;
    if lblk < api {
        return Ok(DataBlockLoc::Inode(lblk as usize));
    }
    let apb = ADDRS_PER_BLOCK as u64;
    let rem = lblk - api;
    if rem < apb {
        return Ok(DataBlockLoc::Direct {
            nid_slot: 0,
            entry_idx: rem as usize,
        });
    }
    let rem = rem - apb;
    if rem < apb {
        return Ok(DataBlockLoc::Direct {
            nid_slot: 1,
            entry_idx: rem as usize,
        });
    }
    let rem = rem - apb;
    let per_ind = apb * apb;
    if rem < per_ind {
        return Ok(DataBlockLoc::Indirect {
            nid_slot: 2,
            direct_idx: (rem / apb) as usize,
            entry_idx: (rem % apb) as usize,
        });
    }
    let rem = rem - per_ind;
    if rem < per_ind {
        return Ok(DataBlockLoc::Indirect {
            nid_slot: 3,
            direct_idx: (rem / apb) as usize,
            entry_idx: (rem % apb) as usize,
        });
    }
    let rem = rem - per_ind;
    let per_dind = per_ind.checked_mul(apb).ok_or(F2fsError::BoundsOverflow)?;
    if rem < per_dind {
        let ind_idx = rem / per_ind;
        let sub = rem % per_ind;
        return Ok(DataBlockLoc::DoubleIndirect {
            ind_idx: ind_idx as usize,
            direct_idx: (sub / apb) as usize,
            entry_idx: (sub % apb) as usize,
        });
    }
    Err(F2fsError::BoundsOverflow)
}
