//! XFS v5 superblock (`xfs_dsb_t`) big-endian codec and CRC32C validation.

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};

/// On-disk XFS superblock magic (`"XFSB"`).
pub const XFS_SB_MAGIC: u32 = 0x5846_5342;
/// Minimum sector buffer size holding the XFS v5 superblock.
pub const XFS_SB_SECTOR_SIZE: usize = 512;
/// Byte offset of `sb_crc` in the XFS v5 superblock (`0xE0`).
pub const XFS_SB_CRC_OFFSET: usize = 224;
/// XFS superblock version nibble mask.
pub const XFS_SB_VERSION_NUMBITS: u16 = 0x000f;
/// XFS v5 superblock version number.
pub const XFS_SB_VERSION_5: u16 = 5;
/// Minimum supported XFS v5 block size in bytes.
pub const XFS_MIN_BLOCKSIZE: u32 = 1024;
/// Maximum supported XFS v5 block size in bytes.
pub const XFS_MAX_BLOCKSIZE: u32 = 65_536;
/// Minimum supported XFS v5 sector size in bytes.
pub const XFS_MIN_SECTSIZE: u16 = 512;
/// Maximum supported XFS v5 on-disk inode size in bytes.
pub const XFS_MAX_INODESIZE: u16 = 2048;
/// All-ones 32-bit bus/media poison marker (`DAB-1213`).
pub const XFS_POISON_U32: u32 = 0xFFFF_FFFF;
/// All-ones 64-bit bus/media poison marker (`DAB-1213`).
pub const XFS_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Parsed XFS v5 superblock fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Superblock {
    /// Filesystem block size in bytes (power of two, typically `4096`).
    pub blocksize: u32,
    /// Total number of data blocks across all allocation groups.
    pub dblocks: u64,
    /// Filesystem UUID (16 bytes).
    pub uuid: [u8; 16],
    /// Root directory inode number.
    pub rootino: u64,
    /// Blocks per allocation group.
    pub agblocks: u32,
    /// Number of allocation groups.
    pub agcount: u32,
    /// Internal journal log block count.
    pub logblocks: u32,
    /// Full `sb_versionnum` bitfield (low nibble must be `5`).
    pub versionnum: u16,
    /// Sector size in bytes (power of two, typically `512`).
    pub sectsize: u16,
    /// On-disk inode size in bytes (must be `>= 512` for v5).
    pub inodesize: u16,
    /// Allocated inode count (`sb_icount`).
    pub icount: u64,
    /// Free inode count (`sb_ifree`).
    pub ifree: u64,
    /// Free data block count (`sb_fdblocks`).
    pub fdblocks: u64,
    /// Compatible v5 feature flags (`sb_features_compat`).
    pub features_compat: u32,
    /// Read-only compatible v5 feature flags (`sb_features_ro_compat`).
    pub features_ro_compat: u32,
    /// Incompatible v5 feature flags (`sb_features_incompat`).
    pub features_incompat: u32,
    /// Stored CRC32C checksum (`sb_crc`).
    pub crc: u32,
}

impl Superblock {
    /// Constructs a valid default XFS v5 superblock for the given geometry.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if `blocksize`, `sectsize`,
    /// `agcount`, or `agblocks` are invalid.
    pub fn new(
        blocksize: u32,
        sectsize: u16,
        agcount: u32,
        agblocks: u32,
    ) -> Result<Self, XfsError> {
        if !blocksize.is_power_of_two()
            || !(XFS_MIN_BLOCKSIZE..=XFS_MAX_BLOCKSIZE).contains(&blocksize)
        {
            return Err(XfsError::InvalidGeometry);
        }
        if !sectsize.is_power_of_two()
            || sectsize < XFS_MIN_SECTSIZE
            || u32::from(sectsize) > blocksize
        {
            return Err(XfsError::InvalidGeometry);
        }
        if agcount == 0 || agcount == XFS_POISON_U32 || agblocks < 16 || agblocks == XFS_POISON_U32
        {
            return Err(XfsError::InvalidGeometry);
        }
        let dblocks = (agcount as u64)
            .checked_mul(agblocks as u64)
            .ok_or(XfsError::Overflow)?;
        if dblocks == XFS_POISON_U64 {
            return Err(XfsError::InvalidGeometry);
        }
        // Reserve 4 metadata blocks per AG (SB, AGF, AGI, AGFL).
        let reserved = (agcount as u64).checked_mul(4).ok_or(XfsError::Overflow)?;
        let fdblocks = dblocks
            .checked_sub(reserved)
            .ok_or(XfsError::InvalidGeometry)?;
        Ok(Self {
            blocksize,
            dblocks,
            uuid: [
                0x45, 0x4c, 0x59, 0x53, 0x49, 0x41, 0x00, 0x05, 0x58, 0x46, 0x53, 0x05, 0x00, 0x00,
                0x00, 0x01,
            ],
            rootino: 128,
            agblocks,
            agcount,
            logblocks: 0,
            versionnum: 0xb4b5,
            sectsize,
            inodesize: 512,
            icount: 64,
            ifree: 63,
            fdblocks,
            features_compat: 0,
            features_ro_compat: 0,
            features_incompat: 0x1, // ftype
            crc: 0,
        })
    }

    /// Encodes the superblock into a 512-byte big-endian sector with valid CRC32C.
    #[must_use]
    pub fn encode(&self) -> [u8; XFS_SB_SECTOR_SIZE] {
        let mut buf = [0u8; XFS_SB_SECTOR_SIZE];
        buf[0..4].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&self.blocksize.to_be_bytes());
        buf[8..16].copy_from_slice(&self.dblocks.to_be_bytes());
        buf[32..48].copy_from_slice(&self.uuid);
        buf[56..64].copy_from_slice(&self.rootino.to_be_bytes());
        buf[84..88].copy_from_slice(&self.agblocks.to_be_bytes());
        buf[88..92].copy_from_slice(&self.agcount.to_be_bytes());
        buf[96..100].copy_from_slice(&self.logblocks.to_be_bytes());
        buf[100..102].copy_from_slice(&self.versionnum.to_be_bytes());
        buf[102..104].copy_from_slice(&self.sectsize.to_be_bytes());
        buf[104..106].copy_from_slice(&self.inodesize.to_be_bytes());
        let inopblock = (self.blocksize / self.inodesize as u32) as u16;
        buf[106..108].copy_from_slice(&inopblock.to_be_bytes());
        buf[120] = self.blocksize.trailing_zeros() as u8;
        buf[121] = self.sectsize.trailing_zeros() as u8;
        buf[122] = self.inodesize.trailing_zeros() as u8;
        buf[123] = inopblock.trailing_zeros() as u8;
        buf[128..136].copy_from_slice(&self.icount.to_be_bytes());
        buf[136..144].copy_from_slice(&self.ifree.to_be_bytes());
        buf[144..152].copy_from_slice(&self.fdblocks.to_be_bytes());
        buf[200..204].copy_from_slice(&self.features_compat.to_be_bytes());
        buf[204..208].copy_from_slice(&self.features_ro_compat.to_be_bytes());
        buf[208..212].copy_from_slice(&self.features_incompat.to_be_bytes());
        xfs_write_crc(&mut buf, XFS_SB_CRC_OFFSET);
        buf
    }

    /// Decodes and CRC32C-verifies an XFS v5 superblock sector.
    ///
    /// # Errors
    /// Returns [`XfsError::BufferTooShort`], [`XfsError::BadMagic`],
    /// [`XfsError::UnsupportedVersion`], [`XfsError::BadCrc`], or
    /// [`XfsError::InvalidGeometry`] on invalid input.
    pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
        if buf.len() < XFS_SB_SECTOR_SIZE {
            return Err(XfsError::BufferTooShort);
        }
        let magic = read_be_u32(buf, 0);
        if magic != XFS_SB_MAGIC {
            return Err(XfsError::BadMagic);
        }
        let versionnum = read_be_u16(buf, 100);
        if (versionnum & XFS_SB_VERSION_NUMBITS) != XFS_SB_VERSION_5 {
            return Err(XfsError::UnsupportedVersion);
        }
        let sectsize = read_be_u16(buf, 102);
        let crc_len = (sectsize as usize).min(buf.len());
        if crc_len < XFS_SB_SECTOR_SIZE || !xfs_check_crc(&buf[..crc_len], XFS_SB_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        let blocksize = read_be_u32(buf, 4);
        let dblocks = read_be_u64(buf, 8);
        let rootino = read_be_u64(buf, 56);
        let agblocks = read_be_u32(buf, 84);
        let agcount = read_be_u32(buf, 88);
        let logblocks = read_be_u32(buf, 96);
        let inodesize = read_be_u16(buf, 104);
        let icount = read_be_u64(buf, 128);
        let ifree = read_be_u64(buf, 136);
        let fdblocks = read_be_u64(buf, 144);
        if !blocksize.is_power_of_two()
            || !(XFS_MIN_BLOCKSIZE..=XFS_MAX_BLOCKSIZE).contains(&blocksize)
            || !sectsize.is_power_of_two()
            || sectsize < XFS_MIN_SECTSIZE
            || u32::from(sectsize) > blocksize
            || agcount == 0
            || agcount == XFS_POISON_U32
            || agblocks < 16
            || agblocks == XFS_POISON_U32
            || !inodesize.is_power_of_two()
            || !(512..=XFS_MAX_INODESIZE).contains(&inodesize)
            || u32::from(inodesize) > blocksize
        {
            return Err(XfsError::InvalidGeometry);
        }
        let max_dblocks = u64::from(agcount)
            .checked_mul(u64::from(agblocks))
            .ok_or(XfsError::Overflow)?;
        let min_dblocks = u64::from(agcount - 1)
            .checked_mul(u64::from(agblocks))
            .ok_or(XfsError::Overflow)?;
        if dblocks == 0
            || dblocks == XFS_POISON_U64
            || dblocks <= min_dblocks
            || dblocks > max_dblocks
            || logblocks == XFS_POISON_U32
            || u64::from(logblocks) >= dblocks
            || rootino == 0
            || rootino == XFS_POISON_U64
            || fdblocks > dblocks
            || ifree > icount
        {
            return Err(XfsError::InvalidGeometry);
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[32..48]);
        Ok(Self {
            blocksize,
            dblocks,
            uuid,
            rootino,
            agblocks,
            agcount,
            logblocks,
            versionnum,
            sectsize,
            inodesize,
            icount,
            ifree,
            fdblocks,
            features_compat: read_be_u32(buf, 200),
            features_ro_compat: read_be_u32(buf, 204),
            features_incompat: read_be_u32(buf, 208),
            crc: read_be_u32(buf, XFS_SB_CRC_OFFSET),
        })
    }
}

#[inline]
pub(crate) fn read_be_u16(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
pub(crate) fn read_be_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
pub(crate) fn read_be_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_be_bytes([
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn superblock_roundtrip_and_tamper_reject() {
        let sb = Superblock::new(4096, 512, 2, 1024).unwrap();
        let mut raw = sb.encode();
        let decoded = Superblock::decode(&raw).unwrap();
        assert_eq!(decoded.blocksize, 4096);
        assert_eq!(decoded.agcount, 2);
        assert_eq!(decoded.dblocks, 2048);
        assert_eq!(decoded.fdblocks, 2040);

        raw[84] ^= 0xff;
        assert_eq!(Superblock::decode(&raw), Err(XfsError::BadCrc));

        // Geometry hardening: dblocks == 0, dblocks > agcount*agblocks, blocksize < 1024, non-pow2 inodesize.
        let mut bad = sb;
        bad.dblocks = 0;
        assert_eq!(
            Superblock::decode(&bad.encode()),
            Err(XfsError::InvalidGeometry)
        );

        let mut bad = sb;
        bad.dblocks = (bad.agcount as u64) * (bad.agblocks as u64) + 1;
        assert_eq!(
            Superblock::decode(&bad.encode()),
            Err(XfsError::InvalidGeometry)
        );

        let mut bad = sb;
        bad.blocksize = 512;
        assert_eq!(
            Superblock::decode(&bad.encode()),
            Err(XfsError::InvalidGeometry)
        );

        let mut bad = sb;
        bad.dblocks = bad.agblocks as u64;
        bad.fdblocks = 0;
        assert_eq!(
            Superblock::decode(&bad.encode()),
            Err(XfsError::InvalidGeometry)
        );

        let mut bad = sb;
        bad.inodesize = 768;
        assert_eq!(
            Superblock::decode(&bad.encode()),
            Err(XfsError::InvalidGeometry)
        );
    }

    #[test]
    fn superblock_rejects_poison_zero_and_inconsistent_geometry() {
        // Poison rootino and dblocks exceeding agcount * agblocks must fail closed.
        let mut sb = Superblock::new(4096, 512, 2, 1024).unwrap();
        sb.rootino = XFS_POISON_U64;
        assert_eq!(
            Superblock::decode(&sb.encode()),
            Err(XfsError::InvalidGeometry)
        );

        let mut sb2 = Superblock::new(4096, 512, 2, 1024).unwrap();
        sb2.dblocks = 4096;
        assert_eq!(
            Superblock::decode(&sb2.encode()),
            Err(XfsError::InvalidGeometry)
        );

        // Zero/sub-1024 blocksize must fail closed even with a valid CRC32C.
        let mut sb3 = Superblock::new(4096, 512, 2, 1024).unwrap();
        let mut raw = sb3.encode();
        raw[4..8].copy_from_slice(&0u32.to_be_bytes());
        xfs_write_crc(&mut raw, XFS_SB_CRC_OFFSET);
        assert_eq!(Superblock::decode(&raw), Err(XfsError::InvalidGeometry));

        // Poison logblocks and inverted ifree/icount rejected.
        sb3.logblocks = XFS_POISON_U32;
        assert_eq!(
            Superblock::decode(&sb3.encode()),
            Err(XfsError::InvalidGeometry)
        );
        let mut sb4 = Superblock::new(4096, 512, 2, 1024).unwrap();
        sb4.ifree = sb4.icount + 1;
        assert_eq!(
            Superblock::decode(&sb4.encode()),
            Err(XfsError::InvalidGeometry)
        );
    }
}
