//! XFS v3 on-disk inode (`xfs_dinode_t`) big-endian codec with CRC32C.

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::sb::{read_be_u16, read_be_u32, read_be_u64};

/// On-disk XFS inode magic (`"IN"`).
pub const XFS_DINODE_MAGIC: u16 = 0x494e;
/// XFS v3 inode version (required on XFS v5).
pub const XFS_DINODE_VERSION_3: u8 = 3;
/// Minimum XFS v3 inode size in bytes.
pub const XFS_DINODE_SIZE_V3: usize = 512;
/// Byte offset of `di_crc` in XFS v3 dinode (`0x64`).
pub const XFS_DINODE_CRC_OFFSET: usize = 100;

/// Data fork format (`di_format`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InodeFormat {
    /// Device node (`XFS_DINODE_FMT_DEV = 0`).
    Dev = 0,
    /// Inline shortform data (`XFS_DINODE_FMT_LOCAL = 1`).
    Local = 1,
    /// Inline extent list (`XFS_DINODE_FMT_EXTENTS = 2`).
    Extents = 2,
    /// B+tree extent root (`XFS_DINODE_FMT_BTREE = 3`).
    Btree = 3,
}

impl TryFrom<u8> for InodeFormat {
    type Error = XfsError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Dev),
            1 => Ok(Self::Local),
            2 => Ok(Self::Extents),
            3 => Ok(Self::Btree),
            _ => Err(XfsError::UnsupportedVersion),
        }
    }
}

/// Parsed XFS v3 inode core fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DinodeV3 {
    /// POSIX file mode bits (e.g. `0o040755` dir, `0o100644` file).
    pub mode: u16,
    /// Data fork format.
    pub format: InodeFormat,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Hard link count.
    pub nlink: u32,
    /// Logical file size in bytes.
    pub size: u64,
    /// Allocated data block count.
    pub nblocks: u64,
    /// Number of extents in data fork.
    pub nextents: u32,
    /// Inode number (`di_ino`).
    pub ino: u64,
    /// Stored CRC32C checksum.
    pub crc: u32,
}

impl DinodeV3 {
    /// Encodes this v3 inode into a 512-byte big-endian record with valid CRC32C.
    #[must_use]
    pub fn encode(&self) -> [u8; XFS_DINODE_SIZE_V3] {
        let mut buf = [0u8; XFS_DINODE_SIZE_V3];
        buf[0..2].copy_from_slice(&XFS_DINODE_MAGIC.to_be_bytes());
        buf[2..4].copy_from_slice(&self.mode.to_be_bytes());
        buf[4] = XFS_DINODE_VERSION_3;
        buf[5] = self.format as u8;
        buf[8..12].copy_from_slice(&self.uid.to_be_bytes());
        buf[12..16].copy_from_slice(&self.gid.to_be_bytes());
        buf[16..20].copy_from_slice(&self.nlink.to_be_bytes());
        buf[56..64].copy_from_slice(&self.size.to_be_bytes());
        buf[64..72].copy_from_slice(&self.nblocks.to_be_bytes());
        buf[76..80].copy_from_slice(&self.nextents.to_be_bytes());
        buf[152..160].copy_from_slice(&self.ino.to_be_bytes());
        xfs_write_crc(&mut buf, XFS_DINODE_CRC_OFFSET);
        buf
    }

    /// Decodes and CRC32C-verifies a 512-byte XFS v3 dinode.
    ///
    /// # Errors
    /// Returns [`XfsError::BufferTooShort`], [`XfsError::BadMagic`],
    /// [`XfsError::UnsupportedVersion`], or [`XfsError::BadCrc`].
    pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
        if buf.len() < XFS_DINODE_SIZE_V3 {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u16(buf, 0) != XFS_DINODE_MAGIC {
            return Err(XfsError::BadMagic);
        }
        if buf[4] != XFS_DINODE_VERSION_3 {
            return Err(XfsError::UnsupportedVersion);
        }
        if !xfs_check_crc(&buf[..XFS_DINODE_SIZE_V3], XFS_DINODE_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        Ok(Self {
            mode: read_be_u16(buf, 2),
            format: InodeFormat::try_from(buf[5])?,
            uid: read_be_u32(buf, 8),
            gid: read_be_u32(buf, 12),
            nlink: read_be_u32(buf, 16),
            size: read_be_u64(buf, 56),
            nblocks: read_be_u64(buf, 64),
            nextents: read_be_u32(buf, 76),
            ino: read_be_u64(buf, 152),
            crc: read_be_u32(buf, XFS_DINODE_CRC_OFFSET),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dinode_v3_roundtrip_and_crc() {
        let ino = DinodeV3 {
            mode: 0o100644,
            format: InodeFormat::Extents,
            uid: 1000,
            gid: 1000,
            nlink: 1,
            size: 4096,
            nblocks: 1,
            nextents: 1,
            ino: 131,
            crc: 0,
        };
        for (byte, format) in [
            (0, InodeFormat::Dev),
            (1, InodeFormat::Local),
            (2, InodeFormat::Extents),
            (3, InodeFormat::Btree),
        ] {
            let raw = DinodeV3 { format, ..ino }.encode();
            assert_eq!(raw[5], byte);
            let decoded = DinodeV3::decode(&raw).unwrap();
            assert_eq!(decoded.ino, 131);
            assert_eq!(decoded.size, 4096);
            assert_eq!(decoded.format, format);
        }
        let mut raw = ino.encode();
        raw[5] = 4;
        assert_eq!(DinodeV3::decode(&raw), Err(XfsError::BadCrc));
        assert!(xfs_write_crc(&mut raw, XFS_DINODE_CRC_OFFSET));
        assert_eq!(DinodeV3::decode(&raw), Err(XfsError::UnsupportedVersion));
    }
}
