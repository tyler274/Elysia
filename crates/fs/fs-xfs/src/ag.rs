//! XFS v5 Allocation Group headers (`AGF`, `AGI`, `AGFL`) and conservation math.

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::sb::{XFS_SB_SECTOR_SIZE, read_be_u32};

/// Magic number for XFS Allocation Group Free space header (`"XAGF"`).
pub const XFS_AGF_MAGIC: u32 = 0x5841_4746;
/// Magic number for XFS Allocation Group Inode header (`"XAGI"`).
pub const XFS_AGI_MAGIC: u32 = 0x5841_4749;
/// Magic number for XFS Allocation Group Free List (`"XAGL"` / `"XAFL"`).
pub const XFS_AGFL_MAGIC: u32 = 0x5841_464c;

/// Byte offset of `agf_crc` in the 512-byte AGF sector (`0xD8`).
pub const XFS_AGF_CRC_OFFSET: usize = 216;
/// Byte offset of `agi_crc` in the 512-byte AGI sector (`0x138`).
pub const XFS_AGI_CRC_OFFSET: usize = 312;
/// Byte offset of `agfl_crc` in the 512-byte AGFL sector (`0x20`).
pub const XFS_AGFL_CRC_OFFSET: usize = 32;

/// XFS Allocation Group Free Space header (`xfs_agf_t`, v1/v5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agf {
    /// Header version (`1`).
    pub versionnum: u32,
    /// Allocation group sequence number.
    pub seqno: u32,
    /// Length of this allocation group in filesystem blocks.
    pub length: u32,
    /// Block number of free-space-by-block B+tree root (`bnobt`).
    pub bnoroot: u32,
    /// Block number of free-space-by-size B+tree root (`cntbt`).
    pub cntroot: u32,
    /// Free blocks currently available in this AG.
    pub freeblks: u32,
    /// First active index in `AGFL`.
    pub flfirst: u32,
    /// Last active index in `AGFL`.
    pub fllast: u32,
    /// Number of blocks currently on `AGFL`.
    pub flcount: u32,
    /// Stored header CRC32C.
    pub crc: u32,
}

impl Agf {
    /// Encodes `AGF` into a 512-byte big-endian sector with valid CRC32C.
    #[must_use]
    pub fn encode(&self) -> [u8; XFS_SB_SECTOR_SIZE] {
        let mut buf = [0u8; XFS_SB_SECTOR_SIZE];
        buf[0..4].copy_from_slice(&XFS_AGF_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&self.versionnum.to_be_bytes());
        buf[8..12].copy_from_slice(&self.seqno.to_be_bytes());
        buf[12..16].copy_from_slice(&self.length.to_be_bytes());
        buf[16..20].copy_from_slice(&self.bnoroot.to_be_bytes());
        buf[20..24].copy_from_slice(&self.cntroot.to_be_bytes());
        buf[40..44].copy_from_slice(&self.flfirst.to_be_bytes());
        buf[44..48].copy_from_slice(&self.fllast.to_be_bytes());
        buf[48..52].copy_from_slice(&self.flcount.to_be_bytes());
        buf[52..56].copy_from_slice(&self.freeblks.to_be_bytes());
        xfs_write_crc(&mut buf, XFS_AGF_CRC_OFFSET);
        buf
    }

    /// Decodes and CRC32C-verifies an `AGF` sector.
    ///
    /// # Errors
    /// Returns [`XfsError::BufferTooShort`], [`XfsError::BadMagic`], or [`XfsError::BadCrc`].
    pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
        if buf.len() < XFS_SB_SECTOR_SIZE {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u32(buf, 0) != XFS_AGF_MAGIC {
            return Err(XfsError::BadMagic);
        }
        if !xfs_check_crc(&buf[..XFS_SB_SECTOR_SIZE], XFS_AGF_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        Ok(Self {
            versionnum: read_be_u32(buf, 4),
            seqno: read_be_u32(buf, 8),
            length: read_be_u32(buf, 12),
            bnoroot: read_be_u32(buf, 16),
            cntroot: read_be_u32(buf, 20),
            flfirst: read_be_u32(buf, 40),
            fllast: read_be_u32(buf, 44),
            flcount: read_be_u32(buf, 48),
            freeblks: read_be_u32(buf, 52),
            crc: read_be_u32(buf, XFS_AGF_CRC_OFFSET),
        })
    }
}

/// XFS Allocation Group Inode header (`xfs_agi_t`, v1/v5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agi {
    /// Header version (`1`).
    pub versionnum: u32,
    /// Allocation group sequence number.
    pub seqno: u32,
    /// Length of this AG in filesystem blocks.
    pub length: u32,
    /// Total allocated inodes in this AG.
    pub count: u32,
    /// Root block of `inobt`.
    pub root: u32,
    /// Height of `inobt`.
    pub level: u32,
    /// Free inodes available in this AG.
    pub freecount: u32,
    /// Stored header CRC32C.
    pub crc: u32,
}

impl Agi {
    /// Encodes `AGI` into a 512-byte big-endian sector with valid CRC32C.
    #[must_use]
    pub fn encode(&self) -> [u8; XFS_SB_SECTOR_SIZE] {
        let mut buf = [0u8; XFS_SB_SECTOR_SIZE];
        buf[0..4].copy_from_slice(&XFS_AGI_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&self.versionnum.to_be_bytes());
        buf[8..12].copy_from_slice(&self.seqno.to_be_bytes());
        buf[12..16].copy_from_slice(&self.length.to_be_bytes());
        buf[16..20].copy_from_slice(&self.count.to_be_bytes());
        buf[20..24].copy_from_slice(&self.root.to_be_bytes());
        buf[24..28].copy_from_slice(&self.level.to_be_bytes());
        buf[28..32].copy_from_slice(&self.freecount.to_be_bytes());
        xfs_write_crc(&mut buf, XFS_AGI_CRC_OFFSET);
        buf
    }

    /// Decodes and CRC32C-verifies an `AGI` sector.
    ///
    /// # Errors
    /// Returns [`XfsError::BufferTooShort`], [`XfsError::BadMagic`], or [`XfsError::BadCrc`].
    pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
        if buf.len() < XFS_SB_SECTOR_SIZE {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u32(buf, 0) != XFS_AGI_MAGIC {
            return Err(XfsError::BadMagic);
        }
        if !xfs_check_crc(&buf[..XFS_SB_SECTOR_SIZE], XFS_AGI_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        Ok(Self {
            versionnum: read_be_u32(buf, 4),
            seqno: read_be_u32(buf, 8),
            length: read_be_u32(buf, 12),
            count: read_be_u32(buf, 16),
            root: read_be_u32(buf, 20),
            level: read_be_u32(buf, 24),
            freecount: read_be_u32(buf, 28),
            crc: read_be_u32(buf, XFS_AGI_CRC_OFFSET),
        })
    }
}

/// XFS Allocation Group Free List header (`xfs_agfl_t`, v5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agfl {
    /// Allocation group sequence number.
    pub seqno: u32,
    /// Stored header CRC32C.
    pub crc: u32,
}

impl Agfl {
    /// Encodes `AGFL` into a 512-byte big-endian sector with valid CRC32C.
    #[must_use]
    pub fn encode(&self) -> [u8; XFS_SB_SECTOR_SIZE] {
        let mut buf = [0u8; XFS_SB_SECTOR_SIZE];
        buf[0..4].copy_from_slice(&XFS_AGFL_MAGIC.to_be_bytes());
        buf[4..8].copy_from_slice(&self.seqno.to_be_bytes());
        xfs_write_crc(&mut buf, XFS_AGFL_CRC_OFFSET);
        buf
    }

    /// Decodes and CRC32C-verifies an `AGFL` sector.
    ///
    /// # Errors
    /// Returns [`XfsError::BufferTooShort`], [`XfsError::BadMagic`], or [`XfsError::BadCrc`].
    pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
        if buf.len() < XFS_SB_SECTOR_SIZE {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u32(buf, 0) != XFS_AGFL_MAGIC {
            return Err(XfsError::BadMagic);
        }
        if !xfs_check_crc(&buf[..XFS_SB_SECTOR_SIZE], XFS_AGFL_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        Ok(Self {
            seqno: read_be_u32(buf, 4),
            crc: read_be_u32(buf, XFS_AGFL_CRC_OFFSET),
        })
    }
}

/// Pure AG free-block conservation transition (allocates `delta` blocks).
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if `delta > free_blks`, or
/// [`XfsError::ConservationViolation`] if `free_blks + used_blks + metadata_blks != ag_len`.
pub const fn ag_alloc_blocks(
    ag_len: u64,
    metadata_blks: u64,
    used_blks: u64,
    free_blks: u64,
    delta: u64,
) -> Result<(u64, u64), XfsError> {
    let Some(s1) = metadata_blks.checked_add(used_blks) else {
        return Err(XfsError::Overflow);
    };
    let Some(sum) = s1.checked_add(free_blks) else {
        return Err(XfsError::Overflow);
    };
    if sum != ag_len {
        return Err(XfsError::ConservationViolation);
    }
    if delta > free_blks {
        return Err(XfsError::NoSpace);
    }
    Ok((used_blks + delta, free_blks - delta))
}

/// Pure AG free-block conservation transition (frees `delta` blocks).
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if `delta > used_blks`, or
/// [`XfsError::ConservationViolation`] if the starting sum does not equal `ag_len`.
pub const fn ag_free_blocks(
    ag_len: u64,
    metadata_blks: u64,
    used_blks: u64,
    free_blks: u64,
    delta: u64,
) -> Result<(u64, u64), XfsError> {
    let Some(s1) = metadata_blks.checked_add(used_blks) else {
        return Err(XfsError::Overflow);
    };
    let Some(sum) = s1.checked_add(free_blks) else {
        return Err(XfsError::Overflow);
    };
    if sum != ag_len {
        return Err(XfsError::ConservationViolation);
    }
    if delta > used_blks {
        return Err(XfsError::NoSpace);
    }
    Ok((used_blks - delta, free_blks + delta))
}
