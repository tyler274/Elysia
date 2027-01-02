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

type Sector = [u8; XFS_SB_SECTOR_SIZE];

fn encode_sector(magic: u32, crc_offset: usize, fields: &[(usize, u32)]) -> Sector {
    let mut buf = [0; XFS_SB_SECTOR_SIZE];
    buf[..4].copy_from_slice(&magic.to_be_bytes());
    for &(offset, value) in fields {
        buf[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
    }
    xfs_write_crc(&mut buf, crc_offset);
    buf
}

fn verify_sector(buf: &[u8], magic: u32, crc_offset: usize) -> Result<&Sector, XfsError> {
    let sector: &Sector = buf.first_chunk().ok_or(XfsError::BufferTooShort)?;
    if read_be_u32(sector, 0) != magic {
        return Err(XfsError::BadMagic);
    }
    if !xfs_check_crc(sector, crc_offset) {
        return Err(XfsError::BadCrc);
    }
    Ok(sector)
}

// Keep each field's byte offset in one place for both encoding and decoding.
macro_rules! ag_sector {
    ($header:ty, $magic:ident, $crc:ident, { $($field:ident: $offset:literal),+ $(,)? }) => {
        impl $header {
            /// Encodes the AG header into a 512-byte sector with a fresh CRC32C.
            #[must_use]
            pub fn encode(&self) -> [u8; XFS_SB_SECTOR_SIZE] {
                encode_sector($magic, $crc, &[$(($offset, self.$field)),+])
            }

            /// Parses the first 512-byte AG sector.
            ///
            /// # Errors
            /// Returns [`XfsError::BufferTooShort`], [`XfsError::BadMagic`] or [`XfsError::BadCrc`].
            pub fn decode(buf: &[u8]) -> Result<Self, XfsError> {
                let sector = verify_sector(buf, $magic, $crc)?;
                Ok(Self {
                    $($field: read_be_u32(sector, $offset),)+
                    crc: read_be_u32(sector, $crc),
                })
            }
        }
    };
}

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

ag_sector!(Agf, XFS_AGF_MAGIC, XFS_AGF_CRC_OFFSET, {
    versionnum: 4, seqno: 8, length: 12, bnoroot: 16, cntroot: 20,
    flfirst: 40, fllast: 44, flcount: 48, freeblks: 52,
});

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

ag_sector!(Agi, XFS_AGI_MAGIC, XFS_AGI_CRC_OFFSET, {
    versionnum: 4, seqno: 8, length: 12, count: 16, root: 20, level: 24, freecount: 28,
});

/// XFS Allocation Group Free List header (`xfs_agfl_t`, v5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agfl {
    /// Allocation group sequence number.
    pub seqno: u32,
    /// Stored header CRC32C.
    pub crc: u32,
}

ag_sector!(Agfl, XFS_AGFL_MAGIC, XFS_AGFL_CRC_OFFSET, { seqno: 4 });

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
    // Freeing reverses the transfer. Swap the pools for the conservation and
    // availability checks, then restore the public (used, free) tuple order.
    match ag_alloc_blocks(ag_len, metadata_blks, free_blks, used_blks, delta) {
        Ok((free, used)) => Ok((used, free)),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ag_sectors_match_wire_offsets_and_ignore_following_sectors() {
        let agf = Agf {
            versionnum: 1,
            seqno: 2,
            length: 256,
            bnoroot: 3,
            cntroot: 4,
            flfirst: 7,
            fllast: 11,
            flcount: 5,
            freeblks: 128,
            crc: 0,
        };
        let agi = Agi {
            versionnum: 1,
            seqno: 2,
            length: 256,
            count: 64,
            root: 5,
            level: 2,
            freecount: 61,
            crc: 0,
        };
        let agfl = Agfl { seqno: 2, crc: 0 };
        let free = agf.encode();
        let inode = agi.encode();
        let list = agfl.encode();
        assert_eq!(&free[..4], b"XAGF");
        assert_eq!(&inode[..4], b"XAGI");
        assert_eq!(&list[..4], b"XAFL");
        assert_eq!(&free[24..40], &[0; 16]);
        assert_eq!(
            &free[40..56],
            &[0, 0, 0, 7, 0, 0, 0, 11, 0, 0, 0, 5, 0, 0, 0, 128]
        );
        assert_eq!(
            &inode[16..32],
            &[0, 0, 0, 64, 0, 0, 0, 5, 0, 0, 0, 2, 0, 0, 0, 61]
        );
        assert_eq!(&list[4..8], &2u32.to_be_bytes());
        let image = [free, inode, list].concat();
        assert_eq!(Agf::decode(&image).unwrap().encode(), free);
        assert_eq!(Agi::decode(&image[512..]).unwrap().encode(), inode);
        assert_eq!(Agfl::decode(&image[1024..]).unwrap().encode(), list);
    }

    #[test]
    fn conservation_is_reversible_for_the_entire_free_pool() {
        let total = u64::MAX;
        let free = total - 7;
        assert_eq!(ag_alloc_blocks(total, 4, 3, free, free), Ok((total - 4, 0)));
        assert_eq!(ag_free_blocks(total, 4, total - 4, 0, free), Ok((3, free)));
        assert_eq!(
            ag_free_blocks(10, 4, 3, 2, 4),
            Err(XfsError::ConservationViolation)
        );
        assert_eq!(
            ag_alloc_blocks(total, 4, 3, free + 1, 0),
            Err(XfsError::Overflow)
        );
    }
}
