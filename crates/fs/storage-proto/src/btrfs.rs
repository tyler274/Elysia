//! Read-only Btrfs superblock and stripe geometry validator aligned with
//! Linux `v7.4` `include/uapi/linux/btrfs_tree.h:14,674-725` and `fs/btrfs/fs.h:87-88`.

use crate::StorageProtoError;

/// `BTRFS_MAGIC` (`"_BHRfS_M"` little-endian).
pub const BTRFS_MAGIC: u64 = 0x4D5F_5366_5248_425F;
/// `BTRFS_SUPER_INFO_OFFSET` (`64 KiB`).
pub const BTRFS_SUPER_INFO_OFFSET: u64 = 65_536;
/// `BTRFS_SUPER_INFO_SIZE` (`4 KiB`).
pub const BTRFS_SUPER_INFO_SIZE: usize = 4096;

/// Btrfs checksum algorithm IDs (`csum_type`).
pub const BTRFS_CSUM_TYPE_CRC32C: u16 = 0;
/// `XXHASH64`.
pub const BTRFS_CSUM_TYPE_XXHASH: u16 = 1;
/// `SHA256`.
pub const BTRFS_CSUM_TYPE_SHA256: u16 = 2;
/// `BLAKE2B`.
pub const BTRFS_CSUM_TYPE_BLAKE2: u16 = 3;

/// Parsed and validated Btrfs superblock subset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BtrfsSuperblock {
    /// Filesystem UUID.
    pub fsid: [u8; 16],
    /// Superblock physical byte offset (typically `64 KiB`).
    pub bytenr: u64,
    /// Superblock commit generation.
    pub generation: u64,
    /// Root tree byte offset.
    pub root: u64,
    /// Chunk tree byte offset.
    pub chunk_root: u64,
    /// Total filesystem bytes across devices.
    pub total_bytes: u64,
    /// Bytes currently allocated/used.
    pub bytes_used: u64,
    /// Number of member devices (`>= 1`).
    pub num_devices: u64,
    /// Sector size (`4 KiB..=64 KiB`, power of 2).
    pub sectorsize: u32,
    /// B-tree node size (`4 KiB..=64 KiB`, power of 2, multiple of `sectorsize`).
    pub nodesize: u32,
    /// Stripe size (`>= sectorsize`, power of 2).
    pub stripesize: u32,
    /// Checksum algorithm ID (`0..=3`).
    pub csum_type: u16,
    /// System chunk array byte length (`<= 2048`).
    pub sys_chunk_array_size: u32,
}

const fn le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

const fn le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

const fn le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ])
}

impl BtrfsSuperblock {
    /// Parses and validates a 4 KiB Btrfs superblock (exact offsets per
    /// `include/uapi/linux/btrfs_tree.h:674-725`).
    pub const fn parse(raw: &[u8]) -> Result<Self, StorageProtoError> {
        if raw.len() < BTRFS_SUPER_INFO_SIZE {
            return Err(StorageProtoError::BufferTooShort);
        }
        let magic = le_u64(raw, 0x40);
        if magic != BTRFS_MAGIC {
            return Err(StorageProtoError::InvalidMagic);
        }
        let bytenr = le_u64(raw, 0x30);
        let generation = le_u64(raw, 0x48);
        let root = le_u64(raw, 0x50);
        let chunk_root = le_u64(raw, 0x58);
        let total_bytes = le_u64(raw, 0x70);
        let bytes_used = le_u64(raw, 0x78);
        let num_devices = le_u64(raw, 0x88);
        let sectorsize = le_u32(raw, 0x90);
        let nodesize = le_u32(raw, 0x94);
        let stripesize = le_u32(raw, 0x9C);
        let sys_chunk_array_size = le_u32(raw, 0xA0);
        let csum_type = le_u16(raw, 0xC4);

        if sectorsize < 4096 || sectorsize > 65_536 || !sectorsize.is_power_of_two() {
            return Err(StorageProtoError::InvalidGeometry);
        }
        if nodesize < sectorsize || nodesize > 65_536 || !nodesize.is_power_of_two() {
            return Err(StorageProtoError::InvalidGeometry);
        }
        if stripesize < sectorsize || !stripesize.is_power_of_two() {
            return Err(StorageProtoError::InvalidGeometry);
        }
        if num_devices == 0 || bytes_used > total_bytes || sys_chunk_array_size > 2048 {
            return Err(StorageProtoError::InvalidGeometry);
        }
        if csum_type > BTRFS_CSUM_TYPE_BLAKE2 {
            return Err(StorageProtoError::InvalidGeometry);
        }
        if !root.is_multiple_of(sectorsize as u64) || !chunk_root.is_multiple_of(sectorsize as u64)
        {
            return Err(StorageProtoError::InvalidGeometry);
        }

        let mut fsid = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            fsid[i] = raw[0x20 + i];
            i += 1;
        }
        Ok(Self {
            fsid,
            bytenr,
            generation,
            root,
            chunk_root,
            total_bytes,
            bytes_used,
            num_devices,
            sectorsize,
            nodesize,
            stripesize,
            csum_type,
            sys_chunk_array_size,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn synth_sb() -> [u8; BTRFS_SUPER_INFO_SIZE] {
        let mut sb = [0u8; BTRFS_SUPER_INFO_SIZE];
        sb[0x30..0x38].copy_from_slice(&BTRFS_SUPER_INFO_OFFSET.to_le_bytes());
        sb[0x40..0x48].copy_from_slice(&BTRFS_MAGIC.to_le_bytes());
        sb[0x48..0x50].copy_from_slice(&10u64.to_le_bytes());
        sb[0x50..0x58].copy_from_slice(&(1024 * 1024u64).to_le_bytes());
        sb[0x58..0x60].copy_from_slice(&(2048 * 1024u64).to_le_bytes());
        sb[0x70..0x78].copy_from_slice(&(16 * 1024 * 1024u64).to_le_bytes());
        sb[0x78..0x80].copy_from_slice(&(4 * 1024 * 1024u64).to_le_bytes());
        sb[0x88..0x90].copy_from_slice(&1u64.to_le_bytes());
        sb[0x90..0x94].copy_from_slice(&4096u32.to_le_bytes());
        sb[0x94..0x98].copy_from_slice(&16_384u32.to_le_bytes());
        sb[0x9C..0xA0].copy_from_slice(&4096u32.to_le_bytes());
        sb[0xA0..0xA4].copy_from_slice(&128u32.to_le_bytes());
        sb[0xC4..0xC6].copy_from_slice(&BTRFS_CSUM_TYPE_CRC32C.to_le_bytes());
        sb
    }

    #[test]
    fn btrfs_superblock_validates_and_fails_closed() {
        let sb_buf = synth_sb();
        let sb = BtrfsSuperblock::parse(&sb_buf).unwrap();
        assert_eq!(sb.bytenr, BTRFS_SUPER_INFO_OFFSET);
        assert_eq!(sb.sectorsize, 4096);
        assert_eq!(sb.nodesize, 16_384);
        assert_eq!(sb.csum_type, BTRFS_CSUM_TYPE_CRC32C);

        let mut bad_magic = sb_buf;
        bad_magic[0x40] ^= 1;
        assert_eq!(
            BtrfsSuperblock::parse(&bad_magic),
            Err(StorageProtoError::InvalidMagic)
        );

        let mut bad_used = sb_buf;
        bad_used[0x78..0x80].copy_from_slice(&(32 * 1024 * 1024u64).to_le_bytes());
        assert_eq!(
            BtrfsSuperblock::parse(&bad_used),
            Err(StorageProtoError::InvalidGeometry)
        );

        let mut bad_csum = sb_buf;
        bad_csum[0xC4..0xC6].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(
            BtrfsSuperblock::parse(&bad_csum),
            Err(StorageProtoError::InvalidGeometry)
        );
    }
}
