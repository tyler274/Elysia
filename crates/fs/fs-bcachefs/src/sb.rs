//! Multi-copy `bch_sb` superblock and `bch_sb_layout` parser, validator, and encoder.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::checksum::{BCH_SB_MAGIC, BchCsum, BchCsumType, is_all_ones, is_all_zeros};
use crate::error::{BchError, Result};

/// Logical block size in bytes used by `fs-bcachefs` (4 KiB).
pub const BCH_BLKSIZE: usize = 4096;
/// Standard 512-byte sector size used for on-disk offsets in `bch_sb`.
pub const BCH_SECTOR_SIZE: usize = 512;
/// Sector index of the primary superblock (`8` = byte `4096`).
pub const BCH_SB_SECTOR: u64 = 8;
/// Default sector index of the first backup superblock (`2056` = byte `1052672`).
pub const BCH_SB_BACKUP_SECTOR: u64 = 2056;
/// Byte offset of `bch_sb_layout` embedded inside `bch_sb`.
pub const BCH_SB_LAYOUT_OFFSET: usize = 240;
/// Byte size of `bch_sb_layout` (`16 + 1 + 1 + 1 + 5 + 61*8 = 512`).
pub const BCH_SB_LAYOUT_SIZE: usize = 512;
/// Byte offset where variable TLV sections (`start[]`) begin inside `bch_sb`.
pub const BCH_SB_FIXED_HEADER_SIZE: usize = 752;
/// Maximum number of superblock offsets tracked in `bch_sb_layout`.
pub const BCH_SB_LAYOUT_MAX_SLOTS: usize = 61;
/// Maximum allowed TLV section count when parsing an untrusted superblock.
pub const BCH_SB_MAX_FIELDS: usize = 64;
/// Maximum superblock byte size accepted during parsing (1 MiB).
pub const BCH_SB_MAX_BYTES: usize = 1024 * 1024;
/// Root directory inode number in bcachefs.
pub const BCH_ROOT_INO: u64 = 4096;

/// Known `bch_sb_field` section type identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SbFieldType {
    /// Journal bucket positions.
    Journal = 0,
    /// Legacy v1 device member descriptors.
    MembersV1 = 1,
    /// Encryption metadata.
    Crypt = 2,
    /// Legacy v0 replica table.
    ReplicasV0 = 3,
    /// Quota settings.
    Quota = 4,
    /// Disk target groups.
    DiskGroups = 5,
    /// Clean-shutdown btree roots and journal sequence (`size = 4960` on 1.39).
    Clean = 6,
    /// Replica table.
    Replicas = 7,
    /// Blacklisted journal sequence ranges.
    JournalSeqBlacklist = 8,
    /// Recorded error counters.
    Errors = 9,
    /// Extended recovery / validation state (`size = 120` on 1.39).
    Ext = 13,
    /// Version downgrade rules (`size = 64` on 1.39).
    Downgrade = 14,
    /// Journal v2 bucket ranges.
    JournalV2 = 10,
    /// v2 device member descriptors.
    MembersV2 = 11,
    /// Recovery pass bitmask.
    RecoveryPasses = 12,
}

/// Decoded variable-length `bch_sb_field` TLV section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbField {
    /// Raw section type ID.
    pub field_type: u32,
    /// Total length in 8-byte words (including the 8-byte header).
    pub u64s: u32,
    /// Section payload bytes (excluding the 8-byte `{u64s, type}` header).
    pub payload: Vec<u8>,
}

/// Decoded `bch_sb_layout` describing superblock copy positions on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SbLayout {
    /// Layout format identifier (expected `0`).
    pub layout_type: u8,
    /// Log2 of max superblock size in 512-byte sectors (e.g. `11` = 1 MiB).
    pub sb_max_size_bits: u8,
    /// Number of valid entries in `sb_offset`.
    pub nr_superblocks: u8,
    /// Sector offsets of each superblock copy.
    pub sb_offset: Vec<u64>,
}

impl SbLayout {
    /// Parses a 512-byte `bch_sb_layout` slice.
    pub fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < BCH_SB_LAYOUT_SIZE {
            return Err(BchError::BufferTooShort);
        }
        if src[0..16] != BCH_SB_MAGIC {
            return Err(BchError::InvalidMagic);
        }
        let layout_type = src[16];
        let sb_max_size_bits = src[17];
        let nr_superblocks = src[18];
        if nr_superblocks == 0 || usize::from(nr_superblocks) > BCH_SB_LAYOUT_MAX_SLOTS {
            return Err(BchError::InvalidGeometry);
        }
        let mut sb_offset = Vec::with_capacity(usize::from(nr_superblocks));
        for i in 0..usize::from(nr_superblocks) {
            let off = 24 + i * 8;
            sb_offset.push(rd_u64(src, off));
        }
        Ok(Self {
            layout_type,
            sb_max_size_bits,
            nr_superblocks,
            sb_offset,
        })
    }

    /// Encodes this layout into 512 bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; BCH_SB_LAYOUT_SIZE] {
        let mut out = [0u8; BCH_SB_LAYOUT_SIZE];
        out[0..16].copy_from_slice(&BCH_SB_MAGIC);
        out[16] = self.layout_type;
        out[17] = self.sb_max_size_bits;
        let count = self.sb_offset.len().min(BCH_SB_LAYOUT_MAX_SLOTS);
        out[18] = count as u8;
        for (i, &sector) in self.sb_offset.iter().take(count).enumerate() {
            wr_u64(&mut out, 24 + i * 8, sector);
        }
        out
    }

    /// Creates a standard 2-copy layout (`sector 8` and `sector 2056`).
    #[must_use]
    pub fn default_two_copy() -> Self {
        Self {
            layout_type: 0,
            sb_max_size_bits: 11,
            nr_superblocks: 2,
            sb_offset: alloc::vec![BCH_SB_SECTOR, BCH_SB_BACKUP_SECTOR],
        }
    }
}

/// Parsed and CRC32C-verified `bch_sb` superblock.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// On-disk format version (e.g. `(1 << 10) | 39 = 1063` for bcachefs 1.39).
    pub version: u16,
    /// Minimum compatible format version.
    pub version_min: u16,
    /// Internal filesystem UUID.
    pub uuid: [u8; 16],
    /// External user-visible UUID.
    pub user_uuid: [u8; 16],
    /// Volume label (up to 32 bytes, null-padded).
    pub label: String,
    /// Sector offset of this superblock copy.
    pub offset: u64,
    /// Monotonically increasing superblock sequence number.
    pub seq: u64,
    /// Logical block size in 512-byte sectors (`8` = 4096 B).
    pub block_size_sectors: u16,
    /// Device index within the filesystem.
    pub dev_idx: u8,
    /// Total number of member devices.
    pub nr_devices: u8,
    /// Nanosecond base timestamp (low 64 bits).
    pub time_base_lo: u64,
    /// Nanosecond base timestamp (high 32 bits).
    pub time_base_hi: u32,
    /// Timestamp precision.
    pub time_precision: u32,
    /// Raw `flags[8]` superblock flag words.
    pub flags: [u64; 8],
    /// Raw bytes `[208..240]` preserving `write_time`, `features`, and `compat`.
    pub meta_tail: [u8; 32],
    /// Embedded superblock layout table.
    pub layout: SbLayout,
    /// Parsed TLV extension sections.
    pub fields: Vec<SbField>,
    /// Verified 16-byte checksum header.
    pub csum: BchCsum,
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

impl Superblock {
    /// Returns the filesystem block size in bytes (`block_size_sectors * 512`).
    #[inline]
    #[must_use]
    pub const fn block_size_bytes(&self) -> usize {
        (self.block_size_sectors as usize) * BCH_SECTOR_SIZE
    }

    /// Returns the metadata checksum type encoded in `flags[0]` bits `40..44`.
    #[must_use]
    pub const fn meta_csum_type(&self) -> Option<BchCsumType> {
        let raw = ((self.flags[0] >> 40) & 0x0F) as u8;
        BchCsumType::from_raw(raw)
    }

    /// Returns the total encoded byte size of this superblock.
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        let mut words = 0usize;
        for f in &self.fields {
            words = words.saturating_add(f.u64s as usize);
        }
        BCH_SB_FIXED_HEADER_SIZE + words * 8
    }

    /// Returns the first TLV section matching `field_type`, if present.
    #[must_use]
    pub fn find_field(&self, field_type: SbFieldType) -> Option<&SbField> {
        let target = field_type as u32;
        self.fields.iter().find(|f| f.field_type == target)
    }

    /// Returns `true` if a `Clean` TLV section is present.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.find_field(SbFieldType::Clean).is_some()
    }

    /// Parses and CRC32C-verifies a `bch_sb` starting at offset `0` of `buf`.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < BCH_SB_FIXED_HEADER_SIZE {
            return Err(BchError::BufferTooShort);
        }
        if is_all_ones(&buf[..BCH_SB_FIXED_HEADER_SIZE])
            || is_all_zeros(&buf[..BCH_SB_FIXED_HEADER_SIZE])
        {
            return Err(BchError::PoisonedRead);
        }
        if buf[24..40] != BCH_SB_MAGIC {
            return Err(BchError::InvalidMagic);
        }

        let u64s = rd_u32(buf, 124) as usize;
        let field_bytes = u64s.checked_mul(8).ok_or(BchError::BoundsOverflow)?;
        let total = BCH_SB_FIXED_HEADER_SIZE
            .checked_add(field_bytes)
            .ok_or(BchError::BoundsOverflow)?;
        if total > BCH_SB_MAX_BYTES || total > buf.len() {
            return Err(BchError::InvalidSuperblock);
        }

        let mut csum_bytes = [0u8; 16];
        csum_bytes.copy_from_slice(&buf[0..16]);
        let csum = BchCsum::decode(&csum_bytes);

        let mut flags = [0u64; 8];
        for (i, slot) in flags.iter_mut().enumerate() {
            *slot = rd_u64(buf, 144 + i * 8);
        }
        let csum_type_raw = ((flags[0] >> 40) & 0x0F) as u8;
        match BchCsumType::from_raw(csum_type_raw) {
            Some(BchCsumType::Crc32c | BchCsumType::Crc32cNonzero) => {
                if !csum.matches_crc32c(&buf[16..total]) {
                    return Err(BchError::ChecksumMismatch);
                }
            }
            // Reject unverified checksum modes (`None`, `Crc64`, `Xxhash`) to prevent downgrade bypass.
            Some(BchCsumType::None | BchCsumType::Crc64 | BchCsumType::Xxhash) => {
                return Err(BchError::Unsupported);
            }
            None => return Err(BchError::InvalidSuperblock),
        }

        let block_size_sectors = rd_u16(buf, 120);
        if block_size_sectors == 0 || (block_size_sectors as usize) * BCH_SECTOR_SIZE != BCH_BLKSIZE
        {
            return Err(BchError::InvalidBlockSize);
        }
        let dev_idx = buf[122];
        let nr_devices = buf[123];
        if nr_devices == 0 || dev_idx >= nr_devices {
            return Err(BchError::InvalidGeometry);
        }

        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[40..56]);
        let mut user_uuid = [0u8; 16];
        user_uuid.copy_from_slice(&buf[56..72]);
        let label_end = buf[72..104].iter().position(|&b| b == 0).unwrap_or(32);
        let label = core::str::from_utf8(&buf[72..72 + label_end])
            .map(String::from)
            .map_err(|_| BchError::InvalidSuperblock)?;

        let mut meta_tail = [0u8; 32];
        meta_tail.copy_from_slice(&buf[208..240]);

        let layout = SbLayout::decode(&buf[BCH_SB_LAYOUT_OFFSET..BCH_SB_FIXED_HEADER_SIZE])?;

        // Walk TLV sections bounded strictly by `total` and `BCH_SB_MAX_FIELDS`.
        let mut fields = Vec::new();
        let mut pos = BCH_SB_FIXED_HEADER_SIZE;
        while pos < total {
            if fields.len() >= BCH_SB_MAX_FIELDS {
                return Err(BchError::InvalidField);
            }
            if pos + 8 > total {
                return Err(BchError::InvalidField);
            }
            let fu64s = rd_u32(buf, pos);
            let ftype = rd_u32(buf, pos + 4);
            if fu64s == 0 {
                return Err(BchError::InvalidField);
            }
            let fbytes = (fu64s as usize)
                .checked_mul(8)
                .ok_or(BchError::BoundsOverflow)?;
            let fend = pos.checked_add(fbytes).ok_or(BchError::BoundsOverflow)?;
            if fend > total {
                return Err(BchError::InvalidField);
            }
            fields.push(SbField {
                field_type: ftype,
                u64s: fu64s,
                payload: buf[pos + 8..fend].to_vec(),
            });
            pos = fend;
        }
        if pos != total {
            return Err(BchError::InvalidField);
        }

        Ok(Self {
            version: rd_u16(buf, 16),
            version_min: rd_u16(buf, 18),
            uuid,
            user_uuid,
            label,
            offset: rd_u64(buf, 104),
            seq: rd_u64(buf, 112),
            block_size_sectors,
            dev_idx,
            nr_devices,
            time_base_lo: rd_u64(buf, 128),
            time_base_hi: rd_u32(buf, 136),
            time_precision: rd_u32(buf, 140),
            flags,
            meta_tail,
            layout,
            fields,
            csum,
        })
    }

    /// Encodes this superblock into a byte buffer with updated `u64s` and CRC32C checksum.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut field_words = 0u32;
        for f in &self.fields {
            let expected_payload = (f.u64s as usize)
                .checked_sub(1)
                .and_then(|w| w.checked_mul(8))
                .ok_or(BchError::InvalidField)?;
            if f.payload.len() != expected_payload {
                return Err(BchError::InvalidField);
            }
            field_words = field_words
                .checked_add(f.u64s)
                .ok_or(BchError::BoundsOverflow)?;
        }
        let field_bytes = (field_words as usize)
            .checked_mul(8)
            .ok_or(BchError::BoundsOverflow)?;
        let total = BCH_SB_FIXED_HEADER_SIZE
            .checked_add(field_bytes)
            .ok_or(BchError::BoundsOverflow)?;
        if total > BCH_SB_MAX_BYTES {
            return Err(BchError::InvalidSuperblock);
        }
        let padded_len = total.div_ceil(BCH_BLKSIZE) * BCH_BLKSIZE;
        let mut out = vec![0u8; padded_len];

        wr_u16(&mut out, 16, self.version);
        wr_u16(&mut out, 18, self.version_min);
        out[24..40].copy_from_slice(&BCH_SB_MAGIC);
        out[40..56].copy_from_slice(&self.uuid);
        out[56..72].copy_from_slice(&self.user_uuid);
        let lbytes = self.label.as_bytes();
        let lcopy = lbytes.len().min(32);
        out[72..72 + lcopy].copy_from_slice(&lbytes[..lcopy]);
        wr_u64(&mut out, 104, self.offset);
        wr_u64(&mut out, 112, self.seq);
        wr_u16(&mut out, 120, self.block_size_sectors);
        out[122] = self.dev_idx;
        out[123] = self.nr_devices;
        wr_u32(&mut out, 124, field_words);
        wr_u64(&mut out, 128, self.time_base_lo);
        wr_u32(&mut out, 136, self.time_base_hi);
        wr_u32(&mut out, 140, self.time_precision);
        for (i, &w) in self.flags.iter().enumerate() {
            wr_u64(&mut out, 144 + i * 8, w);
        }
        out[208..240].copy_from_slice(&self.meta_tail);
        out[BCH_SB_LAYOUT_OFFSET..BCH_SB_FIXED_HEADER_SIZE].copy_from_slice(&self.layout.encode());

        let mut pos = BCH_SB_FIXED_HEADER_SIZE;
        for f in &self.fields {
            wr_u32(&mut out, pos, f.u64s);
            wr_u32(&mut out, pos + 4, f.field_type);
            let fend = pos + 8 + f.payload.len();
            out[pos + 8..fend].copy_from_slice(&f.payload);
            pos = fend;
        }

        let csum = BchCsum::from_crc32c(&out[16..total]);
        out[0..16].copy_from_slice(&csum.encode());
        Ok(out)
    }

    /// Creates a new clean-room single-device superblock for a volume of `block_count` 4 KiB blocks.
    pub fn build_new(block_count: u64, label: &str, uuid: [u8; 16]) -> Result<Self> {
        if block_count < 1024 {
            return Err(BchError::InvalidGeometry);
        }
        let mut flags = [0u64; 8];
        // Set meta_csum_type = CRC32C (1 << 40).
        flags[0] = 1u64 << 40;
        let layout = SbLayout::default_two_copy();
        let mut sb = Self {
            version: (1 << 10) | 39,
            version_min: (1 << 10) | 39,
            uuid,
            user_uuid: uuid,
            label: String::from(label),
            offset: BCH_SB_SECTOR,
            seq: 1,
            block_size_sectors: (BCH_BLKSIZE / BCH_SECTOR_SIZE) as u16,
            dev_idx: 0,
            nr_devices: 1,
            time_base_lo: 0,
            time_base_hi: 0,
            time_precision: 1,
            flags,
            meta_tail: [0u8; 32],
            layout,
            fields: Vec::new(),
            csum: BchCsum::default(),
        };
        let encoded = sb.encode()?;
        let mut csum_bytes = [0u8; 16];
        csum_bytes.copy_from_slice(&encoded[0..16]);
        sb.csum = BchCsum::decode(&csum_bytes);
        Ok(sb)
    }

    /// Selects the valid superblock copy with the highest sequence number.
    pub fn select_valid(candidates: &[&[u8]]) -> Result<Self> {
        let mut best: Option<Self> = None;
        let mut last_err = BchError::PoisonedRead;
        for &raw in candidates {
            match Self::decode(raw) {
                Ok(sb) => {
                    let take = best.as_ref().is_none_or(|cur| sb.seq > cur.seq);
                    if take {
                        best = Some(sb);
                    }
                }
                Err(err) => last_err = err,
            }
        }
        best.ok_or(last_err)
    }
}
