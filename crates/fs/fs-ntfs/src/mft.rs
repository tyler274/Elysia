// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! NTFS MFT record headers, USA fixup arrays, and attribute header codecs.

use crate::NtfsError;

/// Standard MFT record signature (`"FILE"`).
pub const MFT_MAGIC_FILE: &[u8; 4] = b"FILE";

/// MFT record flag: record is in use.
pub const MFT_FLAG_IN_USE: u16 = 0x0001;
/// MFT record flag: record represents a directory.
pub const MFT_FLAG_DIRECTORY: u16 = 0x0002;

/// Attribute type `$STANDARD_INFORMATION`.
pub const ATTR_STANDARD_INFO: u32 = 0x0000_0010;
/// Attribute type `$FILE_NAME`.
pub const ATTR_FILE_NAME: u32 = 0x0000_0030;
/// Attribute type `$DATA`.
pub const ATTR_DATA: u32 = 0x0000_0080;
/// Attribute type `$INDEX_ROOT`.
pub const ATTR_INDEX_ROOT: u32 = 0x0000_0090;
/// Attribute type `$INDEX_ALLOCATION`.
pub const ATTR_INDEX_ALLOCATION: u32 = 0x0000_00A0;
/// Attribute list terminator.
pub const ATTR_END: u32 = 0xFFFF_FFFF;

/// Parsed NTFS MFT record header (first 48 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MftRecordHeader {
    /// Update Sequence Array offset from start of record.
    pub usa_offset: u16,
    /// Number of 16-bit entries in the USA (1 USN + N sector trailer words).
    pub usa_count: u16,
    /// Sequence number incremented on record reuse.
    pub sequence_number: u16,
    /// Hard-link reference count.
    pub link_count: u16,
    /// Byte offset of the first attribute.
    pub attrs_offset: u16,
    /// Record flags ([`MFT_FLAG_IN_USE`], [`MFT_FLAG_DIRECTORY`]).
    pub flags: u16,
    /// Real used byte length of the record.
    pub bytes_used: u32,
    /// Allocated byte size of the record.
    pub bytes_allocated: u32,
    /// Record number (self index).
    pub mft_record_number: u32,
}

impl MftRecordHeader {
    /// Parses an MFT record header from `buf` (without mutating fixup words).
    pub fn parse(buf: &[u8]) -> Result<Self, NtfsError> {
        if buf.len() < 48 {
            return Err(NtfsError::BufferTooShort);
        }
        if &buf[0..4] != MFT_MAGIC_FILE {
            return Err(NtfsError::InvalidMftRecord);
        }
        let usa_offset = u16::from_le_bytes([buf[4], buf[5]]);
        let usa_count = u16::from_le_bytes([buf[6], buf[7]]);
        let sequence_number = u16::from_le_bytes([buf[16], buf[17]]);
        let link_count = u16::from_le_bytes([buf[18], buf[19]]);
        let attrs_offset = u16::from_le_bytes([buf[20], buf[21]]);
        let flags = u16::from_le_bytes([buf[22], buf[23]]);
        let bytes_used = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]);
        let bytes_allocated = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]);
        let mft_record_number = u32::from_le_bytes([buf[44], buf[45], buf[46], buf[47]]);

        if usa_count < 2
            || usize::from(usa_offset) < 42
            || usize::from(attrs_offset) < 48
            || usize::from(attrs_offset) >= buf.len()
            || bytes_allocated == 0
            || (bytes_allocated as usize) > buf.len()
            || bytes_used < u32::from(attrs_offset)
            || bytes_used > bytes_allocated
            || mft_record_number == 0xFFFF_FFFF
        {
            return Err(NtfsError::InvalidMftRecord);
        }
        let usa_bytes = usize::from(usa_count)
            .checked_mul(2)
            .ok_or(NtfsError::Overflow)?;
        let usa_end = usize::from(usa_offset)
            .checked_add(usa_bytes)
            .ok_or(NtfsError::Overflow)?;
        if usa_end > bytes_allocated as usize || usa_end > usize::from(attrs_offset) {
            return Err(NtfsError::InvalidMftRecord);
        }

        Ok(Self {
            usa_offset,
            usa_count,
            sequence_number,
            link_count,
            attrs_offset,
            flags,
            bytes_used,
            bytes_allocated,
            mft_record_number,
        })
    }

    /// Encodes this MFT record header into the first 48 bytes of `buf`.
    pub fn encode(&self, buf: &mut [u8]) -> Result<(), NtfsError> {
        if buf.len() < 48 {
            return Err(NtfsError::BufferTooShort);
        }
        buf[0..4].copy_from_slice(MFT_MAGIC_FILE);
        buf[4..6].copy_from_slice(&self.usa_offset.to_le_bytes());
        buf[6..8].copy_from_slice(&self.usa_count.to_le_bytes());
        buf[8..16].fill(0);
        buf[16..18].copy_from_slice(&self.sequence_number.to_le_bytes());
        buf[18..20].copy_from_slice(&self.link_count.to_le_bytes());
        buf[20..22].copy_from_slice(&self.attrs_offset.to_le_bytes());
        buf[22..24].copy_from_slice(&self.flags.to_le_bytes());
        buf[24..28].copy_from_slice(&self.bytes_used.to_le_bytes());
        buf[28..32].copy_from_slice(&self.bytes_allocated.to_le_bytes());
        buf[32..44].fill(0);
        buf[44..48].copy_from_slice(&self.mft_record_number.to_le_bytes());
        Ok(())
    }
}

/// Writes the Update Sequence Number (`usn`) into every sector trailer and saves original words
/// into the record's Update Sequence Array (USA).
pub fn prepare_fixup(record: &mut [u8], sector_size: usize, usn: u16) -> Result<(), NtfsError> {
    if sector_size < 2 || record.len() < 8 || !record.len().is_multiple_of(sector_size) {
        return Err(NtfsError::InvalidMftRecord);
    }
    let usa_off = usize::from(u16::from_le_bytes([record[4], record[5]]));
    let usa_cnt = usize::from(u16::from_le_bytes([record[6], record[7]]));
    let sectors = record.len() / sector_size;
    if usa_cnt != sectors + 1 {
        return Err(NtfsError::InvalidMftRecord);
    }
    let usa_bytes = usa_cnt.checked_mul(2).ok_or(NtfsError::Overflow)?;
    let usa_end = usa_off.checked_add(usa_bytes).ok_or(NtfsError::Overflow)?;
    if usa_off < 8 || usa_end > record.len() {
        return Err(NtfsError::InvalidMftRecord);
    }

    let usn_bytes = usn.to_le_bytes();
    record[usa_off..usa_off + 2].copy_from_slice(&usn_bytes);
    for s in 0..sectors {
        let tail_off = (s + 1) * sector_size - 2;
        let orig0 = record[tail_off];
        let orig1 = record[tail_off + 1];
        let entry_off = usa_off + (s + 1) * 2;
        record[entry_off] = orig0;
        record[entry_off + 1] = orig1;
        record[tail_off] = usn_bytes[0];
        record[tail_off + 1] = usn_bytes[1];
    }
    Ok(())
}

/// Validates every sector trailer against the USA Update Sequence Number and restores the original
/// bytes in place. Returns [`NtfsError::FixupMismatch`] on a torn write.
pub fn apply_fixup(record: &mut [u8], sector_size: usize) -> Result<(), NtfsError> {
    if sector_size < 2 || record.len() < 8 || !record.len().is_multiple_of(sector_size) {
        return Err(NtfsError::InvalidMftRecord);
    }
    let usa_off = usize::from(u16::from_le_bytes([record[4], record[5]]));
    let usa_cnt = usize::from(u16::from_le_bytes([record[6], record[7]]));
    let sectors = record.len() / sector_size;
    if usa_cnt != sectors + 1 {
        return Err(NtfsError::InvalidMftRecord);
    }
    let usa_bytes = usa_cnt.checked_mul(2).ok_or(NtfsError::Overflow)?;
    let usa_end = usa_off.checked_add(usa_bytes).ok_or(NtfsError::Overflow)?;
    if usa_off < 8 || usa_end > record.len() {
        return Err(NtfsError::InvalidMftRecord);
    }

    let usn0 = record[usa_off];
    let usn1 = record[usa_off + 1];
    // Validate all sector trailers before restoring any bytes so failures stay atomic.
    for s in 0..sectors {
        let tail_off = (s + 1) * sector_size - 2;
        if record[tail_off] != usn0 || record[tail_off + 1] != usn1 {
            return Err(NtfsError::FixupMismatch);
        }
    }
    for s in 0..sectors {
        let tail_off = (s + 1) * sector_size - 2;
        let entry_off = usa_off + (s + 1) * 2;
        record[tail_off] = record[entry_off];
        record[tail_off + 1] = record[entry_off + 1];
    }
    Ok(())
}

/// Parsed common header of a resident or non-resident NTFS attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MftAttrHeader {
    /// Attribute type code (e.g. [`ATTR_DATA`]).
    pub attr_type: u32,
    /// Total attribute record length in bytes (including header).
    pub length: u32,
    /// `true` when payload lives in external clusters via a runlist.
    pub non_resident: bool,
    /// For resident attributes: `(value_offset, value_length)`.
    pub resident_range: Option<(u16, u32)>,
    /// For non-resident attributes: `(data_runs_offset, real_size)`.
    pub non_resident_info: Option<(u16, u64)>,
}

impl MftAttrHeader {
    /// Parses an attribute header at the start of `buf`. Returns `Ok(None)` at [`ATTR_END`].
    pub fn parse(buf: &[u8]) -> Result<Option<Self>, NtfsError> {
        if buf.len() < 4 {
            return Err(NtfsError::BufferTooShort);
        }
        let attr_type = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if attr_type == ATTR_END {
            return Ok(None);
        }
        if buf.len() < 16 {
            return Err(NtfsError::BufferTooShort);
        }
        let length = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
        if length < 16 || (length as usize) > buf.len() {
            return Err(NtfsError::InvalidAttribute);
        }
        let non_resident = buf[8] != 0;
        if !non_resident {
            if buf.len() < 24 || length < 24 {
                return Err(NtfsError::InvalidAttribute);
            }
            let val_len = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
            let val_off = u16::from_le_bytes([buf[20], buf[21]]);
            if val_off < 24 {
                return Err(NtfsError::InvalidAttribute);
            }
            let end = usize::from(val_off)
                .checked_add(val_len as usize)
                .ok_or(NtfsError::Overflow)?;
            if end > length as usize {
                return Err(NtfsError::InvalidAttribute);
            }
            Ok(Some(Self {
                attr_type,
                length,
                non_resident: false,
                resident_range: Some((val_off, val_len)),
                non_resident_info: None,
            }))
        } else {
            if buf.len() < 64 || length < 64 {
                return Err(NtfsError::InvalidAttribute);
            }
            let run_off = u16::from_le_bytes([buf[32], buf[33]]);
            let real_size = u64::from_le_bytes([
                buf[48], buf[49], buf[50], buf[51], buf[52], buf[53], buf[54], buf[55],
            ]);
            if run_off < 64 || usize::from(run_off) >= length as usize {
                return Err(NtfsError::InvalidAttribute);
            }
            Ok(Some(Self {
                attr_type,
                length,
                non_resident: true,
                resident_range: None,
                non_resident_info: Some((run_off, real_size)),
            }))
        }
    }
}
