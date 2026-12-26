// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! exFAT directory entry sets (`0x85` File, `0xC0` Stream Extension, `0xC1` File Name), exact
//! 16-bit entry-set checksum, and casefolded UTF-16LE `NameHash`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::ExfatError;
use crate::fat::FAT_BAD;

/// Entry type: File directory entry.
pub const ENTRY_FILE: u8 = 0x85;
/// Entry type: Stream Extension directory entry.
pub const ENTRY_STREAM_EXT: u8 = 0xC0;
/// Entry type: File Name directory entry (up to 15 UTF-16LE code units).
pub const ENTRY_FILE_NAME: u8 = 0xC1;

/// File attribute bit marking a directory.
pub const ATTR_DIRECTORY: u16 = 0x0010;
/// StreamExtension flag: allocation is possible (`AllocationPossible`).
pub const STREAM_FLAG_FAT_VALID: u8 = 0x01;
/// StreamExtension flag: clusters are contiguous (`NoFatChain`).
pub const STREAM_FLAG_NO_FAT_CHAIN: u8 = 0x02;

/// Folds an individual UTF-16 code unit for exFAT case-insensitive comparisons and `NameHash`.
#[must_use]
pub const fn upcase_u16(ch: u16) -> u16 {
    let is_ascii_lower = ch >= b'a' as u16 && ch <= b'z' as u16;
    let is_latin1_lower = ch >= 0x00E0 && ch <= 0x00FE && ch != 0x00F7;
    if is_ascii_lower || is_latin1_lower {
        ch - 32
    } else {
        ch
    }
}

/// Computes the exact exFAT 16-bit `NameHash` over casefolded UTF-16LE code units.
#[must_use]
pub fn compute_name_hash(utf16_name: &[u16]) -> u16 {
    let mut hash = 0u16;
    for &unit in utf16_name {
        let up = upcase_u16(unit).to_le_bytes();
        for b in up {
            hash = hash.rotate_right(1).wrapping_add(u16::from(b));
        }
    }
    hash
}

/// Computes the exact exFAT 16-bit directory entry-set checksum, skipping `SetChecksum` bytes
/// `2` and `3` of entry `0`.
#[must_use]
pub fn compute_entry_set_checksum(entries: &[[u8; 32]]) -> u16 {
    let mut sum = 0u16;
    for (ei, entry) in entries.iter().enumerate() {
        for (bi, &b) in entry.iter().enumerate() {
            if ei == 0 && (bi == 2 || bi == 3) {
                continue;
            }
            sum = sum.rotate_right(1).wrapping_add(u16::from(b));
        }
    }
    sum
}

/// Decoded exFAT directory entry set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedEntrySet {
    /// Entry name in UTF-8.
    pub name: String,
    /// `true` if directory, `false` if regular file.
    pub is_dir: bool,
    /// `true` if clusters are contiguous (`NoFatChain`).
    pub no_fat_chain: bool,
    /// First data cluster (`0` for empty file).
    pub first_cluster: u32,
    /// Logical data length in bytes.
    pub data_length: u64,
    /// Stored `NameHash`.
    pub name_hash: u16,
}

/// Encodes a validated exFAT directory entry set (`0x85` + `0xC0` + `1..=17` `0xC1` entries).
pub fn encode_entry_set(
    name: &str,
    is_dir: bool,
    no_fat_chain: bool,
    first_cluster: u32,
    data_length: u64,
) -> Result<Vec<[u8; 32]>, ExfatError> {
    let name_u16: Vec<u16> = name.encode_utf16().collect();
    if name_u16.is_empty()
        || name_u16.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(ExfatError::InvalidName);
    }
    let name_entries = name_u16.len().div_ceil(15);
    let secondary_count = 1 + name_entries;
    let mut entries = Vec::with_capacity(1 + secondary_count);

    // 0: File entry (0x85)
    let mut file = [0u8; 32];
    file[0] = ENTRY_FILE;
    file[1] = secondary_count as u8;
    let attrs = if is_dir { ATTR_DIRECTORY } else { 0 };
    file[4..6].copy_from_slice(&attrs.to_le_bytes());
    entries.push(file);

    // 1: Stream Extension entry (0xC0)
    let mut stream = [0u8; 32];
    stream[0] = ENTRY_STREAM_EXT;
    let mut flags = STREAM_FLAG_FAT_VALID;
    if no_fat_chain {
        flags |= STREAM_FLAG_NO_FAT_CHAIN;
    }
    stream[1] = flags;
    stream[3] = name_u16.len() as u8;
    let name_hash = compute_name_hash(&name_u16);
    stream[4..6].copy_from_slice(&name_hash.to_le_bytes());
    stream[8..16].copy_from_slice(&data_length.to_le_bytes());
    stream[20..24].copy_from_slice(&first_cluster.to_le_bytes());
    stream[24..32].copy_from_slice(&data_length.to_le_bytes());
    entries.push(stream);

    // 2..: File Name entries (0xC1), 15 UTF-16LE code units each.
    for chunk in name_u16.chunks(15) {
        let mut fne = [0u8; 32];
        fne[0] = ENTRY_FILE_NAME;
        for (i, &u) in chunk.iter().enumerate() {
            let off = 2 + i * 2;
            fne[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        entries.push(fne);
    }

    let checksum = compute_entry_set_checksum(&entries);
    entries[0][2..4].copy_from_slice(&checksum.to_le_bytes());
    Ok(entries)
}

/// Decodes and verifies a complete exFAT directory entry set (checksum, structure, `NameHash`).
pub fn decode_entry_set(entries: &[[u8; 32]]) -> Result<DecodedEntrySet, ExfatError> {
    if entries.len() < 3 || entries[0][0] != ENTRY_FILE {
        return Err(ExfatError::InvalidEntrySet);
    }
    let secondary_count = usize::from(entries[0][1]);
    if secondary_count + 1 != entries.len() || secondary_count < 2 {
        return Err(ExfatError::InvalidEntrySet);
    }
    let stored_sum = u16::from_le_bytes([entries[0][2], entries[0][3]]);
    if compute_entry_set_checksum(entries) != stored_sum {
        return Err(ExfatError::InvalidEntrySet);
    }
    let attrs = u16::from_le_bytes([entries[0][4], entries[0][5]]);
    let is_dir = (attrs & ATTR_DIRECTORY) != 0;

    let stream = &entries[1];
    if stream[0] != ENTRY_STREAM_EXT {
        return Err(ExfatError::InvalidEntrySet);
    }
    let no_fat_chain = (stream[1] & STREAM_FLAG_NO_FAT_CHAIN) != 0;
    let name_len = usize::from(stream[3]);
    let stored_hash = u16::from_le_bytes([stream[4], stream[5]]);
    let first_cluster = u32::from_le_bytes([stream[20], stream[21], stream[22], stream[23]]);
    if first_cluster == 1 || first_cluster >= FAT_BAD {
        return Err(ExfatError::InvalidEntrySet);
    }
    let data_length = u64::from_le_bytes([
        stream[24], stream[25], stream[26], stream[27], stream[28], stream[29], stream[30],
        stream[31],
    ]);

    let mut name_u16 = Vec::with_capacity(name_len);
    for fne in &entries[2..] {
        if fne[0] != ENTRY_FILE_NAME {
            return Err(ExfatError::InvalidEntrySet);
        }
        for i in 0..15 {
            if name_u16.len() == name_len {
                break;
            }
            let off = 2 + i * 2;
            name_u16.push(u16::from_le_bytes([fne[off], fne[off + 1]]));
        }
    }
    if name_u16.len() != name_len || compute_name_hash(&name_u16) != stored_hash {
        return Err(ExfatError::InvalidEntrySet);
    }
    let name: String = char::decode_utf16(name_u16)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();

    Ok(DecodedEntrySet {
        name,
        is_dir,
        no_fat_chain,
        first_cluster,
        data_length,
        name_hash: stored_hash,
    })
}
