// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! UTF-16LE encoding, decoding, and `$UpCase`-style case folding for NTFS filenames.

use alloc::string::String;
use alloc::vec::Vec;

/// Folds an individual UTF-16 code unit using NTFS `$UpCase` rules for ASCII and Latin-1.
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

/// Encodes a UTF-8 string into UTF-16LE code units.
#[must_use]
pub fn encode_utf16le(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Decodes a UTF-16LE code-unit slice into a UTF-8 `String` (replacing lone surrogates).
#[must_use]
pub fn decode_utf16le(units: &[u16]) -> String {
    char::decode_utf16(units.iter().copied())
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

/// Compares two NTFS filenames case-insensitively under UTF-16LE case folding.
#[must_use]
pub fn eq_case_insensitive(a: &[u16], b: &[u16]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .all(|(&x, &y)| upcase_u16(x) == upcase_u16(y))
}
