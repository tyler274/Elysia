//! Mach-O `LC_CODE_SIGNATURE` `CodeDirectory` and `CMS` blob wrapper validator.
//!
//! Bounds-checked, panic-free big-endian parser for Apple embedded signatures:
//! - `CSMAGIC_CODEDIRECTORY` (`0xFADE_0C02`)
//! - `CSMAGIC_BLOBWRAPPER` (`0xFADE_0B01`, detached CMS signature envelope)
//! - `CS_HASH_TYPE_SHA256` (`2`, 32-byte slots) and `CS_HASH_TYPE_SHA384` (`4`, 48-byte slots)

#![forbid(unsafe_code)]

use crate::header::{Endian, MachOError};
use crate::validate::{
    CS_BLOB_INDEX_SIZE, CS_SUPERBLOB_HEADER_SIZE, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_SIGNATURE,
};

/// `CSMAGIC_BLOBWRAPPER` (big-endian detached CMS signature wrapper magic).
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;
/// `CS_HASH_TYPE_SHA256` (32-byte SHA-256 digest).
pub const CS_HASH_TYPE_SHA256: u8 = 2;
/// `CS_HASH_TYPE_SHA384` (48-byte SHA-384 digest).
pub const CS_HASH_TYPE_SHA384: u8 = 4;
/// Minimum `CS_CodeDirectory` header size up through `pageSize`.
pub const CS_CODEDIRECTORY_MIN_SIZE: usize = 40;

/// Parsed `CS_CodeDirectory` metadata and hash-slot table bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeDirectoryInfo {
    /// CodeDirectory format version (`0x20100`+).
    pub version: u32,
    /// Total CodeDirectory blob length in bytes.
    pub length: u32,
    /// Byte offset of the first code-page hash slot relative to CodeDirectory start.
    pub hash_offset: u32,
    /// Number of code-page hash slots.
    pub n_code_slots: u32,
    /// Total length of the signed code region in bytes.
    pub code_limit: u32,
    /// Digest byte length (`32` for SHA-256, `48` for SHA-384).
    pub hash_size: u8,
    /// Digest algorithm identifier (`CS_HASH_TYPE_SHA256` / `CS_HASH_TYPE_SHA384`).
    pub hash_type: u8,
}

/// Summary of an embedded Mach-O `SuperBlob` signature envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmbeddedSignatureInfo {
    /// Parsed primary `CodeDirectory`, if present.
    pub code_directory: Option<CodeDirectoryInfo>,
    /// Whether a bounds-checked `CSMAGIC_BLOBWRAPPER` (CMS envelope) is present.
    pub has_cms_wrapper: bool,
    /// Payload length of the CMS wrapper (excluding its 8-byte header).
    pub cms_payload_len: usize,
}

/// Parses and bounds-checks a big-endian `CS_CodeDirectory` slice.
pub fn parse_code_directory(cd: &[u8]) -> Result<CodeDirectoryInfo, MachOError> {
    if cd.len() < CS_CODEDIRECTORY_MIN_SIZE {
        return Err(MachOError::Truncated);
    }
    let magic = Endian::Big
        .read_u32(cd, 0)
        .ok_or(MachOError::InvalidCodeSignature)?;
    if magic != CSMAGIC_CODEDIRECTORY {
        return Err(MachOError::InvalidCodeSignature);
    }
    let length = Endian::Big
        .read_u32(cd, 4)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let version = Endian::Big
        .read_u32(cd, 8)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let hash_offset = Endian::Big
        .read_u32(cd, 16)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let n_code_slots = Endian::Big
        .read_u32(cd, 28)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let code_limit = Endian::Big
        .read_u32(cd, 32)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let hash_size = cd[36];
    let hash_type = cd[37];

    let len_usize = length as usize;
    if len_usize < CS_CODEDIRECTORY_MIN_SIZE || len_usize > cd.len() {
        return Err(MachOError::InvalidCodeSignature);
    }
    match (hash_type, hash_size) {
        (CS_HASH_TYPE_SHA256, 32) | (CS_HASH_TYPE_SHA384, 48) => {}
        _ => return Err(MachOError::InvalidCodeSignature),
    }
    let table_bytes = (n_code_slots as usize)
        .checked_mul(hash_size as usize)
        .ok_or(MachOError::InvalidCodeSignature)?;
    let table_end = (hash_offset as usize)
        .checked_add(table_bytes)
        .ok_or(MachOError::InvalidCodeSignature)?;
    if (hash_offset as usize) < CS_CODEDIRECTORY_MIN_SIZE || table_end > len_usize {
        return Err(MachOError::InvalidCodeSignature);
    }

    Ok(CodeDirectoryInfo {
        version,
        length,
        hash_offset,
        n_code_slots,
        code_limit,
        hash_size,
        hash_type,
    })
}

/// Returns the hash digest slice for `slot_index` inside a validated `CodeDirectory`.
pub fn code_directory_hash_slot<'a>(
    cd: &'a [u8],
    info: &CodeDirectoryInfo,
    slot_index: u32,
) -> Result<&'a [u8], MachOError> {
    if slot_index >= info.n_code_slots {
        return Err(MachOError::InvalidCodeSignature);
    }
    let off = (info.hash_offset as usize)
        .checked_add(
            (slot_index as usize)
                .checked_mul(info.hash_size as usize)
                .ok_or(MachOError::InvalidCodeSignature)?,
        )
        .ok_or(MachOError::InvalidCodeSignature)?;
    let end = off
        .checked_add(info.hash_size as usize)
        .ok_or(MachOError::InvalidCodeSignature)?;
    if end > info.length as usize || end > cd.len() {
        return Err(MachOError::InvalidCodeSignature);
    }
    Ok(&cd[off..end])
}

/// Parses an embedded `CS_SuperBlob` and validates any `CodeDirectory` and `CMS` wrapper sub-blobs.
pub fn parse_embedded_code_signature(blob: &[u8]) -> Result<EmbeddedSignatureInfo, MachOError> {
    let hdr = crate::validate::parse_code_signature_superblob(blob)?;
    let mut info = EmbeddedSignatureInfo {
        code_directory: None,
        has_cms_wrapper: false,
        cms_payload_len: 0,
    };
    for i in 0..hdr.count as usize {
        let off_pos = CS_SUPERBLOB_HEADER_SIZE + i * CS_BLOB_INDEX_SIZE + 4;
        let sub_off = Endian::Big
            .read_u32(blob, off_pos)
            .ok_or(MachOError::InvalidCodeSignature)? as usize;
        let sub_magic = Endian::Big
            .read_u32(blob, sub_off)
            .ok_or(MachOError::InvalidCodeSignature)?;
        let sub_len = Endian::Big
            .read_u32(blob, sub_off + 4)
            .ok_or(MachOError::InvalidCodeSignature)? as usize;
        let sub_end = sub_off
            .checked_add(sub_len)
            .ok_or(MachOError::InvalidCodeSignature)?;
        if sub_len < 8 || sub_end > hdr.length as usize || sub_end > blob.len() {
            return Err(MachOError::InvalidCodeSignature);
        }
        let sub = &blob[sub_off..sub_end];
        if sub_magic == CSMAGIC_CODEDIRECTORY && info.code_directory.is_none() {
            info.code_directory = Some(parse_code_directory(sub)?);
        } else if sub_magic == CSMAGIC_BLOBWRAPPER {
            info.has_cms_wrapper = true;
            info.cms_payload_len = sub_len - 8;
        }
    }
    let _ = CSMAGIC_EMBEDDED_SIGNATURE;
    Ok(info)
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn push_be(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_be_bytes());
    }

    #[test]
    fn parses_codedirectory_sha256_and_cms_wrapper() {
        let mut cd = Vec::new();
        push_be(&mut cd, CSMAGIC_CODEDIRECTORY);
        push_be(&mut cd, 72); // 40 header + 32 hash slot
        push_be(&mut cd, 0x0002_0400); // version
        push_be(&mut cd, 0); // flags
        push_be(&mut cd, 40); // hash_offset
        push_be(&mut cd, 0); // ident_offset
        push_be(&mut cd, 0); // n_special_slots
        push_be(&mut cd, 1); // n_code_slots
        push_be(&mut cd, 4096); // code_limit
        cd.push(32); // hash_size
        cd.push(CS_HASH_TYPE_SHA256); // hash_type
        cd.push(0); // platform
        cd.push(12); // page_size (2^12)
        cd.extend(core::iter::repeat_n(0xABu8, 32));

        let mut cms = Vec::new();
        push_be(&mut cms, CSMAGIC_BLOBWRAPPER);
        push_be(&mut cms, 16);
        cms.extend_from_slice(&[0x30, 0x06, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);

        let sb_header = 12 + 2 * 8;
        let cd_off = sb_header;
        let cms_off = cd_off + cd.len();
        let total = cms_off + cms.len();

        let mut sb = Vec::with_capacity(total);
        push_be(&mut sb, CSMAGIC_EMBEDDED_SIGNATURE);
        push_be(&mut sb, total as u32);
        push_be(&mut sb, 2);
        push_be(&mut sb, 0); // CSSLOT_CODEDIRECTORY
        push_be(&mut sb, cd_off as u32);
        push_be(&mut sb, 0x1_0000); // CSSLOT_SIGNATURESLOT
        push_be(&mut sb, cms_off as u32);
        sb.extend_from_slice(&cd);
        sb.extend_from_slice(&cms);

        let info = parse_embedded_code_signature(&sb).unwrap();
        let parsed_cd = info.code_directory.unwrap();
        assert_eq!(parsed_cd.hash_type, CS_HASH_TYPE_SHA256);
        assert_eq!(parsed_cd.n_code_slots, 1);
        assert!(info.has_cms_wrapper);
        assert_eq!(info.cms_payload_len, 8);
        let slot = code_directory_hash_slot(&cd, &parsed_cd, 0).unwrap();
        assert_eq!(slot, &[0xABu8; 32]);
        assert!(code_directory_hash_slot(&cd, &parsed_cd, 1).is_err());
        assert!(parse_embedded_code_signature(&sb[..sb.len() - 4]).is_err());
    }
}
