//! F2FS extended attribute (`xattr`) inline and external block codec.

use alloc::vec::Vec;

use crate::error::{F2fsError, Result};

/// Magic constant stored at the start of an F2FS xattr block/inline area.
pub const F2FS_XATTR_MAGIC: u32 = 0xF2F5_2011;
/// Size of the `f2fs_xattr_header` prefix (magic, refcount, reserved[4]).
pub const XATTR_HEADER_SIZE: usize = 24;
/// Size of one `f2fs_xattr_entry` header (`name_index`, `name_len`, `value_size`).
pub const XATTR_ENTRY_HDR_SIZE: usize = 4;
/// Maximum number of xattr entries allowed per block to prevent DoS loops.
pub const MAX_XATTR_ENTRIES: usize = 256;

/// Decoded extended attribute entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XattrEntry {
    /// F2FS namespace index (`1` = user, `2` = posix_acl_access, `4` = trusted, `6` = security).
    pub name_index: u8,
    /// Attribute name bytes (without namespace prefix).
    pub name: Vec<u8>,
    /// Attribute value bytes.
    pub value: Vec<u8>,
}

/// Computes the 4-byte-aligned encoded length of one xattr entry.
#[must_use]
pub fn xattr_entry_encoded_len(name_len: usize, value_len: usize) -> Option<usize> {
    let raw = XATTR_ENTRY_HDR_SIZE
        .checked_add(name_len)?
        .checked_add(value_len)?;
    raw.checked_add(3).map(|v| v & !3)
}

/// Parses all xattr entries from an inline xattr slice or external xattr block body.
///
/// An all-zero buffer represents an empty xattr set.
pub fn parse_xattrs(buf: &[u8]) -> Result<Vec<XattrEntry>> {
    if buf.is_empty() {
        return Ok(Vec::new());
    }
    if buf.len() < XATTR_HEADER_SIZE + 4 {
        return Err(F2fsError::InvalidXattr);
    }
    let magic = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if magic == 0 {
        return Ok(Vec::new());
    }
    if magic != F2FS_XATTR_MAGIC {
        return Err(F2fsError::InvalidXattr);
    }

    let mut out = Vec::new();
    let mut off = XATTR_HEADER_SIZE;
    while off + XATTR_ENTRY_HDR_SIZE <= buf.len() {
        if out.len() >= MAX_XATTR_ENTRIES {
            return Err(F2fsError::InvalidXattr);
        }
        let name_index = buf[off];
        let name_len = buf[off + 1] as usize;
        let value_size = u16::from_le_bytes([buf[off + 2], buf[off + 3]]) as usize;
        if name_index == 0 && name_len == 0 && value_size == 0 {
            break;
        }
        if name_len == 0 {
            return Err(F2fsError::InvalidXattr);
        }
        let entry_len =
            xattr_entry_encoded_len(name_len, value_size).ok_or(F2fsError::BoundsOverflow)?;
        let entry_end = off
            .checked_add(entry_len)
            .ok_or(F2fsError::BoundsOverflow)?;
        if entry_end > buf.len() {
            return Err(F2fsError::InvalidXattr);
        }
        let nstart = off + XATTR_ENTRY_HDR_SIZE;
        let nend = nstart + name_len;
        let vend = nend + value_size;
        out.push(XattrEntry {
            name_index,
            name: buf[nstart..nend].to_vec(),
            value: buf[nend..vend].to_vec(),
        });
        off = entry_end;
    }
    Ok(out)
}

/// Encodes `entries` into `buf` (zero-clearing unused trailing bytes).
pub fn encode_xattrs(entries: &[XattrEntry], buf: &mut [u8]) -> Result<()> {
    if entries.is_empty() {
        buf.fill(0);
        return Ok(());
    }
    if buf.len() < XATTR_HEADER_SIZE + 4 {
        return Err(F2fsError::NoSpace);
    }
    if entries.len() > MAX_XATTR_ENTRIES {
        return Err(F2fsError::NoSpace);
    }
    buf.fill(0);
    buf[0..4].copy_from_slice(&F2FS_XATTR_MAGIC.to_le_bytes());
    buf[4..8].copy_from_slice(&1u32.to_le_bytes()); // h_refcount = 1
    let mut off = XATTR_HEADER_SIZE;
    for entry in entries {
        if entry.name.is_empty() || entry.name.len() > 255 || entry.value.len() > u16::MAX as usize
        {
            return Err(F2fsError::InvalidXattr);
        }
        let entry_len = xattr_entry_encoded_len(entry.name.len(), entry.value.len())
            .ok_or(F2fsError::BoundsOverflow)?;
        let entry_end = off
            .checked_add(entry_len)
            .ok_or(F2fsError::BoundsOverflow)?;
        // Reserve 4 bytes for the trailing zero terminator entry.
        if entry_end + XATTR_ENTRY_HDR_SIZE > buf.len() {
            return Err(F2fsError::NoSpace);
        }
        buf[off] = entry.name_index;
        buf[off + 1] = entry.name.len() as u8;
        buf[off + 2..off + 4].copy_from_slice(&(entry.value.len() as u16).to_le_bytes());
        let nstart = off + XATTR_ENTRY_HDR_SIZE;
        let nend = nstart + entry.name.len();
        buf[nstart..nend].copy_from_slice(&entry.name);
        buf[nend..nend + entry.value.len()].copy_from_slice(&entry.value);
        off = entry_end;
    }
    Ok(())
}
