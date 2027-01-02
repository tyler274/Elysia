//! XFS v5 shortform extended attribute (`attr` fork) codec.

use crate::XfsError;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

/// Shortform xattr header size (`totsize: u16, count: u8, pad: u8`).
pub const XFS_ATTR_SF_HDR_SIZE: usize = 4;
/// Flag bit for `trusted.` / `root` namespace.
pub const XFS_ATTR_ROOT: u8 = 0x02;
/// Flag bit for `security.` / `secure` namespace.
pub const XFS_ATTR_SECURE: u8 = 0x04;
/// Maximum xattr name length in bytes (excluding namespace prefix).
pub const XFS_ATTR_MAX_NAME_LEN: usize = 255;

/// Splits a Linux-style qualified xattr name (`user.foo`, `trusted.bar`, `security.baz`)
/// into `(xfs_flags, bare_name)`.
///
/// # Errors
/// Returns [`XfsError::InvalidName`] if the name is empty, has an unknown namespace,
/// contains NUL, or exceeds [`XFS_ATTR_MAX_NAME_LEN`].
pub fn split_xattr_name(qualified: &str) -> Result<(u8, &str), XfsError> {
    if qualified.is_empty() || qualified.as_bytes().contains(&0) {
        return Err(XfsError::InvalidName);
    }
    let (flags, bare) = if let Some(rest) = qualified.strip_prefix("user.") {
        (0u8, rest)
    } else if let Some(rest) = qualified.strip_prefix("trusted.") {
        (XFS_ATTR_ROOT, rest)
    } else if let Some(rest) = qualified.strip_prefix("security.") {
        (XFS_ATTR_SECURE, rest)
    } else {
        return Err(XfsError::InvalidName);
    };
    if bare.is_empty() || bare.len() > XFS_ATTR_MAX_NAME_LEN {
        return Err(XfsError::InvalidName);
    }
    Ok((flags, bare))
}

/// Joins `(xfs_flags, bare_name)` back into a qualified xattr name.
#[must_use]
pub fn format_xattr_name(flags: u8, bare: &str) -> String {
    let prefix = if (flags & XFS_ATTR_ROOT) != 0 {
        "trusted."
    } else if (flags & XFS_ATTR_SECURE) != 0 {
        "security."
    } else {
        "user."
    };
    let mut out = String::with_capacity(prefix.len() + bare.len());
    out.push_str(prefix);
    out.push_str(bare);
    out
}

/// Encodes a map of qualified xattr names -> byte values into XFS shortform attribute fork bytes.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if the serialized bytes exceed `max_bytes`, `u16::MAX`, or
/// `count > 255`, or [`XfsError::InvalidName`] on an invalid name.
pub fn encode_attr_sf(
    attrs: &BTreeMap<String, Vec<u8>>,
    max_bytes: usize,
) -> Result<Vec<u8>, XfsError> {
    let count = u8::try_from(attrs.len()).map_err(|_| XfsError::NoSpace)?;
    let limit = max_bytes.min(usize::from(u16::MAX));
    if limit < XFS_ATTR_SF_HDR_SIZE {
        return Err(XfsError::NoSpace);
    }
    let mut out = Vec::new();
    out.try_reserve(XFS_ATTR_SF_HDR_SIZE)
        .map_err(|_| XfsError::NoSpace)?;
    out.extend_from_slice(&[0, 0, count, 0]);
    for (name, value) in attrs {
        let (flags, bare) = split_xattr_name(name)?;
        let name_len = u8::try_from(bare.len()).map_err(|_| XfsError::InvalidName)?;
        let val_len = u8::try_from(value.len()).map_err(|_| XfsError::NoSpace)?;
        let entry_len = 3usize
            .checked_add(bare.len())
            .and_then(|n| n.checked_add(value.len()))
            .ok_or(XfsError::Overflow)?;
        let next_len = out.len().checked_add(entry_len).ok_or(XfsError::Overflow)?;
        if next_len > limit {
            return Err(XfsError::NoSpace);
        }
        out.try_reserve(entry_len).map_err(|_| XfsError::NoSpace)?;
        out.extend_from_slice(&[name_len, val_len, flags]);
        out.extend_from_slice(bare.as_bytes());
        out.extend_from_slice(value);
    }
    let total = u16::try_from(out.len()).map_err(|_| XfsError::NoSpace)?;
    out[..2].copy_from_slice(&total.to_be_bytes());
    Ok(out)
}

/// Decodes an XFS shortform attribute fork into a map of qualified xattr names -> byte values.
///
/// # Errors
/// Returns [`XfsError::BufferTooShort`], [`XfsError::InvalidName`],
/// [`XfsError::AlreadyExists`], or [`XfsError::InvalidGeometry`] on malformed data.
pub fn decode_attr_sf(buf: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, XfsError> {
    let mut out = BTreeMap::new();
    if buf.is_empty() {
        return Ok(out);
    }
    let header = buf
        .first_chunk::<XFS_ATTR_SF_HDR_SIZE>()
        .ok_or(XfsError::BufferTooShort)?;
    let total = usize::from(u16::from_be_bytes([header[0], header[1]]));
    let mut entries = buf
        .get(XFS_ATTR_SF_HDR_SIZE..total)
        .ok_or(XfsError::BufferTooShort)?;
    for _ in 0..header[2] {
        let (name, value) = decode_attr_entry(&mut entries)?;
        if out.contains_key(&name) {
            return Err(XfsError::AlreadyExists);
        }
        out.insert(name, value);
    }
    if !entries.is_empty() {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(out)
}

fn decode_attr_entry(entries: &mut &[u8]) -> Result<(String, Vec<u8>), XfsError> {
    let (&[name_len, value_len, flags], bytes) = entries
        .split_first_chunk()
        .ok_or(XfsError::BufferTooShort)?;
    if name_len == 0 {
        return Err(XfsError::BufferTooShort);
    }
    if !matches!(flags, 0 | XFS_ATTR_ROOT | XFS_ATTR_SECURE) {
        return Err(XfsError::InvalidName);
    }
    let (name, bytes) = bytes
        .split_at_checked(usize::from(name_len))
        .ok_or(XfsError::BufferTooShort)?;
    if name.contains(&0) {
        return Err(XfsError::InvalidName);
    }
    let (value, rest) = bytes
        .split_at_checked(usize::from(value_len))
        .ok_or(XfsError::BufferTooShort)?;
    let bare = core::str::from_utf8(name).map_err(|_| XfsError::InvalidName)?;
    let mut val = Vec::new();
    val.try_reserve_exact(value.len())
        .map_err(|_| XfsError::NoSpace)?;
    val.extend_from_slice(value);
    *entries = rest;
    Ok((format_xattr_name(flags, bare), val))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attr_sf_roundtrip_and_namespace_validation() {
        let mut attrs = BTreeMap::new();
        attrs.insert("user.tag".into(), b"elysia".to_vec());
        attrs.insert("security.selinux".into(), b"sys".to_vec());
        let encoded = encode_attr_sf(&attrs, 256).unwrap();
        let decoded = decode_attr_sf(&encoded).unwrap();
        assert_eq!(decoded, attrs);
        assert!(split_xattr_name("invalid.foo").is_err());
        assert!(split_xattr_name("user.").is_err());
    }

    #[test]
    fn shortform_lengths_are_bounded_by_the_header() {
        let empty = BTreeMap::new();
        assert_eq!(encode_attr_sf(&empty, 4).unwrap(), [0, 4, 0, 0]);
        assert_eq!(encode_attr_sf(&empty, 3), Err(XfsError::NoSpace));
        assert_eq!(decode_attr_sf(&[]), Ok(empty));
        let raw = [0, 9, 1, 0, 1, 1, XFS_ATTR_ROOT, b'a', 42, 0xff];
        let attrs = BTreeMap::from([(String::from("trusted.a"), alloc::vec![42])]);
        assert_eq!(encode_attr_sf(&attrs, 9).unwrap(), raw[..9]);
        assert_eq!(decode_attr_sf(&raw), Ok(attrs));
        for total in [3, 4, 6, 7, 8, 11] {
            let mut short = raw;
            short[1] = total;
            assert_eq!(decode_attr_sf(&short), Err(XfsError::BufferTooShort));
        }
        // Trailing unconsumed byte inside declared totsize is rejected.
        let mut trailing = raw;
        trailing[1] = 10;
        assert_eq!(decode_attr_sf(&trailing), Err(XfsError::InvalidGeometry));
        let mut bad = raw;
        bad[4] = 0;
        assert_eq!(decode_attr_sf(&bad), Err(XfsError::BufferTooShort));
        bad = raw;
        bad[7] = 0xff;
        assert_eq!(decode_attr_sf(&bad), Err(XfsError::InvalidName));
        assert_eq!(decode_attr_sf(&raw[..3]), Err(XfsError::BufferTooShort));
    }

    #[test]
    fn shortform_rejects_duplicates_bad_flags_and_nul() {
        // Two identical qualified entries ("user.a").
        let dup = [0, 14, 2, 0, 1, 1, 0, b'a', 1, 1, 1, 0, b'a', 2];
        assert_eq!(decode_attr_sf(&dup), Err(XfsError::AlreadyExists));
        // Conflicting namespace bits (ROOT | SECURE) and unknown bit (0x80).
        for bad_flags in [XFS_ATTR_ROOT | XFS_ATTR_SECURE, 0x80] {
            let raw = [0, 9, 1, 0, 1, 1, bad_flags, b'a', 42];
            assert_eq!(decode_attr_sf(&raw), Err(XfsError::InvalidName));
        }
        // Embedded NUL in bare name.
        let nul = [0, 10, 1, 0, 2, 1, 0, b'a', 0, 42];
        assert_eq!(decode_attr_sf(&nul), Err(XfsError::InvalidName));
    }

    #[test]
    fn shortform_field_and_count_limits() {
        let mut attrs = BTreeMap::new();
        let key = alloc::format!("user.{}", "a".repeat(255));
        attrs.insert(key.clone(), alloc::vec![7; 255]);
        let raw = encode_attr_sf(&attrs, 517).unwrap();
        assert_eq!(decode_attr_sf(&raw).unwrap(), attrs);
        attrs.get_mut(&key).unwrap().push(0);
        assert_eq!(encode_attr_sf(&attrs, 518), Err(XfsError::NoSpace));
        attrs.clear();
        for i in 0..255 {
            attrs.insert(alloc::format!("user.{i}"), Vec::new());
        }
        let raw = encode_attr_sf(&attrs, usize::MAX).unwrap();
        assert_eq!(decode_attr_sf(&raw).unwrap(), attrs);
        attrs.insert("user.extra".into(), Vec::new());
        assert_eq!(encode_attr_sf(&attrs, usize::MAX), Err(XfsError::NoSpace));
        attrs.remove("user.extra");
        for value in attrs.values_mut() {
            value.resize(255, 0);
        }
        assert_eq!(encode_attr_sf(&attrs, usize::MAX), Err(XfsError::NoSpace));
    }
}
