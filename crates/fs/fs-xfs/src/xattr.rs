//! XFS v5 shortform extended attribute (`attr` fork) codec.

use crate::XfsError;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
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
/// Returns [`XfsError::NoSpace`] if the serialized bytes exceed `max_bytes` or `count > 255`.
pub fn encode_attr_sf(
    attrs: &BTreeMap<String, Vec<u8>>,
    max_bytes: usize,
) -> Result<Vec<u8>, XfsError> {
    if attrs.len() > u8::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    let mut total = XFS_ATTR_SF_HDR_SIZE;
    for (k, v) in attrs {
        let (_, bare) = split_xattr_name(k)?;
        if v.len() > u8::MAX as usize {
            return Err(XfsError::NoSpace);
        }
        total = total
            .checked_add(3 + bare.len() + v.len())
            .ok_or(XfsError::Overflow)?;
    }
    if total > max_bytes || total > u16::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&(total as u16).to_be_bytes());
    out.push(attrs.len() as u8);
    out.push(0u8); // pad
    for (k, v) in attrs {
        let (flags, bare) = split_xattr_name(k)?;
        out.push(bare.len() as u8);
        out.push(v.len() as u8);
        out.push(flags);
        out.extend_from_slice(bare.as_bytes());
        out.extend_from_slice(v);
    }
    Ok(out)
}

/// Decodes an XFS shortform attribute fork into a map of qualified xattr names -> byte values.
///
/// # Errors
/// Returns [`XfsError::BufferTooShort`] or [`XfsError::InvalidName`] on malformed data.
pub fn decode_attr_sf(buf: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, XfsError> {
    let mut out = BTreeMap::new();
    if buf.is_empty() {
        return Ok(out);
    }
    if buf.len() < XFS_ATTR_SF_HDR_SIZE {
        return Err(XfsError::BufferTooShort);
    }
    let totsize = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    let count = buf[2] as usize;
    if totsize < XFS_ATTR_SF_HDR_SIZE || totsize > buf.len() {
        return Err(XfsError::BufferTooShort);
    }
    let mut off = XFS_ATTR_SF_HDR_SIZE;
    for _ in 0..count {
        if off + 3 > totsize {
            return Err(XfsError::BufferTooShort);
        }
        let namelen = buf[off] as usize;
        let valuelen = buf[off + 1] as usize;
        let flags = buf[off + 2];
        off += 3;
        if namelen == 0 || off + namelen + valuelen > totsize {
            return Err(XfsError::BufferTooShort);
        }
        let bare =
            core::str::from_utf8(&buf[off..off + namelen]).map_err(|_| XfsError::InvalidName)?;
        off += namelen;
        let val = buf[off..off + valuelen].to_vec();
        off += valuelen;
        let qualified = format_xattr_name(flags, bare);
        out.insert(qualified.to_string(), val);
    }
    Ok(out)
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
}
