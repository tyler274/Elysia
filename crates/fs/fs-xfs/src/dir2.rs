//! XFS v5 `dir2`/`dir3` directory codec (shortform `SF`, single-block `XDB3`, multi-block `XDD3`).

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::dir::{DirEntry, FileType, validate_name};
use crate::sb::{read_be_u16, read_be_u32, read_be_u64};
use alloc::string::String;
use alloc::vec::Vec;

/// Magic for v3 single-block directory (`"XDB3"`).
pub const XFS_DIR3_BLOCK_MAGIC: u32 = 0x5844_4233;
/// Magic for v3 multi-block directory data block (`"XDD3"`).
pub const XFS_DIR3_DATA_MAGIC: u32 = 0x5844_4433;
/// Header size of v3 `XDB3` / `XDD3` blocks in bytes.
pub const XFS_DIR3_DATA_HDR_SIZE: usize = 64;
/// Byte offset of `hdr.crc` inside `XDB3` / `XDD3`.
pub const XFS_DIR3_DATA_CRC_OFFSET: usize = 4;
/// Unused directory slot tag (`0xFFFF`).
pub const XFS_DIR2_DATA_FREE_TAG: u16 = 0xffff;
/// Logical block offset where `dir2` leaf blocks start (`32 GiB`).
pub const XFS_DIR2_LEAF_OFFSET: u64 = 32 * 1024 * 1024 * 1024;
/// Maximum byte offset allowed in shortform directory representation.
pub const XFS_DIR2_SF_MAX_BYTES: usize = 156;

/// Public XFS directory name hash (`xfs_da_hashname`).
#[must_use]
pub const fn xfs_da_hashname(name: &[u8]) -> u32 {
    let mut hash: u32 = 0;
    let mut i = 0usize;
    while i + 4 <= name.len() {
        let word = ((name[i] as u32) << 21)
            | ((name[i + 1] as u32) << 14)
            | ((name[i + 2] as u32) << 7)
            | (name[i + 3] as u32);
        hash = word ^ hash.rotate_left(7);
        i += 4;
    }
    if i < name.len() {
        let mut tail = 0u32;
        while i < name.len() {
            tail = (tail << 7) | (name[i] as u32);
            i += 1;
        }
        hash = tail ^ hash.rotate_left(7);
    }
    hash
}

fn ftype_from_u8(v: u8) -> Result<FileType, XfsError> {
    match v {
        1 => Ok(FileType::Regular),
        2 => Ok(FileType::Directory),
        7 => Ok(FileType::Symlink),
        _ => Err(XfsError::InvalidFileType),
    }
}

/// Encodes an XFS v2/v3 shortform directory (`ftype` enabled).
///
/// Chooses 4-byte (`i8count == 0`) or 8-byte (`i8count != 0`) inode encoding
/// automatically based on `parent_ino` and entry inode numbers.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if the encoded form exceeds `max_bytes` or `entries.len() > 255`.
pub fn encode_sf_dir(
    parent_ino: u64,
    entries: &[DirEntry],
    max_bytes: usize,
) -> Result<Vec<u8>, XfsError> {
    if entries.len() > u8::MAX as usize {
        return Err(XfsError::NoSpace);
    }
    let use_i8 = parent_ino > u32::MAX as u64 || entries.iter().any(|e| e.ino > u32::MAX as u64);
    let ino_bytes = if use_i8 { 8usize } else { 4usize };
    let mut size = 2 + ino_bytes;
    for e in entries {
        validate_name(&e.name)?;
        size = size
            .checked_add(3 + e.name.len() + 1 + ino_bytes)
            .ok_or(XfsError::Overflow)?;
    }
    if size > max_bytes {
        return Err(XfsError::NoSpace);
    }
    let mut out = Vec::with_capacity(size);
    if use_i8 {
        out.push(0u8);
        out.push(entries.len() as u8);
        out.extend_from_slice(&parent_ino.to_be_bytes());
    } else {
        out.push(entries.len() as u8);
        out.push(0u8);
        out.extend_from_slice(&(parent_ino as u32).to_be_bytes());
    }
    // XFS dir3 shortform offset hints mirror block offsets after `.` (16 B at 64) and `..` (16 B at 80).
    let mut off_hint =
        (XFS_DIR3_DATA_HDR_SIZE + dir_entry_aligned_len(1) + dir_entry_aligned_len(2)) as u16;
    for e in entries {
        out.push(e.name.len() as u8);
        out.extend_from_slice(&off_hint.to_be_bytes());
        out.extend_from_slice(e.name.as_bytes());
        out.push(e.ftype as u8);
        if use_i8 {
            out.extend_from_slice(&e.ino.to_be_bytes());
        } else {
            out.extend_from_slice(&(e.ino as u32).to_be_bytes());
        }
        off_hint = off_hint.saturating_add(dir_entry_aligned_len(e.name.len()) as u16);
    }
    Ok(out)
}

/// Decodes an XFS v2/v3 shortform directory (`ftype` enabled), returning `(parent_ino, entries)`.
///
/// # Errors
/// Returns [`XfsError`] on truncation, invalid name, or unsupported file type.
pub fn decode_sf_dir(buf: &[u8]) -> Result<(u64, Vec<DirEntry>), XfsError> {
    if buf.len() < 6 {
        return Err(XfsError::BufferTooShort);
    }
    let count4 = buf[0] as usize;
    let count8 = buf[1] as usize;
    let (use_i8, count, parent_ino, mut off) = if count8 > 0 {
        if buf.len() < 10 {
            return Err(XfsError::BufferTooShort);
        }
        (true, count8, read_be_u64(buf, 2), 10usize)
    } else {
        (false, count4, u64::from(read_be_u32(buf, 2)), 6usize)
    };
    let ino_bytes = if use_i8 { 8usize } else { 4usize };
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if off + 3 > buf.len() {
            return Err(XfsError::BufferTooShort);
        }
        let namelen = buf[off] as usize;
        off += 3; // namelen + 2-byte offset
        if namelen == 0 || off + namelen + 1 + ino_bytes > buf.len() {
            return Err(XfsError::BufferTooShort);
        }
        let name_str =
            core::str::from_utf8(&buf[off..off + namelen]).map_err(|_| XfsError::InvalidName)?;
        validate_name(name_str)?;
        off += namelen;
        let ftype = ftype_from_u8(buf[off])?;
        off += 1;
        let ino = if use_i8 {
            read_be_u64(buf, off)
        } else {
            u64::from(read_be_u32(buf, off))
        };
        off += ino_bytes;
        entries.push(DirEntry {
            ino,
            ftype,
            name: String::from(name_str),
        });
    }
    Ok((parent_ino, entries))
}

#[inline]
const fn dir_entry_aligned_len(name_len: usize) -> usize {
    // 8 (ino) + 1 (namelen) + name_len + 1 (ftype) + 2 (tag), rounded up to 8 bytes.
    (8 + 1 + name_len + 1 + 2).next_multiple_of(8)
}

/// Encodes a single-block XFS v3 directory (`XDB3`) containing `.`, `..`, and `entries`,
/// complete with sorted hash leaf array, block tail, and CRC32C.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if all entries + leaf index do not fit inside `blocksize`.
pub fn encode_dir3_block(
    blocksize: usize,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    self_ino: u64,
    parent_ino: u64,
    entries: &[DirEntry],
) -> Result<Vec<u8>, XfsError> {
    if blocksize < XFS_DIR3_DATA_HDR_SIZE + 64 {
        return Err(XfsError::InvalidGeometry);
    }
    let mut buf = alloc::vec![0u8; blocksize];
    buf[0..4].copy_from_slice(&XFS_DIR3_BLOCK_MAGIC.to_be_bytes());
    buf[8..16].copy_from_slice(&blkno.to_be_bytes());
    buf[16..24].copy_from_slice(&lsn.to_be_bytes());
    buf[24..40].copy_from_slice(&uuid);
    buf[40..48].copy_from_slice(&self_ino.to_be_bytes());

    let mut leaf_items: Vec<(u32, u32)> = Vec::with_capacity(entries.len() + 2);
    let mut write_entry = |off: usize, ino: u64, name: &[u8], ftype: FileType| -> usize {
        let len = dir_entry_aligned_len(name.len());
        buf[off..off + 8].copy_from_slice(&ino.to_be_bytes());
        buf[off + 8] = name.len() as u8;
        buf[off + 9..off + 9 + name.len()].copy_from_slice(name);
        buf[off + 9 + name.len()] = ftype as u8;
        buf[off + len - 2..off + len].copy_from_slice(&(off as u16).to_be_bytes());
        leaf_items.push((xfs_da_hashname(name), (off / 8) as u32));
        off + len
    };

    let total_entries = entries.len().checked_add(2).ok_or(XfsError::Overflow)?;
    let leaf_bytes = total_entries
        .checked_mul(8)
        .and_then(|b| b.checked_add(8)) // block tail { count, stale }
        .ok_or(XfsError::Overflow)?;
    let data_limit = blocksize.checked_sub(leaf_bytes).ok_or(XfsError::NoSpace)?;

    let mut off = XFS_DIR3_DATA_HDR_SIZE;
    if off + dir_entry_aligned_len(1) + dir_entry_aligned_len(2) > data_limit {
        return Err(XfsError::NoSpace);
    }
    off = write_entry(off, self_ino, b".", FileType::Directory);
    off = write_entry(off, parent_ino, b"..", FileType::Directory);
    for e in entries {
        validate_name(&e.name)?;
        let len = dir_entry_aligned_len(e.name.len());
        if off + len > data_limit {
            return Err(XfsError::NoSpace);
        }
        off = write_entry(off, e.ino, e.name.as_bytes(), e.ftype);
    }

    // Write unused slot filling remaining space before the leaf array.
    let free_len = data_limit - off;
    if free_len >= 8 {
        buf[off..off + 2].copy_from_slice(&XFS_DIR2_DATA_FREE_TAG.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&(free_len as u16).to_be_bytes());
        buf[data_limit - 2..data_limit].copy_from_slice(&(off as u16).to_be_bytes());
        // Record bestfree[0] at header offset 48.
        buf[48..50].copy_from_slice(&(off as u16).to_be_bytes());
        buf[50..52].copy_from_slice(&(free_len as u16).to_be_bytes());
    }

    // Sort leaf entries by hashval and write before the 8-byte block tail.
    leaf_items.sort_by_key(|(h, a)| (*h, *a));
    for (i, (hashval, address)) in leaf_items.iter().enumerate() {
        let loff = data_limit + i * 8;
        buf[loff..loff + 4].copy_from_slice(&hashval.to_be_bytes());
        buf[loff + 4..loff + 8].copy_from_slice(&address.to_be_bytes());
    }
    let tail_off = blocksize - 8;
    buf[tail_off..tail_off + 4].copy_from_slice(&(leaf_items.len() as u32).to_be_bytes());
    buf[tail_off + 4..tail_off + 8].copy_from_slice(&0u32.to_be_bytes()); // stale = 0

    if !xfs_write_crc(&mut buf, XFS_DIR3_DATA_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

/// Encodes a multi-block XFS v3 directory data block (`XDD3`) with CRC32C.
///
/// # Errors
/// Returns [`XfsError::NoSpace`] if `entries` exceed `blocksize`.
pub fn encode_dir3_data_block(
    blocksize: usize,
    blkno: u64,
    lsn: u64,
    uuid: [u8; 16],
    self_ino: u64,
    entries: &[DirEntry],
) -> Result<Vec<u8>, XfsError> {
    if blocksize < XFS_DIR3_DATA_HDR_SIZE + 16 {
        return Err(XfsError::InvalidGeometry);
    }
    let mut buf = alloc::vec![0u8; blocksize];
    buf[0..4].copy_from_slice(&XFS_DIR3_DATA_MAGIC.to_be_bytes());
    buf[8..16].copy_from_slice(&blkno.to_be_bytes());
    buf[16..24].copy_from_slice(&lsn.to_be_bytes());
    buf[24..40].copy_from_slice(&uuid);
    buf[40..48].copy_from_slice(&self_ino.to_be_bytes());

    let mut off = XFS_DIR3_DATA_HDR_SIZE;
    for e in entries {
        validate_name(&e.name)?;
        let len = dir_entry_aligned_len(e.name.len());
        if off + len > blocksize {
            return Err(XfsError::NoSpace);
        }
        buf[off..off + 8].copy_from_slice(&e.ino.to_be_bytes());
        buf[off + 8] = e.name.len() as u8;
        buf[off + 9..off + 9 + e.name.len()].copy_from_slice(e.name.as_bytes());
        buf[off + 9 + e.name.len()] = e.ftype as u8;
        buf[off + len - 2..off + len].copy_from_slice(&(off as u16).to_be_bytes());
        off += len;
    }
    let free_len = blocksize - off;
    if free_len >= 8 {
        buf[off..off + 2].copy_from_slice(&XFS_DIR2_DATA_FREE_TAG.to_be_bytes());
        buf[off + 2..off + 4].copy_from_slice(&(free_len as u16).to_be_bytes());
        buf[blocksize - 2..blocksize].copy_from_slice(&(off as u16).to_be_bytes());
        buf[48..50].copy_from_slice(&(off as u16).to_be_bytes());
        buf[50..52].copy_from_slice(&(free_len as u16).to_be_bytes());
    }
    if !xfs_write_crc(&mut buf, XFS_DIR3_DATA_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(buf)
}

/// Decodes and CRC32C-verifies an `XDB3` or `XDD3` directory block.
///
/// Returns `(parent_ino_if_dotdot_found, entries_excluding_dot_and_dotdot)`.
///
/// # Errors
/// Returns [`XfsError`] on bad magic, CRC mismatch, owner/UUID mismatch, or corrupt entry bounds.
pub fn decode_dir3_block(
    buf: &[u8],
    expected_owner_ino: u64,
    expected_uuid: &[u8; 16],
) -> Result<(Option<u64>, Vec<DirEntry>), XfsError> {
    if buf.len() < XFS_DIR3_DATA_HDR_SIZE + 8 {
        return Err(XfsError::BufferTooShort);
    }
    let magic = read_be_u32(buf, 0);
    if magic != XFS_DIR3_BLOCK_MAGIC && magic != XFS_DIR3_DATA_MAGIC {
        return Err(XfsError::BadMagic);
    }
    if !xfs_check_crc(buf, XFS_DIR3_DATA_CRC_OFFSET) {
        return Err(XfsError::BadCrc);
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[24..40]);
    if &uuid != expected_uuid || read_be_u64(buf, 40) != expected_owner_ino {
        return Err(XfsError::InvalidGeometry);
    }
    let data_end = if magic == XFS_DIR3_BLOCK_MAGIC {
        let leaf_count = read_be_u32(buf, buf.len() - 8) as usize;
        let leaf_bytes = leaf_count
            .checked_mul(8)
            .and_then(|b| b.checked_add(8))
            .ok_or(XfsError::Overflow)?;
        buf.len()
            .checked_sub(leaf_bytes)
            .ok_or(XfsError::InvalidGeometry)?
    } else {
        buf.len()
    };

    let mut off = XFS_DIR3_DATA_HDR_SIZE;
    let mut parent = None;
    let mut out = Vec::new();
    while off < data_end {
        if off + 8 > data_end {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u16(buf, off) == XFS_DIR2_DATA_FREE_TAG {
            let len = read_be_u16(buf, off + 2) as usize;
            if len < 4 || off + len > data_end {
                return Err(XfsError::InvalidGeometry);
            }
            off += len;
            continue;
        }
        let ino = read_be_u64(buf, off);
        let namelen = buf[off + 8] as usize;
        let step = dir_entry_aligned_len(namelen);
        if namelen == 0 || off + step > data_end {
            return Err(XfsError::InvalidGeometry);
        }
        let name_bytes = &buf[off + 9..off + 9 + namelen];
        let ftype = ftype_from_u8(buf[off + 9 + namelen])?;
        if name_bytes == b"." {
            // Skip self entry.
        } else if name_bytes == b".." {
            parent = Some(ino);
        } else {
            let name_str = core::str::from_utf8(name_bytes).map_err(|_| XfsError::InvalidName)?;
            validate_name(name_str)?;
            out.push(DirEntry {
                ino,
                ftype,
                name: String::from(name_str),
            });
        }
        off += step;
    }
    Ok((parent, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir2_sf_and_xdb3_roundtrip_and_crc_tamper() {
        let entries = alloc::vec![
            DirEntry {
                ino: 65,
                ftype: FileType::Regular,
                name: "alpha.txt".into(),
            },
            DirEntry {
                ino: 66,
                ftype: FileType::Directory,
                name: "sub".into(),
            },
        ];
        let sf = encode_sf_dir(64, &entries, XFS_DIR2_SF_MAX_BYTES).unwrap();
        let (parent, dec_sf) = decode_sf_dir(&sf).unwrap();
        assert_eq!(parent, 64);
        assert_eq!(dec_sf, entries);

        let uuid = [0xab; 16];
        let mut blk = encode_dir3_block(4096, 100, 1, uuid, 64, 64, &entries).unwrap();
        let (p2, dec_blk) = decode_dir3_block(&blk, 64, &uuid).unwrap();
        assert_eq!(p2, Some(64));
        assert_eq!(dec_blk, entries);

        blk[72] ^= 0xff;
        assert_eq!(decode_dir3_block(&blk, 64, &uuid), Err(XfsError::BadCrc));
    }
}
