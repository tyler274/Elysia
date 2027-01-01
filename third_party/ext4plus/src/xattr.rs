// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.
//! Extended attribute support.

use crate::Ext4;
use crate::checksum::Checksum;
use crate::error::{CorruptKind, Ext4Error};
use crate::features::{CompatibleFeatures, FilesystemFeature};
use crate::inode::Inode;
use crate::util::{read_u16le, read_u32le, write_u16le, write_u32le};
use alloc::vec;
use alloc::vec::Vec;

const EXT4_XATTR_MAGIC: u32 = 0xea02_0000;
const EXT4_XATTR_ENTRY_BASE_SIZE: usize = 16;
const EXT4_XATTR_IBODY_HEADER_SIZE: usize = 4;
const EXT4_XATTR_BLOCK_HEADER_SIZE: usize = 32;
const EXT4_XATTR_USER: u8 = 1;
const EXT4_XATTR_POSIX_ACL_ACCESS: u8 = 2;
const EXT4_XATTR_POSIX_ACL_DEFAULT: u8 = 3;
const EXT4_XATTR_TRUSTED: u8 = 4;
const EXT4_XATTR_SECURITY: u8 = 6;
const EXT4_XATTR_SYSTEM: u8 = 7;
const NAME_HASH_SHIFT: u32 = 5;
const VALUE_HASH_SHIFT: u32 = 16;
const BLOCK_HASH_SHIFT: u32 = 16;

/// Computes the standard ext4 per-entry extended attribute hash (`e_hash`).
///
/// Matches the ext4 on-disk specification: rotate left by 5 and XOR each name
/// byte, then rotate left by 16 and XOR each little-endian 32-bit word of the
/// value (zero-padding the final partial word when length is not a multiple of 4).
#[must_use]
pub fn calc_xattr_entry_hash(name: &[u8], value: &[u8]) -> u32 {
    let mut hash = 0u32;
    for &b in name {
        hash = hash.rotate_left(NAME_HASH_SHIFT) ^ u32::from(b);
    }
    for chunk in value.chunks(4) {
        let mut word = [0u8; 4];
        word[..chunk.len()].copy_from_slice(chunk);
        hash = hash.rotate_left(VALUE_HASH_SHIFT) ^ u32::from_le_bytes(word);
    }
    hash
}

/// Computes the standard ext4 external xattr block hash (`h_hash`).
///
/// Matches the ext4 on-disk specification: rotate left by 16 and XOR each
/// entry's `e_hash`, returning `0` if any entry carries hash `0`.
#[must_use]
pub fn calc_xattr_block_hash(entry_hashes: &[u32]) -> u32 {
    let mut hash = 0u32;
    for &e_hash in entry_hashes {
        if e_hash == 0 {
            return 0;
        }
        hash = hash.rotate_left(BLOCK_HASH_SHIFT) ^ e_hash;
    }
    hash
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct XattrEntry {
    name_index: u8,
    name: Vec<u8>,
    value: Vec<u8>,
}

impl XattrEntry {
    fn full_name(&self, inode: Inode) -> Result<Vec<u8>, Ext4Error> {
        let prefix = match self.name_index {
            EXT4_XATTR_USER => b"user.".as_slice(),
            EXT4_XATTR_POSIX_ACL_ACCESS => {
                if !self.name.is_empty() {
                    return Err(CorruptKind::Xattr(inode.index).into());
                }
                return Ok(b"system.posix_acl_access".to_vec());
            }
            EXT4_XATTR_POSIX_ACL_DEFAULT => {
                if !self.name.is_empty() {
                    return Err(CorruptKind::Xattr(inode.index).into());
                }
                return Ok(b"system.posix_acl_default".to_vec());
            }
            EXT4_XATTR_TRUSTED => b"trusted.".as_slice(),
            EXT4_XATTR_SECURITY => b"security.".as_slice(),
            EXT4_XATTR_SYSTEM => b"system.".as_slice(),
            _ => return Err(CorruptKind::Xattr(inode.index).into()),
        };

        let mut full_name = Vec::with_capacity(
            prefix.len().checked_add(self.name.len()).unwrap(),
        );
        full_name.extend_from_slice(prefix);
        full_name.extend_from_slice(&self.name);
        Ok(full_name)
    }
}

fn align_4(size: usize) -> usize {
    size.checked_add(3).unwrap() & !3
}

fn xattr_body_start(inode: &Inode) -> usize {
    if inode.inode_data.len() < 0x80 + 2 {
        128
    } else {
        128 + usize::from(read_u16le(&inode.inode_data, 0x80))
    }
}

fn parse_xattr_name(name: &[u8]) -> Result<(u8, Vec<u8>), Ext4Error> {
    if name.contains(&0) {
        return Err(Ext4Error::InvalidXattrName);
    }

    if let Some(name) = name.strip_prefix(b"user.") {
        if name.is_empty() || name.len() > usize::from(u8::MAX) {
            return Err(Ext4Error::InvalidXattrName);
        }
        return Ok((EXT4_XATTR_USER, name.to_vec()));
    }

    if name == b"system.posix_acl_access" {
        return Ok((EXT4_XATTR_POSIX_ACL_ACCESS, Vec::new()));
    }

    if name == b"system.posix_acl_default" {
        return Ok((EXT4_XATTR_POSIX_ACL_DEFAULT, Vec::new()));
    }

    if let Some(name) = name.strip_prefix(b"trusted.") {
        if name.is_empty() || name.len() > usize::from(u8::MAX) {
            return Err(Ext4Error::InvalidXattrName);
        }
        return Ok((EXT4_XATTR_TRUSTED, name.to_vec()));
    }

    if let Some(name) = name.strip_prefix(b"security.") {
        if name.is_empty() || name.len() > usize::from(u8::MAX) {
            return Err(Ext4Error::InvalidXattrName);
        }
        return Ok((EXT4_XATTR_SECURITY, name.to_vec()));
    }

    if let Some(name) = name.strip_prefix(b"system.") {
        if name.is_empty() || name.len() > usize::from(u8::MAX) {
            return Err(Ext4Error::InvalidXattrName);
        }
        return Ok((EXT4_XATTR_SYSTEM, name.to_vec()));
    }

    Err(Ext4Error::InvalidXattrName)
}

fn parse_xattr_entries(
    inode: &Inode,
    storage: &[u8],
    entries_start: usize,
    value_base: usize,
) -> Result<Vec<XattrEntry>, Ext4Error> {
    let mut entries = Vec::new();
    let mut entry_offset = entries_start;

    loop {
        let sentinel = storage
            .get(entry_offset..entry_offset.checked_add(4).unwrap())
            .ok_or_else(|| Ext4Error::from(CorruptKind::Xattr(inode.index)))?;
        if sentinel == [0, 0, 0, 0] {
            break;
        }

        let entry = storage
            .get(
                entry_offset
                    ..entry_offset
                        .checked_add(EXT4_XATTR_ENTRY_BASE_SIZE)
                        .unwrap(),
            )
            .ok_or_else(|| Ext4Error::from(CorruptKind::Xattr(inode.index)))?;
        let name_len = usize::from(entry[0]);
        if name_len == 0 {
            break;
        }

        let record_len =
            align_4(EXT4_XATTR_ENTRY_BASE_SIZE.checked_add(name_len).unwrap());
        let entry = storage
            .get(entry_offset..entry_offset.checked_add(record_len).unwrap())
            .ok_or_else(|| Ext4Error::from(CorruptKind::Xattr(inode.index)))?;

        let value_offs = usize::from(read_u16le(entry, 2));
        let value_inum = read_u32le(entry, 4);
        let value_size = usize::try_from(read_u32le(entry, 8))
            .map_err(|_| Ext4Error::from(CorruptKind::Xattr(inode.index)))?;

        if value_inum != 0 {
            return Err(CorruptKind::Xattr(inode.index).into());
        }

        let value_start = value_base
            .checked_add(value_offs)
            .ok_or_else(|| Ext4Error::from(CorruptKind::Xattr(inode.index)))?;
        let value_end = value_start
            .checked_add(value_size)
            .ok_or_else(|| Ext4Error::from(CorruptKind::Xattr(inode.index)))?;

        let name = entry
            [EXT4_XATTR_ENTRY_BASE_SIZE..EXT4_XATTR_ENTRY_BASE_SIZE + name_len]
            .to_vec();
        let value = storage
            .get(value_start..value_end)
            .ok_or_else(|| Ext4Error::from(CorruptKind::Xattr(inode.index)))?
            .to_vec();

        entries.push(XattrEntry {
            name_index: entry[1],
            name,
            value,
        });

        entry_offset = entry_offset
            .checked_add(record_len)
            .ok_or_else(|| Ext4Error::from(CorruptKind::Xattr(inode.index)))?;
    }

    Ok(entries)
}

fn calc_xattr_block_checksum(
    block: &[u8],
    block_nr: u64,
    checksum_seed: u32,
) -> u32 {
    let mut checksum = Checksum::with_seed(checksum_seed);
    checksum.update(&block_nr.to_le_bytes());
    checksum.update(&block[..0x10]);
    checksum.update_u32_le(0);
    if block.len() > 0x14 {
        checksum.update(&block[0x14..]);
    }
    checksum.finalize()
}

fn serialize_xattrs_into(
    storage: &mut [u8],
    entries_start: usize,
    value_base: usize,
    entries: &[XattrEntry],
    compute_hashes: bool,
) -> Result<u32, Ext4Error> {
    let mut entry_offset = entries_start;
    let mut value_cursor = storage.len();
    let mut block_hash = 0u32;
    let mut saw_zero_hash = false;

    for entry in entries {
        if entry.name.len() > usize::from(u8::MAX) {
            return Err(Ext4Error::InvalidXattrName);
        }

        let record_len = align_4(
            EXT4_XATTR_ENTRY_BASE_SIZE
                .checked_add(entry.name.len())
                .ok_or(Ext4Error::NoSpace)?,
        );
        let value_len = entry.value.len();
        let value_padded_len = align_4(value_len);

        let next_entry_offset = entry_offset
            .checked_add(record_len)
            .and_then(|v| v.checked_add(4))
            .ok_or(Ext4Error::NoSpace)?;

        if value_padded_len > value_cursor {
            return Err(Ext4Error::NoSpace);
        }
        value_cursor = value_cursor.checked_sub(value_padded_len).unwrap();

        if next_entry_offset > value_cursor {
            return Err(Ext4Error::NoSpace);
        }

        storage[entry_offset] = u8::try_from(entry.name.len()).unwrap();
        storage[entry_offset.checked_add(1).unwrap()] = entry.name_index;

        let value_offs = if value_len == 0 {
            0
        } else {
            u16::try_from(
                value_cursor
                    .checked_sub(value_base)
                    .ok_or(Ext4Error::NoSpace)?,
            )
            .map_err(|_| Ext4Error::NoSpace)?
        };
        write_u16le(storage, entry_offset.checked_add(2).unwrap(), value_offs);
        write_u32le(storage, entry_offset.checked_add(4).unwrap(), 0);
        write_u32le(
            storage,
            entry_offset.checked_add(8).unwrap(),
            u32::try_from(value_len).map_err(|_| Ext4Error::NoSpace)?,
        );
        let e_hash = if compute_hashes {
            let h = calc_xattr_entry_hash(&entry.name, &entry.value);
            if h == 0 {
                saw_zero_hash = true;
            } else if !saw_zero_hash {
                block_hash = block_hash.rotate_left(BLOCK_HASH_SHIFT) ^ h;
            }
            h
        } else {
            0
        };
        write_u32le(storage, entry_offset.checked_add(12).unwrap(), e_hash);
        let name_offset = entry_offset
            .checked_add(EXT4_XATTR_ENTRY_BASE_SIZE)
            .unwrap();
        storage
            [name_offset..name_offset.checked_add(entry.name.len()).unwrap()]
            .copy_from_slice(&entry.name);

        if value_len != 0 {
            storage[value_cursor..value_cursor.checked_add(value_len).unwrap()]
                .copy_from_slice(&entry.value);
        }

        entry_offset = entry_offset.checked_add(record_len).unwrap();
    }

    Ok(if compute_hashes && !saw_zero_hash {
        block_hash
    } else {
        0
    })
}

fn serialize_xattrs_to_ibody(
    storage_len: usize,
    entries: &[XattrEntry],
) -> Result<Vec<u8>, Ext4Error> {
    let mut storage = vec![0; storage_len];
    if entries.is_empty() {
        return Ok(storage);
    }

    if storage_len < EXT4_XATTR_IBODY_HEADER_SIZE + 4 {
        return Err(Ext4Error::NoSpace);
    }

    write_u32le(&mut storage, 0, EXT4_XATTR_MAGIC);
    let _ = serialize_xattrs_into(
        &mut storage,
        EXT4_XATTR_IBODY_HEADER_SIZE,
        EXT4_XATTR_IBODY_HEADER_SIZE,
        entries,
        false,
    )?;

    Ok(storage)
}

fn serialize_xattrs_to_block(
    block_size: usize,
    entries: &[XattrEntry],
) -> Result<Vec<u8>, Ext4Error> {
    if block_size < EXT4_XATTR_BLOCK_HEADER_SIZE + 4 {
        return Err(Ext4Error::NoSpace);
    }

    let mut storage = vec![0; block_size];
    write_u32le(&mut storage, 0, EXT4_XATTR_MAGIC);
    // h_refcount = 1, h_blocks = 1, h_hash filled below, h_checksum set by caller.
    write_u32le(&mut storage, 4, 1);
    write_u32le(&mut storage, 8, 1);
    let block_hash = serialize_xattrs_into(
        &mut storage,
        EXT4_XATTR_BLOCK_HEADER_SIZE,
        0,
        entries,
        true,
    )?;
    write_u32le(&mut storage, 12, block_hash);

    Ok(storage)
}

impl Inode {
    #[maybe_async::maybe_async]
    async fn read_xattrs(
        &self,
        ext4: &Ext4,
    ) -> Result<Vec<XattrEntry>, Ext4Error> {
        if !ext4
            .0
            .superblock
            .compatible_features()
            .contains(CompatibleFeatures::EXT_ATTR)
        {
            return Err(Ext4Error::UnsupportedOperation(
                FilesystemFeature::Compatible(CompatibleFeatures::EXT_ATTR),
            ));
        }
        let mut entries = Vec::new();

        let ibody_start = xattr_body_start(self);
        if ibody_start < self.inode_data.len() {
            let ibody = &self.inode_data[ibody_start..];
            if ibody.len() >= EXT4_XATTR_IBODY_HEADER_SIZE {
                let magic = read_u32le(ibody, 0);
                if magic == 0 {
                    // No inode-body xattrs.
                } else if magic == EXT4_XATTR_MAGIC {
                    entries.extend(parse_xattr_entries(
                        self,
                        ibody,
                        EXT4_XATTR_IBODY_HEADER_SIZE,
                        EXT4_XATTR_IBODY_HEADER_SIZE,
                    )?);
                } else {
                    return Err(CorruptKind::Xattr(self.index).into());
                }
            }
        }

        let file_acl = self.file_acl();
        if file_acl != 0 {
            let block = ext4.read_block(file_acl).await?;
            if block.len() < EXT4_XATTR_BLOCK_HEADER_SIZE
                || read_u32le(&block, 0) != EXT4_XATTR_MAGIC
            {
                return Err(CorruptKind::Xattr(self.index).into());
            }
            entries.extend(parse_xattr_entries(
                self,
                &block,
                EXT4_XATTR_BLOCK_HEADER_SIZE,
                0,
            )?);
        }

        entries.sort_by(|a, b| {
            (a.name_index, a.name.as_slice())
                .cmp(&(b.name_index, b.name.as_slice()))
        });

        for window in entries.windows(2) {
            if window[0].name_index == window[1].name_index
                && window[0].name == window[1].name
            {
                return Err(CorruptKind::Xattr(self.index).into());
            }
        }

        Ok(entries)
    }

    /// List the inode's extended attribute names.
    #[maybe_async::maybe_async]
    pub async fn list_xattrs(
        &self,
        ext4: &Ext4,
    ) -> Result<Vec<Vec<u8>>, Ext4Error> {
        if !ext4
            .0
            .superblock
            .compatible_features()
            .contains(CompatibleFeatures::EXT_ATTR)
        {
            return Err(Ext4Error::UnsupportedOperation(
                FilesystemFeature::Compatible(CompatibleFeatures::EXT_ATTR),
            ));
        }
        let entries = self.read_xattrs(ext4).await?;
        entries
            .into_iter()
            .map(|entry| entry.full_name(self.clone()))
            .collect()
    }

    /// Get an extended attribute value from the inode.
    #[maybe_async::maybe_async]
    pub async fn get_xattr<N>(
        &self,
        ext4: &Ext4,
        name: N,
    ) -> Result<Option<Vec<u8>>, Ext4Error>
    where
        N: AsRef<[u8]>,
    {
        if !ext4
            .0
            .superblock
            .compatible_features()
            .contains(CompatibleFeatures::EXT_ATTR)
        {
            return Err(Ext4Error::UnsupportedOperation(
                FilesystemFeature::Compatible(CompatibleFeatures::EXT_ATTR),
            ));
        }
        let (name_index, name) = parse_xattr_name(name.as_ref())?;
        let entries = self.read_xattrs(ext4).await?;
        Ok(entries
            .into_iter()
            .find(|entry| {
                entry.name_index == name_index && entry.name.as_slice() == name
            })
            .map(|entry| entry.value))
    }

    /// Releases a reference to an external xattr block, freeing it only when
    /// `h_refcount` drops from 1 to 0.
    #[maybe_async::maybe_async]
    pub(crate) async fn release_xattr_block(
        &self,
        ext4: &Ext4,
        block_index: u64,
    ) -> Result<(), Ext4Error> {
        let mut block = ext4.read_block(block_index).await?;
        if block.len() < EXT4_XATTR_BLOCK_HEADER_SIZE
            || read_u32le(&block, 0) != EXT4_XATTR_MAGIC
        {
            return Err(CorruptKind::Xattr(self.index).into());
        }
        let refcount = read_u32le(&block, 4);
        if refcount > 1 {
            write_u32le(&mut block, 4, refcount.checked_sub(1).unwrap());
            if ext4.has_metadata_checksums() {
                let csum = calc_xattr_block_checksum(
                    &block,
                    block_index,
                    ext4.0.superblock.checksum_seed(),
                );
                write_u32le(&mut block, 0x10, csum);
            }
            ext4.write_to_block(block_index, 0, &block).await
        } else if refcount == 1 {
            ext4.free_block(block_index).await
        } else {
            Err(CorruptKind::Xattr(self.index).into())
        }
    }

    #[maybe_async::maybe_async]
    async fn write_xattr_entries(
        &mut self,
        ext4: &Ext4,
        entries: &[XattrEntry],
    ) -> Result<(), Ext4Error> {
        let ibody_start = xattr_body_start(self);
        let ibody_len = self.inode_data.len().saturating_sub(ibody_start);
        let old_ibody =
            self.inode_data.get(ibody_start..).unwrap_or(&[]).to_vec();
        let old_file_acl = self.file_acl();
        let old_fs_blocks = self.fs_blocks(ext4)?;

        match serialize_xattrs_to_ibody(ibody_len, entries) {
            Ok(serialized) => {
                if ibody_start < self.inode_data.len() {
                    self.inode_data[ibody_start..].copy_from_slice(&serialized);
                }
                if old_file_acl != 0 {
                    let new_fs_blocks = old_fs_blocks
                        .checked_sub(1)
                        .ok_or(CorruptKind::InodeBlockCount(self.index))?;
                    self.set_file_acl(0);
                    self.set_fs_blocks(new_fs_blocks, ext4)?;
                }
                if let Err(err) = self.write(ext4).await {
                    if ibody_start < self.inode_data.len() {
                        self.inode_data[ibody_start..]
                            .copy_from_slice(&old_ibody);
                    }
                    self.set_file_acl(old_file_acl);
                    let _ = self.set_fs_blocks(old_fs_blocks, ext4);
                    return Err(err);
                }
                if old_file_acl != 0 {
                    self.release_xattr_block(ext4, old_file_acl).await?;
                }
                Ok(())
            }
            Err(Ext4Error::NoSpace) => {
                // Serialize before allocating so oversized xattr sets fail
                // without leaking a block or mutating the inode.
                let block_size = ext4.0.superblock.block_size().to_usize();
                let mut block_bytes =
                    serialize_xattrs_to_block(block_size, entries)?;
                let new_block = ext4.alloc_block(self.index).await?;
                if ext4.has_metadata_checksums() {
                    let csum = calc_xattr_block_checksum(
                        &block_bytes,
                        new_block,
                        ext4.0.superblock.checksum_seed(),
                    );
                    write_u32le(&mut block_bytes, 0x10, csum);
                }
                if let Err(err) =
                    ext4.write_to_block(new_block, 0, &block_bytes).await
                {
                    let _ = ext4.free_block(new_block).await;
                    return Err(err);
                }
                if old_file_acl == 0 {
                    let new_fs_blocks = match old_fs_blocks.checked_add(1) {
                        Some(v) => v,
                        None => {
                            let _ = ext4.free_block(new_block).await;
                            return Err(CorruptKind::InodeBlockCount(
                                self.index,
                            )
                            .into());
                        }
                    };
                    if let Err(err) = self.set_fs_blocks(new_fs_blocks, ext4) {
                        let _ = ext4.free_block(new_block).await;
                        return Err(err);
                    }
                }
                if ibody_start < self.inode_data.len() {
                    self.inode_data[ibody_start..].fill(0);
                }
                self.set_file_acl(new_block);
                if let Err(err) = self.write(ext4).await {
                    if ibody_start < self.inode_data.len() {
                        self.inode_data[ibody_start..]
                            .copy_from_slice(&old_ibody);
                    }
                    self.set_file_acl(old_file_acl);
                    let _ = self.set_fs_blocks(old_fs_blocks, ext4);
                    let _ = ext4.free_block(new_block).await;
                    return Err(err);
                }
                if old_file_acl != 0 {
                    self.release_xattr_block(ext4, old_file_acl).await?;
                }
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    /// Set an extended attribute on the inode.
    ///
    /// The attribute is replaced if it already exists. Attributes that fit
    /// inline are stored in the inode body; otherwise an external xattr block
    /// is allocated (and released when attributes fit inline again or the
    /// inode is deleted).
    #[maybe_async::maybe_async]
    pub async fn set_xattr<N, V>(
        &mut self,
        ext4: &Ext4,
        name: N,
        value: V,
    ) -> Result<(), Ext4Error>
    where
        N: AsRef<[u8]>,
        V: AsRef<[u8]>,
    {
        if !ext4
            .0
            .superblock
            .compatible_features()
            .contains(CompatibleFeatures::EXT_ATTR)
        {
            return Err(Ext4Error::UnsupportedOperation(
                FilesystemFeature::Compatible(CompatibleFeatures::EXT_ATTR),
            ));
        }
        let (name_index, name) = parse_xattr_name(name.as_ref())?;
        let value = value.as_ref().to_vec();
        let mut entries = self.read_xattrs(ext4).await?;

        if let Some(entry) = entries.iter_mut().find(|entry| {
            entry.name_index == name_index && entry.name.as_slice() == name
        }) {
            entry.value = value;
        } else {
            entries.push(XattrEntry {
                name_index,
                name,
                value,
            });
        }

        entries.sort_by(|a, b| {
            (a.name_index, a.name.as_slice())
                .cmp(&(b.name_index, b.name.as_slice()))
        });

        self.write_xattr_entries(ext4, &entries).await
    }

    /// Remove an extended attribute from the inode.
    #[maybe_async::maybe_async]
    pub async fn remove_xattr<N>(
        &mut self,
        ext4: &Ext4,
        name: N,
    ) -> Result<(), Ext4Error>
    where
        N: AsRef<[u8]>,
    {
        if !ext4
            .0
            .superblock
            .compatible_features()
            .contains(CompatibleFeatures::EXT_ATTR)
        {
            return Err(Ext4Error::UnsupportedOperation(
                FilesystemFeature::Compatible(CompatibleFeatures::EXT_ATTR),
            ));
        }
        let (name_index, name) = parse_xattr_name(name.as_ref())?;
        let mut entries = self.read_xattrs(ext4).await?;
        let original_len = entries.len();
        entries.retain(|entry| {
            !(entry.name_index == name_index && entry.name.as_slice() == name)
        });

        if entries.len() == original_len {
            return Err(Ext4Error::NotFound);
        }

        self.write_xattr_entries(ext4, &entries).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_xattr_name() {
        assert_eq!(
            parse_xattr_name(b"user.demo").unwrap(),
            (super::EXT4_XATTR_USER, b"demo".to_vec())
        );
        assert_eq!(
            parse_xattr_name(b"system.posix_acl_access").unwrap(),
            (super::EXT4_XATTR_POSIX_ACL_ACCESS, Vec::new())
        );
        assert!(matches!(
            parse_xattr_name(b"user."),
            Err(Ext4Error::InvalidXattrName)
        ));
        assert!(matches!(
            parse_xattr_name(b"invalid"),
            Err(Ext4Error::InvalidXattrName)
        ));
    }

    #[test]
    fn test_serialize_xattrs_to_block_and_tiny_ibody() {
        let acl = vec![
            0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff,
            0xff, 0x04, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff, 0x20, 0x00,
            0x04, 0x00, 0xff, 0xff, 0xff, 0xff,
        ];
        let entries = vec![XattrEntry {
            name_index: EXT4_XATTR_POSIX_ACL_ACCESS,
            name: Vec::new(),
            value: acl.clone(),
        }];
        assert!(matches!(
            serialize_xattrs_to_ibody(0, &entries),
            Err(Ext4Error::NoSpace)
        ));
        let mut block = serialize_xattrs_to_block(1024, &entries).unwrap();
        assert_eq!(read_u32le(&block, 0), EXT4_XATTR_MAGIC);
        assert_eq!(read_u32le(&block, 4), 1);
        assert_eq!(read_u32le(&block, 8), 1);
        let expected_hash = calc_xattr_entry_hash(b"", &acl);
        assert_eq!(expected_hash, 0xffda_fffb);
        assert_eq!(
            read_u32le(&block, 12),
            calc_xattr_block_hash(&[expected_hash])
        );
        assert_eq!(
            read_u32le(&block, EXT4_XATTR_BLOCK_HEADER_SIZE + 12),
            expected_hash
        );
        let csum = calc_xattr_block_checksum(&block, 42, 0x1234_5678);
        write_u32le(&mut block, 0x10, csum);
        assert_eq!(read_u32le(&block, 0x10), csum);

        let too_big = vec![XattrEntry {
            name_index: EXT4_XATTR_USER,
            name: b"big".to_vec(),
            value: vec![0xab; 1024],
        }];
        assert!(matches!(
            serialize_xattrs_to_block(1024, &too_big),
            Err(Ext4Error::NoSpace)
        ));
    }

    #[cfg(feature = "std")]
    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_external_xattr_block_acl_round_trip_and_free() {
        use crate::FileType;
        use crate::inode::{InodeCreationOptions, InodeFlags, InodeMode};
        use crate::test_util::load_test_disk1_rw;

        let fs = load_test_disk1_rw().await;
        let free_before = fs.0.superblock.free_blocks_count();
        let mut inode = fs
            .create_inode(InodeCreationOptions {
                file_type: FileType::Regular,
                mode: InodeMode::S_IFREG
                    | InodeMode::S_IRUSR
                    | InodeMode::S_IWUSR,
                uid: 0,
                gid: 0,
                time: Default::default(),
                flags: InodeFlags::empty(),
            })
            .await
            .unwrap();

        let acl = vec![0x02u8; 28];
        let big = vec![0x5au8; 256];
        inode
            .set_xattr(&fs, "system.posix_acl_access", &acl)
            .await
            .unwrap();
        // Force spill to an external xattr block even on 256-byte inodes.
        inode.set_xattr(&fs, "user.big", &big).await.unwrap();
        let xattr_block = inode.file_acl();
        assert_ne!(xattr_block, 0);
        assert_eq!(inode.fs_blocks(&fs).unwrap(), 1);
        assert_eq!(fs.0.superblock.free_blocks_count(), free_before - 1);

        let disk_inode = Inode::read(&fs, inode.index).await.unwrap();
        assert_eq!(disk_inode.file_acl(), xattr_block);
        assert_eq!(
            disk_inode
                .get_xattr(&fs, "system.posix_acl_access")
                .await
                .unwrap(),
            Some(acl.clone())
        );
        assert_eq!(
            disk_inode.get_xattr(&fs, "user.big").await.unwrap(),
            Some(big)
        );
        let raw_block = fs.read_block(xattr_block).await.unwrap();
        assert_eq!(read_u32le(&raw_block, 0), EXT4_XATTR_MAGIC);
        assert_eq!(read_u32le(&raw_block, 4), 1);
        assert_eq!(read_u32le(&raw_block, 8), 1);
        assert_ne!(read_u32le(&raw_block, 12), 0);
        assert_ne!(read_u32le(&raw_block, EXT4_XATTR_BLOCK_HEADER_SIZE + 12), 0);
        if fs.has_metadata_checksums() {
            let expected = calc_xattr_block_checksum(
                &raw_block,
                xattr_block,
                fs.0.superblock.checksum_seed(),
            );
            assert_eq!(read_u32le(&raw_block, 0x10), expected);
        }

        // Removing one attr while another still exceeds ibody must succeed.
        let mut updated = disk_inode;
        updated.set_xattr(&fs, "user.keep", b"1").await.unwrap();
        updated.remove_xattr(&fs, "user.keep").await.unwrap();
        assert_ne!(updated.file_acl(), 0);
        assert_eq!(
            updated
                .get_xattr(&fs, "system.posix_acl_access")
                .await
                .unwrap(),
            Some(acl)
        );

        // Deleting the inode must release the external xattr block.
        fs.delete_file(updated).await.unwrap();
        assert_eq!(fs.0.superblock.free_blocks_count(), free_before);
    }
}
