// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.
//! Module for reading and writing file data within an [`Ext4`] filesystem.
//!
//! This module provides the [`File`] struct, which represents an open file and
//! is similar in concept to [`std::fs::File`]. It also provides lower-level functions
//! for reading and writing bytes at specific offsets within a file, which are used
//! by the methods of [`File`] but can also be used directly if needed.

use crate::Ext4;
use crate::block_index::FileBlockIndex;
use crate::error::{CorruptKind, Ext4Error};
use crate::file_blocks::FileBlocks;
use crate::inode::Inode;
use crate::path::Path;
use crate::resolve::FollowSymlinks;
use crate::util::{u64_from_usize, usize_from_u32};
use core::fmt::{self, Debug, Formatter};

/// An open file within an [`Ext4`] filesystem.
pub struct File {
    fs: Ext4,
    inode: Inode,
    file_blocks: FileBlocks,

    /// Current byte offset within the file.
    position: u64,
}

impl File {
    /// Open the file at `path`.
    #[maybe_async::maybe_async]
    pub(crate) async fn open(
        fs: &Ext4,
        path: Path<'_>,
    ) -> Result<Self, Ext4Error> {
        let inode = fs.path_to_inode(path, FollowSymlinks::All).await?;
        if !inode.file_type().is_regular_file() {
            return Err(Ext4Error::IsASpecialFile);
        }

        Self::open_inode(fs, inode)
    }

    /// Open `inode`. Note that unlike `File::open`, this allows any
    /// type of `inode` to be opened, including directories and
    /// symlinks. This is used by `Ext4::read_inode_file`.
    pub fn open_inode(fs: &Ext4, inode: Inode) -> Result<Self, Ext4Error> {
        Ok(Self {
            fs: fs.clone(),
            position: 0,
            file_blocks: FileBlocks::from_inode(&inode, fs.clone())?,
            inode,
        })
    }

    /// Access the internal [`Inode`] for this file. This allows for reading metadata etc.
    #[must_use]
    pub fn inode(&self) -> &Inode {
        &self.inode
    }

    /// Mutable access to the internal [`Inode`] for this file. This allows for modifying metadata etc.
    /// Note that changes to the inode will not be persisted until [`Inode::write`] is called.
    pub fn inode_mut(&mut self) -> &mut Inode {
        &mut self.inode
    }

    /// Read bytes from the file into `buf`, returning how many bytes
    /// were read. The number may be smaller than the length of the
    /// input buffer.
    ///
    /// This advances the position of the file by the number of bytes
    /// read, so calling `read_bytes` repeatedly can be used to read the
    /// entire file.
    ///
    /// Returns `Ok(0)` if the end of the file has been reached.
    #[maybe_async::maybe_async]
    pub async fn read_bytes(
        &mut self,
        buf: &mut [u8],
    ) -> Result<usize, Ext4Error> {
        let bytes_read = read_at_inner(
            &self.fs,
            &self.inode,
            &self.file_blocks,
            buf,
            self.position,
        )
        .await?;
        self.position = add_to_file_offset(self.position, bytes_read)?;
        Ok(bytes_read)
    }

    /// Read bytes from the file at position `pos` into `buf`, returning how many bytes were read. The number may be smaller than the length of the input buffer.
    /// This does not change the position of the file.
    #[maybe_async::maybe_async]
    pub async fn read_bytes_at(
        &mut self,
        buf: &mut [u8],
        pos: u64,
    ) -> Result<usize, Ext4Error> {
        read_at_inner(&self.fs, &self.inode, &self.file_blocks, buf, pos).await
    }

    /// Write bytes from `buf` into the file, returning how many bytes
    /// were written. The number may be smaller than the length of the
    /// input buffer.
    #[maybe_async::maybe_async]
    pub async fn write_bytes(
        &mut self,
        buf: &[u8],
    ) -> Result<usize, Ext4Error> {
        let written = self
            .file_blocks
            .write_at(&mut self.inode, buf, self.position)
            .await?;
        self.position = add_to_file_offset(self.position, written)?;
        Ok(written)
    }

    /// Write bytes from `buf` into the file at position `pos`, returning how many bytes
    /// were written. The number may be smaller than the length of the
    /// input buffer.
    #[maybe_async::maybe_async]
    pub async fn write_bytes_at(
        &mut self,
        buf: &[u8],
        pos: u64,
    ) -> Result<usize, Ext4Error> {
        self.file_blocks.write_at(&mut self.inode, buf, pos).await
    }

    /// Truncate the file to `new_size` bytes.
    #[maybe_async::maybe_async]
    pub async fn truncate(&mut self, new_size: u64) -> Result<(), Ext4Error> {
        self.file_blocks.truncate(&mut self.inode, new_size).await
    }

    /// Claim `num_blocks` filesystem blocks for this file as uninitialized extents.
    ///
    /// Claimed blocks read back as zeroes until they are written. The file size is
    /// unchanged.
    ///
    /// This operation is only supported for files that use extents.
    #[maybe_async::maybe_async]
    pub async fn claim_uninitialized_blocks(
        &mut self,
        start_block: u32,
        num_blocks: u32,
    ) -> Result<(), Ext4Error> {
        self.file_blocks
            .claim_uninitialized_blocks(
                &mut self.inode,
                start_block,
                num_blocks,
            )
            .await
    }

    /// Free any still-uninitialized blocks in `[start_block, start_block + num_blocks)`.
    ///
    /// Initialized blocks are left intact. The file size is unchanged.
    ///
    /// This operation is only supported for files that use extents.
    #[maybe_async::maybe_async]
    pub async fn free_uninitialized_blocks(
        &mut self,
        start_block: u32,
        num_blocks: u32,
    ) -> Result<(), Ext4Error> {
        self.file_blocks
            .free_uninitialized_blocks(&mut self.inode, start_block, num_blocks)
            .await
    }

    /// Current position within the file.
    #[must_use]
    pub fn position(&self) -> u64 {
        self.position
    }

    /// Seek from the start of the file to `position`.
    ///
    /// Seeking past the end of the file is allowed.
    #[maybe_async::maybe_async]
    pub async fn seek_to(&mut self, position: u64) -> Result<(), Ext4Error> {
        self.position = position;

        Ok(())
    }

    /// Consume the `File`, returning the underlying `Inode`.
    #[must_use]
    pub fn into_inode(self) -> Inode {
        self.inode
    }
}

impl Debug for File {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("File")
            // Just show the index from `self.inode`, the full `Inode`
            // output is verbose.
            .field("inode", &self.inode.index)
            .field("position", &self.position)
            // Don't show all fields, as that would make the output less
            // readable.
            .finish_non_exhaustive()
    }
}

fn add_to_file_offset(offset: u64, delta: usize) -> Result<u64, Ext4Error> {
    offset
        .checked_add(u64_from_usize(delta))
        .ok_or(Ext4Error::FileTooLarge)
}

fn file_block_from_offset(
    offset: u64,
    block_size: u64,
) -> Result<FileBlockIndex, Ext4Error> {
    let block = offset
        .checked_div(block_size)
        .ok_or(CorruptKind::InvalidBlockSize)?;
    FileBlockIndex::try_from(block).map_err(|_| Ext4Error::FileTooLarge)
}

fn offset_in_block_u32(offset: u64, block_size: u64) -> Result<u32, Ext4Error> {
    let offset_in_block = offset
        .checked_rem(block_size)
        .ok_or(CorruptKind::InvalidBlockSize)?;
    u32::try_from(offset_in_block)
        .map_err(|_| CorruptKind::InvalidBlockSize.into())
}

/// Maximum number of contiguous physical blocks coalesced into a single
/// `Ext4Read::read` call (`16` blocks = `64 KiB` at `4 KiB`/block).
const MAX_COALESCED_READ_BLOCKS: u32 = 16;

/// Read from `inode` into `buf` starting at `offset`, returning how many bytes were read.
/// The number may be smaller than the length of the input buffer if the read is only partially successful (e.g., due to reaching EOF).
#[maybe_async::maybe_async]
pub(crate) async fn read_at_inner(
    ext4: &Ext4,
    inode: &Inode,
    file_blocks: &FileBlocks,
    mut buf: &mut [u8],
    offset: u64,
) -> Result<usize, Ext4Error> {
    if buf.is_empty() {
        return Ok(0);
    }

    if offset >= inode.size_in_bytes() {
        return Ok(0);
    }

    let bytes_remaining = inode
        .size_in_bytes()
        .checked_sub(offset)
        .ok_or(Ext4Error::FileTooLarge)?;

    if let Ok(bytes_remaining) = usize::try_from(bytes_remaining) {
        if buf.len() > bytes_remaining {
            buf = &mut buf[..bytes_remaining];
        }
    }

    let block_size = ext4.0.superblock.block_size();
    let block_size_u64 = block_size.to_u64();
    let block_size_u32 = block_size.to_u32();
    let block_size_usize = block_size.to_usize();
    let offset_within_block = offset_in_block_u32(offset, block_size_u64)?;
    let bytes_in_first = usize_from_u32(
        block_size_u32
            .checked_sub(offset_within_block)
            .ok_or(CorruptKind::InvalidBlockSize)?,
    );
    let start_file_block = file_block_from_offset(offset, block_size_u64)?;

    let max_blocks = if buf.len() <= bytes_in_first {
        1u32
    } else {
        let extra = (buf.len() - bytes_in_first).div_ceil(block_size_usize);
        1usize
            .saturating_add(extra)
            .min(usize_from_u32(MAX_COALESCED_READ_BLOCKS)) as u32
    };

    let (start_phys, mapped_first, run_blocks) = match file_blocks {
        FileBlocks::ExtentTree(extent_tree) => {
            let Some(extent) =
                extent_tree.find_extent(start_file_block).await?
            else {
                let fill_len = buf.len().min(bytes_in_first);
                buf[..fill_len].fill(0);
                return Ok(fill_len);
            };
            let rel = start_file_block
                .checked_sub(extent.block_within_file)
                .ok_or(CorruptKind::ExtentBlock(inode.index))?;
            let avail_in_extent = u32::from(extent.num_blocks)
                .checked_sub(rel)
                .ok_or(CorruptKind::ExtentBlock(inode.index))?;
            if avail_in_extent == 0 {
                return Err(CorruptKind::ExtentBlock(inode.index).into());
            }
            let limit = max_blocks.min(avail_in_extent);
            if !extent.is_initialized {
                let span = bytes_in_first.saturating_add(
                    usize_from_u32(limit - 1).saturating_mul(block_size_usize),
                );
                let fill_len = buf.len().min(span);
                buf[..fill_len].fill(0);
                return Ok(fill_len);
            }
            let start_phys = extent
                .start_block
                .checked_add(u64::from(rel))
                .ok_or(CorruptKind::ExtentBlock(inode.index))?;
            let mapped_first = ext4.0.journal.map_block_index(start_phys);
            let mut run = 1u32;
            while run < limit {
                let Some(next_phys) = start_phys.checked_add(u64::from(run))
                else {
                    break;
                };
                let Some(expected_mapped) =
                    mapped_first.checked_add(u64::from(run))
                else {
                    break;
                };
                if ext4.0.journal.map_block_index(next_phys) != expected_mapped
                {
                    break;
                }
                run += 1;
            }
            (start_phys, mapped_first, run)
        }
        FileBlocks::BlockMap(block_map) => {
            let start_phys = block_map.get_block(start_file_block).await?;
            if start_phys == 0 {
                let fill_len = buf.len().min(bytes_in_first);
                buf[..fill_len].fill(0);
                return Ok(fill_len);
            }
            let mapped_first = ext4.0.journal.map_block_index(start_phys);
            let mut run = 1u32;
            while run < max_blocks {
                let Some(next_fblk) = start_file_block.checked_add(run) else {
                    break;
                };
                let Some(expected_phys) =
                    start_phys.checked_add(u64::from(run))
                else {
                    break;
                };
                let Some(expected_mapped) =
                    mapped_first.checked_add(u64::from(run))
                else {
                    break;
                };
                if block_map.get_block(next_fblk).await? != expected_phys {
                    break;
                }
                if ext4.0.journal.map_block_index(expected_phys)
                    != expected_mapped
                {
                    break;
                }
                run += 1;
            }
            (start_phys, mapped_first, run)
        }
    };

    let span_bytes = if run_blocks == 1 {
        bytes_in_first
    } else {
        bytes_in_first.saturating_add(
            usize_from_u32(run_blocks - 1).saturating_mul(block_size_usize),
        )
    };
    let read_len = buf.len().min(span_bytes);
    let dst = &mut buf[..read_len];

    if run_blocks == 1 {
        ext4.read_from_block(start_phys, offset_within_block, dst)
            .await?;
    } else {
        let err = || {
            Ext4Error::from(CorruptKind::BlockRead {
                block_index: mapped_first,
                original_block_index: start_phys,
                offset_within_block,
                read_len: dst.len(),
            })
        };
        if mapped_first == 0 && offset_within_block < 1024 {
            return Err(err());
        }
        let mapped_end = mapped_first
            .checked_add(u64::from(run_blocks))
            .ok_or_else(err)?;
        if mapped_end > ext4.0.superblock.blocks_count() {
            return Err(err());
        }
        if offset_within_block >= block_size_u32 {
            return Err(err());
        }
        let byte_offset = mapped_first
            .checked_mul(block_size_u64)
            .ok_or(CorruptKind::InvalidBlockSize)?
            .checked_add(u64::from(offset_within_block))
            .ok_or(CorruptKind::InvalidBlockSize)?;
        ext4.0
            .reader
            .read(byte_offset, dst)
            .await
            .map_err(Ext4Error::Io)?;
    }

    Ok(read_len)
}

/// Read from `inode` into `buf` starting at `offset`, returning how many bytes were read.
/// The number may be smaller than the length of the input buffer if the read is only partially successful (e.g., due to reaching EOF).
#[maybe_async::maybe_async]
pub async fn read_at(
    ext4: &Ext4,
    inode: &Inode,
    buf: &mut [u8],
    offset: u64,
) -> Result<usize, Ext4Error> {
    let file_blocks = FileBlocks::from_inode(inode, ext4.clone())?;
    read_at_inner(ext4, inode, &file_blocks, buf, offset).await
}

/// Write `buf` into `inode` starting at `offset`, returning how many bytes were written.
/// The number may be smaller than the length of the input buffer if the write is only partially successful (e.g., due to lack of space).
#[maybe_async::maybe_async]
pub async fn write_at(
    ext4: &Ext4,
    inode: &mut Inode,
    buf: &[u8],
    offset: u64,
) -> Result<usize, Ext4Error> {
    let mut file_blocks = FileBlocks::from_inode(inode, ext4.clone())?;
    file_blocks.write_at(inode, buf, offset).await
}

/// Claim `num_blocks` filesystem blocks for `inode` as uninitialized extents.
///
/// Claimed blocks read back as zeroes until they are written. The inode size is
/// unchanged.
///
/// This operation is only supported for files that use extents.
#[maybe_async::maybe_async]
pub async fn claim_uninitialized_blocks(
    ext4: &Ext4,
    inode: &mut Inode,
    start_block: u32,
    num_blocks: u32,
) -> Result<(), Ext4Error> {
    let mut file_blocks = FileBlocks::from_inode(inode, ext4.clone())?;
    file_blocks
        .claim_uninitialized_blocks(inode, start_block, num_blocks)
        .await
}

/// Free any still-uninitialized blocks in `[start_block, start_block + num_blocks)`.
///
/// Initialized blocks are left intact. The inode size is unchanged.
///
/// This operation is only supported for files that use extents.
#[maybe_async::maybe_async]
pub async fn free_uninitialized_blocks(
    ext4: &Ext4,
    inode: &mut Inode,
    start_block: u32,
    num_blocks: u32,
) -> Result<(), Ext4Error> {
    let mut file_blocks = FileBlocks::from_inode(inode, ext4.clone())?;
    file_blocks
        .free_uninitialized_blocks(inode, start_block, num_blocks)
        .await
}

/// Truncate `inode` to `new_size` bytes, freeing blocks as necessary.
/// If `new_size` is larger than the current size, this just updates the size in the inode without allocating blocks
/// and the new blocks will be allocated on demand when writing to them.
#[maybe_async::maybe_async]
pub async fn truncate(
    ext4: &Ext4,
    inode: &mut Inode,
    new_size: u64,
) -> Result<(), Ext4Error> {
    let mut file_blocks = FileBlocks::from_inode(inode, ext4.clone())?;
    file_blocks.truncate(inode, new_size).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::load_test_disk1_rw;
    use crate::{FileType, InodeCreationOptions, InodeFlags, InodeMode};
    use alloc::vec;

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_read_at_coalesces_contiguous_blocks_and_handles_holes() {
        let fs = load_test_disk1_rw().await;
        let ext4 = fs.0.clone();
        let bs = ext4.0.superblock.block_size().to_usize();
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

        let mut head = vec![0u8; 8 * bs];
        for b in 0..8 {
            head[b * bs..(b + 1) * bs].fill((0x10 + b) as u8);
        }
        let mut tail = vec![0u8; 4 * bs];
        for b in 0..4 {
            tail[b * bs..(b + 1) * bs].fill((0x80 + b) as u8);
        }
        let mut off = 0u64;
        while (off as usize) < head.len() {
            let n = write_at(&ext4, &mut inode, &head[off as usize..], off)
                .await
                .unwrap();
            off += n as u64;
        }
        let mut tail_off = (10 * bs) as u64;
        let mut tail_pos = 0usize;
        while tail_pos < tail.len() {
            let n = write_at(&ext4, &mut inode, &tail[tail_pos..], tail_off)
                .await
                .unwrap();
            tail_off += n as u64;
            tail_pos += n;
        }

        // First read_at coalesces multiple contiguous blocks into one call.
        let mut full = vec![0xEEu8; 14 * bs];
        let first_n = read_at(&ext4, &inode, &mut full, 0).await.unwrap();
        assert!(
            first_n >= 2 * bs,
            "expected multi-block coalesced read, got {first_n} (bs={bs})"
        );
        let mut pos = first_n;
        while pos < full.len() {
            let n = read_at(&ext4, &inode, &mut full[pos..], pos as u64)
                .await
                .unwrap();
            assert!(n > 0);
            pos += n;
        }
        assert_eq!(&full[..8 * bs], &head[..]);
        assert!(full[8 * bs..10 * bs].iter().all(|&b| b == 0));
        assert_eq!(&full[10 * bs..14 * bs], &tail[..]);

        // Unaligned cross-block read matches exact bytes.
        let half = bs / 2;
        let mut unaligned = vec![0u8; 3 * bs];
        let mut u_pos = 0usize;
        while u_pos < unaligned.len() {
            let n = read_at(
                &ext4,
                &inode,
                &mut unaligned[u_pos..],
                (half + u_pos) as u64,
            )
            .await
            .unwrap();
            assert!(n > 0);
            u_pos += n;
        }
        assert_eq!(&unaligned[..], &full[half..half + 3 * bs]);
    }
}
