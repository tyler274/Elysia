// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use crate::Ext4;
use crate::block_index::FsBlockIndex;
use crate::checksum::Checksum;
use crate::dir_block::DirBlock;
use crate::dir_entry::DirEntry;
use crate::error::{CorruptKind, Ext4Error};
use crate::inode::{Inode, InodeFlags, InodeIndex};
#[cfg(not(feature = "sync"))]
use crate::iters::AsyncIterator;
use crate::iters::file_blocks::FileBlocks;
use crate::path::PathBuf;
use crate::sync::PtrPrimitive;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::{self, Debug, Formatter};

/// Iterator over each [`DirEntry`] in a directory inode.
pub struct ReadDir {
    fs: Ext4,

    /// Path of the directory. This is stored in an `Rc` so that it can
    /// be shared with each `DirEntry` without cloning the path data.
    ///
    /// Note that this path may be empty, e.g. if `read_dir` was called
    /// with an inode rather than a path.
    path: PtrPrimitive<PathBuf>,

    /// Iterator over the blocks of the directory.
    file_blocks: FileBlocks,

    /// Current absolute block index, or `None` if the next block needs
    /// to be fetched.
    block_index: Option<FsBlockIndex>,

    /// Current logical block index within the directory file.
    logical_block_index: u64,

    /// Logical byte offset of the first entry to yield.
    start_byte_offset: u64,

    /// Stable logical byte offset immediately after the most recently yielded entry.
    next_byte_offset: u64,

    /// Whether this is the first block in the file.
    is_first_block: bool,

    /// The current block's data.
    block: Vec<u8>,

    /// The current byte offset within the block data.
    offset_within_block: usize,

    /// Whether the iterator is done (calls to `Iterator::next` will
    /// return `None`).
    is_done: bool,

    /// Whether the directory has an htree for fast lookups. The
    /// iterator doesn't directly use the htree, but it affects which
    /// blocks have checksums.
    has_htree: bool,

    /// Initial checksum using values from the directory's inode. This
    /// serves as the seed for directory block checksums.
    checksum_base: Checksum,

    /// Inode of the directory. Just used for error reporting.
    inode: InodeIndex,
}

impl ReadDir {
    /// Create a new `ReadDir` iterator for the given directory `inode` at `path`.
    pub fn new(
        fs: Ext4,
        inode: &Inode,
        path: PathBuf,
    ) -> Result<Self, Ext4Error> {
        Self::new_at_offset(fs, inode, path, 0)
    }

    /// Create a new `ReadDir` iterator for the given directory `inode` at `path`,
    /// skipping entries whose logical byte offset is strictly less than
    /// `start_offset`.
    pub fn new_at_offset(
        fs: Ext4,
        inode: &Inode,
        path: PathBuf,
        start_offset: u64,
    ) -> Result<Self, Ext4Error> {
        let has_htree = inode.flags().contains(InodeFlags::DIRECTORY_HTREE);

        if inode.flags().contains(InodeFlags::DIRECTORY_ENCRYPTED) {
            return Err(Ext4Error::Encrypted);
        }

        Ok(Self {
            fs: fs.clone(),
            path: PtrPrimitive::new(path),
            file_blocks: FileBlocks::new(fs.clone(), inode)?,
            block_index: None,
            logical_block_index: 0,
            start_byte_offset: start_offset,
            next_byte_offset: start_offset,
            is_first_block: true,
            block: vec![0; fs.0.superblock.block_size().to_usize()],
            offset_within_block: 0,
            is_done: false,
            has_htree,
            checksum_base: inode.checksum_base().clone(),
            inode: inode.index,
        })
    }

    /// Return the stable logical byte offset immediately after the most
    /// recently yielded entry.
    #[must_use]
    pub const fn next_byte_offset(&self) -> u64 {
        self.next_byte_offset
    }

    #[maybe_async::maybe_async]
    async fn next_impl(&mut self) -> Result<Option<DirEntry>, Ext4Error> {
        let block_size = self.fs.0.superblock.block_size();
        // Get the block index, or get the next one if not set.
        let block_index = if let Some(block_index) = self.block_index {
            block_index
        } else {
            let target_block = self
                .start_byte_offset
                .checked_div(block_size.to_u64())
                .ok_or(CorruptKind::DirEntry(self.inode))?;
            while self.logical_block_index < target_block {
                match self.file_blocks.next().await {
                    Some(Ok(_)) => {
                        self.logical_block_index = self
                            .logical_block_index
                            .checked_add(1)
                            .ok_or(CorruptKind::DirEntry(self.inode))?;
                        self.is_first_block = false;
                    }
                    Some(Err(err)) => return Err(err),
                    None => {
                        self.is_done = true;
                        return Ok(None);
                    }
                }
            }
            match self.file_blocks.next().await {
                Some(Ok(block_index)) => {
                    self.block_index = Some(block_index);
                    self.offset_within_block = 0;

                    block_index
                }
                Some(Err(err)) => return Err(err),
                None => {
                    self.is_done = true;
                    return Ok(None);
                }
            }
        };

        // If a block has been fully processed, move to the next block
        // on the next iteration.
        if self.offset_within_block >= block_size {
            self.is_first_block = false;
            self.block_index = None;
            self.logical_block_index = self
                .logical_block_index
                .checked_add(1)
                .ok_or(CorruptKind::DirEntry(self.inode))?;
            return Ok(None);
        }

        // If at the start of a new block, read it and verify the checksum.
        if self.offset_within_block == 0 {
            DirBlock {
                fs: &self.fs,
                dir_inode: self.inode,
                block_index,
                is_first: self.is_first_block,
                has_htree: self.has_htree,
                checksum_base: self.checksum_base.clone(),
            }
            .read(&mut self.block)
            .await?;
        }

        let entry_offset_in_block = u64::try_from(self.offset_within_block)
            .map_err(|_| CorruptKind::DirEntry(self.inode))?;
        let entry_byte_offset = self
            .logical_block_index
            .checked_mul(block_size.to_u64())
            .and_then(|base| base.checked_add(entry_offset_in_block))
            .ok_or(CorruptKind::DirEntry(self.inode))?;

        let (entry, entry_size) = DirEntry::from_bytes(
            self.fs.clone(),
            &self.block[self.offset_within_block..],
            self.inode,
            self.path.clone(),
        )?;

        self.offset_within_block = self
            .offset_within_block
            .checked_add(entry_size.get())
            .ok_or(CorruptKind::DirEntry(self.inode))?;

        if entry_byte_offset < self.start_byte_offset {
            return Ok(None);
        }

        if entry.is_some() {
            let entry_len = u64::try_from(entry_size.get())
                .map_err(|_| CorruptKind::DirEntry(self.inode))?;
            self.next_byte_offset = entry_byte_offset
                .checked_add(entry_len)
                .ok_or(CorruptKind::DirEntry(self.inode))?;
        }

        Ok(entry)
    }
}

impl Debug for ReadDir {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // Only include the path field. This matches the Debug impl for
        // `std::fs::ReadDir`.
        write!(f, r#"ReadDir("{:?}")"#, self.path)
    }
}

// In pseudocode, here's what the iterator is doing:
//
// for block in file {
//   verify_checksum(block);
//   for dir_entry in block {
//     yield dir_entry;
//   }
// }
impl_result_iter!(ReadDir, DirEntry);

#[cfg(feature = "std")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::load_test_disk1;

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_read_dir() {
        let fs = load_test_disk1().await;
        let root_inode = fs.read_root_inode().await.unwrap();
        let root_path = crate::PathBuf::new("/");

        // Use the iterator to get all DirEntries in the root directory.
        let entries: Vec<_> = ReadDir::new(fs, &root_inode, root_path)
            .unwrap()
            .map(|e| e.unwrap())
            .await
            .collect()
            .await;

        // Check for a few expected entries.
        assert!(entries.iter().any(|e| e.file_name() == "."));
        assert!(entries.iter().any(|e| e.file_name() == ".."));
        assert!(entries.iter().any(|e| e.file_name() == "empty_file"));
        assert!(entries.iter().any(|e| e.file_name() == "empty_dir"));

        // Check for something that does not exist.
        assert!(!entries.iter().any(|e| e.file_name() == "does_not_exist"));
    }

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_read_dir_at_offset_resumes_exact_entries() {
        let fs = load_test_disk1().await;
        let root_inode = fs.read_root_inode().await.unwrap();

        let mut iter =
            ReadDir::new(fs.clone(), &root_inode, crate::PathBuf::new("/"))
                .unwrap();
        let mut expected = Vec::new();
        while let Some(entry) = iter.next().await {
            let name = entry.unwrap().file_name().as_ref().to_vec();
            expected.push((name, iter.next_byte_offset()));
        }
        assert!(expected.len() >= 3);

        for idx in 0..expected.len() {
            let resume = if idx == 0 { 0 } else { expected[idx - 1].1 };
            let mut resumed = ReadDir::new_at_offset(
                fs.clone(),
                &root_inode,
                crate::PathBuf::new("/"),
                resume,
            )
            .unwrap();
            let mut got = Vec::new();
            while let Some(entry) = resumed.next().await {
                got.push(entry.unwrap().file_name().as_ref().to_vec());
            }
            let want: Vec<_> =
                expected[idx..].iter().map(|(n, _)| n.clone()).collect();
            assert_eq!(got, want);
        }

        let mut past_eof = ReadDir::new_at_offset(
            fs,
            &root_inode,
            crate::PathBuf::new("/"),
            u64::MAX,
        )
        .unwrap();
        assert!(past_eof.next().await.is_none());
    }
}
