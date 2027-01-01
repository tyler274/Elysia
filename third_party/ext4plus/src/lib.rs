// Copyright 2024 Google LLC
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

//! This crate provides read-only access to [ext4] filesystems. It also
//! works with [ext2] filesystems.
//!
//! The main entry point is the [`Ext4`] struct.
//!
//! [ext2]: https://en.wikipedia.org/wiki/Ext2
//! [ext4]: https://en.wikipedia.org/wiki/Ext4
//!
//! # Example
//!
//! This example reads the filesystem data from a byte vector, then
//! looks at files and directories in the filesystem.
//!
//! ```ignore
//! use ext4plus::prelude::{AsyncIterator, Ext4, Ext4Error, Metadata};
//!
//! #[tokio::main]
//! async fn in_memory_example(fs_data: Vec<u8>) -> Result<(), Ext4Error> {
//!     let fs = Ext4::load(Box::new(fs_data)).await.unwrap();
//!
//!     let path = "/some/file";
//!
//!     // Read a file's contents.
//!     let file_data: Vec<u8> = fs.read(path).await?;
//!
//!     // Read a file's contents as a string.
//!     let file_str: String = fs.read_to_string(path).await?;
//!
//!     // Check whether a path exists.
//!     let exists: bool = fs.exists(path).await?;
//!
//!     // Get metadata (file type, permissions, etc).
//!     let metadata: Metadata = fs.metadata(path).await?;
//!
//!     // Print each entry in a directory.
//!     for entry in fs.read_dir("/some/dir").await?.collect::<Vec<_>>().await {
//!         let entry = entry?;
//!         println!("{}", entry.path().display());
//!     }
//!
//!     Ok(())
//! }
//! ```
//! # Loading a filesystem
//!
//! Call [`Ext4::load`] to load a filesystem. The source data can be
//! anything that implements the [`Ext4Read`] trait. The simplest form
//! of source data is a `Vec<u8>` containing the whole filesystem.
//!
//! If the `std` feature is enabled, [`Ext4Read`] is implemented for
//! [`std::fs::File`].
//!
//! For other cases, implement [`Ext4Read`] for your data source. This
//! trait has a single method which reads bytes into a byte slice.
//!
//! Note that the underlying data should never be changed while the
//! filesystem is in use.
//!
//! # Paths
//!
//! Paths in the filesystem are represented by [`Path`] and
//! [`PathBuf`]. These types are similar to the types of the same names
//! in [`std::path`].
//!
//! Functions that take a path as input accept a variety of types
//! including strings.
//!
//! # Errors
//!
//! Most functions return [`Ext4Error`] on failure. This type is broadly
//! similar to [`std::io::Error`], with a few notable additions:
//! * Errors that come from the underlying reader are returned as
//!   [`Ext4Error::Io`].
//! * If the filesystem is corrupt in some way, [`Ext4Error::Corrupt`]
//!   is returned.
//! * If the filesystem can't be read due to a limitation of the
//!   library, [`Ext4Error::Incompatible`] is returned. Please file a
//!   bug if you encounter an incompatibility so we know to
//!   prioritize a fix!
//!
//! Some functions list specific errors that may occur. These lists are
//! not exhaustive; calling code should be prepared to handle other
//! errors such as [`Ext4Error::Io`].

#![cfg_attr(not(any(feature = "std", test)), no_std)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(
    clippy::arithmetic_side_effects,
    clippy::allow_attributes,
    clippy::as_conversions,
    clippy::large_futures,
    clippy::must_use_candidate,
    clippy::rc_mutex,
    clippy::string_slice,
    clippy::unused_result_ok,
    clippy::use_self
)]
#![warn(missing_docs)]
#![warn(unreachable_pub)]
#![allow(clippy::while_let_on_iterator)]

extern crate alloc;
extern crate core;

mod bitmap;
mod block_group;
mod block_index;
mod block_size;
mod checksum;
pub mod dir;
mod dir_block;
mod dir_entry;
mod dir_entry_hash;
mod dir_htree;
pub mod error;
mod extent;
mod features;
pub mod file;
mod file_blocks;
mod file_type;
mod format;
pub mod inode;
pub mod iters;
mod journal;
mod label;
mod mem_io_error;
mod metadata;
mod mmp;
pub mod path;
pub mod prelude;
mod reader;
mod resolve;
pub mod superblock;
pub mod sync;
mod util;
mod uuid;
mod writer;
mod xattr;

#[cfg(all(test, feature = "std"))]
mod test_util;

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use bitmap::BitmapHandle;
use block_group::{
    BlockGroupDescriptor, BlockGroupIndex, EXT4_BG_BLOCK_UNINIT,
    EXT4_BG_INODE_UNINIT, EXT4_BG_INODE_ZEROED, find_first_n_free_in_buf,
};
use block_index::FsBlockIndex;
use core::fmt::{self, Debug, Formatter};
use core::num::NonZeroU32;
use core::num::NonZeroU64;
use core::time::Duration;
use dir::Dir;
use error::{CorruptKind, Ext4Error};
use features::ReadOnlyCompatibleFeatures;
use file::{File, write_at};
use file_blocks::FileBlocks;
use inode::{
    Inode, InodeCreationOptions, InodeFlags, InodeIndex, InodeMode,
    get_inode_block_group_location,
};
use journal::Journal;
use mmp::Mmp;
use path::{Path, PathBuf};
use superblock::Superblock;
use sync::PtrPrimitive;
use util::{u64_from_usize, usize_from_u32};

pub use block_group::{
    checked_bg_free_blocks_add, checked_bg_free_blocks_delta,
    checked_bg_free_blocks_sub, checked_used_inode_prefix,
    count_free_bitmap_bits, next_bg_id, next_unused_inodes_count,
};
pub use dir::is_dir_checksum_tail;
pub use dir_entry::{DirEntry, DirEntryName, DirEntryNameError};
pub use features::IncompatibleFeatures;
pub use file_type::FileType;
pub use format::BytesDisplay;
pub use iters::read_dir::ReadDir;
pub use label::Label;
pub use mem_io_error::MemIoError;
pub use metadata::Metadata;
pub use xattr::{calc_xattr_block_hash, calc_xattr_entry_hash};
pub use reader::Ext4Read;
pub use resolve::FollowSymlinks;
pub use uuid::Uuid;
pub use writer::Ext4Write;

fn mark_bitmap_tail(buf: &mut [u8], valid_bits: u32) {
    let total_bits = u64_from_usize(buf.len()).saturating_mul(8);
    let valid = u64::from(valid_bits).min(total_bits);
    let first_byte = usize::try_from(valid / 8).unwrap_or(buf.len());
    let first_bit = usize::try_from(valid % 8).unwrap_or(0);
    if first_byte < buf.len() {
        if first_bit > 0 {
            let mask = 0xFFu8 << first_bit;
            buf[first_byte] |= mask;
            if let Some(rest) = buf.get_mut(first_byte.saturating_add(1)..) {
                rest.fill(0xFF);
            }
        } else {
            buf[first_byte..].fill(0xFF);
        }
    }
}

fn mark_bitmap_bit(buf: &mut [u8], bit_index: u32) {
    let byte_index = usize_from_u32(bit_index / 8);
    let bit_offset = bit_index % 8;
    if let Some(byte) = buf.get_mut(byte_index) {
        *byte |= 1u8 << bit_offset;
    }
}

fn deleted_inode_dtime(inode: &Inode) -> u32 {
    checked_deleted_dtime(inode.ctime().as_secs(), inode.mtime().as_secs())
}

/// Computes a non-zero ext4 deletion timestamp (`i_dtime`), preferring `ctime`,
/// then `mtime`, and falling back to `1` so deleted inodes never persist
/// `i_dtime == 0`.
pub fn checked_deleted_dtime(ctime_secs: u64, mtime_secs: u64) -> u32 {
    let ctime = u32::try_from(ctime_secs).unwrap_or(u32::MAX);
    if ctime != 0 {
        return ctime;
    }
    let mtime = u32::try_from(mtime_secs).unwrap_or(u32::MAX);
    if mtime != 0 {
        return mtime;
    }
    1
}

/// Validates an ext4 orphan linked-list pointer (`0` for tail, or
/// `1..=inodes_count`).
pub fn checked_orphan_next(next_orphan: u32, inodes_count: u32) -> Option<u32> {
    if next_orphan <= inodes_count {
        Some(next_orphan)
    } else {
        None
    }
}

enum OrphanUnlink {
    Untouched,
    Head { old_head: u32 },
    Prev { prev_idx: InodeIndex, old_dtime: u32 },
}

struct Ext4Inner {
    superblock: Superblock,
    block_group_descriptors: Vec<BlockGroupDescriptor>,
    journal: Journal,

    /// Reader providing access to the underlying storage.
    ///
    /// Stored as `Box<dyn Ext4Read>` rather than a generic type to make
    /// the `Ext4` type more convenient to pass around for users of the API.
    reader: Box<dyn Ext4Read>,
    /// Optional writer providing write access to the underlying storage.
    writer: Option<Box<dyn Ext4Write>>,
}

/// Read-only access to an [ext4] filesystem.
///
/// [ext4]: https://en.wikipedia.org/wiki/Ext4
#[derive(Clone)]
pub struct Ext4(PtrPrimitive<Ext4Inner>);

impl Ext4 {
    /// Load an `Ext4` instance from the given `reader`.
    ///
    /// This reads and validates the superblock, block group
    /// descriptors, and journal. No other data is read.
    #[maybe_async::maybe_async]
    pub async fn load(reader: Box<dyn Ext4Read>) -> Result<Self, Ext4Error> {
        Self::load_with_writer(reader, None).await
    }

    /// Load an `Ext4` instance from the given `reader` and `writer`.
    ///
    /// This reads and validates the superblock, block group
    /// descriptors, and journal. No other data is read or written.
    #[maybe_async::maybe_async]
    pub async fn load_with_writer(
        mut reader: Box<dyn Ext4Read>,
        mut writer: Option<Box<dyn Ext4Write>>,
    ) -> Result<Self, Ext4Error> {
        // The first 1024 bytes are reserved for "weird" stuff like x86
        // boot sectors.
        let superblock_start = 1024;
        let mut data = vec![0; Superblock::SIZE_IN_BYTES_ON_DISK];
        reader
            .read(superblock_start, &mut data)
            .await
            .map_err(Ext4Error::Io)?;

        let superblock = Superblock::from_bytes(&data)?;

        if superblock.read_only() {
            writer = None;
        }
        let mut fs = Self(PtrPrimitive::new(Ext4Inner {
            block_group_descriptors: BlockGroupDescriptor::read_all(
                &superblock,
                &mut *reader,
            )
            .await?,
            reader,
            writer,
            superblock,
            // Initialize with an empty journal, because loading the
            // journal requires a valid `Ext4` object.
            journal: Journal::empty(),
        }));

        // Load the actual journal, if present.
        let journal = Journal::load(&fs).await?;
        // OK to unwrap: the journal is stored in an `Arc`/`Rc`, but we haven't cloned it yet, so we have unique access to it.
        PtrPrimitive::get_mut(&mut fs.0).unwrap().journal = journal;

        Ok(fs)
    }

    #[cfg(all(feature = "std", target_family = "unix"))]
    /// Load an [`Ext4`] instance from a file at the given path.
    #[maybe_async::maybe_async]
    pub async fn load_from_path<P: AsRef<std::path::Path>>(
        path: P,
    ) -> Result<Self, Ext4Error> {
        let file = std::fs::File::open(path)
            .map_err(|err| Ext4Error::Io(Box::new(err)))?;
        Self::load(Box::new(file)).await
    }

    #[cfg(all(feature = "std", target_family = "unix"))]
    /// Load an [`Ext4`] instance from a file at the given path.
    #[maybe_async::maybe_async]
    pub async fn load_from_path_rw<P: AsRef<std::path::Path>>(
        path: P,
    ) -> Result<Self, Ext4Error> {
        let file = std::fs::File::open(path)
            .map_err(|err| Ext4Error::Io(Box::new(err)))?;
        let file = PtrPrimitive::new(file);
        Self::load_with_writer(Box::new(file.clone()), Some(Box::new(file)))
            .await
    }

    /// Get the filesystem label.
    #[must_use]
    pub fn label(&self) -> &Label {
        self.0.superblock.label()
    }

    /// Get the filesystem UUID.
    #[must_use]
    pub fn uuid(&self) -> Uuid {
        self.0.superblock.uuid()
    }

    /// Return true if the filesystem has metadata checksums enabled,
    /// false otherwise.
    fn has_metadata_checksums(&self) -> bool {
        self.0
            .superblock
            .read_only_compatible_features()
            .contains(ReadOnlyCompatibleFeatures::METADATA_CHECKSUMS)
    }

    /// Get a reference to the superblock.
    #[must_use]
    pub fn superblock(&self) -> &Superblock {
        &self.0.superblock
    }

    /// Read the inode of the root `/` directory.
    #[maybe_async::maybe_async]
    pub async fn read_root_inode(&self) -> Result<Inode, Ext4Error> {
        // OK to unwrap: infallible
        let root_inode_index = InodeIndex::new(2).unwrap();
        Inode::read(self, root_inode_index).await
    }

    /// Read data from a block.
    ///
    /// `block_index`: an absolute block within the filesystem.
    ///
    /// `offset_within_block`: the byte offset within the block to start
    /// reading from.
    ///
    /// `dst`: byte buffer to read into. This also controls the length
    /// of the read.
    ///
    /// The first 1024 bytes of the filesystem are reserved for
    /// non-filesystem data. Reads are not allowed there.
    ///
    /// The read cannot cross block boundaries. This implies that:
    /// * `offset_within_block < block_size`
    /// * `offset_within_block + dst.len() <= block_size`
    ///
    /// If any of these conditions are violated, a `CorruptKind::BlockRead`
    /// error is returned.
    #[maybe_async::maybe_async]
    async fn read_from_block(
        &self,
        original_block_index: FsBlockIndex,
        offset_within_block: u32,
        dst: &mut [u8],
    ) -> Result<(), Ext4Error> {
        let block_index = self.0.journal.map_block_index(original_block_index);

        let err = || {
            Ext4Error::from(CorruptKind::BlockRead {
                block_index,
                original_block_index,
                offset_within_block,
                read_len: dst.len(),
            })
        };

        // The first 1024 bytes are reserved for non-filesystem
        // data. This conveniently allows for something like a null
        // pointer check.
        if block_index == 0 && offset_within_block < 1024 {
            return Err(err());
        }

        // Check the block index.
        if block_index >= self.0.superblock.blocks_count() {
            return Err(err());
        }

        // The start of the read must be less than the block size.
        let block_size = self.0.superblock.block_size();
        if offset_within_block >= block_size {
            return Err(err());
        }

        // The end of the read must be less than or equal to the block size.
        let read_end = usize_from_u32(offset_within_block)
            .checked_add(dst.len())
            .ok_or_else(err)?;
        if read_end > block_size {
            return Err(err());
        }

        // Read the block
        self.0
            .reader
            .read(
                block_index
                    .checked_mul(self.0.superblock.block_size().to_u64())
                    .ok_or(CorruptKind::InvalidBlockSize)?
                    .checked_add(u64::from(offset_within_block))
                    .ok_or(CorruptKind::InvalidBlockSize)?,
                dst,
            )
            .await
            .map_err(Ext4Error::Io)?;
        Ok(())
    }

    /// Read a whole block
    #[maybe_async::maybe_async]
    async fn read_block(
        &self,
        original_block_index: FsBlockIndex,
    ) -> Result<Vec<u8>, Ext4Error> {
        let block_size = self.0.superblock.block_size();
        let mut block = vec![0; block_size.to_usize()];
        self.read_from_block(original_block_index, 0, &mut block)
            .await?;
        Ok(block)
    }

    /// Write data to a block.
    #[maybe_async::maybe_async]
    async fn write_to_block(
        &self,
        original_block_index: FsBlockIndex,
        offset_within_block: u32,
        src: &[u8],
    ) -> Result<(), Ext4Error> {
        let block_index = self.0.journal.map_block_index(original_block_index);

        let err = || {
            Ext4Error::from(CorruptKind::BlockWrite {
                block_index,
                original_block_index,
                offset_within_block,
                write_len: src.len(),
            })
        };
        // The first 1024 bytes are reserved for non-filesystem
        // data. This conveniently allows for something like a null
        // pointer check.
        if block_index == 0 && offset_within_block < 1024 {
            return Err(err());
        }

        // Check the block index.
        if block_index >= self.0.superblock.blocks_count() {
            return Err(err());
        }

        // The start of the write must be less than the block size.
        let block_size = self.0.superblock.block_size();
        if offset_within_block >= block_size {
            return Err(err());
        }

        // The end of the write must be less than or equal to the block size.
        let write_end = usize_from_u32(offset_within_block)
            .checked_add(src.len())
            .ok_or_else(err)?;
        if write_end > block_size {
            return Err(err());
        }

        // Write through to underlying storage
        if let Some(writer) = &self.0.writer {
            writer
                .write(
                    block_index
                        .checked_mul(self.0.superblock.block_size().to_u64())
                        .ok_or(CorruptKind::InvalidBlockSize)?
                        .checked_add(u64::from(offset_within_block))
                        .ok_or(CorruptKind::InvalidBlockSize)?,
                    src,
                )
                .await
                .map_err(Ext4Error::Io)?;
        } else {
            return Err(Ext4Error::Readonly);
        }
        Ok(())
    }

    fn get_block_group_descriptor(
        &self,
        block_group_index: BlockGroupIndex,
    ) -> &BlockGroupDescriptor {
        assert!(
            usize_from_u32(block_group_index)
                < self.0.block_group_descriptors.len(),
            "Block group index out of bounds: {block_group_index}"
        );
        &self.0.block_group_descriptors[usize_from_u32(block_group_index)]
    }

    fn get_block_bitmap_handle(
        &self,
        block_group_index: BlockGroupIndex,
    ) -> BitmapHandle {
        let block_group = self.get_block_group_descriptor(block_group_index);
        BitmapHandle::new(block_group.block_bitmap_block(), false)
    }

    fn get_inode_bitmap_handle(
        &self,
        block_group_index: BlockGroupIndex,
    ) -> BitmapHandle {
        let block_group = self.get_block_group_descriptor(block_group_index);
        BitmapHandle::new(block_group.inode_bitmap_block(), true)
    }

    /// Atomically commits a block bitmap update along with paired block-group
    /// descriptor and superblock `free_blocks_count` deltas.
    ///
    /// Reserves both in-memory counters before touching storage, writes `bg`
    /// exactly once with the updated bitmap checksum, and rolls back both
    /// on-disk bitmap bytes and in-memory/on-disk counters on any write error.
    #[expect(clippy::too_many_arguments)]
    #[maybe_async::maybe_async]
    async fn commit_block_bitmap_change(
        &self,
        bg_id: BlockGroupIndex,
        bg: &BlockGroupDescriptor,
        limit: u32,
        delta: u32,
        is_alloc: bool,
        block_bitmap_handle: BitmapHandle,
        old_buf: &[u8],
        new_buf: &[u8],
    ) -> Result<(), Ext4Error> {
        let sb = &self.0.superblock;
        checked_bg_free_blocks_delta(
            bg.free_blocks_count(),
            limit,
            sb.free_blocks_count(),
            sb.blocks_count(),
            delta,
            is_alloc,
        )
        .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;

        let bg_reserved = if is_alloc {
            bg.checked_sub_free_blocks_count(limit, delta)
        } else {
            bg.checked_add_free_blocks_count(limit, delta)
        };
        bg_reserved.ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;

        let rollback_bg_count = || {
            if is_alloc {
                let _ = bg.checked_add_free_blocks_count(limit, delta);
            } else {
                let _ = bg.checked_sub_free_blocks_count(limit, delta);
            }
        };
        let rollback_sb_count = || {
            if is_alloc {
                let _ = sb.checked_inc_free_blocks_count(u64::from(delta));
            } else {
                let _ = sb.checked_dec_free_blocks_count(u64::from(delta));
            }
        };

        let sb_reserved = if is_alloc {
            sb.checked_dec_free_blocks_count(u64::from(delta))
        } else {
            sb.checked_inc_free_blocks_count(u64::from(delta))
        };
        if sb_reserved.is_none() {
            rollback_bg_count();
            return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
        }

        let old_csum = bg.block_bitmap_checksum().as_u32();
        if let Err(err) =
            block_bitmap_handle.write_full_block(new_buf, self).await
        {
            rollback_bg_count();
            rollback_sb_count();
            return Err(err);
        }

        let new_csum =
            block_bitmap_handle.calc_checksum_from_bytes(new_buf, self);
        bg.set_block_bitmap_checksum(new_csum);
        if let Err(err) = bg.write(self).await {
            let _ = block_bitmap_handle.write_full_block(old_buf, self).await;
            bg.set_block_bitmap_checksum(old_csum);
            rollback_bg_count();
            rollback_sb_count();
            return Err(err);
        }

        if let Err(err) = sb.write(self).await {
            let _ = block_bitmap_handle.write_full_block(old_buf, self).await;
            bg.set_block_bitmap_checksum(old_csum);
            rollback_bg_count();
            rollback_sb_count();
            let _ = bg.write(self).await;
            return Err(err);
        }

        Ok(())
    }

    #[expect(unused)]
    /// Query the bitmap to check if a block is in use.
    #[maybe_async::maybe_async]
    async fn query_block(
        &self,
        block_index: FsBlockIndex,
    ) -> Result<bool, Ext4Error> {
        let (block_group_index, block_offset) =
            self.block_block_group_location(block_index)?;
        let bitmap_handle = self.get_block_bitmap_handle(block_group_index);
        bitmap_handle.query(block_offset, self).await
    }

    fn blocks_in_block_group(&self, bg_id: BlockGroupIndex) -> u32 {
        let bpg = self.0.superblock.blocks_per_group().get();
        let nbg = self.0.superblock.num_block_groups();
        if bg_id.saturating_add(1) < nbg {
            return bpg;
        }
        let data_blocks = self
            .0
            .superblock
            .blocks_count()
            .saturating_sub(u64::from(self.0.superblock.first_data_block()));
        let group_offset = u64::from(bg_id).saturating_mul(u64::from(bpg));
        let rem = data_blocks.saturating_sub(group_offset);
        u32::try_from(rem.min(u64::from(bpg))).unwrap_or(bpg)
    }

    #[maybe_async::maybe_async]
    async fn init_uninit_inode_bitmap(
        &self,
        bg_id: BlockGroupIndex,
        bg: &BlockGroupDescriptor,
    ) -> Result<(), Ext4Error> {
        let sb = &self.0.superblock;
        let block_size = sb.block_size().to_usize();
        let ipg = sb.inodes_per_block_group().get();
        let mut buf = vec![0u8; block_size];
        mark_bitmap_tail(&mut buf, ipg);

        let inode_bitmap_handle = self.get_inode_bitmap_handle(bg_id);
        inode_bitmap_handle.write_full_block(&buf, self).await?;

        if (bg.flags() & EXT4_BG_INODE_ZEROED) == 0 {
            let itable_bytes =
                u64::from(ipg).saturating_mul(u64::from(sb.inode_size()));
            let itable_blocks = itable_bytes.div_ceil(sb.block_size().to_u64());
            let first_block = bg.inode_table_first_block();
            let zeroes = vec![0u8; block_size];
            for i in 0..itable_blocks {
                let block = first_block
                    .checked_add(i)
                    .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
                self.write_to_block(block, 0, &zeroes).await?;
            }
            bg.set_flag(EXT4_BG_INODE_ZEROED);
        }

        bg.set_inode_bitmap_checksum(
            inode_bitmap_handle.calc_checksum_from_bytes(&buf, self),
        );
        bg.clear_flag(EXT4_BG_INODE_UNINIT);
        bg.write(self).await?;
        Ok(())
    }

    #[maybe_async::maybe_async]
    async fn init_uninit_block_bitmap(
        &self,
        bg_id: BlockGroupIndex,
        bg: &BlockGroupDescriptor,
    ) -> Result<(), Ext4Error> {
        let sb = &self.0.superblock;
        let block_size = sb.block_size().to_usize();
        let bpg = sb.blocks_per_group().get();
        let blocks_in_group = self.blocks_in_block_group(bg_id);
        let mut buf = vec![0u8; block_size];
        mark_bitmap_tail(&mut buf, blocks_in_group);

        let group_start = u64::from(sb.first_data_block())
            .saturating_add(u64::from(bg_id).saturating_mul(u64::from(bpg)));
        let group_end = group_start.saturating_add(u64::from(blocks_in_group));

        if sb.bg_has_super(bg_id) {
            let meta_blocks = 1u64
                .saturating_add(sb.gdt_blocks())
                .saturating_add(u64::from(sb.reserved_gdt_blocks()));
            let count = meta_blocks.min(u64::from(blocks_in_group));
            for offset in 0..count {
                if let Ok(bit) = u32::try_from(offset) {
                    mark_bitmap_bit(&mut buf, bit);
                }
            }
        }

        let mark_if_in_group = |buf: &mut [u8], abs_block: FsBlockIndex| {
            if abs_block >= group_start && abs_block < group_end {
                if let Ok(bit) = u32::try_from(abs_block.saturating_sub(group_start)) {
                    mark_bitmap_bit(buf, bit);
                }
            }
        };

        mark_if_in_group(&mut buf, bg.block_bitmap_block());
        mark_if_in_group(&mut buf, bg.inode_bitmap_block());

        let itable_bytes = u64::from(sb.inodes_per_block_group().get())
            .saturating_mul(u64::from(sb.inode_size()));
        let itable_blocks = itable_bytes.div_ceil(sb.block_size().to_u64());
        let itable_start = bg.inode_table_first_block();
        for i in 0..itable_blocks {
            if let Some(block) = itable_start.checked_add(i) {
                mark_if_in_group(&mut buf, block);
            }
        }

        let counted_free = count_free_bitmap_bits(&buf, blocks_in_group);
        if bg.free_blocks_count() != counted_free {
            return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
        }

        let block_bitmap_handle = self.get_block_bitmap_handle(bg_id);
        block_bitmap_handle.write_full_block(&buf, self).await?;
        bg.set_block_bitmap_checksum(
            block_bitmap_handle.calc_checksum_from_bytes(&buf, self),
        );
        bg.clear_flag(EXT4_BG_BLOCK_UNINIT);
        bg.write(self).await?;
        Ok(())
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn alloc_inode(
        &self,
        inode_type: FileType,
    ) -> Result<InodeIndex, Ext4Error> {
        let bg_count = self.0.superblock.num_block_groups();
        let ipg = self.0.superblock.inodes_per_block_group().get();
        for bg_id in 0..bg_count {
            let bg = self.get_block_group_descriptor(bg_id);

            let free_inodes = bg.free_inodes_count();
            if free_inodes > ipg {
                return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
            }
            let used_dirs = bg.used_dirs_count();

            if free_inodes > 0 {
                let unused_inodes = bg.unused_inodes_count();
                let used_prefix = checked_used_inode_prefix(ipg, unused_inodes)
                    .ok_or(
                        CorruptKind::BlockGroupDescriptorTooManyUnusedInodes {
                            block_group_num: bg_id,
                            num_unused_inodes: unused_inodes,
                        },
                    )?;

                let inode_bitmap_handle = self.get_inode_bitmap_handle(bg_id);
                if (bg.flags() & EXT4_BG_INODE_UNINIT) != 0 {
                    self.init_uninit_inode_bitmap(bg_id, bg).await?;
                }
                let Some(inode_num) = inode_bitmap_handle
                    .find_first(false, ..ipg, self)
                    .await?
                else {
                    continue;
                };
                let new_unused_inodes =
                    next_unused_inodes_count(ipg, used_prefix, inode_num).ok_or(
                        CorruptKind::BlockGroupDescriptorTooManyUnusedInodes {
                            block_group_num: bg_id,
                            num_unused_inodes: unused_inodes,
                        },
                    )?;
                let new_free_inodes = free_inodes
                    .checked_sub(1)
                    .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
                let total_free_inodes = self.0.superblock.free_inodes_count();
                let new_total_free_inodes = total_free_inodes
                    .checked_sub(1)
                    .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
                let inode_index = inode_num
                    .checked_add(
                        ipg.checked_mul(bg_id)
                            .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?,
                    )
                    .and_then(|v| v.checked_add(1))
                    .and_then(InodeIndex::new)
                    .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
                let new_used_dirs = if matches!(inode_type, FileType::Directory)
                {
                    Some(
                        used_dirs
                            .checked_add(1)
                            .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?,
                    )
                } else {
                    None
                };

                let old_unused_inodes = bg.unused_inodes_count();
                let old_inode_csum = bg.inode_bitmap_checksum().as_u32();

                inode_bitmap_handle.set(inode_num, true, self).await?;
                let new_inode_csum = match inode_bitmap_handle
                    .calc_checksum(self, bg_id)
                    .await
                {
                    Ok(csum) => csum,
                    Err(err) => {
                        let _ =
                            inode_bitmap_handle.set(inode_num, false, self).await;
                        return Err(err);
                    }
                };
                bg.set_inode_bitmap_checksum(new_inode_csum);
                bg.set_free_inodes_count(new_free_inodes);
                bg.set_unused_inodes_count(new_unused_inodes);
                if let Some(new_used_dirs) = new_used_dirs {
                    bg.set_used_dirs_count(new_used_dirs);
                }
                if let Err(err) = bg.write(self).await {
                    bg.set_inode_bitmap_checksum(old_inode_csum);
                    bg.set_free_inodes_count(free_inodes);
                    bg.set_unused_inodes_count(old_unused_inodes);
                    bg.set_used_dirs_count(used_dirs);
                    let _ =
                        inode_bitmap_handle.set(inode_num, false, self).await;
                    return Err(err);
                }
                self.0
                    .superblock
                    .set_free_inodes_count(new_total_free_inodes);
                if let Err(err) = self.0.superblock.write(self).await {
                    self.0.superblock.set_free_inodes_count(total_free_inodes);
                    bg.set_inode_bitmap_checksum(old_inode_csum);
                    bg.set_free_inodes_count(free_inodes);
                    bg.set_unused_inodes_count(old_unused_inodes);
                    bg.set_used_dirs_count(used_dirs);
                    let _ =
                        inode_bitmap_handle.set(inode_num, false, self).await;
                    let _ = bg.write(self).await;
                    return Err(err);
                }

                return Ok(inode_index);
            }
        }
        Err(Ext4Error::NoSpace)
    }

    #[maybe_async::maybe_async]
    async fn free_inode_slot(
        &self,
        inode_index: InodeIndex,
        is_dir: bool,
    ) -> Result<(), Ext4Error> {
        let (block_group_index, inode_offset) =
            get_inode_block_group_location(&self.0.superblock, inode_index)?;
        let bg = self.get_block_group_descriptor(block_group_index);
        if (bg.flags() & EXT4_BG_INODE_UNINIT) != 0 {
            return Err(
                CorruptKind::BlockGroupDescriptor(block_group_index).into()
            );
        }
        let ipg = self.0.superblock.inodes_per_block_group().get();
        let free_inodes = bg.free_inodes_count();
        let new_free_inodes = free_inodes
            .checked_add(1)
            .filter(|&n| n <= ipg)
            .ok_or(CorruptKind::BlockGroupDescriptor(block_group_index))?;
        let total_free_inodes = self.0.superblock.free_inodes_count();
        let new_total_free_inodes = total_free_inodes
            .checked_add(1)
            .ok_or(CorruptKind::BlockGroupDescriptor(block_group_index))?;
        let old_used_dirs = bg.used_dirs_count();
        let new_used_dirs = if is_dir {
            Some(
                old_used_dirs
                    .checked_sub(1)
                    .ok_or(CorruptKind::BlockGroupDescriptor(
                        block_group_index,
                    ))?,
            )
        } else {
            None
        };

        let inode_bitmap_handle =
            self.get_inode_bitmap_handle(block_group_index);
        if !inode_bitmap_handle.query(inode_offset, self).await? {
            return Err(
                CorruptKind::BlockGroupDescriptor(block_group_index).into()
            );
        }
        let old_inode_csum = bg.inode_bitmap_checksum().as_u32();
        inode_bitmap_handle.set(inode_offset, false, self).await?;
        let new_inode_csum = match inode_bitmap_handle
            .calc_checksum(self, block_group_index)
            .await
        {
            Ok(csum) => csum,
            Err(err) => {
                let _ = inode_bitmap_handle.set(inode_offset, true, self).await;
                return Err(err);
            }
        };
        bg.set_inode_bitmap_checksum(new_inode_csum);
        bg.set_free_inodes_count(new_free_inodes);
        if let Some(used_dirs) = new_used_dirs {
            bg.set_used_dirs_count(used_dirs);
        }
        if let Err(err) = bg.write(self).await {
            bg.set_inode_bitmap_checksum(old_inode_csum);
            bg.set_free_inodes_count(free_inodes);
            bg.set_used_dirs_count(old_used_dirs);
            let _ = inode_bitmap_handle.set(inode_offset, true, self).await;
            return Err(err);
        }
        self.0
            .superblock
            .set_free_inodes_count(new_total_free_inodes);
        if let Err(err) = self.0.superblock.write(self).await {
            self.0.superblock.set_free_inodes_count(total_free_inodes);
            bg.set_inode_bitmap_checksum(old_inode_csum);
            bg.set_free_inodes_count(free_inodes);
            bg.set_used_dirs_count(old_used_dirs);
            let _ = inode_bitmap_handle.set(inode_offset, true, self).await;
            let _ = bg.write(self).await;
            return Err(err);
        }
        Ok(())
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn free_inode(
        &self,
        inode: Inode,
    ) -> Result<(), Ext4Error> {
        self.free_inode_slot(inode.index, inode.file_type().is_dir())
            .await
    }

    pub(crate) fn block_block_group_location(
        &self,
        block_index: FsBlockIndex,
    ) -> Result<(BlockGroupIndex, u32), Ext4Error> {
        let blocks_per_group =
            NonZeroU64::from(self.0.superblock.blocks_per_group());
        let relative_block_index = block_index
            .checked_sub(u64::from(self.0.superblock.first_data_block()))
            .ok_or(CorruptKind::FirstDataBlock(
                self.0.superblock.first_data_block(),
            ))?;
        let block_group_index = relative_block_index / blocks_per_group;
        let block_offset = relative_block_index % blocks_per_group;
        Ok((
            // TODO: Wrong error?
            BlockGroupIndex::try_from(block_group_index)
                .map_err(|_| CorruptKind::TooManyBlockGroups)?,
            u32::try_from(block_offset).unwrap(),
        ))
    }

    #[expect(unused)]
    #[maybe_async::maybe_async]
    pub(crate) async fn alloc_block_num(
        &self,
        block: FsBlockIndex,
    ) -> Result<(), Ext4Error> {
        let (block_group_index, block_offset) =
            self.block_block_group_location(block)?;
        let limit = self.blocks_in_block_group(block_group_index);
        if block_offset >= limit {
            return Err(CorruptKind::BlockWrite {
                block_index: block,
                original_block_index: block,
                offset_within_block: 0,
                write_len: self.0.superblock.block_size().to_usize(),
            }
            .into());
        }
        let bg = self.get_block_group_descriptor(block_group_index);
        if (bg.flags() & EXT4_BG_BLOCK_UNINIT) != 0 {
            self.init_uninit_block_bitmap(block_group_index, bg).await?;
        }
        if self.0.superblock.free_blocks_count() < 1 {
            return Err(
                CorruptKind::BlockGroupDescriptor(block_group_index).into()
            );
        }
        let block_bitmap_handle =
            self.get_block_bitmap_handle(block_group_index);
        let block_size = self.0.superblock.block_size().to_usize();
        let mut old_buf = vec![0u8; block_size];
        self.read_from_block(bg.block_bitmap_block(), 0, &mut old_buf)
            .await?;
        let byte_index = usize_from_u32(block_offset / 8);
        let mask = 1u8 << (block_offset % 8);
        let cur_byte = old_buf
            .get(byte_index)
            .copied()
            .ok_or(CorruptKind::BlockGroupDescriptor(block_group_index))?;
        if (cur_byte & mask) != 0 {
            return Err(Ext4Error::AlreadyExists);
        }
        let mut new_buf = old_buf.clone();
        mark_bitmap_bit(&mut new_buf, block_offset);
        self.commit_block_bitmap_change(
            block_group_index,
            bg,
            limit,
            1,
            true,
            block_bitmap_handle,
            &old_buf,
            &new_buf,
        )
        .await?;
        Ok(())
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn alloc_block(
        &self,
        inode_index: InodeIndex,
    ) -> Result<FsBlockIndex, Ext4Error> {
        let bg_count = self.0.superblock.num_block_groups();
        if bg_count == 0 {
            return Err(Ext4Error::NoSpace);
        }
        let start_bg = (inode_index.get().saturating_sub(1))
            / self.0.superblock.inodes_per_block_group();
        for step in 0..bg_count {
            let bg_id = next_bg_id(start_bg, step, bg_count);
            let bg = self.get_block_group_descriptor(bg_id);
            let limit = self.blocks_in_block_group(bg_id);

            let free_blocks = bg.free_blocks_count();
            if free_blocks > limit {
                return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
            }

            if NonZeroU32::new(free_blocks).is_some() {
                let block_bitmap_handle = self.get_block_bitmap_handle(bg_id);
                if (bg.flags() & EXT4_BG_BLOCK_UNINIT) != 0 {
                    self.init_uninit_block_bitmap(bg_id, bg).await?;
                }
                let block_size = self.0.superblock.block_size().to_usize();
                let mut old_buf = vec![0u8; block_size];
                self.read_from_block(bg.block_bitmap_block(), 0, &mut old_buf)
                    .await?;
                let Some(block_num) =
                    find_first_n_free_in_buf(&old_buf, 1, limit)
                else {
                    continue;
                };
                if self.0.superblock.free_blocks_count() < 1 {
                    return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
                }
                let mut new_buf = old_buf.clone();
                mark_bitmap_bit(&mut new_buf, block_num);
                self.commit_block_bitmap_change(
                    bg_id,
                    bg,
                    limit,
                    1,
                    true,
                    block_bitmap_handle,
                    &old_buf,
                    &new_buf,
                )
                .await?;

                let block_index = u64::from(bg_id)
                    .checked_mul(
                        NonZeroU64::from(self.0.superblock.blocks_per_group())
                            .get(),
                    )
                    .and_then(|v| v.checked_add(u64::from(block_num)))
                    .and_then(|v| {
                        v.checked_add(u64::from(
                            self.0.superblock.first_data_block(),
                        ))
                    })
                    .ok_or(Ext4Error::NoSpace)?;

                return Ok(block_index);
            }
        }
        Err(Ext4Error::NoSpace)
    }

    /// Tries to allocate `num_blocks` contiguous blocks.
    #[maybe_async::maybe_async]
    pub(crate) async fn alloc_contiguous_blocks(
        &self,
        inode_index: InodeIndex,
        num_blocks: NonZeroU32,
    ) -> Result<FsBlockIndex, Ext4Error> {
        let bg_count = self.0.superblock.num_block_groups();
        if bg_count == 0 {
            return Err(Ext4Error::NoSpace);
        }
        let block_size = self.0.superblock.block_size().to_usize();
        let start_bg = (inode_index.get().saturating_sub(1))
            / self.0.superblock.inodes_per_block_group();
        for step in 0..bg_count {
            let bg_id = next_bg_id(start_bg, step, bg_count);
            let bg = self.get_block_group_descriptor(bg_id);
            let limit = self.blocks_in_block_group(bg_id);

            let free_blocks = bg.free_blocks_count();
            if free_blocks > limit {
                return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
            }

            if free_blocks >= num_blocks.get() {
                let block_bitmap_handle = self.get_block_bitmap_handle(bg_id);
                if (bg.flags() & EXT4_BG_BLOCK_UNINIT) != 0 {
                    self.init_uninit_block_bitmap(bg_id, bg).await?;
                }
                let mut old_buf = vec![0u8; block_size];
                self.read_from_block(bg.block_bitmap_block(), 0, &mut old_buf)
                    .await?;
                let Some(block_num) =
                    find_first_n_free_in_buf(&old_buf, num_blocks.get(), limit)
                else {
                    continue;
                };
                if self.0.superblock.free_blocks_count()
                    < u64::from(num_blocks.get())
                {
                    return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
                }
                let mut new_buf = old_buf.clone();
                for i in 0..num_blocks.get() {
                    let bit = block_num
                        .checked_add(i)
                        .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
                    mark_bitmap_bit(&mut new_buf, bit);
                }
                self.commit_block_bitmap_change(
                    bg_id,
                    bg,
                    limit,
                    num_blocks.get(),
                    true,
                    block_bitmap_handle,
                    &old_buf,
                    &new_buf,
                )
                .await?;
                let block_index = (u64::from(bg_id)
                    .checked_mul(
                        NonZeroU64::from(self.0.superblock.blocks_per_group())
                            .get(),
                    )
                    .ok_or(Ext4Error::NoSpace)?)
                .checked_add(u64::from(block_num))
                .ok_or(Ext4Error::NoSpace)?
                .checked_add(u64::from(self.0.superblock.first_data_block()))
                .ok_or(Ext4Error::NoSpace)?;
                return Ok(block_index);
            }
        }
        Err(Ext4Error::NoSpace)
    }

    /// Tries to allocate `num_blocks` contiguous blocks
    /// If it can't find `num_blocks` contiguous blocks, it allocates as many as possible instead
    #[expect(unused)]
    #[maybe_async::maybe_async]
    pub(crate) async fn try_alloc_contiguous_blocks(
        &self,
        inode_index: InodeIndex,
        num_blocks: NonZeroU32,
    ) -> Result<(FsBlockIndex, NonZeroU32), Ext4Error> {
        // TODO: very inefficient on full disk
        for i in (0..num_blocks.get()).rev() {
            let i = NonZeroU32::new(i).ok_or(Ext4Error::NoSpace)?;
            if let Ok(block_index) =
                self.alloc_contiguous_blocks(inode_index, i).await
            {
                return Ok((block_index, i));
            }
        }
        Err(Ext4Error::NoSpace)
    }

    #[expect(unused)]
    #[maybe_async::maybe_async]
    pub(crate) async fn clear_block(
        &self,
        block_index: FsBlockIndex,
    ) -> Result<(), Ext4Error> {
        let zeroes = vec![0; self.0.superblock.block_size().to_usize()];
        self.write_to_block(block_index, 0, &zeroes).await
    }

    #[expect(unused)]
    #[maybe_async::maybe_async]
    pub(crate) async fn clear_blocks(
        &self,
        block_index: FsBlockIndex,
        num_blocks: NonZeroU32,
    ) -> Result<(), Ext4Error> {
        let zeroes = vec![0; self.0.superblock.block_size().to_usize()];
        for i in 0..num_blocks.get() {
            self.write_to_block(
                block_index
                    .checked_add(u64::from(i))
                    .ok_or(Ext4Error::NoSpace)?,
                0,
                &zeroes,
            )
            .await?;
        }
        Ok(())
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn free_block(
        &self,
        block_index: FsBlockIndex,
    ) -> Result<(), Ext4Error> {
        self.free_blocks(block_index, NonZeroU32::MIN).await
    }

    /// Frees `num_blocks` contiguous blocks starting at `block_index`,
    /// splitting cleanly across block-group boundaries and refusing
    /// double-frees or out-of-range block-group descriptors.
    #[maybe_async::maybe_async]
    pub(crate) async fn free_blocks(
        &self,
        block_index: FsBlockIndex,
        num_blocks: NonZeroU32,
    ) -> Result<(), Ext4Error> {
        assert_ne!(block_index, 0);
        let block_size = self.0.superblock.block_size().to_usize();
        let bg_count = self.0.superblock.num_block_groups();
        let mut cur_block = block_index;
        let mut remaining = num_blocks.get();

        while remaining > 0 {
            let (bg_id, block_offset) =
                self.block_block_group_location(cur_block)?;
            if bg_id >= bg_count {
                return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
            }
            let limit = self.blocks_in_block_group(bg_id);
            let avail = limit
                .checked_sub(block_offset)
                .filter(|&n| n > 0)
                .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
            let chunk = remaining.min(avail);

            let bg = self.get_block_group_descriptor(bg_id);
            if (bg.flags() & EXT4_BG_BLOCK_UNINIT) != 0 {
                return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
            }
            if checked_bg_free_blocks_add(bg.free_blocks_count(), limit, chunk)
                .is_none()
            {
                return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
            }
            if self
                .0
                .superblock
                .free_blocks_count()
                .checked_add(u64::from(chunk))
                .filter(|&n| n <= self.0.superblock.blocks_count())
                .is_none()
            {
                return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
            }

            let mut old_buf = vec![0u8; block_size];
            self.read_from_block(bg.block_bitmap_block(), 0, &mut old_buf)
                .await?;
            let mut new_buf = old_buf.clone();
            for i in 0..chunk {
                let bit = block_offset
                    .checked_add(i)
                    .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
                let byte_index = usize_from_u32(bit / 8);
                let mask = 1u8 << (bit % 8);
                let byte = new_buf
                    .get_mut(byte_index)
                    .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
                if (*byte & mask) == 0 {
                    return Err(CorruptKind::BlockGroupDescriptor(bg_id).into());
                }
                *byte &= !mask;
            }

            let block_bitmap_handle = self.get_block_bitmap_handle(bg_id);
            self.commit_block_bitmap_change(
                bg_id,
                bg,
                limit,
                chunk,
                false,
                block_bitmap_handle,
                &old_buf,
                &new_buf,
            )
            .await?;

            cur_block = cur_block
                .checked_add(u64::from(chunk))
                .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
            remaining = remaining
                .checked_sub(chunk)
                .ok_or(CorruptKind::BlockGroupDescriptor(bg_id))?;
        }
        Ok(())
    }

    #[maybe_async::maybe_async]
    async fn unlink_from_orphan_list_if_present(
        &self,
        target: InodeIndex,
        target_dtime: u32,
    ) -> Result<OrphanUnlink, Ext4Error> {
        const MAX_ORPHAN_WALK: usize = 1024;
        let sb = &self.0.superblock;
        let head = sb.last_orphan();
        let inodes_count = sb.inodes_count();
        if head == 0 || head > inodes_count {
            return Ok(OrphanUnlink::Untouched);
        }
        if head == target.get() {
            let next = checked_orphan_next(target_dtime, inodes_count)
                .unwrap_or(0);
            sb.set_last_orphan(next);
            if let Err(err) = sb.write(self).await {
                sb.set_last_orphan(head);
                return Err(err);
            }
            return Ok(OrphanUnlink::Head { old_head: head });
        }

        let mut visited = Vec::new();
        visited.push(head);
        let mut cur_raw = head;
        for _ in 0..MAX_ORPHAN_WALK {
            let Some(cur_idx) = InodeIndex::new(cur_raw) else {
                break;
            };
            let Ok(mut cur_inode) = Inode::read(self, cur_idx).await else {
                break;
            };
            let next_raw = cur_inode.dtime_val();
            if next_raw == 0 || next_raw > inodes_count {
                break;
            }
            if next_raw == target.get() {
                let after = checked_orphan_next(target_dtime, inodes_count)
                    .unwrap_or(0);
                cur_inode.set_dtime_val(after);
                if let Err(err) = cur_inode.write(self).await {
                    cur_inode.set_dtime_val(next_raw);
                    return Err(err);
                }
                return Ok(OrphanUnlink::Prev {
                    prev_idx: cur_idx,
                    old_dtime: next_raw,
                });
            }
            if visited.contains(&next_raw) {
                break;
            }
            visited.push(next_raw);
            cur_raw = next_raw;
        }
        Ok(OrphanUnlink::Untouched)
    }

    #[maybe_async::maybe_async]
    async fn restore_orphan_unlink(&self, undo: OrphanUnlink) {
        match undo {
            OrphanUnlink::Untouched => {}
            OrphanUnlink::Head { old_head } => {
                self.0.superblock.set_last_orphan(old_head);
                let _ = self.0.superblock.write(self).await;
            }
            OrphanUnlink::Prev {
                prev_idx,
                old_dtime,
            } => {
                if let Ok(mut prev) = Inode::read(self, prev_idx).await {
                    prev.set_dtime_val(old_dtime);
                    let _ = prev.write(self).await;
                }
            }
        }
    }

    /// Frees all blocks and deletes file.
    ///
    /// Persists the zeroed inode (with non-zero `i_dtime` and zeroed `i_block` /
    /// `i_file_acl` / `i_size` / `i_links_count`) before freeing any block so a
    /// crash or I/O error cannot leave a live inode referencing freed blocks.
    /// Unlinks `inode` from `s_last_orphan` first when present so stamping
    /// `i_dtime` cannot corrupt an active orphan linked list.
    ///
    /// # Errors
    /// If file blocks are corrupted in any way an error is returned.
    #[maybe_async::maybe_async]
    pub(crate) async fn delete_file(
        &self,
        mut inode: Inode,
    ) -> Result<(), Ext4Error> {
        let collected = FileBlocks::from_inode(&inode, self.clone())?
            .collect_all()
            .await?;
        let old_file_acl = inode.file_acl();
        let orig_dtime = inode.dtime_val();
        let dtime = deleted_inode_dtime(&inode);
        let orphan_undo = self
            .unlink_from_orphan_list_if_present(inode.index, orig_dtime)
            .await?;
        if let Err(err) = inode.zero_deleted(self, dtime).await {
            self.restore_orphan_unlink(orphan_undo).await;
            return Err(err);
        }
        let mut first_err = collected.free_all(self, inode.index).await.err();
        if old_file_acl != 0 {
            if let Err(err) =
                inode.release_xattr_block(self, old_file_acl).await
            {
                if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        self.free_inode(inode).await
    }

    /// Frees all blocks owned by an unlinked inode and marks it deleted.
    ///
    /// Callers must ensure no directory entry still references `inode`.
    ///
    /// # Errors
    /// Returns an error if freeing blocks, updating metadata, or clearing the
    /// inode bitmap fails.
    #[maybe_async::maybe_async]
    pub async fn delete_unlinked_inode(
        &self,
        inode: Inode,
    ) -> Result<(), Ext4Error> {
        self.delete_file(inode).await
    }

    /// Create a new inode of the given type, and return its index.
    #[maybe_async::maybe_async]
    pub async fn create_inode(
        &self,
        options: InodeCreationOptions,
    ) -> Result<Inode, Ext4Error> {
        // TODO: for the purposes of fscking during recovery, it is proper to write inode data, then mark as used
        let is_dir = matches!(options.file_type, FileType::Directory);
        let inode_index = self.alloc_inode(options.file_type).await?;
        match Inode::create(inode_index, options, self).await {
            Ok(inode) => Ok(inode),
            Err(err) => {
                let _ = self.free_inode_slot(inode_index, is_dir).await;
                Err(err)
            }
        }
    }

    /// Read the entire contents of a file into a `Vec<u8>`.
    ///
    /// Holes are filled with zero.
    ///
    /// Fails with `FileTooLarge` if the size of the file is too large
    /// to fit in a [`usize`].
    #[maybe_async::maybe_async]
    pub async fn read_inode_file(
        &self,
        inode: &Inode,
    ) -> Result<Vec<u8>, Ext4Error> {
        // Get the file size and initialize the output vector.
        let file_size_in_bytes = usize::try_from(inode.size_in_bytes())
            .map_err(|_| Ext4Error::FileTooLarge)?;
        let mut dst = vec![0; file_size_in_bytes];

        // Use `File` to read the data in chunks.
        let mut file = File::open_inode(self, inode.clone())?;
        let mut remaining = dst.as_mut();
        loop {
            let bytes_read = file.read_bytes(remaining).await?;
            if bytes_read == 0 {
                break;
            }
            remaining = &mut remaining[bytes_read..];
        }
        Ok(dst)
    }

    /// Follow a path to get an inode.
    #[maybe_async::maybe_async]
    pub async fn path_to_inode(
        &self,
        path: Path<'_>,
        follow: FollowSymlinks,
    ) -> Result<Inode, Ext4Error> {
        resolve::resolve_path(self, path, follow).await.map(|v| v.0)
    }

    /// Create a symbolic link at `path` pointing to `target`.
    ///
    /// # Errors
    /// See [`Dir::link`] for linking errors. Read-only filesystem cannot be written to.
    /// If an inode cannot be allocated an error is returned as well.
    #[maybe_async::maybe_async]
    pub async fn symlink(
        &self,
        parent_dir: &mut Dir,
        name: DirEntryName<'_>,
        target: PathBuf,
        uid: u32,
        gid: u32,
        time: Duration,
    ) -> Result<Inode, Ext4Error> {
        let mut inode = self
            .create_inode(InodeCreationOptions {
                file_type: FileType::Symlink,
                mode: InodeMode::S_IFLNK | InodeMode::from_bits_truncate(0o777),
                uid,
                gid,
                time,
                flags: InodeFlags::empty(),
            })
            .await?;
        if target.as_ref().len() <= 60 {
            // Fast symlink: store the target in the inode itself.
            let mut target_bytes = [0; 60];
            target_bytes[..target.as_ref().len()]
                .copy_from_slice(target.as_ref());
            inode.set_inline_data(target_bytes);
            inode.set_size_in_bytes(u64_from_usize(target.as_ref().len()));
            inode.set_flags(inode.flags().difference(InodeFlags::EXTENTS));
            if let Err(err) = inode.write(self).await {
                let _ = self.delete_file(inode).await;
                return Err(err);
            }
        } else {
            // Slow symlink: store the target in a data block.
            let target_bytes = target.as_ref();
            if let Err(err) = write_at(self, &mut inode, target_bytes, 0).await
            {
                let _ = self.delete_file(inode).await;
                return Err(err);
            }
        }
        if let Err(err) = parent_dir.link(name, &mut inode).await {
            let linked = matches!(
                parent_dir.get_entry(name).await,
                Ok(existing) if existing.index == inode.index
            );
            if !linked {
                let _ = self.delete_file(inode).await;
            }
            return Err(err);
        }
        Ok(inode)
    }

    /// List the extended attributes for `path`.
    #[maybe_async::maybe_async]
    pub async fn list_xattrs<'p, P>(
        &self,
        path: P,
    ) -> Result<Vec<Vec<u8>>, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        let path = path.try_into().map_err(|_| Ext4Error::MalformedPath)?;
        let inode = self.path_to_inode(path, FollowSymlinks::All).await?;
        inode.list_xattrs(self).await
    }

    /// Get an extended attribute from `path`.
    #[maybe_async::maybe_async]
    pub async fn get_xattr<'p, P, N>(
        &self,
        path: P,
        name: N,
    ) -> Result<Option<Vec<u8>>, Ext4Error>
    where
        P: TryInto<Path<'p>>,
        N: AsRef<[u8]>,
    {
        let path = path.try_into().map_err(|_| Ext4Error::MalformedPath)?;
        let inode = self.path_to_inode(path, FollowSymlinks::All).await?;
        inode.get_xattr(self, name).await
    }

    /// Set an extended attribute on `path`.
    #[maybe_async::maybe_async]
    pub async fn set_xattr<'p, P, N, V>(
        &self,
        path: P,
        name: N,
        value: V,
    ) -> Result<(), Ext4Error>
    where
        P: TryInto<Path<'p>>,
        N: AsRef<[u8]>,
        V: AsRef<[u8]>,
    {
        let path = path.try_into().map_err(|_| Ext4Error::MalformedPath)?;
        let mut inode = self.path_to_inode(path, FollowSymlinks::All).await?;
        inode.set_xattr(self, name, value).await
    }

    /// Remove an extended attribute from `path`.
    #[maybe_async::maybe_async]
    pub async fn remove_xattr<'p, P, N>(
        &self,
        path: P,
        name: N,
    ) -> Result<(), Ext4Error>
    where
        P: TryInto<Path<'p>>,
        N: AsRef<[u8]>,
    {
        let path = path.try_into().map_err(|_| Ext4Error::MalformedPath)?;
        let mut inode = self.path_to_inode(path, FollowSymlinks::All).await?;
        inode.remove_xattr(self, name).await
    }

    #[expect(unused)]
    /// Returns mmp object if available
    #[maybe_async::maybe_async]
    pub(crate) async fn mmp(&self) -> Result<Option<Mmp>, Ext4Error> {
        if !self
            .0
            .superblock
            .incompatible_features()
            .contains(IncompatibleFeatures::MULTIPLE_MOUNT_PROTECTION)
        {
            return Ok(None);
        }
        let mmp_block = self.0.superblock.mmp_block();
        if mmp_block == 0 {
            return Ok(None);
        }
        let block_data = self.read_block(mmp_block).await?;
        Ok(Some(Mmp::from_bytes(self, &block_data)?))
    }
}

/// These methods mirror the [`std::fs`][stdfs] API.
///
/// [stdfs]: https://doc.rust-lang.org/std/fs/index.html
impl Ext4 {
    /// Get the canonical, absolute form of a path with all intermediate
    /// components normalized and symbolic links resolved.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * `path` does not exist.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn canonicalize<'p, P>(
        &self,
        path: P,
    ) -> Result<PathBuf, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        let path = path.try_into().map_err(|_| Ext4Error::MalformedPath)?;
        resolve::resolve_path(self, path, FollowSymlinks::All)
            .await
            .map(|v| v.1)
    }

    /// Check if `path` exists.
    ///
    /// Returns `Ok(true)` if `path` exists, or `Ok(false)` if it does
    /// not exist.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn exists<'p, P>(&self, path: P) -> Result<bool, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        #[maybe_async::maybe_async]
        async fn inner(fs: &Ext4, path: Path<'_>) -> Result<bool, Ext4Error> {
            match fs.path_to_inode(path, FollowSymlinks::All).await {
                Ok(_) => Ok(true),
                Err(Ext4Error::NotFound) => Ok(false),
                Err(err) => Err(err),
            }
        }

        inner(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }

    /// Get [`Metadata`] for `path`.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * `path` does not exist.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn metadata<'p, P>(&self, path: P) -> Result<Metadata, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        #[maybe_async::maybe_async]
        async fn inner(
            fs: &Ext4,
            path: Path<'_>,
        ) -> Result<Metadata, Ext4Error> {
            let inode = fs.path_to_inode(path, FollowSymlinks::All).await?;
            Ok(inode.metadata())
        }

        inner(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }

    /// Open the file at `path`.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * `path` does not exist.
    /// * `path` is a directory or special file type.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn open<'p, P>(&self, path: P) -> Result<File, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        File::open(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }

    /// Read the entire contents of a file as raw bytes.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * `path` does not exist.
    /// * `path` is a directory or special file type.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn read<'p, P>(&self, path: P) -> Result<Vec<u8>, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        #[maybe_async::maybe_async]
        async fn inner(
            fs: &Ext4,
            path: Path<'_>,
        ) -> Result<Vec<u8>, Ext4Error> {
            let inode = fs.path_to_inode(path, FollowSymlinks::All).await?;

            if inode.file_type().is_dir() {
                return Err(Ext4Error::IsADirectory);
            }
            if !inode.file_type().is_regular_file() {
                return Err(Ext4Error::IsASpecialFile);
            }

            fs.read_inode_file(&inode).await
        }

        inner(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }

    /// Get an iterator over the entries in a directory.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * `path` does not exist.
    /// * `path` is not a directory.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn read_dir<'p, P>(&self, path: P) -> Result<ReadDir, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        #[maybe_async::maybe_async]
        async fn inner(
            fs: &Ext4,
            path: Path<'_>,
        ) -> Result<ReadDir, Ext4Error> {
            let inode = fs.path_to_inode(path, FollowSymlinks::All).await?;

            if !inode.file_type().is_dir() {
                return Err(Ext4Error::NotADirectory);
            }

            ReadDir::new(fs.clone(), &inode, path.into())
        }

        inner(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }

    /// Get the target of a symbolic link.
    ///
    /// The final component of `path` must be a symlink. If the path
    /// contains any symlinks in components prior to the end, they will
    /// be fully resolved as normal.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * The final component of `path` is not a symlink.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn read_link<'p, P>(&self, path: P) -> Result<PathBuf, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        #[maybe_async::maybe_async]
        async fn inner(
            fs: &Ext4,
            path: Path<'_>,
        ) -> Result<PathBuf, Ext4Error> {
            let inode = fs
                .path_to_inode(path, FollowSymlinks::ExcludeFinalComponent)
                .await?;
            inode.symlink_target(fs).await
        }

        inner(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }

    /// Read the entire contents of a file as a string.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * `path` does not exist.
    /// * `path` is a directory or special file type.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn read_to_string<'p, P>(
        &self,
        path: P,
    ) -> Result<String, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        #[maybe_async::maybe_async]
        async fn inner(fs: &Ext4, path: Path<'_>) -> Result<String, Ext4Error> {
            let content = fs.read(path).await?;
            String::from_utf8(content).map_err(|_| Ext4Error::NotUtf8)
        }

        inner(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }

    /// Get [`Metadata`] for `path`.
    ///
    /// If the final component of `path` is a symlink, information about
    /// the symlink itself will be returned, not the symlink's
    /// targets. Any other symlink components of `path` are resolved as
    /// normal.
    ///
    /// # Errors
    ///
    /// An error will be returned if:
    /// * `path` is not absolute.
    /// * `path` does not exist.
    ///
    /// This is not an exhaustive list of errors, see the
    /// [crate documentation](crate#errors).
    #[maybe_async::maybe_async]
    pub async fn symlink_metadata<'p, P>(
        &self,
        path: P,
    ) -> Result<Metadata, Ext4Error>
    where
        P: TryInto<Path<'p>>,
    {
        #[maybe_async::maybe_async]
        async fn inner(
            fs: &Ext4,
            path: Path<'_>,
        ) -> Result<Metadata, Ext4Error> {
            let inode = fs
                .path_to_inode(path, FollowSymlinks::ExcludeFinalComponent)
                .await?;
            Ok(inode.metadata())
        }

        inner(self, path.try_into().map_err(|_| Ext4Error::MalformedPath)?)
            .await
    }
}

impl Debug for Ext4 {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        // Exclude the reader field, which does not impl Debug. Even if
        // it did, it could be annoying to print out (e.g. if the reader
        // is a Vec it might contain many megabytes of data).
        f.debug_struct("Ext4")
            .field("superblock", &self.0.superblock)
            .field("block_group_descriptors", &self.0.block_group_descriptors)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "std")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_util::{load_test_disk1_rw, load_test_disk1_rw_no_fsck};
    use test_util::load_test_disk1;

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_load_errors() {
        // Not enough data.
        let err = Ext4::load(Box::new(vec![])).await.unwrap_err();
        assert!(matches!(err, Ext4Error::Io(_)));

        // Invalid superblock.
        let err = Ext4::load(Box::new(vec![0; 2048])).await.unwrap_err();
        assert_eq!(err, CorruptKind::SuperblockMagic);

        // Not enough data to read the block group descriptors.
        let mut fs_data = vec![0; 2048];
        fs_data[1024..2048]
            .copy_from_slice(include_bytes!("../test_data/raw_superblock.bin"));
        let err = Ext4::load(Box::new(fs_data.clone())).await.unwrap_err();
        assert!(matches!(err, Ext4Error::Io(_)));

        // Invalid block group descriptor checksum.
        fs_data.resize(3048usize, 0u8);
        let err = Ext4::load(Box::new(fs_data.clone())).await.unwrap_err();
        assert_eq!(err, CorruptKind::BlockGroupDescriptorChecksum(0));
    }

    /// Test that loading the data from
    /// https://github.com/nicholasbishop/ext4-view-rs/issues/280 does not
    /// panic.
    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_invalid_ext4_data() {
        // Fill in zeros for the first 1024 bytes, then add the test data.
        let mut data = vec![0; 1024];
        data.extend(include_bytes!("../test_data/not_ext4.bin"));

        let err = Ext4::load(Box::new(data)).await.unwrap_err();
        assert_eq!(err, CorruptKind::InvalidBlockSize);
    }

    fn block_read_error(
        block_index: FsBlockIndex,
        offset_within_block: u32,
        read_len: usize,
    ) -> CorruptKind {
        CorruptKind::BlockRead {
            block_index,
            original_block_index: block_index,
            offset_within_block,
            read_len,
        }
    }

    /// Test that reading from the first 1024 bytes of the file fails.
    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_read_from_block_first_1024() {
        let fs = load_test_disk1().await;
        let mut dst = vec![0; 1];
        let err = fs.read_from_block(0, 1023, &mut dst).await.unwrap_err();
        assert_eq!(err, block_read_error(0, 1023, 1),);
    }

    /// Test that reading past the last block of the file fails.
    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_read_from_block_past_file_end() {
        let fs = load_test_disk1().await;
        let mut dst = vec![0; 1024];
        let err = fs
            .read_from_block(999_999_999, 0, &mut dst)
            .await
            .unwrap_err();
        assert_eq!(err, block_read_error(999_999_999, 0, 1024),);
    }

    /// Test that reading at an offset >= the block size fails.
    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_read_from_block_invalid_offset() {
        let fs = load_test_disk1().await;
        let mut dst = vec![0; 1024];
        let err = fs.read_from_block(1, 1024, &mut dst).await.unwrap_err();
        assert_eq!(err, block_read_error(1, 1024, 1024),);
    }

    /// Test that reading past the end of the block fails.
    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_read_from_block_past_block_end() {
        let fs = load_test_disk1().await;
        let mut dst = vec![0; 25];
        let err = fs.read_from_block(1, 1000, &mut dst).await.unwrap_err();
        assert_eq!(err, block_read_error(1, 1000, 25),);
    }

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_path_to_inode() {
        let fs = load_test_disk1().await;

        let follow = FollowSymlinks::All;

        let inode = fs
            .path_to_inode(Path::try_from("/").unwrap(), follow)
            .await
            .unwrap();
        assert_eq!(inode.index.get(), 2);

        // Successful lookup.
        let res = fs
            .path_to_inode(Path::try_from("/empty_file").unwrap(), follow)
            .await;
        assert!(res.is_ok());

        // Successful lookup with a "." component.
        let res = fs
            .path_to_inode(Path::try_from("/./empty_file").unwrap(), follow)
            .await;
        assert!(res.is_ok());

        // Successful lookup with a ".." component.
        let inode = fs
            .path_to_inode(Path::try_from("/empty_dir/..").unwrap(), follow)
            .await
            .unwrap();
        assert_eq!(inode.index.get(), 2);

        // Successful lookup with symlink.
        let res = fs
            .path_to_inode(Path::try_from("/sym_simple").unwrap(), follow)
            .await;
        assert!(res.is_ok());

        // Error: not an absolute path.
        let res = fs
            .path_to_inode(Path::try_from("empty_file").unwrap(), follow)
            .await;
        assert!(res.is_err());

        // Error: invalid child of a valid directory.
        let res = fs
            .path_to_inode(
                Path::try_from("/empty_dir/does_not_exist").unwrap(),
                follow,
            )
            .await;
        assert!(res.is_err());

        // Error: attempted to lookup child of a regular file.
        let res = fs
            .path_to_inode(
                Path::try_from("/empty_file/does_not_exist").unwrap(),
                follow,
            )
            .await;
        assert!(res.is_err());

        // TODO: add deeper paths to the test disk and test here.
    }

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_inode_equivalence() {
        let fs = load_test_disk1().await;

        let mut inode = fs
            .path_to_inode(
                Path::try_from("/empty_file").unwrap(),
                FollowSymlinks::All,
            )
            .await
            .unwrap();
        let data = inode.inode_data.clone();
        inode.update_inode_data(&fs);
        assert_eq!(inode.inode_data, data);
    }

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_block_modification() {
        // Modify a block and check that the change is visible when reading the block again.
        let fs = load_test_disk1_rw_no_fsck().await;
        let block_index = 100;
        let offset_within_block = 0;
        let mut data = vec![5; 4];
        fs.write_to_block(block_index, offset_within_block, &data)
            .await
            .unwrap();
        fs.read_from_block(block_index, offset_within_block, &mut data)
            .await
            .unwrap();
        assert_eq!(data, [5; 4]);
    }

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_bg_free_blocks_matches_bitmap_and_rejects_double_free() {
        let fs = load_test_disk1_rw().await;
        let bg_id = 0u32;
        let bg = fs.get_block_group_descriptor(bg_id);
        let limit = fs.blocks_in_block_group(bg_id);
        let block_size = fs.0.superblock.block_size().to_usize();
        let inode = InodeIndex::new(2).unwrap();

        let b0 = fs.alloc_block(inode).await.unwrap();
        let run = fs
            .alloc_contiguous_blocks(inode, NonZeroU32::new(3).unwrap())
            .await
            .unwrap();
        let mut bitmap = vec![0u8; block_size];
        fs.read_from_block(bg.block_bitmap_block(), 0, &mut bitmap)
            .await
            .unwrap();
        assert_eq!(
            bg.free_blocks_count(),
            count_free_bitmap_bits(&bitmap, limit)
        );

        let sb_before_free = fs.0.superblock.free_blocks_count();
        fs.free_block(b0).await.unwrap();
        let double_free = fs.free_block(b0).await.unwrap_err();
        assert!(matches!(
            double_free,
            Ext4Error::Corrupt(CorruptKind::BlockGroupDescriptor(0))
        ));
        assert_eq!(fs.0.superblock.free_blocks_count(), sb_before_free + 1);

        fs.free_blocks(run, NonZeroU32::new(3).unwrap())
            .await
            .unwrap();
        fs.read_from_block(bg.block_bitmap_block(), 0, &mut bitmap)
            .await
            .unwrap();
        assert_eq!(
            bg.free_blocks_count(),
            count_free_bitmap_bits(&bitmap, limit)
        );
    }

    #[maybe_async::test(
        feature = "sync",
        async(not(feature = "sync"), tokio::test)
    )]
    async fn test_alloc_block_rejects_corrupt_bg_free_blocks_count() {
        let fs = load_test_disk1_rw_no_fsck().await;
        let bg = fs.get_block_group_descriptor(0);
        // Simulate e2fsck's observed u32::MAX - 2 (4294967293) descriptor count.
        bg.set_free_blocks_count(u32::MAX - 2);
        let err = fs
            .alloc_block(InodeIndex::new(2).unwrap())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            Ext4Error::Corrupt(CorruptKind::BlockGroupDescriptor(0))
        ));
        assert_eq!(bg.free_blocks_count(), u32::MAX - 2);
    }

    #[cfg(all(feature = "std", not(feature = "sync")))]
    #[tokio::test]
    async fn test_commit_block_bitmap_change_rolls_back_on_write_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering as StdOrdering};
        use std::sync::{Arc, Mutex};

        struct FaultWriter {
            data: Arc<Mutex<Vec<u8>>>,
            write_count: Arc<AtomicUsize>,
            fail_on_write: Arc<AtomicUsize>,
        }

        #[cfg_attr(
            not(feature = "multi-threaded"),
            async_trait::async_trait(?Send)
        )]
        #[cfg_attr(feature = "multi-threaded", async_trait::async_trait)]
        impl Ext4Write for FaultWriter {
            async fn write(
                &self,
                start_byte: u64,
                src: &[u8],
            ) -> Result<(), crate::error::BoxedError> {
                let n = self.write_count.fetch_add(1, StdOrdering::SeqCst) + 1;
                if n == self.fail_on_write.load(StdOrdering::SeqCst) {
                    return Err(Box::new(std::io::Error::other(
                        "injected write fault",
                    )));
                }
                let mut g = self.data.lock().unwrap();
                let start = usize::try_from(start_byte).unwrap();
                g[start..start + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let (_, base_arc) =
            crate::test_util::load_compressed_filesystem_rw("test_disk1.bin.zst")
                .await;
        let base = base_arc.lock().unwrap().clone();

        // Test alloc_block rollback when bitmap (1), bg (2), or superblock (3) write fails.
        for fail_step in [1usize, 2, 3] {
            let data = Arc::new(Mutex::new(base.clone()));
            let write_count = Arc::new(AtomicUsize::new(0));
            let fail_on_write = Arc::new(AtomicUsize::new(fail_step));
            let fs = Ext4::load_with_writer(
                Box::new(crate::test_util::MemRw(data.clone())),
                Some(Box::new(FaultWriter {
                    data: data.clone(),
                    write_count: write_count.clone(),
                    fail_on_write: fail_on_write.clone(),
                })),
            )
            .await
            .unwrap();
            let bg = fs.get_block_group_descriptor(0);
            let bg_before = bg.free_blocks_count();
            let sb_before = fs.0.superblock.free_blocks_count();
            let bm_start = usize::try_from(
                bg.block_bitmap_block() * fs.0.superblock.block_size().to_u64(),
            )
            .unwrap();
            let bm_len = fs.0.superblock.block_size().to_usize();
            let bg_start = usize::try_from(
                BlockGroupDescriptor::get_start_byte(&fs.0.superblock, 0)
                    .unwrap(),
            )
            .unwrap();
            let bg_len = usize::from(
                fs.0.superblock.block_group_descriptor_size(),
            );
            let bm_before =
                data.lock().unwrap()[bm_start..bm_start + bm_len].to_vec();
            let bg_bytes_before =
                data.lock().unwrap()[bg_start..bg_start + bg_len].to_vec();

            assert!(fs.alloc_block(InodeIndex::new(2).unwrap()).await.is_err());
            assert_eq!(bg.free_blocks_count(), bg_before, "alloc step {fail_step}");
            assert_eq!(
                fs.0.superblock.free_blocks_count(),
                sb_before,
                "alloc step {fail_step}"
            );
            assert_eq!(
                &data.lock().unwrap()[bm_start..bm_start + bm_len],
                bm_before.as_slice(),
                "alloc bitmap step {fail_step}"
            );
            assert_eq!(
                &data.lock().unwrap()[bg_start..bg_start + bg_len],
                bg_bytes_before.as_slice(),
                "alloc bg step {fail_step}"
            );
        }

        // Test free_blocks rollback when bitmap (1), bg (2), or superblock (3) write fails.
        let (seed_fs, seed_arc) =
            crate::test_util::load_compressed_filesystem_rw("test_disk1.bin.zst")
                .await;
        let allocated = seed_fs
            .alloc_block(InodeIndex::new(2).unwrap())
            .await
            .unwrap();
        let alloc_base = seed_arc.lock().unwrap().clone();
        for fail_step in [1usize, 2, 3] {
            let data = Arc::new(Mutex::new(alloc_base.clone()));
            let write_count = Arc::new(AtomicUsize::new(0));
            let fail_on_write = Arc::new(AtomicUsize::new(fail_step));
            let fs = Ext4::load_with_writer(
                Box::new(crate::test_util::MemRw(data.clone())),
                Some(Box::new(FaultWriter {
                    data: data.clone(),
                    write_count: write_count.clone(),
                    fail_on_write: fail_on_write.clone(),
                })),
            )
            .await
            .unwrap();
            let bg = fs.get_block_group_descriptor(0);
            let bg_before = bg.free_blocks_count();
            let sb_before = fs.0.superblock.free_blocks_count();
            let bm_start = usize::try_from(
                bg.block_bitmap_block() * fs.0.superblock.block_size().to_u64(),
            )
            .unwrap();
            let bm_len = fs.0.superblock.block_size().to_usize();
            let bg_start = usize::try_from(
                BlockGroupDescriptor::get_start_byte(&fs.0.superblock, 0)
                    .unwrap(),
            )
            .unwrap();
            let bg_len = usize::from(
                fs.0.superblock.block_group_descriptor_size(),
            );
            let bm_before =
                data.lock().unwrap()[bm_start..bm_start + bm_len].to_vec();
            let bg_bytes_before =
                data.lock().unwrap()[bg_start..bg_start + bg_len].to_vec();

            assert!(fs.free_block(allocated).await.is_err());
            assert_eq!(bg.free_blocks_count(), bg_before, "free step {fail_step}");
            assert_eq!(
                fs.0.superblock.free_blocks_count(),
                sb_before,
                "free step {fail_step}"
            );
            assert_eq!(
                &data.lock().unwrap()[bm_start..bm_start + bm_len],
                bm_before.as_slice(),
                "free bitmap step {fail_step}"
            );
            assert_eq!(
                &data.lock().unwrap()[bg_start..bg_start + bg_len],
                bg_bytes_before.as_slice(),
                "free bg step {fail_step}"
            );
        }
    }

    #[cfg(all(feature = "std", not(feature = "sync")))]
    #[tokio::test]
    async fn test_delete_file_sets_nonzero_dtime_and_tracks_used_dirs_count() {
        let (fs, raw_arc) =
            crate::test_util::load_compressed_filesystem_rw("test_disk1.bin.zst")
                .await;
        let bg_count = fs.0.superblock.num_block_groups();
        let initial_bg_free: Vec<u32> = (0..bg_count)
            .map(|i| fs.get_block_group_descriptor(i).free_blocks_count())
            .collect();
        let initial_bg_dirs: Vec<u32> = (0..bg_count)
            .map(|i| fs.get_block_group_descriptor(i).used_dirs_count())
            .collect();
        let initial_sb_free_blocks = fs.0.superblock.free_blocks_count();
        let initial_sb_free_inodes = fs.0.superblock.free_inodes_count();
        let bs = fs.0.superblock.block_size().to_u64();
        let bs_usize = fs.0.superblock.block_size().to_usize();
        let inode_size = usize::from(fs.0.superblock.inode_size());

        // Case 1: zero-timestamp file falls back to dtime = 1 and frees
        // depth-1 extent metadata + data blocks cleanly.
        let mut f_zero = fs
            .create_inode(InodeCreationOptions {
                file_type: FileType::Regular,
                mode: InodeMode::S_IFREG
                    | InodeMode::S_IRUSR
                    | InodeMode::S_IWUSR,
                uid: 0,
                gid: 0,
                time: Duration::from_secs(0),
                flags: InodeFlags::empty(),
            })
            .await
            .unwrap();
        let f_zero_id = f_zero.index;
        let payload = vec![0x5au8; bs_usize];
        for blk in [0u64, 2, 4, 6, 8] {
            write_at(&fs, &mut f_zero, &payload, blk * bs)
                .await
                .unwrap();
        }
        // Overwrite an existing block and truncate before deleting.
        let overwrite = vec![0xa5u8; bs_usize];
        write_at(&fs, &mut f_zero, &overwrite, 4 * bs)
            .await
            .unwrap();
        let mut file_handle = File::open_inode(&fs, f_zero).unwrap();
        file_handle.truncate(3 * bs).await.unwrap();
        fs.delete_file(file_handle.into_inode()).await.unwrap();

        let (blk, off) = crate::inode::get_inode_location(&fs, f_zero_id)
            .unwrap();
        let pos = usize::try_from(blk * bs + u64::from(off)).unwrap();
        let raw_slot = raw_arc.lock().unwrap()[pos..pos + inode_size].to_vec();
        assert_eq!(u16::from_le_bytes([raw_slot[0], raw_slot[1]]), 0);
        assert_eq!(u16::from_le_bytes([raw_slot[0x1a], raw_slot[0x1b]]), 0);
        assert_eq!(
            u32::from_le_bytes([
                raw_slot[0x14],
                raw_slot[0x15],
                raw_slot[0x16],
                raw_slot[0x17],
            ]),
            1
        );

        // Case 2: non-zero timestamp is preserved in i_dtime on deletion.
        let expected_dtime = 1_700_000_000u32;
        let f_ts = fs
            .create_inode(InodeCreationOptions {
                file_type: FileType::Regular,
                mode: InodeMode::S_IFREG
                    | InodeMode::S_IRUSR
                    | InodeMode::S_IWUSR,
                uid: 0,
                gid: 0,
                time: Duration::from_secs(u64::from(expected_dtime)),
                flags: InodeFlags::empty(),
            })
            .await
            .unwrap();
        let f_ts_id = f_ts.index;
        fs.delete_file(f_ts).await.unwrap();
        let (blk, off) = crate::inode::get_inode_location(&fs, f_ts_id)
            .unwrap();
        let pos = usize::try_from(blk * bs + u64::from(off)).unwrap();
        let raw_slot = raw_arc.lock().unwrap()[pos..pos + inode_size].to_vec();
        assert_eq!(
            u32::from_le_bytes([
                raw_slot[0x14],
                raw_slot[0x15],
                raw_slot[0x16],
                raw_slot[0x17],
            ]),
            expected_dtime
        );

        // Case 3: directory creation and deletion preserve used_dirs_count and
        // set non-zero dtime on the deleted directory inode.
        let dir_inode = fs
            .create_inode(InodeCreationOptions {
                file_type: FileType::Directory,
                mode: InodeMode::S_IFDIR
                    | InodeMode::S_IRWXU
                    | InodeMode::S_IRGRP
                    | InodeMode::S_IXGRP,
                uid: 0,
                gid: 0,
                time: Duration::from_secs(1_700_000_123),
                flags: InodeFlags::empty(),
            })
            .await
            .unwrap();
        let dir_id = dir_inode.index;
        let (dir_bg, _) =
            get_inode_block_group_location(&fs.0.superblock, dir_id).unwrap();
        assert_eq!(
            fs.get_block_group_descriptor(dir_bg).used_dirs_count(),
            initial_bg_dirs[usize_from_u32(dir_bg)] + 1
        );
        let dir = Dir::init(fs.clone(), dir_inode, InodeIndex::new(2).unwrap())
            .await
            .unwrap();
        fs.delete_file(dir.inode().clone()).await.unwrap();

        let (blk, off) = crate::inode::get_inode_location(&fs, dir_id).unwrap();
        let pos = usize::try_from(blk * bs + u64::from(off)).unwrap();
        let raw_slot = raw_arc.lock().unwrap()[pos..pos + inode_size].to_vec();
        assert_eq!(
            u32::from_le_bytes([
                raw_slot[0x14],
                raw_slot[0x15],
                raw_slot[0x16],
                raw_slot[0x17],
            ]),
            1_700_000_123
        );

        for i in 0..bg_count {
            assert_eq!(
                fs.get_block_group_descriptor(i).free_blocks_count(),
                initial_bg_free[usize_from_u32(i)],
                "bg {i} free blocks leaked"
            );
            assert_eq!(
                fs.get_block_group_descriptor(i).used_dirs_count(),
                initial_bg_dirs[usize_from_u32(i)],
                "bg {i} used_dirs_count drifted"
            );
        }
        assert_eq!(fs.0.superblock.free_blocks_count(), initial_sb_free_blocks);
        assert_eq!(fs.0.superblock.free_inodes_count(), initial_sb_free_inodes);
    }

    #[cfg(all(feature = "std", not(feature = "sync")))]
    #[tokio::test]
    async fn test_inode_alloc_free_rollback_on_write_failures() {
        use std::sync::atomic::{AtomicUsize, Ordering as StdOrdering};
        use std::sync::{Arc, Mutex};

        struct FaultWriter {
            data: Arc<Mutex<Vec<u8>>>,
            write_count: Arc<AtomicUsize>,
            fail_on_write: Arc<AtomicUsize>,
        }

        #[cfg_attr(
            not(feature = "multi-threaded"),
            async_trait::async_trait(?Send)
        )]
        #[cfg_attr(feature = "multi-threaded", async_trait::async_trait)]
        impl Ext4Write for FaultWriter {
            async fn write(
                &self,
                start_byte: u64,
                src: &[u8],
            ) -> Result<(), crate::error::BoxedError> {
                let n = self.write_count.fetch_add(1, StdOrdering::SeqCst) + 1;
                if n == self.fail_on_write.load(StdOrdering::SeqCst) {
                    return Err(Box::new(std::io::Error::other(
                        "injected inode metadata fault",
                    )));
                }
                let mut g = self.data.lock().unwrap();
                let start = usize::try_from(start_byte).unwrap();
                g[start..start + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let (_, base_arc) =
            crate::test_util::load_compressed_filesystem_rw("test_disk1.bin.zst")
                .await;
        let base = base_arc.lock().unwrap().clone();

        for fail_step in [1usize, 2, 3] {
            let data = Arc::new(Mutex::new(base.clone()));
            let fs = Ext4::load_with_writer(
                Box::new(crate::test_util::MemRw(data.clone())),
                Some(Box::new(FaultWriter {
                    data: data.clone(),
                    write_count: Arc::new(AtomicUsize::new(0)),
                    fail_on_write: Arc::new(AtomicUsize::new(fail_step)),
                })),
            )
            .await
            .unwrap();
            let bg = fs.get_block_group_descriptor(0);
            let fi_before = bg.free_inodes_count();
            let ud_before = bg.used_dirs_count();
            let sb_before = fs.0.superblock.free_inodes_count();

            assert!(fs.alloc_inode(FileType::Directory).await.is_err());
            assert_eq!(bg.free_inodes_count(), fi_before, "alloc step {fail_step}");
            assert_eq!(bg.used_dirs_count(), ud_before, "alloc step {fail_step}");
            assert_eq!(
                fs.0.superblock.free_inodes_count(),
                sb_before,
                "alloc step {fail_step}"
            );
        }

        let (seed_fs, seed_arc) =
            crate::test_util::load_compressed_filesystem_rw("test_disk1.bin.zst")
                .await;
        let dir_id = seed_fs.alloc_inode(FileType::Directory).await.unwrap();
        let (dir_bg, _) =
            get_inode_block_group_location(&seed_fs.0.superblock, dir_id)
                .unwrap();
        let alloc_base = seed_arc.lock().unwrap().clone();

        for fail_step in [1usize, 2, 3] {
            let data = Arc::new(Mutex::new(alloc_base.clone()));
            let fs = Ext4::load_with_writer(
                Box::new(crate::test_util::MemRw(data.clone())),
                Some(Box::new(FaultWriter {
                    data: data.clone(),
                    write_count: Arc::new(AtomicUsize::new(0)),
                    fail_on_write: Arc::new(AtomicUsize::new(fail_step)),
                })),
            )
            .await
            .unwrap();
            let bg = fs.get_block_group_descriptor(dir_bg);
            let fi_before = bg.free_inodes_count();
            let ud_before = bg.used_dirs_count();
            let sb_before = fs.0.superblock.free_inodes_count();

            assert!(fs.free_inode_slot(dir_id, true).await.is_err());
            assert_eq!(bg.free_inodes_count(), fi_before, "free step {fail_step}");
            assert_eq!(bg.used_dirs_count(), ud_before, "free step {fail_step}");
            assert_eq!(
                fs.0.superblock.free_inodes_count(),
                sb_before,
                "free step {fail_step}"
            );
        }
    }

    #[test]
    fn test_checked_deleted_dtime_and_orphan_next_bounds() {
        assert_eq!(checked_deleted_dtime(0, 0), 1);
        assert_eq!(checked_deleted_dtime(0, 42), 42);
        assert_eq!(checked_deleted_dtime(99, 42), 99);
        assert_eq!(checked_deleted_dtime(u64::MAX, 0), u32::MAX);
        assert_eq!(checked_deleted_dtime(0, u64::MAX), u32::MAX);

        assert_eq!(checked_orphan_next(0, 100), Some(0));
        assert_eq!(checked_orphan_next(100, 100), Some(100));
        assert_eq!(checked_orphan_next(101, 100), None);
        assert_eq!(checked_orphan_next(u32::MAX, 100), None);
    }

    #[tokio::test]
    async fn test_delete_file_unlinks_orphan_list_and_preserves_nonzero_dtime() {
        let (fs, raw_arc) =
            crate::test_util::load_compressed_filesystem_rw("test_disk1.bin.zst")
                .await;
        let bs = fs.0.superblock.block_size().to_u64();
        let inode_size = usize::from(fs.0.superblock.inode_size());
        let initial_sb_free_inodes = fs.0.superblock.free_inodes_count();

        let mk = |t: u64| InodeCreationOptions {
            file_type: FileType::Regular,
            mode: InodeMode::S_IFREG | InodeMode::S_IRUSR | InodeMode::S_IWUSR,
            uid: 0,
            gid: 0,
            time: Duration::from_secs(t),
            flags: InodeFlags::empty(),
        };
        let mut head = fs.create_inode(mk(1_700_000_001)).await.unwrap();
        let mut mid = fs.create_inode(mk(1_700_000_002)).await.unwrap();
        let mut tail = fs.create_inode(mk(0)).await.unwrap();

        // Build orphan list: head -> mid -> tail -> 0.
        head.set_dtime_val(mid.index.get());
        head.write(&fs).await.unwrap();
        mid.set_dtime_val(tail.index.get());
        mid.write(&fs).await.unwrap();
        tail.set_dtime_val(0);
        tail.write(&fs).await.unwrap();
        fs.0.superblock.set_last_orphan(head.index.get());
        fs.0.superblock.write(&fs).await.unwrap();

        let head_id = head.index;
        let tail_id = tail.index;

        // Unlink middle orphan first: head.dtime must advance to tail.
        fs.delete_file(mid).await.unwrap();
        assert_eq!(fs.0.superblock.last_orphan(), head_id.get());
        assert_eq!(
            Inode::read(&fs, head_id).await.unwrap().dtime_val(),
            tail_id.get()
        );

        // Unlink head orphan: s_last_orphan must advance to tail.
        fs.delete_file(Inode::read(&fs, head_id).await.unwrap())
            .await
            .unwrap();
        assert_eq!(fs.0.superblock.last_orphan(), tail_id.get());

        // Unlink tail orphan: s_last_orphan must become 0 and tail dtime = 1.
        fs.delete_file(Inode::read(&fs, tail_id).await.unwrap())
            .await
            .unwrap();
        assert_eq!(fs.0.superblock.last_orphan(), 0);
        assert_eq!(fs.0.superblock.free_inodes_count(), initial_sb_free_inodes);

        let (blk, off) = crate::inode::get_inode_location(&fs, tail_id)
            .unwrap();
        let pos = usize::try_from(blk * bs + u64::from(off)).unwrap();
        let raw_slot = raw_arc.lock().unwrap()[pos..pos + inode_size].to_vec();
        assert_eq!(
            u32::from_le_bytes([
                raw_slot[0x14],
                raw_slot[0x15],
                raw_slot[0x16],
                raw_slot[0x17],
            ]),
            1
        );
    }

    #[cfg(all(feature = "std", not(feature = "sync")))]
    #[tokio::test]
    async fn test_delete_file_zeroes_inode_before_freeing_blocks_and_continues()
    {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as StdOrdering};
        use std::sync::{Arc, Mutex};

        struct DeleteFaultWriter {
            data: Arc<Mutex<Vec<u8>>>,
            active: Arc<AtomicBool>,
            write_count: Arc<AtomicUsize>,
            fail_on_write: usize,
        }

        #[cfg_attr(
            not(feature = "multi-threaded"),
            async_trait::async_trait(?Send)
        )]
        #[cfg_attr(feature = "multi-threaded", async_trait::async_trait)]
        impl Ext4Write for DeleteFaultWriter {
            async fn write(
                &self,
                start_byte: u64,
                src: &[u8],
            ) -> Result<(), crate::error::BoxedError> {
                if self.active.load(StdOrdering::SeqCst) {
                    let n =
                        self.write_count.fetch_add(1, StdOrdering::SeqCst) + 1;
                    if n == self.fail_on_write {
                        return Err(Box::new(std::io::Error::other(
                            "injected delete block-free fault",
                        )));
                    }
                }
                let mut g = self.data.lock().unwrap();
                let start = usize::try_from(start_byte).unwrap();
                g[start..start + src.len()].copy_from_slice(src);
                Ok(())
            }
        }

        let (_, base_arc) =
            crate::test_util::load_compressed_filesystem_rw("test_disk1.bin.zst")
                .await;
        let data = Arc::new(Mutex::new(base_arc.lock().unwrap().clone()));
        let active = Arc::new(AtomicBool::new(false));
        let write_count = Arc::new(AtomicUsize::new(0));
        let fs = Ext4::load_with_writer(
            Box::new(crate::test_util::MemRw(data.clone())),
            Some(Box::new(DeleteFaultWriter {
                data: data.clone(),
                active: active.clone(),
                write_count: write_count.clone(),
                fail_on_write: 2,
            })),
        )
        .await
        .unwrap();

        let bs = fs.0.superblock.block_size().to_u64();
        let bs_usize = fs.0.superblock.block_size().to_usize();
        let inode_size = usize::from(fs.0.superblock.inode_size());
        let mut f = fs
            .create_inode(InodeCreationOptions {
                file_type: FileType::Regular,
                mode: InodeMode::S_IFREG
                    | InodeMode::S_IRUSR
                    | InodeMode::S_IWUSR,
                uid: 0,
                gid: 0,
                time: Duration::from_secs(1_700_000_500),
                flags: InodeFlags::empty(),
            })
            .await
            .unwrap();
        let payload = vec![0x33u8; bs_usize];
        for blk in [0u64, 2] {
            write_at(&fs, &mut f, &payload, blk * bs).await.unwrap();
        }
        let fid = f.index;

        // Fail write #2 (first block-bitmap update after zero_deleted write #1).
        active.store(true, StdOrdering::SeqCst);
        let res = fs.delete_file(f).await;
        active.store(false, StdOrdering::SeqCst);
        assert!(res.is_err());

        // Write #1 already zeroed the inode with non-zero dtime, AND delete_file
        // continued trying to free the remaining extent range (> 2 writes).
        assert!(write_count.load(StdOrdering::SeqCst) > 2);
        let (blk, off) = crate::inode::get_inode_location(&fs, fid).unwrap();
        let pos = usize::try_from(blk * bs + u64::from(off)).unwrap();
        let raw_slot = data.lock().unwrap()[pos..pos + inode_size].to_vec();
        assert_eq!(u16::from_le_bytes([raw_slot[0], raw_slot[1]]), 0);
        assert_eq!(u16::from_le_bytes([raw_slot[0x1a], raw_slot[0x1b]]), 0);
        assert_eq!(
            u32::from_le_bytes([
                raw_slot[0x14],
                raw_slot[0x15],
                raw_slot[0x16],
                raw_slot[0x17],
            ]),
            1_700_000_500
        );
    }
}
