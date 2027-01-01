use crate::block_index::{FileBlockIndex, FsBlockIndex};
use crate::features::FilesystemFeature;
use crate::inode::InodeIndex;
use crate::{Ext4, Ext4Error, IncompatibleFeatures, Inode, InodeFlags};
use alloc::vec::Vec;

pub(crate) mod block_map;
pub(crate) mod extent_tree;
mod utils;

pub(crate) enum CollectedFileBlocks {
    BlockMap {
        data: Vec<FsBlockIndex>,
        metadata: Vec<FsBlockIndex>,
    },
    ExtentTree {
        data: Vec<(FsBlockIndex, u32)>,
        metadata: Vec<FsBlockIndex>,
    },
}

impl CollectedFileBlocks {
    /// Frees every collected data and metadata block, recording the first error
    /// instead of aborting early so a single failure cannot leak remaining blocks.
    #[maybe_async::maybe_async]
    pub(crate) async fn free_all(
        self,
        ext4: &Ext4,
        inode: InodeIndex,
    ) -> Result<(), Ext4Error> {
        let mut first_err = None;
        match self {
            Self::BlockMap { data, metadata } => {
                for block in data.into_iter().chain(metadata) {
                    if let Err(err) = ext4.free_block(block).await {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
            Self::ExtentTree { data, metadata } => {
                if let Err(err) =
                    utils::free_freed_ranges(ext4, inode, data).await
                {
                    first_err = Some(err);
                }
                for block in metadata {
                    if let Err(err) = ext4.free_block(block).await {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                    }
                }
            }
        }
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

pub(crate) enum FileBlocks {
    BlockMap(block_map::BlockMap),
    ExtentTree(extent_tree::ExtentTree),
}

impl FileBlocks {
    pub(crate) fn initialize(
        inode: &Inode,
        ext4: Ext4,
    ) -> Result<Self, Ext4Error> {
        if inode.flags().contains(InodeFlags::EXTENTS) {
            Ok(Self::ExtentTree(extent_tree::ExtentTree::initialize(
                inode, ext4,
            )?))
        } else {
            Ok(Self::BlockMap(block_map::BlockMap::initialize(ext4)))
        }
    }

    pub(crate) fn from_inode(
        inode: &Inode,
        ext4: Ext4,
    ) -> Result<Self, Ext4Error> {
        if inode.flags().contains(InodeFlags::EXTENTS) {
            Ok(Self::ExtentTree(extent_tree::ExtentTree::from_inode(
                inode, ext4,
            )?))
        } else {
            Ok(Self::BlockMap(block_map::BlockMap::from_inode(inode, ext4)))
        }
    }

    pub(crate) fn to_bytes(&self) -> Result<[u8; 60], Ext4Error> {
        match self {
            Self::ExtentTree(extent_tree) => extent_tree.to_bytes(),
            Self::BlockMap(block_map) => Ok(block_map.to_bytes()),
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn get_block(
        &self,
        block_index: FileBlockIndex,
    ) -> Result<FsBlockIndex, Ext4Error> {
        match self {
            Self::ExtentTree(extent_tree) => {
                let Some(extent) = extent_tree.find_extent(block_index).await?
                else {
                    return Ok(0);
                };
                if !extent.is_initialized {
                    return Ok(0);
                }
                extent_tree.get_block(block_index).await
            }
            Self::BlockMap(block_map) => block_map.get_block(block_index).await,
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn collect_all(
        &self,
    ) -> Result<CollectedFileBlocks, Ext4Error> {
        match self {
            Self::ExtentTree(extent_tree) => {
                let (data, metadata) = extent_tree.collect_all_blocks().await?;
                Ok(CollectedFileBlocks::ExtentTree { data, metadata })
            }
            Self::BlockMap(block_map) => {
                let (data, metadata) = block_map.collect_all_blocks().await?;
                Ok(CollectedFileBlocks::BlockMap { data, metadata })
            }
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn free_all(&self) -> Result<(), Ext4Error> {
        match self {
            Self::ExtentTree(extent_tree) => extent_tree.free_all().await,
            Self::BlockMap(block_map) => block_map.free_all().await,
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn write_at(
        &mut self,
        inode: &mut Inode,
        buf: &[u8],
        offset: u64,
    ) -> Result<usize, Ext4Error> {
        if inode.flags().contains(InodeFlags::IMMUTABLE) {
            return Err(Ext4Error::Readonly);
        }

        match self {
            Self::ExtentTree(extent_tree) => {
                extent_tree.write_at(inode, buf, offset).await
            }
            Self::BlockMap(block_map) => {
                block_map.write_at(inode, buf, offset).await
            }
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn truncate(
        &mut self,
        inode: &mut Inode,
        new_size: u64,
    ) -> Result<(), Ext4Error> {
        match self {
            Self::ExtentTree(extent_tree) => {
                extent_tree.truncate(inode, new_size).await
            }
            Self::BlockMap(block_map) => {
                block_map.truncate(inode, new_size).await
            }
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn claim_uninitialized_blocks(
        &mut self,
        inode: &mut Inode,
        start_block: u32,
        num_blocks: u32,
    ) -> Result<(), Ext4Error> {
        if inode.flags().contains(InodeFlags::IMMUTABLE) {
            return Err(Ext4Error::Readonly);
        }

        match self {
            Self::ExtentTree(extent_tree) => {
                extent_tree
                    .claim_uninitialized_blocks(inode, start_block, num_blocks)
                    .await
            }
            Self::BlockMap(_) => Err(Ext4Error::UnsupportedOperation(
                FilesystemFeature::Incompatible(IncompatibleFeatures::EXTENTS),
            )),
        }
    }

    #[maybe_async::maybe_async]
    pub(crate) async fn free_uninitialized_blocks(
        &mut self,
        inode: &mut Inode,
        start_block: u32,
        num_blocks: u32,
    ) -> Result<(), Ext4Error> {
        if inode.flags().contains(InodeFlags::IMMUTABLE) {
            return Err(Ext4Error::Readonly);
        }

        match self {
            Self::ExtentTree(extent_tree) => {
                extent_tree
                    .free_uninitialized_blocks(inode, start_block, num_blocks)
                    .await
            }
            Self::BlockMap(_) => Err(Ext4Error::UnsupportedOperation(
                FilesystemFeature::Incompatible(IncompatibleFeatures::EXTENTS),
            )),
        }
    }
}
