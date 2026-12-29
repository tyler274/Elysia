//! FAT32 filesystem driver.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec,
    vec::Vec,
};
use async_trait::async_trait;
use bpb::BiosParameterBlock;
use core::{
    cmp::min,
    fmt::Display,
    ops::{Add, Mul},
};
use dir::Fat32DirNode;
use elysia_core::{
    CpuOps,
    error::{FsError, Result},
};
use fat::{Fat, FatEntry};
use log::warn;
use sync::mutex::Mutex;
use vfs::{FileType, Filesystem, Inode, InodeId, attr::FileAttr, blk::buffer::BlockBuffer};

mod bpb;
mod dir;
mod fat;
mod file;
mod reader;

pub use dir::{
    duration_to_fat_datetime, encode_lfn_entries, generate_short_name, parse_fat_volume_label,
    short_name_83_checksum, validate_fat_name,
};

/// A logical sector number on a FAT32 volume.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sector(u32);

impl Mul<usize> for Sector {
    type Output = Sector;

    fn mul(self, rhs: usize) -> Self::Output {
        Self(self.0 * rhs as u32)
    }
}

impl Add<Sector> for Sector {
    type Output = Sector;

    fn add(self, rhs: Sector) -> Self::Output {
        Self(self.0 + rhs.0)
    }
}

impl Sector {
    /// Returns an iterator over sectors from `self` (inclusive) to `other` (exclusive).
    pub fn sectors_until(self, other: Self) -> impl Iterator<Item = Self> {
        (self.0..other.0).map(Sector)
    }
}

/// A FAT32 cluster number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Cluster(u32);

impl Cluster {
    /// Returns the raw cluster number as a `usize`.
    pub fn value(self) -> usize {
        self.0 as _
    }

    /// Constructs a cluster number from its high and low 16-bit halves.
    pub fn from_high_low(clust_high: u16, clust_low: u16) -> Cluster {
        Cluster((clust_high as u32) << 16 | clust_low as u32)
    }

    /// Returns `true` if this is a valid data cluster (number >= 2).
    pub fn is_valid(self) -> bool {
        self.0 >= 2
    }
}

impl Display for Cluster {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// Task-context-only `CpuOps` token for `Fat32Filesystem`'s async metadata mutex.
///
/// VFS `Filesystem`/`Inode` methods are strictly async task-context operations
/// and are never invoked from interrupt handlers; cross-CPU mutual exclusion is
/// provided by `sync::spinlock::SpinLockIrq`'s atomic CAS.
struct FatTaskCpu;

impl CpuOps for FatTaskCpu {
    type InterruptFlags = ();

    fn id() -> usize {
        0
    }

    fn halt() -> ! {
        loop {
            core::hint::spin_loop();
        }
    }

    fn disable_interrupts() -> Self::InterruptFlags {}

    fn restore_interrupt_state(_flags: Self::InterruptFlags) {}

    fn enable_interrupts() {}
}

struct FatState {
    fat: Fat,
    next_free_hint: u32,
    dirty: bool,
}

/// A mounted FAT32 filesystem instance.
pub struct Fat32Filesystem {
    dev: BlockBuffer,
    bpb: BiosParameterBlock,
    state: Mutex<FatState, FatTaskCpu>,
    id: u64,
    this: Weak<Self>,
}

impl Fat32Filesystem {
    /// Creates a new FAT32 filesystem from the given block device buffer.
    pub async fn new(dev: BlockBuffer, id: u64) -> Result<Arc<Self>> {
        let bpb = BiosParameterBlock::new(&dev).await?;
        let fat = Fat::read_fat(&dev, &bpb, 0).await?;

        for fat_num in 1..bpb.num_fats {
            let other_fat = Fat::read_fat(&dev, &bpb, fat_num as _).await?;

            if other_fat != fat {
                warn!("Failing to mount, FAT disagree.");
                return Err(FsError::InvalidFs.into());
            }
        }

        Ok(Arc::new_cyclic(|weak| Self {
            bpb,
            dev,
            state: Mutex::new(FatState {
                fat,
                next_free_hint: 2,
                dirty: false,
            }),
            this: weak.clone(),
            id,
        }))
    }
}

trait Fat32Operations: Send + Sync + 'static {
    fn read_sector(
        &self,
        sector: Sector,
        offset: usize,
        buf: &mut [u8],
    ) -> impl Future<Output = Result<usize>> + Send;

    fn write_sector(
        &self,
        _sector: Sector,
        _offset: usize,
        _buf: &[u8],
    ) -> impl Future<Output = Result<usize>> + Send {
        async { Err(FsError::ReadOnlyFilesystem.into()) }
    }

    fn id(&self) -> u64;
    fn sector_size(&self) -> usize;
    fn sectors_per_cluster(&self) -> usize;

    fn bytes_per_cluster(&self) -> usize {
        self.sectors_per_cluster() * self.sector_size()
    }

    fn cluster_to_sectors(&self, cluster: Cluster) -> Result<impl Iterator<Item = Sector> + Send>;

    fn collect_clusters(
        &self,
        root: Cluster,
        max_clusters: usize,
    ) -> impl Future<Output = Result<Vec<Cluster>>> + Send;

    fn alloc_cluster(&self) -> impl Future<Output = Result<Cluster>> + Send {
        async { Err(FsError::ReadOnlyFilesystem.into()) }
    }

    fn link_cluster(
        &self,
        _prev: Cluster,
        _next: Cluster,
    ) -> impl Future<Output = Result<()>> + Send {
        async { Err(FsError::ReadOnlyFilesystem.into()) }
    }

    fn set_eoc(&self, _cluster: Cluster) -> impl Future<Output = Result<()>> + Send {
        async { Err(FsError::ReadOnlyFilesystem.into()) }
    }

    fn free_chain(&self, _start: Cluster) -> impl Future<Output = Result<u32>> + Send {
        async { Err(FsError::ReadOnlyFilesystem.into()) }
    }

    fn zero_cluster(&self, cluster: Cluster) -> impl Future<Output = Result<()>> + Send {
        async move {
            let zeros = vec![0u8; self.sector_size()];
            for sector in self.cluster_to_sectors(cluster)? {
                self.write_sector(sector, 0, &zeros).await?;
            }
            Ok(())
        }
    }

    fn flush_metadata(&self) -> impl Future<Output = Result<()>> + Send {
        async { Ok(()) }
    }

    fn sync_dev(&self) -> impl Future<Output = Result<()>> + Send {
        async { Ok(()) }
    }

    fn is_fat16(&self) -> bool {
        false
    }

    fn fixed_root_sectors(&self, _cluster: Cluster) -> Option<(Sector, Sector, u64)> {
        None
    }
}

impl Fat32Operations for Fat32Filesystem {
    async fn read_sector(&self, sector: Sector, offset: usize, buf: &mut [u8]) -> Result<usize> {
        let sec_sz = self.bpb.sector_size();
        if offset >= sec_sz {
            return Err(FsError::OutOfBounds.into());
        }

        let bytes_left_in_sec = sec_sz - offset;

        let read_sz = min(buf.len(), bytes_left_in_sec);

        self.dev
            .read_at(
                self.bpb.sector_offset(sector) + offset as u64,
                &mut buf[..read_sz],
            )
            .await?;

        Ok(read_sz)
    }

    async fn write_sector(&self, sector: Sector, offset: usize, buf: &[u8]) -> Result<usize> {
        let sec_sz = self.bpb.sector_size();
        if offset >= sec_sz {
            return Err(FsError::OutOfBounds.into());
        }
        let bytes_left_in_sec = sec_sz - offset;
        let write_sz = min(buf.len(), bytes_left_in_sec);
        self.dev
            .write_at(
                self.bpb.sector_offset(sector) + offset as u64,
                &buf[..write_sz],
            )
            .await?;
        Ok(write_sz)
    }

    fn id(&self) -> u64 {
        self.id
    }

    fn sector_size(&self) -> usize {
        self.bpb.sector_size()
    }

    fn sectors_per_cluster(&self) -> usize {
        self.bpb.sectors_per_cluster as _
    }

    fn cluster_to_sectors(&self, cluster: Cluster) -> Result<impl Iterator<Item = Sector>> {
        self.bpb.cluster_to_sectors(cluster)
    }

    async fn collect_clusters(&self, root: Cluster, max_clusters: usize) -> Result<Vec<Cluster>> {
        if root.0 == 0 || max_clusters == 0 {
            return Ok(Vec::new());
        }
        let state = self.state.lock().await;
        state
            .fat
            .get_cluster_chain(root)
            .take(max_clusters)
            .collect()
    }

    async fn alloc_cluster(&self) -> Result<Cluster> {
        let max_cluster = self.bpb.max_cluster_index();
        let mut state = self.state.lock().await;
        let hint = state.next_free_hint;
        let cluster = state.fat.alloc_cluster(max_cluster, hint)?;
        state.next_free_hint = cluster.0.saturating_add(1);
        state.dirty = true;
        drop(state);
        self.zero_cluster(cluster).await?;
        Ok(cluster)
    }

    async fn link_cluster(&self, prev: Cluster, next: Cluster) -> Result<()> {
        let mut state = self.state.lock().await;
        state.fat.set_entry(prev, FatEntry::NextCluster(next))?;
        state.dirty = true;
        Ok(())
    }

    async fn set_eoc(&self, cluster: Cluster) -> Result<()> {
        let mut state = self.state.lock().await;
        state.fat.set_entry(cluster, FatEntry::Eoc)?;
        state.dirty = true;
        Ok(())
    }

    async fn free_chain(&self, start: Cluster) -> Result<u32> {
        if start.0 == 0 {
            return Ok(0);
        }
        let mut state = self.state.lock().await;
        let freed = state.fat.free_chain(start)?;
        if freed > 0 {
            if start.0 < state.next_free_hint || state.next_free_hint < 2 {
                state.next_free_hint = start.0;
            }
            state.dirty = true;
        }
        Ok(freed)
    }

    async fn flush_metadata(&self) -> Result<()> {
        let max_cluster = self.bpb.max_cluster_index();
        let mut state = self.state.lock().await;
        if !state.dirty {
            return Ok(());
        }
        state.fat.flush_all(&self.dev, &self.bpb).await?;
        let free_count = state.fat.count_free(max_cluster);
        let next_free = state.next_free_hint.max(2);
        let _ = Fat::update_fsinfo(&self.dev, &self.bpb, free_count, next_free).await;
        state.dirty = false;
        Ok(())
    }

    async fn sync_dev(&self) -> Result<()> {
        self.flush_metadata().await?;
        self.dev.sync().await
    }

    fn is_fat16(&self) -> bool {
        self.bpb.kind == bpb::FatKind::Fat16
    }

    fn fixed_root_sectors(&self, cluster: Cluster) -> Option<(Sector, Sector, u64)> {
        if cluster.0 == 0 {
            self.bpb.root_dir_region()
        } else {
            None
        }
    }
}

#[async_trait]
impl Filesystem for Fat32Filesystem {
    fn id(&self) -> u64 {
        self.id
    }

    fn magic(&self) -> u64 {
        0x4D44 // MSDOS magic number
    }

    /// Get the root inode of this filesystem.
    async fn root_inode(&self) -> Result<Arc<dyn Inode>> {
        Ok(Arc::new(Fat32DirNode::new(
            self.this.upgrade().unwrap(),
            self.bpb.root_cluster,
            FileAttr {
                id: InodeId::from_fsid_and_inodeid(self.id, self.bpb.root_cluster.0 as _),
                file_type: FileType::Directory,
                ..FileAttr::default()
            },
        )))
    }
}
