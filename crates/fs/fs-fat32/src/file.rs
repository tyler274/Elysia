use alloc::boxed::Box;
use alloc::sync::Arc;
use async_trait::async_trait;
use core::any::Any;
use elysia_core::error::{FsError, Result};
use sync::mutex::Mutex;
use vfs::{Inode, InodeId, attr::FileAttr};

use super::{
    Cluster, Fat32Operations,
    dir::{entry_inode_id, update_dir_entry_file_meta},
    reader::Fat32Reader,
};

struct FileMutState {
    root: Cluster,
    attr: FileAttr,
}

pub struct Fat32FileNode<T: Fat32Operations> {
    fs: Arc<T>,
    parent_dir: Cluster,
    dir_entry_offset: u64,
    state: Mutex<FileMutState, T::Cpu>,
    id: InodeId,
}

impl<T: Fat32Operations> Fat32FileNode<T> {
    #[cfg(test)]
    pub fn new(fs: Arc<T>, root: Cluster, attr: FileAttr) -> Result<Self> {
        Self::with_parent(fs, Cluster(0), u64::MAX, root, attr)
    }

    pub fn with_parent(
        fs: Arc<T>,
        parent_dir: Cluster,
        dir_entry_offset: u64,
        root: Cluster,
        attr: FileAttr,
    ) -> Result<Self> {
        if attr.size > 0 && root.0 == 0 {
            return Err(FsError::InvalidFs.into());
        }
        let id = entry_inode_id(fs.id(), root, parent_dir, dir_entry_offset);

        Ok(Self {
            fs,
            parent_dir,
            dir_entry_offset,
            state: Mutex::new(FileMutState { root, attr }),
            id,
        })
    }

    async fn ensure_chain_len(
        &self,
        root: &mut Cluster,
        target_bytes: u64,
    ) -> Result<(alloc::vec::Vec<Cluster>, usize)> {
        let bpc = self.fs.bytes_per_cluster() as u64;
        if bpc == 0 {
            return Err(FsError::InvalidFs.into());
        }
        let needed = if target_bytes == 0 {
            0usize
        } else {
            usize::try_from(target_bytes.div_ceil(bpc)).map_err(|_| FsError::OutOfBounds)?
        };
        let mut chain = if root.0 == 0 {
            alloc::vec::Vec::new()
        } else {
            self.fs.collect_clusters(*root, needed.max(1)).await?
        };
        let first_new_idx = chain.len();
        if chain.len() < needed {
            let added = self
                .fs
                .alloc_clusters_unzeroed(needed - chain.len())
                .await?;
            if let Some(&first_new) = added.first() {
                if let Some(&prev) = chain.last() {
                    self.fs.link_cluster(prev, first_new).await?;
                } else {
                    *root = first_new;
                }
            }
            chain.extend(added);
        }
        Ok((chain, first_new_idx))
    }

    async fn zero_range(&self, chain: &[Cluster], start: u64, end: u64) -> Result<()> {
        if start >= end {
            return Ok(());
        }
        let bpc = self.fs.bytes_per_cluster();
        if bpc == 0 {
            return Err(FsError::InvalidFs.into());
        }
        let zeros = alloc::vec![0u8; bpc];
        let mut cur = start;
        while cur < end {
            let cluster_idx = (cur / bpc as u64) as usize;
            let off_in_cluster = (cur % bpc as u64) as usize;
            let cluster = *chain.get(cluster_idx).ok_or(FsError::OutOfBounds)?;
            let chunk = ((bpc - off_in_cluster) as u64).min(end - cur) as usize;
            let n = self
                .fs
                .write_cluster_range(cluster, off_in_cluster, &zeros[..chunk])
                .await?;
            if n == 0 {
                break;
            }
            cur += n as u64;
        }
        Ok(())
    }
}

#[async_trait]
impl<T: Fat32Operations> Inode for Fat32FileNode<T> {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let (root, size) = {
            let st = self.state.lock().await;
            (st.root, st.attr.size)
        };
        Fat32Reader::new(self.fs.clone(), root, size)
            .read_at(offset, buf)
            .await
    }

    async fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if self.dir_entry_offset == u64::MAX {
            return Err(FsError::ReadOnlyFilesystem.into());
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let end_off = offset
            .checked_add(buf.len() as u64)
            .ok_or(FsError::OutOfBounds)?;
        if end_off > u32::MAX as u64 {
            return Err(FsError::OutOfBounds.into());
        }
        let sector_size = self.fs.sector_size();
        let bpc = self.fs.bytes_per_cluster();
        if sector_size == 0 || bpc == 0 {
            return Err(FsError::InvalidFs.into());
        }

        let mut st = self.state.lock().await;
        let old_size = st.attr.size;
        let mut root = st.root;
        let new_size = old_size.max(end_off);
        let (chain, first_new_idx) = self.ensure_chain_len(&mut root, new_size).await?;
        let new_start_byte = (first_new_idx as u64).saturating_mul(bpc as u64);
        let chain_end_byte = (chain.len() as u64).saturating_mul(bpc as u64);
        // Zero sparse gap before `offset` and any uncovered prefix/suffix in newly
        // allocated clusters while skipping clusters completely overwritten below.
        if offset > old_size {
            self.zero_range(&chain, old_size, offset).await?;
        } else if first_new_idx < chain.len() && offset > new_start_byte {
            self.zero_range(&chain, new_start_byte, offset).await?;
        }
        if first_new_idx < chain.len() && end_off < chain_end_byte {
            let tail_start = end_off.max(new_start_byte);
            self.zero_range(&chain, tail_start, chain_end_byte).await?;
        }

        let mut written = 0usize;
        while written < buf.len() {
            let cur = offset + written as u64;
            let cluster_idx = (cur / bpc as u64) as usize;
            let off_in_cluster = (cur % bpc as u64) as usize;
            let cluster = *chain.get(cluster_idx).ok_or(FsError::OutOfBounds)?;
            let chunk = (bpc - off_in_cluster).min(buf.len() - written);
            let n = self
                .fs
                .write_cluster_range(cluster, off_in_cluster, &buf[written..written + chunk])
                .await?;
            if n == 0 {
                break;
            }
            written += n;
        }

        let final_size = st.attr.size.max(offset + written as u64);
        st.root = root;
        st.attr.size = final_size;
        st.attr.blocks = final_size.div_ceil(512);
        st.attr.id = entry_inode_id(self.fs.id(), root, self.parent_dir, self.dir_entry_offset);
        update_dir_entry_file_meta(
            &self.fs,
            self.parent_dir,
            self.dir_entry_offset,
            root,
            final_size as u32,
            st.attr.mtime,
        )
        .await?;
        Ok(written)
    }

    async fn truncate(&self, size: u64) -> Result<()> {
        if self.dir_entry_offset == u64::MAX {
            return Err(FsError::ReadOnlyFilesystem.into());
        }
        if size > u32::MAX as u64 {
            return Err(FsError::OutOfBounds.into());
        }
        let bpc = self.fs.bytes_per_cluster() as u64;
        if bpc == 0 {
            return Err(FsError::InvalidFs.into());
        }
        let mut st = self.state.lock().await;
        let mut root = st.root;
        if size == 0 {
            if root.0 != 0 {
                self.fs.free_chain(root).await?;
                root = Cluster(0);
            }
        } else if size > st.attr.size {
            let old_size = st.attr.size;
            let (chain, first_new_idx) = self.ensure_chain_len(&mut root, size).await?;
            let chain_end = (chain.len() as u64).saturating_mul(bpc);
            let zero_end = if first_new_idx < chain.len() {
                chain_end
            } else {
                size
            };
            self.zero_range(&chain, old_size, zero_end).await?;
        } else if root.0 != 0 {
            let keep = usize::try_from(size.div_ceil(bpc)).map_err(|_| FsError::OutOfBounds)?;
            let cur_chain = self
                .fs
                .collect_clusters(
                    root,
                    usize::try_from(st.attr.size.div_ceil(bpc))
                        .unwrap_or(keep)
                        .max(keep),
                )
                .await?;
            if cur_chain.len() > keep {
                let tail_start = cur_chain[keep];
                if keep > 0 {
                    self.fs.set_eoc(cur_chain[keep - 1]).await?;
                } else {
                    root = Cluster(0);
                }
                self.fs.free_chain(tail_start).await?;
            }
        }
        st.root = root;
        st.attr.size = size;
        st.attr.blocks = size.div_ceil(512);
        update_dir_entry_file_meta(
            &self.fs,
            self.parent_dir,
            self.dir_entry_offset,
            root,
            size as u32,
            st.attr.mtime,
        )
        .await?;
        self.fs.flush_metadata().await
    }

    async fn sync(&self) -> Result<()> {
        self.fs.sync_dev().await
    }

    async fn datasync(&self) -> Result<()> {
        self.fs.sync_dev().await
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.state.lock().await.attr.clone())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
pub mod test {
    use crate::Sector;
    use elysia_core::error::FsError;

    use super::*;
    use alloc::{collections::BTreeMap, sync::Arc, vec};

    pub struct MockFs {
        file_data: BTreeMap<u32, Vec<u8>>, // Map Sector(u32) -> data
        sector_size: usize,
        sectors_per_cluster: usize,
    }

    impl MockFs {
        pub fn new(file_content: &[u8], sector_size: usize, sectors_per_cluster: usize) -> Self {
            let mut file_data = BTreeMap::new();
            // Data region starts at sector 100 for simplicity
            let data_start_sector = 100;

            for (i, chunk) in file_content.chunks(sector_size).enumerate() {
                let mut sector_data = vec![0; sector_size];
                sector_data[..chunk.len()].copy_from_slice(chunk);
                file_data.insert((data_start_sector + i) as u32, sector_data);
            }

            Self {
                file_data,
                sector_size,
                sectors_per_cluster,
            }
        }
    }

    impl Fat32Operations for MockFs {
        type Cpu = elysia_core::test::MockCpuOps;

        async fn read_sector(
            &self,
            sector: Sector,
            offset: usize,
            buf: &mut [u8],
        ) -> Result<usize> {
            let sector_data = self.file_data.get(&sector.0).ok_or(FsError::OutOfBounds)?;
            let bytes_in_sec = sector_data.len() - offset;
            let read_size = core::cmp::min(buf.len(), bytes_in_sec);
            buf[..read_size].copy_from_slice(&sector_data[offset..offset + read_size]);
            Ok(read_size)
        }

        fn id(&self) -> u64 {
            0
        }
        fn sector_size(&self) -> usize {
            self.sector_size
        }
        fn sectors_per_cluster(&self) -> usize {
            self.sectors_per_cluster
        }
        fn bytes_per_cluster(&self) -> usize {
            self.sector_size * self.sectors_per_cluster
        }

        fn cluster_to_sectors(&self, cluster: Cluster) -> Result<impl Iterator<Item = Sector>> {
            // Simple mapping for the test: Cluster C -> Sectors (100 + (C-2)*SPC ..)
            let data_start_sector = 100;
            let start = data_start_sector + (cluster.value() - 2) * self.sectors_per_cluster;
            let end = start + self.sectors_per_cluster;
            Ok((start as u32..end as u32).map(Sector))
        }

        async fn collect_clusters(
            &self,
            root: Cluster,
            max_clusters: usize,
        ) -> Result<Vec<Cluster>> {
            // Assume a simple contiguous chain for testing.
            let num_clusters = self
                .file_data
                .len()
                .div_ceil(self.sectors_per_cluster)
                .min(max_clusters);
            Ok((0..num_clusters)
                .map(|i| Cluster((root.value() + i) as u32))
                .collect())
        }
    }

    async fn setup_file_test(content: &[u8]) -> Fat32FileNode<MockFs> {
        let fs = Arc::new(MockFs::new(content, 512, 4));
        Fat32FileNode::new(
            fs,
            Cluster(2),
            FileAttr {
                size: content.len() as _,
                ..FileAttr::default()
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn test_read_simple() {
        let file_content: Vec<u8> = (0..100).collect();
        let inode = setup_file_test(&file_content).await;

        let mut buf = vec![0; 50];
        let bytes_read = inode.read_at(10, &mut buf).await.unwrap();

        assert_eq!(bytes_read, 50);
        assert_eq!(buf, &file_content[10..60]);
    }

    #[tokio::test]
    async fn test_read_crossing_sector_boundary() {
        let file_content: Vec<u8> = (0..1024).map(|i| (i % 256) as u8).collect();
        let inode = setup_file_test(&file_content).await;

        // Read from offset 510 for 4 bytes. Should read 2 bytes from sector 0
        // and 2 bytes from sector 1.
        let mut buf = vec![0; 4];
        let bytes_read = inode.read_at(510, &mut buf).await.unwrap();

        assert_eq!(bytes_read, 4);
        assert_eq!(buf, &file_content[510..514]);
    }

    #[tokio::test]
    async fn test_read_crossing_cluster_boundary() {
        // Sector size = 512, Sectors per cluster = 4 -> Cluster size = 2048
        let file_content: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
        let inode = setup_file_test(&file_content).await;

        // Read from offset 2040 for 16 bytes. Should cross from cluster 2 to cluster 3.
        let mut buf = vec![0; 16];
        let bytes_read = inode.read_at(2040, &mut buf).await.unwrap();

        assert_eq!(bytes_read, 16);
        assert_eq!(buf, &file_content[2040..2056]);
    }

    #[tokio::test]
    async fn test_read_past_eof() {
        let file_content: Vec<u8> = (0..100).collect();
        let inode = setup_file_test(&file_content).await;

        let mut buf = vec![0; 50];
        // Start reading at offset 80, but buffer is 50. Should only read 20 bytes.
        let bytes_read = inode.read_at(80, &mut buf).await.unwrap();

        assert_eq!(bytes_read, 20);
        assert_eq!(buf[..20], file_content[80..100]);
    }

    #[tokio::test]
    async fn test_read_at_eof() {
        let file_content: Vec<u8> = (0..100).collect();
        let inode = setup_file_test(&file_content).await;

        let mut buf = vec![0; 50];
        let bytes_read = inode.read_at(100, &mut buf).await.unwrap();

        assert_eq!(bytes_read, 0);
    }

    #[tokio::test]
    async fn test_rejects_nonempty_file_at_cluster_zero() {
        let fs = Arc::new(MockFs::new(b"hello", 512, 4));
        assert!(
            Fat32FileNode::new(
                fs.clone(),
                Cluster(0),
                FileAttr {
                    size: 5,
                    ..FileAttr::default()
                },
            )
            .is_err()
        );
        assert!(
            Fat32FileNode::new(
                fs,
                Cluster(0),
                FileAttr {
                    size: 0,
                    ..FileAttr::default()
                },
            )
            .is_ok()
        );
    }
}
