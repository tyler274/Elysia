use alloc::sync::Arc;
use elysia_core::error::Result;

use super::{Cluster, Fat32Operations};

pub struct Fat32Reader<T: Fat32Operations> {
    fs: Arc<T>,
    root: Cluster,
    max_sz: u64,
    allow_fixed_root: bool,
}

impl<T: Fat32Operations> Clone for Fat32Reader<T> {
    fn clone(&self) -> Self {
        Self {
            fs: self.fs.clone(),
            root: self.root,
            max_sz: self.max_sz,
            allow_fixed_root: self.allow_fixed_root,
        }
    }
}

impl<T: Fat32Operations> Fat32Reader<T> {
    pub fn new(fs: Arc<T>, root: Cluster, max_sz: u64) -> Self {
        Self {
            fs,
            root,
            max_sz,
            allow_fixed_root: false,
        }
    }

    pub fn new_dir(fs: Arc<T>, root: Cluster, max_sz: u64) -> Self {
        Self {
            fs,
            root,
            max_sz,
            allow_fixed_root: true,
        }
    }

    pub fn max_sz_for_dir(&self) -> u64 {
        self.max_sz
    }

    pub async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        // Ensure we don't read past the end of the stream.
        if offset >= self.max_sz {
            return Ok(0);
        }

        let bytes_to_read = core::cmp::min(buf.len() as u64, self.max_sz - offset) as usize;

        if bytes_to_read == 0 {
            return Ok(0);
        }

        let buf = &mut buf[..bytes_to_read];
        let mut total_bytes_read = 0;

        let sector_size = self.fs.sector_size();
        if sector_size == 0 {
            return Err(elysia_core::error::FsError::InvalidFs.into());
        }

        if self.allow_fixed_root
            && let Some((start_sec, end_sec, _)) = self.fs.fixed_root_sectors(self.root)
        {
            let start_sector_idx = (offset / sector_size as u64) as usize;
            let mut offset_in_sec = (offset % sector_size as u64) as usize;
            for sector in start_sec.sectors_until(end_sec).skip(start_sector_idx) {
                if total_bytes_read >= bytes_to_read {
                    break;
                }
                let bytes_read = self
                    .fs
                    .read_sector(sector, offset_in_sec, &mut buf[total_bytes_read..])
                    .await?;
                if bytes_read == 0 {
                    break;
                }
                total_bytes_read += bytes_read;
                offset_in_sec = 0;
            }
            return Ok(total_bytes_read);
        }

        let bpc = self.fs.bytes_per_cluster();
        if bpc == 0 {
            return Err(elysia_core::error::FsError::InvalidFs.into());
        }

        // Determine the maximum possible length of the cluster chain from the
        // file size. This acts as a safety rail against cycles in the FAT.
        let max_clusters = self.max_sz.div_ceil(bpc as _) as usize;

        // Calculate the starting position.
        let start_cluster_idx = (offset / bpc as u64) as usize;
        let offset_in_first_cluster = (offset % bpc as u64) as usize;
        let start_sector_idx_in_cluster = offset_in_first_cluster / sector_size;
        let offset_in_first_sector = offset_in_first_cluster % sector_size;

        // Collect the bounded cluster chain before doing sector I/O.
        let clusters = self.fs.collect_clusters(self.root, max_clusters).await?;
        let mut cluster_iter = clusters.into_iter();

        if let Some(cluster) = cluster_iter.nth(start_cluster_idx) {
            let mut sectors = self.fs.cluster_to_sectors(cluster)?;

            // Advance the sector iterator to the correct starting sector.
            if let Some(sector) = sectors.nth(start_sector_idx_in_cluster) {
                // Read the first, possibly partial, chunk from the first sector.
                let bytes_read = self
                    .fs
                    .read_sector(sector, offset_in_first_sector, &mut buf[total_bytes_read..])
                    .await?;
                if bytes_read == 0 {
                    return Ok(total_bytes_read);
                }
                total_bytes_read += bytes_read;

                // Read any remaining full sectors within this first cluster.
                for sector in sectors {
                    if total_bytes_read >= bytes_to_read {
                        break;
                    }
                    let buf_slice = &mut buf[total_bytes_read..];
                    let bytes_read = self.fs.read_sector(sector, 0, buf_slice).await?;
                    if bytes_read == 0 {
                        return Ok(total_bytes_read);
                    }
                    total_bytes_read += bytes_read;
                }
            }
        }

        'aligned_loop: for cluster in cluster_iter {
            if total_bytes_read >= bytes_to_read {
                break;
            }

            // Read all sectors in a full cluster.
            for sector in self.fs.cluster_to_sectors(cluster)? {
                if total_bytes_read >= bytes_to_read {
                    break 'aligned_loop;
                }
                let buf_slice = &mut buf[total_bytes_read..];
                let bytes_read = self.fs.read_sector(sector, 0, buf_slice).await?;
                if bytes_read == 0 {
                    break 'aligned_loop;
                }
                total_bytes_read += bytes_read;
            }
        }

        // The bounds check on `effective_buf` throughout the loops ensure that
        // the final `read_sector` call will be passed a smaller slice,
        // correctly reading only the remaining bytes and handling the tail
        // misalignment automagically. See `self.fs.read_sector`.
        Ok(total_bytes_read)
    }
}
