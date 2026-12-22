// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! In-memory read-write exFAT volume supporting main+backup VBR checksums, `NoFatChain` and
//! fragmented FAT-chained files, directory entry-set checksums, and full consistency verification.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::ExfatError;
use crate::dirent::{decode_entry_set, encode_entry_set, upcase_u16};
use crate::fat::{ClusterBitmap, FIRST_DATA_CLUSTER, FatTable};
use crate::vbr::ExfatVbr;

/// Metadata returned by [`ExfatVolume::stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExfatFileStat {
    /// Internal node ID.
    pub id: u64,
    /// `true` if directory.
    pub is_dir: bool,
    /// Logical file size in bytes.
    pub size: u64,
    /// First data cluster (`0` if empty).
    pub first_cluster: u32,
    /// `true` when stored contiguously via the `NoFatChain` flag.
    pub no_fat_chain: bool,
    /// Total clusters allocated to this entry.
    pub cluster_count: usize,
}

/// Directory listing entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExfatDirEntry {
    /// Entry name in UTF-8.
    pub name: String,
    /// `true` if directory.
    pub is_dir: bool,
    /// Logical size in bytes.
    pub size: u64,
    /// `true` when stored contiguously via `NoFatChain`.
    pub no_fat_chain: bool,
}

#[derive(Clone, Debug)]
struct ExfatNode {
    id: u64,
    is_dir: bool,
    first_cluster: u32,
    no_fat_chain: bool,
    cluster_count: usize,
    data_length: u64,
    /// Serialized exFAT directory entry sets for children (`name -> (child_id, raw_entries)`).
    children: Vec<(u64, Vec<[u8; 32]>)>,
}

/// Read-write in-memory exFAT volume with main/backup VBRs, FAT, bitmap, and data heap.
#[derive(Clone, Debug)]
pub struct ExfatVolume {
    vbr: ExfatVbr,
    main_vbr_region: Vec<u8>,
    backup_vbr_region: Vec<u8>,
    cluster_size: usize,
    fat: FatTable,
    bitmap: ClusterBitmap,
    heap: Vec<u8>,
    nodes: BTreeMap<u64, ExfatNode>,
    root_id: u64,
    next_id: u64,
}

impl ExfatVolume {
    /// Formats a new read-write exFAT volume.
    pub fn format(
        bytes_per_sector_shift: u8,
        sectors_per_cluster_shift: u8,
        cluster_count: u32,
        volume_serial_number: u32,
    ) -> Result<Self, ExfatError> {
        let vbr = ExfatVbr::new(
            bytes_per_sector_shift,
            sectors_per_cluster_shift,
            cluster_count,
            volume_serial_number,
        )?;
        let main_vbr_region = vbr.encode_region()?;
        let backup_vbr_region = main_vbr_region.clone();
        let _ = ExfatVbr::parse_region(&main_vbr_region)?;

        let cluster_size = vbr.cluster_size();
        let heap_bytes = (cluster_count as usize)
            .checked_mul(cluster_size)
            .ok_or(ExfatError::Overflow)?;
        let mut fat = FatTable::new(cluster_count);
        let mut bitmap = ClusterBitmap::new(cluster_count as usize);
        // Reserve cluster 2 for the root directory.
        bitmap.mark_cluster(FIRST_DATA_CLUSTER)?;
        fat.link_chain(&[FIRST_DATA_CLUSTER])?;

        let root_id = 1u64;
        let mut nodes = BTreeMap::new();
        nodes.insert(
            root_id,
            ExfatNode {
                id: root_id,
                is_dir: true,
                first_cluster: FIRST_DATA_CLUSTER,
                no_fat_chain: true,
                cluster_count: 1,
                data_length: 0,
                children: Vec::new(),
            },
        );
        Ok(Self {
            vbr,
            main_vbr_region,
            backup_vbr_region,
            cluster_size,
            fat,
            bitmap,
            heap: vec![0u8; heap_bytes],
            nodes,
            root_id,
            next_id: 2,
        })
    }

    /// Returns the parsed VBR.
    #[must_use]
    pub const fn vbr(&self) -> &ExfatVbr {
        &self.vbr
    }

    /// Returns the underlying allocation bitmap.
    #[must_use]
    pub const fn bitmap(&self) -> &ClusterBitmap {
        &self.bitmap
    }

    /// Returns a mutable reference to the raw FAT (used in cycle/tamper tests).
    pub fn fat_mut(&mut self) -> &mut FatTable {
        &mut self.fat
    }

    /// Returns a mutable reference to the main VBR region (used in checksum tamper tests).
    pub fn main_vbr_mut(&mut self) -> &mut [u8] {
        &mut self.main_vbr_region
    }

    fn validate_name(name: &str) -> Result<(), ExfatError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\0')
            || name.encode_utf16().count() > 255
        {
            return Err(ExfatError::InvalidName);
        }
        Ok(())
    }

    fn eq_name_ci(a: &str, b: &str) -> bool {
        let mut ia = a.encode_utf16().map(upcase_u16);
        let mut ib = b.encode_utf16().map(upcase_u16);
        loop {
            match (ia.next(), ib.next()) {
                (Some(x), Some(y)) if x == y => {}
                (None, None) => return true,
                _ => return false,
            }
        }
    }

    fn split_path(path: &str) -> Result<Vec<&str>, ExfatError> {
        let mut parts = Vec::new();
        for seg in path.split('/') {
            if seg.is_empty() {
                continue;
            }
            Self::validate_name(seg)?;
            parts.push(seg);
        }
        Ok(parts)
    }

    fn find_child_idx(dir: &ExfatNode, name: &str) -> Result<Option<(usize, u64)>, ExfatError> {
        for (idx, (child_id, raw)) in dir.children.iter().enumerate() {
            let dec = decode_entry_set(raw)?;
            if Self::eq_name_ci(&dec.name, name) {
                return Ok(Some((idx, *child_id)));
            }
        }
        Ok(None)
    }

    /// Resolves `path` case-insensitively to its internal node ID.
    pub fn lookup(&self, path: &str) -> Result<u64, ExfatError> {
        let parts = Self::split_path(path)?;
        let mut cur = self.root_id;
        for seg in parts {
            let node = self.nodes.get(&cur).ok_or(ExfatError::NotFound)?;
            if !node.is_dir {
                return Err(ExfatError::NotADirectory);
            }
            let Some((_, child)) = Self::find_child_idx(node, seg)? else {
                return Err(ExfatError::NotFound);
            };
            cur = child;
        }
        Ok(cur)
    }

    /// Returns metadata for `path`.
    pub fn stat(&self, path: &str) -> Result<ExfatFileStat, ExfatError> {
        let id = self.lookup(path)?;
        let node = self.nodes.get(&id).ok_or(ExfatError::NotFound)?;
        Ok(ExfatFileStat {
            id: node.id,
            is_dir: node.is_dir,
            size: node.data_length,
            first_cluster: node.first_cluster,
            no_fat_chain: node.no_fat_chain,
            cluster_count: node.cluster_count,
        })
    }

    /// Creates a new directory at `path`.
    pub fn mkdir(&mut self, path: &str) -> Result<u64, ExfatError> {
        self.create_entry(path, true)
    }

    /// Creates a new empty file at `path`.
    pub fn create_file(&mut self, path: &str) -> Result<u64, ExfatError> {
        self.create_entry(path, false)
    }

    fn create_entry(&mut self, path: &str, is_dir: bool) -> Result<u64, ExfatError> {
        let mut parts = Self::split_path(path)?;
        let name = parts.pop().ok_or(ExfatError::InvalidName)?;
        let mut parent_id = self.root_id;
        for seg in parts {
            let dir = self.nodes.get(&parent_id).ok_or(ExfatError::NotFound)?;
            if !dir.is_dir {
                return Err(ExfatError::NotADirectory);
            }
            let Some((_, next)) = Self::find_child_idx(dir, seg)? else {
                return Err(ExfatError::NotFound);
            };
            parent_id = next;
        }
        {
            let parent = self.nodes.get(&parent_id).ok_or(ExfatError::NotFound)?;
            if !parent.is_dir {
                return Err(ExfatError::NotADirectory);
            }
            if Self::find_child_idx(parent, name)?.is_some() {
                return Err(ExfatError::AlreadyExists);
            }
        }

        let (first_cluster, cluster_count, no_fat_chain) = if is_dir {
            let (cs, contig) = self.bitmap.alloc_any(1)?;
            self.fat.link_chain(&cs)?;
            (cs[0], 1, contig)
        } else {
            (0, 0, true)
        };

        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or(ExfatError::Overflow)?;
        let raw_entries = encode_entry_set(name, is_dir, no_fat_chain, first_cluster, 0)?;

        self.nodes.insert(
            id,
            ExfatNode {
                id,
                is_dir,
                first_cluster,
                no_fat_chain,
                cluster_count,
                data_length: 0,
                children: Vec::new(),
            },
        );
        let parent = self.nodes.get_mut(&parent_id).ok_or(ExfatError::NotFound)?;
        parent.children.push((id, raw_entries));
        Ok(id)
    }

    fn node_clusters(&self, node: &ExfatNode) -> Result<Vec<u32>, ExfatError> {
        if node.cluster_count == 0 || node.first_cluster == 0 {
            return Ok(Vec::new());
        }
        if node.no_fat_chain {
            let mut out = Vec::with_capacity(node.cluster_count);
            for i in 0..node.cluster_count {
                out.push(node.first_cluster + (i as u32));
            }
            Ok(out)
        } else {
            self.fat.walk_chain(node.first_cluster)
        }
    }

    fn update_parent_entry(
        &mut self,
        child_id: u64,
        no_fat_chain: bool,
        first_cluster: u32,
        data_length: u64,
    ) -> Result<(), ExfatError> {
        for node in self.nodes.values_mut() {
            if let Some((_, raw)) = node.children.iter_mut().find(|(id, _)| *id == child_id) {
                let dec = decode_entry_set(raw)?;
                *raw = encode_entry_set(
                    &dec.name,
                    dec.is_dir,
                    no_fat_chain,
                    first_cluster,
                    data_length,
                )?;
                return Ok(());
            }
        }
        Err(ExfatError::NotFound)
    }

    /// Writes `data` to `path`, using `NoFatChain` when contiguous clusters are available and
    /// falling back to a FAT-linked fragmented chain otherwise.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), ExfatError> {
        let id = self.lookup(path)?;
        let old_clusters = {
            let node = self.nodes.get(&id).ok_or(ExfatError::NotFound)?;
            if node.is_dir {
                return Err(ExfatError::IsADirectory);
            }
            self.node_clusters(node)?
        };

        let needed = data.len().div_ceil(self.cluster_size);
        let (new_clusters, is_contig) = self.bitmap.alloc_any(needed)?;
        if !is_contig {
            self.fat.link_chain(&new_clusters)?;
        }

        let mut written = 0usize;
        for &c in &new_clusters {
            let off = ((c - FIRST_DATA_CLUSTER) as usize)
                .checked_mul(self.cluster_size)
                .ok_or(ExfatError::Overflow)?;
            let take = (data.len() - written).min(self.cluster_size);
            self.heap[off..off + take].copy_from_slice(&data[written..written + take]);
            if take < self.cluster_size {
                self.heap[off + take..off + self.cluster_size].fill(0);
            }
            written += take;
        }

        // Release old allocation after new data is safely written.
        self.fat.clear_chain(&old_clusters)?;
        self.bitmap.free_clusters(&old_clusters)?;

        let first_cluster = new_clusters.first().copied().unwrap_or(0);
        let data_length = data.len() as u64;
        let node = self.nodes.get_mut(&id).ok_or(ExfatError::NotFound)?;
        node.first_cluster = first_cluster;
        node.no_fat_chain = is_contig;
        node.cluster_count = new_clusters.len();
        node.data_length = data_length;
        self.update_parent_entry(id, is_contig, first_cluster, data_length)
    }

    /// Reads the entire contents of `path` (handling both `NoFatChain` and FAT-chained files).
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, ExfatError> {
        let id = self.lookup(path)?;
        let node = self.nodes.get(&id).ok_or(ExfatError::NotFound)?;
        if node.is_dir {
            return Err(ExfatError::IsADirectory);
        }
        let target_len = node.data_length as usize;
        let clusters = self.node_clusters(node)?;
        let mut out = Vec::with_capacity(target_len);
        for c in clusters {
            if out.len() >= target_len {
                break;
            }
            let off = ((c - FIRST_DATA_CLUSTER) as usize)
                .checked_mul(self.cluster_size)
                .ok_or(ExfatError::Overflow)?;
            let take = (target_len - out.len()).min(self.cluster_size);
            let end = off.checked_add(take).ok_or(ExfatError::Overflow)?;
            if end > self.heap.len() {
                return Err(ExfatError::InvalidFatChain);
            }
            out.extend_from_slice(&self.heap[off..end]);
        }
        Ok(out)
    }

    /// Lists all entries inside directory `path`.
    pub fn list_dir(&self, path: &str) -> Result<Vec<ExfatDirEntry>, ExfatError> {
        let id = self.lookup(path)?;
        let dir = self.nodes.get(&id).ok_or(ExfatError::NotFound)?;
        if !dir.is_dir {
            return Err(ExfatError::NotADirectory);
        }
        let mut out = Vec::with_capacity(dir.children.len());
        for (_, raw) in &dir.children {
            let dec = decode_entry_set(raw)?;
            out.push(ExfatDirEntry {
                name: dec.name,
                is_dir: dec.is_dir,
                size: dec.data_length,
                no_fat_chain: dec.no_fat_chain,
            });
        }
        Ok(out)
    }

    /// Deletes a file or empty directory at `path`, releasing its clusters and FAT chain.
    pub fn delete(&mut self, path: &str) -> Result<(), ExfatError> {
        let mut parts = Self::split_path(path)?;
        let name = parts.pop().ok_or(ExfatError::InvalidName)?;
        let mut parent_id = self.root_id;
        for seg in parts {
            let dir = self.nodes.get(&parent_id).ok_or(ExfatError::NotFound)?;
            let Some((_, next)) = Self::find_child_idx(dir, seg)? else {
                return Err(ExfatError::NotFound);
            };
            parent_id = next;
        }
        let (child_pos, child_id) = {
            let parent = self.nodes.get(&parent_id).ok_or(ExfatError::NotFound)?;
            Self::find_child_idx(parent, name)?.ok_or(ExfatError::NotFound)?
        };
        let clusters = {
            let child = self.nodes.get(&child_id).ok_or(ExfatError::NotFound)?;
            if child.is_dir && !child.children.is_empty() {
                return Err(ExfatError::DirectoryNotEmpty);
            }
            self.node_clusters(child)?
        };

        self.fat.clear_chain(&clusters)?;
        self.bitmap.free_clusters(&clusters)?;
        self.nodes.remove(&child_id);
        let parent = self.nodes.get_mut(&parent_id).ok_or(ExfatError::NotFound)?;
        parent.children.remove(child_pos);
        Ok(())
    }

    /// Verifies main and backup VBR checksums, every directory entry-set checksum & `NameHash`,
    /// every FAT chain (acyclic & bounded), zero double-allocated clusters, and exact bitmap
    /// conservation.
    pub fn verify_volume(&self) -> Result<(), ExfatError> {
        let main = ExfatVbr::parse_region(&self.main_vbr_region)?;
        let backup = ExfatVbr::parse_region(&self.backup_vbr_region)?;
        if main != backup {
            return Err(ExfatError::InvalidVbr);
        }
        if !self.bitmap.verify_conservation() {
            return Err(ExfatError::BitmapCorrupt);
        }

        let mut seen = ClusterBitmap::new(self.vbr.cluster_count as usize);
        for node in self.nodes.values() {
            for (_, raw) in &node.children {
                let _ = decode_entry_set(raw)?;
            }
            let clusters = self.node_clusters(node)?;
            for c in clusters {
                seen.mark_cluster(c)?;
            }
        }
        if seen != self.bitmap {
            return Err(ExfatError::BitmapCorrupt);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exfat_format_rw_no_fat_chain_and_fragmented() {
        let mut vol = ExfatVolume::format(9, 0, 11, 0xDEAD_BEEF).unwrap(); // 512B clusters; tight heap forces fragmentation
        assert_eq!(vol.vbr().cluster_size(), 512);
        vol.verify_volume().unwrap();

        vol.mkdir("/Photos").unwrap();
        vol.create_file("/photos/long_filename_test_image.bin")
            .unwrap();
        let data1: Vec<u8> = (0..1200u32).map(|i| (i % 241) as u8).collect();
        vol.write_file("/PHOTOS/LONG_FILENAME_TEST_IMAGE.BIN", &data1)
            .unwrap();
        let st1 = vol.stat("/photos/long_filename_test_image.bin").unwrap();
        assert!(st1.no_fat_chain); // contiguous fast path
        assert_eq!(st1.cluster_count, 3);
        assert_eq!(
            vol.read_file("/photos/long_filename_test_image.bin")
                .unwrap(),
            data1
        );

        // Force fragmentation by interleaving a sentinel file, deleting the first, and writing larger.
        vol.create_file("/sentinel.bin").unwrap();
        vol.write_file("/sentinel.bin", &vec![0x55; 900]).unwrap();
        vol.delete("/photos/long_filename_test_image.bin").unwrap();

        let data2: Vec<u8> = (0..2600u32).map(|i| ((i * 13) % 251) as u8).collect();
        vol.create_file("/frag.bin").unwrap();
        vol.write_file("/frag.bin", &data2).unwrap();
        let st2 = vol.stat("/frag.bin").unwrap();
        assert!(!st2.no_fat_chain); // fragmented -> FAT chain!
        assert_eq!(vol.read_file("/frag.bin").unwrap(), data2);
        vol.verify_volume().unwrap();

        // Clean up and verify full bitmap conservation (only root cluster 2 remains used).
        vol.delete("/sentinel.bin").unwrap();
        vol.delete("/frag.bin").unwrap();
        vol.delete("/photos").unwrap();
        assert_eq!(vol.bitmap().used_count(), 1);
        vol.verify_volume().unwrap();
    }

    #[test]
    fn exfat_detects_vbr_checksum_tamper_and_fat_cycle() {
        let mut vol = ExfatVolume::format(9, 1, 16, 0x1234_5678).unwrap();
        vol.main_vbr_mut()[92] ^= 0x01; // flip cluster_count byte
        assert_eq!(vol.verify_volume(), Err(ExfatError::VbrChecksumMismatch));

        let mut vol2 = ExfatVolume::format(9, 1, 16, 0x1234_5678).unwrap();
        vol2.fat_mut().set(2, 3).unwrap();
        vol2.fat_mut().set(3, 2).unwrap();
        assert_eq!(vol2.fat_mut().walk_chain(2), Err(ExfatError::ChainCycle));
    }
}
