// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: Apache-2.0 OR MIT

//! In-memory read-write NTFS volume combining boot sector, MFT USA fixups, resident/non-resident
//! `$DATA` attributes, runlists, `$Bitmap` cluster allocation, and case-insensitive directories.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::NtfsError;
use crate::bitmap::ClusterBitmap;
use crate::boot::{NTFS_BOOT_SECTOR_SIZE, NtfsBootSector};
use crate::casefold::{decode_utf16le, encode_utf16le, eq_case_insensitive};
use crate::mft::{
    ATTR_DATA, ATTR_END, ATTR_INDEX_ROOT, MFT_FLAG_DIRECTORY, MFT_FLAG_IN_USE, MftAttrHeader,
    MftRecordHeader, apply_fixup, prepare_fixup,
};
use crate::runlist::{DataRun, decode_runlist, encode_runlist};

/// Root directory MFT record index in NTFS (`$Root`).
pub const NTFS_ROOT_MFT_INDEX: u64 = 5;

/// Maximum resident payload size stored inline inside an MFT record.
pub const MAX_RESIDENT_BYTES: usize = 512;

/// Metadata returned by [`NtfsVolume::stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NtfsFileStat {
    /// MFT record index.
    pub mft_index: u64,
    /// `true` if directory, `false` if regular file.
    pub is_dir: bool,
    /// Logical file size in bytes.
    pub size: u64,
    /// `true` when file data is stored inline inside the MFT record.
    pub is_resident: bool,
    /// Number of allocated external clusters.
    pub allocated_clusters: u64,
}

/// Directory listing entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// UTF-8 entry name.
    pub name: String,
    /// Target MFT record index.
    pub mft_index: u64,
    /// `true` if target is a directory.
    pub is_dir: bool,
}

#[derive(Clone, Debug)]
struct NtfsInode {
    mft_index: u64,
    parent_index: u64,
    sequence_number: u16,
    is_dir: bool,
    resident_data: Option<Vec<u8>>,
    data_runs: Vec<DataRun>,
    logical_size: u64,
    /// Directory entries (`(utf16le_name, child_mft_index)`), modeling `$INDEX_ROOT`/`$INDEX_ALLOCATION`.
    children: Vec<(Vec<u16>, u64)>,
}

/// Read-write in-memory NTFS volume backed by raw byte clusters and serialized MFT records.
#[derive(Clone, Debug)]
pub struct NtfsVolume {
    boot: NtfsBootSector,
    raw_boot: [u8; NTFS_BOOT_SECTOR_SIZE],
    cluster_size: usize,
    total_clusters: usize,
    bitmap: ClusterBitmap,
    clusters: Vec<u8>,
    mft_records: BTreeMap<u64, Vec<u8>>,
    inodes: BTreeMap<u64, NtfsInode>,
    next_mft: u64,
}

impl NtfsVolume {
    /// Formats a new read-write NTFS volume with the given sector/cluster geometry.
    pub fn format(
        bytes_per_sector: u16,
        sectors_per_cluster: u8,
        total_clusters: usize,
        serial_number: u64,
    ) -> Result<Self, NtfsError> {
        if total_clusters < 16 {
            return Err(NtfsError::NoSpace);
        }
        let total_sectors = (total_clusters as u64)
            .checked_mul(u64::from(sectors_per_cluster))
            .ok_or(NtfsError::Overflow)?;
        let boot = NtfsBootSector::new(
            bytes_per_sector,
            sectors_per_cluster,
            total_sectors,
            1,
            1024,
            serial_number,
        )?;
        let mut raw_boot = [0u8; NTFS_BOOT_SECTOR_SIZE];
        boot.encode(&mut raw_boot)?;
        // Validate round-trip immediately.
        let _ = NtfsBootSector::parse(&raw_boot)?;

        let cluster_size = boot.cluster_size() as usize;
        let data_bytes = total_clusters
            .checked_mul(cluster_size)
            .ok_or(NtfsError::Overflow)?;
        let mut bitmap = ClusterBitmap::new(total_clusters);
        // Reserve clusters 0 (VBR) and 1 ($MFT seed).
        bitmap.mark_allocated(0, 2)?;

        let mut vol = Self {
            boot,
            raw_boot,
            cluster_size,
            total_clusters,
            bitmap,
            clusters: vec![0u8; data_bytes],
            mft_records: BTreeMap::new(),
            inodes: BTreeMap::new(),
            next_mft: NTFS_ROOT_MFT_INDEX + 1,
        };

        let root = NtfsInode {
            mft_index: NTFS_ROOT_MFT_INDEX,
            parent_index: NTFS_ROOT_MFT_INDEX,
            sequence_number: 1,
            is_dir: true,
            resident_data: None,
            data_runs: Vec::new(),
            logical_size: 0,
            children: Vec::new(),
        };
        vol.sync_mft_record(&root)?;
        vol.inodes.insert(NTFS_ROOT_MFT_INDEX, root);
        Ok(vol)
    }

    /// Returns the parsed boot sector.
    #[must_use]
    pub const fn boot_sector(&self) -> &NtfsBootSector {
        &self.boot
    }

    /// Returns the serialized raw 512-byte boot sector.
    #[must_use]
    pub const fn raw_boot_sector(&self) -> &[u8; NTFS_BOOT_SECTOR_SIZE] {
        &self.raw_boot
    }

    /// Returns the underlying `$Bitmap` allocator.
    #[must_use]
    pub const fn bitmap(&self) -> &ClusterBitmap {
        &self.bitmap
    }

    fn validate_name(name: &str) -> Result<Vec<u16>, NtfsError> {
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\0')
        {
            return Err(NtfsError::InvalidName);
        }
        Ok(encode_utf16le(name))
    }

    fn split_path(path: &str) -> Result<Vec<Vec<u16>>, NtfsError> {
        let mut parts = Vec::new();
        for seg in path.split('/') {
            if seg.is_empty() {
                continue;
            }
            parts.push(Self::validate_name(seg)?);
        }
        Ok(parts)
    }

    fn find_child_in(inode: &NtfsInode, target_u16: &[u16]) -> Option<(usize, u64)> {
        inode
            .children
            .iter()
            .enumerate()
            .find(|(_, (name, _))| eq_case_insensitive(name, target_u16))
            .map(|(idx, (_, mft))| (idx, *mft))
    }

    /// Resolves a path case-insensitively to its MFT record index.
    pub fn lookup(&self, path: &str) -> Result<u64, NtfsError> {
        let parts = Self::split_path(path)?;
        let mut cur = NTFS_ROOT_MFT_INDEX;
        for seg in &parts {
            let inode = self.inodes.get(&cur).ok_or(NtfsError::NotFound)?;
            if !inode.is_dir {
                return Err(NtfsError::NotADirectory);
            }
            let (_, next) = Self::find_child_in(inode, seg).ok_or(NtfsError::NotFound)?;
            cur = next;
        }
        Ok(cur)
    }

    /// Returns metadata for `path`.
    pub fn stat(&self, path: &str) -> Result<NtfsFileStat, NtfsError> {
        let id = self.lookup(path)?;
        let inode = self.inodes.get(&id).ok_or(NtfsError::NotFound)?;
        let allocated_clusters = inode
            .data_runs
            .iter()
            .filter_map(|r| r.lcn.map(|_| r.length))
            .sum();
        Ok(NtfsFileStat {
            mft_index: inode.mft_index,
            is_dir: inode.is_dir,
            size: inode.logical_size,
            is_resident: inode.resident_data.is_some(),
            allocated_clusters,
        })
    }

    /// Creates a new directory at `path`.
    pub fn mkdir(&mut self, path: &str) -> Result<u64, NtfsError> {
        self.create_entry(path, true)
    }

    /// Creates a new empty regular file at `path`.
    pub fn create_file(&mut self, path: &str) -> Result<u64, NtfsError> {
        self.create_entry(path, false)
    }

    fn create_entry(&mut self, path: &str, is_dir: bool) -> Result<u64, NtfsError> {
        let mut parts = Self::split_path(path)?;
        let name_u16 = parts.pop().ok_or(NtfsError::InvalidName)?;
        let mut parent_id = NTFS_ROOT_MFT_INDEX;
        for seg in &parts {
            let inode = self.inodes.get(&parent_id).ok_or(NtfsError::NotFound)?;
            if !inode.is_dir {
                return Err(NtfsError::NotADirectory);
            }
            let (_, next) = Self::find_child_in(inode, seg).ok_or(NtfsError::NotFound)?;
            parent_id = next;
        }
        {
            let parent = self.inodes.get(&parent_id).ok_or(NtfsError::NotFound)?;
            if !parent.is_dir {
                return Err(NtfsError::NotADirectory);
            }
            if Self::find_child_in(parent, &name_u16).is_some() {
                return Err(NtfsError::AlreadyExists);
            }
        }

        let id = self.next_mft;
        self.next_mft = self.next_mft.checked_add(1).ok_or(NtfsError::Overflow)?;
        let node = NtfsInode {
            mft_index: id,
            parent_index: parent_id,
            sequence_number: 1,
            is_dir,
            resident_data: if is_dir { None } else { Some(Vec::new()) },
            data_runs: Vec::new(),
            logical_size: 0,
            children: Vec::new(),
        };
        self.sync_mft_record(&node)?;
        self.inodes.insert(id, node);

        let parent = self.inodes.get_mut(&parent_id).ok_or(NtfsError::NotFound)?;
        parent.children.push((name_u16, id));
        let parent_snap = parent.clone();
        self.sync_mft_record(&parent_snap)?;
        Ok(id)
    }

    /// Writes `data` to `path`, choosing resident storage for small files and runlist-backed
    /// external clusters for larger files.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), NtfsError> {
        let id = self.lookup(path)?;
        let existing_runs = {
            let inode = self.inodes.get(&id).ok_or(NtfsError::NotFound)?;
            if inode.is_dir {
                return Err(NtfsError::IsADirectory);
            }
            inode.data_runs.clone()
        };

        if data.len() <= MAX_RESIDENT_BYTES {
            self.bitmap.free_runs(&existing_runs)?;
            let node = self.inodes.get_mut(&id).ok_or(NtfsError::NotFound)?;
            node.data_runs.clear();
            node.resident_data = Some(data.to_vec());
            node.logical_size = data.len() as u64;
            let snap = node.clone();
            self.sync_mft_record(&snap)?;
            return Ok(());
        }

        let needed_clusters = data.len().div_ceil(self.cluster_size);
        let new_runs = self.bitmap.alloc_runs(needed_clusters)?;
        // Copy payload into allocated clusters before freeing old runs so failed alloc preserves data.
        let mut written = 0usize;
        for run in &new_runs {
            let Some(lcn) = run.lcn else {
                continue;
            };
            let start = (lcn as usize)
                .checked_mul(self.cluster_size)
                .ok_or(NtfsError::Overflow)?;
            let span = (run.length as usize)
                .checked_mul(self.cluster_size)
                .ok_or(NtfsError::Overflow)?;
            let take = (data.len() - written).min(span);
            self.clusters[start..start + take].copy_from_slice(&data[written..written + take]);
            if take < span {
                self.clusters[start + take..start + span].fill(0);
            }
            written += take;
        }
        self.bitmap.free_runs(&existing_runs)?;

        let node = self.inodes.get_mut(&id).ok_or(NtfsError::NotFound)?;
        node.resident_data = None;
        node.data_runs = new_runs;
        node.logical_size = data.len() as u64;
        let snap = node.clone();
        self.sync_mft_record(&snap)?;
        Ok(())
    }

    /// Reads the entire contents of `path` (resident or non-resident runlist-backed).
    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, NtfsError> {
        let id = self.lookup(path)?;
        let inode = self.inodes.get(&id).ok_or(NtfsError::NotFound)?;
        if inode.is_dir {
            return Err(NtfsError::IsADirectory);
        }
        if let Some(ref res) = inode.resident_data {
            return Ok(res.clone());
        }
        let target_len = inode.logical_size as usize;
        let mut out = Vec::with_capacity(target_len);
        for run in &inode.data_runs {
            if out.len() >= target_len {
                break;
            }
            let span = (run.length as usize)
                .checked_mul(self.cluster_size)
                .ok_or(NtfsError::Overflow)?;
            let take = (target_len - out.len()).min(span);
            match run.lcn {
                None => out.resize(out.len() + take, 0),
                Some(lcn) => {
                    if lcn < 0 {
                        return Err(NtfsError::InvalidRunlist);
                    }
                    let start = (lcn as usize)
                        .checked_mul(self.cluster_size)
                        .ok_or(NtfsError::Overflow)?;
                    let end = start.checked_add(take).ok_or(NtfsError::Overflow)?;
                    if end > self.clusters.len() {
                        return Err(NtfsError::InvalidRunlist);
                    }
                    out.extend_from_slice(&self.clusters[start..end]);
                }
            }
        }
        Ok(out)
    }

    /// Lists directory entries at `path`.
    pub fn list_dir(&self, path: &str) -> Result<Vec<DirEntry>, NtfsError> {
        let id = self.lookup(path)?;
        let inode = self.inodes.get(&id).ok_or(NtfsError::NotFound)?;
        if !inode.is_dir {
            return Err(NtfsError::NotADirectory);
        }
        let mut entries = Vec::with_capacity(inode.children.len());
        for (name_u16, child_id) in &inode.children {
            let child = self.inodes.get(child_id).ok_or(NtfsError::NotFound)?;
            entries.push(DirEntry {
                name: decode_utf16le(name_u16),
                mft_index: *child_id,
                is_dir: child.is_dir,
            });
        }
        Ok(entries)
    }

    /// Removes a file or empty directory at `path`, releasing its clusters back to `$Bitmap`.
    pub fn delete(&mut self, path: &str) -> Result<(), NtfsError> {
        let mut parts = Self::split_path(path)?;
        let name_u16 = parts.pop().ok_or(NtfsError::InvalidName)?;
        let mut parent_id = NTFS_ROOT_MFT_INDEX;
        for seg in &parts {
            let inode = self.inodes.get(&parent_id).ok_or(NtfsError::NotFound)?;
            let (_, next) = Self::find_child_in(inode, seg).ok_or(NtfsError::NotFound)?;
            parent_id = next;
        }
        let (child_pos, child_id) = {
            let parent = self.inodes.get(&parent_id).ok_or(NtfsError::NotFound)?;
            Self::find_child_in(parent, &name_u16).ok_or(NtfsError::NotFound)?
        };
        let runs_to_free = {
            let child = self.inodes.get(&child_id).ok_or(NtfsError::NotFound)?;
            if child.is_dir && !child.children.is_empty() {
                return Err(NtfsError::DirectoryNotEmpty);
            }
            child.data_runs.clone()
        };

        self.bitmap.free_runs(&runs_to_free)?;
        self.inodes.remove(&child_id);
        self.mft_records.remove(&child_id);
        let parent = self.inodes.get_mut(&parent_id).ok_or(NtfsError::NotFound)?;
        parent.children.remove(child_pos);
        let snap = parent.clone();
        self.sync_mft_record(&snap)?;
        Ok(())
    }

    /// Serializes an inode's MFT record (1024 bytes) with USA fixup protection.
    fn sync_mft_record(&mut self, inode: &NtfsInode) -> Result<(), NtfsError> {
        let rec_size = self.boot.mft_record_size as usize;
        let mut rec = vec![0u8; rec_size];
        let mut pos = 56usize; // attributes follow 48-byte header + 6-byte USA + 2-byte pad

        if inode.is_dir {
            // Minimal resident `$INDEX_ROOT` header recording child count.
            let payload_len = 4u32;
            let attr_len = 24u32 + payload_len;
            rec[pos..pos + 4].copy_from_slice(&ATTR_INDEX_ROOT.to_le_bytes());
            rec[pos + 4..pos + 8].copy_from_slice(&attr_len.to_le_bytes());
            rec[pos + 8] = 0; // resident
            rec[pos + 16..pos + 20].copy_from_slice(&payload_len.to_le_bytes());
            rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
            rec[pos + 24..pos + 28].copy_from_slice(&(inode.children.len() as u32).to_le_bytes());
            pos += attr_len as usize;
        } else if let Some(ref res) = inode.resident_data {
            let val_len = res.len() as u32;
            let aligned_payload = res.len().div_ceil(8) * 8;
            let attr_len = 24u32 + aligned_payload as u32;
            if pos + attr_len as usize + 4 > rec_size {
                return Err(NtfsError::InvalidAttribute);
            }
            rec[pos..pos + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
            rec[pos + 4..pos + 8].copy_from_slice(&attr_len.to_le_bytes());
            rec[pos + 8] = 0; // resident
            rec[pos + 16..pos + 20].copy_from_slice(&val_len.to_le_bytes());
            rec[pos + 20..pos + 22].copy_from_slice(&24u16.to_le_bytes());
            rec[pos + 24..pos + 24 + res.len()].copy_from_slice(res);
            pos += attr_len as usize;
        } else {
            let encoded_runs = encode_runlist(&inode.data_runs)?;
            let run_off = 64u16;
            let attr_len = (usize::from(run_off) + encoded_runs.len()).div_ceil(8) * 8;
            if pos + attr_len + 4 > rec_size {
                return Err(NtfsError::InvalidAttribute);
            }
            let alloc_bytes = (inode.data_runs.iter().map(|r| r.length).sum::<u64>())
                * (self.cluster_size as u64);
            rec[pos..pos + 4].copy_from_slice(&ATTR_DATA.to_le_bytes());
            rec[pos + 4..pos + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
            rec[pos + 8] = 1; // non-resident
            rec[pos + 32..pos + 34].copy_from_slice(&run_off.to_le_bytes());
            rec[pos + 40..pos + 48].copy_from_slice(&alloc_bytes.to_le_bytes());
            rec[pos + 48..pos + 56].copy_from_slice(&inode.logical_size.to_le_bytes());
            rec[pos + 56..pos + 64].copy_from_slice(&inode.logical_size.to_le_bytes());
            rec[pos + usize::from(run_off)..pos + usize::from(run_off) + encoded_runs.len()]
                .copy_from_slice(&encoded_runs);
            pos += attr_len;
        }

        rec[pos..pos + 4].copy_from_slice(&ATTR_END.to_le_bytes());
        pos += 4;

        let flags = MFT_FLAG_IN_USE | if inode.is_dir { MFT_FLAG_DIRECTORY } else { 0 };
        let hdr = MftRecordHeader {
            usa_offset: 48,
            usa_count: ((rec_size / self.boot.bytes_per_sector as usize) + 1) as u16,
            sequence_number: inode.sequence_number,
            link_count: 1,
            attrs_offset: 56,
            flags,
            bytes_used: pos as u32,
            bytes_allocated: rec_size as u32,
            mft_record_number: inode.mft_index as u32,
        };
        hdr.encode(&mut rec)?;
        prepare_fixup(
            &mut rec,
            self.boot.bytes_per_sector as usize,
            inode.sequence_number,
        )?;
        self.mft_records.insert(inode.mft_index, rec);
        Ok(())
    }

    /// Returns a cloned copy of the raw fixup-protected MFT record (for tamper testing).
    #[must_use]
    pub fn raw_mft_record(&self, mft_index: u64) -> Option<Vec<u8>> {
        self.mft_records.get(&mft_index).cloned()
    }

    /// Replaces a raw MFT record (used in negative torn-write verification tests).
    pub fn overwrite_raw_mft_record(&mut self, mft_index: u64, raw: Vec<u8>) {
        self.mft_records.insert(mft_index, raw);
    }

    /// Verifies boot sector, every MFT USA fixup, every attribute/runlist encoding, non-overlap of
    /// allocated data clusters, and exact `$Bitmap` conservation.
    pub fn verify_volume(&self) -> Result<(), NtfsError> {
        let _ = NtfsBootSector::parse(&self.raw_boot)?;
        if !self.bitmap.verify_conservation() {
            return Err(NtfsError::BitmapCorrupt);
        }

        let mut seen = ClusterBitmap::new(self.total_clusters);
        seen.mark_allocated(0, 2)?; // VBR + $MFT seed

        for (&id, raw) in &self.mft_records {
            let mut copy = raw.clone();
            apply_fixup(&mut copy, self.boot.bytes_per_sector as usize)?;
            let hdr = MftRecordHeader::parse(&copy)?;
            if u64::from(hdr.mft_record_number) != id {
                return Err(NtfsError::InvalidMftRecord);
            }
            let mut off = usize::from(hdr.attrs_offset);
            while off < copy.len() {
                let Some(attr) = MftAttrHeader::parse(&copy[off..])? else {
                    break;
                };
                if attr.non_resident
                    && let Some((run_off, _)) = attr.non_resident_info
                {
                    let run_slice = &copy[off + usize::from(run_off)..off + attr.length as usize];
                    let runs = decode_runlist(run_slice, self.total_clusters as u64)?;
                    for r in runs {
                        if let Some(lcn) = r.lcn {
                            seen.mark_allocated(lcn as usize, r.length as usize)?;
                        }
                    }
                }
                off += attr.length as usize;
            }
        }

        if seen != self.bitmap {
            return Err(NtfsError::BitmapCorrupt);
        }
        // Verify parent links exist.
        for node in self.inodes.values() {
            if !self.inodes.contains_key(&node.parent_index) {
                return Err(NtfsError::InvalidMftRecord);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntfs_format_rw_resident_nonresident_fragmented_and_casefold() {
        let mut vol = NtfsVolume::format(512, 2, 64, 0xCAFE_BABE_1234_5678).unwrap();
        assert_eq!(vol.boot_sector().cluster_size(), 1024);
        vol.verify_volume().unwrap();

        vol.mkdir("/Docs").unwrap();
        vol.create_file("/docs/readme.txt").unwrap();
        vol.write_file("/DOCS/README.TXT", b"hello ntfs3").unwrap();
        assert_eq!(vol.read_file("/docs/Readme.Txt").unwrap(), b"hello ntfs3");
        assert!(vol.stat("/docs/readme.txt").unwrap().is_resident);

        // Write a non-resident file spanning multiple clusters.
        let big: Vec<u8> = (0..3500u32).map(|i| (i % 251) as u8).collect();
        vol.create_file("/big.bin").unwrap();
        vol.write_file("/big.bin", &big).unwrap();
        let st = vol.stat("/big.bin").unwrap();
        assert!(!st.is_resident);
        assert_eq!(st.allocated_clusters, 4);
        assert_eq!(vol.read_file("/big.bin").unwrap(), big);

        // Fragment allocation by placing a sentinel between two files and freeing the first.
        vol.create_file("/mid.bin").unwrap();
        vol.write_file("/mid.bin", &vec![0xAA; 1500]).unwrap();
        vol.delete("/big.bin").unwrap();
        let frag: Vec<u8> = (0..6500u32).map(|i| ((i * 7) % 253) as u8).collect();
        vol.create_file("/frag.bin").unwrap();
        vol.write_file("/frag.bin", &frag).unwrap();
        assert_eq!(vol.read_file("/frag.bin").unwrap(), frag);
        vol.verify_volume().unwrap();

        // Directory non-empty guard + clean delete & bitmap conservation.
        assert_eq!(vol.delete("/docs"), Err(NtfsError::DirectoryNotEmpty));
        vol.delete("/docs/readme.txt").unwrap();
        vol.delete("/docs").unwrap();
        vol.delete("/mid.bin").unwrap();
        vol.delete("/frag.bin").unwrap();
        assert_eq!(vol.bitmap().used_count(), 2);
        vol.verify_volume().unwrap();
    }

    #[test]
    fn ntfs_detects_torn_mft_sector_fixup() {
        let mut vol = NtfsVolume::format(512, 2, 32, 0x1122_3344).unwrap();
        let mft_id = vol.create_file("/test.txt").unwrap();
        let mut raw = vol.raw_mft_record(mft_id).unwrap();
        raw[510] ^= 0xFF; // corrupt first sector USA trailer
        vol.overwrite_raw_mft_record(mft_id, raw);
        assert_eq!(vol.verify_volume(), Err(NtfsError::FixupMismatch));
    }

    #[test]
    fn ntfs_runlist_roundtrip_sparse_and_negative_delta() {
        let runs = [
            DataRun {
                lcn: Some(20),
                length: 4,
            },
            DataRun {
                lcn: None,
                length: 3,
            },
            DataRun {
                lcn: Some(5),
                length: 2,
            },
        ];
        let encoded = encode_runlist(&runs).unwrap();
        let decoded = decode_runlist(&encoded, 64).unwrap();
        assert_eq!(decoded, runs);
        assert!(decode_runlist(&encoded, 10).is_err());
        assert_eq!(
            decode_runlist(&[0x11, 0x05], 64),
            Err(NtfsError::InvalidRunlist)
        );
    }
}
