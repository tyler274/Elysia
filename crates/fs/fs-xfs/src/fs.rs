//! Pure-safe read/write XFS v5 filesystem state machine and invariant checker.

use crate::XfsError;
use crate::ag::{Agf, Agfl, Agi, ag_alloc_blocks, ag_free_blocks};
use crate::dir::{DirEntry, FileType, validate_name};
use crate::extent::{Extent, ExtentState, FreeExtentTree, has_any_overlap};
use crate::inode::{DinodeV3, InodeFormat};
use crate::log::{LogRecord, records_to_replay};
use crate::sb::{Superblock, XFS_SB_SECTOR_SIZE};
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// In-memory representation of a single XFS v5 file or directory node.
#[derive(Debug, Clone)]
struct FsNode {
    ino: u64,
    ftype: FileType,
    mode: u16,
    uid: u32,
    gid: u32,
    nlink: u32,
    data: Vec<u8>,
    extents: Vec<Extent>,
    entries: BTreeMap<String, (u64, FileType)>,
}

/// Pure-safe RW XFS v5 filesystem backed by block storage and CRC32C metadata headers.
#[derive(Debug, Clone)]
pub struct XfsV5 {
    /// Superblock geometry and global counters.
    pub sb: Superblock,
    /// Per-AG free-space headers (`AGF`).
    pub agfs: Vec<Agf>,
    /// Per-AG inode headers (`AGI`).
    pub agis: Vec<Agi>,
    /// Per-AG free-list headers (`AGFL`).
    pub agfls: Vec<Agfl>,
    /// Free-extent allocator (AG 0 simplified contiguous pool).
    free_tree: FreeExtentTree,
    /// Raw data blocks indexed by physical block number.
    blocks: BTreeMap<u64, Vec<u8>>,
    /// Inode table indexed by inode number.
    nodes: BTreeMap<u64, FsNode>,
    /// Next inode number to allocate.
    next_ino: u64,
    /// Monotonic journal LSN counter.
    next_lsn: u64,
    /// Last checkpointed LSN.
    checkpoint_lsn: u64,
    /// Journal frames recorded since last checkpoint.
    journal: Vec<LogRecord>,
}

impl XfsV5 {
    /// Formats a fresh pure-safe RW XFS v5 filesystem.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidGeometry`] if the requested geometry is invalid.
    pub fn format(
        blocksize: u32,
        sectsize: u16,
        agcount: u32,
        agblocks: u32,
    ) -> Result<Self, XfsError> {
        let sb = Superblock::new(blocksize, sectsize, agcount, agblocks)?;
        let mut agfs = Vec::with_capacity(agcount as usize);
        let mut agis = Vec::with_capacity(agcount as usize);
        let mut agfls = Vec::with_capacity(agcount as usize);
        for seqno in 0..agcount {
            agfs.push(Agf {
                versionnum: 1,
                seqno,
                length: agblocks,
                bnoroot: 1,
                cntroot: 2,
                freeblks: agblocks - 4,
                flfirst: 0,
                fllast: 0,
                flcount: 0,
                crc: 0,
            });
            agis.push(Agi {
                versionnum: 1,
                seqno,
                length: agblocks,
                count: if seqno == 0 { 64 } else { 0 },
                root: 3,
                level: 1,
                freecount: if seqno == 0 { 63 } else { 0 },
                crc: 0,
            });
            agfls.push(Agfl { seqno, crc: 0 });
        }
        let root_node = FsNode {
            ino: sb.rootino,
            ftype: FileType::Directory,
            mode: 0o040_755,
            uid: 0,
            gid: 0,
            nlink: 2,
            data: Vec::new(),
            extents: Vec::new(),
            entries: BTreeMap::new(),
        };
        let mut nodes = BTreeMap::new();
        nodes.insert(sb.rootino, root_node);
        Ok(Self {
            sb,
            agfs,
            agis,
            agfls,
            free_tree: FreeExtentTree::new(4, (agblocks - 4) as u64),
            blocks: BTreeMap::new(),
            nodes,
            next_ino: sb.rootino + 1,
            next_lsn: 1,
            checkpoint_lsn: 0,
            journal: Vec::new(),
        })
    }

    /// Validates raw on-disk XFS v5 `SB`, `AGF 0`, `AGI 0`, and `AGFL 0` sectors
    /// (compatible with real `mkfs.xfs -m crc=1` images!).
    ///
    /// # Errors
    /// Returns [`XfsError`] if any header fails magic, version, or CRC32C checks.
    pub fn verify_on_disk_headers(
        sb_sector: &[u8],
        agf0_sector: &[u8],
        agi0_sector: &[u8],
        agfl0_sector: &[u8],
    ) -> Result<(Superblock, Agf, Agi, Agfl), XfsError> {
        let sb = Superblock::decode(sb_sector)?;
        let agf = Agf::decode(agf0_sector)?;
        let agi = Agi::decode(agi0_sector)?;
        let agfl = Agfl::decode(agfl0_sector)?;
        if [agf.seqno, agi.seqno, agfl.seqno] != [0; 3] {
            return Err(XfsError::InvalidGeometry);
        }
        if [agf.length, agi.length] != [sb.agblocks; 2] {
            return Err(XfsError::InvalidGeometry);
        }
        Ok((sb, agf, agi, agfl))
    }

    /// Encodes the four AG 0 metadata sectors (`SB`, `AGF`, `AGI`, `AGFL`).
    #[must_use]
    pub fn encode_ag0_sectors(&self) -> [[u8; XFS_SB_SECTOR_SIZE]; 4] {
        [
            self.sb.encode(),
            self.agfs[0].encode(),
            self.agis[0].encode(),
            self.agfls[0].encode(),
        ]
    }

    /// Creates a new regular file in directory `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, missing parent, duplicate entry, or space error.
    pub fn create(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        self.insert_entry(
            parent_ino,
            name,
            FileType::Regular,
            0o100_000 | (mode & 0o7777),
        )
    }

    /// Creates a new subdirectory in directory `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, missing parent, duplicate entry, or space error.
    pub fn mkdir(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        self.insert_entry(
            parent_ino,
            name,
            FileType::Directory,
            0o040_000 | (mode & 0o7777),
        )
    }

    fn allocate_number(&mut self) -> Result<u64, XfsError> {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.checked_add(1).ok_or(XfsError::Overflow)?;
        if self.agis[0].freecount == 0 {
            self.agis[0].count = self.agis[0].count.saturating_add(64);
            self.agis[0].freecount = 64;
            self.sb.icount = self.sb.icount.saturating_add(64);
            self.sb.ifree = self.sb.ifree.saturating_add(64);
        }
        self.agis[0].freecount -= 1;
        self.sb.ifree = self.sb.ifree.saturating_sub(1);
        Ok(ino)
    }

    fn insert_entry(
        &mut self,
        parent_ino: u64,
        name: &str,
        ftype: FileType,
        mode: u16,
    ) -> Result<u64, XfsError> {
        validate_name(name)?;
        let parent = self.nodes.get(&parent_ino).ok_or(XfsError::NotFound)?;
        if parent.ftype != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        if parent.entries.contains_key(name) {
            return Err(XfsError::AlreadyExists);
        }
        let ino = self.allocate_number()?;

        let node = FsNode {
            ino,
            ftype,
            mode,
            uid: 0,
            gid: 0,
            nlink: if ftype == FileType::Directory { 2 } else { 1 },
            data: Vec::new(),
            extents: Vec::new(),
            entries: BTreeMap::new(),
        };
        self.nodes.insert(ino, node);
        let parent_mut = self.nodes.get_mut(&parent_ino).ok_or(XfsError::NotFound)?;
        parent_mut.entries.insert(name.to_string(), (ino, ftype));
        if ftype == FileType::Directory {
            parent_mut.nlink = parent_mut.nlink.saturating_add(1);
        }
        self.append_log(ino, b"create");
        Ok(ino)
    }

    /// Looks up a child entry by name in `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] or [`XfsError::InvalidFileType`].
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<u64, XfsError> {
        let parent = self.nodes.get(&parent_ino).ok_or(XfsError::NotFound)?;
        if parent.ftype != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        parent
            .entries
            .get(name)
            .map(|(ino, _)| *ino)
            .ok_or(XfsError::NotFound)
    }

    /// Lists entries inside directory `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] or [`XfsError::InvalidFileType`].
    pub fn readdir(&self, parent_ino: u64) -> Result<Vec<DirEntry>, XfsError> {
        let parent = self.nodes.get(&parent_ino).ok_or(XfsError::NotFound)?;
        if parent.ftype != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        Ok(parent
            .entries
            .iter()
            .map(|(name, (ino, ftype))| DirEntry {
                ino: *ino,
                ftype: *ftype,
                name: name.clone(),
            })
            .collect())
    }

    /// Writes `payload` to regular file `ino` starting at `offset`, allocating
    /// non-overlapping physical extents and updating AG0 free-block conservation.
    ///
    /// # Errors
    /// Returns [`XfsError`] on missing inode, wrong file type, or out-of-space.
    pub fn write(&mut self, ino: u64, offset: usize, payload: &[u8]) -> Result<usize, XfsError> {
        let bs = self.sb.blocksize as usize;
        let node = self.nodes.get(&ino).ok_or(XfsError::NotFound)?;
        if node.ftype != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        let end = offset
            .checked_add(payload.len())
            .ok_or(XfsError::Overflow)?;
        let needed_blocks = end.div_ceil(bs) as u64;
        let current_blocks: u64 = node.extents.iter().map(|e| e.block_count as u64).sum();

        if needed_blocks > current_blocks {
            self.extend_file(ino, current_blocks, needed_blocks - current_blocks)?;
        }
        self.write_data(ino, offset, end, payload)
    }

    fn extend_file(&mut self, ino: u64, current_blocks: u64, delta: u64) -> Result<(), XfsError> {
        let ag_len = self.agfs[0].length as u64;
        let free_now = self.agfs[0].freeblks as u64;
        let used_now = ag_len
            .checked_sub(4)
            .and_then(|avail| avail.checked_sub(free_now))
            .ok_or(XfsError::ConservationViolation)?;
        let (_new_used, new_free) = ag_alloc_blocks(ag_len, 4, used_now, free_now, delta)?;
        let phys_start = self.free_tree.alloc(delta)?;
        self.agfs[0].freeblks = u32::try_from(new_free).map_err(|_| XfsError::Overflow)?;
        self.sb.fdblocks = self
            .sb
            .fdblocks
            .checked_sub(delta)
            .ok_or(XfsError::NoSpace)?;

        let ext = Extent {
            state: ExtentState::Normal,
            start_off: current_blocks,
            start_block: phys_start,
            block_count: u32::try_from(delta).map_err(|_| XfsError::Overflow)?,
        };
        let node_mut = self.nodes.get_mut(&ino).ok_or(XfsError::NotFound)?;
        node_mut.extents.push(ext);
        Ok(())
    }

    fn write_data(
        &mut self,
        ino: u64,
        offset: usize,
        end: usize,
        payload: &[u8],
    ) -> Result<usize, XfsError> {
        let bs = self.sb.blocksize as usize;

        let node_mut = self.nodes.get_mut(&ino).ok_or(XfsError::NotFound)?;
        if end > node_mut.data.len() {
            node_mut.data.resize(end, 0);
        }
        node_mut.data[offset..end].copy_from_slice(payload);
        // Mirror bytes into block map for physical-block read verification.
        for ext in &node_mut.extents {
            for b in 0..ext.block_count as u64 {
                let lo = ((ext.start_off + b) as usize) * bs;
                let hi = (lo + bs).min(node_mut.data.len());
                let mut blk = alloc::vec![0u8; bs];
                if lo < node_mut.data.len() {
                    blk[..hi - lo].copy_from_slice(&node_mut.data[lo..hi]);
                }
                self.blocks.insert(ext.start_block + b, blk);
            }
        }
        self.append_log(ino, b"write");
        Ok(payload.len())
    }

    /// Reads up to `len` bytes from regular file `ino` starting at `offset` via
    /// its physical extent map.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] or [`XfsError::InvalidFileType`].
    pub fn read(&self, ino: u64, offset: usize, len: usize) -> Result<Vec<u8>, XfsError> {
        let bs = self.sb.blocksize as usize;
        let node = self.nodes.get(&ino).ok_or(XfsError::NotFound)?;
        if node.ftype != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        if offset >= node.data.len() || len == 0 {
            return Ok(Vec::new());
        }
        let end = offset.saturating_add(len).min(node.data.len());
        let mut out = alloc::vec![0u8; end - offset];
        for ext in &node.extents {
            for b in 0..ext.block_count as u64 {
                let blk_lo = ((ext.start_off + b) as usize) * bs;
                let blk_hi = blk_lo + bs;
                let copy_lo = blk_lo.max(offset);
                let copy_hi = blk_hi.min(end);
                if copy_lo < copy_hi
                    && let Some(blk) = self.blocks.get(&(ext.start_block + b))
                {
                    out[copy_lo - offset..copy_hi - offset]
                        .copy_from_slice(&blk[copy_lo - blk_lo..copy_hi - blk_lo]);
                }
            }
        }
        Ok(out)
    }

    fn unlink_target(&self, parent_ino: u64, name: &str) -> Result<(u64, FileType), XfsError> {
        let (target_ino, ftype) = {
            let parent = self.nodes.get(&parent_ino).ok_or(XfsError::NotFound)?;
            if parent.ftype != FileType::Directory {
                return Err(XfsError::InvalidFileType);
            }
            *parent.entries.get(name).ok_or(XfsError::NotFound)?
        };
        if ftype == FileType::Directory {
            let dir = self.nodes.get(&target_ino).ok_or(XfsError::NotFound)?;
            if !dir.entries.is_empty() {
                return Err(XfsError::NotEmpty);
            }
        }
        Ok((target_ino, ftype))
    }

    /// Unlinks a file or empty directory from `parent_ino`, returning its extents
    /// to the AG free-extent tree and preserving block conservation.
    ///
    /// # Errors
    /// Returns [`XfsError`] if missing, wrong type, or directory non-empty.
    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> Result<(), XfsError> {
        let (target_ino, ftype) = self.unlink_target(parent_ino, name)?;
        let extents = self
            .nodes
            .get(&target_ino)
            .ok_or(XfsError::NotFound)?
            .extents
            .clone();
        // Validate and stage AG/free-tree updates before removing the inode or
        // directory entry so any conservation or overlap error leaves state intact.
        let ag_len = self.agfs[0].length as u64;
        let mut free_now = self.agfs[0].freeblks as u64;
        let mut fdblocks = self.sb.fdblocks;
        let mut staged_tree = self.free_tree.clone();
        for ext in &extents {
            let delta = ext.block_count as u64;
            let used_now = ag_len
                .checked_sub(4)
                .and_then(|avail| avail.checked_sub(free_now))
                .ok_or(XfsError::ConservationViolation)?;
            let (_new_used, new_free) = ag_free_blocks(ag_len, 4, used_now, free_now, delta)?;
            staged_tree.free(ext.start_block, delta)?;
            let _ = u32::try_from(new_free).map_err(|_| XfsError::Overflow)?;
            free_now = new_free;
            fdblocks = fdblocks.saturating_add(delta);
        }
        let new_freeblks = u32::try_from(free_now).map_err(|_| XfsError::Overflow)?;

        self.nodes.remove(&target_ino);
        let parent_mut = self.nodes.get_mut(&parent_ino).ok_or(XfsError::NotFound)?;
        parent_mut.entries.remove(name);
        if ftype == FileType::Directory {
            parent_mut.nlink = parent_mut.nlink.saturating_sub(1);
        }
        self.free_tree = staged_tree;
        self.agfs[0].freeblks = new_freeblks;
        self.sb.fdblocks = fdblocks;
        for ext in &extents {
            let delta = ext.block_count as u64;
            for b in 0..delta {
                self.blocks.remove(&(ext.start_block + b));
            }
        }
        self.agis[0].freecount = self.agis[0].freecount.saturating_add(1);
        self.sb.ifree = self.sb.ifree.saturating_add(1);
        self.append_log(target_ino, b"unlink");
        Ok(())
    }

    /// Exports the v3 on-disk inode core for `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] if `ino` does not exist.
    pub fn export_dinode(&self, ino: u64) -> Result<DinodeV3, XfsError> {
        let node = self.nodes.get(&ino).ok_or(XfsError::NotFound)?;
        let nblocks: u64 = node.extents.iter().map(|e| e.block_count as u64).sum();
        Ok(DinodeV3 {
            mode: node.mode,
            format: if node.ftype == FileType::Directory {
                InodeFormat::Local
            } else {
                InodeFormat::Extents
            },
            uid: node.uid,
            gid: node.gid,
            nlink: node.nlink,
            size: node.data.len() as u64,
            nblocks,
            nextents: node.extents.len() as u32,
            ino: node.ino,
            crc: 0,
        })
    }

    fn append_log(&mut self, target_ino: u64, op: &[u8]) {
        let lsn = self.next_lsn;
        self.next_lsn += 1;
        self.journal.push(LogRecord {
            lsn,
            cycle: 1,
            target_ino,
            payload: op.to_vec(),
        });
    }

    /// Checkpoints all pending journal records and clears the in-flight log buffer.
    pub fn sync_journal(&mut self) -> u64 {
        if let Some(last) = self.journal.last() {
            self.checkpoint_lsn = last.lsn;
        }
        self.journal.clear();
        self.checkpoint_lsn
    }

    /// Verifies and counts journal records needing replay past `checkpoint_lsn`.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidLogRecord`] if LSN ordering is violated.
    pub fn replay_journal_count(&self) -> Result<usize, XfsError> {
        Ok(records_to_replay(&self.journal, self.checkpoint_lsn)?.len())
    }

    /// `xfstests`-compatible filesystem invariant checker verifying AG header
    /// conservation, zero physical/logical extent overlap across all inodes,
    /// and SB/AG0 header CRC32C roundtrip integrity.
    ///
    /// # Errors
    /// Returns [`XfsError`] if any invariant is violated.
    pub fn check_invariants(&self) -> Result<(), XfsError> {
        let sectors = self.encode_ag0_sectors();
        let _ = Self::verify_on_disk_headers(&sectors[0], &sectors[1], &sectors[2], &sectors[3])?;

        let mut all_extents = Vec::new();
        let mut used_blocks = 0u64;
        for node in self.nodes.values() {
            if has_any_overlap(&node.extents) {
                return Err(XfsError::ExtentOverlap);
            }
            for e in &node.extents {
                used_blocks = used_blocks
                    .checked_add(e.block_count as u64)
                    .ok_or(XfsError::Overflow)?;
                // Check physical-only overlap globally across files.
                all_extents.push(Extent {
                    state: e.state,
                    start_off: e.start_block, // reuse field for global physical uniqueness check
                    start_block: e.start_block,
                    block_count: e.block_count,
                });
            }
        }
        if has_any_overlap(&all_extents) {
            return Err(XfsError::ExtentOverlap);
        }
        if self.free_tree.free_blocks() != self.agfs[0].freeblks as u64 {
            return Err(XfsError::ConservationViolation);
        }
        if used_blocks + self.free_tree.free_blocks() + 4 != self.agfs[0].length as u64 {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inode_chunk_is_extended_only_after_last_free_slot() {
        let mut fs = XfsV5::format(4096, 512, 1, 128).unwrap();
        let root = fs.sb.rootino;
        for i in 0..63 {
            fs.create(root, &alloc::format!("entry-{i}"), 0o644)
                .unwrap();
        }
        assert_eq!((fs.sb.icount, fs.sb.ifree), (64, 0));
        fs.create(root, "next", 0o600).unwrap();
        assert_eq!((fs.sb.icount, fs.sb.ifree), (128, 63));
        assert_eq!((fs.agis[0].count, fs.agis[0].freecount), (128, 63));
    }

    #[test]
    fn extend_file_rejects_corrupted_ag_counters_without_underflow() {
        let mut fs = XfsV5::format(4096, 512, 1, 128).unwrap();
        let root = fs.sb.rootino;
        let f1 = fs.create(root, "f", 0o644).unwrap();
        fs.agfs[0].freeblks = 128;
        assert_eq!(
            fs.write(f1, 0, &[1u8; 4096]),
            Err(XfsError::ConservationViolation)
        );
    }

    #[test]
    fn failed_unlink_preserves_namespace_and_inode() {
        let mut fs = XfsV5::format(4096, 512, 1, 128).unwrap();
        let root = fs.sb.rootino;
        let f1 = fs.create(root, "f", 0o644).unwrap();
        fs.write(f1, 0, &[0x5au8; 4096]).unwrap();
        let orig_free = fs.agfs[0].freeblks;
        fs.agfs[0].freeblks = 128;
        assert_eq!(fs.unlink(root, "f"), Err(XfsError::ConservationViolation));
        assert_eq!(fs.lookup(root, "f"), Ok(f1));
        assert_eq!(fs.read(f1, 0, 4096).unwrap(), alloc::vec![0x5au8; 4096]);
        assert!(fs.export_dinode(f1).is_ok());
        fs.agfs[0].freeblks = orig_free;
        fs.unlink(root, "f").unwrap();
        assert_eq!(fs.lookup(root, "f"), Err(XfsError::NotFound));
    }

    #[test]
    fn rw_lifecycle_invariants_and_journal_replay() {
        let mut fs = XfsV5::format(4096, 512, 2, 256).unwrap();
        let root = fs.sb.rootino;
        let dir = fs.mkdir(root, "sub", 0o755).unwrap();
        let f1 = fs.create(dir, "hello.txt", 0o644).unwrap();
        let payload = alloc::vec![0x5a; 9000];
        fs.write(f1, 0, &payload).unwrap();
        assert_eq!(fs.read(f1, 0, payload.len()).unwrap(), payload);
        assert_eq!(fs.lookup(dir, "hello.txt").unwrap(), f1);
        assert_eq!(fs.readdir(dir).unwrap().len(), 1);
        assert_eq!(fs.replay_journal_count().unwrap(), 3);
        fs.sync_journal();
        assert_eq!(fs.replay_journal_count().unwrap(), 0);
        fs.check_invariants().unwrap();

        // v3 dinode roundtrip
        let raw_ino = fs.export_dinode(f1).unwrap().encode();
        assert_eq!(DinodeV3::decode(&raw_ino).unwrap().size, 9000);

        // Non-empty rmdir fails closed
        assert_eq!(fs.unlink(root, "sub"), Err(XfsError::NotEmpty));

        fs.unlink(dir, "hello.txt").unwrap();
        fs.unlink(root, "sub").unwrap();
        fs.check_invariants().unwrap();
        assert_eq!(fs.agfs[0].freeblks, 252);
    }

    #[cfg(all(feature = "std", not(miri)))]
    #[test]
    fn live_mkfs_xfs_v5_headers_match_if_installed() {
        use std::io::{Read, Seek, SeekFrom};
        use std::process::Command;

        if Command::new("mkfs.xfs")
            .arg("-V")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_err()
        {
            return;
        }
        let path =
            std::env::temp_dir().join(format!("elysia-fs-xfs-oracle-{}.img", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(320 * 1024 * 1024).unwrap();
        drop(file);

        let status = Command::new("mkfs.xfs")
            .args([
                "-f",
                "-q",
                "-m",
                "crc=1",
                "-b",
                "size=4096",
                "-s",
                "size=512",
                "-d",
                "agcount=2",
            ])
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());

        let mut f = std::fs::File::open(&path).unwrap();
        let mut s0 = [0u8; 512];
        let mut s1 = [0u8; 512];
        let mut s2 = [0u8; 512];
        let mut s3 = [0u8; 512];
        f.seek(SeekFrom::Start(0)).unwrap();
        f.read_exact(&mut s0).unwrap();
        f.seek(SeekFrom::Start(512)).unwrap();
        f.read_exact(&mut s1).unwrap();
        f.seek(SeekFrom::Start(1024)).unwrap();
        f.read_exact(&mut s2).unwrap();
        f.seek(SeekFrom::Start(1536)).unwrap();
        f.read_exact(&mut s3).unwrap();

        let (sb, agf, agi, agfl) = XfsV5::verify_on_disk_headers(&s0, &s1, &s2, &s3).unwrap();
        assert_eq!(sb.blocksize, 4096);
        assert_eq!(sb.agcount, 2);
        assert_eq!(sb.rootino, 128);
        assert_eq!(agf.seqno, 0);
        assert_eq!(agi.seqno, 0);
        assert_eq!(agfl.seqno, 0);

        // Corrupt a byte in SB and confirm fail-closed BadCrc.
        s0[84] ^= 0x01;
        assert_eq!(
            XfsV5::verify_on_disk_headers(&s0, &s1, &s2, &s3),
            Err(XfsError::BadCrc)
        );
        let _ = std::fs::remove_file(&path);
    }
}
