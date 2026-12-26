//! Full clean-room RW F2FS filesystem implementation over [`BlockDev`].

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::block_dev::BlockDev;
use crate::cp::{
    CP_COMPACT_SUM_FLAG, CP_NAT_BITS_FLAG, CP_ORPHAN_PRESENT_FLAG, CP_TRIMMED_FLAG, CP_UMOUNT_FLAG,
    Checkpoint, NAT_JOURNAL_ENTRIES, NAT_JOURNAL_ENTRY_SIZE, SIT_JOURNAL_ENTRIES,
    SIT_JOURNAL_ENTRY_SIZE, SUM_COMPACT_DATA_ENTRIES, SUM_COMPACT_DATA_OFFSET, SUM_JOURNAL_SIZE,
};
use crate::crc::{is_valid_name, names_equal};
use crate::dir::{
    DirEntry, insert_dentry_block, insert_dot_entry_block, insert_inline_dentry, list_dentry_block,
    list_inline_dentries, remove_dentry_block, remove_inline_dentry,
};
use crate::error::{F2fsError, Result};
use crate::meta::{
    CursegState, CursegType, ENTRIES_IN_SUM, NAT_ENTRY_PER_BLOCK, NAT_ENTRY_SIZE, NatEntry,
    SIT_ENTRY_PER_BLOCK, SIT_ENTRY_SIZE, SUMMARY_SIZE, SegmentAllocator, SitEntry, Summary,
    SummaryBlock, nid_to_nat_pos, segno_to_sit_pos,
};
use crate::node::{
    ADDRS_PER_BLOCK, DataBlockLoc, DirectNodeBlock, F2FS_CASEFOLD_FL, F2FS_DATA_EXIST,
    F2FS_EXTRA_ATTR, F2FS_FT_DIR, F2FS_FT_REG_FILE, F2FS_FT_SYMLINK, F2FS_INLINE_DATA,
    F2FS_INLINE_DENTRY, F2FS_INLINE_DOTS, F2FS_INLINE_XATTR, IndirectNodeBlock, InodeBlock,
    NodeFooter, S_IFDIR, S_IFLNK, S_IFREG, locate_data_block,
};
use crate::sb::{F2FS_BLKSIZE, F2FS_SUPER_OFFSET, NEW_ADDR, NULL_ADDR, Superblock};
use crate::xattr::{XattrEntry, encode_xattrs, parse_xattrs};

/// Maximum `WarmNode` chain steps walked during `fsync` roll-forward recovery.
pub const MAX_ROLL_FORWARD_STEPS: usize = 4096;
/// Maximum directory depth walked during rename descendant-cycle detection.
pub const MAX_RENAME_DEPTH: usize = 256;

/// Summary metadata returned by [`F2fs::statfs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStats {
    /// Block size in bytes (`4096`).
    pub block_size: u64,
    /// Total user-allocatable blocks.
    pub blocks: u64,
    /// Free user-allocatable blocks.
    pub blocks_free: u64,
    /// Valid inode count.
    pub files: u64,
    /// Estimated free node IDs.
    pub files_free: u64,
    /// Maximum filename length (`255`).
    pub name_length: u64,
}

/// Mounted clean-room read/write F2FS filesystem.
pub struct F2fs<D: BlockDev> {
    dev: D,
    /// Validated superblock.
    pub sb: Superblock,
    /// Active checkpoint metadata.
    pub cp: Checkpoint,
    /// Active checkpoint pack index (`0` or `1`).
    active_cp_pack: usize,
    /// 6-log hot/warm/cold segment allocator and SIT table.
    pub alloc: SegmentAllocator,
    /// In-memory NAT table cache indexed by `nid`.
    nat_cache: Vec<NatEntry>,
    /// Dirty NAT block offsets needing flush on checkpoint.
    dirty_nat_blocks: BTreeSet<u32>,
    /// Dirty SIT block offsets needing flush on checkpoint.
    dirty_sit_blocks: BTreeSet<u32>,
    /// Last node block written to `WarmNode` chain (for `fsync` chaining).
    last_warm_node_blk: Option<u32>,
    /// In-memory SSA summary blocks for the 6 active logs (`Hot/Warm/Cold` data then node).
    curseg_sums: [SummaryBlock; 6],
    /// Main-area segment numbers currently represented by `curseg_sums[0..6]`.
    curseg_sum_segno: [u32; 6],
    /// Number of nodes recovered by roll-forward during the most recent mount.
    pub recovered_nodes: usize,
    /// Whether this mount is read-only.
    read_only: bool,
}

impl<D: BlockDev> F2fs<D> {
    /// Formats a brand-new clean F2FS volume onto `dev` and returns the mounted handle.
    pub fn format(mut dev: D, volume_name: &str, uuid: [u8; 16], feature: u32) -> Result<Self> {
        if dev.block_size() != F2FS_BLKSIZE {
            return Err(F2fsError::InvalidBlockSize);
        }
        let sb = Superblock::build_layout(dev.block_count(), volume_name, uuid, feature)?;
        let sb_bytes = sb.encode();
        let mut sb0 = [0u8; F2FS_BLKSIZE];
        sb0[F2FS_SUPER_OFFSET..F2FS_SUPER_OFFSET + sb_bytes.len()].copy_from_slice(&sb_bytes);
        dev.write_block(0, &sb0)?;
        dev.write_block(1, &sb0)?;

        let cp = Checkpoint::new_initial(&sb);
        let cursegs = [
            CursegState {
                segno: cp.cur_data_segno[0],
                next_blkoff: cp.cur_data_blkoff[0],
            },
            CursegState {
                segno: cp.cur_data_segno[1],
                next_blkoff: cp.cur_data_blkoff[1],
            },
            CursegState {
                segno: cp.cur_data_segno[2],
                next_blkoff: cp.cur_data_blkoff[2],
            },
            CursegState {
                segno: cp.cur_node_segno[0],
                next_blkoff: cp.cur_node_blkoff[0],
            },
            CursegState {
                segno: cp.cur_node_segno[1],
                next_blkoff: cp.cur_node_blkoff[1],
            },
            CursegState {
                segno: cp.cur_node_segno[2],
                next_blkoff: cp.cur_node_blkoff[2],
            },
        ];
        let sit = vec![SitEntry::default(); sb.segment_count_main as usize];
        let mut alloc = SegmentAllocator::new(cursegs, sit);
        for i in 0..6 {
            let s = alloc.cursegs[i].segno as usize;
            if s < alloc.sit.len() {
                alloc.sit[s].set_seg_type(i as u8);
            }
        }

        // Zero SIT, NAT, and SSA areas.
        let zero = [0u8; F2FS_BLKSIZE];
        let bps = sb.blocks_per_seg();
        let nat_blocks = (sb.segment_count_nat / 2) * bps;
        let sit_blocks = (sb.segment_count_sit / 2) * bps;
        for blk in sb.sit_blkaddr..sb.main_blkaddr {
            dev.write_block(u64::from(blk), &zero)?;
        }

        // Seed NAT slots for virtual node/meta inodes (1 and 2).
        let max_nids = (nat_blocks as usize) * NAT_ENTRY_PER_BLOCK;
        let mut nat_cache = vec![NatEntry::default(); max_nids.min(65536)];
        nat_cache[sb.node_ino as usize] = NatEntry {
            version: 0,
            ino: sb.node_ino,
            block_addr: 1,
        };
        nat_cache[sb.meta_ino as usize] = NatEntry {
            version: 0,
            ino: sb.meta_ino,
            block_addr: 1,
        };

        let mut fs = Self {
            dev,
            sb,
            cp,
            active_cp_pack: 0,
            alloc,
            nat_cache,
            dirty_nat_blocks: (0..nat_blocks.min(2)).collect(),
            dirty_sit_blocks: (0..sit_blocks.min(2)).collect(),
            last_warm_node_blk: None,
            curseg_sums: Self::empty_curseg_sums(),
            curseg_sum_segno: cursegs.map(|c| c.segno),
            recovered_nodes: 0,
            read_only: false,
        };

        // Allocate root directory inode (nid = 3) and its initial dentry block (`.` and `..`).
        let root_ino = fs.sb.root_ino;
        let mut root_node = InodeBlock::new(root_ino, S_IFDIR | 0o755, fs.cp.checkpoint_ver);
        if fs.sb.has_extra_attr() {
            root_node.set_inline_flags(F2FS_EXTRA_ATTR);
            root_node.raw[crate::node::INODE_OFF_ADDR..crate::node::INODE_OFF_ADDR + 2]
                .copy_from_slice(&12u16.to_le_bytes());
        }
        if fs.sb.has_casefold() {
            root_node.set_flags(F2FS_CASEFOLD_FL);
        }
        root_node.set_links(2);
        root_node.set_pino(root_ino);
        root_node.set_size(F2FS_BLKSIZE as u64);
        root_node.set_blocks(2);

        let (dentry_blkaddr, dseg, doff) = fs.alloc.alloc_block(&fs.sb, CursegType::HotData)?;
        let mut dblk = [0u8; F2FS_BLKSIZE];
        insert_dot_entry_block(&mut dblk, b".", root_ino)?;
        insert_dot_entry_block(&mut dblk, b"..", root_ino)?;
        fs.dev.write_block(u64::from(dentry_blkaddr), &dblk)?;
        fs.update_ssa_entry(
            dseg,
            doff,
            0,
            Summary {
                nid: root_ino,
                version: 0,
                ofs_in_node: 0,
            },
        )?;
        root_node.set_addr(0, dentry_blkaddr)?;

        let (root_blkaddr, rseg, roff) = fs.alloc.alloc_block(&fs.sb, CursegType::HotNode)?;
        if fs.sb.has_inode_checksum() {
            root_node.update_checksum(fs.sb.chksum_seed());
        }
        let rbytes = root_node.encode();
        fs.dev.write_block(u64::from(root_blkaddr), &rbytes)?;
        fs.update_ssa_entry(
            rseg,
            roff,
            1,
            Summary {
                nid: root_ino,
                version: 0,
                ofs_in_node: 0,
            },
        )?;
        fs.set_nat_entry(
            root_ino,
            NatEntry {
                version: 0,
                ino: root_ino,
                block_addr: root_blkaddr,
            },
        )?;
        fs.mark_sit_dirty(dseg);
        fs.mark_sit_dirty(rseg);
        fs.cp.valid_inode_count = 1;
        fs.cp.valid_node_count = 1;
        fs.cp.valid_block_count = 2;
        fs.cp.next_free_nid = root_ino + 1;

        fs.sync_checkpoint(true)?;
        Ok(fs)
    }

    /// Mounts an existing F2FS volume from `dev` (runs roll-forward recovery if unclean).
    pub fn mount(dev: D, read_only: bool) -> Result<Self> {
        if dev.block_size() != F2FS_BLKSIZE {
            return Err(F2fsError::InvalidBlockSize);
        }
        let mut b0 = [0u8; F2FS_BLKSIZE];
        let mut b1 = [0u8; F2FS_BLKSIZE];
        dev.read_block(0, &mut b0)?;
        dev.read_block(1, &mut b1)?;
        let sb = Superblock::select_valid(&b0, &b1)?;
        let bps = sb.blocks_per_seg();

        let pack0 = Self::try_load_cp_pack(&dev, &sb, sb.cp_blkaddr);
        let pack1 = Self::try_load_cp_pack(&dev, &sb, sb.cp_blkaddr + bps);
        let (active_cp_pack, cp) =
            Checkpoint::pick_newer(pack0, pack1).ok_or(F2fsError::NoValidCheckpoint)?;
        if cp.has_error() {
            return Err(F2fsError::CorruptData);
        }

        // Load SIT entries from the active ping-pong copy of each SIT block.
        let sit_half_blks = (sb.segment_count_sit / 2) * bps;
        let sit_entries_needed = sb.segment_count_main as usize;
        let mut sit = Vec::with_capacity(sit_entries_needed);
        let mut blk = [0u8; F2FS_BLKSIZE];
        for seg_idx in 0..sit_entries_needed {
            let (sit_off, idx_in_blk) = segno_to_sit_pos(seg_idx as u32);
            if sit_off >= sit_half_blks {
                return Err(F2fsError::InvalidSit);
            }
            if idx_in_blk == 0 {
                let copy = cp.sit_block_copy(sit_off);
                let phys = sb.sit_blkaddr + sit_off + copy * sit_half_blks;
                dev.read_block(u64::from(phys), &mut blk)?;
            }
            let off = idx_in_blk * SIT_ENTRY_SIZE;
            sit.push(SitEntry::decode(&blk[off..off + SIT_ENTRY_SIZE])?);
        }

        // Load NAT cache bounded to valid blocks in active ping-pong NAT copy.
        let nat_half_blks = (sb.segment_count_nat / 2) * bps;
        let max_nat_blks = nat_half_blks.min(16);
        let mut nat_cache = Vec::with_capacity((max_nat_blks as usize) * NAT_ENTRY_PER_BLOCK);
        for nat_off in 0..max_nat_blks {
            let copy = cp.nat_block_copy(nat_off);
            let phys = sb.nat_blkaddr + nat_off + copy * nat_half_blks;
            dev.read_block(u64::from(phys), &mut blk)?;
            for i in 0..NAT_ENTRY_PER_BLOCK {
                let off = i * NAT_ENTRY_SIZE;
                nat_cache.push(NatEntry::decode(&blk[off..off + NAT_ENTRY_SIZE])?);
            }
        }

        let mut dirty_nat_blocks = BTreeSet::new();
        let mut dirty_sit_blocks = BTreeSet::new();
        let mut curseg_sums = Self::empty_curseg_sums();
        let cp_start = sb.cp_blkaddr + (active_cp_pack as u32) * bps;
        let sum_start = cp_start + cp.cp_pack_start_sum;
        let pack_sum_end = cp_start + cp.cp_pack_total_block_count - 1;

        // Hydrate NAT/SIT journals and active summary blocks when CP_COMPACT_SUM_FLAG is set.
        if (cp.ckpt_flags & CP_COMPACT_SUM_FLAG) != 0 && sum_start < pack_sum_end {
            let mut cs_blk = [0u8; F2FS_BLKSIZE];
            dev.read_block(u64::from(sum_start), &mut cs_blk)?;

            let n_nats = usize::from(u16::from_le_bytes([cs_blk[0], cs_blk[1]]));
            if n_nats > NAT_JOURNAL_ENTRIES {
                return Err(F2fsError::InvalidCheckpoint);
            }
            for i in 0..n_nats {
                let off = 2 + i * NAT_JOURNAL_ENTRY_SIZE;
                let nid = u32::from_le_bytes([
                    cs_blk[off],
                    cs_blk[off + 1],
                    cs_blk[off + 2],
                    cs_blk[off + 3],
                ]);
                let entry = NatEntry::decode(&cs_blk[off + 4..off + NAT_JOURNAL_ENTRY_SIZE])?;
                if (nid as usize) < nat_cache.len() {
                    nat_cache[nid as usize] = entry;
                    dirty_nat_blocks.insert(nid_to_nat_pos(nid).0);
                }
            }

            let sit_j_off = SUM_JOURNAL_SIZE;
            let n_sits = usize::from(u16::from_le_bytes([
                cs_blk[sit_j_off],
                cs_blk[sit_j_off + 1],
            ]));
            if n_sits > SIT_JOURNAL_ENTRIES {
                return Err(F2fsError::InvalidCheckpoint);
            }
            for i in 0..n_sits {
                let off = sit_j_off + 2 + i * SIT_JOURNAL_ENTRY_SIZE;
                let segno = u32::from_le_bytes([
                    cs_blk[off],
                    cs_blk[off + 1],
                    cs_blk[off + 2],
                    cs_blk[off + 3],
                ]);
                let entry = SitEntry::decode(&cs_blk[off + 4..off + SIT_JOURNAL_ENTRY_SIZE])?;
                if (segno as usize) < sit.len() {
                    sit[segno as usize] = entry;
                    dirty_sit_blocks.insert(segno_to_sit_pos(segno).0);
                }
            }

            // Copy compacted HotData and ColdData summary entries if present.
            let hot_cnt = usize::from(cp.cur_data_blkoff[0]).min(ENTRIES_IN_SUM);
            let cold_cnt = usize::from(cp.cur_data_blkoff[2]).min(ENTRIES_IN_SUM);
            let mut sum_idx = 0usize;
            for slot in curseg_sums[CursegType::HotData as usize]
                .entries
                .iter_mut()
                .take(hot_cnt)
            {
                if sum_idx >= SUM_COMPACT_DATA_ENTRIES {
                    break;
                }
                let off = SUM_COMPACT_DATA_OFFSET + sum_idx * SUMMARY_SIZE;
                *slot = Summary::decode(&cs_blk[off..off + SUMMARY_SIZE])?;
                sum_idx += 1;
            }
            for slot in curseg_sums[CursegType::ColdData as usize]
                .entries
                .iter_mut()
                .take(cold_cnt)
            {
                if sum_idx >= SUM_COMPACT_DATA_ENTRIES {
                    break;
                }
                let off = SUM_COMPACT_DATA_OFFSET + sum_idx * SUMMARY_SIZE;
                *slot = Summary::decode(&cs_blk[off..off + SUMMARY_SIZE])?;
                sum_idx += 1;
            }
            // WarmData lives in the SSA table when compacted.
            let warm_d_seg = cp.cur_data_segno[1];
            if warm_d_seg < sb.segment_count_ssa * bps {
                let mut raw = [0u8; F2FS_BLKSIZE];
                dev.read_block(u64::from(sb.ssa_blkaddr + warm_d_seg), &mut raw)?;
                if let Ok(s) = SummaryBlock::decode(&raw) {
                    curseg_sums[CursegType::WarmData as usize] = s;
                }
            }
            // Hot/Warm/Cold node summaries follow the compact summary block in the pack.
            for n in 0..3u32 {
                if sum_start + 1 + n < pack_sum_end {
                    let mut raw = [0u8; F2FS_BLKSIZE];
                    dev.read_block(u64::from(sum_start + 1 + n), &mut raw)?;
                    if let Ok(s) = SummaryBlock::decode(&raw) {
                        curseg_sums[3 + n as usize] = s;
                    }
                }
            }
        } else if sum_start + 6 <= pack_sum_end {
            // Full 6-summary checkpoint pack: Hot/Warm/Cold data, then Hot/Warm/Cold node.
            for i in 0..6u32 {
                let mut raw = [0u8; F2FS_BLKSIZE];
                dev.read_block(u64::from(sum_start + i), &mut raw)?;
                if let Ok(s) = SummaryBlock::decode(&raw) {
                    curseg_sums[i as usize] = s;
                }
            }
        }

        let cursegs = [
            CursegState {
                segno: cp.cur_data_segno[0],
                next_blkoff: cp.cur_data_blkoff[0],
            },
            CursegState {
                segno: cp.cur_data_segno[1],
                next_blkoff: cp.cur_data_blkoff[1],
            },
            CursegState {
                segno: cp.cur_data_segno[2],
                next_blkoff: cp.cur_data_blkoff[2],
            },
            CursegState {
                segno: cp.cur_node_segno[0],
                next_blkoff: cp.cur_node_blkoff[0],
            },
            CursegState {
                segno: cp.cur_node_segno[1],
                next_blkoff: cp.cur_node_blkoff[1],
            },
            CursegState {
                segno: cp.cur_node_segno[2],
                next_blkoff: cp.cur_node_blkoff[2],
            },
        ];
        let alloc = SegmentAllocator::new(cursegs, sit);

        let mut fs = Self {
            dev,
            sb,
            cp,
            active_cp_pack,
            alloc,
            nat_cache,
            dirty_nat_blocks,
            dirty_sit_blocks,
            last_warm_node_blk: None,
            curseg_sums,
            curseg_sum_segno: cursegs.map(|c| c.segno),
            recovered_nodes: 0,
            read_only,
        };

        // Run roll-forward recovery along WarmNode chain when checkpoint is unclean.
        if !fs.cp.is_clean_umount() && !read_only {
            fs.recover_fsync_data()?;
        }

        Ok(fs)
    }

    fn try_load_cp_pack(dev: &D, sb: &Superblock, start_blk: u32) -> Option<Checkpoint> {
        let mut hdr = [0u8; F2FS_BLKSIZE];
        dev.read_block(u64::from(start_blk), &mut hdr).ok()?;
        let total = u32::from_le_bytes([hdr[136], hdr[137], hdr[138], hdr[139]]);
        if total < 2 || total > sb.blocks_per_seg() {
            return None;
        }
        let mut ftr = [0u8; F2FS_BLKSIZE];
        dev.read_block(u64::from(start_blk + total - 1), &mut ftr)
            .ok()?;
        Checkpoint::decode_with_footer(&hdr, &ftr, sb).ok()
    }

    /// Consumes the filesystem and returns the underlying block device.
    #[must_use]
    pub fn into_dev(self) -> D {
        self.dev
    }

    /// Returns a read-only reference to the underlying block device.
    #[must_use]
    pub fn dev(&self) -> &D {
        &self.dev
    }

    /// Returns a mutable reference to the underlying block device (e.g. for dirty-block flush).
    pub fn dev_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Returns the root inode number.
    #[inline]
    #[must_use]
    pub const fn root_ino(&self) -> u32 {
        self.sb.root_ino
    }

    /// Returns filesystem usage statistics.
    #[must_use]
    pub fn statfs(&self) -> FsStats {
        let valid = self.alloc.total_valid_blocks();
        let total = self.cp.user_block_count.max(valid);
        FsStats {
            block_size: F2FS_BLKSIZE as u64,
            blocks: total,
            blocks_free: total.saturating_sub(valid),
            files: u64::from(self.cp.valid_inode_count),
            files_free: (self.nat_cache.len() as u64)
                .saturating_sub(u64::from(self.cp.valid_node_count)),
            name_length: 255,
        }
    }

    /// Walks the `WarmNode` segment forward from `cp.cur_node_segno[1]/blkoff[1]`
    /// and replays valid `FSYNC_BIT` node blocks matching `cp.checkpoint_ver`
    /// with cycle and step-count guards.
    pub fn recover_fsync_data(&mut self) -> Result<usize> {
        let warm = self.alloc.cursegs[CursegType::WarmNode as usize];
        let bps = self.sb.blocks_per_seg() as u16;
        let mut visited = BTreeSet::new();
        let mut recovered = 0usize;
        let mut blk = [0u8; F2FS_BLKSIZE];
        let mut cur_off = warm.next_blkoff;
        while cur_off < bps {
            let Some(cur_blk) = self.sb.seg_off_to_blkaddr(warm.segno, cur_off) else {
                break;
            };
            if visited.len() >= MAX_ROLL_FORWARD_STEPS || !visited.insert(cur_blk) {
                return Err(F2fsError::NodeCycle);
            }
            if self.dev.read_block(u64::from(cur_blk), &mut blk).is_err() {
                break;
            }
            let footer = NodeFooter::decode(&blk);
            if footer.cp_ver != self.cp.checkpoint_ver {
                break;
            }
            cur_off = cur_off.saturating_add(1);
            if !footer.is_fsync() {
                continue;
            }
            if footer.nid >= self.nat_cache.len() as u32 || footer.nid < 3 {
                return Err(F2fsError::InvalidNat);
            }
            let (segno, blkoff) = self
                .sb
                .blkaddr_to_seg_off(cur_blk)
                .ok_or(F2fsError::BoundsOverflow)?;
            let prev = self.get_nat_entry(footer.nid)?;
            if prev.block_addr != NULL_ADDR
                && prev.block_addr != cur_blk
                && self.sb.is_valid_main_blkaddr(prev.block_addr)
            {
                let _ = self.alloc.free_block(&self.sb, prev.block_addr);
                if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(prev.block_addr) {
                    self.mark_sit_dirty(old_seg);
                }
            }
            let _ = self.alloc.sit[segno as usize].set_valid(blkoff, true)?;
            self.mark_sit_dirty(segno);
            self.set_nat_entry(
                footer.nid,
                NatEntry {
                    version: prev.version,
                    ino: footer.ino,
                    block_addr: cur_blk,
                },
            )?;
            recovered += 1;
            if footer.next_blkaddr != NULL_ADDR
                && !self.sb.is_valid_main_blkaddr(footer.next_blkaddr)
            {
                return Err(F2fsError::InvalidNode);
            }
        }
        self.recovered_nodes = recovered;
        if recovered > 0 {
            self.sync_checkpoint(true)?;
        }
        Ok(recovered)
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.read_only {
            Err(F2fsError::ReadOnly)
        } else {
            Ok(())
        }
    }

    fn get_nat_entry(&self, nid: u32) -> Result<NatEntry> {
        self.nat_cache
            .get(nid as usize)
            .copied()
            .ok_or(F2fsError::InvalidNat)
    }

    fn set_nat_entry(&mut self, nid: u32, entry: NatEntry) -> Result<()> {
        let slot = self
            .nat_cache
            .get_mut(nid as usize)
            .ok_or(F2fsError::InvalidNat)?;
        *slot = entry;
        let (nat_off, _) = nid_to_nat_pos(nid);
        self.dirty_nat_blocks.insert(nat_off);
        Ok(())
    }

    fn mark_sit_dirty(&mut self, segno: u32) {
        let (sit_off, _) = segno_to_sit_pos(segno);
        self.dirty_sit_blocks.insert(sit_off);
    }

    fn empty_curseg_sums() -> [SummaryBlock; 6] {
        [
            SummaryBlock::new(0),
            SummaryBlock::new(0),
            SummaryBlock::new(0),
            SummaryBlock::new(1),
            SummaryBlock::new(1),
            SummaryBlock::new(1),
        ]
    }

    fn update_ssa_entry(
        &mut self,
        segno: u32,
        blkoff: u16,
        entry_type: u8,
        summary: Summary,
    ) -> Result<()> {
        if segno >= self.sb.segment_count_main || u32::from(blkoff) >= self.sb.blocks_per_seg() {
            return Err(F2fsError::InvalidSsa);
        }
        // Keep active curseg summary blocks synchronized in memory (and reset on segment roll).
        for idx in 0..6 {
            if self.alloc.cursegs[idx].segno == segno {
                if self.curseg_sum_segno[idx] != segno {
                    self.curseg_sums[idx] = SummaryBlock::new(if idx < 3 { 0 } else { 1 });
                    self.curseg_sum_segno[idx] = segno;
                }
                let s = &mut self.curseg_sums[idx];
                s.entry_type = entry_type;
                s.entries[blkoff as usize] = summary;
            }
        }
        let ssa_blk = self.sb.ssa_blkaddr + segno;
        let mut raw = [0u8; F2FS_BLKSIZE];
        self.dev.read_block(u64::from(ssa_blk), &mut raw)?;
        let off = (blkoff as usize) * SUMMARY_SIZE;
        raw[off..off + SUMMARY_SIZE].copy_from_slice(&summary.encode());
        raw[F2FS_BLKSIZE - 5] = entry_type;
        self.dev.write_block(u64::from(ssa_blk), &raw)
    }

    fn alloc_nid(&mut self) -> Result<u32> {
        let total = self.nat_cache.len() as u32;
        if total <= 4 {
            return Err(F2fsError::NoSpace);
        }
        let mut nid = self.cp.next_free_nid.max(4);
        if nid >= total {
            nid = 4;
        }
        for _ in 4..total {
            if self.nat_cache[nid as usize].block_addr == NULL_ADDR {
                self.cp.next_free_nid = if nid + 1 < total { nid + 1 } else { 4 };
                return Ok(nid);
            }
            nid += 1;
            if nid >= total {
                nid = 4;
            }
        }
        Err(F2fsError::NoSpace)
    }

    /// Loads and validates an inode block by `ino`.
    pub fn load_inode(&self, ino: u32) -> Result<InodeBlock> {
        let entry = self.get_nat_entry(ino)?;
        if entry.block_addr == NULL_ADDR || !self.sb.is_valid_main_blkaddr(entry.block_addr) {
            return Err(F2fsError::NotFound);
        }
        let mut raw = [0u8; F2FS_BLKSIZE];
        self.dev.read_block(u64::from(entry.block_addr), &mut raw)?;
        InodeBlock::decode(raw, ino)
    }

    fn save_inode(
        &mut self,
        inode: &mut InodeBlock,
        seg_kind: CursegType,
        mark_fsync: bool,
    ) -> Result<u32> {
        let ino = inode.footer.ino;
        let old_nat = self.get_nat_entry(ino)?;
        let (new_blk, segno, blkoff) = self.alloc.alloc_block(&self.sb, seg_kind)?;
        inode.footer.cp_ver = self.cp.checkpoint_ver;
        inode.footer.set_fsync(mark_fsync);
        inode.footer.set_dent(mark_fsync && inode.is_dir());
        if mark_fsync {
            inode.footer.next_blkaddr = self.last_warm_node_blk.unwrap_or(NULL_ADDR);
            self.last_warm_node_blk = Some(new_blk);
        } else {
            inode.footer.next_blkaddr = NULL_ADDR;
        }
        if self.sb.has_inode_checksum() {
            inode.update_checksum(self.sb.chksum_seed());
        }
        let bytes = inode.encode();
        self.dev.write_block(u64::from(new_blk), &bytes)?;
        self.update_ssa_entry(
            segno,
            blkoff,
            1,
            Summary {
                nid: ino,
                version: old_nat.version,
                ofs_in_node: 0,
            },
        )?;
        self.mark_sit_dirty(segno);
        if old_nat.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(old_nat.block_addr) {
            let _ = self.alloc.free_block(&self.sb, old_nat.block_addr)?;
            if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(old_nat.block_addr) {
                self.mark_sit_dirty(old_seg);
            }
        }
        self.set_nat_entry(
            ino,
            NatEntry {
                version: old_nat.version,
                ino,
                block_addr: new_blk,
            },
        )?;
        Ok(new_blk)
    }

    fn load_node(&self, nid: u32, expected_ino: u32) -> Result<DirectNodeBlock> {
        let entry = self.get_nat_entry(nid)?;
        if entry.block_addr == NULL_ADDR || !self.sb.is_valid_main_blkaddr(entry.block_addr) {
            return Err(F2fsError::InvalidNat);
        }
        let mut raw = [0u8; F2FS_BLKSIZE];
        self.dev.read_block(u64::from(entry.block_addr), &mut raw)?;
        DirectNodeBlock::decode(raw, nid, expected_ino)
    }

    fn save_node(&mut self, node: &mut DirectNodeBlock, seg_kind: CursegType) -> Result<u32> {
        let nid = node.footer.nid;
        let old_nat = self.get_nat_entry(nid)?;
        let (new_blk, segno, blkoff) = self.alloc.alloc_block(&self.sb, seg_kind)?;
        node.footer.cp_ver = self.cp.checkpoint_ver;
        let bytes = node.encode();
        self.dev.write_block(u64::from(new_blk), &bytes)?;
        self.update_ssa_entry(
            segno,
            blkoff,
            1,
            Summary {
                nid,
                version: old_nat.version,
                ofs_in_node: 0,
            },
        )?;
        self.mark_sit_dirty(segno);
        if old_nat.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(old_nat.block_addr) {
            let _ = self.alloc.free_block(&self.sb, old_nat.block_addr)?;
            if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(old_nat.block_addr) {
                self.mark_sit_dirty(old_seg);
            }
        }
        self.set_nat_entry(
            nid,
            NatEntry {
                version: old_nat.version,
                ino: node.footer.ino,
                block_addr: new_blk,
            },
        )?;
        Ok(new_blk)
    }

    fn dir_is_casefold(&self, dir: &InodeBlock) -> bool {
        self.sb.has_casefold() && (dir.flags() & F2FS_CASEFOLD_FL) != 0
    }

    /// Reads all directory entries from `dir_ino` (inline or block-backed).
    pub fn readdir(&self, dir_ino: u32) -> Result<Vec<DirEntry>> {
        let dir = self.load_inode(dir_ino)?;
        if !dir.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        if (dir.inline_flags() & F2FS_INLINE_DENTRY) != 0 {
            let payload = dir.inline_payload().ok_or(F2fsError::InvalidDentry)?;
            let mut entries = list_inline_dentries(payload)?;
            if (dir.inline_flags() & F2FS_INLINE_DOTS) != 0 {
                entries.insert(
                    0,
                    DirEntry {
                        hash_code: 0,
                        ino: dir.pino(),
                        file_type: F2FS_FT_DIR,
                        name: String::from(".."),
                        slot: 0,
                        slots_used: 0,
                    },
                );
                entries.insert(
                    0,
                    DirEntry {
                        hash_code: 0,
                        ino: dir_ino,
                        file_type: F2FS_FT_DIR,
                        name: String::from("."),
                        slot: 0,
                        slots_used: 0,
                    },
                );
            }
            return Ok(entries);
        }
        let mut out = Vec::new();
        let num_blks = dir
            .size()
            .div_ceil(F2FS_BLKSIZE as u64)
            .min(dir.addrs_per_inode() as u64);
        let mut blk = [0u8; F2FS_BLKSIZE];
        for i in 0..num_blks {
            let addr = dir.get_addr(i as usize)?;
            if addr == NULL_ADDR || addr == NEW_ADDR {
                continue;
            }
            if !self.sb.is_valid_main_blkaddr(addr) {
                return Err(F2fsError::InvalidDentry);
            }
            self.dev.read_block(u64::from(addr), &mut blk)?;
            out.extend(list_dentry_block(&blk)?);
        }
        Ok(out)
    }

    /// Looks up `name` inside directory `dir_ino`, returning its child inode number and file type.
    pub fn lookup(&self, dir_ino: u32, name: &str) -> Result<(u32, u8)> {
        let dir = self.load_inode(dir_ino)?;
        if !dir.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        let cf = self.dir_is_casefold(&dir);
        let entries = self.readdir(dir_ino)?;
        entries
            .into_iter()
            .find(|e| names_equal(e.name.as_bytes(), name.as_bytes(), cf))
            .map(|e| (e.ino, e.file_type))
            .ok_or(F2fsError::NotFound)
    }

    fn dir_add_entry(
        &mut self,
        dir: &mut InodeBlock,
        name: &[u8],
        child_ino: u32,
        ftype: u8,
    ) -> Result<()> {
        if !is_valid_name(name) {
            return Err(F2fsError::InvalidName);
        }
        let cf = self.dir_is_casefold(dir);
        let existing = self.readdir(dir.footer.ino)?;
        if existing
            .iter()
            .any(|e| names_equal(e.name.as_bytes(), name, cf))
        {
            return Err(F2fsError::AlreadyExists);
        }
        if (dir.inline_flags() & F2FS_INLINE_DENTRY) != 0 {
            if let Some(payload) = dir.inline_payload_mut() {
                if insert_inline_dentry(payload, name, child_ino, ftype, cf).is_ok() {
                    return Ok(());
                }
            }
            // Promote inline dentry to a standard 4 KiB dentry block on overflow.
            self.promote_inline_dentry(dir)?;
        }
        let max_inline_blocks = dir.addrs_per_inode();
        let mut cur_blks = dir.size().div_ceil(F2FS_BLKSIZE as u64) as usize;
        let mut blk = [0u8; F2FS_BLKSIZE];
        for i in 0..cur_blks.min(max_inline_blocks) {
            let addr = dir.get_addr(i)?;
            if addr == NULL_ADDR || addr == NEW_ADDR {
                continue;
            }
            self.dev.read_block(u64::from(addr), &mut blk)?;
            if insert_dentry_block(&mut blk, name, child_ino, ftype, cf).is_ok() {
                let (new_blk, seg, off) = self.alloc.alloc_block(&self.sb, CursegType::HotData)?;
                self.dev.write_block(u64::from(new_blk), &blk)?;
                self.update_ssa_entry(
                    seg,
                    off,
                    0,
                    Summary {
                        nid: dir.footer.ino,
                        version: 0,
                        ofs_in_node: i as u16,
                    },
                )?;
                self.mark_sit_dirty(seg);
                let _ = self.alloc.free_block(&self.sb, addr)?;
                if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(addr) {
                    self.mark_sit_dirty(old_seg);
                }
                dir.set_addr(i, new_blk)?;
                return Ok(());
            }
        }
        if cur_blks >= max_inline_blocks {
            return Err(F2fsError::NoSpace);
        }
        let mut new_dblk = [0u8; F2FS_BLKSIZE];
        insert_dentry_block(&mut new_dblk, name, child_ino, ftype, cf)?;
        let (new_blk, seg, off) = self.alloc.alloc_block(&self.sb, CursegType::HotData)?;
        self.dev.write_block(u64::from(new_blk), &new_dblk)?;
        self.update_ssa_entry(
            seg,
            off,
            0,
            Summary {
                nid: dir.footer.ino,
                version: 0,
                ofs_in_node: cur_blks as u16,
            },
        )?;
        self.mark_sit_dirty(seg);
        dir.set_addr(cur_blks, new_blk)?;
        cur_blks += 1;
        dir.set_size((cur_blks as u64) * (F2FS_BLKSIZE as u64));
        dir.set_blocks(dir.blocks().saturating_add(1));
        Ok(())
    }

    fn promote_inline_dentry(&mut self, dir: &mut InodeBlock) -> Result<()> {
        let dir_ino = dir.footer.ino;
        let pino = dir.pino();
        let cf = self.dir_is_casefold(dir);
        let inline_entries = {
            let payload = dir.inline_payload().ok_or(F2fsError::InvalidDentry)?;
            list_inline_dentries(payload)?
        };
        let mut new_dblk = [0u8; F2FS_BLKSIZE];
        insert_dot_entry_block(&mut new_dblk, b".", dir_ino)?;
        insert_dot_entry_block(&mut new_dblk, b"..", pino)?;
        for e in inline_entries {
            if e.name != "." && e.name != ".." {
                insert_dentry_block(&mut new_dblk, e.name.as_bytes(), e.ino, e.file_type, cf)?;
            }
        }
        let (blkaddr, seg, off) = self.alloc.alloc_block(&self.sb, CursegType::HotData)?;
        self.dev.write_block(u64::from(blkaddr), &new_dblk)?;
        self.update_ssa_entry(
            seg,
            off,
            0,
            Summary {
                nid: dir_ino,
                version: 0,
                ofs_in_node: 0,
            },
        )?;
        self.mark_sit_dirty(seg);
        if let Some(payload) = dir.inline_payload_mut() {
            payload.fill(0);
        }
        let flags = dir.inline_flags() & !(F2FS_INLINE_DENTRY | F2FS_INLINE_DOTS);
        dir.set_inline_flags(flags);
        dir.set_addr(0, blkaddr)?;
        dir.set_size(F2FS_BLKSIZE as u64);
        dir.set_blocks(dir.blocks().saturating_add(1));
        Ok(())
    }

    fn dir_remove_entry(&mut self, dir: &mut InodeBlock, name: &[u8]) -> Result<DirEntry> {
        let cf = self.dir_is_casefold(dir);
        if (dir.inline_flags() & F2FS_INLINE_DENTRY) != 0 {
            let payload = dir.inline_payload_mut().ok_or(F2fsError::InvalidDentry)?;
            return remove_inline_dentry(payload, name, cf);
        }
        let num_blks = dir
            .size()
            .div_ceil(F2FS_BLKSIZE as u64)
            .min(dir.addrs_per_inode() as u64);
        let mut blk = [0u8; F2FS_BLKSIZE];
        for i in 0..num_blks as usize {
            let addr = dir.get_addr(i)?;
            if addr == NULL_ADDR || addr == NEW_ADDR {
                continue;
            }
            self.dev.read_block(u64::from(addr), &mut blk)?;
            if let Ok(removed) = remove_dentry_block(&mut blk, name, cf) {
                let (new_blk, seg, off) = self.alloc.alloc_block(&self.sb, CursegType::HotData)?;
                self.dev.write_block(u64::from(new_blk), &blk)?;
                self.update_ssa_entry(
                    seg,
                    off,
                    0,
                    Summary {
                        nid: dir.footer.ino,
                        version: 0,
                        ofs_in_node: i as u16,
                    },
                )?;
                self.mark_sit_dirty(seg);
                let _ = self.alloc.free_block(&self.sb, addr)?;
                if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(addr) {
                    self.mark_sit_dirty(old_seg);
                }
                dir.set_addr(i, new_blk)?;
                return Ok(removed);
            }
        }
        Err(F2fsError::NotFound)
    }

    /// Creates a new regular file in `parent_ino` and returns its inode number.
    pub fn create_file(&mut self, parent_ino: u32, name: &str, mode: u16) -> Result<u32> {
        self.ensure_writable()?;
        if !is_valid_name(name.as_bytes()) {
            return Err(F2fsError::InvalidName);
        }
        let mut parent = self.load_inode(parent_ino)?;
        if !parent.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        if self.lookup(parent_ino, name).is_ok() {
            return Err(F2fsError::AlreadyExists);
        }
        let new_ino = self.alloc_nid()?;
        let mut inode = InodeBlock::new(new_ino, S_IFREG | (mode & 0o7777), self.cp.checkpoint_ver);
        let mut iflags = F2FS_INLINE_DATA;
        if self.sb.has_extra_attr() {
            iflags |= F2FS_EXTRA_ATTR;
            inode.raw[crate::node::INODE_OFF_ADDR..crate::node::INODE_OFF_ADDR + 2]
                .copy_from_slice(&12u16.to_le_bytes());
        }
        inode.set_inline_flags(iflags);
        inode.set_links(1);
        inode.set_pino(parent_ino);
        inode.set_name(name.as_bytes());
        inode.set_blocks(1);
        self.save_inode(&mut inode, CursegType::WarmNode, false)?;
        self.dir_add_entry(&mut parent, name.as_bytes(), new_ino, F2FS_FT_REG_FILE)?;
        self.save_inode(&mut parent, CursegType::HotNode, false)?;
        self.cp.valid_inode_count = self.cp.valid_inode_count.saturating_add(1);
        self.cp.valid_node_count = self.cp.valid_node_count.saturating_add(1);
        Ok(new_ino)
    }

    /// Creates a new subdirectory in `parent_ino` and returns its inode number.
    pub fn mkdir(&mut self, parent_ino: u32, name: &str, mode: u16) -> Result<u32> {
        self.ensure_writable()?;
        if !is_valid_name(name.as_bytes()) {
            return Err(F2fsError::InvalidName);
        }
        let mut parent = self.load_inode(parent_ino)?;
        if !parent.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        if self.lookup(parent_ino, name).is_ok() {
            return Err(F2fsError::AlreadyExists);
        }
        let new_ino = self.alloc_nid()?;
        let mut inode = InodeBlock::new(new_ino, S_IFDIR | (mode & 0o7777), self.cp.checkpoint_ver);
        if self.sb.has_extra_attr() {
            inode.set_inline_flags(F2FS_EXTRA_ATTR);
            inode.raw[crate::node::INODE_OFF_ADDR..crate::node::INODE_OFF_ADDR + 2]
                .copy_from_slice(&12u16.to_le_bytes());
        }
        if self.dir_is_casefold(&parent) {
            inode.set_flags(F2FS_CASEFOLD_FL);
        }
        inode.set_links(2);
        inode.set_pino(parent_ino);
        inode.set_name(name.as_bytes());
        inode.set_size(F2FS_BLKSIZE as u64);
        inode.set_blocks(2);
        // Allocate a standard 4 KiB dentry block with `.` and `..` for full fsck.f2fs interop.
        let mut dblk = [0u8; F2FS_BLKSIZE];
        insert_dot_entry_block(&mut dblk, b".", new_ino)?;
        insert_dot_entry_block(&mut dblk, b"..", parent_ino)?;
        let (dblk_addr, dseg, doff) = self.alloc.alloc_block(&self.sb, CursegType::HotData)?;
        self.dev.write_block(u64::from(dblk_addr), &dblk)?;
        self.update_ssa_entry(
            dseg,
            doff,
            0,
            Summary {
                nid: new_ino,
                version: 0,
                ofs_in_node: 0,
            },
        )?;
        self.mark_sit_dirty(dseg);
        inode.set_addr(0, dblk_addr)?;
        self.save_inode(&mut inode, CursegType::HotNode, false)?;
        self.dir_add_entry(&mut parent, name.as_bytes(), new_ino, F2FS_FT_DIR)?;
        parent.set_links(parent.links().saturating_add(1));
        self.save_inode(&mut parent, CursegType::HotNode, false)?;
        self.cp.valid_inode_count = self.cp.valid_inode_count.saturating_add(1);
        self.cp.valid_node_count = self.cp.valid_node_count.saturating_add(1);
        Ok(new_ino)
    }

    /// Creates a symbolic link in `parent_ino` pointing to `target`.
    pub fn symlink(&mut self, parent_ino: u32, name: &str, target: &str) -> Result<u32> {
        const MAX_SYMLINK_LEN: usize = 4096;
        self.ensure_writable()?;
        if target.len() > MAX_SYMLINK_LEN {
            return Err(F2fsError::InvalidName);
        }
        let ino = self.create_typed_inode(parent_ino, name, S_IFLNK | 0o777, F2FS_FT_SYMLINK)?;
        self.write_at(ino, 0, target.as_bytes())?;
        Ok(ino)
    }

    fn create_typed_inode(
        &mut self,
        parent_ino: u32,
        name: &str,
        mode: u16,
        ftype: u8,
    ) -> Result<u32> {
        if !is_valid_name(name.as_bytes()) {
            return Err(F2fsError::InvalidName);
        }
        let mut parent = self.load_inode(parent_ino)?;
        if !parent.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        if self.lookup(parent_ino, name).is_ok() {
            return Err(F2fsError::AlreadyExists);
        }
        let new_ino = self.alloc_nid()?;
        let mut inode = InodeBlock::new(new_ino, mode, self.cp.checkpoint_ver);
        let mut iflags = F2FS_INLINE_DATA;
        if self.sb.has_extra_attr() {
            iflags |= F2FS_EXTRA_ATTR;
            inode.raw[crate::node::INODE_OFF_ADDR..crate::node::INODE_OFF_ADDR + 2]
                .copy_from_slice(&12u16.to_le_bytes());
        }
        inode.set_inline_flags(iflags);
        inode.set_links(1);
        inode.set_pino(parent_ino);
        inode.set_name(name.as_bytes());
        inode.set_blocks(1);
        self.save_inode(&mut inode, CursegType::WarmNode, false)?;
        self.dir_add_entry(&mut parent, name.as_bytes(), new_ino, ftype)?;
        self.save_inode(&mut parent, CursegType::HotNode, false)?;
        self.cp.valid_inode_count = self.cp.valid_inode_count.saturating_add(1);
        self.cp.valid_node_count = self.cp.valid_node_count.saturating_add(1);
        Ok(new_ino)
    }

    /// Reads the target string of a symbolic link.
    pub fn readlink(&self, ino: u32) -> Result<String> {
        const MAX_SYMLINK_LEN: u64 = 4096;
        let inode = self.load_inode(ino)?;
        if !inode.is_symlink() {
            return Err(F2fsError::InvalidNode);
        }
        let raw_len = inode.size();
        if raw_len > MAX_SYMLINK_LEN {
            return Err(F2fsError::CorruptData);
        }
        let len = raw_len as usize;
        let mut buf = vec![0u8; len];
        let got = self.read_at(ino, 0, &mut buf)?;
        buf.truncate(got);
        String::from_utf8(buf).map_err(|_| F2fsError::CorruptData)
    }

    /// Adds a hard link to an existing non-directory inode.
    pub fn link(&mut self, parent_ino: u32, name: &str, target_ino: u32) -> Result<()> {
        self.ensure_writable()?;
        if !is_valid_name(name.as_bytes()) {
            return Err(F2fsError::InvalidName);
        }
        let mut target = self.load_inode(target_ino)?;
        if target.is_dir() {
            return Err(F2fsError::IsDirectory);
        }
        let mut parent = self.load_inode(parent_ino)?;
        if !parent.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        self.dir_add_entry(&mut parent, name.as_bytes(), target_ino, target.ftype())?;
        target.set_links(target.links().saturating_add(1));
        self.save_inode(&mut target, CursegType::WarmNode, false)?;
        self.save_inode(&mut parent, CursegType::HotNode, false)?;
        Ok(())
    }

    /// Removes a non-directory entry from `parent_ino` and frees its storage if `links` reaches 0.
    pub fn unlink(&mut self, parent_ino: u32, name: &str) -> Result<()> {
        self.ensure_writable()?;
        if !is_valid_name(name.as_bytes()) {
            return Err(F2fsError::InvalidName);
        }
        let mut parent = self.load_inode(parent_ino)?;
        if !parent.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        let (child_ino, _) = self.lookup(parent_ino, name)?;
        let mut child = self.load_inode(child_ino)?;
        if child.is_dir() {
            return Err(F2fsError::IsDirectory);
        }
        self.dir_remove_entry(&mut parent, name.as_bytes())?;
        self.save_inode(&mut parent, CursegType::HotNode, false)?;
        let new_links = child.links().saturating_sub(1);
        child.set_links(new_links);
        if new_links == 0 {
            self.free_inode_storage(&mut child)?;
        } else {
            self.save_inode(&mut child, CursegType::WarmNode, false)?;
        }
        Ok(())
    }

    /// Removes an empty subdirectory from `parent_ino`.
    pub fn rmdir(&mut self, parent_ino: u32, name: &str) -> Result<()> {
        self.ensure_writable()?;
        if !is_valid_name(name.as_bytes()) {
            return Err(F2fsError::InvalidName);
        }
        let mut parent = self.load_inode(parent_ino)?;
        let (child_ino, _) = self.lookup(parent_ino, name)?;
        if child_ino == self.sb.root_ino {
            return Err(F2fsError::InvalidName);
        }
        let mut child = self.load_inode(child_ino)?;
        if !child.is_dir() {
            return Err(F2fsError::NotADirectory);
        }
        let entries = self.readdir(child_ino)?;
        if entries.iter().any(|e| e.name != "." && e.name != "..") {
            return Err(F2fsError::DirectoryNotEmpty);
        }
        self.dir_remove_entry(&mut parent, name.as_bytes())?;
        parent.set_links(parent.links().saturating_sub(1).max(2));
        self.save_inode(&mut parent, CursegType::HotNode, false)?;
        self.free_inode_storage(&mut child)?;
        Ok(())
    }

    /// Renames `old_name` in `old_parent_ino` to `new_name` in `new_parent_ino`.
    pub fn rename(
        &mut self,
        old_parent_ino: u32,
        old_name: &str,
        new_parent_ino: u32,
        new_name: &str,
    ) -> Result<()> {
        self.ensure_writable()?;
        if !is_valid_name(old_name.as_bytes()) || !is_valid_name(new_name.as_bytes()) {
            return Err(F2fsError::InvalidName);
        }
        let (src_ino, src_ftype) = self.lookup(old_parent_ino, old_name)?;
        let mut src = self.load_inode(src_ino)?;
        // Reject moving a directory into itself or any of its descendants (fail closed on deep/cyclic chains).
        if src.is_dir() && old_parent_ino != new_parent_ino {
            let mut cursor = new_parent_ino;
            let mut reached_root = false;
            for _ in 0..MAX_RENAME_DEPTH {
                if cursor == src_ino {
                    return Err(F2fsError::InvalidName);
                }
                if cursor == self.sb.root_ino {
                    reached_root = true;
                    break;
                }
                let next = self.load_inode(cursor)?.pino();
                if next == cursor {
                    return Err(F2fsError::CorruptData);
                }
                cursor = next;
            }
            if !reached_root {
                return Err(F2fsError::CorruptData);
            }
        }
        if old_parent_ino == new_parent_ino
            && names_equal(
                old_name.as_bytes(),
                new_name.as_bytes(),
                self.dir_is_casefold(&self.load_inode(old_parent_ino)?),
            )
        {
            return Ok(());
        }
        // Replace existing target if present and compatible.
        if let Ok((dst_ino, _)) = self.lookup(new_parent_ino, new_name) {
            if dst_ino == src_ino {
                return Ok(());
            }
            let dst = self.load_inode(dst_ino)?;
            if src.is_dir() && !dst.is_dir() {
                return Err(F2fsError::NotADirectory);
            }
            if !src.is_dir() && dst.is_dir() {
                return Err(F2fsError::IsDirectory);
            }
            if dst.is_dir() {
                self.rmdir(new_parent_ino, new_name)?;
            } else {
                self.unlink(new_parent_ino, new_name)?;
            }
        }
        let mut old_parent = self.load_inode(old_parent_ino)?;
        self.dir_remove_entry(&mut old_parent, old_name.as_bytes())?;
        if old_parent_ino == new_parent_ino {
            self.dir_add_entry(&mut old_parent, new_name.as_bytes(), src_ino, src_ftype)?;
            self.save_inode(&mut old_parent, CursegType::HotNode, false)?;
        } else {
            if src.is_dir() {
                old_parent.set_links(old_parent.links().saturating_sub(1).max(2));
            }
            self.save_inode(&mut old_parent, CursegType::HotNode, false)?;
            let mut new_parent = self.load_inode(new_parent_ino)?;
            self.dir_add_entry(&mut new_parent, new_name.as_bytes(), src_ino, src_ftype)?;
            if src.is_dir() {
                new_parent.set_links(new_parent.links().saturating_add(1));
            }
            self.save_inode(&mut new_parent, CursegType::HotNode, false)?;
        }
        src.set_pino(new_parent_ino);
        src.set_name(new_name.as_bytes());
        let seg_kind = if src.is_dir() {
            CursegType::HotNode
        } else {
            CursegType::WarmNode
        };
        self.save_inode(&mut src, seg_kind, false)?;
        Ok(())
    }

    fn free_inode_storage(&mut self, inode: &mut InodeBlock) -> Result<()> {
        let ino = inode.footer.ino;
        if (inode.inline_flags() & F2FS_INLINE_DATA) == 0
            && (inode.inline_flags() & F2FS_INLINE_DENTRY) == 0
        {
            let max_addr = inode.addrs_per_inode();
            for i in 0..max_addr {
                let addr = inode.get_addr(i)?;
                if addr != NULL_ADDR && addr != NEW_ADDR && self.sb.is_valid_main_blkaddr(addr) {
                    let _ = self.alloc.free_block(&self.sb, addr)?;
                    if let Some((s, _)) = self.sb.blkaddr_to_seg_off(addr) {
                        self.mark_sit_dirty(s);
                    }
                    inode.set_addr(i, NULL_ADDR)?;
                }
            }
            // Free direct/indirect node trees (bounded depth).
            for slot in 0..2 {
                let dnid = inode.get_nid(slot)?;
                if dnid != NULL_ADDR {
                    self.free_direct_node(dnid, ino)?;
                    inode.set_nid(slot, NULL_ADDR)?;
                }
            }
            for slot in 2..4 {
                let inid = inode.get_nid(slot)?;
                if inid != NULL_ADDR {
                    self.free_indirect_node(inid, ino)?;
                    inode.set_nid(slot, NULL_ADDR)?;
                }
            }
        }
        let xnid = inode.xattr_nid();
        if xnid != NULL_ADDR {
            let xnat = self.get_nat_entry(xnid)?;
            if xnat.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(xnat.block_addr) {
                let _ = self.alloc.free_block(&self.sb, xnat.block_addr)?;
                if let Some((s, _)) = self.sb.blkaddr_to_seg_off(xnat.block_addr) {
                    self.mark_sit_dirty(s);
                }
            }
            self.set_nat_entry(
                xnid,
                NatEntry {
                    version: xnat.version.wrapping_add(1),
                    ino: 0,
                    block_addr: NULL_ADDR,
                },
            )?;
            self.cp.valid_node_count = self.cp.valid_node_count.saturating_sub(1);
        }
        let nat = self.get_nat_entry(ino)?;
        if nat.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(nat.block_addr) {
            let _ = self.alloc.free_block(&self.sb, nat.block_addr)?;
            if let Some((s, _)) = self.sb.blkaddr_to_seg_off(nat.block_addr) {
                self.mark_sit_dirty(s);
            }
        }
        self.set_nat_entry(
            ino,
            NatEntry {
                version: nat.version.wrapping_add(1),
                ino: 0,
                block_addr: NULL_ADDR,
            },
        )?;
        self.cp.valid_inode_count = self.cp.valid_inode_count.saturating_sub(1);
        self.cp.valid_node_count = self.cp.valid_node_count.saturating_sub(1);
        Ok(())
    }

    fn free_direct_node(&mut self, dnid: u32, ino: u32) -> Result<()> {
        let dnode = self.load_node(dnid, ino)?;
        for i in 0..ADDRS_PER_BLOCK {
            let addr = dnode.get_entry(i)?;
            if addr != NULL_ADDR && addr != NEW_ADDR && self.sb.is_valid_main_blkaddr(addr) {
                let _ = self.alloc.free_block(&self.sb, addr)?;
                if let Some((s, _)) = self.sb.blkaddr_to_seg_off(addr) {
                    self.mark_sit_dirty(s);
                }
            }
        }
        let nat = self.get_nat_entry(dnid)?;
        if nat.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(nat.block_addr) {
            let _ = self.alloc.free_block(&self.sb, nat.block_addr)?;
            if let Some((s, _)) = self.sb.blkaddr_to_seg_off(nat.block_addr) {
                self.mark_sit_dirty(s);
            }
        }
        self.set_nat_entry(
            dnid,
            NatEntry {
                version: nat.version.wrapping_add(1),
                ino: 0,
                block_addr: NULL_ADDR,
            },
        )?;
        self.cp.valid_node_count = self.cp.valid_node_count.saturating_sub(1);
        Ok(())
    }

    fn free_indirect_node(&mut self, inid: u32, ino: u32) -> Result<()> {
        let inode_blk = self.load_node(inid, ino)?;
        for i in 0..ADDRS_PER_BLOCK {
            let dnid = inode_blk.get_entry(i)?;
            if dnid != NULL_ADDR {
                self.free_direct_node(dnid, ino)?;
            }
        }
        let nat = self.get_nat_entry(inid)?;
        if nat.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(nat.block_addr) {
            let _ = self.alloc.free_block(&self.sb, nat.block_addr)?;
            if let Some((s, _)) = self.sb.blkaddr_to_seg_off(nat.block_addr) {
                self.mark_sit_dirty(s);
            }
        }
        self.set_nat_entry(
            inid,
            NatEntry {
                version: nat.version.wrapping_add(1),
                ino: 0,
                block_addr: NULL_ADDR,
            },
        )?;
        self.cp.valid_node_count = self.cp.valid_node_count.saturating_sub(1);
        Ok(())
    }

    fn get_data_blkaddr(&self, inode: &InodeBlock, lblk: u64) -> Result<u32> {
        match locate_data_block(lblk, inode.addrs_per_inode())? {
            DataBlockLoc::Inode(idx) => inode.get_addr(idx),
            DataBlockLoc::Direct {
                nid_slot,
                entry_idx,
            } => {
                let dnid = inode.get_nid(nid_slot)?;
                if dnid == NULL_ADDR {
                    return Ok(NULL_ADDR);
                }
                self.load_node(dnid, inode.footer.ino)?.get_entry(entry_idx)
            }
            DataBlockLoc::Indirect {
                nid_slot,
                direct_idx,
                entry_idx,
            } => {
                let inid = inode.get_nid(nid_slot)?;
                if inid == NULL_ADDR {
                    return Ok(NULL_ADDR);
                }
                let ind = self.load_node(inid, inode.footer.ino)?;
                let dnid = ind.get_entry(direct_idx)?;
                if dnid == NULL_ADDR {
                    return Ok(NULL_ADDR);
                }
                self.load_node(dnid, inode.footer.ino)?.get_entry(entry_idx)
            }
            DataBlockLoc::DoubleIndirect {
                ind_idx,
                direct_idx,
                entry_idx,
            } => {
                let dinid = inode.get_nid(4)?;
                if dinid == NULL_ADDR {
                    return Ok(NULL_ADDR);
                }
                let dind = self.load_node(dinid, inode.footer.ino)?;
                let inid = dind.get_entry(ind_idx)?;
                if inid == NULL_ADDR {
                    return Ok(NULL_ADDR);
                }
                let ind = self.load_node(inid, inode.footer.ino)?;
                let dnid = ind.get_entry(direct_idx)?;
                if dnid == NULL_ADDR {
                    return Ok(NULL_ADDR);
                }
                self.load_node(dnid, inode.footer.ino)?.get_entry(entry_idx)
            }
        }
    }

    fn set_data_blkaddr(&mut self, inode: &mut InodeBlock, lblk: u64, blkaddr: u32) -> Result<()> {
        let ino = inode.footer.ino;
        match locate_data_block(lblk, inode.addrs_per_inode())? {
            DataBlockLoc::Inode(idx) => inode.set_addr(idx, blkaddr),
            DataBlockLoc::Direct {
                nid_slot,
                entry_idx,
            } => {
                let mut dnid = inode.get_nid(nid_slot)?;
                let mut dnode = if dnid == NULL_ADDR {
                    dnid = self.alloc_nid()?;
                    inode.set_nid(nid_slot, dnid)?;
                    self.cp.valid_node_count = self.cp.valid_node_count.saturating_add(1);
                    DirectNodeBlock::new(dnid, ino, self.cp.checkpoint_ver)
                } else {
                    self.load_node(dnid, ino)?
                };
                dnode.set_entry(entry_idx, blkaddr)?;
                self.save_node(&mut dnode, CursegType::WarmNode)?;
                Ok(())
            }
            DataBlockLoc::Indirect {
                nid_slot,
                direct_idx,
                entry_idx,
            } => {
                let mut inid = inode.get_nid(nid_slot)?;
                let mut ind = if inid == NULL_ADDR {
                    inid = self.alloc_nid()?;
                    inode.set_nid(nid_slot, inid)?;
                    self.cp.valid_node_count = self.cp.valid_node_count.saturating_add(1);
                    IndirectNodeBlock::new(inid, ino, self.cp.checkpoint_ver)
                } else {
                    self.load_node(inid, ino)?
                };
                let mut dnid = ind.get_entry(direct_idx)?;
                let mut dnode = if dnid == NULL_ADDR {
                    dnid = self.alloc_nid()?;
                    ind.set_entry(direct_idx, dnid)?;
                    self.cp.valid_node_count = self.cp.valid_node_count.saturating_add(1);
                    self.save_node(&mut ind, CursegType::ColdNode)?;
                    DirectNodeBlock::new(dnid, ino, self.cp.checkpoint_ver)
                } else {
                    self.load_node(dnid, ino)?
                };
                dnode.set_entry(entry_idx, blkaddr)?;
                self.save_node(&mut dnode, CursegType::WarmNode)?;
                Ok(())
            }
            DataBlockLoc::DoubleIndirect { .. } => Err(F2fsError::Unsupported),
        }
    }

    fn promote_inline_data(&mut self, inode: &mut InodeBlock) -> Result<()> {
        let existing_len = (inode.size() as usize).min(inode.max_inline_data());
        let mut blk = [0u8; F2FS_BLKSIZE];
        if existing_len > 0 {
            let payload = inode.inline_payload().ok_or(F2fsError::InvalidNode)?;
            blk[..existing_len].copy_from_slice(&payload[..existing_len]);
        }
        if let Some(payload) = inode.inline_payload_mut() {
            payload.fill(0);
        }
        let flags = inode.inline_flags() & !(F2FS_INLINE_DATA | F2FS_DATA_EXIST);
        inode.set_inline_flags(flags);
        if existing_len > 0 {
            let (blkaddr, seg, off) = self.alloc.alloc_block(&self.sb, CursegType::WarmData)?;
            self.dev.write_block(u64::from(blkaddr), &blk)?;
            self.update_ssa_entry(
                seg,
                off,
                0,
                Summary {
                    nid: inode.footer.ino,
                    version: 0,
                    ofs_in_node: 0,
                },
            )?;
            self.mark_sit_dirty(seg);
            inode.set_addr(0, blkaddr)?;
            inode.set_blocks(inode.blocks().saturating_add(1));
        }
        Ok(())
    }

    /// Reads bytes from `ino` starting at `offset` into `out`.
    pub fn read_at(&self, ino: u32, offset: u64, out: &mut [u8]) -> Result<usize> {
        let inode = self.load_inode(ino)?;
        if inode.is_dir() {
            return Err(F2fsError::IsDirectory);
        }
        let size = inode.size();
        if offset >= size || out.is_empty() {
            return Ok(0);
        }
        let to_read = usize::try_from((size - offset).min(out.len() as u64))
            .map_err(|_| F2fsError::BoundsOverflow)?;
        if (inode.inline_flags() & F2FS_INLINE_DATA) != 0 {
            let payload = inode.inline_payload().ok_or(F2fsError::InvalidNode)?;
            let start = offset as usize;
            let end = (start + to_read).min(payload.len());
            if start < payload.len() {
                let n = end - start;
                out[..n].copy_from_slice(&payload[start..end]);
                if n < to_read {
                    out[n..to_read].fill(0);
                }
            } else {
                out[..to_read].fill(0);
            }
            return Ok(to_read);
        }

        let mut done = 0usize;
        let mut blk = [0u8; F2FS_BLKSIZE];
        while done < to_read {
            let pos = offset + done as u64;
            let lblk = pos / F2FS_BLKSIZE as u64;
            let boff = (pos % F2FS_BLKSIZE as u64) as usize;
            let chunk = (to_read - done).min(F2FS_BLKSIZE - boff);
            let addr = self.get_data_blkaddr(&inode, lblk)?;
            if addr == NULL_ADDR || addr == NEW_ADDR {
                out[done..done + chunk].fill(0);
            } else {
                if !self.sb.is_valid_main_blkaddr(addr) {
                    return Err(F2fsError::BoundsOverflow);
                }
                self.dev.read_block(u64::from(addr), &mut blk)?;
                out[done..done + chunk].copy_from_slice(&blk[boff..boff + chunk]);
            }
            done += chunk;
        }
        Ok(to_read)
    }

    /// Writes `data` to `ino` starting at `offset` (promotes inline data seamlessly on growth).
    pub fn write_at(&mut self, ino: u32, offset: u64, data: &[u8]) -> Result<usize> {
        self.ensure_writable()?;
        if data.is_empty() {
            return Ok(0);
        }
        let mut inode = self.load_inode(ino)?;
        if inode.is_dir() {
            return Err(F2fsError::IsDirectory);
        }
        let end_off = offset
            .checked_add(data.len() as u64)
            .ok_or(F2fsError::BoundsOverflow)?;

        // Keep data inline when it fits inside the inode payload.
        if (inode.inline_flags() & F2FS_INLINE_DATA) != 0
            && end_off <= inode.max_inline_data() as u64
        {
            let payload = inode.inline_payload_mut().ok_or(F2fsError::InvalidNode)?;
            let start = offset as usize;
            payload[start..start + data.len()].copy_from_slice(data);
            inode.set_inline_flags(inode.inline_flags() | F2FS_DATA_EXIST);
            if end_off > inode.size() {
                inode.set_size(end_off);
            }
            self.save_inode(&mut inode, CursegType::WarmNode, false)?;
            return Ok(data.len());
        }

        if (inode.inline_flags() & F2FS_INLINE_DATA) != 0 {
            self.promote_inline_data(&mut inode)?;
        }

        let mut done = 0usize;
        let mut blk = [0u8; F2FS_BLKSIZE];
        while done < data.len() {
            let pos = offset + done as u64;
            let lblk = pos / F2FS_BLKSIZE as u64;
            let boff = (pos % F2FS_BLKSIZE as u64) as usize;
            let chunk = (data.len() - done).min(F2FS_BLKSIZE - boff);
            let old_addr = self.get_data_blkaddr(&inode, lblk)?;
            if chunk < F2FS_BLKSIZE && old_addr != NULL_ADDR && old_addr != NEW_ADDR {
                self.dev.read_block(u64::from(old_addr), &mut blk)?;
            } else if chunk < F2FS_BLKSIZE {
                blk.fill(0);
            }
            blk[boff..boff + chunk].copy_from_slice(&data[done..done + chunk]);
            let (new_blk, seg, off) = self.alloc.alloc_block(&self.sb, CursegType::WarmData)?;
            self.dev.write_block(u64::from(new_blk), &blk)?;
            self.update_ssa_entry(
                seg,
                off,
                0,
                Summary {
                    nid: ino,
                    version: 0,
                    ofs_in_node: lblk as u16,
                },
            )?;
            self.mark_sit_dirty(seg);
            if old_addr != NULL_ADDR
                && old_addr != NEW_ADDR
                && self.sb.is_valid_main_blkaddr(old_addr)
            {
                let _ = self.alloc.free_block(&self.sb, old_addr)?;
                if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(old_addr) {
                    self.mark_sit_dirty(old_seg);
                }
            } else {
                inode.set_blocks(inode.blocks().saturating_add(1));
            }
            self.set_data_blkaddr(&mut inode, lblk, new_blk)?;
            done += chunk;
        }
        if end_off > inode.size() {
            inode.set_size(end_off);
        }
        self.save_inode(&mut inode, CursegType::WarmNode, false)?;
        Ok(data.len())
    }

    /// Truncates or extends `ino` to `new_size`, freeing discarded blocks into SIT/TRIM.
    pub fn truncate(&mut self, ino: u32, new_size: u64) -> Result<()> {
        self.ensure_writable()?;
        let mut inode = self.load_inode(ino)?;
        if inode.is_dir() {
            return Err(F2fsError::IsDirectory);
        }
        let old_size = inode.size();
        if (inode.inline_flags() & F2FS_INLINE_DATA) != 0 {
            if new_size <= inode.max_inline_data() as u64 {
                if new_size < old_size {
                    if let Some(payload) = inode.inline_payload_mut() {
                        let start = new_size as usize;
                        if start < payload.len() {
                            payload[start..].fill(0);
                        }
                    }
                }
                if new_size == 0 {
                    inode.set_inline_flags(inode.inline_flags() & !F2FS_DATA_EXIST);
                }
                inode.set_size(new_size);
                self.save_inode(&mut inode, CursegType::WarmNode, false)?;
                return Ok(());
            }
            self.promote_inline_data(&mut inode)?;
        }
        if new_size < old_size {
            let keep_blks = new_size.div_ceil(F2FS_BLKSIZE as u64);
            let old_blks = old_size.div_ceil(F2FS_BLKSIZE as u64);
            for lblk in keep_blks..old_blks {
                let addr = self.get_data_blkaddr(&inode, lblk)?;
                if addr != NULL_ADDR && addr != NEW_ADDR && self.sb.is_valid_main_blkaddr(addr) {
                    let _ = self.alloc.free_block(&self.sb, addr)?;
                    if let Some((s, _)) = self.sb.blkaddr_to_seg_off(addr) {
                        self.mark_sit_dirty(s);
                    }
                    self.set_data_blkaddr(&mut inode, lblk, NULL_ADDR)?;
                    inode.set_blocks(inode.blocks().saturating_sub(1));
                }
            }
            // Zero the tail of the retained EOF block when shrinking mid-block.
            let tail_off = (new_size % F2FS_BLKSIZE as u64) as usize;
            if tail_off != 0 && keep_blks > 0 {
                let last_lblk = keep_blks - 1;
                let addr = self.get_data_blkaddr(&inode, last_lblk)?;
                if addr != NULL_ADDR && addr != NEW_ADDR && self.sb.is_valid_main_blkaddr(addr) {
                    let mut blk = [0u8; F2FS_BLKSIZE];
                    self.dev.read_block(u64::from(addr), &mut blk)?;
                    blk[tail_off..].fill(0);
                    let (new_blk, seg, off) =
                        self.alloc.alloc_block(&self.sb, CursegType::WarmData)?;
                    self.dev.write_block(u64::from(new_blk), &blk)?;
                    self.update_ssa_entry(
                        seg,
                        off,
                        0,
                        Summary {
                            nid: ino,
                            version: 0,
                            ofs_in_node: last_lblk as u16,
                        },
                    )?;
                    self.mark_sit_dirty(seg);
                    let _ = self.alloc.free_block(&self.sb, addr)?;
                    if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(addr) {
                        self.mark_sit_dirty(old_seg);
                    }
                    self.set_data_blkaddr(&mut inode, last_lblk, new_blk)?;
                }
            }
        }
        inode.set_size(new_size);
        self.save_inode(&mut inode, CursegType::WarmNode, false)?;
        Ok(())
    }

    /// Reads an extended attribute from `ino` (checks inline xattr first, then external block).
    pub fn get_xattr(&self, ino: u32, name_index: u8, name: &[u8]) -> Result<Vec<u8>> {
        let entries = self.list_xattrs(ino)?;
        entries
            .into_iter()
            .find(|e| e.name_index == name_index && e.name == name)
            .map(|e| e.value)
            .ok_or(F2fsError::NotFound)
    }

    /// Lists all extended attributes attached to `ino`.
    pub fn list_xattrs(&self, ino: u32) -> Result<Vec<XattrEntry>> {
        let inode = self.load_inode(ino)?;
        let xnid = inode.xattr_nid();
        if xnid != NULL_ADDR {
            let nat = self.get_nat_entry(xnid)?;
            if nat.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(nat.block_addr) {
                let mut blk = [0u8; F2FS_BLKSIZE];
                self.dev.read_block(u64::from(nat.block_addr), &mut blk)?;
                return parse_xattrs(&blk[..F2FS_BLKSIZE - 24]);
            }
        }
        if let Some(inline) = inode.inline_xattr_slice() {
            return parse_xattrs(inline);
        }
        Ok(Vec::new())
    }

    /// Sets or updates an extended attribute on `ino` (uses external xattr node when inline is unavailable).
    pub fn set_xattr(&mut self, ino: u32, name_index: u8, name: &[u8], value: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        if name.is_empty() || name.len() > 255 {
            return Err(F2fsError::InvalidName);
        }
        let mut entries = self.list_xattrs(ino)?;
        if let Some(existing) = entries
            .iter_mut()
            .find(|e| e.name_index == name_index && e.name == name)
        {
            existing.value = value.to_vec();
        } else {
            entries.push(XattrEntry {
                name_index,
                name: name.to_vec(),
                value: value.to_vec(),
            });
        }
        self.store_xattrs(ino, &entries)
    }

    /// Removes an extended attribute from `ino`.
    pub fn remove_xattr(&mut self, ino: u32, name_index: u8, name: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        let mut entries = self.list_xattrs(ino)?;
        let before = entries.len();
        entries.retain(|e| !(e.name_index == name_index && e.name == name));
        if entries.len() == before {
            return Err(F2fsError::NotFound);
        }
        self.store_xattrs(ino, &entries)
    }

    fn store_xattrs(&mut self, ino: u32, entries: &[XattrEntry]) -> Result<()> {
        let mut inode = self.load_inode(ino)?;
        if (inode.inline_flags() & F2FS_INLINE_XATTR) != 0 && inode.xattr_nid() == NULL_ADDR {
            if let Some(slice) = inode.inline_xattr_slice_mut() {
                if encode_xattrs(entries, slice).is_ok() {
                    self.save_inode(&mut inode, CursegType::WarmNode, false)?;
                    return Ok(());
                }
            }
            // Spill cleanly to external xattr node without leaving stale inline entries.
            if let Some(slice) = inode.inline_xattr_slice_mut() {
                slice.fill(0);
            }
            inode.set_inline_flags(inode.inline_flags() & !F2FS_INLINE_XATTR);
        }
        let mut xnid = inode.xattr_nid();
        if xnid == NULL_ADDR {
            xnid = self.alloc_nid()?;
            inode.set_xattr_nid(xnid);
            inode.set_blocks(inode.blocks().saturating_add(1));
            self.cp.valid_node_count = self.cp.valid_node_count.saturating_add(1);
        }
        let mut xblk = [0u8; F2FS_BLKSIZE];
        encode_xattrs(entries, &mut xblk[..F2FS_BLKSIZE - 24])?;
        let footer = NodeFooter {
            nid: xnid,
            ino,
            flag: 0,
            cp_ver: self.cp.checkpoint_ver,
            next_blkaddr: NULL_ADDR,
        };
        footer.encode_into(&mut xblk);
        let old = self.get_nat_entry(xnid)?;
        let (new_blk, seg, off) = self.alloc.alloc_block(&self.sb, CursegType::ColdNode)?;
        self.dev.write_block(u64::from(new_blk), &xblk)?;
        self.update_ssa_entry(
            seg,
            off,
            1,
            Summary {
                nid: xnid,
                version: old.version,
                ofs_in_node: 0,
            },
        )?;
        self.mark_sit_dirty(seg);
        if old.block_addr != NULL_ADDR && self.sb.is_valid_main_blkaddr(old.block_addr) {
            let _ = self.alloc.free_block(&self.sb, old.block_addr)?;
            if let Some((old_seg, _)) = self.sb.blkaddr_to_seg_off(old.block_addr) {
                self.mark_sit_dirty(old_seg);
            }
        }
        self.set_nat_entry(
            xnid,
            NatEntry {
                version: old.version,
                ino,
                block_addr: new_blk,
            },
        )?;
        self.save_inode(&mut inode, CursegType::WarmNode, false)?;
        Ok(())
    }

    /// Flushes `ino` as an `FSYNC_BIT`-marked node into the `WarmNode` roll-forward chain.
    pub fn fsync(&mut self, ino: u32) -> Result<()> {
        self.ensure_writable()?;
        let mut inode = self.load_inode(ino)?;
        let seg_kind = if inode.is_dir() {
            CursegType::HotNode
        } else {
            CursegType::WarmNode
        };
        self.save_inode(&mut inode, seg_kind, true)?;
        self.dev.flush()
    }

    /// Atomically writes dirty `NAT`/`SIT` blocks to their inactive ping-pong copy,
    /// writes the alternate checkpoint pack, flushes storage, and issues TRIM/discard.
    pub fn sync_checkpoint(&mut self, clean_umount: bool) -> Result<()> {
        self.ensure_writable()?;
        let bps = self.sb.blocks_per_seg();
        let nat_half = (self.sb.segment_count_nat / 2) * bps;
        let sit_half = (self.sb.segment_count_sit / 2) * bps;

        // Flush dirty NAT blocks into the alternate ping-pong copy.
        let dirty_nat: Vec<u32> = core::mem::take(&mut self.dirty_nat_blocks)
            .into_iter()
            .collect();
        for nat_off in dirty_nat {
            if nat_off >= nat_half {
                continue;
            }
            self.cp.flip_nat_block_copy(nat_off)?;
            let copy = self.cp.nat_block_copy(nat_off);
            let mut blk = [0u8; F2FS_BLKSIZE];
            let base_nid = (nat_off as usize) * NAT_ENTRY_PER_BLOCK;
            for i in 0..NAT_ENTRY_PER_BLOCK {
                if let Some(entry) = self.nat_cache.get(base_nid + i) {
                    let off = i * NAT_ENTRY_SIZE;
                    blk[off..off + NAT_ENTRY_SIZE].copy_from_slice(&entry.encode());
                }
            }
            let phys = self.sb.nat_blkaddr + nat_off + copy * nat_half;
            self.dev.write_block(u64::from(phys), &blk)?;
        }

        // Flush dirty SIT blocks into the alternate ping-pong copy.
        let dirty_sit: Vec<u32> = core::mem::take(&mut self.dirty_sit_blocks)
            .into_iter()
            .collect();
        for sit_off in dirty_sit {
            if sit_off >= sit_half {
                continue;
            }
            self.cp.flip_sit_block_copy(sit_off)?;
            let copy = self.cp.sit_block_copy(sit_off);
            let mut blk = [0u8; F2FS_BLKSIZE];
            let base_seg = (sit_off as usize) * SIT_ENTRY_PER_BLOCK;
            for i in 0..SIT_ENTRY_PER_BLOCK {
                if let Some(entry) = self.alloc.sit.get(base_seg + i) {
                    let off = i * SIT_ENTRY_SIZE;
                    blk[off..off + SIT_ENTRY_SIZE].copy_from_slice(&entry.encode());
                }
            }
            let phys = self.sb.sit_blkaddr + sit_off + copy * sit_half;
            self.dev.write_block(u64::from(phys), &blk)?;
        }

        // Update checkpoint header and write to the inactive pack slot.
        self.cp.checkpoint_ver = self.cp.checkpoint_ver.wrapping_add(1);
        self.cp.valid_block_count = self.alloc.total_valid_blocks();
        self.cp.free_segment_count = self.alloc.free_segment_count();
        for i in 0..3 {
            self.cp.cur_data_segno[i] = self.alloc.cursegs[i].segno;
            self.cp.cur_data_blkoff[i] = self.alloc.cursegs[i].next_blkoff;
            self.cp.cur_node_segno[i] = self.alloc.cursegs[3 + i].segno;
            self.cp.cur_node_blkoff[i] = self.alloc.cursegs[3 + i].next_blkoff;
        }
        let discards = self.alloc.take_discards();
        let mut flags = self.cp.ckpt_flags
            & !(CP_UMOUNT_FLAG | CP_ORPHAN_PRESENT_FLAG | CP_COMPACT_SUM_FLAG | CP_NAT_BITS_FLAG);
        if clean_umount {
            flags |= CP_UMOUNT_FLAG;
        }
        if !discards.is_empty() {
            flags |= CP_TRIMMED_FLAG;
        }
        self.cp.ckpt_flags = flags;
        // Full 8-block pack: header + 6 active summary blocks (3 data, 3 node) + footer.
        self.cp.cp_pack_total_block_count = 8;
        self.cp.cp_pack_start_sum = 1;

        let (hdr, ftr) = self.cp.encode_pair()?;
        let next_pack = 1 - self.active_cp_pack;
        let cp_start = self.sb.cp_blkaddr + (next_pack as u32) * bps;
        self.dev.write_block(u64::from(cp_start), &hdr)?;
        for i in 0..6 {
            let entry_type = if i < 3 { 0 } else { 1 };
            let cur_seg = self.alloc.cursegs[i].segno;
            if self.curseg_sum_segno[i] != cur_seg {
                self.curseg_sums[i] = SummaryBlock::new(entry_type);
                self.curseg_sum_segno[i] = cur_seg;
            }
            let mut sum = self.curseg_sums[i].clone();
            sum.entry_type = entry_type;
            self.dev
                .write_block(u64::from(cp_start + 1 + i as u32), &sum.encode())?;
        }
        self.dev.write_block(u64::from(cp_start + 7), &ftr)?;
        self.active_cp_pack = next_pack;
        self.last_warm_node_blk = None;

        self.dev.flush()?;
        for range in discards {
            let _ = self.dev.discard(range.start_blk, range.len_blks);
        }
        Ok(())
    }
}
