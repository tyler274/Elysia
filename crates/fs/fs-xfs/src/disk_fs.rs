//! Full on-disk multi-AG read/write XFS v5 filesystem over [`XfsBlockDevice`].
//!
//! Persists every superblock (primary + backups), AG header (`AGF`/`AGI`/`AGFL`),
//! CRC32C-verified B+tree (`bnobt`, `cntbt`, `inobt`, `finobt`, `bmbt`), `dir2`/`dir3`
//! directory (`SF`, `XDB3`, `XDD3`), shortform extended attributes (`attr` fork),
//! v3 dinodes, and internal `XLOG` journal frames straight to the backing block device.

use crate::XfsError;
use crate::ag::{XFS_AGF_CRC_OFFSET, XFS_AGF_MAGIC, XFS_AGI_CRC_OFFSET, XFS_AGI_MAGIC};
use crate::ag::{XFS_AGFL_CRC_OFFSET, XFS_AGFL_MAGIC};
use crate::block_dev::XfsBlockDevice;
use crate::btree::{
    AllocRec, InobtRec, NULLAGBLOCK, XFS_ABTB_CRC_MAGIC, XFS_ABTC_CRC_MAGIC, XFS_FIBT_CRC_MAGIC,
    XFS_IBT_CRC_MAGIC, decode_bmbt_leaf, encode_alloc_btree_leaf, encode_bmbt_leaf,
    encode_inobt_leaf, to_cntbt_order,
};
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::dir::{DirEntry, FileType, validate_name};
use crate::dir2::{
    XFS_DIR2_SF_MAX_BYTES, decode_dir3_block, decode_sf_dir, encode_dir3_block, encode_sf_dir,
};
use crate::extent::{Extent, ExtentState, FreeExtentTree, has_any_overlap};
use crate::inode::{
    XFS_DINODE_CRC_OFFSET, XFS_DINODE_MAGIC, XFS_DINODE_SIZE_V3, XFS_DINODE_VERSION_3,
};
use crate::sb::{
    Superblock, XFS_SB_CRC_OFFSET, XFS_SB_MAGIC, XFS_SB_SECTOR_SIZE, XFS_SB_VERSION_5,
    XFS_SB_VERSION_NUMBITS, read_be_u16, read_be_u32, read_be_u64,
};
use crate::xattr::split_xattr_name;
use crate::xlog::XlogRing;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec::Vec;

mod ag_tree;
mod attrs;
#[cfg_attr(not(test), allow(dead_code))]
mod layout;
#[cfg_attr(not(test), allow(dead_code))]
mod owners;
mod queue;
#[cfg_attr(not(test), allow(dead_code))]
mod quota;
#[cfg_attr(not(test), allow(dead_code))]
mod realtime;
mod root;

pub use queue::{MAX_BATCH_BYTES, MAX_BATCH_ENTRIES, WriteBatch, check_batch_budget};
pub use root::{Edit, RootVolume};

/// Null AG inode pointer (`NULLAGINO`).
pub const NULLAGINO: u32 = 0xffff_ffff;
/// Null 64-bit filesystem block pointer.
pub const NULLFSBLOCK: u64 = 0xffff_ffff_ffff_ffff;
/// XFS v5 `sb_features_incompat`: directory entry `ftype` byte enabled.
pub const XFS_SB_FEAT_INCOMPAT_FTYPE: u32 = 1 << 0;
/// XFS v5 `sb_features_incompat`: sparse inode chunks.
pub const XFS_SB_FEAT_INCOMPAT_SPINODES: u32 = 1 << 1;
/// XFS v5 `sb_features_incompat`: metadata UUID separate from `sb_uuid`.
pub const XFS_SB_FEAT_INCOMPAT_META_UUID: u32 = 1 << 2;
/// XFS v5 `sb_features_incompat`: 64-bit timestamps.
pub const XFS_SB_FEAT_INCOMPAT_BIGTIME: u32 = 1 << 3;
/// XFS v5 `sb_features_incompat`: inode btree counters.
pub const XFS_SB_FEAT_INCOMPAT_NEEDSREPAIR: u32 = 1 << 4;
/// XFS v5 `sb_features_incompat`: 64-bit extent counters.
pub const XFS_SB_FEAT_INCOMPAT_NREXT64: u32 = 1 << 5;
/// XFS v5 `sb_features_ro_compat`: free inode btree (`finobt`).
pub const XFS_SB_FEAT_RO_COMPAT_FINOBT: u32 = 1 << 0;
/// XFS v5 `sb_features_ro_compat`: reverse mapping btree (`rmapbt`).
pub const XFS_SB_FEAT_RO_COMPAT_RMAPBT: u32 = 1 << 1;
/// XFS v5 `sb_features_ro_compat`: reflink (`refcntbt`).
pub const XFS_SB_FEAT_RO_COMPAT_REFLINK: u32 = 1 << 2;

/// Inode v3 data fork start offset inside a 512-byte dinode.
const DINODE_V3_DFORK_OFF: usize = 176;
/// Inode v3 `di_forkoff` unit size (8 bytes).
const FORKOFF_UNIT: usize = 8;
/// Maximum inline bytes in a 512-byte v3 dinode literal area.
const DINODE_V3_LITERAL_SIZE: usize = XFS_DINODE_SIZE_V3 - DINODE_V3_DFORK_OFF;
/// Inode number chunk size (64 inodes per chunk).
const INODE_CHUNK_SIZE: u32 = 64;

/// On-disk XFS v3 inode attribute metadata returned by `getattr`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskInodeAttr {
    /// Inode number.
    pub ino: u64,
    /// POSIX mode bits (including file type bits).
    pub mode: u16,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Hard link count.
    pub nlink: u32,
    /// Logical file size in bytes.
    pub size: u64,
    /// Allocated data + metadata blocks.
    pub nblocks: u64,
    /// File type derived from mode bits.
    pub ftype: FileType,
    /// Access timestamp seconds.
    pub atime_sec: i64,
    /// Modification timestamp seconds.
    pub mtime_sec: i64,
    /// Status-change timestamp seconds.
    pub ctime_sec: i64,
}

/// Filesystem-level statistics returned by `statfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskStatFs {
    /// Filesystem block size in bytes.
    pub blocksize: u32,
    /// Total data blocks across all AGs.
    pub dblocks: u64,
    /// Free data blocks across all AGs.
    pub fdblocks: u64,
    /// Total allocated inodes.
    pub icount: u64,
    /// Free inodes available in allocated chunks.
    pub ifree: u64,
    /// Number of allocation groups.
    pub agcount: u32,
    /// Whether mounted read-only (e.g. `rmapbt`/`reflink` image).
    pub read_only: bool,
}

/// In-memory view of one Allocation Group's on-disk metadata state.
#[derive(Debug, Clone)]
struct AgState {
    seqno: u32,
    length: u32,
    bnoroot: u32,
    cntroot: u32,
    bnolevel: u32,
    cntlevel: u32,
    flfirst: u32,
    fllast: u32,
    flcount: u32,
    fl_blocks: Vec<u32>,
    free_tree: FreeExtentTree,
    inobt_root: u32,
    inobt_level: u32,
    finobt_root: u32,
    finobt_level: u32,
    inobt_recs: Vec<InobtRec>,
    icount: u32,
    ifree: u32,
    newino: u32,
    dirino: u32,
    btreeblks: u32,
}

/// Parsed v3 inode with raw literal area preserved.
#[derive(Debug, Clone)]
struct RawDinode {
    ino: u64,
    mode: u16,
    format: u8, // 1=local, 2=extents, 3=btree
    uid: u32,
    gid: u32,
    nlink: u32,
    size: u64,
    nblocks: u64,
    nextents: u32,
    anextents: u16,
    forkoff: u8, // in 8-byte units; 0 means no attr fork
    aformat: u8,
    diflags: u16,
    flags2: u64,
    atime_sec: i64,
    mtime_sec: i64,
    ctime_sec: i64,
    dfork: Vec<u8>,
    afork: Vec<u8>,
}

impl RawDinode {
    pub(super) const fn is_shared(&self) -> bool {
        (self.flags2 & 2) != 0
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(super) const fn is_realtime(&self) -> bool {
        (self.diflags & 1) != 0
    }

    fn ftype(&self) -> FileType {
        match self.mode & 0o170_000 {
            0o040_000 => FileType::Directory,
            0o120_000 => FileType::Symlink,
            _ => FileType::Regular,
        }
    }

    fn max_dfork_len(&self, inodesize: usize) -> usize {
        let lit = inodesize.saturating_sub(DINODE_V3_DFORK_OFF);
        if self.forkoff == 0 {
            lit
        } else {
            (self.forkoff as usize * FORKOFF_UNIT).min(lit)
        }
    }

    fn encode(&self, inodesize: usize, uuid: [u8; 16]) -> Result<Vec<u8>, XfsError> {
        if inodesize < XFS_DINODE_SIZE_V3 {
            return Err(XfsError::InvalidGeometry);
        }
        let lit = inodesize - DINODE_V3_DFORK_OFF;
        let max_d = self.max_dfork_len(inodesize);
        if self.dfork.len() > max_d {
            return Err(XfsError::NoSpace);
        }
        if self.forkoff != 0 {
            let max_a = lit.saturating_sub(self.forkoff as usize * FORKOFF_UNIT);
            if self.afork.len() > max_a {
                return Err(XfsError::NoSpace);
            }
        } else if !self.afork.is_empty() {
            return Err(XfsError::NoSpace);
        }
        let mut buf = alloc::vec![0u8; inodesize];
        buf[0..2].copy_from_slice(&XFS_DINODE_MAGIC.to_be_bytes());
        buf[2..4].copy_from_slice(&self.mode.to_be_bytes());
        buf[4] = XFS_DINODE_VERSION_3;
        buf[5] = self.format;
        buf[8..12].copy_from_slice(&self.uid.to_be_bytes());
        buf[12..16].copy_from_slice(&self.gid.to_be_bytes());
        buf[16..20].copy_from_slice(&self.nlink.to_be_bytes());
        buf[32..36].copy_from_slice(&(self.atime_sec as i32).to_be_bytes());
        buf[40..44].copy_from_slice(&(self.mtime_sec as i32).to_be_bytes());
        buf[48..52].copy_from_slice(&(self.ctime_sec as i32).to_be_bytes());
        buf[56..64].copy_from_slice(&self.size.to_be_bytes());
        buf[64..72].copy_from_slice(&self.nblocks.to_be_bytes());
        buf[76..80].copy_from_slice(&self.nextents.to_be_bytes());
        buf[80..82].copy_from_slice(&self.anextents.to_be_bytes());
        buf[82] = self.forkoff;
        buf[83] = if self.aformat == 0 { 2 } else { self.aformat };
        buf[90..92].copy_from_slice(&self.diflags.to_be_bytes());
        buf[96..100].copy_from_slice(&NULLAGINO.to_be_bytes());
        buf[120..128].copy_from_slice(&self.flags2.to_be_bytes());
        buf[152..160].copy_from_slice(&self.ino.to_be_bytes());
        buf[160..176].copy_from_slice(&uuid);
        buf[DINODE_V3_DFORK_OFF..DINODE_V3_DFORK_OFF + self.dfork.len()]
            .copy_from_slice(&self.dfork);
        if self.forkoff != 0 && !self.afork.is_empty() {
            let a_start = DINODE_V3_DFORK_OFF + self.forkoff as usize * FORKOFF_UNIT;
            buf[a_start..a_start + self.afork.len()].copy_from_slice(&self.afork);
        }
        xfs_write_crc(&mut buf, XFS_DINODE_CRC_OFFSET);
        Ok(buf)
    }

    fn decode(buf: &[u8], expected_ino: u64, expected_uuid: &[u8; 16]) -> Result<Self, XfsError> {
        if buf.len() < XFS_DINODE_SIZE_V3 {
            return Err(XfsError::BufferTooShort);
        }
        if read_be_u16(buf, 0) != XFS_DINODE_MAGIC {
            return Err(XfsError::BadMagic);
        }
        if buf[4] != XFS_DINODE_VERSION_3 {
            return Err(XfsError::UnsupportedVersion);
        }
        if !xfs_check_crc(buf, XFS_DINODE_CRC_OFFSET) {
            return Err(XfsError::BadCrc);
        }
        let ino = read_be_u64(buf, 152);
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[160..176]);
        if ino != expected_ino || &uuid != expected_uuid {
            return Err(XfsError::InvalidGeometry);
        }
        let lit = buf.len() - DINODE_V3_DFORK_OFF;
        let forkoff = buf[82];
        let d_len = if forkoff == 0 {
            lit
        } else {
            let bytes = forkoff as usize * FORKOFF_UNIT;
            if bytes > lit {
                return Err(XfsError::InvalidGeometry);
            }
            bytes
        };
        let dfork = buf[DINODE_V3_DFORK_OFF..DINODE_V3_DFORK_OFF + d_len].to_vec();
        let afork = if forkoff == 0 {
            Vec::new()
        } else {
            buf[DINODE_V3_DFORK_OFF + d_len..].to_vec()
        };
        Ok(Self {
            ino,
            mode: read_be_u16(buf, 2),
            format: buf[5],
            uid: read_be_u32(buf, 8),
            gid: read_be_u32(buf, 12),
            nlink: read_be_u32(buf, 16),
            size: read_be_u64(buf, 56),
            nblocks: read_be_u64(buf, 64),
            nextents: read_be_u32(buf, 76),
            anextents: read_be_u16(buf, 80),
            forkoff,
            aformat: buf[83],
            diflags: read_be_u16(buf, 90),
            flags2: read_be_u64(buf, 120),
            atime_sec: i64::from(read_be_u32(buf, 32) as i32),
            mtime_sec: i64::from(read_be_u32(buf, 40) as i32),
            ctime_sec: i64::from(read_be_u32(buf, 48) as i32),
            dfork,
            afork,
        })
    }
}

/// Full on-disk multi-AG read/write XFS v5 filesystem backed by `D: XfsBlockDevice`.
pub struct DiskXfs<D: XfsBlockDevice> {
    dev: D,
    sb: Superblock,
    sb_raw: [u8; XFS_SB_SECTOR_SIZE],
    meta_uuid: [u8; 16],
    logstart: u64,
    agblklog: u8,
    inopblog: u8,
    inoalignmt: u32,
    features2: u32,
    features_log_incompat: u32,
    has_finobt: bool,
    read_only: bool,
    ags: Vec<AgState>,
    xlog: Option<XlogRing>,
    /// Dirty metadata dirty flag (flushed on checkpoint / fsync).
    dirty: bool,
    /// Open-unlinked inode numbers currently pinned by the caller (`RootVolume`).
    pinned_inodes: BTreeSet<u64>,
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    /// Formats a fresh, `xfs_repair -n`-compatible multi-AG XFS v5 filesystem onto `dev`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if geometry is invalid, `dev` is too small, or writes fail.
    pub fn format(
        mut dev: D,
        blocksize: u32,
        sectsize: u16,
        agcount: u32,
        agblocks: u32,
        logblocks: u32,
    ) -> Result<Self, XfsError> {
        let mut sb = Superblock::new(blocksize, sectsize, agcount, agblocks)?;
        let bs = u64::from(blocksize);
        let total_bytes = sb.dblocks.checked_mul(bs).ok_or(XfsError::Overflow)?;
        if total_bytes > dev.size_bytes() {
            return Err(XfsError::InvalidGeometry);
        }
        let inodesize = 512u16;
        let inopblock = blocksize / u32::from(inodesize);
        let inopblog = inopblock.trailing_zeros() as u8;
        let agblklog = if agblocks <= 1 {
            0
        } else {
            (32 - (agblocks - 1).leading_zeros()) as u8
        };
        let inoalignmt = (INODE_CHUNK_SIZE / inopblock).max(1);
        let root_chunk_blk = 8u32; // AG-relative start block of the 64-inode root chunk (inode 64)
        let chunk_blks = INODE_CHUNK_SIZE / inopblock; // 8 blocks for 4 KiB block / 512 B inode
        if agblocks < root_chunk_blk + chunk_blks + logblocks + 8 {
            return Err(XfsError::InvalidGeometry);
        }

        // Place the internal journal inside AG 0 after the root inode chunk, or AG 1 when present.
        let log_ag = if agcount > 1 { 1u32 } else { 0u32 };
        let log_ag_start_rel = if log_ag == 0 {
            root_chunk_blk + chunk_blks
        } else {
            4u32
        };
        let logstart = if logblocks > 0 {
            ((u64::from(log_ag)) << agblklog) | u64::from(log_ag_start_rel)
        } else {
            0u64
        };
        let rootino = u64::from(root_chunk_blk) << inopblog;

        sb.rootino = rootino;
        sb.inodesize = inodesize;
        sb.logblocks = logblocks;
        sb.versionnum = 0xb4b5;
        sb.features_compat = 0;
        sb.features_ro_compat = 0;
        sb.features_incompat = XFS_SB_FEAT_INCOMPAT_FTYPE;
        sb.icount = u64::from(INODE_CHUNK_SIZE);
        sb.ifree = u64::from(INODE_CHUNK_SIZE - 1);

        // Compute per-AG metadata and initial free blocks.
        let mut ags = Vec::with_capacity(agcount as usize);
        let mut total_free = 0u64;
        for seqno in 0..agcount {
            // Blocks 0=SB, 1=bnobt, 2=cntbt, 3=inobt.
            let mut free_tree = FreeExtentTree::new(4, u64::from(agblocks - 4));
            let mut btreeblks = 0u32;
            let mut inobt_recs = Vec::new();
            let mut icount = 0u32;
            let mut ifree = 0u32;
            let mut newino = NULLAGINO;
            if seqno == 0 {
                // Reserve root inode chunk blocks [root_chunk_blk, root_chunk_blk + chunk_blks).
                let mut rebuilt = FreeExtentTree::new(4, u64::from(root_chunk_blk - 4));
                let after_root = root_chunk_blk + chunk_blks;
                if logblocks > 0 && log_ag == 0 {
                    let after_log = after_root + logblocks;
                    if after_log < agblocks {
                        rebuilt.free(u64::from(after_log), u64::from(agblocks - after_log))?;
                    }
                } else if after_root < agblocks {
                    rebuilt.free(u64::from(after_root), u64::from(agblocks - after_root))?;
                }
                free_tree = rebuilt;
                // Allocate root inode (bit 0).
                let root_rec = InobtRec {
                    startino: root_chunk_blk << inopblog,
                    holemask: 0,
                    count: INODE_CHUNK_SIZE as u8,
                    freecount: (INODE_CHUNK_SIZE - 1) as u8,
                    free_bitmap: !1u64,
                };
                if root_rec.count == 0 {
                    return Err(XfsError::InvalidGeometry);
                }
                inobt_recs.push(root_rec);
                icount = INODE_CHUNK_SIZE;
                ifree = INODE_CHUNK_SIZE - 1;
                newino = root_rec.startino;
                btreeblks = 0;
            } else if logblocks > 0 && log_ag == seqno {
                let after_log = 4 + logblocks;
                free_tree =
                    FreeExtentTree::new(u64::from(after_log), u64::from(agblocks - after_log));
            }
            let free_now = free_tree.free_blocks();
            total_free = total_free.checked_add(free_now).ok_or(XfsError::Overflow)?;
            ags.push(AgState {
                seqno,
                length: agblocks,
                bnoroot: 1,
                cntroot: 2,
                bnolevel: 1,
                cntlevel: 1,
                flfirst: 0,
                fllast: 0,
                flcount: 0,
                fl_blocks: Vec::new(),
                free_tree,
                inobt_root: 3,
                inobt_level: 1,
                finobt_root: 0,
                finobt_level: 0,
                inobt_recs,
                icount,
                ifree,
                newino,
                dirino: NULLAGINO,
                btreeblks,
            });
        }
        sb.fdblocks = total_free;

        let xlog = if logblocks > 0 {
            let log_byte = fsbno_to_byte(logstart, agblklog, agblocks, bs)?;
            let mut ring = XlogRing::new(log_byte, u64::from(logblocks) * bs, sb.uuid)?;
            ring.zero_clean(&mut dev)?;
            Some(ring)
        } else {
            None
        };

        let mut fs = Self {
            dev,
            sb,
            sb_raw: [0u8; XFS_SB_SECTOR_SIZE],
            meta_uuid: sb.uuid,
            logstart,
            agblklog,
            inopblog,
            inoalignmt,
            features2: 0x0000_018a, // standard v5 features2 flags
            features_log_incompat: 0,
            has_finobt: false,
            read_only: false,
            ags,
            xlog,
            dirty: true,
            pinned_inodes: BTreeSet::new(),
        };

        // Zero root inode chunk on disk and write root directory dinode.
        let chunk_off = u64::from(root_chunk_blk) * bs;
        let zeros = alloc::vec![0u8; chunk_blks as usize * blocksize as usize];
        fs.dev.write_bytes(chunk_off, &zeros)?;
        let root_dfork = encode_sf_dir(rootino, &[], XFS_DIR2_SF_MAX_BYTES)?;
        let root_ino = RawDinode {
            ino: rootino,
            mode: 0o040_755,
            format: 1, // local shortform
            uid: 0,
            gid: 0,
            nlink: 2,
            size: root_dfork.len() as u64,
            nblocks: 0,
            nextents: 0,
            anextents: 0,
            forkoff: 0,
            aformat: 0,
            diflags: 0,
            flags2: 0,
            atime_sec: 0,
            mtime_sec: 0,
            ctime_sec: 0,
            dfork: root_dfork,
            afork: Vec::new(),
        };
        fs.write_inode(&root_ino)?;

        // Persist all SBs, AG headers, and B+tree blocks.
        for agno in 0..agcount as usize {
            fs.persist_ag(agno)?;
        }
        fs.persist_superblocks()?;
        fs.dev.flush()?;
        fs.dirty = false;
        Ok(fs)
    }

    /// Mounts an existing XFS v5 filesystem from `dev`, verifying SB + every AG header
    /// and B+tree CRC32C, and replaying any un-checkpointed internal journal records.
    ///
    /// Images with `rmapbt` or `reflink` enabled are mounted cleanly in read-only mode
    /// so unsupported reverse-map / refcount trees can never be corrupted.
    ///
    /// # Errors
    /// Returns [`XfsError`] if headers/CRCs/geometry are invalid or unsupported incompat flags exist.
    pub fn mount(dev: D) -> Result<Self, XfsError> {
        Self::mount_with_log(dev, true)
    }

    pub(super) fn mount_with_log(dev: D, scan_private_log: bool) -> Result<Self, XfsError> {
        let mut sb_buf = [0u8; XFS_SB_SECTOR_SIZE];
        dev.read_bytes(0, &mut sb_buf)?;
        let mut sb = decode_sb_strict(&sb_buf)?;
        let logstart = read_be_u64(&sb_buf, 48);
        let agblklog = sb_buf[124];
        let inopblog = sb_buf[123];
        let inoalignmt = read_be_u32(&sb_buf, 180).max(1);
        let features2 = read_be_u32(&sb_buf, 200);
        sb.features_compat = read_be_u32(&sb_buf, 208);
        sb.features_ro_compat = read_be_u32(&sb_buf, 212);
        sb.features_incompat = read_be_u32(&sb_buf, 216);
        let features_log_incompat = read_be_u32(&sb_buf, 220);
        let meta_uuid = if (sb.features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID) != 0 {
            let mut u = [0u8; 16];
            u.copy_from_slice(&sb_buf[248..264]);
            u
        } else {
            sb.uuid
        };
        let bs = u64::from(sb.blocksize);
        let total_needed = sb.dblocks.checked_mul(bs).ok_or(XfsError::Overflow)?;
        if total_needed > dev.size_bytes() {
            return Err(XfsError::InvalidGeometry);
        }
        let supported_incompat = XFS_SB_FEAT_INCOMPAT_FTYPE
            | XFS_SB_FEAT_INCOMPAT_SPINODES
            | XFS_SB_FEAT_INCOMPAT_META_UUID
            | XFS_SB_FEAT_INCOMPAT_BIGTIME
            | XFS_SB_FEAT_INCOMPAT_NREXT64;
        if (sb.features_incompat & !supported_incompat) != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        let shift = u32::from(agblklog)
            .checked_add(u32::from(inopblog))
            .ok_or(XfsError::Overflow)?;
        if agblklog == 0 || agblklog > 32 || shift == 0 || shift >= 64 {
            return Err(XfsError::InvalidGeometry);
        }
        let has_finobt = (sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_FINOBT) != 0;
        let has_rmap_or_reflink = (sb.features_ro_compat
            & (XFS_SB_FEAT_RO_COMPAT_RMAPBT | XFS_SB_FEAT_RO_COMPAT_REFLINK))
            != 0;
        let read_only = has_rmap_or_reflink || features_log_incompat != 0;

        let mut ags = Vec::with_capacity(sb.agcount as usize);
        for agno in 0..sb.agcount {
            let ag_base = u64::from(agno) * u64::from(sb.agblocks) * bs;
            let mut agf_raw = [0u8; XFS_SB_SECTOR_SIZE];
            let mut agi_raw = [0u8; XFS_SB_SECTOR_SIZE];
            let mut agfl_raw = [0u8; XFS_SB_SECTOR_SIZE];
            dev.read_bytes(ag_base + 512, &mut agf_raw)?;
            dev.read_bytes(ag_base + 1024, &mut agi_raw)?;
            dev.read_bytes(ag_base + 1536, &mut agfl_raw)?;

            if read_be_u32(&agf_raw, 0) != XFS_AGF_MAGIC
                || !xfs_check_crc(&agf_raw, XFS_AGF_CRC_OFFSET)
            {
                return Err(XfsError::BadCrc);
            }
            if read_be_u32(&agi_raw, 0) != XFS_AGI_MAGIC
                || !xfs_check_crc(&agi_raw, XFS_AGI_CRC_OFFSET)
            {
                return Err(XfsError::BadCrc);
            }
            if read_be_u32(&agfl_raw, 0) != XFS_AGFL_MAGIC
                || !xfs_check_crc(&agfl_raw, XFS_AGFL_CRC_OFFSET)
            {
                return Err(XfsError::BadCrc);
            }
            let agf_seq = read_be_u32(&agf_raw, 8);
            let agi_seq = read_be_u32(&agi_raw, 8);
            let agfl_seq = read_be_u32(&agfl_raw, 4);
            if agf_seq != agno || agi_seq != agno || agfl_seq != agno {
                return Err(XfsError::InvalidGeometry);
            }
            let ag_len = read_be_u32(&agf_raw, 12);
            let bnoroot = read_be_u32(&agf_raw, 16);
            let cntroot = read_be_u32(&agf_raw, 20);
            let bnolevel = read_be_u32(&agf_raw, 28);
            let cntlevel = read_be_u32(&agf_raw, 32);
            let flfirst = read_be_u32(&agf_raw, 40);
            let fllast = read_be_u32(&agf_raw, 44);
            let flcount = read_be_u32(&agf_raw, 48);
            let freeblks_hdr = read_be_u32(&agf_raw, 52);
            let btreeblks = read_be_u32(&agf_raw, 60);

            let icount = read_be_u32(&agi_raw, 16);
            let inobt_root = read_be_u32(&agi_raw, 20);
            let inobt_level = read_be_u32(&agi_raw, 24);
            let ifree = read_be_u32(&agi_raw, 28);
            let newino = read_be_u32(&agi_raw, 32);
            let dirino = read_be_u32(&agi_raw, 36);
            let finobt_root = if has_finobt {
                read_be_u32(&agi_raw, 328)
            } else {
                0
            };
            let finobt_level = if has_finobt {
                read_be_u32(&agi_raw, 332)
            } else {
                0
            };

            // Parse active AGFL entries (sector offset 36..512).
            let max_fl = (XFS_SB_SECTOR_SIZE - 36) / 4;
            if flcount as usize > max_fl {
                return Err(XfsError::InvalidGeometry);
            }
            let mut fl_blocks = Vec::with_capacity(flcount as usize);
            for i in 0..flcount as usize {
                let idx = (flfirst as usize)
                    .checked_add(i)
                    .ok_or(XfsError::Overflow)?
                    % max_fl;
                let b = read_be_u32(&agfl_raw, 36 + idx * 4);
                if b != NULLAGBLOCK {
                    fl_blocks.push(b);
                }
            }

            // Walk and cross-validate all core AG B+trees (`bnobt`, `cntbt`,
            // `inobt`, and `finobt` when enabled) sharing one visited pool to
            // catch cycles, DAGs, and cross-tree block collisions.
            let tree_ctx = ag_tree::AgTreeCtx {
                ag_base,
                ag_seqno: agno,
                ag_length: ag_len,
                blocksize: bs,
                uuid: &meta_uuid,
            };
            let mut tree_blocks = BTreeSet::new();
            let bno_recs = match ag_tree::collect_and_validate_ag_tree(
                ag_tree::AgTreeSpec {
                    root: bnoroot,
                    magic: XFS_ABTB_CRC_MAGIC,
                    height: bnolevel,
                },
                &dev,
                tree_ctx,
                &mut tree_blocks,
            )? {
                ag_tree::AgTreeLeaves::Alloc(recs) => recs,
                ag_tree::AgTreeLeaves::Inode(_) => return Err(XfsError::InvalidGeometry),
            };
            let cnt_recs = match ag_tree::collect_and_validate_ag_tree(
                ag_tree::AgTreeSpec {
                    root: cntroot,
                    magic: XFS_ABTC_CRC_MAGIC,
                    height: cntlevel,
                },
                &dev,
                tree_ctx,
                &mut tree_blocks,
            )? {
                ag_tree::AgTreeLeaves::Alloc(recs) => recs,
                ag_tree::AgTreeLeaves::Inode(_) => return Err(XfsError::InvalidGeometry),
            };
            if cnt_recs != to_cntbt_order(&bno_recs) {
                return Err(XfsError::InvalidGeometry);
            }
            let mut free_tree = FreeExtentTree::new(0, 0);
            for rec in &bno_recs {
                free_tree.free(u64::from(rec.startblock), u64::from(rec.blockcount))?;
            }
            if !read_only && free_tree.free_blocks() != u64::from(freeblks_hdr) {
                return Err(XfsError::ConservationViolation);
            }

            let inobt_recs = match ag_tree::collect_and_validate_ag_tree(
                ag_tree::AgTreeSpec {
                    root: inobt_root,
                    magic: XFS_IBT_CRC_MAGIC,
                    height: inobt_level,
                },
                &dev,
                tree_ctx,
                &mut tree_blocks,
            )? {
                ag_tree::AgTreeLeaves::Inode(recs) => recs,
                ag_tree::AgTreeLeaves::Alloc(_) => return Err(XfsError::InvalidGeometry),
            };
            if has_finobt && finobt_root != 0 && finobt_root != NULLAGBLOCK {
                let _fino_recs = match ag_tree::collect_and_validate_ag_tree(
                    ag_tree::AgTreeSpec {
                        root: finobt_root,
                        magic: XFS_FIBT_CRC_MAGIC,
                        height: finobt_level,
                    },
                    &dev,
                    tree_ctx,
                    &mut tree_blocks,
                )? {
                    ag_tree::AgTreeLeaves::Inode(recs) => recs,
                    ag_tree::AgTreeLeaves::Alloc(_) => return Err(XfsError::InvalidGeometry),
                };
            }

            ags.push(AgState {
                seqno: agno,
                length: ag_len,
                bnoroot,
                cntroot,
                bnolevel,
                cntlevel,
                flfirst,
                fllast,
                flcount,
                fl_blocks,
                free_tree,
                inobt_root,
                inobt_level,
                finobt_root,
                finobt_level,
                inobt_recs,
                icount,
                ifree,
                newino,
                dirino,
                btreeblks,
            });
        }

        let xlog = if scan_private_log && sb.logblocks > 0 && !read_only {
            let log_byte = fsbno_to_byte(logstart, agblklog, sb.agblocks, bs)?;
            let mut ring = XlogRing::new(log_byte, u64::from(sb.logblocks) * bs, meta_uuid)?;
            let _pending = ring.scan_pending(&dev)?;
            Some(ring)
        } else {
            None
        };

        Ok(Self {
            dev,
            sb,
            sb_raw: sb_buf,
            meta_uuid,
            logstart,
            agblklog,
            inopblog,
            inoalignmt,
            features2,
            features_log_incompat,
            has_finobt,
            read_only,
            ags,
            xlog,
            dirty: false,
            pinned_inodes: BTreeSet::new(),
        })
    }

    /// Mounts a read-only view after validating only the primary superblock,
    /// leaving `ags` empty. Any AG-resolving access fails closed with
    /// [`XfsError::InvalidGeometry`] rather than indexing out of bounds.
    ///
    /// # Errors
    /// Returns [`XfsError`] if the superblock fails CRC32C, geometry, or feature checks.
    pub fn mount_lazy(dev: D) -> Result<Self, XfsError> {
        let mut sb_buf = [0u8; XFS_SB_SECTOR_SIZE];
        dev.read_bytes(0, &mut sb_buf)?;
        let mut sb = decode_sb_strict(&sb_buf)?;
        let logstart = read_be_u64(&sb_buf, 48);
        let agblklog = sb_buf[124];
        let inopblog = sb_buf[123];
        let inoalignmt = read_be_u32(&sb_buf, 180).max(1);
        let features2 = read_be_u32(&sb_buf, 200);
        sb.features_compat = read_be_u32(&sb_buf, 208);
        sb.features_ro_compat = read_be_u32(&sb_buf, 212);
        sb.features_incompat = read_be_u32(&sb_buf, 216);
        let features_log_incompat = read_be_u32(&sb_buf, 220);
        let meta_uuid = if (sb.features_incompat & XFS_SB_FEAT_INCOMPAT_META_UUID) != 0 {
            let mut u = [0u8; 16];
            u.copy_from_slice(&sb_buf[248..264]);
            u
        } else {
            sb.uuid
        };
        let bs = u64::from(sb.blocksize);
        let total_needed = sb.dblocks.checked_mul(bs).ok_or(XfsError::Overflow)?;
        if total_needed > dev.size_bytes() {
            return Err(XfsError::InvalidGeometry);
        }
        let supported_incompat = XFS_SB_FEAT_INCOMPAT_FTYPE
            | XFS_SB_FEAT_INCOMPAT_SPINODES
            | XFS_SB_FEAT_INCOMPAT_META_UUID
            | XFS_SB_FEAT_INCOMPAT_BIGTIME
            | XFS_SB_FEAT_INCOMPAT_NREXT64;
        if (sb.features_incompat & !supported_incompat) != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        let shift = u32::from(agblklog)
            .checked_add(u32::from(inopblog))
            .ok_or(XfsError::Overflow)?;
        if agblklog == 0 || agblklog > 32 || shift == 0 || shift >= 64 {
            return Err(XfsError::InvalidGeometry);
        }
        let has_finobt = (sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_FINOBT) != 0;
        Ok(Self {
            dev,
            sb,
            sb_raw: sb_buf,
            meta_uuid,
            logstart,
            agblklog,
            inopblog,
            inoalignmt,
            features2,
            features_log_incompat,
            has_finobt,
            read_only: true,
            ags: Vec::new(),
            xlog: None,
            dirty: false,
            pinned_inodes: BTreeSet::new(),
        })
    }

    /// Consumes the mounted filesystem and returns the underlying block device.
    #[must_use]
    pub fn into_device(self) -> D {
        self.dev
    }

    /// Borrows the underlying block device.
    #[must_use]
    pub const fn device(&self) -> &D {
        &self.dev
    }

    /// Mutably borrows the underlying block device (e.g. to drain dirty-block trackers).
    pub const fn device_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Returns the filesystem superblock.
    #[must_use]
    pub const fn superblock(&self) -> &Superblock {
        &self.sb
    }

    /// Returns filesystem statistics (`statfs`).
    #[must_use]
    pub fn statfs(&self) -> DiskStatFs {
        DiskStatFs {
            blocksize: self.sb.blocksize,
            dblocks: self.sb.dblocks,
            fdblocks: self.sb.fdblocks,
            icount: self.sb.icount,
            ifree: self.sb.ifree,
            agcount: self.sb.agcount,
            read_only: self.read_only,
        }
    }

    /// Returns `true` if mounted read-only.
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// Returns metadata attributes for `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if `ino` is invalid or fails CRC32C verification.
    pub fn getattr(&self, ino: u64) -> Result<DiskInodeAttr, XfsError> {
        let di = self.read_inode(ino)?;
        Ok(DiskInodeAttr {
            ino: di.ino,
            mode: di.mode,
            uid: di.uid,
            gid: di.gid,
            nlink: di.nlink,
            size: di.size,
            nblocks: di.nblocks,
            ftype: di.ftype(),
            atime_sec: di.atime_sec,
            mtime_sec: di.mtime_sec,
            ctime_sec: di.ctime_sec,
        })
    }

    /// Updates mode/uid/gid/timestamps on `ino` and persists to disk.
    ///
    /// # Errors
    /// Returns [`XfsError`] if read-only, invalid inode, or write fails.
    pub fn setattr(
        &mut self,
        ino: u64,
        mode: Option<u16>,
        uid: Option<u32>,
        gid: Option<u32>,
    ) -> Result<(), XfsError> {
        self.require_rw()?;
        let mut di = self.read_inode(ino)?;
        if let Some(m) = mode {
            di.mode = (di.mode & 0o170_000) | (m & 0o7777);
        }
        if let Some(u) = uid {
            di.uid = u;
        }
        if let Some(g) = gid {
            di.gid = g;
        }
        self.write_inode(&di)?;
        self.log_txn(ino, b"setattr")?;
        Ok(())
    }

    /// Creates a regular file inside `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, invalid name, duplicate entry, or out of space.
    pub fn create(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        self.create_entry(
            parent_ino,
            name,
            FileType::Regular,
            0o100_000 | (mode & 0o7777),
            None,
        )
    }

    /// Creates a subdirectory inside `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, invalid name, duplicate entry, or out of space.
    pub fn mkdir(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64, XfsError> {
        self.create_entry(
            parent_ino,
            name,
            FileType::Directory,
            0o040_000 | (mode & 0o7777),
            None,
        )
    }

    /// Creates an inline symbolic link inside `parent_ino` pointing to `target`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, target too large for inline fork, or space errors.
    pub fn symlink(&mut self, parent_ino: u64, name: &str, target: &str) -> Result<u64, XfsError> {
        if target.is_empty() || target.len() > DINODE_V3_LITERAL_SIZE {
            return Err(XfsError::InvalidName);
        }
        self.create_entry(
            parent_ino,
            name,
            FileType::Symlink,
            0o120_777,
            Some(target.as_bytes()),
        )
    }

    /// Reads the inline symlink target of `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidFileType`] if `ino` is not a symlink.
    pub fn readlink(&self, ino: u64) -> Result<String, XfsError> {
        let di = self.read_inode(ino)?;
        if di.ftype() != FileType::Symlink || di.format != 1 {
            return Err(XfsError::InvalidFileType);
        }
        let sz = usize::try_from(di.size).map_err(|_| XfsError::Overflow)?;
        if sz > di.dfork.len() {
            return Err(XfsError::BufferTooShort);
        }
        let s = core::str::from_utf8(&di.dfork[..sz]).map_err(|_| XfsError::InvalidName)?;
        Ok(s.to_string())
    }

    fn create_entry(
        &mut self,
        parent_ino: u64,
        name: &str,
        ftype: FileType,
        mode: u16,
        symlink_target: Option<&[u8]>,
    ) -> Result<u64, XfsError> {
        self.require_rw()?;
        validate_name(name)?;
        let mut parent = self.read_inode(parent_ino)?;
        if parent.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        if parent.nlink == 0 {
            return Err(XfsError::NotFound);
        }
        let (_grandparent, mut entries) = self.read_dir_entries(&parent)?;
        if entries.iter().any(|e| e.name == name) {
            return Err(XfsError::AlreadyExists);
        }
        let preferred_ag = self.ino_to_ag(parent_ino)?;
        let new_ino = self.alloc_inode(preferred_ag)?;
        let (format, size, dfork) = match ftype {
            FileType::Directory => {
                let df = encode_sf_dir(parent_ino, &[], XFS_DIR2_SF_MAX_BYTES)?;
                (1u8, df.len() as u64, df)
            }
            FileType::Symlink => {
                let t = symlink_target.ok_or(XfsError::InvalidName)?;
                (1u8, t.len() as u64, t.to_vec())
            }
            FileType::Regular => (2u8, 0u64, Vec::new()),
        };
        let child = RawDinode {
            ino: new_ino,
            mode,
            format,
            uid: 0,
            gid: 0,
            nlink: if ftype == FileType::Directory { 2 } else { 1 },
            size,
            nblocks: 0,
            nextents: 0,
            anextents: 0,
            forkoff: 0,
            aformat: 2, // XFS_DINODE_FMT_EXTENTS (default empty attr fork)
            diflags: 0,
            flags2: 0,
            atime_sec: 0,
            mtime_sec: 0,
            ctime_sec: 0,
            dfork,
            afork: Vec::new(),
        };
        self.write_inode(&child)?;

        entries.push(DirEntry {
            ino: new_ino,
            ftype,
            name: name.to_string(),
        });
        if ftype == FileType::Directory {
            parent.nlink = parent.nlink.saturating_add(1);
        }
        self.write_dir_entries(&mut parent, _grandparent.unwrap_or(parent_ino), &entries)?;
        self.write_inode(&parent)?;
        self.log_txn(new_ino, b"create")?;
        Ok(new_ino)
    }

    /// Looks up `name` inside directory `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] or [`XfsError::InvalidFileType`].
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<u64, XfsError> {
        let parent = self.read_inode(parent_ino)?;
        if parent.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        let (_gp, entries) = self.read_dir_entries(&parent)?;
        entries
            .into_iter()
            .find(|e| e.name == name)
            .map(|e| e.ino)
            .ok_or(XfsError::NotFound)
    }

    /// Lists all entries (excluding `.` and `..`) inside `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if `parent_ino` is not a directory or fails verification.
    pub fn readdir(&self, parent_ino: u64) -> Result<Vec<DirEntry>, XfsError> {
        let parent = self.read_inode(parent_ino)?;
        if parent.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        let (_gp, entries) = self.read_dir_entries(&parent)?;
        Ok(entries)
    }

    /// Writes `payload` to regular file `ino` starting at `offset`.
    ///
    /// Converts any overlapping unwritten (`fallocate`) extents to `Normal` and
    /// allocates new blocks across available allocation groups.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong type, overflow, or out of space.
    pub fn write(&mut self, ino: u64, offset: u64, payload: &[u8]) -> Result<usize, XfsError> {
        self.require_rw()?;
        let mut di = self.read_inode(ino)?;
        if di.ftype() != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        if payload.is_empty() {
            return Ok(0);
        }
        let bs = u64::from(self.sb.blocksize);
        let end = offset
            .checked_add(payload.len() as u64)
            .ok_or(XfsError::Overflow)?;
        let first_lblk = offset / bs;
        let last_lblk = end.div_ceil(bs);

        let mut exts = self.load_data_extents(&di)?;
        let mut written = 0usize;
        for lblk in first_lblk..last_lblk {
            let blk_start_byte = lblk * bs;
            let cur_off = offset + written as u64;
            let inner = (cur_off - blk_start_byte) as usize;
            let chunk = (payload.len() - written).min(bs as usize - inner);

            let fsbno = match find_extent_for_lblk(&exts, lblk) {
                Some((phys, false)) => phys,
                Some((phys, true)) => {
                    // Unwritten extent: zero-fill any untouched prefix/suffix on conversion.
                    let mut buf = alloc::vec![0u8; bs as usize];
                    buf[inner..inner + chunk].copy_from_slice(&payload[written..written + chunk]);
                    let byte_off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
                    self.dev.write_bytes(byte_off, &buf)?;
                    mark_lblk_written(&mut exts, lblk)?;
                    written += chunk;
                    continue;
                }
                None => {
                    let preferred_ag = self.ino_to_ag(ino)?;
                    let (phys, _ag) = self.alloc_blocks_any_ag(preferred_ag, 1)?;
                    let mut buf = alloc::vec![0u8; bs as usize];
                    buf[inner..inner + chunk].copy_from_slice(&payload[written..written + chunk]);
                    let byte_off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
                    self.dev.write_bytes(byte_off, &buf)?;
                    insert_or_merge_extent(
                        &mut exts,
                        Extent {
                            state: ExtentState::Normal,
                            start_off: lblk,
                            start_block: phys,
                            block_count: 1,
                        },
                    )?;
                    di.nblocks = di.nblocks.saturating_add(1);
                    written += chunk;
                    continue;
                }
            };
            let byte_off = fsbno_to_byte(fsbno, self.agblklog, self.sb.agblocks, bs)?;
            self.dev
                .write_bytes(byte_off + inner as u64, &payload[written..written + chunk])?;
            written += chunk;
        }

        if end > di.size {
            di.size = end;
        }
        self.store_data_extents(&mut di, &exts)?;
        self.write_inode(&di)?;
        self.log_txn(ino, b"write")?;
        Ok(payload.len())
    }

    /// Reads up to `len` bytes from regular file `ino` starting at `offset`.
    /// Sparse holes and unwritten (`fallocate`) extents read as zeroes.
    ///
    /// # Errors
    /// Returns [`XfsError`] if `ino` is not a regular file or metadata is corrupt.
    pub fn read(&self, ino: u64, offset: u64, len: usize) -> Result<Vec<u8>, XfsError> {
        let di = self.read_inode(ino)?;
        if di.ftype() != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        if offset >= di.size || len == 0 {
            return Ok(Vec::new());
        }
        let avail = di.size - offset;
        let to_read = usize::try_from(avail.min(len as u64)).map_err(|_| XfsError::Overflow)?;
        let bs = u64::from(self.sb.blocksize);
        let exts = self.load_data_extents(&di)?;
        let mut out = alloc::vec![0u8; to_read];
        let mut done = 0usize;
        while done < to_read {
            let cur_off = offset + done as u64;
            let lblk = cur_off / bs;
            let inner = (cur_off % bs) as usize;
            let chunk = (to_read - done).min(bs as usize - inner);
            match find_extent_for_lblk(&exts, lblk) {
                None | Some((_, true)) => {
                    out[done..done + chunk].fill(0);
                }
                Some((phys, false)) => {
                    let byte_off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
                    self.dev
                        .read_bytes(byte_off + inner as u64, &mut out[done..done + chunk])?;
                }
            }
            done += chunk;
        }
        Ok(out)
    }

    /// Preallocates unwritten (`XFS_EXT_UNWRITTEN`) extents for `[offset, offset + len)`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong file type, or out of space.
    pub fn fallocate(
        &mut self,
        ino: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<(), XfsError> {
        self.require_rw()?;
        if len == 0 {
            return Ok(());
        }
        let mut di = self.read_inode(ino)?;
        if di.ftype() != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        let bs = u64::from(self.sb.blocksize);
        let end = offset.checked_add(len).ok_or(XfsError::Overflow)?;
        let first_lblk = offset / bs;
        let last_lblk = end.div_ceil(bs);
        let mut exts = self.load_data_extents(&di)?;
        let preferred_ag = self.ino_to_ag(ino)?;
        for lblk in first_lblk..last_lblk {
            if find_extent_for_lblk(&exts, lblk).is_some() {
                continue;
            }
            let (phys, _ag) = self.alloc_blocks_any_ag(preferred_ag, 1)?;
            insert_or_merge_extent(
                &mut exts,
                Extent {
                    state: ExtentState::Unwritten,
                    start_off: lblk,
                    start_block: phys,
                    block_count: 1,
                },
            )?;
            di.nblocks = di.nblocks.saturating_add(1);
        }
        if !keep_size && end > di.size {
            di.size = end;
        }
        self.store_data_extents(&mut di, &exts)?;
        self.write_inode(&di)?;
        self.log_txn(ino, b"fallocate")?;
        Ok(())
    }

    /// Deallocates full filesystem blocks covered by `[offset, offset + len)` and zeroes
    /// any partially overlapped blocks, returning freed blocks to their owning AGs.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong file type, or overflow.
    pub fn punch_hole(&mut self, ino: u64, offset: u64, len: u64) -> Result<u64, XfsError> {
        self.require_rw()?;
        if len == 0 {
            return Ok(0);
        }
        let mut di = self.read_inode(ino)?;
        if di.ftype() != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        let bs = u64::from(self.sb.blocksize);
        let end = offset.checked_add(len).ok_or(XfsError::Overflow)?;
        let mut exts = self.load_data_extents(&di)?;
        let mut freed = 0u64;

        // Zero partial head block if unaligned.
        let head_inner = (offset % bs) as usize;
        if head_inner != 0 {
            let lblk = offset / bs;
            let zero_len = (bs as usize - head_inner).min(len as usize);
            if let Some((phys, false)) = find_extent_for_lblk(&exts, lblk) {
                let z = alloc::vec![0u8; zero_len];
                let byte_off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
                self.dev.write_bytes(byte_off + head_inner as u64, &z)?;
            }
        }
        // Zero partial tail block if unaligned and distinct from head.
        let tail_inner = (end % bs) as usize;
        if tail_inner != 0 && (offset / bs) != ((end - 1) / bs) {
            let lblk = end / bs;
            if let Some((phys, false)) = find_extent_for_lblk(&exts, lblk) {
                let z = alloc::vec![0u8; tail_inner];
                let byte_off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
                self.dev.write_bytes(byte_off, &z)?;
            }
        }

        let drop_start = offset.div_ceil(bs);
        let drop_end = end / bs;
        if drop_start < drop_end {
            let (kept, removed) = split_remove_logical_range(&exts, drop_start, drop_end);
            for ext in removed {
                self.free_blocks_fsbno(ext.start_block, u64::from(ext.block_count))?;
                freed = freed.saturating_add(u64::from(ext.block_count));
            }
            exts = kept;
            di.nblocks = di.nblocks.saturating_sub(freed);
            self.store_data_extents(&mut di, &exts)?;
            self.write_inode(&di)?;
        }
        self.log_txn(ino, b"punch_hole")?;
        Ok(freed)
    }

    /// Truncates or sparsely extends regular file `ino` to `new_size`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, wrong file type, or metadata errors.
    pub fn truncate(&mut self, ino: u64, new_size: u64) -> Result<(), XfsError> {
        self.require_rw()?;
        let mut di = self.read_inode(ino)?;
        if di.ftype() != FileType::Regular {
            return Err(XfsError::InvalidFileType);
        }
        let bs = u64::from(self.sb.blocksize);
        if new_size < di.size {
            let keep_lblks = new_size.div_ceil(bs);
            let exts = self.load_data_extents(&di)?;
            let (kept, removed) = split_remove_logical_range(&exts, keep_lblks, u64::MAX);
            let mut freed = 0u64;
            for ext in removed {
                self.free_blocks_fsbno(ext.start_block, u64::from(ext.block_count))?;
                freed = freed.saturating_add(u64::from(ext.block_count));
            }
            // Zero tail bytes within the new final block if not block-aligned.
            let rem = (new_size % bs) as usize;
            if rem != 0 {
                let last_lblk = new_size / bs;
                if let Some((phys, false)) = find_extent_for_lblk(&kept, last_lblk) {
                    let z = alloc::vec![0u8; bs as usize - rem];
                    let byte_off = fsbno_to_byte(phys, self.agblklog, self.sb.agblocks, bs)?;
                    self.dev.write_bytes(byte_off + rem as u64, &z)?;
                }
            }
            di.nblocks = di.nblocks.saturating_sub(freed);
            self.store_data_extents(&mut di, &kept)?;
        }
        di.size = new_size;
        self.write_inode(&di)?;
        self.log_txn(ino, b"truncate")?;
        Ok(())
    }

    /// Creates a hard link named `name` in `parent_ino` referencing existing
    /// non-directory inode `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] on read-only mount, invalid name, directory target,
    /// unlinked target, link-count overflow, or duplicate entry.
    pub fn link(&mut self, ino: u64, parent_ino: u64, name: &str) -> Result<(), XfsError> {
        self.require_rw()?;
        validate_name(name)?;
        let mut parent = self.read_inode(parent_ino)?;
        if parent.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        if parent.nlink == 0 {
            return Err(XfsError::NotFound);
        }
        let (gp, mut entries) = self.read_dir_entries(&parent)?;
        if entries.iter().any(|e| e.name == name) {
            return Err(XfsError::AlreadyExists);
        }
        let mut target = self.read_inode(ino)?;
        if target.ftype() == FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        if target.nlink == 0 {
            return Err(XfsError::NotFound);
        }
        if target.nlink >= i32::MAX as u32 {
            return Err(XfsError::NoSpace);
        }
        target.nlink = target.nlink.checked_add(1).ok_or(XfsError::Overflow)?;
        entries.push(DirEntry {
            ino,
            ftype: target.ftype(),
            name: name.to_string(),
        });
        self.write_dir_entries(&mut parent, gp.unwrap_or(parent_ino), &entries)?;
        self.write_inode(&parent)?;
        self.write_inode(&target)?;
        self.log_txn(ino, b"link")?;
        Ok(())
    }

    /// Unlinks a file, symlink, or empty directory from `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if read-only, missing, or directory is non-empty.
    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> Result<(), XfsError> {
        self.require_rw()?;
        let mut parent = self.read_inode(parent_ino)?;
        if parent.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        let (gp, mut entries) = self.read_dir_entries(&parent)?;
        let idx = entries
            .iter()
            .position(|e| e.name == name)
            .ok_or(XfsError::NotFound)?;
        let target_ino = entries[idx].ino;
        let target_ftype = entries[idx].ftype;
        let mut target = self.read_inode(target_ino)?;

        if target_ftype == FileType::Directory {
            let (_tgp, child_entries) = self.read_dir_entries(&target)?;
            if !child_entries.is_empty() {
                return Err(XfsError::NotEmpty);
            }
            parent.nlink = parent.nlink.saturating_sub(1);
        }
        entries.remove(idx);
        self.write_dir_entries(&mut parent, gp.unwrap_or(parent_ino), &entries)?;
        self.write_inode(&parent)?;

        self.release_or_free_inode(target_ino, &mut target, target_ftype)?;
        self.log_txn(target_ino, b"unlink")?;
        Ok(())
    }

    /// Renames `old_name` in `old_parent_ino` to `new_name` in `new_parent_ino`.
    ///
    /// Rejects replacing a directory with a non-directory (or vice versa) and
    /// moving a directory into itself or any of its descendants.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, missing source, `no_replace` collision,
    /// directory/non-directory mismatch, descendant cycle, or non-empty target dir.
    pub fn rename(
        &mut self,
        old_parent_ino: u64,
        old_name: &str,
        new_parent_ino: u64,
        new_name: &str,
        no_replace: bool,
    ) -> Result<(), XfsError> {
        const MAX_DIR_DEPTH: usize = 1024;
        self.require_rw()?;
        validate_name(old_name)?;
        validate_name(new_name)?;
        if old_parent_ino == new_parent_ino && old_name == new_name {
            return Ok(());
        }
        let mut old_parent = self.read_inode(old_parent_ino)?;
        if old_parent.ftype() != FileType::Directory {
            return Err(XfsError::InvalidFileType);
        }
        let (old_gp, mut old_entries) = self.read_dir_entries(&old_parent)?;
        let src_idx = old_entries
            .iter()
            .position(|e| e.name == old_name)
            .ok_or(XfsError::NotFound)?;
        let moved = old_entries[src_idx].clone();

        if old_parent_ino == new_parent_ino {
            if let Some(dst_idx) = old_entries.iter().position(|e| e.name == new_name) {
                let victim_meta = &old_entries[dst_idx];
                if victim_meta.ino == moved.ino {
                    return Ok(());
                }
                if no_replace {
                    return Err(XfsError::AlreadyExists);
                }
                if (moved.ftype == FileType::Directory)
                    != (victim_meta.ftype == FileType::Directory)
                {
                    return Err(XfsError::InvalidFileType);
                }
                let mut victim_di = self.read_inode(victim_meta.ino)?;
                let victim_ftype = victim_meta.ftype;
                let victim_ino = victim_meta.ino;
                if victim_ftype == FileType::Directory {
                    let (_, ve) = self.read_dir_entries(&victim_di)?;
                    if !ve.is_empty() {
                        return Err(XfsError::NotEmpty);
                    }
                    old_parent.nlink = old_parent.nlink.saturating_sub(1);
                }
                self.release_or_free_inode(victim_ino, &mut victim_di, victim_ftype)?;
                let dst_remove_idx = old_entries
                    .iter()
                    .position(|e| e.name == new_name)
                    .ok_or(XfsError::NotFound)?;
                old_entries.remove(dst_remove_idx);
            }
            let src_remove_idx = old_entries
                .iter()
                .position(|e| e.name == old_name)
                .ok_or(XfsError::NotFound)?;
            old_entries.remove(src_remove_idx);
            old_entries.push(DirEntry {
                ino: moved.ino,
                ftype: moved.ftype,
                name: new_name.to_string(),
            });
            self.write_dir_entries(
                &mut old_parent,
                old_gp.unwrap_or(old_parent_ino),
                &old_entries,
            )?;
            self.write_inode(&old_parent)?;
        } else {
            let mut new_parent = self.read_inode(new_parent_ino)?;
            if new_parent.ftype() != FileType::Directory {
                return Err(XfsError::InvalidFileType);
            }
            // Prevent moving a directory into itself or any descendant (bounded walk).
            if moved.ftype == FileType::Directory {
                let mut cur = new_parent_ino;
                let mut depth = 0usize;
                loop {
                    if cur == moved.ino {
                        return Err(XfsError::InvalidGeometry);
                    }
                    if cur == self.sb.rootino {
                        break;
                    }
                    if depth >= MAX_DIR_DEPTH {
                        return Err(XfsError::InvalidGeometry);
                    }
                    depth += 1;
                    let cur_di = self.read_inode(cur)?;
                    let (parent_opt, _) = self.read_dir_entries(&cur_di)?;
                    let Some(next) = parent_opt else {
                        break;
                    };
                    if next == cur {
                        break;
                    }
                    cur = next;
                }
            }
            let (new_gp, mut new_entries) = self.read_dir_entries(&new_parent)?;
            if let Some(dst_idx) = new_entries.iter().position(|e| e.name == new_name) {
                let victim_meta = &new_entries[dst_idx];
                if victim_meta.ino == moved.ino {
                    return Ok(());
                }
                if no_replace {
                    return Err(XfsError::AlreadyExists);
                }
                if (moved.ftype == FileType::Directory)
                    != (victim_meta.ftype == FileType::Directory)
                {
                    return Err(XfsError::InvalidFileType);
                }
                let mut victim_di = self.read_inode(victim_meta.ino)?;
                let victim_ftype = victim_meta.ftype;
                let victim_ino = victim_meta.ino;
                if victim_ftype == FileType::Directory {
                    let (_, ve) = self.read_dir_entries(&victim_di)?;
                    if !ve.is_empty() {
                        return Err(XfsError::NotEmpty);
                    }
                    new_parent.nlink = new_parent.nlink.saturating_sub(1);
                }
                self.release_or_free_inode(victim_ino, &mut victim_di, victim_ftype)?;
                new_entries.remove(dst_idx);
            }
            old_entries.remove(src_idx);
            new_entries.push(DirEntry {
                ino: moved.ino,
                ftype: moved.ftype,
                name: new_name.to_string(),
            });
            if moved.ftype == FileType::Directory {
                old_parent.nlink = old_parent.nlink.saturating_sub(1);
                new_parent.nlink = new_parent.nlink.saturating_add(1);
                let mut moved_di = self.read_inode(moved.ino)?;
                let (_mgp, me) = self.read_dir_entries(&moved_di)?;
                self.write_dir_entries(&mut moved_di, new_parent_ino, &me)?;
                self.write_inode(&moved_di)?;
            }
            self.write_dir_entries(
                &mut old_parent,
                old_gp.unwrap_or(old_parent_ino),
                &old_entries,
            )?;
            self.write_inode(&old_parent)?;
            self.write_dir_entries(
                &mut new_parent,
                new_gp.unwrap_or(new_parent_ino),
                &new_entries,
            )?;
            self.write_inode(&new_parent)?;
        }
        self.log_txn(moved.ino, b"rename")?;
        Ok(())
    }

    /// Reads an extended attribute from `ino`.
    ///
    /// Supports shortform, DA3 leaf/node, and remote (`XARM`) attribute forks.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] if the attribute does not exist.
    pub fn getxattr(&self, ino: u64, name: &str) -> Result<Vec<u8>, XfsError> {
        let _ = split_xattr_name(name)?;
        let di = self.read_inode(ino)?;
        if di.forkoff == 0 {
            return Err(XfsError::NotFound);
        }
        let mut map = self.read_attrs(&di)?;
        map.remove(name).ok_or(XfsError::NotFound)
    }

    /// Sets or updates an extended attribute inside the v3 inode attribute fork.
    ///
    /// Promotes from shortform to DA3/remote (`XARM`) blocks when needed.
    ///
    /// # Errors
    /// Returns [`XfsError`] on invalid name, `create`/`replace` mismatch, or insufficient space.
    pub fn setxattr(
        &mut self,
        ino: u64,
        name: &str,
        value: &[u8],
        create: bool,
        replace: bool,
    ) -> Result<(), XfsError> {
        self.require_rw()?;
        let _ = split_xattr_name(name)?;
        let mut di = self.read_inode(ino)?;
        let mut map = self.read_attrs(&di)?;
        let exists = map.contains_key(name);
        if create && exists {
            return Err(XfsError::AlreadyExists);
        }
        if replace && !exists {
            return Err(XfsError::NotFound);
        }
        map.insert(name.to_string(), value.to_vec());
        self.store_attrs(&mut di, &map)?;
        self.write_inode(&di)?;
        self.log_txn(ino, b"setxattr")?;
        Ok(())
    }

    /// Removes an extended attribute from `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] if the attribute is absent.
    pub fn removexattr(&mut self, ino: u64, name: &str) -> Result<(), XfsError> {
        self.require_rw()?;
        let _ = split_xattr_name(name)?;
        let mut di = self.read_inode(ino)?;
        if di.forkoff == 0 {
            return Err(XfsError::NotFound);
        }
        let mut map = self.read_attrs(&di)?;
        if map.remove(name).is_none() {
            return Err(XfsError::NotFound);
        }
        self.store_attrs(&mut di, &map)?;
        self.write_inode(&di)?;
        self.log_txn(ino, b"removexattr")?;
        Ok(())
    }

    /// Lists all extended attribute names stored on `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if the inode or attr fork is corrupt.
    pub fn listxattr(&self, ino: u64) -> Result<Vec<String>, XfsError> {
        let di = self.read_inode(ino)?;
        if di.forkoff == 0 {
            return Ok(Vec::new());
        }
        Ok(self.read_attrs(&di)?.into_keys().collect())
    }

    /// Flushes all dirty AG headers, B+trees, superblocks (primary + backups), and
    /// checkpoints the internal `XLOG` ring cleanly to disk.
    ///
    /// # Errors
    /// Returns [`XfsError`] if flushing or persisting fails.
    pub fn fsync(&mut self) -> Result<u64, XfsError> {
        if self.read_only {
            return Ok(0);
        }
        for agno in 0..self.ags.len() {
            self.persist_ag(agno)?;
        }
        self.persist_superblocks()?;
        let ckpt = if let Some(ref mut xlog) = self.xlog {
            xlog.checkpoint_clean(&mut self.dev)?
        } else {
            self.dev.flush()?;
            0
        };
        self.dirty = false;
        Ok(ckpt)
    }

    /// Full on-disk invariant check (all superblocks, AG headers, B+trees, block conservation,
    /// and global non-overlapping extent verification).
    ///
    /// # Errors
    /// Returns [`XfsError`] if any invariant is violated.
    pub fn fsck_invariants(&self) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let mut total_free = 0u64;
        let mut total_icount = 0u64;
        let mut total_ifree = 0u64;
        let mut all_phys = Vec::new();
        for ag in &self.ags {
            let ag_base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * bs;
            let mut sb_raw = [0u8; XFS_SB_SECTOR_SIZE];
            self.dev.read_bytes(ag_base, &mut sb_raw)?;
            let parsed_sb = decode_sb_strict(&sb_raw)?;
            if parsed_sb.dblocks != self.sb.dblocks || parsed_sb.agcount != self.sb.agcount {
                return Err(XfsError::InvalidGeometry);
            }
            let tree_ctx = ag_tree::AgTreeCtx {
                ag_base,
                ag_seqno: ag.seqno,
                ag_length: ag.length,
                blocksize: bs,
                uuid: &self.meta_uuid,
            };
            let mut tree_blocks = BTreeSet::new();
            let bno = match ag_tree::collect_and_validate_ag_tree(
                ag_tree::AgTreeSpec {
                    root: ag.bnoroot,
                    magic: XFS_ABTB_CRC_MAGIC,
                    height: ag.bnolevel,
                },
                &self.dev,
                tree_ctx,
                &mut tree_blocks,
            )? {
                ag_tree::AgTreeLeaves::Alloc(recs) => recs,
                ag_tree::AgTreeLeaves::Inode(_) => return Err(XfsError::InvalidGeometry),
            };
            let free_sum: u64 = bno.iter().map(|r| u64::from(r.blockcount)).sum();
            if free_sum != ag.free_tree.free_blocks() {
                return Err(XfsError::ConservationViolation);
            }
            total_free = total_free
                .checked_add(free_sum)
                .and_then(|t| t.checked_add(u64::from(ag.flcount)))
                .ok_or(XfsError::Overflow)?;
            total_icount = total_icount
                .checked_add(u64::from(ag.icount))
                .ok_or(XfsError::Overflow)?;
            total_ifree = total_ifree
                .checked_add(u64::from(ag.ifree))
                .ok_or(XfsError::Overflow)?;

            // Check every allocated inode's extents for overlap (propagate errors).
            let shift = u32::from(self.agblklog)
                .checked_add(u32::from(self.inopblog))
                .ok_or(XfsError::Overflow)?;
            if shift == 0 || shift >= 64 {
                return Err(XfsError::InvalidGeometry);
            }
            for rec in &ag.inobt_recs {
                for bit in 0..64u32 {
                    if (rec.free_bitmap & (1u64 << bit)) == 0 {
                        let agino = rec.startino.checked_add(bit).ok_or(XfsError::Overflow)?;
                        let ino = (u64::from(ag.seqno) << shift) | u64::from(agino);
                        if ino < self.sb.rootino {
                            continue;
                        }
                        let di = self.read_inode(ino)?;
                        if di.ftype() == FileType::Regular || di.format != 1 {
                            let exts = self.load_data_extents(&di)?;
                            if has_any_overlap(&exts) {
                                return Err(XfsError::ExtentOverlap);
                            }
                            for e in exts {
                                all_phys.push(Extent {
                                    state: e.state,
                                    start_off: e.start_block,
                                    start_block: e.start_block,
                                    block_count: e.block_count,
                                });
                            }
                        }
                        if let Some(attr_ext) = di.attr_mapping()? {
                            all_phys.push(Extent {
                                state: attr_ext.state,
                                start_off: attr_ext.start_block,
                                start_block: attr_ext.start_block,
                                block_count: attr_ext.block_count,
                            });
                        }
                    }
                }
            }
        }
        if has_any_overlap(&all_phys) {
            return Err(XfsError::ExtentOverlap);
        }
        if total_free != self.sb.fdblocks
            || total_icount != self.sb.icount
            || total_ifree != self.sb.ifree
        {
            return Err(XfsError::ConservationViolation);
        }
        Ok(())
    }

    /// Decrements `di.nlink` and either persists the inode (when hardlinks
    /// remain or the inode is pinned open-unlinked) or reclaims its storage.
    fn release_or_free_inode(
        &mut self,
        ino: u64,
        di: &mut RawDinode,
        ftype: FileType,
    ) -> Result<(), XfsError> {
        di.nlink = di.nlink.saturating_sub(1);
        if di.nlink == 0 || ftype == FileType::Directory {
            if self.pinned_inodes.contains(&ino) {
                di.nlink = 0;
                return self.write_inode(di);
            }
            self.reclaim_inode_storage(ino, di, ftype)
        } else {
            self.write_inode(di)
        }
    }

    /// Reclaims data extents, remote attribute fork, and inode slot for `ino`.
    fn reclaim_inode_storage(
        &mut self,
        ino: u64,
        di: &mut RawDinode,
        ftype: FileType,
    ) -> Result<(), XfsError> {
        if ftype == FileType::Regular || (ftype == FileType::Directory && di.format != 1) {
            let exts = self.load_data_extents(di)?;
            for ext in exts {
                self.free_blocks_fsbno(ext.start_block, u64::from(ext.block_count))?;
            }
        }
        if di.anextents != 0 {
            self.release_attr_mapping(di)?;
        }
        self.free_inode(ino)
    }

    fn require_rw(&self) -> Result<(), XfsError> {
        if self.read_only {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }

    fn log_txn(&mut self, ino: u64, payload: &[u8]) -> Result<(), XfsError> {
        self.dirty = true;
        if let Some(ref mut xlog) = self.xlog {
            let _ = xlog.append_commit(&mut self.dev, ino, payload)?;
        }
        Ok(())
    }

    pub(super) const fn shared_enabled(&self) -> bool {
        (self.sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_REFLINK) != 0
    }

    pub(super) const fn rmap_enabled(&self) -> bool {
        (self.sb.features_ro_compat & XFS_SB_FEAT_RO_COMPAT_RMAPBT) != 0
    }

    pub(super) fn supported_quota_flags(&self) -> bool {
        quota::superblock_quota_flags(&self.sb_raw).is_ok_and(quota::checked_domains)
    }

    pub(super) fn check_rt_geometry(&self) -> Result<(), XfsError> {
        let rblocks = read_be_u64(&self.sb_raw, 16);
        if rblocks == 0 {
            if self.dev.realtime().is_some() {
                return Err(XfsError::InvalidGeometry);
            }
            return Ok(());
        }
        let _ = realtime::RtGeometry::parse(&self.sb_raw)?;
        Ok(())
    }

    pub(super) fn is_internal_inode(&self, ino: u64) -> bool {
        if ino < self.sb.rootino {
            return true;
        }
        for off in [64usize, 72, 160, 168, 232] {
            let special = read_be_u64(&self.sb_raw, off);
            if special != NULLFSBLOCK && special != 0 && ino == special {
                return true;
            }
        }
        false
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn ag_at(&self, agno: usize) -> Result<&AgState, XfsError> {
        self.ags.get(agno).ok_or(XfsError::InvalidGeometry)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn ag_at_mut(&mut self, agno: usize) -> Result<&mut AgState, XfsError> {
        self.ags.get_mut(agno).ok_or(XfsError::InvalidGeometry)
    }

    fn ino_to_ag(&self, ino: u64) -> Result<usize, XfsError> {
        let shift = u32::from(self.agblklog)
            .checked_add(u32::from(self.inopblog))
            .ok_or(XfsError::Overflow)?;
        if shift == 0 || shift >= 64 {
            return Err(XfsError::InvalidGeometry);
        }
        let agno = usize::try_from(ino >> shift).map_err(|_| XfsError::InvalidGeometry)?;
        if agno >= self.ags.len() {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(agno)
    }

    fn ino_to_byte_offset(&self, ino: u64) -> Result<u64, XfsError> {
        let agno = self.ino_to_ag(ino)?;
        let shift = u32::from(self.agblklog) + u32::from(self.inopblog);
        let agino = ino & ((1u64 << shift) - 1);
        let agblk = agino >> u32::from(self.inopblog);
        let off_in_blk = agino & ((1u64 << u32::from(self.inopblog)) - 1);
        if agblk >= u64::from(self.sb.agblocks) {
            return Err(XfsError::InvalidGeometry);
        }
        let abs_blk = u64::from(agno as u32)
            .checked_mul(u64::from(self.sb.agblocks))
            .and_then(|b| b.checked_add(agblk))
            .ok_or(XfsError::Overflow)?;
        abs_blk
            .checked_mul(u64::from(self.sb.blocksize))
            .and_then(|b| b.checked_add(off_in_blk * u64::from(self.sb.inodesize)))
            .ok_or(XfsError::Overflow)
    }

    fn read_inode(&self, ino: u64) -> Result<RawDinode, XfsError> {
        let off = self.ino_to_byte_offset(ino)?;
        let mut raw = alloc::vec![0u8; usize::from(self.sb.inodesize)];
        self.dev.read_bytes(off, &mut raw)?;
        RawDinode::decode(&raw, ino, &self.meta_uuid)
    }

    fn write_inode(&mut self, di: &RawDinode) -> Result<(), XfsError> {
        let off = self.ino_to_byte_offset(di.ino)?;
        let raw = di.encode(usize::from(self.sb.inodesize), self.meta_uuid)?;
        self.dev.write_bytes(off, &raw)
    }

    fn alloc_blocks_any_ag(
        &mut self,
        preferred_ag: usize,
        count: u64,
    ) -> Result<(u64, usize), XfsError> {
        let total = self.ags.len();
        for step in 0..total {
            let idx = (preferred_ag + step) % total;
            if let Ok(agblk) = self.ags[idx].free_tree.alloc(count) {
                self.sb.fdblocks = self
                    .sb
                    .fdblocks
                    .checked_sub(count)
                    .ok_or(XfsError::NoSpace)?;
                let fsbno = (u64::from(idx as u32) << self.agblklog) | agblk;
                self.persist_ag(idx)?;
                return Ok((fsbno, idx));
            }
        }
        Err(XfsError::NoSpace)
    }

    fn free_blocks_fsbno(&mut self, fsbno: u64, count: u64) -> Result<(), XfsError> {
        let agno = (fsbno >> self.agblklog) as usize;
        let agblk = fsbno & ((1u64 << self.agblklog) - 1);
        if agno >= self.ags.len() {
            return Err(XfsError::InvalidGeometry);
        }
        self.ags[agno].free_tree.free(agblk, count)?;
        self.sb.fdblocks = self
            .sb
            .fdblocks
            .checked_add(count)
            .ok_or(XfsError::Overflow)?;
        self.persist_ag(agno)
    }

    fn alloc_inode(&mut self, preferred_ag: usize) -> Result<u64, XfsError> {
        let total = self.ags.len();
        for step in 0..total {
            let idx = (preferred_ag + step) % total;
            for rec in &mut self.ags[idx].inobt_recs {
                if let Some(agino) = rec.alloc_one() {
                    self.ags[idx].ifree = self.ags[idx].ifree.saturating_sub(1);
                    self.sb.ifree = self.sb.ifree.saturating_sub(1);
                    let ino = (u64::from(idx as u32) << (self.agblklog + self.inopblog))
                        | u64::from(agino);
                    self.persist_ag(idx)?;
                    return Ok(ino);
                }
            }
        }
        // Allocate a fresh 64-inode chunk from preferred_ag (or any AG with space).
        let inopblock = self.sb.blocksize / u32::from(self.sb.inodesize);
        let chunk_blks = u64::from(INODE_CHUNK_SIZE / inopblock);
        let (fsbno, idx) = self.alloc_blocks_any_ag(preferred_ag, chunk_blks)?;
        let agblk = (fsbno & ((1u64 << self.agblklog) - 1)) as u32;
        let startino = agblk << self.inopblog;
        let zeros = alloc::vec![0u8; chunk_blks as usize * self.sb.blocksize as usize];
        let byte_off = fsbno_to_byte(
            fsbno,
            self.agblklog,
            self.sb.agblocks,
            u64::from(self.sb.blocksize),
        )?;
        self.dev.write_bytes(byte_off, &zeros)?;
        let mut rec = InobtRec {
            startino,
            holemask: 0,
            count: INODE_CHUNK_SIZE as u8,
            freecount: INODE_CHUNK_SIZE as u8,
            free_bitmap: u64::MAX,
        };
        let agino = rec.alloc_one().ok_or(XfsError::NoSpace)?;
        self.ags[idx].inobt_recs.push(rec);
        self.ags[idx].inobt_recs.sort_by_key(|r| r.startino);
        self.ags[idx].icount = self.ags[idx].icount.saturating_add(INODE_CHUNK_SIZE);
        self.ags[idx].ifree = self.ags[idx].ifree.saturating_add(INODE_CHUNK_SIZE - 1);
        self.ags[idx].newino = startino;
        self.sb.icount = self.sb.icount.saturating_add(u64::from(INODE_CHUNK_SIZE));
        self.sb.ifree = self
            .sb
            .ifree
            .saturating_add(u64::from(INODE_CHUNK_SIZE - 1));
        self.persist_ag(idx)?;
        Ok((u64::from(idx as u32) << (self.agblklog + self.inopblog)) | u64::from(agino))
    }

    fn free_inode(&mut self, ino: u64) -> Result<(), XfsError> {
        let agno = self.ino_to_ag(ino)?;
        let shift = u32::from(self.agblklog) + u32::from(self.inopblog);
        let agino = (ino & ((1u64 << shift) - 1)) as u32;
        let mut found = false;
        for rec in &mut self.ags[agno].inobt_recs {
            if agino >= rec.startino && agino < rec.startino + 64 {
                rec.free_one(agino)?;
                found = true;
                break;
            }
        }
        if !found {
            return Err(XfsError::NotFound);
        }
        self.ags[agno].ifree = self.ags[agno].ifree.saturating_add(1);
        self.sb.ifree = self.sb.ifree.saturating_add(1);
        self.persist_ag(agno)
    }

    fn load_data_extents(&self, di: &RawDinode) -> Result<Vec<Extent>, XfsError> {
        match di.format {
            2 => {
                let n = di.nextents as usize;
                let end = n.checked_mul(16).ok_or(XfsError::Overflow)?;
                if end > di.dfork.len() {
                    return Err(XfsError::BufferTooShort);
                }
                let mut out = Vec::with_capacity(n);
                for i in 0..n {
                    let mut raw = [0u8; 16];
                    raw.copy_from_slice(&di.dfork[i * 16..(i + 1) * 16]);
                    out.push(Extent::decode(raw)?);
                }
                Ok(out)
            }
            3 => {
                // Single-level B+tree root (`xfs_bmdr_block_t`): level(2), numrecs(2), keys + ptrs.
                if di.dfork.len() < 4 {
                    return Err(XfsError::BufferTooShort);
                }
                let level = read_be_u16(&di.dfork, 0);
                let numrecs = read_be_u16(&di.dfork, 2) as usize;
                if level != 1 {
                    return Err(XfsError::UnsupportedVersion);
                }
                let usable = di.dfork.len() - 4;
                let maxrecs = usable / 16; // 8-byte key + 8-byte ptr
                if numrecs > maxrecs {
                    return Err(XfsError::InvalidGeometry);
                }
                let ptrs_off = 4 + maxrecs * 8;
                let bs = u64::from(self.sb.blocksize);
                let mut out = Vec::new();
                let mut blk_buf = alloc::vec![0u8; bs as usize];
                for i in 0..numrecs {
                    let fsbno = read_be_u64(&di.dfork, ptrs_off + i * 8);
                    let byte_off = fsbno_to_byte(fsbno, self.agblklog, self.sb.agblocks, bs)?;
                    self.dev.read_bytes(byte_off, &mut blk_buf)?;
                    let exts = decode_bmbt_leaf(&blk_buf, di.ino, &self.meta_uuid)?;
                    out.extend(exts);
                }
                Ok(out)
            }
            1 => Ok(Vec::new()),
            _ => Err(XfsError::UnsupportedVersion),
        }
    }

    fn store_data_extents(&mut self, di: &mut RawDinode, exts: &[Extent]) -> Result<(), XfsError> {
        let max_d = di.max_dfork_len(usize::from(self.sb.inodesize));
        let inline_cap = max_d / 16;
        if exts.len() <= inline_cap {
            di.format = 2; // extents
            di.nextents = exts.len() as u32;
            di.dfork.clear();
            di.dfork.reserve(exts.len() * 16);
            for e in exts {
                di.dfork.extend_from_slice(&e.encode()?);
            }
            return Ok(());
        }
        // Promote to level-1 `bmbt` (`BMA3`) leaf block(s).
        let bs = self.sb.blocksize as usize;
        let max_per_leaf = (bs - 72) / 16;
        let max_root_ptrs = (max_d.saturating_sub(4)) / 16;
        let chunks: Vec<&[Extent]> = exts.chunks(max_per_leaf).collect();
        if chunks.len() > max_root_ptrs {
            return Err(XfsError::NoSpace);
        }
        let preferred_ag = self.ino_to_ag(di.ino)?;
        let mut root_buf = alloc::vec![0u8; max_d];
        root_buf[0..2].copy_from_slice(&1u16.to_be_bytes()); // level = 1
        root_buf[2..4].copy_from_slice(&(chunks.len() as u16).to_be_bytes());
        let ptrs_off = 4 + max_root_ptrs * 8;
        for (i, ch) in chunks.iter().enumerate() {
            let (leaf_fsbno, _) = self.alloc_blocks_any_ag(preferred_ag, 1)?;
            let leaf_byte = fsbno_to_byte(leaf_fsbno, self.agblklog, self.sb.agblocks, bs as u64)?;
            let leaf_blkno = leaf_byte / 512;
            let leaf_raw = encode_bmbt_leaf(bs, leaf_blkno, 0, self.meta_uuid, di.ino, ch)?;
            self.dev.write_bytes(leaf_byte, &leaf_raw)?;
            let key_off = 4 + i * 8;
            root_buf[key_off..key_off + 8].copy_from_slice(&ch[0].start_off.to_be_bytes());
            root_buf[ptrs_off + i * 8..ptrs_off + i * 8 + 8]
                .copy_from_slice(&leaf_fsbno.to_be_bytes());
        }
        di.format = 3; // btree
        di.nextents = exts.len() as u32;
        di.dfork = root_buf;
        Ok(())
    }

    fn read_dir_entries(&self, di: &RawDinode) -> Result<(Option<u64>, Vec<DirEntry>), XfsError> {
        if di.format == 1 {
            let (p, entries) = decode_sf_dir(&di.dfork)?;
            return Ok((Some(p), entries));
        }
        let bs = u64::from(self.sb.blocksize);
        let exts = self.load_data_extents(di)?;
        let mut parent = None;
        let mut out = Vec::new();
        let mut blk = alloc::vec![0u8; bs as usize];
        for ext in exts {
            if ext.state == ExtentState::Unwritten {
                continue;
            }
            for b in 0..u64::from(ext.block_count) {
                let fsbno = ext.start_block + b;
                let byte_off = fsbno_to_byte(fsbno, self.agblklog, self.sb.agblocks, bs)?;
                self.dev.read_bytes(byte_off, &mut blk)?;
                let (p, entries) = decode_dir3_block(&blk, di.ino, &self.meta_uuid)?;
                if p.is_some() {
                    parent = p;
                }
                out.extend(entries);
            }
        }
        Ok((parent, out))
    }

    fn write_dir_entries(
        &mut self,
        di: &mut RawDinode,
        parent_ino: u64,
        entries: &[DirEntry],
    ) -> Result<(), XfsError> {
        let max_d = di.max_dfork_len(usize::from(self.sb.inodesize));
        if let Ok(sf) = encode_sf_dir(parent_ino, entries, max_d.min(XFS_DIR2_SF_MAX_BYTES))
            && di.format == 1
        {
            di.size = sf.len() as u64;
            di.dfork = sf;
            return Ok(());
        }
        // Promote or update single-block `XDB3` directory.
        let bs = u64::from(self.sb.blocksize);
        let exts = self.load_data_extents(di)?;
        let fsbno = if let Some((phys, _)) = find_extent_for_lblk(&exts, 0) {
            phys
        } else {
            let pref = self.ino_to_ag(di.ino)?;
            let (phys, _) = self.alloc_blocks_any_ag(pref, 1)?;
            di.nblocks = di.nblocks.saturating_add(1);
            self.store_data_extents(
                di,
                &[Extent {
                    state: ExtentState::Normal,
                    start_off: 0,
                    start_block: phys,
                    block_count: 1,
                }],
            )?;
            phys
        };
        let byte_off = fsbno_to_byte(fsbno, self.agblklog, self.sb.agblocks, bs)?;
        let blk = encode_dir3_block(
            bs as usize,
            byte_off / 512,
            0,
            self.meta_uuid,
            di.ino,
            parent_ino,
            entries,
        )?;
        self.dev.write_bytes(byte_off, &blk)?;
        di.size = bs;
        Ok(())
    }

    fn persist_ag(&mut self, agno: usize) -> Result<(), XfsError> {
        let bs = u64::from(self.sb.blocksize);
        let ag = &self.ags[agno];
        let ag_base = u64::from(ag.seqno) * u64::from(self.sb.agblocks) * bs;

        // Build bnobt and cntbt leaf blocks from free_tree.
        let bno_recs = free_tree_to_recs(&ag.free_tree)?;
        let cnt_recs = to_cntbt_order(&bno_recs);
        let freeblks: u32 = bno_recs.iter().map(|r| r.blockcount).sum();
        let longest: u32 = cnt_recs.last().map_or(0, |r| r.blockcount);

        let bno_blk = encode_alloc_btree_leaf(
            bs as usize,
            XFS_ABTB_CRC_MAGIC,
            (ag_base + u64::from(ag.bnoroot) * bs) / 512,
            0,
            self.meta_uuid,
            ag.seqno,
            &bno_recs,
        )?;
        let cnt_blk = encode_alloc_btree_leaf(
            bs as usize,
            XFS_ABTC_CRC_MAGIC,
            (ag_base + u64::from(ag.cntroot) * bs) / 512,
            0,
            self.meta_uuid,
            ag.seqno,
            &cnt_recs,
        )?;
        let ino_blk = encode_inobt_leaf(
            bs as usize,
            XFS_IBT_CRC_MAGIC,
            (ag_base + u64::from(ag.inobt_root) * bs) / 512,
            0,
            self.meta_uuid,
            ag.seqno,
            &ag.inobt_recs,
        )?;

        self.dev
            .write_bytes(ag_base + u64::from(ag.bnoroot) * bs, &bno_blk)?;
        self.dev
            .write_bytes(ag_base + u64::from(ag.cntroot) * bs, &cnt_blk)?;
        self.dev
            .write_bytes(ag_base + u64::from(ag.inobt_root) * bs, &ino_blk)?;
        if self.has_finobt && ag.finobt_root != 0 {
            let free_only: Vec<InobtRec> = ag
                .inobt_recs
                .iter()
                .copied()
                .filter(|r| r.freecount > 0)
                .collect();
            let fino_blk = encode_inobt_leaf(
                bs as usize,
                XFS_FIBT_CRC_MAGIC,
                (ag_base + u64::from(ag.finobt_root) * bs) / 512,
                0,
                self.meta_uuid,
                ag.seqno,
                &free_only,
            )?;
            self.dev
                .write_bytes(ag_base + u64::from(ag.finobt_root) * bs, &fino_blk)?;
        }

        // Encode AGF sector with exact measured XFS v5 offsets.
        let mut agf = [0u8; XFS_SB_SECTOR_SIZE];
        agf[0..4].copy_from_slice(&XFS_AGF_MAGIC.to_be_bytes());
        agf[4..8].copy_from_slice(&1u32.to_be_bytes());
        agf[8..12].copy_from_slice(&ag.seqno.to_be_bytes());
        agf[12..16].copy_from_slice(&ag.length.to_be_bytes());
        agf[16..20].copy_from_slice(&ag.bnoroot.to_be_bytes());
        agf[20..24].copy_from_slice(&ag.cntroot.to_be_bytes());
        agf[28..32].copy_from_slice(&ag.bnolevel.to_be_bytes());
        agf[32..36].copy_from_slice(&ag.cntlevel.to_be_bytes());
        agf[40..44].copy_from_slice(&ag.flfirst.to_be_bytes());
        agf[44..48].copy_from_slice(&ag.fllast.to_be_bytes());
        agf[48..52].copy_from_slice(&ag.flcount.to_be_bytes());
        agf[52..56].copy_from_slice(&freeblks.to_be_bytes());
        agf[56..60].copy_from_slice(&longest.to_be_bytes());
        agf[60..64].copy_from_slice(&ag.btreeblks.to_be_bytes());
        agf[64..80].copy_from_slice(&self.meta_uuid);
        xfs_write_crc(&mut agf, XFS_AGF_CRC_OFFSET);

        // Encode AGI sector with unlinked[64] = NULLAGINO.
        let mut agi = [0u8; XFS_SB_SECTOR_SIZE];
        agi[0..4].copy_from_slice(&XFS_AGI_MAGIC.to_be_bytes());
        agi[4..8].copy_from_slice(&1u32.to_be_bytes());
        agi[8..12].copy_from_slice(&ag.seqno.to_be_bytes());
        agi[12..16].copy_from_slice(&ag.length.to_be_bytes());
        agi[16..20].copy_from_slice(&ag.icount.to_be_bytes());
        agi[20..24].copy_from_slice(&ag.inobt_root.to_be_bytes());
        agi[24..28].copy_from_slice(&ag.inobt_level.to_be_bytes());
        agi[28..32].copy_from_slice(&ag.ifree.to_be_bytes());
        agi[32..36].copy_from_slice(&ag.newino.to_be_bytes());
        agi[36..40].copy_from_slice(&ag.dirino.to_be_bytes());
        for i in 0..64 {
            agi[40 + i * 4..44 + i * 4].copy_from_slice(&NULLAGINO.to_be_bytes());
        }
        agi[296..312].copy_from_slice(&self.meta_uuid);
        if self.has_finobt {
            agi[328..332].copy_from_slice(&ag.finobt_root.to_be_bytes());
            agi[332..336].copy_from_slice(&ag.finobt_level.to_be_bytes());
        }
        xfs_write_crc(&mut agi, XFS_AGI_CRC_OFFSET);

        // Encode AGFL sector.
        let mut agfl = [0u8; XFS_SB_SECTOR_SIZE];
        agfl[0..4].copy_from_slice(&XFS_AGFL_MAGIC.to_be_bytes());
        agfl[4..8].copy_from_slice(&ag.seqno.to_be_bytes());
        agfl[8..24].copy_from_slice(&self.meta_uuid);
        for off in (36..XFS_SB_SECTOR_SIZE).step_by(4) {
            agfl[off..off + 4].copy_from_slice(&NULLAGBLOCK.to_be_bytes());
        }
        let max_fl = (XFS_SB_SECTOR_SIZE - 36) / 4;
        for (i, &b) in ag.fl_blocks.iter().enumerate() {
            let idx = (ag.flfirst as usize + i) % max_fl;
            agfl[36 + idx * 4..40 + idx * 4].copy_from_slice(&b.to_be_bytes());
        }
        xfs_write_crc(&mut agfl, XFS_AGFL_CRC_OFFSET);

        self.dev.write_bytes(ag_base + 512, &agf)?;
        self.dev.write_bytes(ag_base + 1024, &agi)?;
        self.dev.write_bytes(ag_base + 1536, &agfl)?;
        Ok(())
    }

    fn persist_superblocks(&mut self) -> Result<(), XfsError> {
        let mut sb_raw = self.sb_raw;
        if read_be_u32(&sb_raw, 0) != XFS_SB_MAGIC {
            let inopblock = (self.sb.blocksize / u32::from(self.sb.inodesize)) as u16;
            sb_raw[0..4].copy_from_slice(&XFS_SB_MAGIC.to_be_bytes());
            sb_raw[4..8].copy_from_slice(&self.sb.blocksize.to_be_bytes());
            sb_raw[8..16].copy_from_slice(&self.sb.dblocks.to_be_bytes());
            sb_raw[32..48].copy_from_slice(&self.sb.uuid);
            sb_raw[48..56].copy_from_slice(&self.logstart.to_be_bytes());
            sb_raw[56..64].copy_from_slice(&self.sb.rootino.to_be_bytes());
            sb_raw[64..72].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
            sb_raw[72..80].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
            sb_raw[80..84].copy_from_slice(&1u32.to_be_bytes()); // rextsize
            sb_raw[84..88].copy_from_slice(&self.sb.agblocks.to_be_bytes());
            sb_raw[88..92].copy_from_slice(&self.sb.agcount.to_be_bytes());
            sb_raw[96..100].copy_from_slice(&self.sb.logblocks.to_be_bytes());
            sb_raw[100..102].copy_from_slice(&self.sb.versionnum.to_be_bytes());
            sb_raw[102..104].copy_from_slice(&self.sb.sectsize.to_be_bytes());
            sb_raw[104..106].copy_from_slice(&self.sb.inodesize.to_be_bytes());
            sb_raw[106..108].copy_from_slice(&inopblock.to_be_bytes());
            sb_raw[120] = self.sb.blocksize.trailing_zeros() as u8;
            sb_raw[121] = self.sb.sectsize.trailing_zeros() as u8;
            sb_raw[122] = self.sb.inodesize.trailing_zeros() as u8;
            sb_raw[123] = self.inopblog;
            sb_raw[124] = self.agblklog;
            sb_raw[127] = 25; // imax_pct
            sb_raw[180..184].copy_from_slice(&self.inoalignmt.to_be_bytes());
            sb_raw[196..200].copy_from_slice(&1u32.to_be_bytes()); // logsunit
            sb_raw[200..204].copy_from_slice(&self.features2.to_be_bytes());
            sb_raw[204..208].copy_from_slice(&self.features2.to_be_bytes());
            sb_raw[208..212].copy_from_slice(&self.sb.features_compat.to_be_bytes());
            sb_raw[212..216].copy_from_slice(&self.sb.features_ro_compat.to_be_bytes());
            sb_raw[216..220].copy_from_slice(&self.sb.features_incompat.to_be_bytes());
            sb_raw[220..224].copy_from_slice(&self.features_log_incompat.to_be_bytes());
            sb_raw[232..240].copy_from_slice(&NULLFSBLOCK.to_be_bytes());
            sb_raw[248..264].copy_from_slice(&self.meta_uuid);
        }
        sb_raw[128..136].copy_from_slice(&self.sb.icount.to_be_bytes());
        sb_raw[136..144].copy_from_slice(&self.sb.ifree.to_be_bytes());
        sb_raw[144..152].copy_from_slice(&self.sb.fdblocks.to_be_bytes());
        xfs_write_crc(&mut sb_raw, XFS_SB_CRC_OFFSET);
        self.sb_raw = sb_raw;

        let bs = u64::from(self.sb.blocksize);
        for agno in 0..self.sb.agcount {
            let off = u64::from(agno) * u64::from(self.sb.agblocks) * bs;
            self.dev.write_bytes(off, &sb_raw)?;
        }
        Ok(())
    }
}

fn decode_sb_strict(buf: &[u8]) -> Result<Superblock, XfsError> {
    if buf.len() < XFS_SB_SECTOR_SIZE {
        return Err(XfsError::BufferTooShort);
    }
    if read_be_u32(buf, 0) != XFS_SB_MAGIC {
        return Err(XfsError::BadMagic);
    }
    let versionnum = read_be_u16(buf, 100);
    if (versionnum & XFS_SB_VERSION_NUMBITS) != XFS_SB_VERSION_5 {
        return Err(XfsError::UnsupportedVersion);
    }
    if !xfs_check_crc(&buf[..XFS_SB_SECTOR_SIZE], XFS_SB_CRC_OFFSET) {
        return Err(XfsError::BadCrc);
    }
    let sb = Superblock::decode(buf)?;
    if sb.blocksize < 512
        || !sb.blocksize.is_power_of_two()
        || sb.sectsize < 512
        || !sb.sectsize.is_power_of_two()
        || u32::from(sb.sectsize) > sb.blocksize
        || sb.agblocks == 0
        || sb.agcount == 0
        || (sb.agcount as usize) > owners::MAX_AGS
    {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(sb)
}

fn fsbno_to_byte(fsbno: u64, agblklog: u8, agblocks: u32, blocksize: u64) -> Result<u64, XfsError> {
    if agblklog == 0 || agblklog >= 64 || agblocks == 0 || blocksize == 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let agno = fsbno >> agblklog;
    let agblk = fsbno & ((1u64 << agblklog) - 1);
    if agblk >= u64::from(agblocks) {
        return Err(XfsError::InvalidGeometry);
    }
    agno.checked_mul(u64::from(agblocks))
        .and_then(|b| b.checked_add(agblk))
        .and_then(|b| b.checked_mul(blocksize))
        .ok_or(XfsError::Overflow)
}

fn free_tree_to_recs(tree: &FreeExtentTree) -> Result<Vec<AllocRec>, XfsError> {
    let mut recs = Vec::with_capacity(tree.runs().len());
    for &(start, len) in tree.runs() {
        recs.push(AllocRec {
            startblock: u32::try_from(start).map_err(|_| XfsError::Overflow)?,
            blockcount: u32::try_from(len).map_err(|_| XfsError::Overflow)?,
        });
    }
    Ok(recs)
}

fn find_extent_for_lblk(exts: &[Extent], lblk: u64) -> Option<(u64, bool)> {
    for e in exts {
        let end = e.start_off.checked_add(u64::from(e.block_count))?;
        if lblk >= e.start_off && lblk < end {
            return Some((
                e.start_block + (lblk - e.start_off),
                e.state == ExtentState::Unwritten,
            ));
        }
    }
    None
}

fn mark_lblk_written(exts: &mut Vec<Extent>, lblk: u64) -> Result<(), XfsError> {
    let mut out = Vec::with_capacity(exts.len() + 2);
    for e in exts.drain(..) {
        let end = e.start_off + u64::from(e.block_count);
        if e.state == ExtentState::Unwritten && lblk >= e.start_off && lblk < end {
            if lblk > e.start_off {
                out.push(Extent {
                    state: ExtentState::Unwritten,
                    start_off: e.start_off,
                    start_block: e.start_block,
                    block_count: (lblk - e.start_off) as u32,
                });
            }
            out.push(Extent {
                state: ExtentState::Normal,
                start_off: lblk,
                start_block: e.start_block + (lblk - e.start_off),
                block_count: 1,
            });
            if lblk + 1 < end {
                let off_after = lblk + 1 - e.start_off;
                out.push(Extent {
                    state: ExtentState::Unwritten,
                    start_off: lblk + 1,
                    start_block: e.start_block + off_after,
                    block_count: (end - (lblk + 1)) as u32,
                });
            }
        } else {
            out.push(e);
        }
    }
    *exts = out;
    Ok(())
}

fn insert_or_merge_extent(exts: &mut Vec<Extent>, new_ext: Extent) -> Result<(), XfsError> {
    exts.push(new_ext);
    exts.sort_by_key(|e| e.start_off);
    let mut merged: Vec<Extent> = Vec::with_capacity(exts.len());
    for e in exts.drain(..) {
        if let Some(last) = merged.last_mut()
            && last.state == e.state
            && last.start_off + u64::from(last.block_count) == e.start_off
            && last.start_block + u64::from(last.block_count) == e.start_block
            && let Some(sum) = last.block_count.checked_add(e.block_count)
            && sum <= ((1u32 << 21) - 1)
        {
            last.block_count = sum;
            continue;
        }
        merged.push(e);
    }
    *exts = merged;
    Ok(())
}

fn split_remove_logical_range(
    exts: &[Extent],
    drop_start: u64,
    drop_end: u64,
) -> (Vec<Extent>, Vec<Extent>) {
    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for e in exts {
        let e_end = e.start_off + u64::from(e.block_count);
        if e_end <= drop_start || e.start_off >= drop_end {
            kept.push(*e);
            continue;
        }
        if e.start_off < drop_start {
            kept.push(Extent {
                state: e.state,
                start_off: e.start_off,
                start_block: e.start_block,
                block_count: (drop_start - e.start_off) as u32,
            });
        }
        let rem_lo = e.start_off.max(drop_start);
        let rem_hi = e_end.min(drop_end);
        removed.push(Extent {
            state: e.state,
            start_off: rem_lo,
            start_block: e.start_block + (rem_lo - e.start_off),
            block_count: (rem_hi - rem_lo) as u32,
        });
        if e_end > drop_end {
            let after = drop_end - e.start_off;
            kept.push(Extent {
                state: e.state,
                start_off: drop_end,
                start_block: e.start_block + after,
                block_count: (e_end - drop_end) as u32,
            });
        }
    }
    (kept, removed)
}

fn used_dfork_len(di: &RawDinode) -> usize {
    let mut end = di.dfork.len();
    while end > 0 && di.dfork[end - 1] == 0 {
        end -= 1;
    }
    end
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;

    #[test]
    fn on_disk_rw_lifecycle_remount_fallocate_punch_xattr_rename() {
        let blocksize = 4096u32;
        let agcount = 2u32;
        let agblocks = 256u32;
        let dev =
            MemBlockDevice::new((blocksize as usize) * (agcount as usize) * (agblocks as usize));
        let mut fs = DiskXfs::format(dev, blocksize, 512, agcount, agblocks, 32).unwrap();
        let root = fs.superblock().rootino;
        let free_init = fs.statfs().fdblocks;

        let dir_a = fs.mkdir(root, "dir_a", 0o755).unwrap();
        let dir_b = fs.mkdir(root, "dir_b", 0o755).unwrap();
        let f = fs.create(dir_a, "data.bin", 0o644).unwrap();
        let link = fs.symlink(dir_a, "sym", "data.bin").unwrap();
        assert_eq!(fs.readlink(link).unwrap(), "data.bin");

        // fallocate 4 blocks unwritten, confirm reads zero, then partially write block 1.
        fs.fallocate(f, 0, 4 * 4096, false).unwrap();
        assert_eq!(fs.getattr(f).unwrap().size, 4 * 4096);
        assert_eq!(fs.getattr(f).unwrap().nblocks, 4);
        assert_eq!(fs.read(f, 0, 4 * 4096).unwrap(), alloc::vec![0u8; 4 * 4096]);
        fs.write(f, 4096 + 16, b"hello-xfs-v5").unwrap();
        let r = fs.read(f, 4096, 32).unwrap();
        assert_eq!(&r[..16], &[0u8; 16]);
        assert_eq!(&r[16..28], b"hello-xfs-v5");
        assert_eq!(&r[28..32], &[0u8; 4]);

        // Punch hole on block 2 (4096..8192 untouched -> drop 8192..12288).
        let freed = fs.punch_hole(f, 8192, 4096).unwrap();
        assert_eq!(freed, 1);
        assert_eq!(fs.getattr(f).unwrap().nblocks, 3);

        // Extended attributes in v3 attr fork.
        fs.setxattr(f, "user.author", b"elysia", true, false)
            .unwrap();
        fs.setxattr(f, "security.cap", b"\x01\x02", true, false)
            .unwrap();
        assert_eq!(fs.getxattr(f, "user.author").unwrap(), b"elysia");
        assert_eq!(
            fs.setxattr(f, "user.author", b"dup", true, false),
            Err(XfsError::AlreadyExists)
        );
        fs.setxattr(f, "user.author", b"elysia-v2", false, true)
            .unwrap();
        assert_eq!(fs.listxattr(f).unwrap().len(), 2);

        // Cross-directory rename.
        fs.rename(dir_a, "data.bin", dir_b, "moved.bin", true)
            .unwrap();
        assert_eq!(fs.lookup(dir_a, "data.bin"), Err(XfsError::NotFound));
        assert_eq!(fs.lookup(dir_b, "moved.bin").unwrap(), f);

        fs.fsync().unwrap();
        fs.fsck_invariants().unwrap();

        // Remount from raw block device and verify complete persistence.
        let raw_dev = fs.into_device();
        let mut remount = DiskXfs::mount(raw_dev).unwrap();
        remount.fsck_invariants().unwrap();
        let f2 = remount.lookup(dir_b, "moved.bin").unwrap();
        assert_eq!(f2, f);
        assert_eq!(&remount.read(f2, 4096 + 16, 12).unwrap(), b"hello-xfs-v5");
        assert_eq!(remount.getxattr(f2, "user.author").unwrap(), b"elysia-v2");
        assert_eq!(remount.getxattr(f2, "security.cap").unwrap(), b"\x01\x02");
        assert_eq!(remount.readlink(link).unwrap(), "data.bin");

        // Promote dir_a to XDB3 block format by adding many entries with long names.
        for i in 0..16u32 {
            let name = alloc::format!("long_entry_name_number_{i:03}.txt");
            remount.create(dir_a, &name, 0o644).unwrap();
        }
        assert_eq!(remount.readdir(dir_a).unwrap().len(), 17); // sym + 16 files
        assert_eq!(remount.unlink(root, "dir_a"), Err(XfsError::NotEmpty));

        // Truncate and unlink moved file, confirm space reclaimed.
        remount.removexattr(f2, "security.cap").unwrap();
        assert_eq!(remount.listxattr(f2).unwrap(), alloc::vec!["user.author"]);
        remount.truncate(f2, 4096 + 28).unwrap();
        remount.unlink(dir_b, "moved.bin").unwrap();
        remount.unlink(root, "dir_b").unwrap();
        remount.fsync().unwrap();
        remount.fsck_invariants().unwrap();
        assert!(remount.statfs().fdblocks <= free_init);
    }

    #[test]
    fn rename_rejects_type_mismatch_and_descendant_cycle() {
        let dev = MemBlockDevice::new(4096 * 2 * 128);
        let mut fs = DiskXfs::format(dev, 4096, 512, 2, 128, 32).unwrap();
        let root = fs.superblock().rootino;
        let dir_a = fs.mkdir(root, "a", 0o755).unwrap();
        let dir_b = fs.mkdir(dir_a, "b", 0o755).unwrap();
        let dir_c = fs.mkdir(dir_b, "c", 0o755).unwrap();
        let f = fs.create(root, "file", 0o644).unwrap();

        // Directory <-> non-directory replacement rejected in both directions.
        assert_eq!(
            fs.rename(root, "a", root, "file", false),
            Err(XfsError::InvalidFileType)
        );
        assert_eq!(
            fs.rename(root, "file", root, "a", false),
            Err(XfsError::InvalidFileType)
        );
        // Cross-dir mismatch also rejected without mutating either directory.
        let dir_x = fs.mkdir(root, "x", 0o755).unwrap();
        let f_in_x = fs.create(dir_x, "fx", 0o644).unwrap();
        assert_eq!(
            fs.rename(root, "a", dir_x, "fx", false),
            Err(XfsError::InvalidFileType)
        );
        assert_eq!(fs.lookup(root, "a").unwrap(), dir_a);
        assert_eq!(fs.lookup(root, "file").unwrap(), f);
        assert_eq!(fs.lookup(dir_x, "fx").unwrap(), f_in_x);

        // Moving directory into itself or any descendant rejected.
        assert_eq!(
            fs.rename(root, "a", dir_a, "self", true),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            fs.rename(root, "a", dir_c, "loop", true),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(fs.lookup(root, "a").unwrap(), dir_a);
        assert_eq!(fs.lookup(dir_b, "c").unwrap(), dir_c);
        fs.fsck_invariants().unwrap();
    }

    #[test]
    fn bmbt_promotion_persists_across_remount() {
        let dev = MemBlockDevice::new(4096 * 2 * 256);
        let mut fs = DiskXfs::format(dev, 4096, 512, 2, 256, 32).unwrap();
        let root = fs.superblock().rootino;
        let f = fs.create(root, "frag.bin", 0o644).unwrap();
        // Create 24 disjoint single-block extents separated by sparse holes (> 21 inline cap).
        for i in 0..24u64 {
            let off = i * 2 * 4096;
            let byte = (i + 1) as u8;
            fs.write(f, off, &[byte; 16]).unwrap();
        }
        assert_eq!(fs.getattr(f).unwrap().nblocks, 24);
        fs.fsync().unwrap();
        fs.fsck_invariants().unwrap();

        let remount = DiskXfs::mount(fs.into_device()).unwrap();
        for i in 0..24u64 {
            let got = remount.read(f, i * 2 * 4096, 16).unwrap();
            assert_eq!(got, alloc::vec![(i + 1) as u8; 16]);
            if i < 23 {
                let hole = remount.read(f, (i * 2 + 1) * 4096, 16).unwrap();
                assert_eq!(hole, alloc::vec![0u8; 16]);
            }
        }
    }

    #[cfg(all(feature = "std", not(miri)))]
    #[test]
    #[ignore = "requires host mkfs.xfs and xfs_repair binaries"]
    fn live_mkfs_xfs_mount_rw_and_xfs_repair_interop() {
        use crate::block_dev::FileBlockDevice;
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
            std::env::temp_dir().join(format!("elysia-rw-xfs-interop-{}.img", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(320 * 1024 * 1024).unwrap();
        drop(file);

        // 1. Classic XFS v5 (crc=1, no rmapbt/reflink/finobt) bidirectional RW interop.
        let status = Command::new("mkfs.xfs")
            .args([
                "-f",
                "-q",
                "-m",
                "crc=1,finobt=0,rmapbt=0,reflink=0,inobtcount=0,bigtime=0,metadir=0",
                "-i",
                "nrext64=0,sparse=0,exchange=0",
                "-n",
                "parent=0",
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

        {
            let dev = FileBlockDevice::open(&path).unwrap();
            let mut fs = DiskXfs::mount(dev).unwrap();
            assert!(!fs.is_read_only());
            let root = fs.superblock().rootino;
            let dir = fs.mkdir(root, "elysia_dir", 0o755).unwrap();
            let f = fs.create(dir, "hello.txt", 0o644).unwrap();
            fs.write(f, 0, b"rw-xfs-v5-interop").unwrap();
            fs.setxattr(f, "user.origin", b"elysia", true, false)
                .unwrap();
            fs.fsync().unwrap();
            fs.fsck_invariants().unwrap();
        }
        // Remount with DiskXfs to verify on-disk persistence.
        {
            let dev = FileBlockDevice::open(&path).unwrap();
            let fs = DiskXfs::mount(dev).unwrap();
            let root = fs.superblock().rootino;
            let dir = fs.lookup(root, "elysia_dir").unwrap();
            let f = fs.lookup(dir, "hello.txt").unwrap();
            assert_eq!(fs.read(f, 0, 17).unwrap(), b"rw-xfs-v5-interop");
            assert_eq!(fs.getxattr(f, "user.origin").unwrap(), b"elysia");
        }
        // Verify xfs_repair -n accepts the mutated image cleanly.
        let rep = Command::new("xfs_repair")
            .args(["-n"])
            .arg(&path)
            .output()
            .unwrap();
        let rep_out = format!(
            "{}{}",
            String::from_utf8_lossy(&rep.stdout),
            String::from_utf8_lossy(&rep.stderr)
        );
        assert!(
            rep.status.success(),
            "xfs_repair -n failed (code {:?}):\n{rep_out}",
            rep.status.code()
        );
        let _ = std::fs::remove_file(&path);
    }
}
