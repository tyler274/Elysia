//! Clean-room read/write bcachefs filesystem engine over [`BlockDev`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use crate::bch_alloc::{BucketAllocator, BucketDataType, DEFAULT_BLOCKS_PER_BUCKET};
use crate::bkey::{BchBkey, BchKeyType, Bpos};
use crate::block_dev::BlockDev;
use crate::btree::{BtreeId, BtreeNode};
use crate::checksum::{dentry_hash, is_valid_name, names_equal};
use crate::error::{BchError, Result};
use crate::journal::{JsetEntry, JsetRecord, MAX_JOURNAL_REPLAY_ENTRIES, filter_replay_entries};
use crate::sb::{
    BCH_BLKSIZE, BCH_ROOT_INO, BCH_SB_BACKUP_SECTOR, BCH_SB_SECTOR, BCH_SECTOR_SIZE, SbField,
    Superblock,
};

/// POSIX file type bits for `InodeRecord::mode`.
pub const S_IFMT: u16 = 0o170000;
/// Regular file mode flag.
pub const S_IFREG: u16 = 0o100000;
/// Directory mode flag.
pub const S_IFDIR: u16 = 0o040000;
/// Symbolic link mode flag.
pub const S_IFLNK: u16 = 0o120000;

/// Directory entry type: regular file.
pub const BCH_FT_REG_FILE: u8 = 1;
/// Directory entry type: directory.
pub const BCH_FT_DIR: u8 = 2;
/// Directory entry type: symbolic link.
pub const BCH_FT_SYMLINK: u8 = 7;

/// Maximum directory depth walked during rename descendant-cycle detection.
pub const MAX_RENAME_DEPTH: usize = 256;
/// Custom clean-room superblock TLV type storing the COW metadata snapshot anchor.
const SB_FIELD_ELYSIA_META: u32 = 0x8000_0001;
/// Magic marker inside `SB_FIELD_ELYSIA_META`.
const ELYSIA_META_MAGIC: u64 = 0x454C_5953_4243_4831;
/// Starting 4 KiB block index of the journal ring (`280`, past backup SB at `257`).
const JOURNAL_START_BLK: u64 = 280;
/// Number of 4 KiB blocks in the journal ring (`32` = 128 KiB).
const JOURNAL_RING_BLOCKS: u64 = 32;
/// First bucket reserved for dynamic metadata/data allocation (`40` -> block `320`).
const FIRST_ALLOC_BUCKET: u32 = 40;
/// Primary superblock 4 KiB block index (`sector 8 / 8 = 1`).
const SB_PRIMARY_BLK: u64 = BCH_SB_SECTOR / (BCH_BLKSIZE as u64 / BCH_SECTOR_SIZE as u64);
/// Backup superblock 4 KiB block index (`sector 2056 / 8 = 257`).
const SB_BACKUP_BLK: u64 = BCH_SB_BACKUP_SECTOR / (BCH_BLKSIZE as u64 / BCH_SECTOR_SIZE as u64);

/// Extended attribute triple `(name_index, key, value)`.
pub type XattrTuple = (u8, Vec<u8>, Vec<u8>);

/// Filesystem statistics returned by [`Bcachefs::statfs`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FsStats {
    /// Block size in bytes (`4096`).
    pub block_size: u64,
    /// Total usable blocks.
    pub blocks: u64,
    /// Free usable blocks.
    pub blocks_free: u64,
    /// Valid inode count.
    pub files: u64,
    /// Estimated free inode slots.
    pub files_free: u64,
    /// Maximum filename length (`255`).
    pub name_length: u64,
}

/// Decoded directory entry returned by [`Bcachefs::readdir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name.
    pub name: String,
    /// Target inode number.
    pub ino: u64,
    /// Directory entry file type (`BCH_FT_*`).
    pub file_type: u8,
}

/// Inode metadata record stored in the `Inodes` btree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InodeRecord {
    /// Inode number (`BCH_ROOT_INO = 4096` for root).
    pub ino: u64,
    /// POSIX mode (`S_IF* | perm`).
    pub mode: u16,
    /// Owner UID.
    pub uid: u32,
    /// Owner GID.
    pub gid: u32,
    /// Hard link count.
    pub nlinks: u32,
    /// Parent directory inode number.
    pub pino: u64,
    /// Logical byte size.
    pub size: u64,
    /// Allocated 4 KiB data block count.
    pub blocks: u64,
    /// Casefold enabled flag for directories.
    pub casefold: bool,
    /// Last access timestamp (seconds).
    pub atime: u64,
    /// Last modification timestamp (seconds).
    pub mtime: u64,
    /// Last status change timestamp (seconds).
    pub ctime: u64,
    /// Inline symlink target (when `is_symlink()`).
    pub symlink_target: String,
    /// Logical-block -> physical-bucket allocation map (for regular files).
    pub extent_blocks: BTreeMap<u64, u64>,
}

impl InodeRecord {
    /// Returns `true` if this inode is a directory.
    #[inline]
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.mode & S_IFMT) == S_IFDIR
    }

    /// Returns `true` if this inode is a symbolic link.
    #[inline]
    #[must_use]
    pub const fn is_symlink(&self) -> bool {
        (self.mode & S_IFMT) == S_IFLNK
    }

    /// Returns the `BCH_FT_*` directory entry type matching `mode`.
    #[must_use]
    pub const fn ftype(&self) -> u8 {
        if self.is_dir() {
            BCH_FT_DIR
        } else if self.is_symlink() {
            BCH_FT_SYMLINK
        } else {
            BCH_FT_REG_FILE
        }
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&self.ino.to_le_bytes());
        out.extend_from_slice(&self.mode.to_le_bytes());
        out.push(u8::from(self.casefold));
        out.push(0);
        out.extend_from_slice(&self.uid.to_le_bytes());
        out.extend_from_slice(&self.gid.to_le_bytes());
        out.extend_from_slice(&self.nlinks.to_le_bytes());
        out.extend_from_slice(&self.pino.to_le_bytes());
        out.extend_from_slice(&self.size.to_le_bytes());
        out.extend_from_slice(&self.blocks.to_le_bytes());
        out.extend_from_slice(&self.atime.to_le_bytes());
        out.extend_from_slice(&self.mtime.to_le_bytes());
        out.extend_from_slice(&self.ctime.to_le_bytes());
        let sym = self.symlink_target.as_bytes();
        out.extend_from_slice(&(sym.len() as u16).to_le_bytes());
        out.extend_from_slice(sym);
        out.extend_from_slice(&(self.extent_blocks.len() as u32).to_le_bytes());
        for (&lbn, &pblk) in &self.extent_blocks {
            out.extend_from_slice(&lbn.to_le_bytes());
            out.extend_from_slice(&pblk.to_le_bytes());
        }
        out
    }

    fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < 74 {
            return Err(BchError::InvalidInode);
        }
        let ino = u64::from_le_bytes(src[0..8].try_into().map_err(|_| BchError::InvalidInode)?);
        let mode = u16::from_le_bytes(src[8..10].try_into().map_err(|_| BchError::InvalidInode)?);
        let casefold = src[10] != 0;
        let uid = u32::from_le_bytes(src[12..16].try_into().map_err(|_| BchError::InvalidInode)?);
        let gid = u32::from_le_bytes(src[16..20].try_into().map_err(|_| BchError::InvalidInode)?);
        let nlinks =
            u32::from_le_bytes(src[20..24].try_into().map_err(|_| BchError::InvalidInode)?);
        let pino = u64::from_le_bytes(src[24..32].try_into().map_err(|_| BchError::InvalidInode)?);
        let size = u64::from_le_bytes(src[32..40].try_into().map_err(|_| BchError::InvalidInode)?);
        let blocks =
            u64::from_le_bytes(src[40..48].try_into().map_err(|_| BchError::InvalidInode)?);
        let atime = u64::from_le_bytes(src[48..56].try_into().map_err(|_| BchError::InvalidInode)?);
        let mtime = u64::from_le_bytes(src[56..64].try_into().map_err(|_| BchError::InvalidInode)?);
        let ctime = u64::from_le_bytes(src[64..72].try_into().map_err(|_| BchError::InvalidInode)?);
        let sym_len =
            u16::from_le_bytes(src[72..74].try_into().map_err(|_| BchError::InvalidInode)?)
                as usize;
        let sym_end = 74usize
            .checked_add(sym_len)
            .ok_or(BchError::BoundsOverflow)?;
        if sym_end + 4 > src.len() {
            return Err(BchError::InvalidInode);
        }
        let symlink_target = core::str::from_utf8(&src[74..sym_end])
            .map(String::from)
            .map_err(|_| BchError::InvalidInode)?;
        let ext_cnt = u32::from_le_bytes(
            src[sym_end..sym_end + 4]
                .try_into()
                .map_err(|_| BchError::InvalidInode)?,
        ) as usize;
        let mut pos = sym_end + 4;
        let mut extent_blocks = BTreeMap::new();
        for _ in 0..ext_cnt {
            if pos + 16 > src.len() {
                return Err(BchError::InvalidInode);
            }
            let lbn = u64::from_le_bytes(
                src[pos..pos + 8]
                    .try_into()
                    .map_err(|_| BchError::InvalidInode)?,
            );
            let pblk = u64::from_le_bytes(
                src[pos + 8..pos + 16]
                    .try_into()
                    .map_err(|_| BchError::InvalidInode)?,
            );
            extent_blocks.insert(lbn, pblk);
            pos += 16;
        }
        Ok(Self {
            ino,
            mode,
            uid,
            gid,
            nlinks,
            pino,
            size,
            blocks,
            casefold,
            atime,
            mtime,
            ctime,
            symlink_target,
            extent_blocks,
        })
    }
}

#[derive(Clone, Copy, Debug)]
struct MetaAnchor {
    meta_blk: u64,
    meta_len: u64,
    meta_bucket: u32,
    journal_seq: u64,
}

impl MetaAnchor {
    fn encode(self) -> [u8; 40] {
        let mut out = [0u8; 40];
        out[0..8].copy_from_slice(&ELYSIA_META_MAGIC.to_le_bytes());
        out[8..16].copy_from_slice(&self.meta_blk.to_le_bytes());
        out[16..24].copy_from_slice(&self.meta_len.to_le_bytes());
        out[24..28].copy_from_slice(&self.meta_bucket.to_le_bytes());
        out[32..40].copy_from_slice(&self.journal_seq.to_le_bytes());
        out
    }

    fn decode(src: &[u8]) -> Result<Self> {
        if src.len() < 40 {
            return Err(BchError::InvalidField);
        }
        let magic = u64::from_le_bytes(src[0..8].try_into().map_err(|_| BchError::InvalidField)?);
        if magic != ELYSIA_META_MAGIC {
            return Err(BchError::InvalidField);
        }
        Ok(Self {
            meta_blk: u64::from_le_bytes(
                src[8..16].try_into().map_err(|_| BchError::InvalidField)?,
            ),
            meta_len: u64::from_le_bytes(
                src[16..24].try_into().map_err(|_| BchError::InvalidField)?,
            ),
            meta_bucket: u32::from_le_bytes(
                src[24..28].try_into().map_err(|_| BchError::InvalidField)?,
            ),
            journal_seq: u64::from_le_bytes(
                src[32..40].try_into().map_err(|_| BchError::InvalidField)?,
            ),
        })
    }
}

/// Mounted clean-room read/write bcachefs filesystem.
pub struct Bcachefs<D: BlockDev> {
    dev: D,
    /// Validated superblock.
    pub sb: Superblock,
    /// Bucket allocator and TRIM/discard queue.
    pub alloc: BucketAllocator,
    inodes: BTreeMap<u64, InodeRecord>,
    /// Directory map: `dir_ino -> (name -> (child_ino, ftype))`.
    dirents: BTreeMap<u64, BTreeMap<String, (u64, u8)>>,
    /// Xattr map: `(ino, name_index, key) -> value`.
    xattrs: BTreeMap<(u64, u8, Vec<u8>), Vec<u8>>,
    /// Active COW data-block allocations (`bucket_idx` per physical block).
    allocated_buckets: BTreeSet<u32>,
    /// Next inode number to allocate.
    next_ino: u64,
    /// Current monotonically increasing journal sequence number.
    journal_seq: u64,
    /// Current metadata snapshot anchor.
    meta_anchor: MetaAnchor,
    /// Pending journal mutation records since last checkpoint.
    pending_journal: Vec<JsetRecord>,
    /// Number of journal entries replayed during the most recent mount.
    pub replayed_entries: usize,
    /// Whether this mount is read-only.
    read_only: bool,
}

impl<D: BlockDev> Bcachefs<D> {
    /// Formats a brand-new clean bcachefs volume onto `dev` and returns the mounted handle.
    pub fn format(dev: D, label: &str, uuid: [u8; 16]) -> Result<Self> {
        if dev.block_size() != BCH_BLKSIZE {
            return Err(BchError::InvalidBlockSize);
        }
        let blk_cnt = dev.block_count();
        let bucket_count = u32::try_from(blk_cnt / u64::from(DEFAULT_BLOCKS_PER_BUCKET))
            .map_err(|_| BchError::BoundsOverflow)?;
        if bucket_count <= FIRST_ALLOC_BUCKET + 4 {
            return Err(BchError::InvalidGeometry);
        }
        let sb = Superblock::build_new(blk_cnt, label, uuid)?;
        let alloc =
            BucketAllocator::new(bucket_count, DEFAULT_BLOCKS_PER_BUCKET, FIRST_ALLOC_BUCKET)?;
        let mut inodes = BTreeMap::new();
        inodes.insert(
            BCH_ROOT_INO,
            InodeRecord {
                ino: BCH_ROOT_INO,
                mode: S_IFDIR | 0o755,
                uid: 0,
                gid: 0,
                nlinks: 2,
                pino: BCH_ROOT_INO,
                size: 0,
                blocks: 0,
                casefold: false,
                atime: 0,
                mtime: 0,
                ctime: 0,
                symlink_target: String::new(),
                extent_blocks: BTreeMap::new(),
            },
        );
        let mut dirents = BTreeMap::new();
        dirents.insert(BCH_ROOT_INO, BTreeMap::new());

        let mut fs = Self {
            dev,
            sb,
            alloc,
            inodes,
            dirents,
            xattrs: BTreeMap::new(),
            allocated_buckets: BTreeSet::new(),
            next_ino: BCH_ROOT_INO + 1,
            journal_seq: 1,
            meta_anchor: MetaAnchor {
                meta_blk: 0,
                meta_len: 0,
                meta_bucket: 0,
                journal_seq: 1,
            },
            pending_journal: Vec::new(),
            replayed_entries: 0,
            read_only: false,
        };
        fs.sync_checkpoint(true)?;
        Ok(fs)
    }

    /// Mounts an existing clean-room bcachefs volume from `dev`.
    pub fn mount(dev: D, read_only: bool) -> Result<Self> {
        if dev.block_size() != BCH_BLKSIZE {
            return Err(BchError::InvalidBlockSize);
        }
        let sb0_raw = Self::read_sb_region(&dev, SB_PRIMARY_BLK)?;
        let sb1_raw = Self::read_sb_region(&dev, SB_BACKUP_BLK)?;
        let sb = Superblock::select_valid(&[&sb0_raw, &sb1_raw])?;

        let meta_field = sb
            .fields
            .iter()
            .find(|f| f.field_type == SB_FIELD_ELYSIA_META)
            .ok_or(BchError::Unsupported)?;
        let anchor = MetaAnchor::decode(&meta_field.payload)?;

        let blk_cnt = dev.block_count();
        let bucket_count = u32::try_from(blk_cnt / u64::from(DEFAULT_BLOCKS_PER_BUCKET))
            .map_err(|_| BchError::BoundsOverflow)?;
        if bucket_count <= FIRST_ALLOC_BUCKET + 2 {
            return Err(BchError::InvalidGeometry);
        }
        let mut alloc =
            BucketAllocator::new(bucket_count, DEFAULT_BLOCKS_PER_BUCKET, FIRST_ALLOC_BUCKET)?;

        // Load and CRC32C-verify the metadata snapshot BtreeNode.
        let meta_blocks = anchor.meta_len.div_ceil(BCH_BLKSIZE as u64);
        if meta_blocks == 0 || meta_blocks > u64::from(DEFAULT_BLOCKS_PER_BUCKET) {
            return Err(BchError::InvalidBtree);
        }
        let meta_end = anchor
            .meta_blk
            .checked_add(meta_blocks)
            .ok_or(BchError::BoundsOverflow)?;
        if meta_end > blk_cnt {
            return Err(BchError::InvalidBtree);
        }
        let meta_cap = usize::try_from(meta_blocks)
            .ok()
            .and_then(|b| b.checked_mul(BCH_BLKSIZE))
            .ok_or(BchError::BoundsOverflow)?;
        let mut meta_bytes = Vec::with_capacity(meta_cap);
        let mut tmp = [0u8; BCH_BLKSIZE];
        for i in 0..meta_blocks {
            let blk = anchor
                .meta_blk
                .checked_add(i)
                .ok_or(BchError::BoundsOverflow)?;
            dev.read_block(blk, &mut tmp)?;
            meta_bytes.extend_from_slice(&tmp);
        }
        let node = BtreeNode::decode(&meta_bytes[..anchor.meta_len as usize])?;
        if node.btree_id != BtreeId::Inodes as u8 {
            return Err(BchError::InvalidBtree);
        }

        let mut inodes = BTreeMap::new();
        let mut dirents: BTreeMap<u64, BTreeMap<String, (u64, u8)>> = BTreeMap::new();
        let mut xattrs = BTreeMap::new();
        let mut allocated_buckets = BTreeSet::new();
        let mut next_ino = BCH_ROOT_INO + 1;
        if anchor.meta_bucket >= FIRST_ALLOC_BUCKET
            && (anchor.meta_bucket as usize) < alloc.buckets.len()
        {
            alloc.buckets[anchor.meta_bucket as usize].data_type = BucketDataType::Btree;
            alloc.buckets[anchor.meta_bucket as usize].dirty_blocks = DEFAULT_BLOCKS_PER_BUCKET;
            allocated_buckets.insert(anchor.meta_bucket);
        }

        for key in &node.keys {
            Self::apply_key(
                key,
                false,
                &mut inodes,
                &mut dirents,
                &mut xattrs,
                &mut alloc,
                &mut allocated_buckets,
                &mut next_ino,
            )?;
        }

        // Scan and replay valid journal entries strictly newer than anchor.journal_seq.
        let mut journal_entries = Vec::new();
        for slot in 0..JOURNAL_RING_BLOCKS {
            if dev.read_block(JOURNAL_START_BLK + slot, &mut tmp).is_err() {
                continue;
            }
            if let Ok(entry) = JsetEntry::decode(&tmp) {
                journal_entries.push(entry);
            }
        }
        journal_entries.sort_by_key(|e| e.seq);
        let to_replay = filter_replay_entries(anchor.journal_seq, &journal_entries)?;
        let mut max_seq = anchor.journal_seq;
        let mut replayed = 0usize;
        for entry in to_replay {
            for rec in &entry.records {
                Self::apply_key(
                    &rec.key,
                    rec.is_delete,
                    &mut inodes,
                    &mut dirents,
                    &mut xattrs,
                    &mut alloc,
                    &mut allocated_buckets,
                    &mut next_ino,
                )?;
            }
            max_seq = max_seq.max(entry.seq);
            replayed += 1;
        }
        if !inodes.contains_key(&BCH_ROOT_INO) {
            return Err(BchError::InvalidInode);
        }

        Ok(Self {
            dev,
            sb,
            alloc,
            inodes,
            dirents,
            xattrs,
            allocated_buckets,
            next_ino,
            journal_seq: max_seq,
            meta_anchor: anchor,
            pending_journal: Vec::new(),
            replayed_entries: replayed,
            read_only,
        })
    }

    fn read_sb_region(dev: &D, start_blk: u64) -> Result<Vec<u8>> {
        let mut buf = [0u8; BCH_BLKSIZE];
        dev.read_block(start_blk, &mut buf)?;
        let mut out = buf.to_vec();
        if dev.block_count() > start_blk + 1 {
            dev.read_block(start_blk + 1, &mut buf)?;
            out.extend_from_slice(&buf);
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_key(
        key: &BchBkey,
        is_delete: bool,
        inodes: &mut BTreeMap<u64, InodeRecord>,
        dirents: &mut BTreeMap<u64, BTreeMap<String, (u64, u8)>>,
        xattrs: &mut BTreeMap<(u64, u8, Vec<u8>), Vec<u8>>,
        alloc: &mut BucketAllocator,
        allocated_buckets: &mut BTreeSet<u32>,
        next_ino: &mut u64,
    ) -> Result<()> {
        if key.key_type == BchKeyType::InodeV3 as u8 {
            if is_delete {
                inodes.remove(&key.p.inode);
                dirents.remove(&key.p.inode);
            } else {
                let rec = InodeRecord::decode(&key.payload)?;
                for &pblk in rec.extent_blocks.values() {
                    let bidx = (pblk / u64::from(DEFAULT_BLOCKS_PER_BUCKET)) as u32;
                    if bidx >= FIRST_ALLOC_BUCKET && (bidx as usize) < alloc.buckets.len() {
                        alloc.buckets[bidx as usize].data_type = BucketDataType::User;
                        alloc.buckets[bidx as usize].dirty_blocks = DEFAULT_BLOCKS_PER_BUCKET;
                        allocated_buckets.insert(bidx);
                    }
                }
                *next_ino = (*next_ino).max(rec.ino.saturating_add(1));
                if rec.is_dir() {
                    dirents.entry(rec.ino).or_default();
                }
                inodes.insert(rec.ino, rec);
            }
        } else if key.key_type == BchKeyType::Dirent as u8 {
            if key.payload.len() < 11 {
                return Err(BchError::InvalidDentry);
            }
            let child_ino = u64::from_le_bytes(
                key.payload[0..8]
                    .try_into()
                    .map_err(|_| BchError::InvalidDentry)?,
            );
            let ftype = key.payload[8];
            let nlen = u16::from_le_bytes(
                key.payload[9..11]
                    .try_into()
                    .map_err(|_| BchError::InvalidDentry)?,
            ) as usize;
            if 11 + nlen > key.payload.len() {
                return Err(BchError::InvalidDentry);
            }
            let name = core::str::from_utf8(&key.payload[11..11 + nlen])
                .map(String::from)
                .map_err(|_| BchError::InvalidDentry)?;
            let dir_map = dirents.entry(key.p.inode).or_default();
            if is_delete {
                dir_map.remove(&name);
            } else {
                dir_map.insert(name, (child_ino, ftype));
            }
        } else if key.key_type == BchKeyType::Xattr as u8 {
            if key.payload.len() < 5 {
                return Err(BchError::InvalidXattr);
            }
            let name_index = key.payload[0];
            let klen = u16::from_le_bytes(
                key.payload[1..3]
                    .try_into()
                    .map_err(|_| BchError::InvalidXattr)?,
            ) as usize;
            let vlen = u16::from_le_bytes(
                key.payload[3..5]
                    .try_into()
                    .map_err(|_| BchError::InvalidXattr)?,
            ) as usize;
            if 5 + klen + vlen > key.payload.len() {
                return Err(BchError::InvalidXattr);
            }
            let kbytes = key.payload[5..5 + klen].to_vec();
            let vbytes = key.payload[5 + klen..5 + klen + vlen].to_vec();
            if is_delete {
                xattrs.remove(&(key.p.inode, name_index, kbytes));
            } else {
                xattrs.insert((key.p.inode, name_index, kbytes), vbytes);
            }
        }
        Ok(())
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

    /// Returns a mutable reference to the underlying block device.
    pub fn dev_mut(&mut self) -> &mut D {
        &mut self.dev
    }

    /// Returns the root inode number (`4096`).
    #[inline]
    #[must_use]
    pub const fn root_ino(&self) -> u64 {
        BCH_ROOT_INO
    }

    /// Returns filesystem usage statistics.
    #[must_use]
    pub fn statfs(&self) -> FsStats {
        let total = self.alloc.usable_bytes() / (BCH_BLKSIZE as u64);
        let free = u64::from(self.alloc.free_bucket_count())
            .saturating_mul(u64::from(self.alloc.blocks_per_bucket));
        FsStats {
            block_size: BCH_BLKSIZE as u64,
            blocks: total,
            blocks_free: free.min(total),
            files: self.inodes.len() as u64,
            files_free: u64::MAX.saturating_sub(self.next_ino),
            name_length: 255,
        }
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.read_only {
            Err(BchError::ReadOnly)
        } else {
            Ok(())
        }
    }

    fn record_inode(&mut self, rec: &InodeRecord) -> Result<()> {
        let key = BchBkey::new(
            Bpos {
                inode: rec.ino,
                offset: 0,
                snapshot: 0,
            },
            BchKeyType::InodeV3 as u8,
            0,
            self.journal_seq,
            rec.encode(),
        )?;
        self.pending_journal.push(JsetRecord {
            btree_id: BtreeId::Inodes as u8,
            is_delete: false,
            key,
        });
        Ok(())
    }

    fn find_dentry(&self, dir_ino: u64, name: &str) -> Result<Option<(String, u64, u8)>> {
        let dir = self.inodes.get(&dir_ino).ok_or(BchError::NotFound)?;
        if !dir.is_dir() {
            return Err(BchError::NotADirectory);
        }
        let entries = self.dirents.get(&dir_ino).ok_or(BchError::NotFound)?;
        if let Some(&(ino, ft)) = entries.get(name) {
            return Ok(Some((String::from(name), ino, ft)));
        }
        if dir.casefold {
            for (k, &(ino, ft)) in entries {
                if names_equal(k.as_bytes(), name.as_bytes(), true) {
                    return Ok(Some((k.clone(), ino, ft)));
                }
            }
        }
        Ok(None)
    }

    /// Loads an inode metadata record by inode number.
    pub fn load_inode(&self, ino: u64) -> Result<InodeRecord> {
        self.inodes.get(&ino).cloned().ok_or(BchError::NotFound)
    }

    /// Lists entries in directory `dir_ino` (including `.` and `..`).
    pub fn readdir(&self, dir_ino: u64) -> Result<Vec<DirEntry>> {
        let dir = self.inodes.get(&dir_ino).ok_or(BchError::NotFound)?;
        if !dir.is_dir() {
            return Err(BchError::NotADirectory);
        }
        let mut out = Vec::new();
        out.push(DirEntry {
            name: String::from("."),
            ino: dir_ino,
            file_type: BCH_FT_DIR,
        });
        out.push(DirEntry {
            name: String::from(".."),
            ino: dir.pino,
            file_type: BCH_FT_DIR,
        });
        if let Some(entries) = self.dirents.get(&dir_ino) {
            for (name, &(ino, file_type)) in entries {
                out.push(DirEntry {
                    name: name.clone(),
                    ino,
                    file_type,
                });
            }
        }
        Ok(out)
    }

    /// Resolves `name` inside directory `dir_ino`, returning `(child_ino, file_type)`.
    pub fn lookup(&self, dir_ino: u64, name: &str) -> Result<(u64, u8)> {
        if name == "." {
            return Ok((dir_ino, BCH_FT_DIR));
        }
        if name == ".." {
            let dir = self.inodes.get(&dir_ino).ok_or(BchError::NotFound)?;
            return Ok((dir.pino, BCH_FT_DIR));
        }
        self.find_dentry(dir_ino, name)?
            .map(|(_, ino, ft)| (ino, ft))
            .ok_or(BchError::NotFound)
    }

    fn insert_dentry(&mut self, dir_ino: u64, name: &str, child_ino: u64, ftype: u8) -> Result<()> {
        if !is_valid_name(name.as_bytes()) {
            return Err(BchError::InvalidName);
        }
        if self.find_dentry(dir_ino, name)?.is_some() {
            return Err(BchError::AlreadyExists);
        }
        let dir = self.inodes.get(&dir_ino).ok_or(BchError::NotFound)?;
        let hash = dentry_hash(dir_ino, 0, name.as_bytes(), dir.casefold);
        let mut payload = Vec::with_capacity(11 + name.len());
        payload.extend_from_slice(&child_ino.to_le_bytes());
        payload.push(ftype);
        payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
        payload.extend_from_slice(name.as_bytes());
        let key = BchBkey::new(
            Bpos {
                inode: dir_ino,
                offset: hash,
                snapshot: 0,
            },
            BchKeyType::Dirent as u8,
            0,
            self.journal_seq,
            payload,
        )?;
        self.dirents
            .entry(dir_ino)
            .or_default()
            .insert(String::from(name), (child_ino, ftype));
        self.pending_journal.push(JsetRecord {
            btree_id: BtreeId::Dirents as u8,
            is_delete: false,
            key,
        });
        Ok(())
    }

    fn remove_dentry(&mut self, dir_ino: u64, name: &str) -> Result<(u64, u8)> {
        let Some((actual_name, child_ino, ftype)) = self.find_dentry(dir_ino, name)? else {
            return Err(BchError::NotFound);
        };
        let dir = self.inodes.get(&dir_ino).ok_or(BchError::NotFound)?;
        let hash = dentry_hash(dir_ino, 0, actual_name.as_bytes(), dir.casefold);
        let mut payload = Vec::with_capacity(11 + actual_name.len());
        payload.extend_from_slice(&child_ino.to_le_bytes());
        payload.push(ftype);
        payload.extend_from_slice(&(actual_name.len() as u16).to_le_bytes());
        payload.extend_from_slice(actual_name.as_bytes());
        let key = BchBkey::new(
            Bpos {
                inode: dir_ino,
                offset: hash,
                snapshot: 0,
            },
            BchKeyType::Dirent as u8,
            0,
            self.journal_seq,
            payload,
        )?;
        if let Some(m) = self.dirents.get_mut(&dir_ino) {
            m.remove(&actual_name);
        }
        self.pending_journal.push(JsetRecord {
            btree_id: BtreeId::Dirents as u8,
            is_delete: true,
            key,
        });
        Ok((child_ino, ftype))
    }

    /// Creates a regular file inside `parent_ino` and returns its inode number.
    pub fn create_file(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64> {
        self.create_typed(parent_ino, name, S_IFREG | (mode & 0o7777), false)
    }

    /// Creates a subdirectory inside `parent_ino` and returns its inode number.
    pub fn mkdir(&mut self, parent_ino: u64, name: &str, mode: u16) -> Result<u64> {
        let cf = self
            .inodes
            .get(&parent_ino)
            .ok_or(BchError::NotFound)?
            .casefold;
        self.create_typed(parent_ino, name, S_IFDIR | (mode & 0o7777), cf)
    }

    /// Enables or disables ASCII casefolding on an empty directory.
    pub fn set_dir_casefold(&mut self, dir_ino: u64, enable: bool) -> Result<()> {
        self.ensure_writable()?;
        let rec = self.inodes.get_mut(&dir_ino).ok_or(BchError::NotFound)?;
        if !rec.is_dir() {
            return Err(BchError::NotADirectory);
        }
        rec.casefold = enable;
        let snapshot = rec.clone();
        self.record_inode(&snapshot)
    }

    fn create_typed(
        &mut self,
        parent_ino: u64,
        name: &str,
        mode: u16,
        casefold: bool,
    ) -> Result<u64> {
        self.ensure_writable()?;
        if !is_valid_name(name.as_bytes()) {
            return Err(BchError::InvalidName);
        }
        let parent = self.inodes.get(&parent_ino).ok_or(BchError::NotFound)?;
        if !parent.is_dir() {
            return Err(BchError::NotADirectory);
        }
        if self.find_dentry(parent_ino, name)?.is_some() {
            return Err(BchError::AlreadyExists);
        }
        let ino = self.next_ino;
        self.next_ino = self.next_ino.checked_add(1).ok_or(BchError::NoSpace)?;
        let is_dir = (mode & S_IFMT) == S_IFDIR;
        let rec = InodeRecord {
            ino,
            mode,
            uid: 0,
            gid: 0,
            nlinks: if is_dir { 2 } else { 1 },
            pino: parent_ino,
            size: 0,
            blocks: 0,
            casefold,
            atime: 0,
            mtime: 0,
            ctime: 0,
            symlink_target: String::new(),
            extent_blocks: BTreeMap::new(),
        };
        let ftype = rec.ftype();
        self.inodes.insert(ino, rec.clone());
        if is_dir {
            self.dirents.insert(ino, BTreeMap::new());
            if let Some(p) = self.inodes.get_mut(&parent_ino) {
                p.nlinks = p.nlinks.saturating_add(1);
                let psnap = p.clone();
                self.record_inode(&psnap)?;
            }
        }
        self.insert_dentry(parent_ino, name, ino, ftype)?;
        self.record_inode(&rec)?;
        Ok(ino)
    }

    /// Creates a symbolic link in `parent_ino` pointing to `target`.
    pub fn symlink(&mut self, parent_ino: u64, name: &str, target: &str) -> Result<u64> {
        let ino = self.create_typed(parent_ino, name, S_IFLNK | 0o777, false)?;
        let rec = self.inodes.get_mut(&ino).ok_or(BchError::NotFound)?;
        rec.symlink_target = String::from(target);
        rec.size = target.len() as u64;
        let snap = rec.clone();
        self.record_inode(&snap)?;
        Ok(ino)
    }

    /// Reads the target string of a symbolic link.
    pub fn readlink(&self, ino: u64) -> Result<String> {
        let rec = self.inodes.get(&ino).ok_or(BchError::NotFound)?;
        if !rec.is_symlink() {
            return Err(BchError::InvalidInode);
        }
        Ok(rec.symlink_target.clone())
    }

    /// Adds a hard link to non-directory inode `target_ino` in `parent_ino`.
    pub fn link(&mut self, parent_ino: u64, name: &str, target_ino: u64) -> Result<()> {
        self.ensure_writable()?;
        let target = self.inodes.get(&target_ino).ok_or(BchError::NotFound)?;
        if target.is_dir() {
            return Err(BchError::IsDirectory);
        }
        let ftype = target.ftype();
        self.insert_dentry(parent_ino, name, target_ino, ftype)?;
        let rec = self.inodes.get_mut(&target_ino).ok_or(BchError::NotFound)?;
        rec.nlinks = rec.nlinks.saturating_add(1);
        let snap = rec.clone();
        self.record_inode(&snap)
    }

    /// Unlinks a non-directory entry from `parent_ino`, freeing its buckets when `nlinks == 0`.
    pub fn unlink(&mut self, parent_ino: u64, name: &str) -> Result<()> {
        self.ensure_writable()?;
        let Some((_, child_ino, ftype)) = self.find_dentry(parent_ino, name)? else {
            return Err(BchError::NotFound);
        };
        if ftype == BCH_FT_DIR {
            return Err(BchError::IsDirectory);
        }
        self.remove_dentry(parent_ino, name)?;
        self.drop_link(child_ino)
    }

    /// Removes an empty subdirectory from `parent_ino`.
    pub fn rmdir(&mut self, parent_ino: u64, name: &str) -> Result<()> {
        self.ensure_writable()?;
        let Some((_, child_ino, ftype)) = self.find_dentry(parent_ino, name)? else {
            return Err(BchError::NotFound);
        };
        if ftype != BCH_FT_DIR {
            return Err(BchError::NotADirectory);
        }
        if let Some(children) = self.dirents.get(&child_ino)
            && !children.is_empty()
        {
            return Err(BchError::DirectoryNotEmpty);
        }
        self.remove_dentry(parent_ino, name)?;
        self.inodes.remove(&child_ino);
        self.dirents.remove(&child_ino);
        if let Some(p) = self.inodes.get_mut(&parent_ino) {
            p.nlinks = p.nlinks.saturating_sub(1);
            let psnap = p.clone();
            self.record_inode(&psnap)?;
        }
        Ok(())
    }

    fn drop_link(&mut self, ino: u64) -> Result<()> {
        let mut remove_now = false;
        if let Some(rec) = self.inodes.get_mut(&ino) {
            rec.nlinks = rec.nlinks.saturating_sub(1);
            if rec.nlinks == 0 {
                remove_now = true;
            } else {
                let snap = rec.clone();
                self.record_inode(&snap)?;
            }
        }
        if remove_now && let Some(rec) = self.inodes.remove(&ino) {
            for &pblk in rec.extent_blocks.values() {
                let bidx = (pblk / u64::from(DEFAULT_BLOCKS_PER_BUCKET)) as u32;
                if self.allocated_buckets.remove(&bidx) {
                    let _ = self.alloc.free_bucket(bidx);
                }
            }
            self.xattrs.retain(|&(xino, _, _), _| xino != ino);
            let del_key = BchBkey::new(
                Bpos {
                    inode: ino,
                    offset: 0,
                    snapshot: 0,
                },
                BchKeyType::InodeV3 as u8,
                0,
                self.journal_seq,
                Vec::new(),
            )?;
            self.pending_journal.push(JsetRecord {
                btree_id: BtreeId::Inodes as u8,
                is_delete: true,
                key: del_key,
            });
        }
        Ok(())
    }

    /// Renames `old_parent/old_name` to `new_parent/new_name` with type and cycle guards.
    pub fn rename(
        &mut self,
        old_parent: u64,
        old_name: &str,
        new_parent: u64,
        new_name: &str,
    ) -> Result<()> {
        self.ensure_writable()?;
        if !is_valid_name(old_name.as_bytes()) || !is_valid_name(new_name.as_bytes()) {
            return Err(BchError::InvalidName);
        }
        let Some((_, src_ino, src_ft)) = self.find_dentry(old_parent, old_name)? else {
            return Err(BchError::NotFound);
        };
        if old_parent == new_parent && old_name == new_name {
            return Ok(());
        }
        if src_ft == BCH_FT_DIR {
            // Bounded ancestor walk rejecting moves into self or any descendant.
            let mut cur = new_parent;
            let mut depth = 0usize;
            loop {
                if cur == src_ino {
                    return Err(BchError::InvalidName);
                }
                if cur == BCH_ROOT_INO {
                    break;
                }
                if depth >= MAX_RENAME_DEPTH {
                    return Err(BchError::NodeCycle);
                }
                let node = self.inodes.get(&cur).ok_or(BchError::NotFound)?;
                if node.pino == cur {
                    break;
                }
                cur = node.pino;
                depth += 1;
            }
        }
        if let Some((_, dst_ino, dst_ft)) = self.find_dentry(new_parent, new_name)? {
            if dst_ino == src_ino {
                return Ok(());
            }
            if src_ft == BCH_FT_DIR && dst_ft != BCH_FT_DIR {
                return Err(BchError::NotADirectory);
            }
            if src_ft != BCH_FT_DIR && dst_ft == BCH_FT_DIR {
                return Err(BchError::IsDirectory);
            }
            if dst_ft == BCH_FT_DIR {
                self.rmdir(new_parent, new_name)?;
            } else {
                self.unlink(new_parent, new_name)?;
            }
        }
        self.remove_dentry(old_parent, old_name)?;
        self.insert_dentry(new_parent, new_name, src_ino, src_ft)?;
        if src_ft == BCH_FT_DIR
            && let Some(rec) = self.inodes.get_mut(&src_ino)
        {
            rec.pino = new_parent;
            let snap = rec.clone();
            self.record_inode(&snap)?;
        }
        Ok(())
    }

    /// Reads bytes from regular file `ino` starting at `offset` (sparse holes read as zeros).
    pub fn read_at(&self, ino: u64, offset: u64, out: &mut [u8]) -> Result<usize> {
        let rec = self.inodes.get(&ino).ok_or(BchError::NotFound)?;
        if rec.is_dir() {
            return Err(BchError::IsDirectory);
        }
        if offset >= rec.size || out.is_empty() {
            return Ok(0);
        }
        let max_len = (rec.size - offset).min(out.len() as u64) as usize;
        let mut done = 0usize;
        let mut blk = [0u8; BCH_BLKSIZE];
        while done < max_len {
            let cur_off = offset + done as u64;
            let lbn = cur_off / (BCH_BLKSIZE as u64);
            let boff = (cur_off % (BCH_BLKSIZE as u64)) as usize;
            let chunk = (max_len - done).min(BCH_BLKSIZE - boff);
            if let Some(&pblk) = rec.extent_blocks.get(&lbn) {
                self.dev.read_block(pblk, &mut blk)?;
                out[done..done + chunk].copy_from_slice(&blk[boff..boff + chunk]);
            } else {
                out[done..done + chunk].fill(0);
            }
            done += chunk;
        }
        Ok(done)
    }

    /// Writes bytes to regular file `ino` starting at `offset` using COW bucket allocation.
    pub fn write_at(&mut self, ino: u64, offset: u64, data: &[u8]) -> Result<usize> {
        self.ensure_writable()?;
        if data.is_empty() {
            return Ok(0);
        }
        let mut rec = self.inodes.get(&ino).cloned().ok_or(BchError::NotFound)?;
        if rec.is_dir() {
            return Err(BchError::IsDirectory);
        }
        let mut done = 0usize;
        let mut blk = [0u8; BCH_BLKSIZE];
        while done < data.len() {
            let cur_off = offset
                .checked_add(done as u64)
                .ok_or(BchError::BoundsOverflow)?;
            let lbn = cur_off / (BCH_BLKSIZE as u64);
            let boff = (cur_off % (BCH_BLKSIZE as u64)) as usize;
            let chunk = (data.len() - done).min(BCH_BLKSIZE - boff);
            if let Some(&existing_blk) = rec.extent_blocks.get(&lbn) {
                self.dev.read_block(existing_blk, &mut blk)?;
                blk[boff..boff + chunk].copy_from_slice(&data[done..done + chunk]);
                self.dev.write_block(existing_blk, &blk)?;
            } else {
                let (bidx, _gen, start_blk) = self.alloc.alloc_bucket(BucketDataType::User)?;
                self.allocated_buckets.insert(bidx);
                blk.fill(0);
                blk[boff..boff + chunk].copy_from_slice(&data[done..done + chunk]);
                self.dev.write_block(start_blk, &blk)?;
                rec.extent_blocks.insert(lbn, start_blk);
                rec.blocks = rec.extent_blocks.len() as u64;
            }
            done += chunk;
        }
        let new_end = offset
            .checked_add(data.len() as u64)
            .ok_or(BchError::BoundsOverflow)?;
        if new_end > rec.size {
            rec.size = new_end;
        }
        self.record_inode(&rec)?;
        self.inodes.insert(ino, rec);
        Ok(done)
    }

    /// Truncates or extends regular file `ino` to `new_size` bytes.
    pub fn truncate(&mut self, ino: u64, new_size: u64) -> Result<()> {
        self.ensure_writable()?;
        let mut rec = self.inodes.get(&ino).cloned().ok_or(BchError::NotFound)?;
        if rec.is_dir() {
            return Err(BchError::IsDirectory);
        }
        if new_size < rec.size {
            let keep_blks = new_size.div_ceil(BCH_BLKSIZE as u64);
            let to_free: Vec<(u64, u64)> = rec
                .extent_blocks
                .range(keep_blks..)
                .map(|(&k, &v)| (k, v))
                .collect();
            for (lbn, pblk) in to_free {
                rec.extent_blocks.remove(&lbn);
                let bidx = (pblk / u64::from(DEFAULT_BLOCKS_PER_BUCKET)) as u32;
                if self.allocated_buckets.remove(&bidx) {
                    let _ = self.alloc.free_bucket(bidx);
                }
            }
            let tail = (new_size % (BCH_BLKSIZE as u64)) as usize;
            if tail != 0
                && let Some(&pblk) = rec.extent_blocks.get(&(keep_blks - 1))
            {
                let mut blk = [0u8; BCH_BLKSIZE];
                self.dev.read_block(pblk, &mut blk)?;
                blk[tail..].fill(0);
                self.dev.write_block(pblk, &blk)?;
            }
            rec.blocks = rec.extent_blocks.len() as u64;
        }
        rec.size = new_size;
        self.record_inode(&rec)?;
        self.inodes.insert(ino, rec);
        Ok(())
    }

    /// Reads an extended attribute value from `ino`.
    pub fn get_xattr(&self, ino: u64, name_index: u8, key: &[u8]) -> Result<Vec<u8>> {
        if !self.inodes.contains_key(&ino) {
            return Err(BchError::NotFound);
        }
        self.xattrs
            .get(&(ino, name_index, key.to_vec()))
            .cloned()
            .ok_or(BchError::NotFound)
    }

    /// Lists all extended attributes stored on `ino`.
    pub fn list_xattrs(&self, ino: u64) -> Result<Vec<XattrTuple>> {
        if !self.inodes.contains_key(&ino) {
            return Err(BchError::NotFound);
        }
        let mut out = Vec::new();
        for (&(xino, idx, ref k), v) in &self.xattrs {
            if xino == ino {
                out.push((idx, k.clone(), v.clone()));
            }
        }
        Ok(out)
    }

    /// Sets an extended attribute on `ino`.
    pub fn set_xattr(&mut self, ino: u64, name_index: u8, key: &[u8], value: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        if !self.inodes.contains_key(&ino) {
            return Err(BchError::NotFound);
        }
        if key.is_empty() || key.len() > 255 || value.len() > u16::MAX as usize {
            return Err(BchError::InvalidXattr);
        }
        let mut payload = Vec::with_capacity(5 + key.len() + value.len());
        payload.push(name_index);
        payload.extend_from_slice(&(key.len() as u16).to_le_bytes());
        payload.extend_from_slice(&(value.len() as u16).to_le_bytes());
        payload.extend_from_slice(key);
        payload.extend_from_slice(value);
        let bkey = BchBkey::new(
            Bpos {
                inode: ino,
                offset: dentry_hash(ino, u64::from(name_index), key, false),
                snapshot: 0,
            },
            BchKeyType::Xattr as u8,
            0,
            self.journal_seq,
            payload,
        )?;
        self.xattrs
            .insert((ino, name_index, key.to_vec()), value.to_vec());
        self.pending_journal.push(JsetRecord {
            btree_id: BtreeId::Xattrs as u8,
            is_delete: false,
            key: bkey,
        });
        Ok(())
    }

    /// Removes an extended attribute from `ino`.
    pub fn remove_xattr(&mut self, ino: u64, name_index: u8, key: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        if !self.inodes.contains_key(&ino) {
            return Err(BchError::NotFound);
        }
        if self
            .xattrs
            .remove(&(ino, name_index, key.to_vec()))
            .is_none()
        {
            return Err(BchError::NotFound);
        }
        let mut payload = Vec::with_capacity(5 + key.len());
        payload.push(name_index);
        payload.extend_from_slice(&(key.len() as u16).to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes());
        payload.extend_from_slice(key);
        let bkey = BchBkey::new(
            Bpos {
                inode: ino,
                offset: dentry_hash(ino, u64::from(name_index), key, false),
                snapshot: 0,
            },
            BchKeyType::Xattr as u8,
            0,
            self.journal_seq,
            payload,
        )?;
        self.pending_journal.push(JsetRecord {
            btree_id: BtreeId::Xattrs as u8,
            is_delete: true,
            key: bkey,
        });
        Ok(())
    }

    /// Appends pending mutations as CRC32C-verified 4 KiB journal entries and flushes storage.
    pub fn fsync(&mut self, _ino: u64) -> Result<()> {
        self.ensure_writable()?;
        if !self.pending_journal.is_empty() {
            let records = self.pending_journal.clone();
            let mut offset = 0usize;
            let mut next_seq = self.journal_seq;
            while offset < records.len() {
                let mut batch = Vec::new();
                let mut bytes_used = crate::journal::JSET_HDR_SIZE;
                while offset < records.len() && batch.len() < MAX_JOURNAL_REPLAY_ENTRIES {
                    let key_len = records[offset]
                        .key
                        .encoded_len()
                        .ok_or(BchError::BoundsOverflow)?;
                    let rec_len = 4usize
                        .checked_add(key_len)
                        .ok_or(BchError::BoundsOverflow)?;
                    if bytes_used
                        .checked_add(rec_len)
                        .is_none_or(|n| n > BCH_BLKSIZE)
                    {
                        if batch.is_empty() {
                            return Err(BchError::InvalidJournal);
                        }
                        break;
                    }
                    bytes_used += rec_len;
                    batch.push(records[offset].clone());
                    offset += 1;
                }
                next_seq = next_seq.checked_add(1).ok_or(BchError::BoundsOverflow)?;
                let entry = JsetEntry {
                    seq: next_seq,
                    last_seq: self.meta_anchor.journal_seq,
                    version: 1,
                    flags: 0,
                    records: batch,
                };
                let encoded = entry.encode()?;
                if encoded.len() != BCH_BLKSIZE {
                    return Err(BchError::InvalidJournal);
                }
                let slot = next_seq % JOURNAL_RING_BLOCKS;
                let blk: [u8; BCH_BLKSIZE] =
                    encoded.try_into().map_err(|_| BchError::InvalidJournal)?;
                self.dev.write_block(JOURNAL_START_BLK + slot, &blk)?;
            }
            self.dev.flush()?;
            self.journal_seq = next_seq;
            self.pending_journal.clear();
            return Ok(());
        }
        self.dev.flush()
    }

    /// Writes a new COW metadata snapshot `BtreeNode`, updates both `bch_sb` superblock
    /// copies with bumped `seq` and CRC32C, flushes storage, and issues bucket discards.
    pub fn sync_checkpoint(&mut self, _clean_umount: bool) -> Result<()> {
        self.ensure_writable()?;
        let next_seq = self
            .journal_seq
            .checked_add(1)
            .ok_or(BchError::BoundsOverflow)?;

        let mut node = BtreeNode::new_leaf(BtreeId::Inodes as u8, next_seq);
        let mut synthetic_off = 0u64;
        for rec in self.inodes.values() {
            node.upsert(BchBkey::new(
                Bpos {
                    inode: rec.ino,
                    offset: synthetic_off,
                    snapshot: 0,
                },
                BchKeyType::InodeV3 as u8,
                0,
                next_seq,
                rec.encode(),
            )?)?;
            synthetic_off = synthetic_off.saturating_add(1);
        }
        for (&dir_ino, entries) in &self.dirents {
            for (name, &(child_ino, ftype)) in entries {
                let mut payload = Vec::with_capacity(11 + name.len());
                payload.extend_from_slice(&child_ino.to_le_bytes());
                payload.push(ftype);
                payload.extend_from_slice(&(name.len() as u16).to_le_bytes());
                payload.extend_from_slice(name.as_bytes());
                node.upsert(BchBkey::new(
                    Bpos {
                        inode: dir_ino,
                        offset: synthetic_off,
                        snapshot: 0,
                    },
                    BchKeyType::Dirent as u8,
                    0,
                    next_seq,
                    payload,
                )?)?;
                synthetic_off = synthetic_off.saturating_add(1);
            }
        }
        for (&(ino, idx, ref k), v) in &self.xattrs {
            let mut payload = Vec::with_capacity(5 + k.len() + v.len());
            payload.push(idx);
            payload.extend_from_slice(&(k.len() as u16).to_le_bytes());
            payload.extend_from_slice(&(v.len() as u16).to_le_bytes());
            payload.extend_from_slice(k);
            payload.extend_from_slice(v);
            node.upsert(BchBkey::new(
                Bpos {
                    inode: ino,
                    offset: synthetic_off,
                    snapshot: 0,
                },
                BchKeyType::Xattr as u8,
                0,
                next_seq,
                payload,
            )?)?;
            synthetic_off = synthetic_off.saturating_add(1);
        }

        let encoded = node.encode()?;
        let blocks_needed = (encoded.len() / BCH_BLKSIZE) as u64;
        if blocks_needed > u64::from(self.alloc.blocks_per_bucket) {
            return Err(BchError::NoSpace);
        }
        let (new_bucket, _gen, start_blk) = self.alloc.alloc_bucket(BucketDataType::Btree)?;
        let mut blk = [0u8; BCH_BLKSIZE];
        for i in 0..blocks_needed {
            let off = (i as usize) * BCH_BLKSIZE;
            blk.copy_from_slice(&encoded[off..off + BCH_BLKSIZE]);
            if let Err(err) = self.dev.write_block(start_blk + i, &blk) {
                let _ = self.alloc.free_bucket(new_bucket);
                return Err(err);
            }
        }

        let old_bucket = self.meta_anchor.meta_bucket;
        let anchor = MetaAnchor {
            meta_blk: start_blk,
            meta_len: encoded.len() as u64,
            meta_bucket: new_bucket,
            journal_seq: next_seq,
        };
        let payload = anchor.encode().to_vec();
        let mut next_sb = self.sb.clone();
        next_sb
            .fields
            .retain(|f| f.field_type != SB_FIELD_ELYSIA_META);
        next_sb.fields.push(SbField {
            field_type: SB_FIELD_ELYSIA_META,
            u64s: 1 + (payload.len() as u32) / 8,
            payload,
        });
        next_sb.seq = next_sb.seq.saturating_add(1);

        next_sb.offset = BCH_SB_SECTOR;
        let primary = next_sb.encode()?;
        for (i, chunk) in primary.as_chunks::<BCH_BLKSIZE>().0.iter().enumerate() {
            if let Err(err) = self.dev.write_block(SB_PRIMARY_BLK + i as u64, chunk) {
                let _ = self.alloc.free_bucket(new_bucket);
                return Err(err);
            }
        }
        next_sb.offset = BCH_SB_BACKUP_SECTOR;
        let backup = next_sb.encode()?;
        for (i, chunk) in backup.as_chunks::<BCH_BLKSIZE>().0.iter().enumerate() {
            if let Err(err) = self.dev.write_block(SB_BACKUP_BLK + i as u64, chunk) {
                let _ = self.alloc.free_bucket(new_bucket);
                return Err(err);
            }
        }
        next_sb.offset = BCH_SB_SECTOR;

        if let Err(err) = self.dev.flush() {
            let _ = self.alloc.free_bucket(new_bucket);
            return Err(err);
        }
        self.sb = next_sb;
        self.journal_seq = next_seq;
        self.pending_journal.clear();
        self.allocated_buckets.insert(new_bucket);
        if old_bucket >= FIRST_ALLOC_BUCKET && self.allocated_buckets.remove(&old_bucket) {
            let _ = self.alloc.free_bucket(old_bucket);
        }
        self.meta_anchor = anchor;

        let discards = self.alloc.take_discards();
        for range in discards {
            let _ = self.dev.discard(range.start_blk, range.len_blks);
        }
        Ok(())
    }
}
