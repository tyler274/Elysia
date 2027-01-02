// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 52 Track 52A (DAB-3716, DAB-3707).
//! Single-writer transactional native XFS v5 mount (`RootVolume`).
//!
//! Wraps `DiskXfs<recovery::View<D>>` so ordinary `DiskXfs<D>` callers stay
//! unaffected while native Linux v5 images gain bounded undo records,
//! pre-commit inode/ownership validation, bounded open-inode pinning, and
//! explicit shutdown semantics on ambiguous I/O failures.

use super::*;
use crate::recovery;

type Result<T> = core::result::Result<T, XfsError>;

/// Maximum distinct open inodes pinned simultaneously by [`RootVolume`].
pub const MAX_PINNED_INODES: usize = 4_096;
/// Maximum AG undo records retained during a single transaction.
pub const MAX_UNDO_RECORDS: usize = 256;
/// Maximum aggregate byte budget for undo records in one transaction (1 MiB).
pub const MAX_UNDO_BYTES: usize = 1024 * 1024;
/// Default staged data and metadata byte budget (64 MiB).
const DEFAULT_STAGING_LIMIT: usize = 64 * 1024 * 1024;

/// Compact bounded undo record for a single modified allocation group.
#[derive(Debug, Clone)]
struct AgUndo {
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
    free_runs: Vec<(u64, u64)>,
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

impl AgUndo {
    fn capture(ag: &AgState, budget_left: usize) -> Result<(Self, usize)> {
        let base_bytes = core::mem::size_of::<Self>();
        let fl_bytes = ag
            .fl_blocks
            .len()
            .checked_mul(core::mem::size_of::<u32>())
            .ok_or(XfsError::Overflow)?;
        let free_bytes = ag
            .free_tree
            .runs()
            .len()
            .checked_mul(core::mem::size_of::<(u64, u64)>())
            .ok_or(XfsError::Overflow)?;
        let ino_bytes = ag
            .inobt_recs
            .len()
            .checked_mul(core::mem::size_of::<InobtRec>())
            .ok_or(XfsError::Overflow)?;
        let total = base_bytes
            .checked_add(fl_bytes)
            .and_then(|v| v.checked_add(free_bytes))
            .and_then(|v| v.checked_add(ino_bytes))
            .ok_or(XfsError::Overflow)?;
        if total > budget_left {
            return Err(XfsError::NoSpace);
        }
        let mut fl_blocks = Vec::new();
        fl_blocks
            .try_reserve_exact(ag.fl_blocks.len())
            .map_err(|_| XfsError::NoSpace)?;
        fl_blocks.extend_from_slice(&ag.fl_blocks);
        let mut free_runs = Vec::new();
        free_runs
            .try_reserve_exact(ag.free_tree.runs().len())
            .map_err(|_| XfsError::NoSpace)?;
        free_runs.extend_from_slice(ag.free_tree.runs());
        let mut inobt_recs = Vec::new();
        inobt_recs
            .try_reserve_exact(ag.inobt_recs.len())
            .map_err(|_| XfsError::NoSpace)?;
        inobt_recs.extend_from_slice(&ag.inobt_recs);
        Ok((
            Self {
                seqno: ag.seqno,
                length: ag.length,
                bnoroot: ag.bnoroot,
                cntroot: ag.cntroot,
                bnolevel: ag.bnolevel,
                cntlevel: ag.cntlevel,
                flfirst: ag.flfirst,
                fllast: ag.fllast,
                flcount: ag.flcount,
                fl_blocks,
                free_runs,
                inobt_root: ag.inobt_root,
                inobt_level: ag.inobt_level,
                finobt_root: ag.finobt_root,
                finobt_level: ag.finobt_level,
                inobt_recs,
                icount: ag.icount,
                ifree: ag.ifree,
                newino: ag.newino,
                dirino: ag.dirino,
                btreeblks: ag.btreeblks,
            },
            total,
        ))
    }

    fn apply_to(self, ag: &mut AgState) -> Result<()> {
        let mut free_tree = FreeExtentTree::new(0, 0);
        for (start, len) in self.free_runs {
            free_tree.free(start, len)?;
        }
        ag.seqno = self.seqno;
        ag.length = self.length;
        ag.bnoroot = self.bnoroot;
        ag.cntroot = self.cntroot;
        ag.bnolevel = self.bnolevel;
        ag.cntlevel = self.cntlevel;
        ag.flfirst = self.flfirst;
        ag.fllast = self.fllast;
        ag.flcount = self.flcount;
        ag.fl_blocks = self.fl_blocks;
        ag.free_tree = free_tree;
        ag.inobt_root = self.inobt_root;
        ag.inobt_level = self.inobt_level;
        ag.finobt_root = self.finobt_root;
        ag.finobt_level = self.finobt_level;
        ag.inobt_recs = self.inobt_recs;
        ag.icount = self.icount;
        ag.ifree = self.ifree;
        ag.newino = self.newino;
        ag.dirino = self.dirino;
        ag.btreeblks = self.btreeblks;
        Ok(())
    }
}

/// Bounded collection of per-AG undo records for one active transaction.
#[derive(Debug, Default)]
struct UndoLog {
    entries: BTreeMap<usize, AgUndo>,
    used_bytes: usize,
    max_records: usize,
    max_bytes: usize,
}

impl UndoLog {
    fn new(max_records: usize, max_bytes: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            used_bytes: 0,
            max_records,
            max_bytes,
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.used_bytes = 0;
    }

    fn record_all(&mut self, ags: &[AgState]) -> Result<()> {
        if ags.len() > self.max_records {
            return Err(XfsError::NoSpace);
        }
        // Snapshot every AG atomically before the first mutation so cross-AG
        // fallbacks (`alloc_blocks_any_ag`, `alloc_inode`, `free_*`) can never
        // leave an unrecorded AG diverged on rollback.
        let mut staged = BTreeMap::new();
        let mut next_bytes = self.used_bytes;
        for (idx, ag) in ags.iter().enumerate() {
            if self.entries.contains_key(&idx) {
                continue;
            }
            let budget_left = self
                .max_bytes
                .checked_sub(next_bytes)
                .ok_or(XfsError::NoSpace)?;
            let (undo, cost) = AgUndo::capture(ag, budget_left)?;
            next_bytes = next_bytes.checked_add(cost).ok_or(XfsError::Overflow)?;
            staged.insert(idx, undo);
        }
        self.used_bytes = next_bytes;
        self.entries.extend(staged);
        Ok(())
    }

    fn rollback(&mut self, ags: &mut Vec<AgState>, old_len: usize) -> Result<()> {
        let entries = core::mem::take(&mut self.entries);
        self.used_bytes = 0;
        for (idx, undo) in entries {
            let ag = ags.get_mut(idx).ok_or(XfsError::InvalidGeometry)?;
            undo.apply_to(ag)?;
        }
        ags.truncate(old_len);
        Ok(())
    }
}

/// Single-writer transactional native XFS v5 volume backed by `recovery::View`.
pub struct RootVolume<D: XfsBlockDevice> {
    fs: Option<DiskXfs<recovery::View<D>>>,
    pins: BTreeMap<u64, u32>,
    staging_limit: usize,
    undo: UndoLog,
}

/// Scoped transaction handle. Any error aborts the entire transaction even if
/// the caller discards the error value returned by an individual operation.
pub struct Edit<'a, D: XfsBlockDevice> {
    fs: &'a mut DiskXfs<recovery::View<D>>,
    undo: &'a mut UndoLog,
    touched_inodes: BTreeSet<u64>,
    failure: Option<XfsError>,
}

impl<D: XfsBlockDevice> RootVolume<D> {
    /// Mounts a native Linux XFS v5 image, validates geometry, quotas, realtime
    /// metadata, deferred recovery intents, and AG invariants before opening
    /// transactional writes.
    ///
    /// # Errors
    /// Returns [`XfsError`] if the image is not native v5, fails CRC/geometry/
    /// ownership/invariant checks, or has unsupported unfinished deferred intents.
    pub fn mount(dev: D) -> Result<Self> {
        let mut sb_buf = [0u8; XFS_SB_SECTOR_SIZE];
        dev.read_bytes(0, &mut sb_buf)?;
        let mut sb = decode_sb_strict(&sb_buf)?;
        sb.features_compat = read_be_u32(&sb_buf, 208);
        sb.features_ro_compat = read_be_u32(&sb_buf, 212);
        sb.features_incompat = read_be_u32(&sb_buf, 216);

        let view = recovery::View::open(dev, sb, &sb_buf)?;
        if !view.native {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut fs = DiskXfs::mount_with_log(view, false)?;
        fs.dev.prepare_recovery(fs.sb, &fs.sb_raw)?;
        fs.check_root_profile()?;
        if !fs.dev.pending().is_empty() {
            let mut ledger = owners::Owners::with_ag_count(fs.ags.len())?;
            let pending: Vec<recovery::Pending> = fs.dev.pending().to_vec();
            for ag in &fs.ags {
                let mut nodes = BTreeSet::new();
                nodes.insert(ag.bnoroot);
                nodes.insert(ag.cntroot);
                nodes.insert(ag.inobt_root);
                if fs.has_finobt && ag.finobt_root != 0 && ag.finobt_root != NULLAGBLOCK {
                    nodes.insert(ag.finobt_root);
                }
                let ag_ranges: Vec<recovery::Pending> = pending
                    .iter()
                    .copied()
                    .filter(|r| (r.start >> fs.agblklog) == u64::from(ag.seqno))
                    .collect();
                if !ag_ranges.is_empty() {
                    ledger.check_deferred(&fs, ag, &nodes, &ag_ranges)?;
                }
            }
            // Full deferred rmapbt/refcntbt tree repacking is not yet enabled;
            // refuse before submitting any home-block or journal writes.
            return Err(XfsError::UnsupportedVersion);
        }
        fs.dev.inner.flush()?;
        let batch = fs.dev.begin(fs.sb, &fs.sb_raw, true)?;
        if !batch.deferred.is_empty() {
            return Err(XfsError::UnsupportedVersion);
        }
        fs.read_only = false;
        Ok(Self {
            fs: Some(fs),
            pins: BTreeMap::new(),
            staging_limit: DEFAULT_STAGING_LIMIT,
            undo: UndoLog::new(MAX_UNDO_RECORDS, MAX_UNDO_BYTES),
        })
    }

    /// Returns the mounted filesystem superblock.
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidLogRecord`] if the volume is shut down.
    pub fn superblock(&self) -> Result<&Superblock> {
        Ok(self.inner_fs()?.superblock())
    }

    /// Returns filesystem-level statistics (`statfs`).
    ///
    /// # Errors
    /// Returns [`XfsError::InvalidLogRecord`] if the volume is shut down.
    pub fn statfs(&self) -> Result<DiskStatFs> {
        Ok(self.inner_fs()?.statfs())
    }

    /// Returns metadata attributes for `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or `ino` fails verification.
    pub fn getattr(&self, ino: u64) -> Result<DiskInodeAttr> {
        self.inner_fs()?.getattr(ino)
    }

    /// Looks up `name` inside directory `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or the entry is absent.
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<u64> {
        self.inner_fs()?.lookup(parent_ino, name)
    }

    /// Lists entries (excluding `.` and `..`) inside `parent_ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or `parent_ino` is not a directory.
    pub fn readdir(&self, parent_ino: u64) -> Result<Vec<DirEntry>> {
        self.inner_fs()?.readdir(parent_ino)
    }

    /// Reads up to `len` bytes from regular file `ino` starting at `offset`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or `ino` is invalid.
    pub fn read(&self, ino: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.inner_fs()?.read(ino, offset, len)
    }

    /// Reads an inline symbolic link target from `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or `ino` is not a symlink.
    pub fn readlink(&self, ino: u64) -> Result<String> {
        self.inner_fs()?.readlink(ino)
    }

    /// Reads an extended attribute from `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or the attribute is absent.
    pub fn getxattr(&self, ino: u64, name: &str) -> Result<Vec<u8>> {
        self.inner_fs()?.getxattr(ino, name)
    }

    /// Lists all extended attribute names stored on `ino`.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or the attr fork is corrupt.
    pub fn listxattr(&self, ino: u64) -> Result<Vec<String>> {
        self.inner_fs()?.listxattr(ino)
    }

    /// Runs full on-disk invariant checks against the current volume state.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or any invariant is violated.
    pub fn fsck_invariants(&self) -> Result<()> {
        self.inner_fs()?.fsck_invariants()
    }

    fn inner_fs(&self) -> Result<&DiskXfs<recovery::View<D>>> {
        self.fs.as_ref().ok_or(XfsError::InvalidLogRecord)
    }

    /// Returns `true` after an ambiguous I/O or rollback failure forced shutdown.
    #[must_use]
    pub const fn is_shutdown(&self) -> bool {
        self.fs.is_none()
    }

    /// Configures the staged data and metadata byte budget for future transactions.
    pub fn set_staging_limit(&mut self, bytes: usize) {
        self.staging_limit = bytes;
    }

    /// Executes `f` inside one atomic transaction without a wall-clock timestamp.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down, validation fails, budget overflows,
    /// or the commit flush fails.
    pub fn transaction<T>(&mut self, f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>) -> Result<T> {
        self.transaction_inner(None, f)
    }

    /// Executes `f` inside one atomic transaction with caller-supplied Unix seconds.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down, validation fails, budget overflows,
    /// or the commit flush fails.
    pub fn transaction_at<T>(
        &mut self,
        _unix_seconds: u64,
        f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>,
    ) -> Result<T> {
        self.transaction_inner(Some(_unix_seconds), f)
    }

    fn transaction_inner<T>(
        &mut self,
        _now: Option<u64>,
        f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>,
    ) -> Result<T> {
        let mut fs = self.fs.take().ok_or(XfsError::InvalidLogRecord)?;
        let backup = (fs.sb, fs.sb_raw, fs.ags.len());
        self.undo.clear();
        let build = Self::stage(&mut fs, &mut self.undo, &self.pins, self.staging_limit, f);
        let batch = fs.dev.batch.take();
        match build {
            Ok(value) => {
                if fs.dirty {
                    let Some(batch) = batch else {
                        return Err(XfsError::InvalidLogRecord);
                    };
                    // On commit flush error, leave `self.fs == None` (shutdown).
                    batch.finish(&mut fs.dev.inner)?;
                    fs.dirty = false;
                }
                self.undo.clear();
                self.fs = Some(fs);
                Ok(value)
            }
            Err(err) => {
                fs.sb = backup.0;
                fs.sb_raw = backup.1;
                // If bounded undo rollback fails, stay shut down rather than
                // exposing partially mutated AG state.
                self.undo.rollback(&mut fs.ags, backup.2)?;
                fs.dirty = false;
                self.fs = Some(fs);
                Err(err)
            }
        }
    }

    fn stage<T>(
        fs: &mut DiskXfs<recovery::View<D>>,
        undo: &mut UndoLog,
        pins: &BTreeMap<u64, u32>,
        staging_limit: usize,
        f: impl FnOnce(&mut Edit<'_, D>) -> Result<T>,
    ) -> Result<T> {
        if fs.dev.batch.is_none() {
            fs.dev.batch = Some(fs.dev.begin(fs.sb, &fs.sb_raw, false)?);
        }
        let batch = fs.dev.batch.as_mut().ok_or(XfsError::InvalidLogRecord)?;
        batch.limit = staging_limit;
        batch.pinned = pins.keys().copied().collect();
        fs.pinned_inodes = batch.pinned.clone();

        let mut edit = Edit {
            fs,
            undo,
            touched_inodes: BTreeSet::new(),
            failure: None,
        };
        let value = f(&mut edit)?;
        if let Some(err) = edit.failure {
            return Err(err);
        }
        let touched = core::mem::take(&mut edit.touched_inodes);
        if fs.dirty {
            for ino in touched {
                let is_pinned = pins.contains_key(&ino);
                fs.validate_inode_precommit(ino, is_pinned)?;
            }
            fs.persist_superblocks()?;
            fs.fsck_invariants()?;
            let batch = fs.dev.batch.as_ref().ok_or(XfsError::InvalidLogRecord)?;
            batch.check_space()?;
        }
        Ok(value)
    }

    /// Pins an open regular file or directory inode, bounded by [`MAX_PINNED_INODES`].
    ///
    /// # Errors
    /// Returns [`XfsError::NoSpace`] if the pin table is full or [`XfsError::InvalidFileType`]
    /// if `ino` is neither a regular file nor a directory.
    pub fn pin(&mut self, ino: u64) -> Result<()> {
        let fs = self.inner_fs()?;
        fs.check_user_inode(ino)?;
        if !matches!(
            fs.getattr(ino)?.ftype,
            FileType::Regular | FileType::Directory
        ) {
            return Err(XfsError::InvalidFileType);
        }
        if !self.pins.contains_key(&ino) && self.pins.len() >= MAX_PINNED_INODES {
            return Err(XfsError::NoSpace);
        }
        let count = self.pins.entry(ino).or_default();
        *count = count.checked_add(1).ok_or(XfsError::Overflow)?;
        Ok(())
    }

    /// Releases one open reference for `ino`.
    ///
    /// When the final pin drops on an unlinked (`nlink == 0`) inode, its data
    /// extents, remote attribute fork, and inode slot are reclaimed in a
    /// committed transaction before returning.
    ///
    /// # Errors
    /// Returns [`XfsError::NotFound`] if `ino` is not currently pinned, or any
    /// storage/validation error encountered during orphan reclamation.
    pub fn close(&mut self, ino: u64) -> Result<()> {
        let count = self.pins.get_mut(&ino).ok_or(XfsError::NotFound)?;
        if *count > 1 {
            *count -= 1;
            return Ok(());
        }
        let is_orphan = self.inner_fs()?.getattr(ino)?.nlink == 0;
        if is_orphan {
            self.reclaim_orphan(ino)?;
        }
        self.pins.remove(&ino);
        if let Some(fs) = self.fs.as_mut() {
            fs.pinned_inodes.remove(&ino);
        }
        Ok(())
    }

    fn reclaim_orphan(&mut self, ino: u64) -> Result<()> {
        let mut fs = self.fs.take().ok_or(XfsError::InvalidLogRecord)?;
        let backup = (fs.sb, fs.sb_raw, fs.ags.len());
        self.undo.clear();
        let build = (|| -> Result<()> {
            if fs.dev.batch.is_none() {
                fs.dev.batch = Some(fs.dev.begin(fs.sb, &fs.sb_raw, false)?);
            }
            let batch = fs.dev.batch.as_mut().ok_or(XfsError::InvalidLogRecord)?;
            batch.limit = self.staging_limit;
            batch.pinned = self.pins.keys().copied().collect();
            fs.pinned_inodes = batch.pinned.clone();

            self.undo.record_all(&fs.ags)?;
            let mut di = fs.read_inode(ino)?;
            if di.nlink != 0 {
                return Err(XfsError::InvalidGeometry);
            }
            let ftype = di.ftype();
            fs.reclaim_inode_storage(ino, &mut di, ftype)?;
            fs.log_txn(ino, b"close")?;
            fs.persist_superblocks()?;
            fs.fsck_invariants()?;
            let batch = fs.dev.batch.as_ref().ok_or(XfsError::InvalidLogRecord)?;
            batch.check_space()?;
            Ok(())
        })();
        let batch = fs.dev.batch.take();
        match build {
            Ok(()) => {
                if fs.dirty {
                    let Some(batch) = batch else {
                        return Err(XfsError::InvalidLogRecord);
                    };
                    batch.finish(&mut fs.dev.inner)?;
                    fs.dirty = false;
                }
                self.undo.clear();
                self.fs = Some(fs);
                Ok(())
            }
            Err(err) => {
                fs.sb = backup.0;
                fs.sb_raw = backup.1;
                self.undo.rollback(&mut fs.ags, backup.2)?;
                fs.dirty = false;
                self.fs = Some(fs);
                Err(err)
            }
        }
    }

    /// Flushes the underlying block device to stable storage.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down or the flush fails (entering shutdown).
    pub fn sync(&mut self) -> Result<()> {
        let mut fs = self.fs.take().ok_or(XfsError::InvalidLogRecord)?;
        fs.dev.inner.flush()?;
        self.fs = Some(fs);
        Ok(())
    }

    /// Verifies `ino` exists and flushes the volume.
    ///
    /// # Errors
    /// Returns [`XfsError`] if `ino` is invalid or flushing fails.
    pub fn fsync(&mut self, ino: u64) -> Result<()> {
        self.inner_fs()?.getattr(ino)?;
        self.sync()
    }

    /// Reclaims any remaining pinned unlinked inodes, flushes stable storage,
    /// and returns the backing device.
    ///
    /// # Errors
    /// Returns [`XfsError`] if shut down, orphan reclamation fails, or flushing fails.
    pub fn unmount(mut self) -> Result<D> {
        let pinned_keys: Vec<u64> = self.pins.keys().copied().collect();
        for ino in pinned_keys {
            self.pins.insert(ino, 1);
            self.close(ino)?;
        }
        self.sync()?;
        let fs = self.fs.take().ok_or(XfsError::InvalidLogRecord)?;
        Ok(fs.into_device().inner)
    }
}

impl<D: XfsBlockDevice> Edit<'_, D> {
    fn run<T>(
        &mut self,
        ino: u64,
        op: impl FnOnce(&mut DiskXfs<recovery::View<D>>) -> Result<T>,
    ) -> Result<T> {
        if let Some(err) = self.failure {
            return Err(err);
        }
        let result = self.undo.record_all(&self.fs.ags).and_then(|()| {
            self.fs.check_user_inode(ino)?;
            self.touched_inodes.insert(ino);
            op(self.fs)
        });
        if let Err(err) = &result {
            self.failure = Some(*err);
        }
        result
    }

    /// Returns staged filesystem statistics inside the active transaction.
    #[must_use]
    pub fn statfs(&self) -> DiskStatFs {
        self.fs.statfs()
    }

    /// Returns staged metadata attributes for `ino`.
    pub fn getattr(&self, ino: u64) -> Result<DiskInodeAttr> {
        self.fs.getattr(ino)
    }

    /// Looks up `name` in staged directory `parent_ino`.
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<u64> {
        self.fs.lookup(parent_ino, name)
    }

    /// Reads staged bytes from regular file `ino`.
    pub fn read(&self, ino: u64, offset: u64, len: usize) -> Result<Vec<u8>> {
        self.fs.read(ino, offset, len)
    }

    /// Creates a regular file inside `parent`.
    pub fn create(&mut self, parent: u64, name: &str, mode: u16) -> Result<u64> {
        self.run(parent, |fs| fs.create(parent, name, mode))
    }

    /// Creates a subdirectory inside `parent`.
    pub fn mkdir(&mut self, parent: u64, name: &str, mode: u16) -> Result<u64> {
        self.run(parent, |fs| fs.mkdir(parent, name, mode))
    }

    /// Creates an inline symbolic link inside `parent`.
    pub fn symlink(&mut self, parent: u64, name: &str, target: &str) -> Result<u64> {
        self.run(parent, |fs| fs.symlink(parent, name, target))
    }

    /// Writes bytes to regular file `ino`.
    pub fn write(&mut self, ino: u64, offset: u64, bytes: &[u8]) -> Result<usize> {
        self.run(ino, |fs| fs.write(ino, offset, bytes))
    }

    /// Truncates or sparsely extends regular file `ino`.
    pub fn truncate(&mut self, ino: u64, len: u64) -> Result<()> {
        self.run(ino, |fs| fs.truncate(ino, len))
    }

    /// Preallocates unwritten extents for `[off, off + len)`.
    pub fn fallocate(&mut self, ino: u64, off: u64, len: u64, keep: bool) -> Result<()> {
        self.run(ino, |fs| fs.fallocate(ino, off, len, keep))
    }

    /// Deallocates full blocks and zeroes partial edges inside `[off, off + len)`.
    pub fn punch_hole(&mut self, ino: u64, off: u64, len: u64) -> Result<u64> {
        self.run(ino, |fs| fs.punch_hole(ino, off, len))
    }

    /// Sets or updates an extended attribute on `ino`.
    pub fn setxattr(&mut self, ino: u64, name: &str, value: &[u8]) -> Result<()> {
        self.run(ino, |fs| fs.setxattr(ino, name, value, false, false))
    }

    /// Removes an extended attribute from `ino`.
    pub fn removexattr(&mut self, ino: u64, name: &str) -> Result<()> {
        self.run(ino, |fs| fs.removexattr(ino, name))
    }

    /// Creates a hard link named `name` inside `parent` referencing `ino`.
    pub fn link(&mut self, ino: u64, parent: u64, name: &str) -> Result<()> {
        self.run(ino, |fs| {
            fs.check_user_inode(parent)?;
            fs.link(ino, parent, name)
        })
    }

    /// Unlinks `name` from `parent`.
    pub fn unlink(&mut self, parent: u64, name: &str) -> Result<()> {
        self.run(parent, |fs| {
            let target = fs.lookup(parent, name)?;
            fs.check_user_inode(target)?;
            fs.unlink(parent, name)
        })
    }

    /// Renames `name` in `parent` to `new_name` in `to`.
    pub fn rename(
        &mut self,
        parent: u64,
        name: &str,
        to: u64,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        self.run(parent, |fs| {
            fs.check_user_inode(to)?;
            let src = fs.lookup(parent, name)?;
            fs.check_user_inode(src)?;
            match fs.lookup(to, new_name) {
                Ok(victim) => fs.check_user_inode(victim)?,
                Err(XfsError::NotFound) => {}
                Err(err) => return Err(err),
            }
            fs.rename(parent, name, to, new_name, no_replace)
        })
    }

    /// Atomically exchanges two existing directory entries inside one transaction.
    pub fn exchange(&mut self, parent: u64, name: &str, to: u64, other: &str) -> Result<()> {
        self.run(parent, |fs| {
            validate_name(name)?;
            validate_name(other)?;
            fs.check_user_inode(to)?;
            let a = fs.lookup(parent, name)?;
            let b = fs.lookup(to, other)?;
            fs.check_user_inode(a)?;
            fs.check_user_inode(b)?;
            if a == b {
                return Ok(());
            }
            let entries = fs.readdir(parent)?;
            let used: BTreeSet<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            let temporary = (0..=used.len())
                .map(|n| alloc::format!(".exchange-{n:x}"))
                .find(|s| !used.contains(s.as_str()))
                .ok_or(XfsError::NoSpace)?;
            fs.rename(parent, name, parent, &temporary, true)?;
            fs.rename(to, other, parent, name, true)?;
            fs.rename(parent, &temporary, to, other, true)
        })
    }

    /// Updates `(atime, mtime, ctime)` timestamps on `ino` with checked bigtime encoding.
    pub fn set_times(
        &mut self,
        ino: u64,
        access: Option<(i64, u32)>,
        modify: Option<(i64, u32)>,
        change: Option<(i64, u32)>,
    ) -> Result<()> {
        self.run(ino, |fs| {
            let off = fs.ino_to_byte_offset(ino)?;
            let mut raw = [0u8; XFS_DINODE_SIZE_V3];
            fs.dev.read_bytes(off, &mut raw)?;
            let big = (read_be_u64(&raw, 120) & 8) != 0;
            let convert = !big && (fs.sb.features_incompat & XFS_SB_FEAT_INCOMPAT_BIGTIME) != 0;
            update_inode_times(&mut raw, big, convert, [access, modify, change])?;
            if convert {
                raw[127] |= 8;
            }
            if !xfs_write_crc(&mut raw, XFS_DINODE_CRC_OFFSET) {
                return Err(XfsError::InvalidGeometry);
            }
            fs.dev.write_bytes(off, &raw)?;
            fs.log_txn(ino, b"times")
        })
    }
}

fn update_inode_times(
    raw: &mut [u8; XFS_DINODE_SIZE_V3],
    big: bool,
    convert: bool,
    times: [Option<(i64, u32)>; 3],
) -> Result<()> {
    let [access, modify, change] = times;
    for (p, time) in [(32, access), (40, modify), (48, change), (144, None)] {
        let (s, ns) = match time {
            Some(v) => v,
            None if convert => (
                i64::from(read_be_u32(raw, p) as i32),
                read_be_u32(raw, p + 4),
            ),
            None => continue,
        };
        put_inode_time(raw, p, s, ns, big || convert)?;
    }
    Ok(())
}

fn put_inode_time(raw: &mut [u8], p: usize, s: i64, ns: u32, big: bool) -> Result<()> {
    if ns >= 1_000_000_000 {
        return Err(XfsError::InvalidGeometry);
    }
    if big {
        let shifted = i128::from(s)
            .checked_add(1i128 << 31)
            .ok_or(XfsError::Overflow)?;
        let v = shifted
            .checked_mul(1_000_000_000)
            .and_then(|t| t.checked_add(i128::from(ns)))
            .ok_or(XfsError::Overflow)?;
        let encoded = u64::try_from(v).map_err(|_| XfsError::Overflow)?;
        raw.get_mut(p..p + 8)
            .ok_or(XfsError::BufferTooShort)?
            .copy_from_slice(&encoded.to_be_bytes());
    } else {
        let sec = i32::try_from(s).map_err(|_| XfsError::Overflow)?;
        raw.get_mut(p..p + 4)
            .ok_or(XfsError::BufferTooShort)?
            .copy_from_slice(&sec.to_be_bytes());
        raw.get_mut(p + 4..p + 8)
            .ok_or(XfsError::BufferTooShort)?
            .copy_from_slice(&ns.to_be_bytes());
    }
    Ok(())
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    fn check_root_profile(&self) -> Result<()> {
        self.check_rt_geometry()?;
        let sb = &self.sb;
        if (sb.blocksize, sb.sectsize, sb.inodesize) != (4096, 512, 512)
            || !self.supported_quota_flags()
            || self.features_log_incompat != 0
            || self.sb_raw[126] != 0
            || !sb.agblocks.is_multiple_of(4)
        {
            return Err(XfsError::UnsupportedVersion);
        }
        self.fsck_invariants()?;
        self.check_user_inode(sb.rootino)
    }

    fn check_user_inode(&self, ino: u64) -> Result<()> {
        if self.is_internal_inode(ino) {
            return Err(XfsError::InvalidFileType);
        }
        let agno = self.ino_to_ag(ino)?;
        let ag = self.ag_at(agno)?;
        let shift = u32::from(self.agblklog)
            .checked_add(u32::from(self.inopblog))
            .ok_or(XfsError::Overflow)?;
        if shift == 0 || shift >= 64 {
            return Err(XfsError::InvalidGeometry);
        }
        let rel = u32::try_from(ino & ((1u64 << shift) - 1)).map_err(|_| XfsError::Overflow)?;
        let allocated = ag.inobt_recs.iter().any(|r| {
            rel.checked_sub(r.startino)
                .is_some_and(|bit| bit < 64 && (r.free_bitmap & (1u64 << bit)) == 0)
        });
        if !allocated {
            return Err(XfsError::NotFound);
        }
        let di = self.read_inode(ino)?;
        if di.is_realtime() || !matches!(di.mode & 0o170_000, 0o040_000 | 0o100_000 | 0o120_000) {
            return Err(XfsError::UnsupportedVersion);
        }
        if di.ftype() == FileType::Symlink && di.format != 1 {
            return Err(XfsError::UnsupportedVersion);
        }
        if di.forkoff != 0 && di.aformat != 1 && !(di.aformat == 2 && di.anextents <= 1) {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(())
    }

    fn validate_inode_precommit(&self, ino: u64, allow_unlinked: bool) -> Result<()> {
        self.check_user_inode(ino)?;
        let di = self.read_inode(ino)?;
        if di.nlink == 0 && !allow_unlinked {
            return Err(XfsError::InvalidGeometry);
        }
        if di.anextents != 0 {
            let _ = self.read_attrs(&di)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;

    #[test]
    fn mount_lazy_fails_closed_without_panicking_on_empty_ags() {
        let dev = MemBlockDevice::new(4096 * 2 * 128);
        let formatted = DiskXfs::format(dev, 4096, 512, 2, 128, 32).unwrap();
        let rootino = formatted.superblock().rootino;
        let lazy = DiskXfs::mount_lazy(formatted.into_device()).unwrap();
        assert!(lazy.is_read_only());
        assert_eq!(lazy.ino_to_ag(rootino), Err(XfsError::InvalidGeometry));
        assert_eq!(lazy.getattr(rootino), Err(XfsError::InvalidGeometry));
        assert_eq!(lazy.lookup(rootino, "x"), Err(XfsError::InvalidGeometry));
    }

    #[test]
    fn undo_log_enforces_record_and_byte_bounds() {
        let mut ags = alloc::vec![
            owners::tests_helper_ag(0, 128),
            owners::tests_helper_ag(1, 128)
        ];
        let mut tiny_records = UndoLog::new(1, MAX_UNDO_BYTES);
        assert_eq!(tiny_records.record_all(&ags[..1]), Ok(()));
        assert_eq!(tiny_records.record_all(&ags[..1]), Ok(()));
        assert_eq!(tiny_records.record_all(&ags), Err(XfsError::NoSpace));

        let mut tiny_bytes = UndoLog::new(MAX_UNDO_RECORDS, 16);
        assert_eq!(tiny_bytes.record_all(&ags[..1]), Err(XfsError::NoSpace));

        // Multi-AG atomic snapshot and rollback across every AG.
        ags[0].ifree = 10;
        ags[1].ifree = 20;
        let mut log = UndoLog::new(MAX_UNDO_RECORDS, MAX_UNDO_BYTES);
        log.record_all(&ags).unwrap();
        ags[0].ifree = 0;
        ags[1].ifree = 0;
        log.rollback(&mut ags, 2).unwrap();
        assert_eq!(ags[0].ifree, 10);
        assert_eq!(ags[1].ifree, 20);
        let mut too_many = UndoLog::new(1, MAX_UNDO_BYTES);
        assert_eq!(too_many.record_all(&ags), Err(XfsError::NoSpace));
        assert!(too_many.entries.is_empty());
    }

    #[test]
    fn put_inode_time_checks_nsec_and_bigtime_bounds() {
        let mut raw = [0u8; XFS_DINODE_SIZE_V3];
        assert_eq!(
            put_inode_time(&mut raw, 32, 0, 1_000_000_000, false),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            put_inode_time(&mut raw, 32, i64::MAX, 0, false),
            Err(XfsError::Overflow)
        );
        assert_eq!(
            put_inode_time(&mut raw, 32, i64::MAX, 0, true),
            Err(XfsError::Overflow)
        );
        put_inode_time(&mut raw, 32, 1_700_000_000, 123_456, true).unwrap();
        let got = read_be_u64(&raw, 32);
        let expected = ((1_700_000_000i128 + (1i128 << 31)) * 1_000_000_000 + 123_456) as u64;
        assert_eq!(got, expected);
    }

    #[test]
    fn root_volume_refuses_private_format_image() {
        let dev = MemBlockDevice::new(4096 * 2 * 128);
        let formatted = DiskXfs::format(dev, 4096, 512, 2, 128, 32).unwrap();
        assert_eq!(
            RootVolume::mount(formatted.into_device()).err(),
            Some(XfsError::UnsupportedVersion)
        );
    }
}
