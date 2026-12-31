//! Pure-safe `#![no_std]` `/dev/zfs` ioctl dispatch helpers, zeroized
//! encryption-key material, mount-option parsing, and dataset/pool mutation
//! orchestration shared between the Elysia kernel facade and host tests.

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::sync::atomic::Ordering;
use elysia_zfs::{
    BlockDevice, BlockDeviceMut, DatasetKey, ScalarAccel, ZfsDatasetWriter, ZfsError, ZfsPool,
    encode_dataset_prop, encode_pool_prop, is_supported_dataset_prop, is_supported_pool_prop,
    scrub_pool,
};

use crate::{
    ChannelProgramReq, DevZfsTransportCodec, KeyFormat, KeyLoadReq, ReplyStatus, ScanMode,
    ZfsIoctlReply, ZfsIoctlRequest, is_readonly_dataset_prop, is_readonly_pool_prop,
};
use zcp::{
    MemoryZcpHost, ZCP_MAX_CALL_DEPTH, ZCP_MAX_INSTRLIMIT, ZCP_MAX_MEMLIMIT, ZCP_MAX_PROGRAM_BYTES,
    ZcpDatasetKind, ZcpError, ZcpLimits, ZcpValue, eval_program, eval_program_dry_run,
};

/// Error returned by [`parse_zfs_mount_options`] or [`dispatch_zfs_ioctl_envelope`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchError {
    /// Mount option string had duplicate, empty, or unknown options.
    InvalidMountOptions,
    /// Packed transport frame could not be decoded.
    InvalidEnvelope,
    /// Dirty mount state failed to flush to disk.
    FlushFailed,
}

/// Result tuple `(status, txg, checksum_errors, bytes)` returned by ioctl handlers.
pub type IoctlOutcome = (ReplyStatus, u64, u64, u64);

/// User key material for one encryption root. Zeroized on drop.
#[derive(Clone)]
pub struct LoadedKey {
    /// Wire key format (`Raw32` or `Passphrase`).
    pub format: KeyFormat,
    /// Raw key bytes or UTF-8 passphrase bytes.
    pub bytes: Vec<u8>,
    /// True once the key has unwrapped the on-disk DSL crypto key at least once.
    pub authenticated: bool,
}

impl LoadedKey {
    /// Constructs a [`DatasetKey`] borrowing this key's material.
    #[must_use]
    pub fn dataset_key(&self) -> DatasetKey<'_> {
        match self.format {
            KeyFormat::Raw32 => DatasetKey::Raw(&self.bytes),
            KeyFormat::Passphrase => DatasetKey::Passphrase(&self.bytes),
        }
    }

    /// Constant-time check that `other` holds identical format and key material.
    #[must_use]
    pub fn same_material(&self, other: &Self) -> bool {
        self.format == other.format
            && self.bytes.len() == other.bytes.len()
            && self
                .bytes
                .iter()
                .zip(&other.bytes)
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
    }
}

impl Drop for LoadedKey {
    fn drop(&mut self) {
        self.bytes.fill(0);
        core::hint::black_box(self.bytes.as_slice());
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Pure-safe in-memory store mapping encryption-root names to [`LoadedKey`]s.
pub struct LoadedKeyStore {
    keys: BTreeMap<String, LoadedKey>,
}

impl Default for LoadedKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LoadedKeyStore {
    /// Creates an empty key store.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: BTreeMap::new(),
        }
    }

    /// Returns whether `name` already has a loaded key entry.
    #[must_use]
    pub fn contains_key(&self, name: &str) -> bool {
        self.keys.contains_key(name)
    }

    /// Inserts a key for encryption root `name`.
    pub fn insert(&mut self, name: String, key: LoadedKey) -> Option<LoadedKey> {
        self.keys.insert(name, key)
    }

    /// Removes and zeroizes the key for encryption root `name`.
    pub fn remove(&mut self, name: &str) -> Option<LoadedKey> {
        self.keys.remove(name)
    }

    /// Finds the nearest loaded ancestor encryption root and clones its key.
    #[must_use]
    pub fn key_for<'a>(&self, dataset: &'a str) -> Option<(&'a str, LoadedKey)> {
        let mut name = dataset;
        loop {
            if let Some(key) = self.keys.get(name) {
                return Some((name, key.clone()));
            }
            name = &name[..name.rfind('/')?];
        }
    }

    /// Marks `tried` as authenticated if it is still stored unchanged for `root`.
    pub fn mark_authenticated(&mut self, root: &str, tried: &LoadedKey) {
        if let Some(stored) = self.keys.get_mut(root)
            && stored.same_material(tried)
        {
            stored.authenticated = true;
        }
    }

    /// Drops `tried` if it was never authenticated and has not been replaced.
    pub fn evict_unauthenticated(&mut self, root: &str, tried: &LoadedKey) {
        if self
            .keys
            .get(root)
            .is_some_and(|stored| !stored.authenticated && stored.same_material(tried))
        {
            self.keys.remove(root);
        }
    }
}

/// Returns `true` when `dataset` is `pool` or a descendant filesystem (never a snapshot).
#[must_use]
pub fn is_filesystem_in_pool(dataset: &str, pool: &str) -> bool {
    let mut components = dataset.split('/');
    components.next() == Some(pool) && !components.any(str::is_empty) && !dataset.contains('@')
}

/// Returns `true` when `pool_name` matches `mount_pool` exactly with no `/` or `@`.
#[must_use]
pub fn exact_pool_name_matches(mount_pool: &str, pool_name: &str) -> bool {
    !pool_name.is_empty() && !pool_name.contains(['/', '@']) && mount_pool == pool_name
}

/// Extracts the pool-name prefix from a pool, dataset, or snapshot identifier.
#[must_use]
pub fn pool_prefix_of(target: &str) -> &str {
    target.split(['/', '@']).next().unwrap_or(target)
}

/// Returns `true` when `mounted_ds` equals `target` or is a descendant dataset of it.
#[must_use]
pub fn is_same_or_descendant(mounted_ds: &str, target: &str) -> bool {
    mounted_ds == target
        || mounted_ds
            .strip_prefix(target)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Classifies the reply status for `ZFS_IOC_POOL_DESTROY` against a live mount.
#[must_use]
pub const fn classify_pool_destroy_status(is_read_only_mount: bool, force: bool) -> ReplyStatus {
    if is_read_only_mount {
        ReplyStatus::ReadOnly
    } else if !force {
        ReplyStatus::Busy
    } else {
        ReplyStatus::Ok
    }
}

/// Parsed comma-separated ZFS mount options (`raidz:...`, `ro`, `dataset=<name>`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZfsMountOptions<'a> {
    /// Optional `raidz:...` multi-device source specification.
    pub source: Option<&'a str>,
    /// Optional target dataset name (`<pool>/<fs>`).
    pub dataset: Option<&'a str>,
    /// Whether `ro` was requested.
    pub read_only: bool,
}

/// Parses comma-separated ZFS mount options, rejecting duplicates, empties, and unknowns.
pub fn parse_zfs_mount_options(options: &str) -> Result<ZfsMountOptions<'_>, DispatchError> {
    let mut opts = ZfsMountOptions {
        source: None,
        dataset: None,
        read_only: false,
    };
    if options.is_empty() {
        return Ok(opts);
    }
    for opt in options.split(',') {
        if opt.starts_with("raidz:") && opts.source.is_none() {
            opts.source = Some(opt);
        } else if opt == "ro" && !opts.read_only {
            opts.read_only = true;
        } else if let Some(name) = opt.strip_prefix("dataset=")
            && opts.dataset.is_none()
            && !name.is_empty()
        {
            opts.dataset = Some(name);
        } else {
            return Err(DispatchError::InvalidMountOptions);
        }
    }
    Ok(opts)
}

/// Mutation requested on a dataset property (`set` or `inherit`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatasetPropMutation<'a> {
    /// Set `prop_name` to the given value string.
    Set(&'a str),
    /// Inherit `prop_name` (or clear a received value when `received` is true).
    Inherit {
        /// Whether this clears a received property value.
        received: bool,
    },
}

/// Resolves `ZFS_IOC_POOL_GET_PROPS` against an opened [`ZfsPool`].
pub fn resolve_pool_get_prop<D: BlockDevice>(
    prop_name: &str,
    pool: &ZfsPool<D>,
    dev_size: u64,
    is_read_only: bool,
) -> IoctlOutcome {
    let txg = pool.txg();
    match prop_name {
        "" | "all" | "size" => (ReplyStatus::Ok, txg, 0, dev_size),
        "guid" => (ReplyStatus::Ok, txg, 0, pool.pool_guid()),
        "txg" => (ReplyStatus::Ok, txg, 0, txg),
        "version" => (
            ReplyStatus::Ok,
            txg,
            0,
            pool.probe().best_label().config.version,
        ),
        "ashift" => (ReplyStatus::Ok, txg, 0, pool.ashift()),
        "bootfs" => (
            ReplyStatus::Ok,
            txg,
            0,
            u64::from(pool.bootfs().ok().flatten().is_some()),
        ),
        "readonly" => (ReplyStatus::Ok, txg, 0, u64::from(is_read_only)),
        "autoreplace" | "autoexpand" | "listsnapshots" | "autotrim" => {
            let v = match pool
                .pool_props()
                .ok()
                .and_then(|m| m.get(prop_name).cloned())
                .as_deref()
            {
                Some("on") => 1,
                _ => 0,
            };
            (ReplyStatus::Ok, txg, 0, v)
        }
        "failmode" => {
            let v = match pool
                .pool_props()
                .ok()
                .and_then(|m| m.get("failmode").cloned())
                .as_deref()
            {
                Some("continue") => 1,
                Some("panic") => 2,
                _ => 0,
            };
            (ReplyStatus::Ok, txg, 0, v)
        }
        "comment" => {
            let len = pool
                .pool_props()
                .ok()
                .and_then(|m| m.get("comment").map(|s| s.len() as u64))
                .unwrap_or(0);
            (ReplyStatus::Ok, txg, 0, len)
        }
        p if is_supported_pool_prop(p) => {
            let len = pool
                .pool_props()
                .ok()
                .and_then(|m| m.get(p).map(|s| s.len() as u64))
                .unwrap_or(0);
            (ReplyStatus::Ok, txg, 0, len)
        }
        _ => (ReplyStatus::NotSupported, txg, 0, 0),
    }
}

/// Maps a writer mutation result for create/snapshot/clone/promote/hold/destroy/rename.
fn map_writer_err(err: ZfsError) -> IoctlOutcome {
    match err {
        ZfsError::ReadOnlyDataset => (ReplyStatus::ReadOnly, 0, 0, 0),
        ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound => (ReplyStatus::NotFound, 0, 0, 0),
        ZfsError::AlreadyExists | ZfsError::InvalidDmuObject(_) => {
            (ReplyStatus::InvalidArg, 0, 0, 0)
        }
        _ => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

/// Executes a mutation using either the currently mounted dataset writer or a
/// temporary writer opened for `target_ds`, reopening the mounted writer afterward.
fn with_target_writer<D, R, K, F>(
    dev: &D,
    writer_slot: &mut Option<ZfsDatasetWriter<D, ScalarAccel>>,
    target_ds: &str,
    lookup_key: K,
    mut op: F,
) -> Result<Result<R, ZfsError>, IoctlOutcome>
where
    D: BlockDevice + BlockDeviceMut + Clone,
    K: Fn(&str) -> Option<LoadedKey>,
    F: FnMut(&mut ZfsDatasetWriter<D, ScalarAccel>) -> Result<R, ZfsError>,
{
    let is_mounted = writer_slot
        .as_ref()
        .is_some_and(|w| w.dataset_name() == target_ds);
    if is_mounted {
        let Some(writer) = writer_slot.as_mut() else {
            return Err((ReplyStatus::ReadOnly, 0, 0, 0));
        };
        return Ok(op(writer));
    }
    let loaded = lookup_key(target_ds);
    let key = loaded
        .as_ref()
        .map_or(DatasetKey::None, LoadedKey::dataset_key);
    let mut tmp_writer = match ZfsDatasetWriter::open_with_key(dev.clone(), target_ds, key) {
        Ok(w) => w,
        Err(ZfsError::DatasetNotFound) => return Err((ReplyStatus::NotFound, 0, 0, 0)),
        Err(ZfsError::MissingEncryptionKey | ZfsError::MacVerificationFailed) => {
            return Err((ReplyStatus::InvalidArg, 0, 0, 0));
        }
        Err(_) => return Err((ReplyStatus::IoChecksum, 0, 1, 0)),
    };
    let res = op(&mut tmp_writer);
    if let Some(old) = writer_slot.take() {
        let mounted_name = String::from(old.dataset_name());
        drop(old);
        let m_loaded = lookup_key(&mounted_name);
        let m_key = m_loaded
            .as_ref()
            .map_or(DatasetKey::None, LoadedKey::dataset_key);
        *writer_slot = ZfsDatasetWriter::open_with_key(dev.clone(), &mounted_name, m_key).ok();
    }
    Ok(res)
}

/// Mutable view of one mounted pool/dataset provided by the host (kernel or test).
pub trait MountAccess<D: BlockDevice + BlockDeviceMut + Clone> {
    /// Returns the pool name of this mount.
    fn pool_name(&self) -> &str;
    /// Returns the underlying block device handle.
    fn dev(&self) -> &D;
    /// Opens the pool view using the mount's leaf/mirror/RAIDZ probe state.
    fn open_pool(&self) -> Result<ZfsPool<D>, ZfsError>;
    /// Returns the mounted dataset's `creation_txg`.
    fn creation_txg(&self) -> u64;
    /// Returns `true` if this mount has an active encryption key for `root` or a descendant.
    fn is_encrypted_under(&self, root: &str) -> bool;
    /// Flushes any dirty TXG state on this mount.
    fn flush_if_dirty(&self) -> Result<(), DispatchError>;
    /// Runs `f` with exclusive access to the writer slot after flushing if `flush` is true.
    fn with_rw<R>(
        &self,
        flush: bool,
        f: impl FnOnce(u64, &mut Option<ZfsDatasetWriter<D, ScalarAccel>>) -> R,
    ) -> Result<R, DispatchError>;
    /// Runs a scan/scrub holding the mount's RW lock across the entire operation.
    fn with_scan(
        &self,
        mode: ScanMode,
        f: impl FnOnce(bool, u64, &mut D) -> IoctlOutcome,
    ) -> Result<IoctlOutcome, DispatchError>;
}

/// Validates and installs a key via `ZFS_IOC_LOAD_KEY` using caller-supplied locking hooks.
pub fn handle_load_key_with<D, M, FC, FI>(
    mounts: &[M],
    req: &KeyLoadReq,
    contains_key: FC,
    insert_key: FI,
) -> ReplyStatus
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    FC: Fn(&str) -> bool,
    FI: FnOnce(String, LoadedKey) -> bool,
{
    let mut key = LoadedKey {
        format: req.format,
        bytes: req.key_bytes().to_vec(),
        authenticated: false,
    };
    let name = req.dataset_name.as_str();
    if contains_key(name) {
        return ReplyStatus::InvalidArg;
    }
    if let Some(m) = find_mount_for_name(mounts, name) {
        let pool = match m.open_pool() {
            Ok(pool) => pool,
            Err(_) => return ReplyStatus::IoChecksum,
        };
        if !is_filesystem_in_pool(name, pool.name()) {
            return ReplyStatus::NotFound;
        }
        let wkey = match pool.wrapping_key_for(name, key.dataset_key()) {
            Ok(Some(wkey)) => wkey,
            Ok(None) => return ReplyStatus::InvalidArg,
            Err(ZfsError::DatasetNotFound) => return ReplyStatus::NotFound,
            Err(ZfsError::MacVerificationFailed) => return ReplyStatus::InvalidArg,
            Err(_) => return ReplyStatus::IoChecksum,
        };
        match pool.open_encrypted_head(name, DatasetKey::Wrapping(&wkey)) {
            Ok(_) => key.authenticated = true,
            Err(_) => return ReplyStatus::IoChecksum,
        }
    }
    if insert_key(String::from(name), key) {
        ReplyStatus::Ok
    } else {
        ReplyStatus::InvalidArg
    }
}

/// Handles `ZFS_IOC_UNLOAD_KEY`, returning `Busy` if any encrypted mount is under `name`.
pub fn handle_unload_key_with<D, M, FR>(mounts: &[M], name: &str, remove_key: FR) -> ReplyStatus
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    FR: FnOnce(&str) -> bool,
{
    let busy = mounts.iter().any(|m| m.is_encrypted_under(name));
    if busy {
        return ReplyStatus::Busy;
    }
    if remove_key(name) {
        ReplyStatus::Ok
    } else {
        ReplyStatus::NotFound
    }
}

/// Finds the mount matching `pool_name` exactly.
pub fn find_mount_for_pool<'a, D, M>(mounts: &'a [M], pool_name: &str) -> Option<&'a M>
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
{
    mounts
        .iter()
        .find(|m| exact_pool_name_matches(m.pool_name(), pool_name))
}

/// Finds the mount whose pool name matches the pool prefix of `target`.
pub fn find_mount_for_name<'a, D, M>(mounts: &'a [M], target: &str) -> Option<&'a M>
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
{
    let prefix = pool_prefix_of(target);
    mounts.iter().find(|m| m.pool_name() == prefix)
}

/// Dispatches one decoded [`ZfsIoctlRequest`] against live mounts and returns
/// `(status, txg, checksum_errors, bytes)`. Returns `Err(DispatchError::FlushFailed)`
/// only if flushing dirty mount state fails with a sticky kernel error.
pub fn dispatch_zfs_request<D, M, LK, CK, IK, RK>(
    req: &ZfsIoctlRequest,
    mounts: &[M],
    lookup_key: LK,
    contains_key: CK,
    insert_key: IK,
    remove_key: RK,
) -> Result<IoctlOutcome, DispatchError>
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
    CK: Fn(&str) -> bool,
    IK: FnOnce(String, LoadedKey) -> bool,
    RK: FnOnce(&str) -> bool,
{
    let out = match req {
        ZfsIoctlRequest::PoolConfigs(_) => {
            let max_txg = mounts
                .iter()
                .map(MountAccess::creation_txg)
                .max()
                .unwrap_or(0);
            (ReplyStatus::Ok, max_txg, 0, mounts.len() as u64)
        }
        ZfsIoctlRequest::PoolTryImport(r) => {
            if r.pool_name.is_empty() {
                if mounts.is_empty() {
                    (ReplyStatus::NotFound, 0, 0, 0)
                } else {
                    let max_txg = mounts
                        .iter()
                        .map(MountAccess::creation_txg)
                        .max()
                        .unwrap_or(0);
                    (ReplyStatus::Ok, max_txg, 0, mounts.len() as u64)
                }
            } else if let Some(m) = find_mount_for_pool(mounts, &r.pool_name) {
                match m.open_pool() {
                    Ok(pool) if r.pool_guid != 0 && pool.pool_guid() != r.pool_guid => {
                        (ReplyStatus::NotFound, 0, 0, 0)
                    }
                    Ok(pool) => (ReplyStatus::Ok, pool.txg(), 0, m.dev().size()),
                    Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                }
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolGetProps(r) => {
            if let Some(m) = find_mount_for_pool(mounts, &r.pool_name) {
                m.flush_if_dirty()?;
                let is_ro = m.with_rw(false, |_, w| w.is_none())?;
                match m.open_pool() {
                    Ok(pool) => resolve_pool_get_prop(&r.prop_name, &pool, m.dev().size(), is_ro),
                    Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                }
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolSetProps(r) => {
            let Some(m) = find_mount_for_pool(mounts, &r.pool_name) else {
                return Ok((ReplyStatus::NotFound, 0, 0, 0));
            };
            m.with_rw(false, |_, slot| {
                if slot.is_none() {
                    return (ReplyStatus::ReadOnly, 0, 0, 0);
                }
                if is_readonly_pool_prop(&r.prop_name) {
                    return (ReplyStatus::InvalidArg, 0, 0, 0);
                }
                if !is_supported_pool_prop(&r.prop_name) {
                    return (ReplyStatus::NotSupported, 0, 0, 0);
                }
                if encode_pool_prop(&r.prop_name, &r.prop_value).is_err() {
                    return (ReplyStatus::InvalidArg, 0, 0, 0);
                }
                // Flush before writing pool property using caller hook via separate call below.
                (ReplyStatus::Ok, 0, 0, 0)
            })
            .and_then(|pre| {
                if pre.0 != ReplyStatus::Ok {
                    return Ok(pre);
                }
                m.with_rw(true, |_, slot| match slot.as_mut() {
                    Some(writer) => match writer.set_pool_property(&r.prop_name, &r.prop_value) {
                        Ok(summary) => (ReplyStatus::Ok, summary.committed_txg, 0, 0),
                        Err(ZfsError::ReadOnlyDataset) => (ReplyStatus::ReadOnly, 0, 0, 0),
                        Err(ZfsError::InvalidDmuObject(_)) => (ReplyStatus::InvalidArg, 0, 0, 0),
                        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                    },
                    None => (ReplyStatus::ReadOnly, 0, 0, 0),
                })
            })
            .unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
        }
        ZfsIoctlRequest::SetProp(r) => dispatch_dataset_prop(
            mounts,
            &r.dataset_name,
            &r.prop_name,
            DatasetPropMutation::Set(&r.prop_value),
            &lookup_key,
        ),
        ZfsIoctlRequest::InheritProp(r) => dispatch_dataset_prop(
            mounts,
            &r.dataset_name,
            &r.prop_name,
            DatasetPropMutation::Inherit {
                received: r.received,
            },
            &lookup_key,
        ),
        ZfsIoctlRequest::PoolDestroy(r) => {
            if let Some(m) = find_mount_for_pool(mounts, &r.pool_name) {
                let is_raidz = m.dev().is_raidz();
                m.with_rw(false, |txg, writer| {
                    let st = classify_pool_destroy_status(writer.is_none(), r.force);
                    if st != ReplyStatus::Ok {
                        return (st, 0, 0, 0);
                    }
                    if is_raidz {
                        return (ReplyStatus::NotSupported, 0, 0, 0);
                    }
                    let mut dev = m.dev().clone();
                    match elysia_zfs::pool_ops::clear_vdev_labels(&mut dev) {
                        Ok(cleared) => {
                            // Drop the live TXG writer only after label wipe + flush succeed.
                            writer.take();
                            (ReplyStatus::Ok, txg, 0, cleared as u64)
                        }
                        Err(_) => (ReplyStatus::IoChecksum, txg, 1, 0),
                    }
                })?
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolStats(r) => {
            if let Some(m) = find_mount_for_name(mounts, &r.pool_name) {
                m.flush_if_dirty()?;
                (ReplyStatus::Ok, m.creation_txg(), 0, m.dev().size())
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::ObjsetStats(ds)
        | ZfsIoctlRequest::DatasetListNext(ds)
        | ZfsIoctlRequest::SnapshotListNext(ds) => {
            if let Some(m) = find_mount_for_name(mounts, ds) {
                m.flush_if_dirty()?;
                match m.open_pool() {
                    Ok(pool) => match pool.open_dataset(ds, DatasetKey::None) {
                        Ok(opened) => (
                            ReplyStatus::Ok,
                            opened.dsl_dataset.creation_txg,
                            0,
                            opened.dsl_dataset.referenced_bytes,
                        ),
                        Err(_) => (ReplyStatus::NotFound, 0, 0, 0),
                    },
                    Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                }
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolScan(r) | ZfsIoctlRequest::PoolScrub(r) => {
            if let Some(m) = find_mount_for_name(mounts, &r.pool_name) {
                m.with_scan(r.mode, |repair, creation_txg, dev| {
                    match scrub_pool(dev, repair) {
                        Ok(rep) => {
                            let st = if rep.checksum_errors > 0 {
                                ReplyStatus::IoChecksum
                            } else {
                                ReplyStatus::Ok
                            };
                            (st, creation_txg, rep.checksum_errors, rep.bytes_examined)
                        }
                        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
                    }
                })?
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolImport(r) => {
            if let Some(m) = find_mount_for_name(mounts, &r.pool_name) {
                (ReplyStatus::Ok, 1, 0, m.dev().size())
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::PoolExport(r) => {
            if let Some(m) = find_mount_for_name(mounts, &r.pool_name) {
                m.flush_if_dirty()?;
                (ReplyStatus::Ok, 1, 0, m.dev().size())
            } else {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
        }
        ZfsIoctlRequest::LoadKey(r) => (
            handle_load_key_with(mounts, r, contains_key, insert_key),
            0,
            0,
            0,
        ),
        ZfsIoctlRequest::UnloadKey(ds) => (handle_unload_key_with(mounts, ds, remove_key), 0, 0, 0),
        ZfsIoctlRequest::Create(r) => {
            dispatch_create(mounts, &r.dataset_name, r.encrypted, &lookup_key)
        }
        ZfsIoctlRequest::Destroy(target) => dispatch_destroy(mounts, target, &lookup_key),
        ZfsIoctlRequest::Snapshot(r) => dispatch_snapshot(
            mounts,
            &r.dataset_name,
            &r.snap_name,
            r.recursive,
            &lookup_key,
        ),
        ZfsIoctlRequest::Clone(r) => {
            dispatch_clone(mounts, &r.origin_snap, &r.clone_name, &lookup_key)
        }
        ZfsIoctlRequest::Promote(r) => dispatch_promote(mounts, &r.clone_name, &lookup_key),
        ZfsIoctlRequest::Hold(r) => dispatch_hold(mounts, &r.snap_name, &r.tag, true, &lookup_key),
        ZfsIoctlRequest::Release(r) => {
            dispatch_hold(mounts, &r.snap_name, &r.tag, false, &lookup_key)
        }
        ZfsIoctlRequest::GetHolds(snap) => dispatch_get_holds(mounts, snap),
        ZfsIoctlRequest::Rename(r) => {
            dispatch_rename(mounts, &r.src_name, &r.dst_name, r.recursive, &lookup_key)
        }
        ZfsIoctlRequest::Send(_) => (ReplyStatus::Ok, 0, 0, 0),
        ZfsIoctlRequest::VdevAdd(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::VdevRemove(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::VdevSetState(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::VdevAttach(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::VdevDetach(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::PoolClear(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::VdevSplit(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::PoolReguid(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::PoolCheckpoint(r) => dispatch_pool_vdev_status(mounts, &r.pool_name),
        ZfsIoctlRequest::PoolDiscardCheckpoint(r) => {
            dispatch_pool_vdev_status(mounts, &r.pool_name)
        }
        ZfsIoctlRequest::ChannelProgram(r) => dispatch_channel_program(mounts, r)?,
        _ => (ReplyStatus::ReadOnly, 0, 0, 0),
    };
    Ok(out)
}

/// Decodes one packed transport frame, dispatches it, and returns `(encoded_reply, reply)`.
pub fn dispatch_zfs_ioctl_envelope<D, M, LK, CK, IK, RK>(
    raw: &[u8],
    mounts: &[M],
    lookup_key: LK,
    contains_key: CK,
    insert_key: IK,
    remove_key: RK,
) -> Result<(Vec<u8>, ZfsIoctlReply), DispatchError>
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
    CK: Fn(&str) -> bool,
    IK: FnOnce(String, LoadedKey) -> bool,
    RK: FnOnce(&str) -> bool,
{
    let (hdr, req) =
        DevZfsTransportCodec::decode_request(raw).map_err(|_| DispatchError::InvalidEnvelope)?;
    let (status, txg, checksum_errors, bytes) = dispatch_zfs_request(
        &req,
        mounts,
        lookup_key,
        contains_key,
        insert_key,
        remove_key,
    )?;
    let reply = ZfsIoctlReply {
        cmd: hdr.cmd,
        seq: hdr.seq,
        status,
        txg,
        checksum_errors,
        bytes,
    };
    Ok((DevZfsTransportCodec::encode_response(&reply), reply))
}

fn dispatch_pool_vdev_status<D, M>(mounts: &[M], pool_name: &str) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
{
    let Some(m) = find_mount_for_pool(mounts, pool_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    match m.with_rw(false, |_, slot| slot.is_none()) {
        Ok(true) => (ReplyStatus::ReadOnly, 0, 0, 0),
        Ok(false) => (ReplyStatus::NotSupported, 0, 0, 0),
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn dispatch_dataset_prop<D, M, LK>(
    mounts: &[M],
    dataset_name: &str,
    prop_name: &str,
    mutation: DatasetPropMutation<'_>,
    lookup_key: &LK,
) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    let Some(m) = find_mount_for_name(mounts, dataset_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let res = m.with_rw(false, |_, slot| {
        if slot.is_none() {
            return Err((ReplyStatus::ReadOnly, 0, 0, 0));
        }
        if is_readonly_dataset_prop(prop_name) {
            return Err((ReplyStatus::InvalidArg, 0, 0, 0));
        }
        if !is_supported_dataset_prop(prop_name) {
            return Err((ReplyStatus::NotSupported, 0, 0, 0));
        }
        if let DatasetPropMutation::Set(val) = mutation
            && encode_dataset_prop(prop_name, val).is_err()
        {
            return Err((ReplyStatus::InvalidArg, 0, 0, 0));
        }
        Ok(())
    });
    match res {
        Ok(Ok(())) => {}
        Ok(Err(out)) => return out,
        Err(DispatchError::FlushFailed) => return (ReplyStatus::IoChecksum, 0, 1, 0),
        Err(_) => return (ReplyStatus::InvalidArg, 0, 0, 0),
    }
    let out =
        m.with_rw(true, |_, slot| {
            let pool = match m.open_pool() {
                Ok(p) => p,
                Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
            };
            let ds_exists = match pool.list_datasets() {
                Ok(list) => list.iter().any(|d| d.name == dataset_name),
                Err(_) => return (ReplyStatus::IoChecksum, 0, 1, 0),
            };
            if !ds_exists {
                return (ReplyStatus::NotFound, 0, 0, 0);
            }
            let pool_txg = pool.txg();
            match with_target_writer(m.dev(), slot, dataset_name, lookup_key, |writer| {
                match mutation {
                    DatasetPropMutation::Set(val) => writer.set_property(prop_name, val).map(Some),
                    DatasetPropMutation::Inherit { received } => {
                        writer.inherit_property(prop_name, received)
                    }
                }
            }) {
                Ok(Ok(Some(summary))) => (ReplyStatus::Ok, summary.committed_txg, 0, 0),
                Ok(Ok(None)) => (ReplyStatus::Ok, pool_txg, 0, 0),
                Ok(Err(err)) => map_writer_err(err),
                Err(early) => early,
            }
        });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

fn dispatch_create<D, M, LK>(
    mounts: &[M],
    dataset_name: &str,
    encrypted: bool,
    lookup_key: &LK,
) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    if encrypted {
        return (ReplyStatus::NotSupported, 0, 0, 0);
    }
    if dataset_name.contains('@') {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let Some((parent, child)) = dataset_name.rsplit_once('/') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    let Some(m) = find_mount_for_name(mounts, parent) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let out = m.with_rw(true, |_, slot| {
        if slot.is_none() {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        }
        match with_target_writer(m.dev(), slot, parent, lookup_key, |w| {
            w.create_dataset(child)
        }) {
            Ok(Ok(s)) => (
                ReplyStatus::Ok,
                s.txg_summary.committed_txg,
                0,
                s.child_dir_obj,
            ),
            Ok(Err(err)) => map_writer_err(err),
            Err(early) => early,
        }
    });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

fn dispatch_snapshot<D, M, LK>(
    mounts: &[M],
    dataset_name: &str,
    snap_name: &str,
    recursive: bool,
    lookup_key: &LK,
) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    if recursive {
        return (ReplyStatus::NotSupported, 0, 0, 0);
    }
    let Some(m) = find_mount_for_name(mounts, dataset_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let out = m.with_rw(true, |_, slot| {
        if slot.is_none() {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        }
        match with_target_writer(m.dev(), slot, dataset_name, lookup_key, |w| {
            w.create_snapshot(snap_name)
        }) {
            Ok(Ok(s)) => (ReplyStatus::Ok, s.txg_summary.committed_txg, 0, s.snap_obj),
            Ok(Err(err)) => map_writer_err(err),
            Err(early) => early,
        }
    });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

fn dispatch_clone<D, M, LK>(
    mounts: &[M],
    origin_snap: &str,
    clone_name: &str,
    lookup_key: &LK,
) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    let Some((origin_ds, snap_name)) = origin_snap.split_once('@') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    if clone_name.contains('@') {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let clone_leaf = if let Some((parent, leaf)) = clone_name.rsplit_once('/') {
        if parent != origin_ds {
            return (ReplyStatus::InvalidArg, 0, 0, 0);
        }
        leaf
    } else {
        clone_name
    };
    let Some(m) = find_mount_for_name(mounts, origin_ds) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let out = m.with_rw(true, |_, slot| {
        if slot.is_none() {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        }
        match with_target_writer(m.dev(), slot, origin_ds, lookup_key, |w| {
            w.create_clone(snap_name, clone_leaf)
        }) {
            Ok(Ok(s)) => (
                ReplyStatus::Ok,
                s.txg_summary.committed_txg,
                0,
                s.clone_dir_obj,
            ),
            Ok(Err(err)) => map_writer_err(err),
            Err(early) => early,
        }
    });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

fn dispatch_promote<D, M, LK>(mounts: &[M], clone_name: &str, lookup_key: &LK) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    if clone_name.contains('@') || !clone_name.contains('/') {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let Some(m) = find_mount_for_name(mounts, clone_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let out = m.with_rw(true, |_, slot| {
        if slot.is_none() {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        }
        match with_target_writer(m.dev(), slot, clone_name, lookup_key, |w| w.promote_clone()) {
            Ok(Ok(s)) => (
                ReplyStatus::Ok,
                s.txg_summary.committed_txg,
                0,
                s.origin_snap_obj,
            ),
            Ok(Err(err)) => map_writer_err(err),
            Err(early) => early,
        }
    });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

fn dispatch_hold<D, M, LK>(
    mounts: &[M],
    snap_spec: &str,
    tag: &str,
    is_hold: bool,
    lookup_key: &LK,
) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    let Some((ds_name, snap_name)) = snap_spec.split_once('@') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    let Some(m) = find_mount_for_name(mounts, ds_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let out = m.with_rw(true, |_, slot| {
        if slot.is_none() {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        }
        match with_target_writer(m.dev(), slot, ds_name, lookup_key, |w| {
            if is_hold {
                w.hold_snapshot(snap_name, tag)
            } else {
                w.release_snapshot(snap_name, tag)
            }
        }) {
            Ok(Ok(s)) => (
                ReplyStatus::Ok,
                s.txg_summary.committed_txg,
                0,
                s.hold_count as u64,
            ),
            Ok(Err(err)) => map_writer_err(err),
            Err(early) => early,
        }
    });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

fn dispatch_get_holds<D, M>(mounts: &[M], snap_spec: &str) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
{
    let Some((ds_name, snap_name)) = snap_spec.split_once('@') else {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    };
    let Some(m) = find_mount_for_name(mounts, ds_name) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    if m.flush_if_dirty().is_err() {
        return (ReplyStatus::IoChecksum, 0, 1, 0);
    }
    match m.open_pool() {
        Ok(pool) => match pool.list_holds(ds_name, snap_name) {
            Ok(holds) => (ReplyStatus::Ok, 0, 0, holds.len() as u64),
            Err(ZfsError::DatasetNotFound | ZfsError::SnapshotNotFound) => {
                (ReplyStatus::NotFound, 0, 0, 0)
            }
            Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
        },
        Err(_) => (ReplyStatus::IoChecksum, 0, 1, 0),
    }
}

fn dispatch_destroy<D, M, LK>(mounts: &[M], target: &str, lookup_key: &LK) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    let (owner_ds, is_snapshot, leaf) = if let Some((ds, snap)) = target.split_once('@') {
        (ds, true, snap)
    } else if let Some((parent, child)) = target.rsplit_once('/') {
        (parent, false, child)
    } else {
        return if find_mount_for_pool(mounts, target).is_some() {
            (ReplyStatus::Busy, 0, 0, 0)
        } else {
            (ReplyStatus::NotFound, 0, 0, 0)
        };
    };
    let Some(m) = find_mount_for_name(mounts, owner_ds) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let out = m.with_rw(true, |_, slot| {
        if slot.is_none() {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        }
        if !is_snapshot && slot.as_ref().is_some_and(|w| w.dataset_name() == target) {
            return (ReplyStatus::Busy, 0, 0, 0);
        }
        match with_target_writer(m.dev(), slot, owner_ds, lookup_key, |w| {
            if is_snapshot {
                w.destroy_snapshot(leaf)
            } else {
                w.destroy_dataset(leaf)
            }
        }) {
            Ok(Ok(s)) => (
                ReplyStatus::Ok,
                s.txg_summary.committed_txg,
                0,
                s.destroyed_obj,
            ),
            Ok(Err(err)) => map_writer_err(err),
            Err(early) => early,
        }
    });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

fn dispatch_rename<D, M, LK>(
    mounts: &[M],
    src: &str,
    dst: &str,
    recursive: bool,
    lookup_key: &LK,
) -> IoctlOutcome
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
    LK: Fn(&str) -> Option<LoadedKey>,
{
    if recursive {
        return (ReplyStatus::NotSupported, 0, 0, 0);
    }
    if src == dst {
        return (ReplyStatus::InvalidArg, 0, 0, 0);
    }
    let (owner_ds, is_snapshot, old_leaf, new_leaf) =
        match (src.split_once('@'), dst.split_once('@')) {
            (Some((src_ds, old_s)), Some((dst_ds, new_s))) => {
                if src_ds != dst_ds {
                    return (ReplyStatus::InvalidArg, 0, 0, 0);
                }
                (src_ds, true, old_s, new_s)
            }
            (Some(_), None) | (None, Some(_)) => return (ReplyStatus::InvalidArg, 0, 0, 0),
            (None, None) => match (src.rsplit_once('/'), dst.rsplit_once('/')) {
                (Some((src_p, old_c)), Some((dst_p, new_c))) => {
                    if src_p != dst_p {
                        return (ReplyStatus::InvalidArg, 0, 0, 0);
                    }
                    (src_p, false, old_c, new_c)
                }
                (None, _) => {
                    return if find_mount_for_pool(mounts, src).is_some() {
                        (ReplyStatus::Busy, 0, 0, 0)
                    } else {
                        (ReplyStatus::InvalidArg, 0, 0, 0)
                    };
                }
                (_, None) => return (ReplyStatus::InvalidArg, 0, 0, 0),
            },
        };
    let Some(m) = find_mount_for_name(mounts, owner_ds) else {
        return (ReplyStatus::NotFound, 0, 0, 0);
    };
    let out = m.with_rw(true, |_, slot| {
        if slot.is_none() {
            return (ReplyStatus::ReadOnly, 0, 0, 0);
        }
        if !is_snapshot
            && slot
                .as_ref()
                .is_some_and(|w| is_same_or_descendant(w.dataset_name(), src))
        {
            return (ReplyStatus::Busy, 0, 0, 0);
        }
        match with_target_writer(m.dev(), slot, owner_ds, lookup_key, |w| {
            if is_snapshot {
                w.rename_snapshot(old_leaf, new_leaf)
            } else {
                w.rename_dataset(old_leaf, new_leaf)
            }
        }) {
            Ok(Ok(s)) => (ReplyStatus::Ok, s.txg_summary.committed_txg, 0, s.obj),
            Ok(Err(err)) => map_writer_err(err),
            Err(early) => early,
        }
    });
    out.unwrap_or((ReplyStatus::IoChecksum, 0, 1, 0))
}

/// Maximum datasets seeded into the in-memory ZCP host per ioctl call.
const ZCP_MAX_SEED_DATASETS: usize = 1024;
/// Maximum snapshots seeded into the in-memory ZCP host per ioctl call.
const ZCP_MAX_SEED_SNAPSHOTS: usize = 4096;

/// Maps a [`ZcpError`] into its fail-closed `/dev/zfs` [`ReplyStatus`].
#[must_use]
pub const fn map_zcp_err(err: &ZcpError) -> ReplyStatus {
    match err {
        ZcpError::ProgramTooLarge
        | ZcpError::InstrLimitExceeded
        | ZcpError::MemLimitExceeded
        | ZcpError::CallDepthExceeded => ReplyStatus::TooBig,
        ZcpError::ReadOnlyViolation | ZcpError::PermissionDenied => ReplyStatus::NotPermitted,
        ZcpError::NotFound => ReplyStatus::NotFound,
        ZcpError::Busy => ReplyStatus::Busy,
        ZcpError::InvalidLimit
        | ZcpError::InvalidArg
        | ZcpError::NameTooLong
        | ZcpError::AlreadyExists
        | ZcpError::LexError { .. }
        | ZcpError::ParseError { .. } => ReplyStatus::InvalidArg,
        ZcpError::RuntimeError { .. } | ZcpError::TypeError(_) | ZcpError::DivByZero => {
            ReplyStatus::IoChecksum
        }
    }
}

/// Validates [`ChannelProgramReq`] sandbox limits before executing ZCP code.
fn validate_channel_program_limits(req: &ChannelProgramReq) -> Result<ZcpLimits, ReplyStatus> {
    if req.pool_name.is_empty() || req.pool_name.contains(['/', '@']) {
        return Err(ReplyStatus::InvalidArg);
    }
    if req.program.len() > ZCP_MAX_PROGRAM_BYTES {
        return Err(ReplyStatus::TooBig);
    }
    if req.instr_limit == 0 {
        return Err(ReplyStatus::InvalidArg);
    }
    if req.instr_limit > ZCP_MAX_INSTRLIMIT {
        return Err(ReplyStatus::TooBig);
    }
    if req.mem_limit == 0 {
        return Err(ReplyStatus::InvalidArg);
    }
    if req.mem_limit > ZCP_MAX_MEMLIMIT as u64 {
        return Err(ReplyStatus::TooBig);
    }
    let Ok(mem_limit) = usize::try_from(req.mem_limit) else {
        return Err(ReplyStatus::TooBig);
    };
    if req.max_call_depth == 0 {
        return Err(ReplyStatus::InvalidArg);
    }
    if req.max_call_depth > ZCP_MAX_CALL_DEPTH as u32 {
        return Err(ReplyStatus::TooBig);
    }
    let Ok(max_call_depth) = usize::try_from(req.max_call_depth) else {
        return Err(ReplyStatus::TooBig);
    };
    let limits = ZcpLimits {
        instr_limit: req.instr_limit,
        mem_limit,
        max_call_depth,
        read_only: !req.sync,
    };
    limits.validate().map_err(|err| map_zcp_err(&err))?;
    Ok(limits)
}

/// Evaluates a validated channel program against `host` under strict sandbox limits.
///
/// Executes in-memory against `host` (dry-run rolls back unconditionally and blocks
/// `zfs.sync.*` with `ReplyStatus::NotPermitted`; limit violations return
/// `ReplyStatus::TooBig`).
#[must_use]
pub fn eval_channel_program_with_host(
    req: &ChannelProgramReq,
    host: &mut MemoryZcpHost,
    is_read_only_mount: bool,
    txg: u64,
) -> IoctlOutcome {
    let limits = match validate_channel_program_limits(req) {
        Ok(limits) => limits,
        Err(status) => return (status, txg, 0, 0),
    };
    if req.sync && is_read_only_mount {
        return (ReplyStatus::ReadOnly, txg, 0, 0);
    }
    let res = if req.sync {
        eval_program(&req.program, ZcpValue::Nil, limits, host)
    } else {
        eval_program_dry_run(&req.program, ZcpValue::Nil, limits, host)
    };
    match res {
        Ok(outcome) => (ReplyStatus::Ok, txg, 0, outcome.usage.instrs_used),
        Err(err) => (map_zcp_err(&err), txg, 0, 0),
    }
}

/// Dispatches `ZFS_IOC_CHANNEL_PROGRAM` against a mounted pool.
///
/// Seeds a bounded [`MemoryZcpHost`] snapshot from the pool's dataset and snapshot
/// listings outside the mount's RW lock, then evaluates the program via `zcp`.
/// Mutations remain confined to the in-memory host until on-disk ZCP TXG commit
/// is implemented.
pub fn dispatch_channel_program<D, M>(
    mounts: &[M],
    req: &ChannelProgramReq,
) -> Result<IoctlOutcome, DispatchError>
where
    D: BlockDevice + BlockDeviceMut + Clone,
    M: MountAccess<D>,
{
    if let Err(status) = validate_channel_program_limits(req) {
        return Ok((status, 0, 0, 0));
    }
    let Some(m) = find_mount_for_pool(mounts, &req.pool_name) else {
        return Ok((ReplyStatus::NotFound, 0, 0, 0));
    };
    let (txg, is_read_only) = m.with_rw(false, |txg, writer| (txg, writer.is_none()))?;
    if req.sync && is_read_only {
        return Ok((ReplyStatus::ReadOnly, txg, 0, 0));
    }
    let pool = match m.open_pool() {
        Ok(pool) => pool,
        Err(_) => return Ok((ReplyStatus::IoChecksum, txg, 1, 0)),
    };
    let mut host = MemoryZcpHost::new();
    let _ = host.insert_dataset(pool.name(), ZcpDatasetKind::Filesystem);
    if let Ok(datasets) = pool.list_datasets() {
        let mut snap_count = 0usize;
        for ds in datasets.iter().take(ZCP_MAX_SEED_DATASETS) {
            let _ = host.insert_dataset(&ds.name, ZcpDatasetKind::Filesystem);
            if snap_count >= ZCP_MAX_SEED_SNAPSHOTS {
                continue;
            }
            if let Ok(snaps) = pool.list_snapshots(&ds.name) {
                for snap in snaps {
                    if snap_count >= ZCP_MAX_SEED_SNAPSHOTS {
                        break;
                    }
                    let full = alloc::format!("{}@{}", ds.name, snap.name);
                    let _ = host.insert_dataset(&full, ZcpDatasetKind::Snapshot);
                    snap_count += 1;
                }
            }
        }
    }
    Ok(eval_channel_program_with_host(
        req,
        &mut host,
        is_read_only,
        txg,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zcp::ZcpSyncHost;

    #[test]
    fn parse_zfs_mount_options_valid_and_invalid() {
        assert_eq!(
            parse_zfs_mount_options(""),
            Ok(ZfsMountOptions {
                source: None,
                dataset: None,
                read_only: false,
            })
        );
        for opts in [
            "raidz:vdb:vdc:vdd,ro,dataset=pool/fs",
            "ro,raidz:vdb:vdc:vdd,dataset=pool/fs",
            "raidz:vdb:vdc:vdd,dataset=pool/fs,ro",
            "ro,dataset=pool/fs,raidz:vdb:vdc:vdd",
        ] {
            assert_eq!(
                parse_zfs_mount_options(opts),
                Ok(ZfsMountOptions {
                    source: Some("raidz:vdb:vdc:vdd"),
                    dataset: Some("pool/fs"),
                    read_only: true,
                })
            );
        }
        for bad in [
            "ro,ro",
            "raidz:vdb:vdc,ro,ro",
            "raidz:vdb:vdc,raidz:vdd:vde",
            "dataset=pool/a,dataset=pool/b",
            "dataset=",
            "raidz:vdb:vdc,ro,",
            ",raidz:vdb:vdc",
            "rw",
            "raidz:vdb:vdc,ro,unknown=1",
        ] {
            assert_eq!(
                parse_zfs_mount_options(bad),
                Err(DispatchError::InvalidMountOptions)
            );
        }
    }

    #[test]
    fn destroy_status_and_pool_name_rules() {
        assert_eq!(
            classify_pool_destroy_status(true, false),
            ReplyStatus::ReadOnly
        );
        assert_eq!(
            classify_pool_destroy_status(true, true),
            ReplyStatus::ReadOnly
        );
        assert_eq!(
            classify_pool_destroy_status(false, false),
            ReplyStatus::Busy
        );
        assert_eq!(classify_pool_destroy_status(false, true), ReplyStatus::Ok);
        assert!(exact_pool_name_matches("tank", "tank"));
        assert!(!exact_pool_name_matches("tank", ""));
        assert!(!exact_pool_name_matches("tank", "tank/foo"));
        assert!(!exact_pool_name_matches("tank", "tank@snap"));
        assert!(!exact_pool_name_matches("tank", "tank2"));
        assert!(is_filesystem_in_pool("tank/sub", "tank"));
        assert!(!is_filesystem_in_pool("tank/sub@s1", "tank"));
        assert!(is_same_or_descendant("tank/a/b", "tank/a"));
        assert!(!is_same_or_descendant("tank/ab", "tank/a"));
    }

    #[test]
    fn loaded_key_store_ancestor_and_evict() {
        let mut store = LoadedKeyStore::new();
        let k = LoadedKey {
            format: KeyFormat::Raw32,
            bytes: alloc::vec![7u8; 32],
            authenticated: false,
        };
        store.insert(String::from("tank/enc"), k.clone());
        let (root, found) = store.key_for("tank/enc/child/leaf").unwrap();
        assert_eq!(root, "tank/enc");
        assert!(found.same_material(&k));
        assert!(!found.authenticated);
        store.mark_authenticated("tank/enc", &k);
        assert!(store.key_for("tank/enc").unwrap().1.authenticated);
        store.evict_unauthenticated("tank/enc", &k);
        assert!(store.contains_key("tank/enc"));
    }

    fn seeded_zcp_host() -> MemoryZcpHost {
        let mut host = MemoryZcpHost::new();
        host.insert_dataset("tank", ZcpDatasetKind::Filesystem)
            .unwrap();
        host.insert_dataset("tank/a", ZcpDatasetKind::Filesystem)
            .unwrap();
        host.insert_dataset("tank/a@s1", ZcpDatasetKind::Snapshot)
            .unwrap();
        host
    }

    fn channel_req(program: &str, sync: bool) -> ChannelProgramReq {
        ChannelProgramReq {
            pool_name: String::from("tank"),
            program: String::from(program),
            instr_limit: 10_000,
            mem_limit: 64 * 1024,
            max_call_depth: 16,
            sync,
        }
    }

    #[test]
    fn channel_program_wire_and_status_codes() {
        assert_eq!(crate::ZFS_IOC_CHANNEL_PROGRAM, 0x5A48);
        assert_eq!(
            crate::ZfsIoctlCmd::from_raw(crate::ZFS_IOC_CHANNEL_PROGRAM),
            Ok(crate::ZfsIoctlCmd::ChannelProgram)
        );
        assert_eq!(ReplyStatus::NotPermitted as u32, 1);
        assert_eq!(ReplyStatus::from_raw(1), Ok(ReplyStatus::NotPermitted));
        assert_eq!(ReplyStatus::TooBig as u32, 7);
        assert_eq!(ReplyStatus::from_raw(7), Ok(ReplyStatus::TooBig));

        let req =
            ZfsIoctlRequest::ChannelProgram(channel_req("return zfs.exists('tank/a')", false));
        let wire = DevZfsTransportCodec::encode_request(&req, 9, 0).expect("encode");
        let (hdr, dec) = DevZfsTransportCodec::decode_request(&wire).expect("decode");
        assert_eq!(hdr.cmd, crate::ZfsIoctlCmd::ChannelProgram);
        assert_eq!(hdr.seq, 9);
        assert_eq!(dec, req);
    }

    #[test]
    fn channel_program_error_mapping() {
        assert_eq!(map_zcp_err(&ZcpError::ProgramTooLarge), ReplyStatus::TooBig);
        assert_eq!(
            map_zcp_err(&ZcpError::InstrLimitExceeded),
            ReplyStatus::TooBig
        );
        assert_eq!(
            map_zcp_err(&ZcpError::MemLimitExceeded),
            ReplyStatus::TooBig
        );
        assert_eq!(
            map_zcp_err(&ZcpError::CallDepthExceeded),
            ReplyStatus::TooBig
        );
        assert_eq!(
            map_zcp_err(&ZcpError::ReadOnlyViolation),
            ReplyStatus::NotPermitted
        );
        assert_eq!(
            map_zcp_err(&ZcpError::PermissionDenied),
            ReplyStatus::NotPermitted
        );
        assert_eq!(
            map_zcp_err(&ZcpError::InvalidLimit),
            ReplyStatus::InvalidArg
        );
        assert_eq!(map_zcp_err(&ZcpError::DivByZero), ReplyStatus::IoChecksum);
    }

    #[test]
    fn channel_program_dry_run_sync_and_limits() {
        let mut host = seeded_zcp_host();

        // Dry-run check succeeds and rolls back.
        let ok_dry = eval_channel_program_with_host(
            &channel_req("assert(zfs.check.snapshot('tank/a@dry') == 0)", false),
            &mut host,
            true,
            42,
        );
        assert_eq!(ok_dry.0, ReplyStatus::Ok);
        assert_eq!(ok_dry.1, 42);
        assert!(ok_dry.3 > 0);
        assert!(!host.exists("tank/a@dry"));

        // Dry-run rejects zfs.sync.* with EPERM (NotPermitted).
        let denied = eval_channel_program_with_host(
            &channel_req("return zfs.sync.snapshot('tank/a@nope')", false),
            &mut host,
            false,
            43,
        );
        assert_eq!(denied, (ReplyStatus::NotPermitted, 43, 0, 0));
        assert!(!host.exists("tank/a@nope"));

        // Sync mode on a read-only mount fails closed with EROFS.
        let ro_sync = eval_channel_program_with_host(
            &channel_req("return zfs.sync.snapshot('tank/a@ro')", true),
            &mut host,
            true,
            44,
        );
        assert_eq!(ro_sync, (ReplyStatus::ReadOnly, 44, 0, 0));

        // Oversized program and sandbox limits fail closed with E2BIG (TooBig).
        let mut big_prog = channel_req("", false);
        big_prog.program = "a".repeat(ZCP_MAX_PROGRAM_BYTES + 1);
        assert_eq!(
            eval_channel_program_with_host(&big_prog, &mut host, false, 1).0,
            ReplyStatus::TooBig
        );
        let mut big_instr = channel_req("return 1", false);
        big_instr.instr_limit = ZCP_MAX_INSTRLIMIT + 1;
        assert_eq!(
            eval_channel_program_with_host(&big_instr, &mut host, false, 1).0,
            ReplyStatus::TooBig
        );
        let mut big_mem = channel_req("return 1", false);
        big_mem.mem_limit = (ZCP_MAX_MEMLIMIT as u64) + 1;
        assert_eq!(
            eval_channel_program_with_host(&big_mem, &mut host, false, 1).0,
            ReplyStatus::TooBig
        );
        let mut big_depth = channel_req("return 1", false);
        big_depth.max_call_depth = (ZCP_MAX_CALL_DEPTH as u32) + 1;
        assert_eq!(
            eval_channel_program_with_host(&big_depth, &mut host, false, 1).0,
            ReplyStatus::TooBig
        );

        // Zero limits and dataset/snapshot pool names fail closed with EINVAL.
        let mut zero_instr = channel_req("return 1", false);
        zero_instr.instr_limit = 0;
        assert_eq!(
            eval_channel_program_with_host(&zero_instr, &mut host, false, 1).0,
            ReplyStatus::InvalidArg
        );
        let mut bad_pool = channel_req("return 1", false);
        bad_pool.pool_name = String::from("tank/a");
        assert_eq!(
            eval_channel_program_with_host(&bad_pool, &mut host, false, 1).0,
            ReplyStatus::InvalidArg
        );

        // Runtime instruction exhaustion returns E2BIG and rolls back.
        let mut loop_req = channel_req("zfs.sync.snapshot('tank/a@loop'); while true do end", true);
        loop_req.instr_limit = 200;
        assert_eq!(
            eval_channel_program_with_host(&loop_req, &mut host, false, 1).0,
            ReplyStatus::TooBig
        );
        assert!(!host.exists("tank/a@loop"));

        // Runtime memory exhaustion returns E2BIG.
        let mut mem_req = channel_req(
            "local s = 'aaaaaaaa'; for i = 1, 20 do s = s .. s end; return #s",
            false,
        );
        mem_req.mem_limit = 4096;
        assert_eq!(
            eval_channel_program_with_host(&mem_req, &mut host, false, 1).0,
            ReplyStatus::TooBig
        );

        // Runtime call depth exhaustion returns E2BIG.
        let mut rec_req = channel_req("function f(n) return f(n + 1) end; return f(0)", false);
        rec_req.max_call_depth = 8;
        assert_eq!(
            eval_channel_program_with_host(&rec_req, &mut host, false, 1).0,
            ReplyStatus::TooBig
        );

        // Sync error rolls back partial mutations.
        let err_sync = eval_channel_program_with_host(
            &channel_req("zfs.sync.snapshot('tank/a@partial'); error('boom')", true),
            &mut host,
            false,
            1,
        );
        assert_eq!(err_sync.0, ReplyStatus::IoChecksum);
        assert!(!host.exists("tank/a@partial"));

        // Valid sync program commits on the in-memory host.
        let ok_sync = eval_channel_program_with_host(
            &channel_req("return zfs.sync.snapshot('tank/a@ok')", true),
            &mut host,
            false,
            50,
        );
        assert_eq!(ok_sync.0, ReplyStatus::Ok);
        assert_eq!(ok_sync.1, 50);
        assert!(ok_sync.3 > 0);
        assert!(host.exists("tank/a@ok"));
    }
}
