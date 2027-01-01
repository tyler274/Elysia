//! POSIX file descriptor table kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`fd_table`].

use crate::{fs::open_file::OpenFile, sync::SpinLock};
use alloc::{sync::Arc, vec::Vec};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    pod::Pod,
};
pub use fd_table::{AT_FDCWD, FdFlags};
use fd_table::{
    FdTable, FdTableError, FdTableOwner, ReservationStore, ReservationToken, ReservedGuard,
};
use security::capsicum::{FdRights, Rights};

pub mod dup;
pub mod fcntl;
pub mod select;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Pod)]
#[pod(crate = elysia_lib)]
pub struct Fd(pub i32);

crate::impl_user_copyable_pod!(Fd);

impl Fd {
    pub fn as_raw(self) -> i32 {
        self.0
    }

    pub fn is_atcwd(self) -> bool {
        self.0 == AT_FDCWD
    }
}

impl From<u64> for Fd {
    fn from(value: u64) -> Self {
        Self(value.cast_signed() as _)
    }
}

fn map_err(err: FdTableError) -> KernelError {
    match err {
        FdTableError::BadFd => KernelError::BadFd,
        FdTableError::InUse => KernelError::InUse,
        FdTableError::TooManyFiles => FsError::TooManyFiles.into(),
        FdTableError::InvalidValue => KernelError::InvalidValue,
        FdTableError::Capability(e) => crate::process::capsicum::errno(e),
    }
}

/// A descriptor in flight over `SCM_RIGHTS`.
#[derive(Clone)]
pub struct PassedFd {
    file: Arc<OpenFile>,
    rights: FdRights,
}

/// Installed slot inside [`FileDescriptorTable`].
pub type FileDescriptorEntry = fd_table::FdSlot<Arc<OpenFile>>;

/// Descriptor number reserved in a specific [`FileDescriptorTable`] generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FdReservation(ReservationToken);

impl FdReservation {
    #[inline]
    pub const fn fd(self) -> Fd {
        Fd(self.0.idx() as i32)
    }

    #[inline]
    pub const fn generation(self) -> u64 {
        self.0.generation()
    }
}

struct FdTableRef(Arc<SpinLock<FileDescriptorTable>>);

impl ReservationStore for FdTableRef {
    fn release_reservation(&self, token: ReservationToken) {
        self.0.lock_save_irq().unreserve(FdReservation(token));
    }
}

/// RAII guard for a descriptor number reserved in a [`FileDescriptorTable`].
pub struct ReservedFd(ReservedGuard<FdTableRef>);

impl ReservedFd {
    pub fn reserve_with_limit(
        table: Arc<SpinLock<FileDescriptorTable>>,
        nofile_limit: u64,
    ) -> Result<Self> {
        let reservation = {
            let mut guard = table.lock_save_irq();
            guard.set_nofile_limit(nofile_limit);
            guard.reserve()?
        };
        Ok(Self(ReservedGuard::new(FdTableRef(table), reservation.0)))
    }

    #[inline]
    pub const fn fd(&self) -> Fd {
        Fd(self.0.token().idx() as i32)
    }

    pub fn install(
        self,
        file: Arc<OpenFile>,
        flags: FdFlags,
    ) -> core::result::Result<(), Arc<OpenFile>> {
        let Some((table, token)) = self.0.disarm() else {
            return Err(file);
        };
        table
            .0
            .lock_save_irq()
            .install_reserved(FdReservation(token), file, flags)
    }
}

struct FdTableSlot {
    table: Arc<SpinLock<FileDescriptorTable>>,
    released: bool,
}

/// Per-task handle to a potentially shared [`FileDescriptorTable`].
///
/// Lock order is strictly acyclic: outer `slot` lock -> inner `table` lock.
pub struct FdTableHandle {
    slot: SpinLock<FdTableSlot>,
}

impl FdTableHandle {
    pub fn new(table: FileDescriptorTable) -> Self {
        Self {
            slot: SpinLock::new(FdTableSlot {
                table: Arc::new(SpinLock::new(table)),
                released: false,
            }),
        }
    }

    /// Returns the currently attached descriptor table handle.
    ///
    /// Always returns a valid `Arc` (an empty table after `release_and_drain`),
    /// so readers such as `/proc/<pid>/fd` on zombies never panic.
    pub fn shared(&self) -> Arc<SpinLock<FileDescriptorTable>> {
        self.slot.lock_save_irq().table.clone()
    }

    /// Creates a new handle sharing this task's underlying descriptor table and
    /// increments its owner count. If the table has already been drained, returns
    /// a detached released handle instead of resurrecting ownership.
    pub fn clone_shared(&self) -> Self {
        let slot = self.slot.lock_save_irq();
        if !slot.released && slot.table.lock_save_irq().acquire_owner() {
            return Self {
                slot: SpinLock::new(FdTableSlot {
                    table: slot.table.clone(),
                    released: false,
                }),
            };
        }
        Self {
            slot: SpinLock::new(FdTableSlot {
                table: Arc::new(SpinLock::new(FileDescriptorTable::new())),
                released: true,
            }),
        }
    }

    /// Creates a private handle containing a cloned copy of the underlying
    /// descriptor table with `owners = 1` and `nofile_limit` synchronized.
    pub fn clone_private_with_limit(&self, nofile_limit: u64) -> Self {
        let table = self.shared();
        let mut cloned = table.lock_save_irq().clone();
        cloned.set_nofile_limit(nofile_limit);
        Self::new(cloned)
    }

    /// Detaches this task from a shared descriptor table by cloning it into a
    /// private table (`owners = 1`), synchronizing `nofile_limit` on the
    /// caller's table without mutating a shared peer's limit, and decrementing
    /// the old table's owner count. Returns `true` if a shared table was
    /// actually split.
    pub fn unshare_with_limit(&self, nofile_limit: u64) -> bool {
        let mut slot = self.slot.lock_save_irq();
        if slot.released {
            return false;
        }
        let mut replacement = {
            let mut old = slot.table.lock_save_irq();
            if !old.owners.split_for_unshare() {
                old.set_nofile_limit(nofile_limit);
                return false;
            }
            old.clone()
        };
        replacement.set_nofile_limit(nofile_limit);
        slot.table = Arc::new(SpinLock::new(replacement));
        true
    }

    /// Replaces this task's attached table with a private `new_table` (`owners = 1`),
    /// decrementing ownership on the previous table and returning any drained files
    /// to drop outside all locks (used on `execve` so `O_CLOEXEC` never affects
    /// `CLONE_FILES` peers).
    pub fn replace_private(&self, new_table: FileDescriptorTable) -> Vec<Arc<OpenFile>> {
        let mut slot = self.slot.lock_save_irq();
        if slot.released {
            return Vec::new();
        }
        let old = core::mem::replace(&mut slot.table, Arc::new(SpinLock::new(new_table)));
        drop(slot);
        old.lock_save_irq().release_owner_and_drain()
    }

    /// Idempotently detaches this task's handle from its descriptor table,
    /// decrements `owners`, and returns all installed files when the last owner
    /// exits so the caller drops them outside any spinlock.
    pub fn release_and_drain(&self) -> Vec<Arc<OpenFile>> {
        let old = {
            let mut slot = self.slot.lock_save_irq();
            if slot.released {
                return Vec::new();
            }
            slot.released = true;
            core::mem::replace(
                &mut slot.table,
                Arc::new(SpinLock::new(FileDescriptorTable::new())),
            )
        };
        old.lock_save_irq().release_owner_and_drain()
    }
}

impl Drop for FdTableHandle {
    fn drop(&mut self) {
        drop(self.release_and_drain());
    }
}

/// Kernel file descriptor table wrapping [`FdTable<Arc<OpenFile>>`].
pub struct FileDescriptorTable {
    inner: FdTable<Arc<OpenFile>>,
    /// Number of live per-task handles sharing this table.
    owners: FdTableOwner,
}

impl Default for FileDescriptorTable {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for FileDescriptorTable {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            owners: FdTableOwner::new(),
        }
    }
}

impl FileDescriptorTable {
    pub fn new() -> Self {
        Self {
            inner: FdTable::new(),
            owners: FdTableOwner::new(),
        }
    }

    pub fn acquire_owner(&mut self) -> bool {
        self.owners.acquire()
    }

    /// Decrements handle ownership and, when the last owner exits, drains all
    /// installed files so the caller drops them outside the spinlock.
    pub fn release_owner_and_drain(&mut self) -> Vec<Arc<OpenFile>> {
        if self.owners.release() {
            self.inner.remove_range(0, u32::MAX)
        } else {
            Vec::new()
        }
    }

    pub fn set_nofile_limit(&mut self, limit: u64) {
        self.inner.set_nofile_limit(limit);
    }

    pub fn get(&self, fd: Fd) -> Option<Arc<OpenFile>> {
        self.inner.get(fd.0)
    }

    pub(super) fn slot(&self, fd: Fd) -> Option<&FileDescriptorEntry> {
        self.inner.slot(fd.0)
    }

    pub(super) fn slot_mut(&mut self, fd: Fd) -> Option<&mut FileDescriptorEntry> {
        self.inner.slot_mut(fd.0)
    }

    pub fn get_checked(&self, fd: Fd, needed: Rights) -> Result<Arc<OpenFile>> {
        self.inner.get_checked(fd.0, needed).map_err(map_err)
    }

    pub fn rights(&self, fd: Fd) -> Result<FdRights> {
        self.inner.rights(fd.0).map_err(map_err)
    }

    pub fn rights_mut(&mut self, fd: Fd) -> Result<&mut FdRights> {
        self.inner.rights_mut(fd.0).map_err(map_err)
    }

    pub fn get_passed(&self, fd: Fd) -> Result<PassedFd> {
        let slot = self.inner.slot(fd.0).ok_or(KernelError::BadFd)?;
        Ok(PassedFd {
            file: slot.file.clone(),
            rights: slot.rights,
        })
    }

    pub fn insert_passed(&mut self, passed: PassedFd, flags: FdFlags) -> Result<Fd> {
        self.inner
            .insert_with_flags_and_rights(passed.file, flags, passed.rights)
            .map(Fd)
            .map_err(map_err)
    }

    pub fn insert(&mut self, file: Arc<OpenFile>) -> Result<Fd> {
        self.insert_with_flags(file, FdFlags::default())
    }

    pub fn insert_with_flags(&mut self, file: Arc<OpenFile>, flags: FdFlags) -> Result<Fd> {
        self.inner
            .insert_with_flags_and_rights(file, flags, FdRights::UNLIMITED)
            .map(Fd)
            .map_err(map_err)
    }

    pub(super) fn try_insert_at(
        &mut self,
        fd: Fd,
        entry: FileDescriptorEntry,
    ) -> Result<Option<FileDescriptorEntry>> {
        self.inner.try_insert_at(fd.0, entry).map_err(map_err)
    }

    fn insert_above(&mut self, min_fd: Fd, file: Arc<OpenFile>, rights: FdRights) -> Result<Fd> {
        self.inner
            .insert_above(min_fd.0, file, rights)
            .map(Fd)
            .map_err(map_err)
    }

    pub fn add_flags(&mut self, fd: Fd, flags: FdFlags) -> Result<()> {
        self.inner.add_flags(fd.0, flags).map_err(map_err)
    }

    pub fn remove_flags(&mut self, fd: Fd, flags: FdFlags) -> Result<()> {
        self.inner.remove_flags(fd.0, flags).map_err(map_err)
    }

    pub fn set_cloexec_range(&mut self, first: u32, last: u32) {
        self.inner.set_cloexec_range(first, last);
    }

    pub fn set_cloexec_range_filtered(&mut self, first: u32, last: u32, except: bool) {
        self.inner.set_cloexec_range_filtered(first, last, except);
    }

    pub fn is_cloexec(&self, fd: Fd) -> bool {
        self.inner
            .slot(fd.0)
            .is_some_and(|s| s.flags.contains(FdFlags::CLOEXEC))
    }

    pub fn remove_range(&mut self, first: u32, last: u32) -> Vec<Arc<OpenFile>> {
        self.inner.remove_range(first, last)
    }

    pub fn remove_range_filtered(
        &mut self,
        first: u32,
        last: u32,
        except: bool,
        cloexec_only: bool,
    ) -> Vec<Arc<OpenFile>> {
        self.inner
            .remove_range_filtered(first, last, except, cloexec_only)
    }

    pub fn remove_range_pairs(
        &mut self,
        first: u32,
        last: u32,
        except: bool,
        cloexec_only: bool,
    ) -> Vec<(Fd, Arc<OpenFile>)> {
        self.inner
            .remove_range_pairs(first, last, except, cloexec_only)
            .into_iter()
            .map(|(fd, file)| (Fd(fd), file))
            .collect()
    }

    pub fn remove(&mut self, fd: Fd) -> Option<Arc<OpenFile>> {
        self.inner.remove(fd.0)
    }

    pub async fn close_cloexec_entries(&mut self) {
        for fd in self.inner.take_cloexec_entries() {
            if let Some(file) = Arc::into_inner(fd) {
                let (ops, ctx) = &mut *file.lock().await;
                let _ = ops.release(ctx).await;
            }
        }
    }

    pub fn reserve(&mut self) -> Result<FdReservation> {
        self.inner.reserve().map(FdReservation).map_err(map_err)
    }

    pub fn install_reserved(
        &mut self,
        reservation: FdReservation,
        file: Arc<OpenFile>,
        flags: FdFlags,
    ) -> core::result::Result<(), Arc<OpenFile>> {
        self.inner.install_reserved(reservation.0, file, flags)
    }

    pub fn unreserve(&mut self, reservation: FdReservation) {
        self.inner.unreserve(reservation.0);
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn open_fds(&self) -> Vec<i32> {
        self.inner.open_fds()
    }

    pub fn iter_entries(&self) -> impl Iterator<Item = (Fd, &Arc<OpenFile>)> {
        self.inner.iter_entries().map(|(fd, f)| (Fd(fd), f))
    }
}
