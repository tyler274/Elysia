use crate::{
    fs::{DummyInode, VFS},
    process::{Task, fd_table::Fd},
    sched::syscall_ctx::ProcessCtx,
};
use alloc::sync::Arc;
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{FileType, Inode, path::Path},
};
use security::capsicum::{Rights, check_beneath};

pub mod access;
pub mod chmod;
pub mod chown;
pub mod handle;
pub mod link;
pub mod mkdir;
pub mod open;
pub mod readlink;
pub mod rename;
pub mod stat;
pub mod statx;
pub mod symlink;
pub mod unlink;
pub mod utime;

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AtFlags: i32 {
        const AT_SYMLINK_NOFOLLOW = 0x100; // Do not follow symbolic links.
        const AT_EACCESS = 0x200;          // Check effective IDs in faccessat*.
        const AT_SYMLINK_FOLLOW = 0x400;   // Follow symbolic links.
        const AT_NO_AUTOMOUNT = 0x800;     // Suppress terminal automount traversal.
        const AT_EMPTY_PATH = 0x1000;      // Allow empty relative pathname.
    }
}

/// Given the paraters to one of the sys_{action}at syscalls, resolve the
/// arguments to a start node to which path should be applied.
pub(super) async fn resolve_at_start_node(
    ctx: &ProcessCtx,
    dirfd: Fd,
    path: &Path,
    flags: AtFlags,
) -> Result<Arc<dyn Inode>> {
    let task = ctx.shared().clone();
    let cap_mode = crate::process::capsicum::mode(&task.process).is_on();
    if cap_mode && (path.is_absolute() || dirfd.is_atcwd()) {
        return Err(KernelError::CapMode);
    }
    if flags.contains(AtFlags::AT_EMPTY_PATH) && path.as_str().is_empty() {
        // just return a dummy, since it'll operate on dirfd anyways
        return Ok(Arc::new(DummyInode {}));
    }

    let start_node: Arc<dyn Inode> = if cap_mode {
        // Capability mode: only lookups beneath a held directory with
        // `LOOKUP`, and never through `..`.
        check_beneath(path.as_str().as_bytes()).map_err(crate::process::capsicum::errno)?;
        let file = task
            .fd_table
            .shared()
            .lock_save_irq()
            .get_checked(dirfd, Rights::LOOKUP)?;
        let inode = file.inode().ok_or(KernelError::NotSupported)?;
        if inode.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }
        inode
    } else if path.is_absolute() || dirfd.is_atcwd() {
        VFS::path_base(path, &task)
    } else {
        // Path is relative to the directory specified by dirfd.
        let file = task
            .fd_table
            .shared()
            .lock_save_irq()
            .get(dirfd)
            .ok_or(KernelError::BadFd)?;

        let inode = file.inode().ok_or(KernelError::NotSupported)?;

        if inode.getattr().await?.file_type != FileType::Directory {
            return Err(FsError::NotADirectory.into());
        }

        inode
    };

    Ok(start_node)
}

pub(super) async fn resolve_start_mnt(dirfd: Fd, path: &Path, task: &Arc<Task>) -> u64 {
    if path.is_absolute() {
        mount::ROOT_MOUNT_ID
    } else if dirfd.is_atcwd() {
        let cwd = alloc::string::String::from(task.fs.cwd_path().as_str());
        VFS.resolve_start_mnt(Some(&cwd), task).await
    } else {
        let (mnt_id, base_abs) = match task.fd_table.shared().lock_save_irq().get(dirfd) {
            Some(f) => (
                f.mnt_id(),
                f.path().map(|p| alloc::string::String::from(p.as_str())),
            ),
            None => return mount::ROOT_MOUNT_ID,
        };
        if mnt_id != mount::ROOT_MOUNT_ID {
            mnt_id
        } else {
            VFS.resolve_start_mnt(base_abs.as_deref(), task).await
        }
    }
}

pub(super) async fn resolve_path_flags_with_mnt(
    dirfd: Fd,
    path: &Path,
    root: Arc<dyn Inode>,
    task: &Arc<Task>,
    flags: AtFlags,
) -> Result<(Arc<dyn Inode>, u64)> {
    // simply return the inode that dirfd refers to
    if flags.contains(AtFlags::AT_EMPTY_PATH) && path.as_str().is_empty() {
        return Ok(if dirfd.is_atcwd() {
            let (inode, cwd) = task.fs.cwd();
            let mnt = VFS.resolve_start_mnt(Some(cwd.as_str()), task).await;
            (inode, mnt)
        } else {
            let file = task
                .fd_table
                .shared()
                .lock_save_irq()
                .get(dirfd)
                .ok_or(KernelError::BadFd)?;
            let inode = file.inode().ok_or(KernelError::NotSupported)?;
            (inode, file.mnt_id())
        });
    };

    let start_mnt = resolve_start_mnt(dirfd, path, task).await;
    let follow_last = !flags.contains(AtFlags::AT_SYMLINK_NOFOLLOW);
    VFS.resolve_path_with_mnt_from(path, root, follow_last, start_mnt, task)
        .await
}

pub(super) async fn resolve_path_flags(
    dirfd: Fd,
    path: &Path,
    root: Arc<dyn Inode>,
    task: &Arc<Task>,
    flags: AtFlags,
) -> Result<Arc<dyn Inode>> {
    resolve_path_flags_with_mnt(dirfd, path, root, task, flags)
        .await
        .map(|(inode, _)| inode)
}
