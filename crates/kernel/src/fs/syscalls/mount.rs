use crate::{
    fs::{
        VFS,
        fops::FileOps,
        open_file::OpenFile,
        syscalls::at::{AtFlags, resolve_at_start_node, resolve_path_flags},
    },
    memory::uaccess::{copy_from_user_slice, cstr::UserCStr},
    process::fd_table::{Fd, FdFlags},
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};
use alloc::{borrow::ToOwned, boxed::Box, sync::Arc};
use async_trait::async_trait;
use core::ffi::c_char;
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, path::Path},
    memory::address::{TUA, UA},
    proc::caps::CapabilitiesFlags,
};
use mount::{
    AT_EMPTY_PATH_RAW, AT_SYMLINK_NOFOLLOW_RAW, MOUNT_ATTR_MAX_SIZE, MOUNT_ATTR_SIZE_VER0,
    MountAction, MountAttrTable, MountError, MountFlags, OPEN_TREE_CLOEXEC, classify_mount_flags,
    decode_mount_attr, format_zfs_mount_options, normalize_fs_name, validate_open_tree_flags,
};

fn check_mount_capable(task: &crate::process::Task) -> Result<()> {
    crate::process::landlock::deny_topology_change(task)?;
    let ns_allowed = task.in_user_ns.load(core::sync::atomic::Ordering::Acquire)
        && task.mount_ns.lock_save_irq().is_some();
    if ns_allowed {
        return Ok(());
    }
    task.creds
        .lock_save_irq()
        .caps()
        .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
}

pub async fn sys_mount(
    ctx: &ProcessCtx,
    dev_name: TUA<c_char>,
    dir_name: TUA<c_char>,
    type_: TUA<c_char>,
    flags: i64,
    data: UA,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    check_mount_capable(ctx.shared())?;
    let flags = MountFlags::from_bits_truncate(flags as u64);
    if classify_mount_flags(flags) == MountAction::NoopPropagation {
        return Ok(0);
    }
    let mut dev_buf = [0u8; 1024];
    let dev_name = if dev_name.is_null() {
        None
    } else {
        Some(
            UserCStr::from_ptr(dev_name)
                .copy_from_user(&mut dev_buf)
                .await?,
        )
    };
    let mut dir_buf = [0u8; 1024];
    let dir_name = UserCStr::from_ptr(dir_name)
        .copy_from_user(&mut dir_buf)
        .await?;
    let mount_point = VFS
        .resolve_path(Path::new(dir_name), VFS.root_inode(), ctx.shared())
        .await?;

    if flags.contains(MountFlags::MS_BIND) {
        if flags.contains(MountFlags::MS_REMOUNT) {
            return Ok(0);
        }
        let src_path = dev_name.ok_or(KernelError::InvalidValue)?;
        let src_inode = VFS
            .resolve_path(Path::new(src_path), VFS.root_inode(), ctx.shared())
            .await?;
        VFS.bind_mount(mount_point, src_inode, ctx.shared()).await?;
        return Ok(0);
    }

    let mut type_buf = [0u8; 1024];
    let fs_type = if type_.is_null() {
        None
    } else {
        Some(
            UserCStr::from_ptr(type_)
                .copy_from_user(&mut type_buf)
                .await?,
        )
    };

    let fs_name = normalize_fs_name(fs_type.or(dev_name).ok_or(KernelError::NotSupported)?);

    let mut data_buf = [0u8; 2048];
    let zfs_options;
    let mount_options = if fs_name == "zfs" {
        let data = if data.is_null() {
            ""
        } else {
            let raw = UserCStr::from_ptr(TUA::<c_char>::from_value(data.value()))
                .copy_raw_from_user(&mut data_buf)
                .await?;
            core::str::from_utf8(raw).map_err(|_| KernelError::OpNotSupported)?
        };
        let in_user_ns = ctx
            .shared()
            .in_user_ns
            .load(core::sync::atomic::Ordering::Acquire);
        zfs_options = format_zfs_mount_options(
            dev_name,
            data,
            flags.contains(MountFlags::MS_RDONLY),
            in_user_ns,
        )
        .map_err(|err| match err {
            MountError::PermissionDenied | MountError::LockedFlagViolation => {
                elysia_lib::error::FsError::PermissionDenied.into()
            }
            MountError::InvalidValue => KernelError::InvalidValue,
            MountError::OpNotSupported => KernelError::OpNotSupported,
            MountError::MountLimitExceeded => KernelError::NoSpace,
            MountError::BindCycle => elysia_lib::error::FsError::Loop.into(),
        })?;
        zfs_options.as_deref()
    } else if data.is_null() {
        None
    } else {
        Some(
            UserCStr::from_ptr(TUA::<c_char>::from_value(data.value()))
                .copy_from_user(&mut data_buf)
                .await?,
        )
    };

    #[cfg(target_arch = "x86_64")]
    let blkdev = dev_name.and_then(|name| {
        crate::drivers::virtio::block_device_by_name(name).or_else(|| {
            let short = name.strip_prefix("/dev/").unwrap_or(name);
            if short == "nvme0n1" {
                crate::drivers::nvme::primary_nvme_block_device()
            } else {
                None
            }
        })
    });
    #[cfg(not(target_arch = "x86_64"))]
    let blkdev = None;
    VFS.mount_with_options_and_flags(
        mount_point,
        fs_name,
        blkdev,
        mount_options,
        flags.contains(MountFlags::MS_NOEXEC),
        ctx.shared(),
    )
    .await?;
    Ok(0)
}

pub async fn sys_umount2(ctx: &ProcessCtx, target: TUA<c_char>, _flags: i32) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    check_mount_capable(ctx.shared())?;
    let mut buf = [0u8; 1024];
    let target_path = UserCStr::from_ptr(target).copy_from_user(&mut buf).await?;
    let target_inode = VFS
        .resolve_path(Path::new(target_path), VFS.root_inode(), ctx.shared())
        .await?;
    VFS.unmount(target_inode, ctx.shared()).await?;
    Ok(0)
}

/// Linux `fsopen(2)` (x86_64 nr=430): validate arguments and return
/// `NotSupported` quietly so callers fall back cleanly to `mount(2)`.
pub async fn sys_fsopen(_ctx: &ProcessCtx, fs_name: TUA<c_char>, flags: u32) -> Result<usize> {
    const FSOPEN_CLOEXEC: u32 = 1;
    if (flags & !FSOPEN_CLOEXEC) != 0 {
        return Err(KernelError::InvalidValue);
    }
    let mut buf = [0u8; 64];
    let _ = UserCStr::from_ptr(fs_name).copy_from_user(&mut buf).await?;
    Err(KernelError::NotSupported)
}

static MOUNT_ATTRS: SpinLock<MountAttrTable> = SpinLock::new(MountAttrTable::new());

struct OpenTreeFile;

#[async_trait]
impl FileOps for OpenTreeFile {
    async fn readat(&mut self, _b: UA, _c: usize, _o: u64) -> Result<usize> {
        Err(KernelError::BadFd)
    }
    async fn writeat(&mut self, _b: UA, _c: usize, _o: u64) -> Result<usize> {
        Err(KernelError::BadFd)
    }
}

const fn map_mount_err(err: MountError) -> KernelError {
    match err {
        MountError::PermissionDenied | MountError::LockedFlagViolation => KernelError::NotPermitted,
        MountError::InvalidValue => KernelError::InvalidValue,
        MountError::OpNotSupported => KernelError::OpNotSupported,
        MountError::MountLimitExceeded => KernelError::NoSpace,
        MountError::BindCycle => KernelError::Fs(FsError::Loop),
    }
}

async fn resolve_mount_target(
    ctx: &ProcessCtx,
    dfd: Fd,
    pathname: TUA<c_char>,
    flags: u32,
) -> Result<(
    Arc<crate::process::Task>,
    Arc<dyn elysia_lib::fs::Inode>,
    alloc::string::String,
)> {
    let mut buf = [0u8; 1024];
    let raw = UserCStr::from_ptr(pathname)
        .copy_from_user(&mut buf)
        .await?;
    let path = Path::new(raw);
    let mut at = AtFlags::empty();
    if (flags & AT_SYMLINK_NOFOLLOW_RAW) != 0 {
        at |= AtFlags::AT_SYMLINK_NOFOLLOW;
    }
    if (flags & AT_EMPTY_PATH_RAW) != 0 {
        at |= AtFlags::AT_EMPTY_PATH;
    }
    let task = ctx.shared().clone();
    let start = resolve_at_start_node(ctx, dfd, path, at).await?;
    let node = resolve_path_flags(dfd, path, start, &task, at).await?;
    Ok((task, node, raw.to_owned()))
}

/// Linux `open_tree(2)` syscall handler (x86_64/arm64 nr=428).
pub async fn sys_open_tree(
    ctx: &ProcessCtx,
    dfd: usize,
    pathname: usize,
    flags: usize,
) -> Result<usize> {
    let (dfd, pathname, flags) = (
        Fd::from(dfd as u64),
        TUA::from_value(pathname),
        flags as u32,
    );
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    check_mount_capable(ctx.shared())?;
    validate_open_tree_flags(flags).map_err(map_mount_err)?;
    let (task, node, raw) = resolve_mount_target(ctx, dfd, pathname, flags).await?;
    let mut of = OpenFile::new(Box::new(OpenTreeFile), OpenFlags::O_RDONLY);
    of.set_inode(node);
    if !raw.is_empty() {
        of.set_path(elysia_lib::fs::pathbuf::PathBuf::from(raw));
    }
    let fd_flags = if (flags & OPEN_TREE_CLOEXEC) != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    Ok(task
        .fd_table
        .lock_save_irq()
        .insert_with_flags(Arc::new(of), fd_flags)?
        .as_raw() as usize)
}

/// Linux `mount_setattr(2)` syscall handler (x86_64/arm64 nr=442).
pub async fn sys_mount_setattr(
    ctx: &ProcessCtx,
    dfd: usize,
    pathname: usize,
    flags: usize,
    uattr: usize,
    size: usize,
) -> Result<usize> {
    let (dfd, pathname, flags, uattr) = (
        Fd::from(dfd as u64),
        TUA::from_value(pathname),
        flags as u32,
        UA::from_value(uattr),
    );
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    check_mount_capable(ctx.shared())?;
    if size < MOUNT_ATTR_SIZE_VER0 {
        return Err(KernelError::InvalidValue);
    }
    if size > MOUNT_ATTR_MAX_SIZE {
        return Err(KernelError::TooLarge);
    }
    let mut raw = [0u8; MOUNT_ATTR_MAX_SIZE];
    copy_from_user_slice(uattr, &mut raw[..size]).await?;
    let (attr_set, attr_clr, prop) =
        decode_mount_attr(&raw[..size], flags).map_err(map_mount_err)?;
    let (task, node, _) = resolve_mount_target(ctx, dfd, pathname, flags).await?;
    let in_user_ns = task.in_user_ns.load(core::sync::atomic::Ordering::Acquire);
    MOUNT_ATTRS
        .lock_save_irq()
        .apply(node.id().fs_id(), attr_set, attr_clr, prop, in_user_ns)
        .map_err(map_mount_err)?;
    Ok(0)
}
