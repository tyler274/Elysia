use crate::{
    fs::{
        VFS,
        fops::FileOps,
        open_file::OpenFile,
        syscalls::at::{AtFlags, resolve_at_start_node, resolve_path_flags_with_mnt},
    },
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice, cstr::UserCStr},
    process::{
        Task,
        fd_table::{Fd, FdFlags},
    },
    sched::syscall_ctx::ProcessCtx,
    sync::SpinLock,
};
use alloc::{borrow::ToOwned, boxed::Box, string::String, sync::Arc};
use async_trait::async_trait;
use core::{any::Any, ffi::c_char, sync::atomic::Ordering};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::{BlockDevice, Filesystem, Inode, OpenFlags, path::Path, pathbuf::PathBuf},
    memory::address::{TUA, UA},
    proc::caps::CapabilitiesFlags,
};
use mount::*;

type DetachedFs = (Arc<dyn Filesystem>, MountFlags, String);
type FsCtxArc = Arc<SpinLock<FsCtx>>;

static MOUNT_ATTRS: SpinLock<MountAttrTable> = SpinLock::new(MountAttrTable::new());

async fn read_str(p: TUA<c_char>, b: &mut [u8]) -> Result<&str> {
    UserCStr::from_ptr(p).copy_from_user(b).await
}

async fn read_opt(p: TUA<c_char>, b: &mut [u8]) -> Result<Option<&str>> {
    if p.is_null() {
        Ok(None)
    } else {
        Ok(Some(read_str(p, b).await?))
    }
}

async fn res_path(p: TUA<c_char>, t: &Arc<Task>, nofollow: bool) -> Result<Arc<dyn Inode>> {
    let mut b = [0u8; 1024];
    let path = Path::new(read_str(p, &mut b).await?);
    let (base, start_mnt) = if path.is_absolute() {
        (t.fs.root_inode(), ROOT_MOUNT_ID)
    } else {
        let (cwd_node, cwd_path_buf) = t.fs.cwd();
        let cwd_path = String::from(cwd_path_buf.as_str());
        let mid = VFS.resolve_start_mnt(Some(&cwd_path), t).await;
        (cwd_node, mid)
    };
    if nofollow {
        VFS.resolve_path_nofollow_from_mnt(path, base, start_mnt, t)
            .await
    } else {
        VFS.resolve_path_from_mnt(path, base, start_mnt, t).await
    }
}

fn map_err(e: MountError) -> KernelError {
    match e {
        MountError::PermissionDenied | MountError::LockedFlagViolation => {
            FsError::PermissionDenied.into()
        }
        MountError::InvalidValue => KernelError::InvalidValue,
        MountError::OpNotSupported => KernelError::OpNotSupported,
        MountError::MountLimitExceeded | MountError::QuotaExceeded => KernelError::NoSpace,
        MountError::BindCycle => FsError::Loop.into(),
    }
}

fn cap_ok(ctx: &ProcessCtx) -> Result<(bool, bool)> {
    let t = ctx.shared();
    crate::process::capsicum::check_global(&t.process)?;
    crate::process::landlock::deny_topology_change(t)?;
    let userns = t.in_user_ns.load(Ordering::Acquire);
    let cap = t
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
    if !(cap || (userns && t.mount_ns.lock_save_irq().is_some())) {
        return Err(KernelError::NotPermitted);
    }
    Ok((cap, userns))
}

fn blkdev_opt(name: Option<&str>) -> Option<Box<dyn BlockDevice>> {
    #[cfg(target_arch = "x86_64")]
    return name.and_then(|n| {
        crate::drivers::virtio::block_device_by_name(n)
            .or_else(|| crate::drivers::nvme::nvme_block_device_by_name(n))
    });
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = name;
        None
    }
}

fn put_fd(
    t: &Arc<Task>,
    ops: Box<dyn FileOps>,
    node: Option<Arc<dyn Inode>>,
    mnt_id: Option<u64>,
    raw: &str,
    clo: bool,
) -> Result<usize> {
    let mut of = OpenFile::new(ops, OpenFlags::O_RDONLY);
    if let Some(n) = node {
        of.set_inode(n);
    }
    if let Some(m) = mnt_id {
        of.set_mnt_id(m);
    }
    if !raw.is_empty() {
        of.set_path(PathBuf::from(raw));
    }
    let f = if clo {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };
    Ok(t.alloc_fd(Arc::new(of), f)?.as_raw() as usize)
}

pub(crate) struct OpenTreeFile {
    detached: Option<DetachedFs>,
}
impl OpenTreeFile {
    pub(crate) const fn empty() -> Self {
        Self { detached: None }
    }
}
struct FsCtx {
    state: FsContextState,
    fs: Option<Arc<dyn Filesystem>>,
    pick: Option<(u64, u64)>,
}
struct FsCtxFile(FsCtxArc);

macro_rules! mount_fops {
    ($t:ty, $r:expr) => {
        #[async_trait]
        impl FileOps for $t {
            async fn read(
                &mut self,
                _: &mut crate::fs::open_file::FileCtx,
                _: UA,
                _: usize,
            ) -> Result<usize> {
                $r
            }
            async fn readat(&mut self, _: UA, _: usize, _: u64) -> Result<usize> {
                $r
            }
            async fn writeat(&mut self, _: UA, _: usize, _: u64) -> Result<usize> {
                Err(KernelError::BadFd)
            }
            fn as_mount_fd(&mut self) -> Option<&mut dyn Any> {
                Some(self)
            }
        }
    };
}
mount_fops!(OpenTreeFile, Err(KernelError::BadFd));
mount_fops!(FsCtxFile, Ok(xattr::ENODATA_RET));

fn get_fd(t: &Arc<Task>, fd: usize) -> Result<Arc<OpenFile>> {
    t.fd_table
        .shared()
        .lock_save_irq()
        .get(Fd::from(fd as u64))
        .ok_or(KernelError::BadFd)
}

async fn get_fc(t: &Arc<Task>, fd: usize) -> Result<FsCtxArc> {
    let f = get_fd(t, fd)?;
    let mut g = f.lock().await;
    g.0.as_mount_fd()
        .and_then(|a| a.downcast_mut::<FsCtxFile>())
        .map(|f| f.0.clone())
        .ok_or(KernelError::InvalidValue)
}

async fn resolve_tgt(
    ctx: &ProcessCtx,
    dfd: usize,
    path: usize,
    flags: u32,
) -> Result<(Arc<Task>, Arc<dyn Inode>, u64, String)> {
    let mut b = [0u8; 1024];
    let raw = read_str(TUA::from_value(path), &mut b).await?;
    let p = Path::new(raw);
    let mut at = AtFlags::empty();
    if (flags & AT_SYMLINK_NOFOLLOW_RAW) != 0 {
        at |= AtFlags::AT_SYMLINK_NOFOLLOW;
    }
    if (flags & AT_EMPTY_PATH_RAW) != 0 {
        at |= AtFlags::AT_EMPTY_PATH;
    }
    let t = ctx.shared().clone();
    let d = Fd::from(dfd as u64);
    let s = resolve_at_start_node(ctx, d, p, at).await?;
    let (node, mnt_id) = resolve_path_flags_with_mnt(d, p, s, &t, at).await?;
    Ok((t, node, mnt_id, raw.to_owned()))
}

fn display_mount_path(t: &Arc<Task>, raw: &str) -> String {
    if let Some(n) = proc_fmt::parse_proc_fd_link(raw)
        && let Some(p) = t
            .fd_table
            .shared()
            .lock_save_irq()
            .get(Fd(n as i32))
            .and_then(|f| f.path().map(|p| String::from(p.as_str())))
            .filter(|p| p.starts_with('/'))
    {
        return p;
    }
    if raw.starts_with('/') {
        return raw.to_owned();
    }
    let cwd = String::from(t.fs.cwd_path().as_str());
    prctl::statmount_openat2::normalize_abs_path(Some(&cwd), raw)
}

fn rec_mnt(k: (u64, u64), f: MountFlags, u: bool, task: &Task) -> Result<()> {
    VFS.record_mount_security(k, f, u, task).map_err(map_err)
}

fn rem_mnt(k: (u64, u64), f: MountFlags, c: bool, u: bool, task: &Task) -> Result<MountFlags> {
    VFS.remount_security(k, f, c, u, task).map_err(map_err)
}

fn key_of(n: &Arc<dyn Inode>) -> (u64, u64) {
    (n.id().fs_id(), n.id().inode_id())
}

pub async fn sys_mount(
    ctx: &ProcessCtx,
    dev: TUA<c_char>,
    dir: TUA<c_char>,
    ty: TUA<c_char>,
    flags: i64,
    data: UA,
) -> Result<usize> {
    let (cap, userns) = cap_ok(ctx)?;
    let flags = MountFlags::from_bits_truncate(flags as u64);
    if classify_mount_flags(flags) == MountAction::NoopPropagation {
        return Ok(0);
    }
    let (mut db, mut tb, mut optb) = ([0u8; 1024], [0u8; 1024], [0u8; 2048]);
    let dev = read_opt(dev, &mut db).await?;
    let mut dir_buf = [0u8; 1024];
    let dir_path = read_str(dir, &mut dir_buf).await?;
    let disp_dir = display_mount_path(ctx.shared(), dir_path);
    let (mp, mp_mnt) = VFS
        .resolve_with_mnt(Path::new(&disp_dir), ctx.shared(), false)
        .await?;
    let fs_ty = read_opt(ty, &mut tb).await?;
    if flags.contains(MountFlags::MS_REMOUNT) {
        let _ = is_remount_fstype_agnostic(fs_ty);
        let (rem_node, mid) = VFS
            .resolve_with_mnt(Path::new(&disp_dir), ctx.shared(), true)
            .await?;
        let eff = rem_mnt(key_of(&rem_node), flags, cap, userns, ctx.shared())?;
        VFS.set_mount_read_only(mid, eff.contains(MountFlags::MS_RDONLY), ctx.shared());
        VFS.set_mount_nosuid(mid, eff.contains(MountFlags::MS_NOSUID), ctx.shared());
        return Ok(0);
    }
    if flags.contains(MountFlags::MS_MOVE) {
        let src_path = dev.ok_or(KernelError::InvalidValue)?;
        let disp_src = display_mount_path(ctx.shared(), src_path);
        let (_, src_mnt) = VFS
            .resolve_with_mnt(Path::new(&disp_src), ctx.shared(), true)
            .await?;
        if disp_dir == "/" && src_mnt != ROOT_MOUNT_ID {
            VFS.pivot_to_root(src_mnt, ctx.shared())?;
        } else {
            VFS.move_mount(src_mnt, mp_mnt, mp, Some(&disp_dir), ctx.shared())
                .await?;
        }
        return Ok(0);
    }
    if flags.contains(MountFlags::MS_BIND) {
        let disp_src = display_mount_path(ctx.shared(), dev.ok_or(KernelError::InvalidValue)?);
        let (src, src_mnt) = VFS
            .resolve_with_mnt(Path::new(&disp_src), ctx.shared(), true)
            .await?;
        let rec = flags.contains(MountFlags::MS_REC);
        let eff = effective_mount_flags(flags, userns);
        let inherit_nosuid =
            VFS.is_mount_nosuid(src_mnt, ctx.shared()) || eff.contains(MountFlags::MS_NOSUID);
        let inherit_ro =
            VFS.is_mount_read_only(src_mnt, ctx.shared()) || eff.contains(MountFlags::MS_RDONLY);
        let child_mnt = VFS
            .bind_mount(
                mp_mnt,
                mp,
                src_mnt,
                src,
                rec,
                Some(&disp_src),
                Some(&disp_dir),
                ctx.shared(),
            )
            .await?;
        VFS.set_mount_read_only(child_mnt, inherit_ro, ctx.shared());
        VFS.set_mount_nosuid(child_mnt, inherit_nosuid, ctx.shared());
        return Ok(0);
    }
    let eff = effective_mount_flags(flags, userns);
    if !allows_suid_mount(eff, cap, userns) {
        return Err(FsError::PermissionDenied.into());
    }
    let name = normalize_fs_name(fs_ty.or(dev).ok_or(KernelError::NotSupported)?);
    let dp = TUA::<c_char>::from_value(data.value());
    let zfs_opt;
    let opts = if name == "zfs" {
        let raw = if data.is_null() {
            &[][..]
        } else {
            UserCStr::from_ptr(dp).copy_raw_from_user(&mut optb).await?
        };
        let s = core::str::from_utf8(raw).map_err(|_| KernelError::OpNotSupported)?;
        zfs_opt = format_zfs_mount_options(dev, s, flags.contains(MountFlags::MS_RDONLY), userns)
            .map_err(map_err)?;
        zfs_opt.as_deref()
    } else {
        read_opt(dp, &mut optb).await?
    };
    let fs = VFS
        .create_fs_instance_with_options(name, blkdev_opt(dev), opts)
        .await?;
    let root_key = key_of(&fs.root_inode().await?);
    let child_mnt = VFS
        .attach_fs_at(
            mp_mnt,
            mp,
            fs,
            Some(name),
            Some(&disp_dir),
            eff.contains(MountFlags::MS_NOEXEC),
            ctx.shared(),
        )
        .await?;
    VFS.set_mount_read_only(child_mnt, eff.contains(MountFlags::MS_RDONLY), ctx.shared());
    VFS.set_mount_nosuid(child_mnt, eff.contains(MountFlags::MS_NOSUID), ctx.shared());
    rec_mnt(root_key, eff, userns, ctx.shared())?;
    Ok(0)
}

pub async fn sys_pivot_root(
    ctx: &ProcessCtx,
    new_root: TUA<c_char>,
    put_old: TUA<c_char>,
) -> Result<usize> {
    cap_ok(ctx)?;
    let (mut nb, mut ob) = ([0u8; 1024], [0u8; 1024]);
    let new_raw = read_str(new_root, &mut nb).await?;
    let old_raw = read_str(put_old, &mut ob).await?;
    let task = ctx.shared();
    let disp_new = display_mount_path(task, new_raw);
    let disp_old = display_mount_path(task, old_raw);
    let rel_old = validate_pivot_root_paths(&disp_new, &disp_old).map_err(map_err)?;
    let (new_node, new_mnt) = VFS
        .resolve_with_mnt(Path::new(&disp_new), task, true)
        .await?;
    if new_node.getattr().await?.file_type != elysia_lib::fs::FileType::Directory {
        return Err(FsError::NotADirectory.into());
    }
    if new_mnt == ROOT_MOUNT_ID || !VFS.is_mount_root_in(new_node.id(), new_mnt, Some(task)) {
        return Err(FsError::Busy.into());
    }
    let (old_node, old_mnt) = VFS
        .resolve_with_mnt(Path::new(&disp_old), task, false)
        .await?;
    if old_node.getattr().await?.file_type != elysia_lib::fs::FileType::Directory {
        return Err(FsError::NotADirectory.into());
    }
    let put_old_arg = rel_old
        .as_deref()
        .map(|rel| (old_mnt, key_of(&old_node), rel));
    VFS.pivot_root_ns(new_mnt, put_old_arg, task)?;
    task.fs.set_root_and_cwd(
        (new_node.clone(), PathBuf::from("/")),
        (new_node, PathBuf::from("/")),
    );
    Ok(0)
}

pub async fn sys_umount2(ctx: &ProcessCtx, target: TUA<c_char>, flags: i32) -> Result<usize> {
    cap_ok(ctx)?;
    let plan = decode_umount_flags(flags).map_err(map_err)?;
    let n = res_path(target, ctx.shared(), plan.nofollow).await?;
    let k = key_of(&n);
    if VFS
        .unmount_with_opts(n, plan.skip_sync, ctx.shared())
        .await?
    {
        VFS.remove_mount_security(k, ctx.shared());
    }
    Ok(0)
}

pub async fn sys_fsopen(ctx: &ProcessCtx, fs_name: TUA<c_char>, flags: u32) -> Result<usize> {
    cap_ok(ctx)?;
    validate_fsopen_flags(flags).map_err(map_err)?;
    let mut b = [0u8; MAX_FS_CONFIG_KEY_BYTES];
    let name = normalize_fs_name(read_str(fs_name, &mut b).await?);
    if crate::drivers::DM
        .lock_save_irq()
        .find_by_name(name)
        .and_then(|d| d.as_filesystem_driver())
        .is_none()
    {
        return Err(FsError::NoDevice.into());
    }
    let fc = FsCtx {
        state: FsContextState::new_create(name.to_owned()),
        fs: None,
        pick: None,
    };
    put_fd(
        ctx.shared(),
        Box::new(FsCtxFile(Arc::new(SpinLock::new(fc)))),
        None,
        None,
        "",
        (flags & FSOPEN_CLOEXEC) != 0,
    )
}

pub async fn sys_fspick(ctx: &ProcessCtx, dfd: usize, path: usize, flags: usize) -> Result<usize> {
    cap_ok(ctx)?;
    let f = flags as u32;
    validate_fspick_flags(f).map_err(map_err)?;
    let (t, node, mnt_id, raw) = resolve_tgt(ctx, dfd, path, fspick_to_at_flags(f)).await?;
    let k = key_of(&node);
    let cur = VFS
        .get_mount_security(k, &t)
        .map(|(fl, _)| fl)
        .unwrap_or(MountFlags::empty());
    let fc = FsCtx {
        state: FsContextState::new_reconfigure(cur),
        fs: None,
        pick: Some(k),
    };
    put_fd(
        &t,
        Box::new(FsCtxFile(Arc::new(SpinLock::new(fc)))),
        Some(node),
        Some(mnt_id),
        &raw,
        (f & FSPICK_CLOEXEC) != 0,
    )
}

pub async fn sys_fsconfig(
    ctx: &ProcessCtx,
    fd: usize,
    cmd: usize,
    key: usize,
    val: usize,
    aux: usize,
) -> Result<usize> {
    let (cap, userns) = cap_ok(ctx)?;
    let cmd = decode_fsconfig_cmd(cmd as u32).map_err(map_err)?;
    let t = ctx.shared().clone();
    let fc = get_fc(&t, fd).await?;
    let (kp, vp) = (
        TUA::<c_char>::from_value(key),
        TUA::<c_char>::from_value(val),
    );
    let (mut kb, mut vb) = (
        [0u8; MAX_FS_CONFIG_KEY_BYTES],
        [0u8; MAX_FS_CONFIG_VALUE_BYTES],
    );
    match cmd {
        FsConfigCmd::CmdCreate | FsConfigCmd::CmdReconfigure
            if !kp.is_null() || !vp.is_null() || aux != 0 =>
        {
            return Err(KernelError::InvalidValue);
        }
        FsConfigCmd::CmdCreate => {
            let (name, src, opts) = {
                let g = fc.lock_save_irq();
                if g.state.phase != FsContextPhase::Configuring {
                    return Err(KernelError::InvalidValue);
                }
                (
                    g.state.fs_name.clone(),
                    g.state.source.clone(),
                    g.state.options_csv(),
                )
            };
            let fs = VFS
                .create_fs_instance_with_options(&name, blkdev_opt(src.as_deref()), opts.as_deref())
                .await?;
            let mut g = fc.lock_save_irq();
            g.state.mark_created().map_err(map_err)?;
            g.fs = Some(fs);
        }
        FsConfigCmd::CmdReconfigure => {
            let (pk, req) = {
                let g = fc.lock_save_irq();
                (
                    g.pick.ok_or(KernelError::InvalidValue)?,
                    g.state.ensure_reconfigurable().map_err(map_err)?,
                )
            };
            rem_mnt(pk, req, cap, userns, &t)?;
        }
        FsConfigCmd::SetFlag if vp.is_null() && aux == 0 => {
            let k = read_str(kp, &mut kb).await?;
            fc.lock_save_irq().state.set_flag(k).map_err(map_err)?;
        }
        FsConfigCmd::SetString | FsConfigCmd::SetPath | FsConfigCmd::SetPathEmpty => {
            let (k, v) = (read_str(kp, &mut kb).await?, read_str(vp, &mut vb).await?);
            fc.lock_save_irq().state.set_string(k, v).map_err(map_err)?;
        }
        FsConfigCmd::SetBinary if aux > 0 && aux <= MAX_FS_CONFIG_VALUE_BYTES && !vp.is_null() => {
            let k = read_str(kp, &mut kb).await?;
            copy_from_user_slice(UA::from_value(val), &mut vb[..aux]).await?;
            fc.lock_save_irq()
                .state
                .set_binary(k, &vb[..aux])
                .map_err(map_err)?;
        }
        FsConfigCmd::SetFd if vp.is_null() && (aux as i32) >= 0 => {
            let k = read_str(kp, &mut kb).await?;
            let _ = get_fd(&t, aux)?;
            fc.lock_save_irq()
                .state
                .set_fd(k, aux as i32)
                .map_err(map_err)?;
        }
        _ => return Err(KernelError::InvalidValue),
    }
    Ok(0)
}

pub async fn sys_fsmount(
    ctx: &ProcessCtx,
    fs_fd: usize,
    flags: usize,
    attr: usize,
) -> Result<usize> {
    let (_, userns) = cap_ok(ctx)?;
    let mf = validate_fsmount_req(flags as u32, attr as u32).map_err(map_err)?;
    let t = ctx.shared().clone();
    let fc = get_fc(&t, fs_fd).await?;
    let (fs, eff, name) = {
        let mut g = fc.lock_save_irq();
        let eff = g.state.mark_mounted(mf, userns).map_err(map_err)?;
        (
            g.fs.take().ok_or(KernelError::InvalidValue)?,
            eff,
            g.state.fs_name.clone(),
        )
    };
    let root = fs.root_inode().await?;
    fc.lock_save_irq().pick = Some(key_of(&root));
    put_fd(
        &t,
        Box::new(OpenTreeFile {
            detached: Some((fs, eff, name)),
        }),
        Some(root),
        None,
        "",
        (flags as u32 & FSMOUNT_CLOEXEC) != 0,
    )
}

pub async fn sys_move_mount(
    ctx: &ProcessCtx,
    fdfd: usize,
    fpath: usize,
    tdfd: usize,
    tpath: usize,
    flags: usize,
) -> Result<usize> {
    let (_, userns) = cap_ok(ctx)?;
    let f = flags as u32;
    validate_move_mount_flags(f).map_err(map_err)?;
    let (t, to_node, _, to_path) = resolve_tgt(ctx, tdfd, tpath, move_mount_to_at_flags(f)).await?;
    let mut det = None;
    let mut fb = [0u8; 1024];
    let mut from_mnt = ROOT_MOUNT_ID;
    let from_node = if (f & MOVE_MOUNT_F_EMPTY_PATH) != 0
        && read_str(TUA::from_value(fpath), &mut fb).await?.is_empty()
    {
        let file = get_fd(&t, fdfd)?;
        let mut g = file.lock().await;
        if let Some(ot) =
            g.0.as_mount_fd()
                .and_then(|a| a.downcast_mut::<OpenTreeFile>())
        {
            det = ot.detached.take();
        }
        drop(g);
        if let Some(fp) = file.path()
            && fp.is_absolute()
            && let Ok((_, mid)) = VFS.resolve_with_mnt(fp, &t, true).await
        {
            from_mnt = mid;
        }
        file.inode().ok_or(KernelError::InvalidValue)?
    } else {
        let (_, node, _, raw_from) =
            resolve_tgt(ctx, fdfd, fpath, move_mount_from_at_flags(f)).await?;
        let disp_from = display_mount_path(&t, &raw_from);
        if let Ok((_, mid)) = VFS.resolve_with_mnt(Path::new(&disp_from), &t, true).await {
            from_mnt = mid;
        }
        node
    };
    let disp_to = display_mount_path(&t, &to_path);
    let to_mnt = VFS
        .resolve_with_mnt(Path::new(&disp_to), &t, false)
        .await
        .map(|(_, m)| m)
        .unwrap_or(ROOT_MOUNT_ID);
    if let Some((fs, eff, name)) = det {
        let eff = effective_mount_flags(eff, userns);
        let root_key = key_of(&fs.root_inode().await?);
        let child_mnt = VFS
            .attach_fs_at(
                to_mnt,
                to_node,
                fs,
                Some(&name),
                Some(&disp_to),
                eff.contains(MountFlags::MS_NOEXEC),
                &t,
            )
            .await?;
        VFS.set_mount_read_only(child_mnt, eff.contains(MountFlags::MS_RDONLY), &t);
        VFS.set_mount_nosuid(child_mnt, eff.contains(MountFlags::MS_NOSUID), &t);
        rec_mnt(root_key, eff, userns, ctx.shared())?;
    } else {
        let inherit_nosuid = userns || VFS.is_mount_nosuid(from_mnt, &t);
        let inherit_ro = VFS.is_mount_read_only(from_mnt, &t);
        let child_mnt = VFS
            .bind_mount(
                to_mnt,
                to_node,
                from_mnt,
                from_node,
                false,
                None,
                Some(&disp_to),
                &t,
            )
            .await?;
        VFS.set_mount_read_only(child_mnt, inherit_ro, &t);
        VFS.set_mount_nosuid(child_mnt, inherit_nosuid, &t);
    }
    Ok(0)
}

pub async fn sys_open_tree(
    ctx: &ProcessCtx,
    dfd: usize,
    path: usize,
    flags: usize,
) -> Result<usize> {
    cap_ok(ctx)?;
    let f = flags as u32;
    validate_open_tree_flags(f).map_err(map_err)?;
    let (t, node, mnt_id, raw) = resolve_tgt(ctx, dfd, path, f).await?;
    let abs = resolve_open_tree_abs_path(
        &raw,
        if raw.starts_with('/') {
            None
        } else if (dfd as i32) == -100 {
            Some(String::from(t.fs.cwd_path().as_str()))
        } else {
            t.fd_table
                .shared()
                .lock_save_irq()
                .get(Fd::from(dfd as u64))
                .and_then(|file| file.path().map(|p| String::from(p.as_str())))
        }
        .as_deref(),
        prctl::statmount_openat2::normalize_abs_path,
    );
    put_fd(
        &t,
        Box::new(OpenTreeFile::empty()),
        Some(node),
        Some(mnt_id),
        &abs,
        (f & OPEN_TREE_CLOEXEC) != 0,
    )
}

pub async fn sys_mount_setattr(
    ctx: &ProcessCtx,
    dfd: usize,
    path: usize,
    flags: usize,
    uattr: usize,
    size: usize,
) -> Result<usize> {
    cap_ok(ctx)?;
    if size < MOUNT_ATTR_SIZE_VER0 {
        return Err(KernelError::InvalidValue);
    }
    if size > MOUNT_ATTR_MAX_SIZE {
        return Err(KernelError::TooLarge);
    }
    let mut raw = [0u8; MOUNT_ATTR_MAX_SIZE];
    copy_from_user_slice(UA::from_value(uattr), &mut raw[..size]).await?;
    let (set, clr, prop) = decode_mount_attr(&raw[..size], flags as u32).map_err(map_err)?;
    let (t, node, _, _) = resolve_tgt(ctx, dfd, path, flags as u32).await?;
    if t.in_user_ns.load(Ordering::Acquire) {
        return Err(KernelError::NotPermitted);
    }
    let ns_id = t
        .mount_ns
        .lock_save_irq()
        .as_ref()
        .map(|ns| Arc::as_ptr(ns) as usize as u64)
        .unwrap_or(0);
    MOUNT_ATTRS
        .lock_save_irq()
        .apply(ns_id, node.id().fs_id(), set, clr, prop, false)
        .map_err(map_err)?;
    Ok(0)
}

pub async fn sys_listmount(
    ctx: &ProcessCtx,
    req_ptr: usize,
    mnt_ids_ptr: usize,
    nr_mnt_ids: usize,
    flags: u32,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    if req_ptr == 0 || (nr_mnt_ids > 0 && mnt_ids_ptr == 0) {
        return Err(KernelError::InvalidValue);
    }
    let mut raw = [0u8; 64];
    copy_from_user_slice(UA::from_value(req_ptr), &mut raw[..MNT_ID_REQ_SIZE_VER0]).await?;
    let declared =
        mnt_id_req_declared_len(&raw[..MNT_ID_REQ_SIZE_VER0], raw.len()).map_err(map_err)?;
    if declared > MNT_ID_REQ_SIZE_VER0 {
        let rest = req_ptr
            .checked_add(MNT_ID_REQ_SIZE_VER0)
            .ok_or(KernelError::Fault)?;
        copy_from_user_slice(
            UA::from_value(rest),
            &mut raw[MNT_ID_REQ_SIZE_VER0..declared],
        )
        .await?;
    }
    let req = MntIdReq::decode_le(&raw[..declared]).map_err(map_err)?;
    let ids = VFS
        .list_mounts(&req, flags, nr_mnt_ids, ctx.shared())?
        .ok_or(FsError::NotFound)?;
    let bytes = encode_mnt_ids_le(&ids);
    if !bytes.is_empty() {
        copy_to_user_slice(&bytes, UA::from_value(mnt_ids_ptr)).await?;
    }
    Ok(ids.len())
}
