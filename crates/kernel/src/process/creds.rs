use core::convert::Infallible;

use crate::process::thread_group::Sid;
use crate::{
    memory::uaccess::{UserCopyable, copy_to_user},
    sched::syscall_ctx::ProcessCtx,
};
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::TUA,
    proc::{
        caps::{Capabilities, CapabilitiesFlags},
        ids::{Gid, Uid},
    },
};

unsafe impl UserCopyable for Uid {}
unsafe impl UserCopyable for Gid {}

#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    uid: Uid,
    euid: Uid,
    suid: Uid,
    gid: Gid,
    egid: Gid,
    sgid: Gid,
    sup_groups: alloc::vec::Vec<Gid>,
    pub(super) caps: Capabilities,
}

impl Credentials {
    pub fn new_root() -> Self {
        Self {
            uid: Uid::new_root(),
            euid: Uid::new_root(),
            suid: Uid::new_root(),
            gid: Gid::new_root_group(),
            egid: Gid::new_root_group(),
            sgid: Gid::new_root_group(),
            sup_groups: alloc::vec::Vec::new(),
            caps: Capabilities::new_root(),
        }
    }

    pub fn uid(&self) -> Uid {
        self.uid
    }

    pub fn euid(&self) -> Uid {
        self.euid
    }

    pub fn suid(&self) -> Uid {
        self.suid
    }

    pub fn gid(&self) -> Gid {
        self.gid
    }

    pub fn egid(&self) -> Gid {
        self.egid
    }

    pub fn sgid(&self) -> Gid {
        self.sgid
    }

    pub fn caps(&self) -> Capabilities {
        self.caps
    }

    pub fn snapshot_for_security(&self, partition_id: u32) -> security::ptrace::CredSnapshot {
        let uid: u32 = self.uid.into();
        let euid: u32 = self.euid.into();
        let suid: u32 = self.suid.into();
        let gid: u32 = self.gid.into();
        let egid: u32 = self.egid.into();
        let sgid: u32 = self.sgid.into();
        security::ptrace::CredSnapshot {
            uid,
            euid,
            suid,
            gid,
            egid,
            sgid,
            cap_sys_ptrace: self.caps.is_capable(CapabilitiesFlags::CAP_SYS_PTRACE),
            partition_id,
        }
    }
}

pub fn sys_getuid(ctx: &ProcessCtx) -> core::result::Result<usize, Infallible> {
    let uid: u32 = ctx.shared().creds.lock_save_irq().uid().into();

    Ok(uid as _)
}

pub fn sys_geteuid(ctx: &ProcessCtx) -> core::result::Result<usize, Infallible> {
    let uid: u32 = ctx.shared().creds.lock_save_irq().euid().into();

    Ok(uid as _)
}

pub fn sys_getgid(ctx: &ProcessCtx) -> core::result::Result<usize, Infallible> {
    let gid: u32 = ctx.shared().creds.lock_save_irq().gid().into();

    Ok(gid as _)
}

pub fn sys_getegid(ctx: &ProcessCtx) -> core::result::Result<usize, Infallible> {
    let gid: u32 = ctx.shared().creds.lock_save_irq().egid().into();

    Ok(gid as _)
}

fn adjust_caps_on_uid_change(
    task: &crate::process::Task,
    creds: &mut Credentials,
    old_euid: Uid,
    had_root: bool,
) {
    let root_uid = Uid::new_root();
    let has_root = creds.uid == root_uid || creds.euid == root_uid || creds.suid == root_uid;
    if had_root && !has_root {
        creds.caps = Capabilities::new(
            CapabilitiesFlags::empty(),
            CapabilitiesFlags::empty(),
            creds.caps.inheritable(),
            CapabilitiesFlags::empty(),
            creds.caps.bounding(),
        );
        task.dumpable
            .store(0, core::sync::atomic::Ordering::Release);
    } else if old_euid == root_uid && creds.euid != root_uid {
        creds.caps = Capabilities::new(
            CapabilitiesFlags::empty(),
            creds.caps.permitted(),
            creds.caps.inheritable(),
            creds.caps.ambient(),
            creds.caps.bounding(),
        );
        task.dumpable
            .store(0, core::sync::atomic::Ordering::Release);
    } else if old_euid != root_uid && creds.euid == root_uid {
        creds.caps = Capabilities::new(
            creds.caps.permitted(),
            creds.caps.permitted(),
            creds.caps.inheritable(),
            creds.caps.ambient(),
            creds.caps.bounding(),
        );
    }
}

pub fn sys_setuid(ctx: &ProcessCtx, uid: usize) -> Result<usize> {
    let mut creds = ctx.shared().creds.lock_save_irq();
    let new_uid = Uid::new(uid as u32);
    let root_uid = Uid::new_root();
    let had_root = creds.uid == root_uid || creds.euid == root_uid || creds.suid == root_uid;
    let old_euid = creds.euid;

    if creds.caps.is_capable(CapabilitiesFlags::CAP_SETUID) {
        creds.uid = new_uid;
        creds.euid = new_uid;
        creds.suid = new_uid;
    } else if new_uid == creds.uid || new_uid == creds.suid {
        creds.euid = new_uid;
    } else {
        return Err(KernelError::NotPermitted);
    }

    adjust_caps_on_uid_change(ctx.shared(), &mut creds, old_euid, had_root);

    Ok(0)
}

pub fn sys_setgid(ctx: &ProcessCtx, gid: usize) -> Result<usize> {
    let mut creds = ctx.shared().creds.lock_save_irq();
    let new_gid = Gid::new(gid as u32);

    if creds.caps.is_capable(CapabilitiesFlags::CAP_SETGID) {
        creds.gid = new_gid;
        creds.egid = new_gid;
        creds.sgid = new_gid;
    } else {
        if new_gid == creds.gid || new_gid == creds.sgid {
            creds.egid = new_gid;
        } else {
            return Err(KernelError::NotPermitted);
        }
    }

    Ok(0)
}

pub fn sys_setreuid(ctx: &ProcessCtx, ruid: usize, euid: usize) -> Result<usize> {
    let mut creds = ctx.shared().creds.lock_save_irq();
    let ruid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(ruid);
    let euid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(euid);
    let new_ruid = Uid::new(net_sockopt::tcp_liveness::resolve_id_param(
        ruid,
        u32::from(creds.uid),
    ));
    let new_euid = Uid::new(net_sockopt::tcp_liveness::resolve_id_param(
        euid,
        u32::from(creds.euid),
    ));

    let capable = creds.caps.is_capable(CapabilitiesFlags::CAP_SETUID);

    if !capable {
        if !ruid_unchanged
            && new_ruid != creds.uid
            && new_ruid != creds.euid
            && new_ruid != creds.suid
        {
            return Err(KernelError::NotPermitted);
        }
        if !euid_unchanged
            && new_euid != creds.uid
            && new_euid != creds.euid
            && new_euid != creds.suid
        {
            return Err(KernelError::NotPermitted);
        }
    }

    let root_uid = Uid::new_root();
    let had_root = creds.uid == root_uid || creds.euid == root_uid || creds.suid == root_uid;
    let old_euid = creds.euid;

    if !ruid_unchanged || (!euid_unchanged && new_euid != creds.uid) {
        creds.suid = new_euid;
    }

    creds.uid = new_ruid;
    creds.euid = new_euid;
    adjust_caps_on_uid_change(ctx.shared(), &mut creds, old_euid, had_root);

    Ok(0)
}

pub fn sys_setregid(ctx: &ProcessCtx, rgid: usize, egid: usize) -> Result<usize> {
    let mut creds = ctx.shared().creds.lock_save_irq();
    let rgid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(rgid);
    let egid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(egid);
    let new_rgid = Gid::new(net_sockopt::tcp_liveness::resolve_id_param(
        rgid,
        u32::from(creds.gid),
    ));
    let new_egid = Gid::new(net_sockopt::tcp_liveness::resolve_id_param(
        egid,
        u32::from(creds.egid),
    ));

    let capable = creds.caps.is_capable(CapabilitiesFlags::CAP_SETGID);

    if !capable {
        if !rgid_unchanged
            && new_rgid != creds.gid
            && new_rgid != creds.egid
            && new_rgid != creds.sgid
        {
            return Err(KernelError::NotPermitted);
        }
        if !egid_unchanged
            && new_egid != creds.gid
            && new_egid != creds.egid
            && new_egid != creds.sgid
        {
            return Err(KernelError::NotPermitted);
        }
    }

    if !rgid_unchanged || (!egid_unchanged && new_egid != creds.gid) {
        creds.sgid = new_egid;
    }

    creds.gid = new_rgid;
    creds.egid = new_egid;

    Ok(0)
}

pub fn sys_setresuid(ctx: &ProcessCtx, ruid: usize, euid: usize, suid: usize) -> Result<usize> {
    let mut creds = ctx.shared().creds.lock_save_irq();
    let ruid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(ruid);
    let euid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(euid);
    let suid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(suid);
    let new_ruid = Uid::new(net_sockopt::tcp_liveness::resolve_id_param(
        ruid,
        u32::from(creds.uid),
    ));
    let new_euid = Uid::new(net_sockopt::tcp_liveness::resolve_id_param(
        euid,
        u32::from(creds.euid),
    ));
    let new_suid = Uid::new(net_sockopt::tcp_liveness::resolve_id_param(
        suid,
        u32::from(creds.suid),
    ));

    let capable = creds.caps.is_capable(CapabilitiesFlags::CAP_SETUID);

    if !capable {
        if !ruid_unchanged
            && new_ruid != creds.uid
            && new_ruid != creds.euid
            && new_ruid != creds.suid
        {
            return Err(KernelError::NotPermitted);
        }
        if !euid_unchanged
            && new_euid != creds.uid
            && new_euid != creds.euid
            && new_euid != creds.suid
        {
            return Err(KernelError::NotPermitted);
        }
        if !suid_unchanged
            && new_suid != creds.uid
            && new_suid != creds.euid
            && new_suid != creds.suid
        {
            return Err(KernelError::NotPermitted);
        }
    }

    let root_uid = Uid::new_root();
    let had_root = creds.uid == root_uid || creds.euid == root_uid || creds.suid == root_uid;
    let old_euid = creds.euid;

    creds.uid = new_ruid;
    creds.euid = new_euid;
    creds.suid = new_suid;
    adjust_caps_on_uid_change(ctx.shared(), &mut creds, old_euid, had_root);

    Ok(0)
}

pub fn sys_setresgid(ctx: &ProcessCtx, rgid: usize, egid: usize, sgid: usize) -> Result<usize> {
    let mut creds = ctx.shared().creds.lock_save_irq();
    let rgid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(rgid);
    let egid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(egid);
    let sgid_unchanged = net_sockopt::tcp_liveness::is_id_unchanged(sgid);
    let new_rgid = Gid::new(net_sockopt::tcp_liveness::resolve_id_param(
        rgid,
        u32::from(creds.gid),
    ));
    let new_egid = Gid::new(net_sockopt::tcp_liveness::resolve_id_param(
        egid,
        u32::from(creds.egid),
    ));
    let new_sgid = Gid::new(net_sockopt::tcp_liveness::resolve_id_param(
        sgid,
        u32::from(creds.sgid),
    ));

    let capable = creds.caps.is_capable(CapabilitiesFlags::CAP_SETGID);

    if !capable {
        if !rgid_unchanged
            && new_rgid != creds.gid
            && new_rgid != creds.egid
            && new_rgid != creds.sgid
        {
            return Err(KernelError::NotPermitted);
        }
        if !egid_unchanged
            && new_egid != creds.gid
            && new_egid != creds.egid
            && new_egid != creds.sgid
        {
            return Err(KernelError::NotPermitted);
        }
        if !sgid_unchanged
            && new_sgid != creds.gid
            && new_sgid != creds.egid
            && new_sgid != creds.sgid
        {
            return Err(KernelError::NotPermitted);
        }
    }

    creds.gid = new_rgid;
    creds.egid = new_egid;
    creds.sgid = new_sgid;

    Ok(0)
}

pub fn sys_setfsuid(ctx: &ProcessCtx, _new_id: usize) -> core::result::Result<usize, Infallible> {
    // Return the uid.  This syscall is deprecated.
    sys_getuid(ctx)
}

pub fn sys_setfsgid(ctx: &ProcessCtx, _new_id: usize) -> core::result::Result<usize, Infallible> {
    // Return the gid. This syscall is deprecated.
    sys_getgid(ctx)
}

pub fn sys_gettid(ctx: &ProcessCtx) -> core::result::Result<usize, Infallible> {
    let tid: u32 = ctx.shared().tid.0;

    Ok(tid as _)
}

pub async fn sys_getresuid(
    ctx: &ProcessCtx,
    ruid: TUA<Uid>,
    euid: TUA<Uid>,
    suid: TUA<Uid>,
) -> Result<usize> {
    let creds = ctx.shared().creds.lock_save_irq().clone();

    copy_to_user(ruid, creds.uid).await?;
    copy_to_user(euid, creds.euid).await?;
    copy_to_user(suid, creds.suid).await?;

    Ok(0)
}

pub async fn sys_getresgid(
    ctx: &ProcessCtx,
    rgid: TUA<Gid>,
    egid: TUA<Gid>,
    sgid: TUA<Gid>,
) -> Result<usize> {
    let creds = ctx.shared().creds.lock_save_irq().clone();

    copy_to_user(rgid, creds.gid).await?;
    copy_to_user(egid, creds.egid).await?;
    copy_to_user(sgid, creds.sgid).await?;

    Ok(0)
}

pub async fn sys_getsid(ctx: &ProcessCtx) -> Result<usize> {
    let sid: u32 = ctx.shared().process.sid.lock_save_irq().value();

    Ok(sid as _)
}

pub async fn sys_setsid(ctx: &ProcessCtx) -> Result<usize> {
    let process = ctx.shared().process.clone();

    let new_sid = process.tgid.value();
    *process.sid.lock_save_irq() = Sid(new_sid);

    Ok(new_sid as _)
}

/// Linux `getgroups(2)` (x86_64 nr=115).
#[cfg_attr(target_arch = "aarch64", expect(dead_code))]
pub async fn sys_getgroups(ctx: &ProcessCtx, size: i32, list: TUA<u32>) -> Result<usize> {
    if size < 0 {
        return Err(KernelError::InvalidValue);
    }
    let groups: alloc::vec::Vec<u32> = ctx
        .shared()
        .creds
        .lock_save_irq()
        .sup_groups
        .iter()
        .copied()
        .map(u32::from)
        .collect();
    if size == 0 {
        return Ok(groups.len());
    }
    if (size as usize) < groups.len() {
        return Err(KernelError::InvalidValue);
    }
    if !groups.is_empty() {
        if list.is_null() {
            return Err(KernelError::Fault);
        }
        for (i, gid) in groups.iter().copied().enumerate() {
            copy_to_user(list.add_objs(i), gid).await?;
        }
    }
    Ok(groups.len())
}

/// Linux `setgroups(2)` (x86_64 nr=116).
#[cfg_attr(target_arch = "aarch64", expect(dead_code))]
pub async fn sys_setgroups(ctx: &ProcessCtx, size: i32, list: TUA<u32>) -> Result<usize> {
    let has_cap = ctx
        .shared()
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SETGID);
    let count =
        net_sockopt::tcp_liveness::authorize_setgroups(size, has_cap).map_err(|e| match e {
            net_sockopt::SockOptError::NotPermitted => KernelError::NotPermitted,
            _ => KernelError::InvalidValue,
        })?;
    let mut new_groups = alloc::vec::Vec::with_capacity(count);
    if count > 0 {
        if list.is_null() {
            return Err(KernelError::Fault);
        }
        for i in 0..count {
            let gid: u32 = crate::memory::uaccess::copy_from_user(list.add_objs(i)).await?;
            new_groups.push(Gid::from(u64::from(gid)));
        }
    }
    ctx.shared().creds.lock_save_irq().sup_groups = new_groups;
    Ok(0)
}
