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
    securebits: u32,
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
            securebits: 0,
            caps: Capabilities::new_root(),
        }
    }

    pub fn keepcaps(&self) -> bool {
        (self.securebits & prctl::personality::SECBIT_KEEP_CAPS) != 0
    }

    pub fn securebits(&self) -> u32 {
        self.securebits
    }

    pub fn set_securebits(&mut self, bits: u32) {
        self.securebits = bits;
    }

    pub fn clear_keepcaps_on_exec(&mut self) {
        self.securebits = prctl::personality::clear_keepcaps_on_exec(self.securebits);
    }

    pub fn apply_exec_ids(&mut self, euid: u32, suid: u32, egid: u32, sgid: u32) {
        use prctl::personality::{ExecCapTransition, resolve_exec_cap_transition};
        let old_euid: u32 = self.euid.into();
        self.euid = Uid::new(euid);
        self.suid = Uid::new(suid);
        self.egid = Gid::new(egid);
        self.sgid = Gid::new(sgid);
        match resolve_exec_cap_transition(old_euid, euid, self.securebits) {
            ExecCapTransition::GrantRoot => self.caps = Capabilities::new_root(),
            ExecCapTransition::DropRoot => self.caps = Capabilities::new_empty(),
            ExecCapTransition::Keep => {}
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

    pub fn sup_groups(&self) -> &[Gid] {
        &self.sup_groups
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
        let perm =
            if prctl::personality::keepcaps_retains_permitted(had_root, has_root, creds.keepcaps())
            {
                creds.caps.permitted()
            } else {
                CapabilitiesFlags::empty()
            };
        creds.caps = Capabilities::new(
            CapabilitiesFlags::empty(),
            perm,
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
    let cap = ctx
        .shared()
        .creds
        .lock_save_irq()
        .caps
        .is_capable(CapabilitiesFlags::CAP_SETUID);
    if cap {
        apply_uid_triple(ctx, uid, uid, Some(uid))
    } else {
        apply_uid_triple(ctx, u32::MAX as usize, uid, Some(u32::MAX as usize))
    }
}

pub fn sys_setgid(ctx: &ProcessCtx, gid: usize) -> Result<usize> {
    let cap = ctx
        .shared()
        .creds
        .lock_save_irq()
        .caps
        .is_capable(CapabilitiesFlags::CAP_SETGID);
    if cap {
        apply_gid_triple(ctx, gid, gid, Some(gid))
    } else {
        apply_gid_triple(ctx, u32::MAX as usize, gid, Some(u32::MAX as usize))
    }
}

fn apply_uid_triple(ctx: &ProcessCtx, r: usize, e: usize, s: Option<usize>) -> Result<usize> {
    let mut c = ctx.shared().creds.lock_save_irq();
    let cap = c.caps.is_capable(CapabilitiesFlags::CAP_SETUID);
    let (cr, ce, cs) = (u32::from(c.uid), u32::from(c.euid), u32::from(c.suid));
    let (nr, ne, ns) = match s {
        Some(rs) => prctl::personality::resolve_res_ids(cr, ce, cs, r, e, rs, cap),
        None => prctl::personality::resolve_re_ids(cr, ce, cs, r, e, cap),
    }
    .map_err(|_| KernelError::NotPermitted)?;
    let root = Uid::new_root();
    let had_root = c.uid == root || c.euid == root || c.suid == root;
    let old_euid = c.euid;
    (c.uid, c.euid, c.suid) = (Uid::new(nr), Uid::new(ne), Uid::new(ns));
    adjust_caps_on_uid_change(ctx.shared(), &mut c, old_euid, had_root);
    Ok(0)
}

fn apply_gid_triple(ctx: &ProcessCtx, r: usize, e: usize, s: Option<usize>) -> Result<usize> {
    let mut c = ctx.shared().creds.lock_save_irq();
    let cap = c.caps.is_capable(CapabilitiesFlags::CAP_SETGID);
    let (cr, ce, cs) = (u32::from(c.gid), u32::from(c.egid), u32::from(c.sgid));
    let (nr, ne, ns) = match s {
        Some(rs) => prctl::personality::resolve_res_ids(cr, ce, cs, r, e, rs, cap),
        None => prctl::personality::resolve_re_ids(cr, ce, cs, r, e, cap),
    }
    .map_err(|_| KernelError::NotPermitted)?;
    (c.gid, c.egid, c.sgid) = (Gid::new(nr), Gid::new(ne), Gid::new(ns));
    Ok(0)
}

pub fn sys_setreuid(ctx: &ProcessCtx, ruid: usize, euid: usize) -> Result<usize> {
    apply_uid_triple(ctx, ruid, euid, None)
}

pub fn sys_setregid(ctx: &ProcessCtx, rgid: usize, egid: usize) -> Result<usize> {
    apply_gid_triple(ctx, rgid, egid, None)
}

pub fn sys_setresuid(ctx: &ProcessCtx, ruid: usize, euid: usize, suid: usize) -> Result<usize> {
    apply_uid_triple(ctx, ruid, euid, Some(suid))
}

pub fn sys_setresgid(ctx: &ProcessCtx, rgid: usize, egid: usize, sgid: usize) -> Result<usize> {
    apply_gid_triple(ctx, rgid, egid, Some(sgid))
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
    let task = ctx.shared();
    let g = task.tid.0;
    let tid = match task.pid_ns.lock_save_irq().as_ref() {
        Some(ns) => ns.lock_save_irq().lookup_tid(g).unwrap_or(g),
        None => g,
    };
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
