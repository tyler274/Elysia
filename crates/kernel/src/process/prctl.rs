use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice, cstr::UserCStr};
use crate::process::Comm;
use crate::sched::syscall_ctx::ProcessCtx;
use bitflags::Flags;
use core::ffi::c_char;
use core::sync::atomic::Ordering;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::{TUA, UA};
use elysia_lib::proc::caps::CapabilitiesFlags;
use prctl::{
    keyctl::{KeyCaller, KeyctlCmd, KeyringStore, MAX_KEY_DESC_BYTES, keyctl_error_errno},
    *,
};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use security::sud::{PR_SET_SYSCALL_USER_DISPATCH, SudConfig};

fn map_secbits_err(e: personality::SecureBitsError) -> KernelError {
    match e {
        personality::SecureBitsError::NotPermitted => KernelError::NotPermitted,
        personality::SecureBitsError::InvalidValue => KernelError::InvalidValue,
    }
}

fn inv<T>(_: T) -> KernelError {
    KernelError::InvalidValue
}

fn cap_flag(what: u64) -> Result<CapabilitiesFlags> {
    CapabilitiesFlags::from_bits(capability_bit_mask(what).map_err(inv)?)
        .ok_or(KernelError::InvalidValue)
}

async fn pr_elysia(ctx: &mut ProcessCtx, eop: ElysiaPrctlOp) -> Result<usize> {
    let task = ctx.task();
    let caller = || {
        let c = task.creds.lock_save_irq();
        security_wire::CallerCreds {
            pid: ctx.shared().process.tgid.value(),
            uid: u32::from(c.uid()),
            gid: u32::from(c.gid()),
            is_cap_sys_admin: c
                .caps()
                .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)
                .is_ok(),
        }
    };
    let snap = || {
        #[allow(clippy::clone_on_copy)]
        let s = task.ctx.user().clone();
        s
    };
    use crate::kernel::security_wire as sw;
    use crate::process::{capsicum as cap, partition as part};
    match eop {
        ElysiaPrctlOp::SetFaultPolicy(p, a2, a3, a4) => {
            part::configure_fault_policy(task, snap(), p, a2, a3, a4)
        }
        ElysiaPrctlOp::GetFaultPolicy => Ok(task.fault_recovery.lock_save_irq().policy as usize),
        ElysiaPrctlOp::SetCheckpoint(a1, a2) => part::arm_checkpoint(task, snap(), a1, a2),
        ElysiaPrctlOp::SetPartitionQos(q) => {
            part::configure_partition_qos(task, q.clos, q.rmid, q.cbm, q.mba)
        }
        ElysiaPrctlOp::PartitionAcl(a, b) => part::partition_acl_op(task, a, b),
        ElysiaPrctlOp::SetCbsBudget(a, b) => part::configure_partition_cbs(task, a, b),
        ElysiaPrctlOp::SetCacheExclusive(ex) => part::configure_cache_exclusive(task, ex),
        ElysiaPrctlOp::CapEnter => cap::cap_enter(ctx),
        ElysiaPrctlOp::CapGetMode => cap::cap_getmode(ctx),
        ElysiaPrctlOp::CapRightsLimit(a, b) => cap::cap_rights_limit(ctx, a, b),
        ElysiaPrctlOp::CapIoctlsLimit(a, b, c) => cap::cap_ioctls_limit(ctx, a, b, c).await,
        ElysiaPrctlOp::CapRightsGet(a) => cap::cap_rights_get(ctx, a),
        ElysiaPrctlOp::SetMemguard(core, a2, a3, a4) => {
            task.creds
                .lock_save_irq()
                .caps()
                .check_capable(CapabilitiesFlags::CAP_SYS_ADMIN)?;
            crate::kernel::memguard::configure_core(core, a2, a3, a4)
        }
        ElysiaPrctlOp::OciSandbox(s, a2, a3, a4) => sw::oci_sandbox_op(caller(), s, a2, a3, a4),
        ElysiaPrctlOp::ZfsLease(s, a2, a3, a4) => sw::zfs_lease_op(caller(), s, a2, a3, a4),
        ElysiaPrctlOp::EacLockdown(s, a2, a3, a4) => {
            sw::eac_lockdown_op(caller().is_cap_sys_admin, s, a2, a3, a4)
        }
        ElysiaPrctlOp::VmmNestedProbe(s, a2, a3, a4) => sw::vmm_nested_probe(s, a2, a3, a4),
        ElysiaPrctlOp::SecuritySelftest(s) => sw::security_selftest(s),
    }
}

pub async fn sys_prctl(
    ctx: &mut ProcessCtx,
    op: i32,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<usize> {
    if let Some(eop) = decode_elysia_op(op, arg1, arg2, arg3, arg4).map_err(inv)? {
        return pr_elysia(ctx, eop).await;
    }
    let shared = ctx.shared();
    if let Some(hop) = decode_hardening_op(op, arg1, arg2, arg3, arg4).map_err(inv)? {
        if matches!(hop, HardeningPrctlOp::GetShstk) {
            let s = shared.hardening.lock_save_irq().shstk.status();
            copy_to_user_slice(&s.to_ne_bytes(), UA::from_value(arg1 as usize)).await?;
            return Ok(0);
        }
        let mut h = shared.hardening.lock_save_irq();
        let me = crate::memory::uaccess::map_sec_err;
        return match hop {
            HardeningPrctlOp::GetShstk => Ok(0),
            HardeningPrctlOp::SetShstk(v) => h.shstk.set_status(v).map(|_| 0).map_err(me),
            HardeningPrctlOp::LockShstk(v) => h.shstk.lock_status(v).map(|_| 0).map_err(me),
            HardeningPrctlOp::PacResetKeys(v) => {
                security::mitigations::PacBtiControl::validate_reset_keys(v)
                    .map(|_| 0)
                    .map_err(me)
            }
            HardeningPrctlOp::PacSetEnabledKeys(a, b) => {
                h.pac.set_enabled_keys(a, b).map(|_| 0).map_err(me)
            }
            HardeningPrctlOp::PacGetEnabledKeys => Ok(h.pac.enabled_keys() as usize),
            HardeningPrctlOp::SetTaggedAddr(v) => {
                h.pac.set_tagged_addr_ctrl(v).map(|_| 0).map_err(me)
            }
            HardeningPrctlOp::GetTaggedAddr => Ok(h.pac.tagged_addr_ctrl() as usize),
        };
    }
    match op {
        personality::PR_GET_KEEPCAPS => Ok(shared.creds.lock_save_irq().keepcaps() as usize),
        personality::PR_SET_KEEPCAPS => {
            let mut creds = shared.creds.lock_save_irq();
            let next =
                personality::apply_keepcaps(creds.securebits(), arg1).map_err(map_secbits_err)?;
            creds.set_securebits(next);
            Ok(0)
        }
        PR_SET_PDEATHSIG => validate_pdeathsig(arg1).map(|_| 0).map_err(inv),
        PR_GET_PDEATHSIG => {
            copy_to_user_slice(&0i32.to_ne_bytes(), UA::from_value(arg1 as usize)).await?;
            Ok(0)
        }
        PR_GET_DUMPABLE => Ok(shared.dumpable.load(Ordering::Acquire) as usize),
        PR_SET_DUMPABLE => {
            let raw = validate_dumpable(arg1).map_err(inv)?;
            let st = security::ptrace::DumpableState::from_raw(raw).ok_or(inv(()))?;
            shared.dumpable.store(st as u8, Ordering::Release);
            Ok(0)
        }
        PR_SET_NAME => {
            let mut buf = [0u8; 64];
            let s = UserCStr::from_ptr(TUA::<c_char>::from_value(arg1 as usize))
                .copy_from_user(&mut buf)
                .await?;
            *shared.comm.lock_save_irq() = Comm::new(s);
            Ok(0)
        }
        PR_GET_NAME => {
            let comm = shared.comm.lock_save_irq().0;
            copy_to_user_slice(&comm, UA::from_value(arg1 as usize)).await?;
            Ok(0)
        }
        PR_CAPBSET_READ => Ok(shared
            .creds
            .lock_save_irq()
            .caps
            .bounding()
            .contains(cap_flag(arg1)?) as usize),
        PR_CAPBSET_DROP => {
            shared
                .creds
                .lock_save_irq()
                .caps
                .bounding_mut()
                .remove(cap_flag(arg1)?);
            Ok(0)
        }
        PR_GET_SECUREBITS => Ok(shared.creds.lock_save_irq().securebits() as usize),
        personality::PR_SET_SECUREBITS => {
            let mut creds = shared.creds.lock_save_irq();
            let cap = creds.caps.is_capable(CapabilitiesFlags::CAP_SETPCAP);
            let next = personality::apply_securebits(creds.securebits(), arg1, cap)
                .map_err(map_secbits_err)?;
            creds.set_securebits(next);
            Ok(0)
        }
        PR_GET_SECCOMP => Ok(shared.seccomp_mode.load(Ordering::Acquire) as usize),
        PR_SET_SECCOMP if arg1 == 1 => crate::process::seccomp::enable_strict_mode(ctx).map(|_| 0),
        PR_SET_SECCOMP if arg1 == 2 => {
            crate::process::seccomp::install_filter_from_user(ctx, TUA::from_value(arg2 as _))
                .await
                .map(|_| 0)
        }
        PR_SET_NO_NEW_PRIVS => {
            validate_no_new_privs(arg1, arg2).map_err(inv)?;
            shared.no_new_privs.store(true, Ordering::Release);
            Ok(0)
        }
        PR_GET_NO_NEW_PRIVS => Ok(shared.no_new_privs.load(Ordering::Acquire) as usize),
        PR_CAP_AMBIENT => {
            let aop = AmbientCapOp::try_from(arg1).map_err(inv)?;
            let mut creds = shared.creds.lock_save_irq();
            match aop {
                AmbientCapOp::ClearAll => creds.caps.ambient_mut().clear(),
                AmbientCapOp::IsSet => {
                    return Ok(creds.caps.ambient().contains(cap_flag(arg2)?) as usize);
                }
                AmbientCapOp::Lower => creds.caps.ambient_mut().remove(cap_flag(arg2)?),
                AmbientCapOp::Raise => {
                    let w = cap_flag(arg2)?;
                    if !creds.caps.inheritable().contains(w) || !creds.caps.bounding().contains(w) {
                        return Err(KernelError::NotPermitted);
                    }
                    creds.caps.ambient_mut().insert(w);
                }
            }
            Ok(0)
        }
        PR_SET_MM => match validate_pr_set_mm_request(arg1, arg2).map_err(inv)? {
            PrSetMmCheck::MapSize => {
                let b = PR_SET_MM_MAP_SIZE_BYTES.to_ne_bytes();
                copy_to_user_slice(&b, UA::from_value(arg2 as usize)).await?;
                Ok(0)
            }
            PrSetMmCheck::Privileged(_)
                if !shared
                    .creds
                    .lock_save_irq()
                    .caps
                    .effective()
                    .contains(CapabilitiesFlags::CAP_SYS_RESOURCE) =>
            {
                Err(KernelError::NotPermitted)
            }
            PrSetMmCheck::Privileged(_) => Err(KernelError::InvalidValue),
        },
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        PR_SET_SYSCALL_USER_DISPATCH => {
            let cfg = SudConfig::configure(arg1, arg2, arg3, arg4)
                .map_err(crate::memory::uaccess::map_sec_err)?;
            shared.set_sud(cfg);
            Ok(0)
        }
        _ => Err(KernelError::InvalidValue),
    }
}

/// Linux `personality(2)` (`x86_64` nr=135, `aarch64` nr=92).
pub fn sys_personality(ctx: &ProcessCtx, persona: u64) -> Result<usize> {
    let mut p = ctx.shared().personality.lock_save_irq();
    let (old, next) = personality::apply_personality(*p, persona).map_err(inv)?;
    *p = next;
    Ok(old as usize)
}

static KEYRINGS: crate::sync::SpinLock<KeyringStore> =
    crate::sync::SpinLock::new(KeyringStore::new());
static NICE_VALUES: crate::sync::SpinLock<NiceTable> = crate::sync::SpinLock::new(NiceTable::new());

fn key_entry(ctx: &ProcessCtx) -> Result<KeyCaller> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let c = ctx.shared().creds.lock_save_irq();
    Ok(KeyCaller {
        tid: ctx.shared().tid.value() as u64,
        tgid: ctx.shared().process.tgid.value() as u64,
        uid: c.euid().into(),
        gid: c.egid().into(),
        has_cap_sys_admin: c.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN),
    })
}

async fn copy_payload(ptr: UA, len: usize) -> Result<Option<alloc::vec::Vec<u8>>> {
    if prctl::keyctl::validate_key_payload_len(len).is_err() {
        return Ok(None);
    }
    let mut data = alloc::vec![0u8; len];
    if len > 0 {
        if ptr.is_null() {
            return Err(KernelError::Fault);
        }
        copy_from_user_slice(ptr, &mut data).await?;
    }
    Ok(Some(data))
}

fn prio_target(ctx: &ProcessCtx, which: i32, who: u32) -> Result<(u64, bool, bool)> {
    validate_priority_which(which).map_err(inv)?;
    let t = ctx.shared();
    let c = t.creds.lock_save_irq();
    let self_id = match which {
        prctl::PRIO_USER => u32::from(c.euid()),
        prctl::PRIO_PGRP => t.pgid().value(),
        _ => t.process.tgid.value(),
    };
    let cap = c.caps().is_capable(CapabilitiesFlags::CAP_SYS_NICE);
    let id = if who == 0 { self_id } else { who };
    Ok((((which as u64) << 32) | (id as u64), id == self_id, cap))
}

pub fn sys_getpriority(ctx: &ProcessCtx, which: i32, who: u32) -> Result<usize> {
    let (key, _, _) = prio_target(ctx, which, who)?;
    Ok(nice_to_getpriority_ret(
        NICE_VALUES.lock_save_irq().get(key),
    ))
}

pub fn sys_setpriority(ctx: &ProcessCtx, which: i32, who: u32, prio: i32) -> Result<usize> {
    let (key, is_self, cap) = prio_target(ctx, which, who)?;
    if !is_self && !cap {
        return Err(KernelError::NotPermitted);
    }
    match NICE_VALUES.lock_save_irq().set(key, prio, cap) {
        Ok(()) => Ok(0),
        Err(-1) => Err(KernelError::NotPermitted),
        Err(_) => Err(KernelError::NoSpace),
    }
}

pub async fn sys_add_key(
    ctx: &ProcessCtx,
    key_type: TUA<c_char>,
    description: TUA<c_char>,
    payload_ptr: UA,
    plen: usize,
    keyring_id: i32,
) -> Result<usize> {
    let caller = key_entry(ctx)?;
    let (mut tbuf, mut dbuf) = (
        [0u8; prctl::keyctl::MAX_KEY_TYPE_BYTES + 1],
        [0u8; MAX_KEY_DESC_BYTES + 1],
    );
    let kt = UserCStr::from_ptr(key_type)
        .copy_from_user(&mut tbuf)
        .await?;
    let desc = UserCStr::from_ptr(description)
        .copy_from_user(&mut dbuf)
        .await?;
    let Some(data) = copy_payload(payload_ptr, plen).await? else {
        return Ok((-122isize) as usize);
    };
    match KEYRINGS
        .lock_save_irq()
        .add_key(caller, kt, desc, data, keyring_id)
    {
        Ok(serial) => Ok(serial as usize),
        Err(e) => Ok(keyctl_error_errno(e) as isize as usize),
    }
}

pub async fn sys_keyctl(
    ctx: &ProcessCtx,
    cmd: usize,
    arg2: usize,
    arg3: usize,
    arg4: usize,
    _arg5: usize,
) -> Result<usize> {
    let caller = key_entry(ctx)?;
    let op =
        prctl::keyctl::validate_keyctl_cmd(cmd as i32).map_err(|_| KernelError::OpNotSupported)?;
    let mut dbuf = [0u8; MAX_KEY_DESC_BYTES + 1];
    let label = if op == KeyctlCmd::JoinSessionKeyring && arg2 != 0 {
        Some(
            UserCStr::from_ptr(TUA::<c_char>::from_value(arg2))
                .copy_from_user(&mut dbuf)
                .await?,
        )
    } else {
        None
    };
    let payload = if op == KeyctlCmd::Update {
        let Some(data) = copy_payload(UA::from_value(arg3), arg4).await? else {
            return Ok((-122isize) as usize);
        };
        Some(data)
    } else {
        None
    };
    let (ret, bytes) =
        match KEYRINGS
            .lock_save_irq()
            .execute(caller, op, arg2 as i32, arg3 as u64, label, payload)
        {
            Ok(v) => v,
            Err(e) => return Ok(keyctl_error_errno(e) as isize as usize),
        };
    if let Some(buf) = bytes
        && arg3 != 0
        && arg4 > 0
    {
        copy_to_user_slice(&buf[..arg4.min(buf.len())], UA::from_value(arg3)).await?;
    }
    Ok(ret)
}
