//! Thin `#![forbid(unsafe_code)]` kernel shim delegating `PR_ELYSIA_*`
//! `prctl(2)` handlers and process-exit auto-reap hooks to the pure-safe
//! `security-wire` crate (`DAB-600`, `DAB-602`, `DAB-625`, `DAB-610`).

#![forbid(unsafe_code)]

use core::fmt;

use elysia_lib::error::{FsError, KernelError, Result};
use security_wire::{CallerCreds, WireError};

use crate::sync::SpinLock;

static OCI_STATE: SpinLock<security_wire::OciState> = SpinLock::new(security_wire::OciState::new());
static ZFS_LEASE_STATE: SpinLock<security_wire::ZfsLeaseState> =
    SpinLock::new(security_wire::ZfsLeaseState::new());
static EAC_STATE: SpinLock<security_wire::EacState> = SpinLock::new(security_wire::EacState::new());

const fn map_err(err: WireError) -> KernelError {
    match err {
        WireError::InvalidValue => KernelError::InvalidValue,
        WireError::NotPermitted => KernelError::NotPermitted,
        WireError::AlreadyExists => KernelError::Fs(FsError::AlreadyExists),
        WireError::NotFound => KernelError::Fs(FsError::NotFound),
        WireError::NoMemory => KernelError::NoMemory,
    }
}

/// Dispatches `PR_ELYSIA_OCI_SANDBOX_OP` operations through `oci-sandbox`.
pub fn oci_sandbox_op(
    creds: CallerCreds,
    op: u32,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<usize> {
    OCI_STATE
        .lock_save_irq()
        .dispatch(creds, op, arg2, arg3, arg4)
        .map_err(map_err)
}

/// Reaps rootless OCI sandbox instances owned by `owner_pid` on process exit.
pub fn reap_owner_sandboxes(owner_pid: u32) {
    let _ = OCI_STATE.lock_save_irq().reap_owner_sandboxes(owner_pid);
}

/// Automatically notifies owner exit and reaps ephemeral `DatasetLease` entries
/// belonging to `owner_pid` when that process exits.
pub fn reap_owner_leases(owner_pid: u32) {
    ZFS_LEASE_STATE.lock_save_irq().reap_owner_leases(owner_pid);
}

/// Dispatches `PR_ELYSIA_ZFS_LEASE_OP` operations through `zfs-container-lease`.
pub fn zfs_lease_op(creds: CallerCreds, op: u32, arg2: u64, arg3: u64, arg4: u64) -> Result<usize> {
    ZFS_LEASE_STATE
        .lock_save_irq()
        .dispatch(creds, op, arg2, arg3, arg4)
        .map_err(map_err)
}

/// Dispatches `PR_ELYSIA_EAC_LOCKDOWN_OP` operations through `eac-lockdown`.
pub fn eac_lockdown_op(
    is_cap_sys_admin: bool,
    op: u32,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<usize> {
    EAC_STATE
        .lock_save_irq()
        .dispatch(is_cap_sys_admin, op, arg2, arg3, arg4)
        .map_err(map_err)
}

/// Returns whether the engaged `eac-lockdown` BPF LSM permits `ptrace` attach.
pub fn eac_allows_ptrace(caller_signed_eac: bool) -> bool {
    EAC_STATE.lock_save_irq().allows_ptrace(caller_signed_eac)
}

/// Dispatches `PR_ELYSIA_VMM_NESTED_PROBE`.
pub fn vmm_nested_probe(op: u32, arg2: u64, arg3: u64, arg4: u64) -> Result<usize> {
    security_wire::vmm_nested_probe(op, arg2, arg3, arg4).map_err(map_err)
}

/// Dispatches `PR_ELYSIA_SECURITY_SELFTEST`.
pub fn security_selftest(op: u32) -> Result<usize> {
    security_wire::security_selftest(op).map_err(map_err)
}

/// Formats a compact diagnostic status line for `/proc/kdebug`.
pub fn format_security_wire_report(w: &mut impl fmt::Write) -> fmt::Result {
    let eac_mode = EAC_STATE.lock_save_irq().lockdown_mode();
    let reaped = ZFS_LEASE_STATE.lock_save_irq().reaped_total();
    security_wire::format_security_wire_report(w, eac_mode, reaped)
}
