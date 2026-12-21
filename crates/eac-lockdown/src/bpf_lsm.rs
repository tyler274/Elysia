//! Pure-safe BPF LSM policy invariants for the `elysian-eac` profile.

use crate::policy::{EacKernelBaseline, LockdownMode, PolicyViolation, evaluate_baseline};

/// BPF LSM hook points covered by the `elysian-eac` policy model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfLsmHook {
    /// `bprm_check_security`
    BprmCheckSecurity,
    /// `task_alloc`
    TaskAlloc,
    /// `task_fix_setuid`
    TaskFixSetuid,
    /// `ptrace_access_check`
    PtraceAccessCheck,
    /// `mmap_file`
    MmapFile,
    /// `file_open`
    FileOpen,
    /// `kernel_read_file`
    KernelReadFile,
    /// `locked_down`
    LockedDown,
    /// `bpf` / program load check
    BpfProgLoad,
    /// `kernel_module_request` / signed module load
    ModuleLoad,
}

/// Trust classification of a subject or target process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessClass {
    /// Ordinary unprivileged process.
    Unprivileged,
    /// Privileged system daemon.
    SystemDaemon,
    /// Workload protected by the anti-cheat policy.
    ProtectedGame,
    /// Signature-verified anti-cheat runtime helper.
    VerifiedAntiCheat,
}

/// Sensitive operation evaluated against the `elysian-eac` BPF LSM policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfLsmAccess {
    /// Attach via `ptrace` or `pidfd_getfd`.
    PtraceAttach,
    /// Cross-process memory access (`process_vm_readv`/`writev`, `/proc/<pid>/mem`).
    VmReadWrite,
    /// Physical memory access (`/dev/mem`, `/dev/kmem`, `/dev/port`).
    DevMemAccess,
    /// Loading an unsigned or untrusted kernel module.
    UnsignedKernelModule,
    /// Executing `kexec_load` or `kexec_file_load`.
    KexecLoad,
    /// Loading an unsigned eBPF program.
    UnsignedBpfLoad,
    /// Raw block device write from userspace.
    RawBlockDeviceWrite,
    /// Triggering kernel `sysrq` operations.
    SysrqTrigger,
    /// Reading/writing hibernation images.
    HibernationImage,
    /// Accessing unrestricted `debugfs` / tracing interfaces.
    DebugfsTrace,
}

/// Reason a BPF LSM access check was denied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LsmDenyReason {
    /// Blocked unconditionally by active kernel lockdown.
    LockedDown,
    /// Unsigned kernel module loading is forbidden.
    UnsignedModuleForbidden,
    /// `kexec` is permanently disabled.
    KexecDisabled,
    /// Unsigned eBPF program loading is forbidden.
    UnsignedBpfForbidden,
    /// Caller lacks verified anti-cheat authorization for a protected target.
    ProtectedTargetDenied,
    /// Active baseline invariants are violated; failing closed.
    BaselineViolated(PolicyViolation),
}

/// Result of evaluating a single BPF LSM policy decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfLsmDecision {
    /// Operation permitted under the active policy.
    Allow,
    /// Operation denied with explicit reason.
    Deny(LsmDenyReason),
}

/// Returns the canonical BPF LSM hook associated with `access`.
#[must_use]
pub const fn hook_for_access(access: BpfLsmAccess) -> BpfLsmHook {
    match access {
        BpfLsmAccess::PtraceAttach | BpfLsmAccess::VmReadWrite => BpfLsmHook::PtraceAccessCheck,
        BpfLsmAccess::DevMemAccess
        | BpfLsmAccess::RawBlockDeviceWrite
        | BpfLsmAccess::SysrqTrigger
        | BpfLsmAccess::HibernationImage => BpfLsmHook::LockedDown,
        BpfLsmAccess::UnsignedKernelModule => BpfLsmHook::ModuleLoad,
        BpfLsmAccess::KexecLoad => BpfLsmHook::KernelReadFile,
        BpfLsmAccess::UnsignedBpfLoad => BpfLsmHook::BpfProgLoad,
        BpfLsmAccess::DebugfsTrace => BpfLsmHook::FileOpen,
    }
}

/// Evaluates an `elysian-eac` BPF LSM policy decision with fail-closed semantics.
#[must_use]
pub const fn evaluate_lsm_hook(
    baseline: &EacKernelBaseline,
    subject: ProcessClass,
    target: ProcessClass,
    access: BpfLsmAccess,
    caller_signed_eac: bool,
) -> BpfLsmDecision {
    let required = EacKernelBaseline::elysian_eac();
    if let Err(v) = evaluate_baseline(baseline, &required) {
        return BpfLsmDecision::Deny(LsmDenyReason::BaselineViolated(v));
    }

    match access {
        BpfLsmAccess::UnsignedKernelModule => {
            BpfLsmDecision::Deny(LsmDenyReason::UnsignedModuleForbidden)
        }
        BpfLsmAccess::KexecLoad => BpfLsmDecision::Deny(LsmDenyReason::KexecDisabled),
        BpfLsmAccess::UnsignedBpfLoad => BpfLsmDecision::Deny(LsmDenyReason::UnsignedBpfForbidden),
        BpfLsmAccess::DevMemAccess | BpfLsmAccess::HibernationImage => {
            BpfLsmDecision::Deny(LsmDenyReason::LockedDown)
        }
        BpfLsmAccess::PtraceAttach | BpfLsmAccess::VmReadWrite => {
            if matches!(target, ProcessClass::ProtectedGame) {
                if matches!(subject, ProcessClass::VerifiedAntiCheat) && caller_signed_eac {
                    BpfLsmDecision::Allow
                } else {
                    BpfLsmDecision::Deny(LsmDenyReason::ProtectedTargetDenied)
                }
            } else if matches!(subject, ProcessClass::Unprivileged)
                && matches!(target, ProcessClass::VerifiedAntiCheat)
            {
                BpfLsmDecision::Deny(LsmDenyReason::ProtectedTargetDenied)
            } else {
                BpfLsmDecision::Allow
            }
        }
        BpfLsmAccess::RawBlockDeviceWrite
        | BpfLsmAccess::SysrqTrigger
        | BpfLsmAccess::DebugfsTrace => {
            let unpriv_locked = matches!(
                subject,
                ProcessClass::Unprivileged | ProcessClass::ProtectedGame
            ) && baseline.lockdown.is_at_least(LockdownMode::Integrity);
            let conf_debugfs = matches!(baseline.lockdown, LockdownMode::Confidentiality)
                && matches!(access, BpfLsmAccess::DebugfsTrace);
            if unpriv_locked || conf_debugfs {
                BpfLsmDecision::Deny(LsmDenyReason::LockedDown)
            } else {
                BpfLsmDecision::Allow
            }
        }
    }
}

/// Stateful, one-way latched BPF LSM policy controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BpfLsmPolicyState {
    engaged: bool,
    baseline: EacKernelBaseline,
    deny_count: u64,
    allow_count: u64,
}

impl BpfLsmPolicyState {
    /// Creates an unengaged policy controller holding `baseline`.
    #[must_use]
    pub const fn new(baseline: EacKernelBaseline) -> Self {
        Self {
            engaged: false,
            baseline,
            deny_count: 0,
            allow_count: 0,
        }
    }

    /// Permanently engages the policy if `self.baseline` satisfies `elysian-eac`.
    ///
    /// Once engaged, the policy cannot be disengaged or downgraded.
    pub const fn engage(&mut self) -> Result<(), PolicyViolation> {
        let required = EacKernelBaseline::elysian_eac();
        if let Err(v) = evaluate_baseline(&self.baseline, &required) {
            return Err(v);
        }
        self.engaged = true;
        Ok(())
    }

    /// Returns `true` when enforcement is permanently engaged.
    #[must_use]
    pub const fn is_engaged(&self) -> bool {
        self.engaged
    }

    /// Returns the number of denied operations observed.
    #[must_use]
    pub const fn deny_count(&self) -> u64 {
        self.deny_count
    }

    /// Returns the number of allowed operations observed.
    #[must_use]
    pub const fn allow_count(&self) -> u64 {
        self.allow_count
    }

    /// Evaluates `access` and updates saturating decision counters.
    ///
    /// Fails closed if `engage()` has not yet succeeded.
    pub const fn check(
        &mut self,
        subject: ProcessClass,
        target: ProcessClass,
        access: BpfLsmAccess,
        caller_signed_eac: bool,
    ) -> BpfLsmDecision {
        let decision = if !self.engaged {
            BpfLsmDecision::Deny(LsmDenyReason::LockedDown)
        } else {
            evaluate_lsm_hook(&self.baseline, subject, target, access, caller_signed_eac)
        };
        match decision {
            BpfLsmDecision::Allow => {
                self.allow_count = self.allow_count.saturating_add(1);
            }
            BpfLsmDecision::Deny(_) => {
                self.deny_count = self.deny_count.saturating_add(1);
            }
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lsm_policy_blocks_unsigned_and_protects_game_memory() {
        let mut state = BpfLsmPolicyState::new(EacKernelBaseline::elysian_eac());
        // Fails closed before engage.
        assert_eq!(
            state.check(
                ProcessClass::SystemDaemon,
                ProcessClass::SystemDaemon,
                BpfLsmAccess::PtraceAttach,
                false,
            ),
            BpfLsmDecision::Deny(LsmDenyReason::LockedDown)
        );
        assert_eq!(state.engage(), Ok(()));
        assert!(state.is_engaged());

        for denied in [
            BpfLsmAccess::UnsignedKernelModule,
            BpfLsmAccess::KexecLoad,
            BpfLsmAccess::UnsignedBpfLoad,
            BpfLsmAccess::DevMemAccess,
            BpfLsmAccess::HibernationImage,
        ] {
            assert!(matches!(
                state.check(
                    ProcessClass::SystemDaemon,
                    ProcessClass::SystemDaemon,
                    denied,
                    true,
                ),
                BpfLsmDecision::Deny(_)
            ));
        }

        // Unprivileged or unsigned callers cannot ptrace/read ProtectedGame.
        assert_eq!(
            state.check(
                ProcessClass::SystemDaemon,
                ProcessClass::ProtectedGame,
                BpfLsmAccess::VmReadWrite,
                false,
            ),
            BpfLsmDecision::Deny(LsmDenyReason::ProtectedTargetDenied)
        );
        // Signature-verified anti-cheat helper may inspect ProtectedGame.
        assert_eq!(
            state.check(
                ProcessClass::VerifiedAntiCheat,
                ProcessClass::ProtectedGame,
                BpfLsmAccess::VmReadWrite,
                true,
            ),
            BpfLsmDecision::Allow
        );
        assert_eq!(state.allow_count(), 1);
        assert_eq!(state.deny_count(), 7);
        assert_eq!(
            hook_for_access(BpfLsmAccess::UnsignedBpfLoad),
            BpfLsmHook::BpfProgLoad
        );
    }
}
