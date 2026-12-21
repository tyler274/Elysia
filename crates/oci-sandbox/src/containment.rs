//! Three-tier Elysia containment policy and monotonic lifecycle FSM:
//! `elysian-ns` < `elysian-microvm` < `elysian-vtl1`.
//!
//! Tier upgrades are strictly monotonic and fail closed if required hardware
//! isolation features are absent. Silent fallback/downgrade is never permitted.

use crate::OciSandboxError;

/// Linux `CAP_SYS_RAWIO` bit index (forbidden in all sandbox tiers).
pub const CAP_SYS_RAWIO_BIT: u32 = 17;
/// Linux `CAP_SYS_MODULE` bit index (forbidden in all sandbox tiers).
pub const CAP_SYS_MODULE_BIT: u32 = 16;
/// Linux `CAP_SYS_ADMIN` bit index (forbidden as host capability in all tiers).
pub const CAP_SYS_ADMIN_BIT: u32 = 21;

/// Forbidden host capability mask enforced across all three containment tiers.
const FORBIDDEN_HOST_CAPS: u64 =
    (1u64 << CAP_SYS_RAWIO_BIT) | (1u64 << CAP_SYS_MODULE_BIT) | (1u64 << CAP_SYS_ADMIN_BIT);

/// Ordered Elysia sandbox containment tiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ContainmentTier {
    /// Tier 0: unprivileged user/mount/net/pid/ipc/uts/cgroup namespaces with
    /// seccomp and Landlock confinement.
    ElysianNs = 0,
    /// Tier 1: hardware-virtualized microVM with dedicated guest kernel and
    /// read-only rootfs transport.
    ElysianMicroVm = 1,
    /// Tier 2: VBS/VTL1 measured enclave isolation with host memory unmapped
    /// and signed launch policy.
    ElysianVtl1 = 2,
}

impl ContainmentTier {
    /// Returns the canonical Elysia tier name.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ElysianNs => "elysian-ns",
            Self::ElysianMicroVm => "elysian-microvm",
            Self::ElysianVtl1 => "elysian-vtl1",
        }
    }

    /// Checks whether `hw` satisfies all mandatory requirements for `self`.
    /// Never falls back to a weaker tier.
    #[inline]
    pub const fn check_hardware(self, hw: &HardwareFeatures) -> Result<(), OciSandboxError> {
        match self {
            Self::ElysianNs => {
                if hw.has_userns && hw.has_seccomp && hw.has_landlock {
                    Ok(())
                } else {
                    Err(OciSandboxError::HardwareRequirementMissing)
                }
            }
            Self::ElysianMicroVm => {
                if hw.has_kvm_hw_virt {
                    Ok(())
                } else {
                    Err(OciSandboxError::HardwareRequirementMissing)
                }
            }
            Self::ElysianVtl1 => {
                if hw.has_vbs_vtl1 && hw.has_tpm_attestation {
                    Ok(())
                } else {
                    Err(OciSandboxError::HardwareRequirementMissing)
                }
            }
        }
    }

    /// Silent tier fallback is unconditionally prohibited.
    #[inline]
    pub const fn can_fallback_to(self, _other: Self) -> bool {
        false
    }
}

/// Platform isolation capabilities probed before creating or upgrading a sandbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HardwareFeatures {
    /// Unprivileged user namespaces available.
    pub has_userns: bool,
    /// Seccomp-BPF filter enforcement available.
    pub has_seccomp: bool,
    /// Landlock LSM confinement available.
    pub has_landlock: bool,
    /// Hardware virtualization (KVM/SVM/VMX/EL2) available for microVMs.
    pub has_kvm_hw_virt: bool,
    /// VBS / VTL1 secure enclave isolation available.
    pub has_vbs_vtl1: bool,
    /// Measured TPM attestation available.
    pub has_tpm_attestation: bool,
}

/// Security policy attached to a [`ContainmentTier`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierPolicy {
    /// Containment tier governed by this policy.
    pub tier: ContainmentTier,
    /// Mandatory `PR_SET_NO_NEW_PRIVS` flag (`true` across all tiers).
    pub no_new_privs: bool,
    /// SUID/SGID execution bit allowance (`false` across all tiers).
    pub allow_suid: bool,
    /// Host capability mask requested (forbidden bits always rejected).
    pub host_cap_mask: u64,
    /// Read-only rootfs flag (mandatory for `ElysianMicroVm` and `ElysianVtl1`).
    pub readonly_rootfs: bool,
    /// Host memory unmapped from guest/enclave (mandatory for `ElysianVtl1`).
    pub host_memory_unmapped: bool,
    /// Signed launch policy required (mandatory for `ElysianVtl1`).
    pub signed_policy_required: bool,
    /// Hard memory ceiling in MiB (`>= 1`).
    pub max_memory_mib: u32,
    /// Hard process/thread ceiling (`>= 1`).
    pub max_pids: u32,
}

impl TierPolicy {
    /// Default hardened policy for `tier`.
    #[inline]
    pub const fn default_for(tier: ContainmentTier) -> Self {
        match tier {
            ContainmentTier::ElysianNs => Self {
                tier,
                no_new_privs: true,
                allow_suid: false,
                host_cap_mask: 0,
                readonly_rootfs: true,
                host_memory_unmapped: false,
                signed_policy_required: false,
                max_memory_mib: 1024,
                max_pids: 256,
            },
            ContainmentTier::ElysianMicroVm => Self {
                tier,
                no_new_privs: true,
                allow_suid: false,
                host_cap_mask: 0,
                readonly_rootfs: true,
                host_memory_unmapped: false,
                signed_policy_required: false,
                max_memory_mib: 2048,
                max_pids: 512,
            },
            ContainmentTier::ElysianVtl1 => Self {
                tier,
                no_new_privs: true,
                allow_suid: false,
                host_cap_mask: 0,
                readonly_rootfs: true,
                host_memory_unmapped: true,
                signed_policy_required: true,
                max_memory_mib: 2048,
                max_pids: 256,
            },
        }
    }

    /// Validates that `self` preserves zero-SUID, forbidden-cap, and
    /// tier-specific isolation invariants.
    #[inline]
    pub const fn validate(&self) -> Result<(), OciSandboxError> {
        if !self.no_new_privs || self.allow_suid {
            return Err(OciSandboxError::ZeroSuidRequired);
        }
        if (self.host_cap_mask & FORBIDDEN_HOST_CAPS) != 0 {
            return Err(OciSandboxError::PrivilegedIdRejected);
        }
        if self.max_memory_mib == 0 || self.max_pids == 0 {
            return Err(OciSandboxError::EmptyInput);
        }
        match self.tier {
            ContainmentTier::ElysianNs => Ok(()),
            ContainmentTier::ElysianMicroVm => {
                if self.readonly_rootfs {
                    Ok(())
                } else {
                    Err(OciSandboxError::ZeroSuidRequired)
                }
            }
            ContainmentTier::ElysianVtl1 => {
                if self.readonly_rootfs && self.host_memory_unmapped && self.signed_policy_required
                {
                    Ok(())
                } else {
                    Err(OciSandboxError::HardwareRequirementMissing)
                }
            }
        }
    }
}

/// Lifecycle state of a rootless Elysia OCI sandbox instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxState {
    /// Initial validated configuration before runtime setup.
    Created,
    /// ID maps, `pod.sock` peer auth, and isolation context verified.
    Prepared,
    /// Actively executing workloads inside the containment boundary.
    Running,
    /// Execution suspended cleanly while retaining containment state.
    Paused,
    /// Terminated cleanly; eligible for restart after re-verification or upgrade.
    Stopped,
    /// Terminal fail-closed state after an invariant violation or crash.
    Failed,
}

/// Stateful sandbox containment controller enforcing zero-SUID and monotonic
/// tier upgrades.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SandboxInstance {
    /// Owner UID bound to this sandbox.
    pub owner_uid: u32,
    /// Active peer session generation (`pod.sock`).
    pub peer_generation: u64,
    /// Active containment tier policy.
    pub policy: TierPolicy,
    /// Current lifecycle state.
    pub state: SandboxState,
}

impl SandboxInstance {
    /// Creates a new sandbox instance after validating `owner_uid`, `policy`,
    /// and platform `hw` requirements.
    #[inline]
    pub const fn new(
        owner_uid: u32,
        peer_generation: u64,
        policy: TierPolicy,
        hw: &HardwareFeatures,
    ) -> Result<Self, OciSandboxError> {
        if owner_uid == 0 || owner_uid == u32::MAX {
            return Err(OciSandboxError::PrivilegedIdRejected);
        }
        if peer_generation == 0 {
            return Err(OciSandboxError::PeerAuthFailed);
        }
        if let Err(e) = policy.validate() {
            return Err(e);
        }
        if let Err(e) = policy.tier.check_hardware(hw) {
            return Err(e);
        }
        Ok(Self {
            owner_uid,
            peer_generation,
            policy,
            state: SandboxState::Created,
        })
    }

    /// Monotonically upgrades the sandbox to a strictly stronger tier.
    ///
    /// Rejects downgrades, equal-tier no-ops, upgrades while `Running`/`Paused`/
    /// `Failed`, or missing hardware support for `target_policy.tier`.
    pub const fn upgrade_tier(
        &mut self,
        target_policy: TierPolicy,
        hw: &HardwareFeatures,
    ) -> Result<(), OciSandboxError> {
        match self.state {
            SandboxState::Created | SandboxState::Prepared | SandboxState::Stopped => {}
            SandboxState::Running | SandboxState::Paused | SandboxState::Failed => {
                return Err(OciSandboxError::InvalidStateTransition);
            }
        }
        if (target_policy.tier as u8) <= (self.policy.tier as u8) {
            return Err(OciSandboxError::TierDowngradeDenied);
        }
        if let Err(e) = target_policy.validate() {
            return Err(e);
        }
        if let Err(e) = target_policy.tier.check_hardware(hw) {
            return Err(e);
        }
        self.policy = target_policy;
        self.state = SandboxState::Created;
        Ok(())
    }

    /// Transitions the sandbox to `next`, enforcing strict lifecycle edges and
    /// verifying `subid_active` and matching `peer_generation` before `Running`.
    pub const fn transition(
        &mut self,
        next: SandboxState,
        subid_active: bool,
        peer_generation: u64,
    ) -> Result<(), OciSandboxError> {
        if matches!(next, SandboxState::Failed) {
            self.state = SandboxState::Failed;
            return Ok(());
        }
        if !subid_active {
            return Err(OciSandboxError::GrantInactive);
        }
        if peer_generation != self.peer_generation {
            return Err(OciSandboxError::PeerAuthFailed);
        }
        let valid = matches!(
            (self.state, next),
            (SandboxState::Created, SandboxState::Prepared)
                | (SandboxState::Prepared, SandboxState::Running)
                | (SandboxState::Running, SandboxState::Paused)
                | (SandboxState::Paused, SandboxState::Running)
                | (SandboxState::Running, SandboxState::Stopped)
                | (SandboxState::Paused, SandboxState::Stopped)
                | (SandboxState::Stopped, SandboxState::Prepared)
        );
        if !valid {
            return Err(OciSandboxError::InvalidStateTransition);
        }
        self.state = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full_hw() -> HardwareFeatures {
        HardwareFeatures {
            has_userns: true,
            has_seccomp: true,
            has_landlock: true,
            has_kvm_hw_virt: true,
            has_vbs_vtl1: true,
            has_tpm_attestation: true,
        }
    }

    #[test]
    fn tier_ordering_no_downgrade_and_hw_gating() {
        let hw = full_hw();
        assert!(ContainmentTier::ElysianNs < ContainmentTier::ElysianMicroVm);
        assert!(ContainmentTier::ElysianMicroVm < ContainmentTier::ElysianVtl1);
        assert!(!ContainmentTier::ElysianVtl1.can_fallback_to(ContainmentTier::ElysianNs));

        // Missing VTL1/TPM fails closed without silent downgrade.
        let mut no_vtl1 = hw;
        no_vtl1.has_vbs_vtl1 = false;
        assert_eq!(
            SandboxInstance::new(
                1000,
                1,
                TierPolicy::default_for(ContainmentTier::ElysianVtl1),
                &no_vtl1
            ),
            Err(OciSandboxError::HardwareRequirementMissing)
        );

        let mut sb = SandboxInstance::new(
            1000,
            1,
            TierPolicy::default_for(ContainmentTier::ElysianNs),
            &hw,
        )
        .unwrap();
        sb.transition(SandboxState::Prepared, true, 1).unwrap();
        sb.transition(SandboxState::Running, true, 1).unwrap();

        // Cannot upgrade while Running.
        assert_eq!(
            sb.upgrade_tier(
                TierPolicy::default_for(ContainmentTier::ElysianMicroVm),
                &hw
            ),
            Err(OciSandboxError::InvalidStateTransition)
        );

        sb.transition(SandboxState::Stopped, true, 1).unwrap();
        sb.upgrade_tier(
            TierPolicy::default_for(ContainmentTier::ElysianMicroVm),
            &hw,
        )
        .unwrap();
        assert_eq!(sb.policy.tier, ContainmentTier::ElysianMicroVm);
        assert_eq!(sb.state, SandboxState::Created);

        // Downgrade denied.
        assert_eq!(
            sb.upgrade_tier(TierPolicy::default_for(ContainmentTier::ElysianNs), &hw),
            Err(OciSandboxError::TierDowngradeDenied)
        );

        // Revoked grant blocks restart.
        assert_eq!(
            sb.transition(SandboxState::Prepared, false, 1),
            Err(OciSandboxError::GrantInactive)
        );
    }

    #[test]
    fn forbidden_caps_and_suid_rejected() {
        let hw = full_hw();
        let mut p = TierPolicy::default_for(ContainmentTier::ElysianNs);
        p.allow_suid = true;
        assert_eq!(
            SandboxInstance::new(1000, 1, p, &hw),
            Err(OciSandboxError::ZeroSuidRequired)
        );
        let mut p2 = TierPolicy::default_for(ContainmentTier::ElysianNs);
        p2.host_cap_mask = 1u64 << CAP_SYS_ADMIN_BIT;
        assert_eq!(
            SandboxInstance::new(1000, 1, p2, &hw),
            Err(OciSandboxError::PrivilegedIdRejected)
        );
    }
}
