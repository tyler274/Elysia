//! Three-tier OCI containment policy engine computing the monotone intersection
//! across `seccomp`, Landlock, Capsicum, and tier capability ceilings.

use super::ContainmentError;

/// Read-only filesystem access.
pub const CAP_FS_READ: u64 = 1 << 0;
/// Write access to explicitly bound ephemeral dataset paths.
pub const CAP_FS_WRITE: u64 = 1 << 1;
/// Execute binaries inside the container rootfs.
pub const CAP_FS_EXEC: u64 = 1 << 2;
/// Outbound client network sockets.
pub const CAP_NET_CLIENT: u64 = 1 << 3;
/// Bind unprivileged listening sockets.
pub const CAP_NET_BIND: u64 = 1 << 4;
/// POSIX/SysV shared memory within the container IPC namespace.
pub const CAP_IPC_SHM: u64 = 1 << 5;
/// Unprivileged GPU render-node access.
pub const CAP_GPU_RENDER: u64 = 1 << 6;

/// Forbidden: raw host administration (`CAP_SYS_ADMIN` equivalent).
pub const CAP_RAW_ADMIN: u64 = 1 << 59;
/// Forbidden: kernel module loading.
pub const CAP_MODULE_LOAD: u64 = 1 << 60;
/// Forbidden: cross-process tracing (`ptrace`).
pub const CAP_PTRACE: u64 = 1 << 61;
/// Forbidden: privileged eBPF syscall access.
pub const CAP_BPF_SYS: u64 = 1 << 62;
/// Forbidden: host root namespace access.
pub const CAP_HOST_ROOT: u64 = 1 << 63;

/// Bitmask of privileges forbidden in all rootless containment tiers.
pub const FORBIDDEN_CONTAINMENT_CAPS: u64 =
    CAP_RAW_ADMIN | CAP_MODULE_LOAD | CAP_PTRACE | CAP_BPF_SYS | CAP_HOST_ROOT;

/// Tier 1 ceiling: rootless user namespace with read/write/exec, client/bind net, IPC, GPU.
pub const TIER1_CEILING: u64 = CAP_FS_READ
    | CAP_FS_WRITE
    | CAP_FS_EXEC
    | CAP_NET_CLIENT
    | CAP_NET_BIND
    | CAP_IPC_SHM
    | CAP_GPU_RENDER;

/// Tier 2 ceiling: Landlock + seccomp sandbox (no bind sockets).
pub const TIER2_CEILING: u64 =
    CAP_FS_READ | CAP_FS_WRITE | CAP_FS_EXEC | CAP_NET_CLIENT | CAP_IPC_SHM | CAP_GPU_RENDER;

/// Tier 3 ceiling: isolated microVM + ephemeral ZFS dataset (read/write/exec + IPC only).
pub const TIER3_CEILING: u64 = CAP_FS_READ | CAP_FS_WRITE | CAP_FS_EXEC | CAP_IPC_SHM;

/// 64-bit capability bitmask wrapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapabilityMask(pub u64);

impl CapabilityMask {
    /// Returns the bitwise intersection of `self` and `other`.
    #[must_use]
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns `true` iff every bit in `self` is also set in `other`.
    #[must_use]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.0 & !other.0) == 0
    }

    /// Returns `true` iff any forbidden privilege bit is set.
    #[must_use]
    pub const fn has_forbidden(self) -> bool {
        (self.0 & FORBIDDEN_CONTAINMENT_CAPS) != 0
    }
}

/// Rootless OCI containment tier ordered from permissive (1) to strictest (3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContainmentTier {
    /// Tier 1: rootless user/mount/PID/IPC/UTS namespaces.
    Tier1UserNs,
    /// Tier 2: Tier 1 plus Landlock filesystem confinement and seccomp filter.
    Tier2LandlockSeccomp,
    /// Tier 3: hardware-isolated microVM backed by an ephemeral ZFS dataset.
    Tier3MicroVmZfs,
}

impl ContainmentTier {
    /// Upper-bound capability mask permitted for this tier.
    #[must_use]
    pub const fn ceiling(self) -> CapabilityMask {
        match self {
            Self::Tier1UserNs => CapabilityMask(TIER1_CEILING),
            Self::Tier2LandlockSeccomp => CapabilityMask(TIER2_CEILING),
            Self::Tier3MicroVmZfs => CapabilityMask(TIER3_CEILING),
        }
    }
}

/// Combined policy request across `seccomp`, Landlock, and Capsicum layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MechanismProfile {
    /// Selected containment tier.
    pub tier: ContainmentTier,
    /// Capabilities requested by the workload manifest.
    pub requested: CapabilityMask,
    /// Capabilities allowed by the `seccomp` filter.
    pub seccomp: CapabilityMask,
    /// Capabilities allowed by the Landlock ruleset.
    pub landlock: CapabilityMask,
    /// Capabilities allowed by Capsicum capability mode.
    pub capsicum: CapabilityMask,
    /// Explicit opt-in required to allow outbound client network in Tier 2.
    pub allow_tier2_network: bool,
}

/// Compute the effective capability mask as the strict intersection of all
/// layers and the tier ceiling.
#[must_use]
pub const fn effective_capabilities(profile: &MechanismProfile) -> CapabilityMask {
    profile
        .requested
        .intersect(profile.seccomp)
        .intersect(profile.landlock)
        .intersect(profile.capsicum)
        .intersect(profile.tier.ceiling())
}

/// Validate a containment profile and return its effective capability mask.
///
/// Fails closed if the requested mask includes any forbidden privilege bit or
/// if Tier 2 network access survives without `allow_tier2_network`.
pub fn validate_policy(profile: &MechanismProfile) -> Result<CapabilityMask, ContainmentError> {
    if profile.requested.has_forbidden() {
        return Err(ContainmentError::PolicyDenied(
            "requested capabilities include forbidden host privilege",
        ));
    }
    let effective = effective_capabilities(profile);
    if effective.has_forbidden() {
        return Err(ContainmentError::PolicyDenied(
            "effective capabilities include forbidden host privilege",
        ));
    }
    if matches!(profile.tier, ContainmentTier::Tier2LandlockSeccomp)
        && !profile.allow_tier2_network
        && (effective.0 & CAP_NET_CLIENT) != 0
    {
        return Err(ContainmentError::PolicyDenied(
            "tier 2 network access requires explicit opt-in",
        ));
    }
    Ok(effective)
}
