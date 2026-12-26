//! Pure-safe `#![no_std]` zero-dependency core for Elysia rootless OCI
//! sandboxes.
//!
//! Provides three fail-closed, zero-`unsafe`, zero-`alloc` building blocks:
//! - [`subid`]: zero-SUID subordinate UID/GID grants ([`SubIdGrant`]),
//!   non-overlapping registry, and bijective container-to-host [`IdMap`] checks.
//! - [`pod_sock`]: per-user `pod.sock` path/mode validation, Linux `v7.4`
//!   `SO_PEERCRED` + `SO_PASSPIDFD_THREAD` anti-TOCTOU peer authentication, and
//!   bounded little-endian frame codecs with monotonic replay protection.
//! - [`containment`]: strict 3-tier containment state machine
//!   (`elysian-ns` < `elysian-microvm` < `elysian-vtl1`) with fail-closed
//!   hardware gating and monotonic no-downgrade transitions.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod containment;
pub mod nested_containment;
pub mod oci_containment;
pub mod pod_sock;
pub mod subid;

#[cfg(kani)]
mod kani_proofs;

pub use containment::{
    CAP_SYS_ADMIN_BIT, CAP_SYS_MODULE_BIT, CAP_SYS_RAWIO_BIT, ContainmentTier, HardwareFeatures,
    SandboxInstance, SandboxState, TierPolicy,
};
pub use nested_containment::{
    GuestQuota, MAX_GUEST_MEM_MIB, MAX_GUEST_VCPUS, MAX_NESTED_DEPTH, MIN_GUEST_VSOCK_CID,
    NESTED_STATE_ACTIVE_L1, NESTED_STATE_ACTIVE_L2, NESTED_STATE_IDLE, NESTED_STATE_TEARING_DOWN,
    NESTED_STATE_TORN_DOWN, NPT_FRAME_SIZE, NestedContainmentGuard, NestedLifecycleState,
    NestedSandboxConfig, NestedSandboxError, NptFrameRange, VMADDR_CID_ANY, VMADDR_CID_HOST,
    VMADDR_CID_HYPERVISOR, VMADDR_CID_LOCAL, VsockCidBinding, authorize_vsock_route,
    is_valid_guest_vsock_cid, upgrade_nested_tier, validate_frames_within_quota,
    validate_l1_l2_npt_disjoint, validate_nested_depth,
};
pub use pod_sock::{
    AuthenticatedPeer, PIDFD_NONBLOCK, PIDFD_THREAD, POD_SOCK_HEADER_LEN, POD_SOCK_MAGIC,
    POD_SOCK_MAX_FRAME_BYTES, POD_SOCK_VERSION, PeerCred, PidfdCred, PodSockHeader, PodSockMsgKind,
    PodSockOptions, PodSockPathPolicy, PodSockRequestFrame, SCM_CREDENTIALS, SCM_PIDFD, SCM_RIGHTS,
    SO_PASSPIDFD, SO_PASSPIDFD_THREAD, SO_PEERCRED, SO_PEERPIDFD, SO_PEERPIDFD_THREAD, SOL_SOCKET,
    authenticate_peer, validate_relative_socket_path,
};
pub use subid::{
    ID_OVERFLOW, INVALID_ID, IdMap, IdMapEntry, MAX_ID_MAP_EXTENTS, MAX_SUBID_GRANTS,
    MIN_SUBID_START, SubIdGrant, SubIdKind, SubIdRange, SubIdRegistry,
};

/// Unified error type returned by fail-closed Elysia OCI sandbox checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OciSandboxError {
    /// Range length is zero or input is empty where non-empty data is required.
    EmptyInput,
    /// Fixed compile-time capacity was exceeded.
    CapacityExceeded,
    /// Integer arithmetic overflowed the ID or frame domain.
    Overflow,
    /// Privileged (root `0`), invalid (`u32::MAX`), or SUID-capable mapping was rejected.
    PrivilegedIdRejected,
    /// `no_new_privs` or zero-SUID enforcement was not set.
    ZeroSuidRequired,
    /// Subordinate ID range overlaps an existing grant or map extent.
    RangeOverlap,
    /// Requested outside ID range is not authorized by an active matching grant.
    GrantUnauthorized,
    /// Grant has been revoked or does not match the caller's ownership/generation.
    GrantInactive,
    /// Grant or socket directory ownership does not match the expected user.
    OwnershipMismatch,
    /// Directory or socket permission bits violate strict per-user `0700`/`0600` policy.
    InsecurePermissions,
    /// Socket path is empty, absolute, contains `..`, NUL, or traverses a symlink.
    InvalidSocketPath,
    /// Peer credentials failed owner, PID, or `SO_PASSPIDFD_THREAD` anti-TOCTOU checks.
    PeerAuthFailed,
    /// Protocol frame header is truncated, malformed, or uses an invalid magic/version/kind.
    InvalidFrame,
    /// Request sequence number did not strictly advance (replay protection).
    ReplayDetected,
    /// Requested containment tier downgrade was denied (monotonic upgrades only).
    TierDowngradeDenied,
    /// Required hardware isolation feature for the containment tier is absent.
    HardwareRequirementMissing,
    /// Requested sandbox lifecycle state transition is invalid.
    InvalidStateTransition,
}
