//! Pure-safe rootless OCI 3-tier containment policy engine, ZFS ephemeral
//! dataset auto-reaping state machine, and permissive Rust adoption manifest
//! (`DAB-599`, `Refs DAB-654, DAB-759`).

pub mod caps;
pub mod dataset;
pub mod edera;
pub mod subid;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

use core::fmt;

pub use caps::{
    CAP_BPF_SYS, CAP_FS_EXEC, CAP_FS_READ, CAP_FS_WRITE, CAP_HOST_ROOT, CAP_IPC_SHM,
    CAP_MODULE_LOAD, CAP_NET_BIND, CAP_NET_CLIENT, CAP_PTRACE, CAP_RAW_ADMIN, CapabilityMask,
    ContainmentTier, FORBIDDEN_CONTAINMENT_CAPS, MechanismProfile, TIER1_CEILING, TIER2_CEILING,
    TIER3_CEILING, effective_capabilities, validate_policy,
};
pub use dataset::{
    DATASET_ALLOCATING, DATASET_FREE, DATASET_MOUNTED, DATASET_REAPED, DATASET_REAPING,
    DatasetPool, DatasetState, EphemeralDatasetGuard, MAX_DATASET_NAME_LEN, PoolSummary,
    validate_dataset_name,
};
pub use edera::{AdoptedCrate, DEFAULT_EDERA_MANIFEST, LicenseClass, validate_manifest};
pub use subid::{IdRange, ranges_overlap, validate_pair_disjoint, validate_subid_ranges};

/// Unified error type returned by `elysian-oci-containment` validators.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContainmentError {
    /// Invalid or overlapping UID/GID subid range.
    InvalidSubId(&'static str),
    /// Capability policy failed closed.
    PolicyDenied(&'static str),
    /// Invalid ZFS ephemeral dataset name.
    InvalidDatasetName(&'static str),
    /// Invalid or non-permissive crate adoption manifest entry.
    InvalidManifest(&'static str),
}

impl fmt::Display for ContainmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSubId(m) => write!(f, "invalid subid mapping: {m}"),
            Self::PolicyDenied(m) => write!(f, "containment policy denied: {m}"),
            Self::InvalidDatasetName(m) => write!(f, "invalid dataset name: {m}"),
            Self::InvalidManifest(m) => write!(f, "invalid adoption manifest: {m}"),
        }
    }
}

impl core::error::Error for ContainmentError {}
