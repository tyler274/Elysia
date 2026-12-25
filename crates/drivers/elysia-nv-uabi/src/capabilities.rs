//! Clean-room Vulkan / CUDA / DLSS capability negotiation state machine.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Vulkan graphics queue support.
pub const CAP_VK_GRAPHICS: u64 = 1 << 0;
/// Vulkan compute queue support.
pub const CAP_VK_COMPUTE: u64 = 1 << 1;
/// Vulkan ray tracing pipeline support.
pub const CAP_VK_RAY_TRACING: u64 = 1 << 2;
/// Vulkan mesh shader support.
pub const CAP_VK_MESH_SHADERS: u64 = 1 << 3;
/// Vulkan timeline semaphore support.
pub const CAP_VK_TIMELINE_SEMAPHORE: u64 = 1 << 4;
/// Vulkan external memory FD import/export (`dma-buf` / syncobj).
pub const CAP_VK_EXTERNAL_MEMORY_FD: u64 = 1 << 5;
/// Vulkan `KHR_cooperative_matrix` support.
pub const CAP_VK_COOPMAT_KHR: u64 = 1 << 6;
/// CUDA unified virtual memory support.
pub const CAP_CUDA_UNIFIED_MEMORY: u64 = 1 << 16;
/// CUDA stream capture and graph execution support.
pub const CAP_CUDA_GRAPHS: u64 = 1 << 17;
/// CUDA cooperative groups support.
pub const CAP_CUDA_COOP_GROUPS: u64 = 1 << 18;
/// CUDA FP8 tensor core support (`Ada`+).
pub const CAP_CUDA_FP8_TENSOR: u64 = 1 << 19;
/// CUDA FP4 tensor core support (`Blackwell`+).
pub const CAP_CUDA_FP4_TENSOR: u64 = 1 << 20;
/// DLSS Super Resolution.
pub const CAP_DLSS_SUPER_RES: u64 = 1 << 32;
/// DLSS Frame Generation (`Ada`+).
pub const CAP_DLSS_FRAME_GEN: u64 = 1 << 33;
/// DLSS Multi-Frame Generation (`Blackwell`+).
pub const CAP_DLSS_MULTI_FRAME_GEN: u64 = 1 << 34;
/// DLSS Ray Reconstruction.
pub const CAP_DLSS_RAY_RECON: u64 = 1 << 35;

/// Exhaustive mask of all defined capability bits.
pub const KNOWN_CAP_MASK: u64 = CAP_VK_GRAPHICS
    | CAP_VK_COMPUTE
    | CAP_VK_RAY_TRACING
    | CAP_VK_MESH_SHADERS
    | CAP_VK_TIMELINE_SEMAPHORE
    | CAP_VK_EXTERNAL_MEMORY_FD
    | CAP_VK_COOPMAT_KHR
    | CAP_CUDA_UNIFIED_MEMORY
    | CAP_CUDA_GRAPHS
    | CAP_CUDA_COOP_GROUPS
    | CAP_CUDA_FP8_TENSOR
    | CAP_CUDA_FP4_TENSOR
    | CAP_DLSS_SUPER_RES
    | CAP_DLSS_FRAME_GEN
    | CAP_DLSS_MULTI_FRAME_GEN
    | CAP_DLSS_RAY_RECON;

/// GPU architecture generation rank used for fail-closed feature gating.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum GpuArchGen {
    /// Unknown or unverified hardware.
    Unknown = 0,
    /// Turing (`TU10x`).
    Turing = 1,
    /// Ampere (`GA10x`).
    Ampere = 2,
    /// Ada Lovelace (`AD10x`).
    Ada = 3,
    /// Blackwell (`GB20x`).
    Blackwell = 4,
}

/// API domain participating in capability negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiDomain {
    /// Vulkan ICD.
    Vulkan,
    /// CUDA runtime/driver.
    Cuda,
    /// DLSS / NGX upscaling and frame generation.
    Dlss,
}

/// Semantic API version triple.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApiVersion {
    /// Major version.
    pub major: u16,
    /// Minor version.
    pub minor: u16,
    /// Patch version.
    pub patch: u16,
}

/// Monotonic negotiation phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NegotiationPhase {
    /// No probe completed yet.
    Initial = 0,
    /// Hardware capability profile recorded.
    Probed = 1,
    /// Client session capabilities agreed.
    Negotiated = 2,
    /// Capabilities sealed; further mutation forbidden.
    Locked = 3,
}

/// Hardware-advertised capability envelope for one GPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuCapabilityProfile {
    /// Verified architecture generation.
    pub arch: GpuArchGen,
    /// Advertised capability bitmask (subset of [`KNOWN_CAP_MASK`]).
    pub advertised_caps: u64,
    /// Minimum supported API version.
    pub min_version: ApiVersion,
    /// Maximum supported API version.
    pub max_version: ApiVersion,
}

/// Client capability request for one API domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityRequest {
    /// Target API domain.
    pub domain: ApiDomain,
    /// Requested API version.
    pub requested_version: ApiVersion,
    /// Requested capability bits.
    pub requested_caps: u64,
}

/// Errors produced by capability negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    /// Transition violates monotonic FSM ordering.
    InvalidPhase,
    /// Unknown bit outside [`KNOWN_CAP_MASK`] was supplied.
    UnknownCapabilityBit,
    /// Requested API version lies outside `[min_version, max_version]`.
    VersionOutOfRange,
    /// Requested capability bit is not advertised by the hardware profile.
    UnsupportedFeature,
    /// Requested feature violates architecture or prerequisite constraints.
    PrerequisiteMissing,
}

/// Checks architecture and cross-feature prerequisites for `caps`.
#[must_use]
pub const fn check_prerequisites(arch: GpuArchGen, caps: u64) -> bool {
    if (caps & !KNOWN_CAP_MASK) != 0 {
        return false;
    }
    if (caps & CAP_CUDA_FP8_TENSOR) != 0 && (arch as u8) < (GpuArchGen::Ada as u8) {
        return false;
    }
    if (caps & CAP_CUDA_FP4_TENSOR) != 0 && (arch as u8) < (GpuArchGen::Blackwell as u8) {
        return false;
    }
    if (caps & CAP_DLSS_FRAME_GEN) != 0 {
        let deps = CAP_VK_TIMELINE_SEMAPHORE | CAP_VK_EXTERNAL_MEMORY_FD;
        if (arch as u8) < (GpuArchGen::Ada as u8) || (caps & deps) != deps {
            return false;
        }
    }
    !((caps & CAP_DLSS_MULTI_FRAME_GEN) != 0
        && ((arch as u8) < (GpuArchGen::Blackwell as u8) || (caps & CAP_DLSS_FRAME_GEN) == 0))
}

/// Stateful monotonic capability negotiator for Vulkan, CUDA, and DLSS.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapabilityNegotiator {
    phase: NegotiationPhase,
    profile: Option<GpuCapabilityProfile>,
    agreed_caps: u64,
    agreed_version: Option<ApiVersion>,
}

impl Default for CapabilityNegotiator {
    fn default() -> Self {
        Self::new()
    }
}

impl CapabilityNegotiator {
    /// Creates a negotiator in [`NegotiationPhase::Initial`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: NegotiationPhase::Initial,
            profile: None,
            agreed_caps: 0,
            agreed_version: None,
        }
    }

    /// Current negotiation phase.
    #[must_use]
    pub const fn phase(self) -> NegotiationPhase {
        self.phase
    }

    /// Agreed capability bitmask after negotiation.
    #[must_use]
    pub const fn agreed_caps(self) -> u64 {
        self.agreed_caps
    }

    /// Records the hardware capability profile (`Initial -> Probed`).
    pub fn probe(&mut self, profile: GpuCapabilityProfile) -> Result<(), CapError> {
        if self.phase != NegotiationPhase::Initial {
            return Err(CapError::InvalidPhase);
        }
        if (profile.advertised_caps & !KNOWN_CAP_MASK) != 0 {
            return Err(CapError::UnknownCapabilityBit);
        }
        if profile.min_version > profile.max_version {
            return Err(CapError::VersionOutOfRange);
        }
        if !check_prerequisites(profile.arch, profile.advertised_caps) {
            return Err(CapError::PrerequisiteMissing);
        }
        self.profile = Some(profile);
        self.phase = NegotiationPhase::Probed;
        Ok(())
    }

    /// Negotiates a client request (`Probed -> Negotiated`).
    pub fn negotiate(&mut self, req: CapabilityRequest) -> Result<u64, CapError> {
        if self.phase != NegotiationPhase::Probed {
            return Err(CapError::InvalidPhase);
        }
        let Some(profile) = self.profile else {
            return Err(CapError::InvalidPhase);
        };
        if (req.requested_caps & !KNOWN_CAP_MASK) != 0 {
            return Err(CapError::UnknownCapabilityBit);
        }
        if req.requested_version < profile.min_version
            || req.requested_version > profile.max_version
        {
            return Err(CapError::VersionOutOfRange);
        }
        if (req.requested_caps & !profile.advertised_caps) != 0 {
            return Err(CapError::UnsupportedFeature);
        }
        if !check_prerequisites(profile.arch, req.requested_caps) {
            return Err(CapError::PrerequisiteMissing);
        }
        self.agreed_caps = req.requested_caps;
        self.agreed_version = Some(req.requested_version);
        self.phase = NegotiationPhase::Negotiated;
        Ok(self.agreed_caps)
    }

    /// Seals negotiated capabilities permanently (`Negotiated -> Locked`).
    pub fn lock(&mut self) -> Result<u64, CapError> {
        if self.phase != NegotiationPhase::Negotiated {
            return Err(CapError::InvalidPhase);
        }
        self.phase = NegotiationPhase::Locked;
        Ok(self.agreed_caps)
    }
}

/// Lock-free monotonic negotiation phase latch (`Initial -> Probed -> Negotiated -> Locked`).
pub struct AtomicCapPhase {
    state: AtomicU8,
}

impl Default for AtomicCapPhase {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicCapPhase {
    /// Creates a latch in [`NegotiationPhase::Initial`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(NegotiationPhase::Initial as u8),
        }
    }

    /// Loads the current phase (`Acquire`).
    #[must_use]
    pub fn load(&self) -> NegotiationPhase {
        match self.state.load(Ordering::Acquire) {
            1 => NegotiationPhase::Probed,
            2 => NegotiationPhase::Negotiated,
            3 => NegotiationPhase::Locked,
            _ => NegotiationPhase::Initial,
        }
    }

    /// Advances strictly from `expected` to `next` (where `next > expected`).
    pub fn advance(&self, expected: NegotiationPhase, next: NegotiationPhase) -> bool {
        if (next as u8) <= (expected as u8) {
            return false;
        }
        self.state
            .compare_exchange(
                expected as u8,
                next as u8,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn blackwell_profile() -> GpuCapabilityProfile {
        GpuCapabilityProfile {
            arch: GpuArchGen::Blackwell,
            advertised_caps: CAP_VK_GRAPHICS
                | CAP_VK_COMPUTE
                | CAP_VK_TIMELINE_SEMAPHORE
                | CAP_VK_EXTERNAL_MEMORY_FD
                | CAP_CUDA_UNIFIED_MEMORY
                | CAP_CUDA_FP8_TENSOR
                | CAP_CUDA_FP4_TENSOR
                | CAP_DLSS_SUPER_RES
                | CAP_DLSS_FRAME_GEN
                | CAP_DLSS_MULTI_FRAME_GEN,
            min_version: ApiVersion {
                major: 1,
                minor: 3,
                patch: 0,
            },
            max_version: ApiVersion {
                major: 1,
                minor: 4,
                patch: 0,
            },
        }
    }

    #[test]
    fn negotiates_valid_blackwell_and_rejects_downgrade_or_unknown() {
        let mut neg = CapabilityNegotiator::new();
        neg.probe(blackwell_profile()).unwrap();

        let bad_bit = CapabilityRequest {
            domain: ApiDomain::Vulkan,
            requested_version: ApiVersion {
                major: 1,
                minor: 3,
                patch: 0,
            },
            requested_caps: 1u64 << 63,
        };
        assert_eq!(neg.negotiate(bad_bit), Err(CapError::UnknownCapabilityBit));

        let missing_dep = CapabilityRequest {
            domain: ApiDomain::Dlss,
            requested_version: ApiVersion {
                major: 1,
                minor: 3,
                patch: 0,
            },
            requested_caps: CAP_DLSS_MULTI_FRAME_GEN,
        };
        assert_eq!(
            neg.negotiate(missing_dep),
            Err(CapError::PrerequisiteMissing)
        );

        let valid = CapabilityRequest {
            domain: ApiDomain::Dlss,
            requested_version: ApiVersion {
                major: 1,
                minor: 4,
                patch: 0,
            },
            requested_caps: CAP_VK_TIMELINE_SEMAPHORE
                | CAP_VK_EXTERNAL_MEMORY_FD
                | CAP_DLSS_FRAME_GEN
                | CAP_DLSS_MULTI_FRAME_GEN
                | CAP_CUDA_FP4_TENSOR,
        };
        let agreed = neg.negotiate(valid).unwrap();
        assert_eq!(agreed, valid.requested_caps);
        assert_eq!(neg.lock(), Ok(agreed));
        assert_eq!(neg.negotiate(valid), Err(CapError::InvalidPhase));
    }

    #[test]
    fn rejects_blackwell_features_on_ada() {
        assert!(!check_prerequisites(GpuArchGen::Ada, CAP_CUDA_FP4_TENSOR));
        assert!(!check_prerequisites(
            GpuArchGen::Ada,
            CAP_VK_TIMELINE_SEMAPHORE
                | CAP_VK_EXTERNAL_MEMORY_FD
                | CAP_DLSS_FRAME_GEN
                | CAP_DLSS_MULTI_FRAME_GEN
        ));
        assert!(check_prerequisites(
            GpuArchGen::Ada,
            CAP_VK_TIMELINE_SEMAPHORE | CAP_VK_EXTERNAL_MEMORY_FD | CAP_DLSS_FRAME_GEN
        ));
    }
}
