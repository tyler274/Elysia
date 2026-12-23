// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe, zero-dependency EME/CDM negotiation and least-privilege CDM
//! sandbox evaluator reusing [`crate::hdcp`] types without duplicating HDCP
//! state-machine or version logic.
//!
//! Performs zero DRM circumvention, never bundles proprietary CDM binaries,
//! and strictly distinguishes software CDM (`Widevine` L3) from hardware TEE
//! (`Widevine` L1).

pub use crate::hdcp::{ContentProtection, HdcpContentType, HdcpVersion};

/// EME key system requested by a browser playback session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeySystem {
    /// Open W3C ClearKey key system (no hardware TEE required).
    ClearKey,
    /// Proprietary Widevine CDM (supplied externally when `allowUnfree = true`).
    Widevine,
}

/// Honest CDM robustness tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecurityLevel {
    /// Software-only CDM (Widevine L3). Never claims hardware TEE protection.
    SwCdmL3,
    /// Hardware-backed Trusted Execution Environment (Widevine L1).
    HwTeeL1,
}

/// Video codec requested for hardware-accelerated decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoCodec {
    /// H.264 / AVC.
    H264,
    /// H.265 / HEVC.
    H265,
    /// VP9.
    Vp9,
    /// AV1.
    Av1,
}

/// Target streaming service profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentService {
    /// YouTube (supports HW decode across AV1/VP9/H.264/H.265, `Type 0` max).
    YouTube,
    /// Disney+ (requires Widevine; 4K/HDR strictly requires L1 + HDCP `Type 1`).
    DisneyPlus,
}

/// Requested output resolution class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolutionTier {
    /// Up to 720p SDR.
    Hd720p,
    /// Up to 1080p SDR.
    FullHd1080p,
    /// 4K UHD / HDR.
    Uhd4kHdr,
}

/// Inputs to [`negotiate_playback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaybackRequest {
    /// Streaming service profile.
    pub service: ContentService,
    /// Requested key system.
    pub key_system: KeySystem,
    /// Available CDM security level on this host.
    pub cdm_level: SecurityLevel,
    /// Requested video codec.
    pub codec: VideoCodec,
    /// Requested resolution tier.
    pub resolution: ResolutionTier,
    /// Current DRM/KMS `Content Protection` state from [`crate::hdcp`].
    pub hdcp_protection: ContentProtection,
    /// Negotiated HDCP link version when `hdcp_protection == ContentProtection::Enabled`.
    pub hdcp_version: Option<HdcpVersion>,
    /// Whether `allowUnfree` permitted external Widevine installation.
    pub widevine_installed: bool,
}

/// Granted playback parameters after fail-closed policy evaluation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaybackGrant {
    /// Effective resolution tier (may cap down to 720p under L3 software CDM).
    pub granted_resolution: ResolutionTier,
    /// Required HDCP content type for the granted stream.
    pub content_type: HdcpContentType,
    /// Effective security tier honestly reported (never upgraded from L3 to L1).
    pub effective_level: SecurityLevel,
    /// Whether hardware decode is eligible for this codec.
    pub hw_decode: bool,
}

/// Policy rejection reasons returned by [`negotiate_playback`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyError {
    /// Widevine was requested but is not installed (e.g., `allowUnfree = false`).
    WidevineUnavailable,
    /// Disney+ does not accept ClearKey for protected playback.
    UnsupportedKeySystem,
    /// `Type 1` content strictly requires HDCP 2.2 or 2.3 in `Enabled` state.
    HdcpType1Required,
    /// 4K/HDR protected content strictly requires hardware TEE (`HwTeeL1`).
    HardwareTeeRequired,
}

/// Returns `true` when the [`crate::hdcp`] connector state satisfies `content_type`.
#[must_use]
pub const fn hdcp_satisfies(
    protection: ContentProtection,
    version: Option<HdcpVersion>,
    content_type: HdcpContentType,
) -> bool {
    match (protection, version) {
        (ContentProtection::Enabled, Some(v)) => v.satisfies(content_type),
        _ => false,
    }
}

/// Evaluates an EME/CDM playback request without spoofing TEE or bypassing HDCP.
pub const fn negotiate_playback(req: PlaybackRequest) -> Result<PlaybackGrant, PolicyError> {
    if matches!(req.key_system, KeySystem::Widevine) && !req.widevine_installed {
        return Err(PolicyError::WidevineUnavailable);
    }

    match req.service {
        ContentService::YouTube => Ok(PlaybackGrant {
            granted_resolution: req.resolution,
            content_type: HdcpContentType::Type0,
            effective_level: req.cdm_level,
            hw_decode: matches!(
                req.codec,
                VideoCodec::Av1 | VideoCodec::Vp9 | VideoCodec::H264 | VideoCodec::H265
            ),
        }),
        ContentService::DisneyPlus => {
            if !matches!(req.key_system, KeySystem::Widevine) {
                return Err(PolicyError::UnsupportedKeySystem);
            }
            if matches!(req.resolution, ResolutionTier::Uhd4kHdr) {
                if !matches!(req.cdm_level, SecurityLevel::HwTeeL1) {
                    return Err(PolicyError::HardwareTeeRequired);
                }
                if !hdcp_satisfies(
                    req.hdcp_protection,
                    req.hdcp_version,
                    HdcpContentType::Type1,
                ) {
                    return Err(PolicyError::HdcpType1Required);
                }
                return Ok(PlaybackGrant {
                    granted_resolution: ResolutionTier::Uhd4kHdr,
                    content_type: HdcpContentType::Type1,
                    effective_level: SecurityLevel::HwTeeL1,
                    hw_decode: true,
                });
            }
            let granted = match req.cdm_level {
                SecurityLevel::SwCdmL3 => ResolutionTier::Hd720p,
                SecurityLevel::HwTeeL1 => req.resolution,
            };
            Ok(PlaybackGrant {
                granted_resolution: granted,
                content_type: HdcpContentType::Type0,
                effective_level: req.cdm_level,
                hw_decode: matches!(
                    req.codec,
                    VideoCodec::H264 | VideoCodec::H265 | VideoCodec::Vp9 | VideoCodec::Av1
                ),
            })
        }
    }
}

/// Least-privilege sandbox descriptor for a browser CDM helper process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CdmSandboxPolicy {
    /// Whether the CDM binary directory is mounted strictly read-only.
    pub cdm_dir_read_only: bool,
    /// Whether `/dev/dri` render node access is permitted.
    pub allow_dri_render: bool,
    /// Whether PipeWire audio socket access is permitted.
    pub allow_pipewire: bool,
    /// Whether Wayland compositor socket access is permitted.
    pub allow_wayland: bool,
    /// Whether `~/.ssh` is exposed inside the sandbox (must be `false`).
    pub exposes_ssh: bool,
    /// Whether `/etc/shadow` is exposed inside the sandbox (must be `false`).
    pub exposes_etc_shadow: bool,
    /// Whether `/var/lib/sbctl` is exposed inside the sandbox (must be `false`).
    pub exposes_sbctl_keys: bool,
    /// Whether the full host root is bind-mounted writable (must be `false`).
    pub exposes_host_root_rw: bool,
}

/// Reason a [`CdmSandboxPolicy`] failed least-privilege validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SandboxViolation {
    /// CDM binary directory must be mounted read-only.
    WritableCdmDir,
    /// Sensitive host credentials or signing keys were exposed.
    SensitivePathExposed,
    /// Writable host root mount violates containment.
    WritableHostRoot,
}

/// Validates that a CDM sandbox configuration obeys least privilege.
pub const fn evaluate_cdm_sandbox(policy: CdmSandboxPolicy) -> Result<(), SandboxViolation> {
    if !policy.cdm_dir_read_only {
        return Err(SandboxViolation::WritableCdmDir);
    }
    if policy.exposes_host_root_rw {
        return Err(SandboxViolation::WritableHostRoot);
    }
    if policy.exposes_ssh || policy.exposes_etc_shadow || policy.exposes_sbctl_keys {
        return Err(SandboxViolation::SensitivePathExposed);
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn youtube_allows_clearkey_hw_decode_without_widevine() {
        for codec in [
            VideoCodec::H264,
            VideoCodec::H265,
            VideoCodec::Vp9,
            VideoCodec::Av1,
        ] {
            let g = negotiate_playback(PlaybackRequest {
                service: ContentService::YouTube,
                key_system: KeySystem::ClearKey,
                cdm_level: SecurityLevel::SwCdmL3,
                codec,
                resolution: ResolutionTier::Uhd4kHdr,
                hdcp_protection: ContentProtection::Undesired,
                hdcp_version: None,
                widevine_installed: false,
            })
            .unwrap();
            assert!(g.hw_decode);
            assert_eq!(g.content_type, HdcpContentType::Type0);
        }
    }

    #[test]
    fn disney_plus_reuses_hdcp_and_enforces_widevine_l1_type1() {
        let base = PlaybackRequest {
            service: ContentService::DisneyPlus,
            key_system: KeySystem::Widevine,
            cdm_level: SecurityLevel::HwTeeL1,
            codec: VideoCodec::H265,
            resolution: ResolutionTier::Uhd4kHdr,
            hdcp_protection: ContentProtection::Enabled,
            hdcp_version: Some(HdcpVersion::Hdcp22),
            widevine_installed: true,
        };
        let ok = negotiate_playback(base).unwrap();
        assert_eq!(ok.granted_resolution, ResolutionTier::Uhd4kHdr);
        assert_eq!(ok.content_type, HdcpContentType::Type1);
        assert_eq!(ok.effective_level, SecurityLevel::HwTeeL1);

        // HDCP 1.4 must never satisfy Type 1.
        assert_eq!(
            negotiate_playback(PlaybackRequest {
                hdcp_version: Some(HdcpVersion::Hdcp14),
                ..base
            }),
            Err(PolicyError::HdcpType1Required)
        );
        assert_eq!(
            negotiate_playback(PlaybackRequest {
                widevine_installed: false,
                ..base
            }),
            Err(PolicyError::WidevineUnavailable)
        );
        assert_eq!(
            negotiate_playback(PlaybackRequest {
                key_system: KeySystem::ClearKey,
                ..base
            }),
            Err(PolicyError::UnsupportedKeySystem)
        );
        // Software L3 caps to 720p on non-4K Disney+.
        let l3 = negotiate_playback(PlaybackRequest {
            cdm_level: SecurityLevel::SwCdmL3,
            resolution: ResolutionTier::FullHd1080p,
            hdcp_protection: ContentProtection::Undesired,
            hdcp_version: None,
            ..base
        })
        .unwrap();
        assert_eq!(l3.granted_resolution, ResolutionTier::Hd720p);
        assert_eq!(l3.effective_level, SecurityLevel::SwCdmL3);
    }

    #[test]
    fn cdm_sandbox_enforces_least_privilege() {
        let base = CdmSandboxPolicy {
            cdm_dir_read_only: true,
            allow_dri_render: true,
            allow_pipewire: true,
            allow_wayland: true,
            exposes_ssh: false,
            exposes_etc_shadow: false,
            exposes_sbctl_keys: false,
            exposes_host_root_rw: false,
        };
        assert_eq!(evaluate_cdm_sandbox(base), Ok(()));
        assert_eq!(
            evaluate_cdm_sandbox(CdmSandboxPolicy {
                cdm_dir_read_only: false,
                ..base
            }),
            Err(SandboxViolation::WritableCdmDir)
        );
        assert_eq!(
            evaluate_cdm_sandbox(CdmSandboxPolicy {
                exposes_host_root_rw: true,
                ..base
            }),
            Err(SandboxViolation::WritableHostRoot)
        );
        assert_eq!(
            evaluate_cdm_sandbox(CdmSandboxPolicy {
                exposes_sbctl_keys: true,
                ..base
            }),
            Err(SandboxViolation::SensitivePathExposed)
        );
    }
}
