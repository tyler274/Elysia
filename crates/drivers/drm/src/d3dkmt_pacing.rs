//! Clean-room `D3DKMT`-class explicit sync, VRR, and HDR10 direct-scanout
//! pacing timestamps (`DAB-1716`).

/// Minimum supported VRR refresh interval in nanoseconds (~1000 Hz ceiling).
pub const MIN_VRR_PERIOD_NS: u64 = 1_000_000;
/// Maximum supported VRR refresh interval in nanoseconds (~24 Hz floor).
pub const MAX_VRR_PERIOD_NS: u64 = 41_666_667;
/// Maximum HDR10 peak luminance in nits (`ST.2084` / PQ mastering ceiling).
pub const MAX_HDR10_NITS: u32 = 10_000;

/// Validated `D3DKMT`-class direct-scanout present pacing record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectScanoutPresent {
    /// Monotonic present sequence ID.
    pub present_id: u64,
    /// Explicit sync timeline acquire value.
    pub acquire_point: u64,
    /// Monotonic target flip timestamp (nanoseconds).
    pub target_flip_ns: u64,
    /// Active VRR frame period (nanoseconds).
    pub vrr_period_ns: u64,
    /// HDR10 mastering peak luminance in nits (`0` = SDR).
    pub hdr10_peak_nits: u32,
}

/// Errors returned by direct-scanout pacing validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacingError {
    /// Present ID or target timestamp did not advance monotonically.
    NonMonotonic,
    /// VRR frame period is outside `[MIN_VRR_PERIOD_NS, MAX_VRR_PERIOD_NS]`.
    InvalidVrrPeriod,
    /// HDR10 peak luminance exceeds `MAX_HDR10_NITS`.
    InvalidHdrLuminance,
}

/// Validates a direct-scanout present record against the prior committed present.
pub const fn validate_direct_scanout_present(
    prev_present_id: u64,
    prev_flip_ns: u64,
    next: &DirectScanoutPresent,
) -> Result<(), PacingError> {
    if next.present_id <= prev_present_id || next.target_flip_ns < prev_flip_ns {
        return Err(PacingError::NonMonotonic);
    }
    if next.vrr_period_ns < MIN_VRR_PERIOD_NS || next.vrr_period_ns > MAX_VRR_PERIOD_NS {
        return Err(PacingError::InvalidVrrPeriod);
    }
    if next.hdr10_peak_nits > MAX_HDR10_NITS {
        return Err(PacingError::InvalidHdrLuminance);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_scanout_pacing_enforces_monotonic_vrr_and_hdr10() {
        let p = DirectScanoutPresent {
            present_id: 2,
            acquire_point: 5,
            target_flip_ns: 16_666_667,
            vrr_period_ns: 8_333_333,
            hdr10_peak_nits: 1_000,
        };
        assert!(validate_direct_scanout_present(1, 0, &p).is_ok());
        assert_eq!(
            validate_direct_scanout_present(2, 0, &p),
            Err(PacingError::NonMonotonic)
        );
        let bad_vrr = DirectScanoutPresent {
            vrr_period_ns: 100,
            ..p
        };
        assert_eq!(
            validate_direct_scanout_present(1, 0, &bad_vrr),
            Err(PacingError::InvalidVrrPeriod)
        );
        let bad_hdr = DirectScanoutPresent {
            hdr10_peak_nits: 20_000,
            ..p
        };
        assert_eq!(
            validate_direct_scanout_present(1, 0, &bad_hdr),
            Err(PacingError::InvalidHdrLuminance)
        );
    }
}
