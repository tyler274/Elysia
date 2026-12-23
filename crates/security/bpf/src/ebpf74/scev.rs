//! Overflow-safe affine scalar-evolution (SCEV) loop-bound verifier.

use crate::ebpf74::VerifyError;

/// Affine loop induction specification `x_k = init + k * stride` stopping
/// when `x_k >= limit` (for `stride > 0`) or `x_k <= limit` (for `stride < 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScevLoop {
    /// Initial induction variable value.
    pub init: i64,
    /// Signed per-iteration stride (must be non-zero).
    pub stride: i64,
    /// Loop termination bound.
    pub limit: i64,
    /// Verifier-enforced maximum trip count.
    pub max_iters: u64,
}

/// Compute the exact finite trip count of an affine SCEV loop, failing closed
/// on zero stride, non-terminating direction, `i64` overflow on the exit step,
/// or trip counts exceeding `max_iters`.
pub const fn verify_scev_bound(spec: ScevLoop) -> Result<u64, VerifyError> {
    if spec.stride == 0 {
        return Err(VerifyError::ZeroStride);
    }
    let trip: u64 = if spec.stride > 0 {
        if spec.init >= spec.limit {
            0
        } else {
            let span = (spec.limit as i128 - spec.init as i128) as u128;
            let step = spec.stride as u128;
            let q = span.div_ceil(step);
            if q > u64::MAX as u128 {
                return Err(VerifyError::UnboundedLoop);
            }
            q as u64
        }
    } else if spec.init <= spec.limit {
        0
    } else {
        let span = (spec.init as i128 - spec.limit as i128) as u128;
        let step = (-(spec.stride as i128)) as u128;
        let q = span.div_ceil(step);
        if q > u64::MAX as u128 {
            return Err(VerifyError::UnboundedLoop);
        }
        q as u64
    };

    if trip > spec.max_iters {
        return Err(VerifyError::UnboundedLoop);
    }
    if trip > 0 {
        let delta = (trip as i128) * (spec.stride as i128);
        let end_val = (spec.init as i128) + delta;
        if end_val < i64::MIN as i128 || end_val > i64::MAX as i128 {
            return Err(VerifyError::ScevOverflow);
        }
    }
    Ok(trip)
}
