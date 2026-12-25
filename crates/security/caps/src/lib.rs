//! Pure-safe POSIX capability syscall ABI constants, version decoding,
//! and 64-bit capability word split/join helpers (`capget(2)` / `capset(2)`).

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Linux capability ABI version 1 (32-bit single-word data payload).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LINUX_CAPABILITY_VERSION_1: u32 = 0x1998_0330;
/// Linux capability ABI version 3 (64-bit two-word data payload).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

/// Decoded capability ABI version.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapVersion {
    /// Version 1 (`[u32; 1]` per set).
    V1,
    /// Version 3 (`[u32; 2]` per set, low word first).
    V3,
}

/// Decodes a raw `cap_user_header_t.version` word.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        match ret {
            Some(CapVersion::V1) => version == LINUX_CAPABILITY_VERSION_1,
            Some(CapVersion::V3) => version == LINUX_CAPABILITY_VERSION_3,
            None => version != LINUX_CAPABILITY_VERSION_1 && version != LINUX_CAPABILITY_VERSION_3,
        }
))]
#[must_use]
pub const fn decode_cap_version(version: u32) -> Option<CapVersion> {
    if version == LINUX_CAPABILITY_VERSION_1 {
        Some(CapVersion::V1)
    } else if version == LINUX_CAPABILITY_VERSION_3 {
        Some(CapVersion::V3)
    } else {
        None
    }
}

/// Splits a 64-bit capability mask into `(low_u32, high_u32)`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret.0 == bits as u32,
        ret.1 == (bits >> 32) as u32,
))]
#[must_use]
pub const fn split_caps_u64(bits: u64) -> (u32, u32) {
    (bits as u32, (bits >> 32) as u32)
}

/// Joins `(low_u32, high_u32)` back into a 64-bit capability mask.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret =>
    ensures
        ret == (((high as u64) << 32) | (low as u64)),
))]
#[must_use]
pub const fn join_caps_u64(low: u32, high: u32) -> u64 {
    ((high as u64) << 32) | (low as u64)
}

/// Returns `true` if `pid == 0` (meaning the calling thread/process itself).
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == (pid == 0)))]
#[must_use]
pub const fn is_self_cap_target(pid: i32) -> bool {
    pid == 0
}

/// Highest valid Linux POSIX capability index (`CAP_CHECKPOINT_RESTORE = 40`).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CAP_LAST_CAP: u32 = 40;

/// Valid bitmask covering capability indices `0..=CAP_LAST_CAP` (41 bits).
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub const CAP_VALID_MASK: u64 = (1u64 << (CAP_LAST_CAP + 1)) - 1;

/// Returns `true` when `cap` lies within `0..=CAP_LAST_CAP`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == (cap <= CAP_LAST_CAP)))]
#[must_use]
pub const fn is_valid_cap_num(cap: u32) -> bool {
    cap <= CAP_LAST_CAP
}

/// Strips any undefined bits above [`CAP_LAST_CAP`] from a raw capability mask.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[cfg_attr(verus_keep_ghost, verus_spec(ret => ensures ret == (bits & CAP_VALID_MASK)))]
#[must_use]
pub const fn sanitize_cap_mask(bits: u64) -> u64 {
    bits & CAP_VALID_MASK
}

/// Complete per-task POSIX capability state plus irreversible `NO_NEW_PRIVS` bit.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct CapSet {
    /// Active effective capabilities (`effective <= permitted`).
    pub effective: u64,
    /// Upper bound of capabilities this task may activate.
    pub permitted: u64,
    /// Inheritable capabilities preserved across `execve`.
    pub inheritable: u64,
    /// Ambient capabilities (`ambient <= permitted & inheritable`).
    pub ambient: u64,
    /// Capability bounding set limiting future gains.
    pub bounding: u64,
    /// Irreversible `PR_SET_NO_NEW_PRIVS` flag.
    pub no_new_privs: bool,
}

impl CapSet {
    /// Returns `true` when all capability masks lie within [`CAP_VALID_MASK`],
    /// `effective <= permitted`, and `ambient <= permitted & inheritable`.
    #[cfg_attr(verus_keep_ghost, verus_verify)]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        (self.effective & !CAP_VALID_MASK) == 0
            && (self.permitted & !CAP_VALID_MASK) == 0
            && (self.inheritable & !CAP_VALID_MASK) == 0
            && (self.ambient & !CAP_VALID_MASK) == 0
            && (self.bounding & !CAP_VALID_MASK) == 0
            && (self.effective & !self.permitted) == 0
            && (self.ambient & !(self.permitted & self.inheritable)) == 0
    }
}

/// Validates a non-escalating capability transition from `prev` to `next`.
///
/// Enforces:
/// - `next.is_valid()`
/// - `next.permitted <= prev.permitted` (no privilege escalation)
/// - `next.bounding <= prev.bounding` (bounding set never widens)
/// - `prev.no_new_privs => next.no_new_privs` (`NO_NEW_PRIVS` is irreversible)
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[must_use]
pub const fn can_capset_transition(prev: &CapSet, next: &CapSet) -> bool {
    if !next.is_valid() {
        return false;
    }
    if (next.permitted & !prev.permitted) != 0 {
        return false;
    }
    if (next.bounding & !prev.bounding) != 0 {
        return false;
    }
    if prev.no_new_privs && !next.no_new_privs {
        return false;
    }
    true
}

/// Attempts to raise `cap` in `caps.ambient`, failing closed when `cap` exceeds
/// [`CAP_LAST_CAP`], `caps` is invalid, or `cap` is absent from
/// `permitted & inheritable`.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[must_use]
pub const fn raise_ambient(caps: &CapSet, cap: u32) -> Option<CapSet> {
    if !is_valid_cap_num(cap) || !caps.is_valid() {
        return None;
    }
    let bit = 1u64 << cap;
    if ((caps.permitted & caps.inheritable) & bit) == 0 {
        return None;
    }
    Some(CapSet {
        ambient: caps.ambient | bit,
        ..*caps
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_supported_versions_only() {
        assert_eq!(
            decode_cap_version(LINUX_CAPABILITY_VERSION_1),
            Some(CapVersion::V1)
        );
        assert_eq!(
            decode_cap_version(LINUX_CAPABILITY_VERSION_3),
            Some(CapVersion::V3)
        );
        assert_eq!(decode_cap_version(0), None);
        assert_eq!(decode_cap_version(0x2007_1026), None);
    }

    #[test]
    fn split_and_join_round_trip() {
        for val in [
            0u64,
            1,
            u32::MAX as u64,
            1u64 << 32,
            0x0123_4567_89ab_cdef,
            u64::MAX,
        ] {
            let (lo, hi) = split_caps_u64(val);
            assert_eq!(join_caps_u64(lo, hi), val);
        }
    }

    #[test]
    fn low_word_preserves_v1_bits() {
        let (lo, hi) = split_caps_u64(0x0000_0005_0000_00ff);
        assert_eq!(lo, 0x0000_00ff);
        assert_eq!(hi, 0x0000_0005);
    }

    #[test]
    fn self_target_matches_zero_pid() {
        assert!(is_self_cap_target(0));
        assert!(!is_self_cap_target(1));
        assert!(!is_self_cap_target(-1));
    }

    #[test]
    fn capset_bounds_ambient_and_nnp_non_escalation() {
        assert!(is_valid_cap_num(CAP_LAST_CAP));
        assert!(!is_valid_cap_num(CAP_LAST_CAP + 1));
        assert_eq!(sanitize_cap_mask(u64::MAX), CAP_VALID_MASK);

        let base = CapSet {
            effective: 0b101,
            permitted: 0b111,
            inheritable: 0b110,
            ambient: 0b010,
            bounding: CAP_VALID_MASK,
            no_new_privs: true,
        };
        assert!(base.is_valid());

        // Raising ambient bit 2 (in permitted & inheritable) succeeds.
        let raised = raise_ambient(&base, 2).expect("ambient raise allowed");
        assert_eq!(raised.ambient, 0b110);
        assert!(raised.is_valid());
        assert!(can_capset_transition(&base, &raised));

        // Raising ambient bit 0 (missing from inheritable) or out-of-range cap fails closed.
        assert_eq!(raise_ambient(&base, 0), None);
        assert_eq!(raise_ambient(&base, CAP_LAST_CAP + 1), None);

        // Clearing NO_NEW_PRIVS, widening permitted, or ambient > permitted & inheritable fail.
        let drop_nnp = CapSet {
            no_new_privs: false,
            ..base
        };
        assert!(!can_capset_transition(&base, &drop_nnp));
        let escalate = CapSet {
            permitted: 0b1111,
            ..base
        };
        assert!(!can_capset_transition(&base, &escalate));
        let bad_ambient = CapSet {
            ambient: 0b001,
            ..base
        };
        assert!(!bad_ambient.is_valid());
        let high_bit = CapSet {
            permitted: 1u64 << (CAP_LAST_CAP + 1),
            ..CapSet::default()
        };
        assert!(!high_bit.is_valid());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_caps_split_join_bijection() {
        let bits: u64 = kani::any();
        let (lo, hi) = split_caps_u64(bits);
        assert_eq!(join_caps_u64(lo, hi), bits);
        let ver: u32 = kani::any();
        match decode_cap_version(ver) {
            Some(CapVersion::V1) => assert_eq!(ver, LINUX_CAPABILITY_VERSION_1),
            Some(CapVersion::V3) => assert_eq!(ver, LINUX_CAPABILITY_VERSION_3),
            None => {
                assert_ne!(ver, LINUX_CAPABILITY_VERSION_1);
                assert_ne!(ver, LINUX_CAPABILITY_VERSION_3);
            }
        }
    }

    #[kani::proof]
    fn kani_capset_non_escalation_and_ambient_invariant() {
        let prev = CapSet {
            effective: kani::any(),
            permitted: kani::any(),
            inheritable: kani::any(),
            ambient: kani::any(),
            bounding: kani::any(),
            no_new_privs: kani::any(),
        };
        let next = CapSet {
            effective: kani::any(),
            permitted: kani::any(),
            inheritable: kani::any(),
            ambient: kani::any(),
            bounding: kani::any(),
            no_new_privs: kani::any(),
        };
        if can_capset_transition(&prev, &next) {
            assert!(next.is_valid());
            assert_eq!(next.effective & !next.permitted, 0);
            assert_eq!(next.ambient & !(next.permitted & next.inheritable), 0);
            assert_eq!(next.permitted & !prev.permitted, 0);
            assert_eq!(next.bounding & !prev.bounding, 0);
            if prev.no_new_privs {
                assert!(next.no_new_privs);
            }
        }
        let cap: u32 = kani::any();
        if let Some(after) = raise_ambient(&prev, cap) {
            assert!(cap <= CAP_LAST_CAP);
            assert!(after.is_valid());
            assert_eq!(after.ambient & !(prev.permitted & prev.inheritable), 0);
        }
    }
}
