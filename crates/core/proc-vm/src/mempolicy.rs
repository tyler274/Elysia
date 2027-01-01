//! Pure-safe Linux `get_mempolicy(2)` ABI constants, argument validation,
//! and single-node NUMA nodemask encoding.

use elysia_core::error::{KernelError, Result};

/// Default memory allocation policy (`MPOL_DEFAULT = 0`).
pub const MPOL_DEFAULT: i32 = 0;

/// Return next interleave node or node ID holding `addr` (`MPOL_F_NODE`).
pub const MPOL_F_NODE: u64 = 1 << 0;
/// Look up the policy/node for the VMA covering `addr` (`MPOL_F_ADDR`).
pub const MPOL_F_ADDR: u64 = 1 << 1;
/// Return the bitmask of allowed NUMA nodes (`MPOL_F_MEMS_ALLOWED`).
pub const MPOL_F_MEMS_ALLOWED: u64 = 1 << 2;
/// Bitmask of all recognized `get_mempolicy(2)` flags.
pub const MPOL_F_VALID_MASK: u64 = MPOL_F_NODE | MPOL_F_ADDR | MPOL_F_MEMS_ALLOWED;

/// Maximum nodemask byte length copied back to userspace (1024 node bits).
pub const MAX_NODEMASK_BYTES: usize = 128;

/// Validated execution plan for `get_mempolicy(2)` on a single-node system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetMempolicyPlan {
    /// Policy mode (or node ID `0` for `MPOL_F_NODE | MPOL_F_ADDR`) to write to `*mode`.
    pub write_mode: Option<i32>,
    /// User virtual address that must belong to a mapped VMA (`MPOL_F_ADDR`).
    pub check_addr: Option<usize>,
    /// Number of nodemask bytes to write (`0` when `nodemask` is not populated).
    pub nodemask_bytes: usize,
}

/// Computes the LP64 `unsigned long`-aligned byte length to copy for `maxnode`.
///
/// Returns `None` when `maxnode == 0`. Clamps the result to [`MAX_NODEMASK_BYTES`]
/// so large `maxnode` values (such as `libnuma`'s `1025`) cannot overflow or
/// trigger oversized writes.
#[must_use]
pub const fn nodemask_byte_len(maxnode: usize) -> Option<usize> {
    if maxnode == 0 {
        return None;
    }
    let longs = (maxnode - 1).div_ceil(64);
    let raw = longs.saturating_mul(8);
    if raw > MAX_NODEMASK_BYTES {
        Some(MAX_NODEMASK_BYTES)
    } else {
        Some(raw)
    }
}

/// Validates `get_mempolicy(mode, nodemask, maxnode, addr, flags)` per Linux ABI.
pub const fn plan_get_mempolicy(
    mode_is_null: bool,
    nodemask_is_null: bool,
    maxnode: usize,
    addr: usize,
    flags: u64,
) -> Result<GetMempolicyPlan> {
    if (flags & !MPOL_F_VALID_MASK) != 0 {
        return Err(KernelError::InvalidValue);
    }

    let write_mode = if mode_is_null {
        None
    } else {
        Some(MPOL_DEFAULT)
    };

    if (flags & MPOL_F_MEMS_ALLOWED) != 0 {
        if (flags & (MPOL_F_NODE | MPOL_F_ADDR)) != 0 || addr != 0 {
            return Err(KernelError::InvalidValue);
        }
        let nodemask_bytes = if nodemask_is_null {
            0
        } else {
            match nodemask_byte_len(maxnode) {
                Some(n) => n,
                None => return Err(KernelError::InvalidValue),
            }
        };
        return Ok(GetMempolicyPlan {
            write_mode,
            check_addr: None,
            nodemask_bytes,
        });
    }

    if (flags & MPOL_F_ADDR) != 0 {
        if addr == 0 {
            return Err(KernelError::Fault);
        }
        let nodemask_bytes = if nodemask_is_null || (flags & MPOL_F_NODE) != 0 {
            0
        } else {
            match nodemask_byte_len(maxnode) {
                Some(n) => n,
                None => return Err(KernelError::InvalidValue),
            }
        };
        return Ok(GetMempolicyPlan {
            write_mode,
            check_addr: Some(addr),
            nodemask_bytes,
        });
    }

    if addr != 0 {
        return Err(KernelError::InvalidValue);
    }

    // Without MPOL_F_ADDR, MPOL_F_NODE is only valid under MPOL_INTERLEAVE.
    if (flags & MPOL_F_NODE) != 0 {
        return Err(KernelError::InvalidValue);
    }

    let nodemask_bytes = if nodemask_is_null {
        0
    } else {
        match nodemask_byte_len(maxnode) {
            Some(n) => n,
            None => return Err(KernelError::InvalidValue),
        }
    };

    Ok(GetMempolicyPlan {
        write_mode,
        check_addr: None,
        nodemask_bytes,
    })
}

/// Encodes the single-node (`node 0`) bitmask into a fixed buffer.
#[must_use]
pub const fn encode_node0_mask(bytes: usize) -> [u8; MAX_NODEMASK_BYTES] {
    let mut out = [0u8; MAX_NODEMASK_BYTES];
    if bytes > 0 {
        out[0] = 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodemask_byte_len_bounds_and_clamping() {
        assert_eq!(nodemask_byte_len(0), None);
        assert_eq!(nodemask_byte_len(1), Some(0));
        assert_eq!(nodemask_byte_len(2), Some(8));
        assert_eq!(nodemask_byte_len(64), Some(8));
        assert_eq!(nodemask_byte_len(65), Some(8));
        assert_eq!(nodemask_byte_len(66), Some(16));
        assert_eq!(nodemask_byte_len(1024), Some(MAX_NODEMASK_BYTES));
        assert_eq!(nodemask_byte_len(1025), Some(MAX_NODEMASK_BYTES));
        assert_eq!(nodemask_byte_len(1026), Some(MAX_NODEMASK_BYTES));
        assert_eq!(nodemask_byte_len(usize::MAX), Some(MAX_NODEMASK_BYTES));
    }

    #[test]
    fn plan_get_mempolicy_valid_and_invalid_combinations() {
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0, 0),
            Ok(GetMempolicyPlan {
                write_mode: Some(MPOL_DEFAULT),
                check_addr: None,
                nodemask_bytes: 8,
            })
        );
        assert_eq!(
            plan_get_mempolicy(true, true, 0, 0, 0),
            Ok(GetMempolicyPlan {
                write_mode: None,
                check_addr: None,
                nodemask_bytes: 0,
            })
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 65, 0, MPOL_F_MEMS_ALLOWED),
            Ok(GetMempolicyPlan {
                write_mode: Some(MPOL_DEFAULT),
                check_addr: None,
                nodemask_bytes: 8,
            })
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 66, 0, MPOL_F_MEMS_ALLOWED),
            Ok(GetMempolicyPlan {
                write_mode: Some(MPOL_DEFAULT),
                check_addr: None,
                nodemask_bytes: 16,
            })
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0x1000, MPOL_F_ADDR),
            Ok(GetMempolicyPlan {
                write_mode: Some(MPOL_DEFAULT),
                check_addr: Some(0x1000),
                nodemask_bytes: 8,
            })
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 0, 0x1000, MPOL_F_ADDR | MPOL_F_NODE),
            Ok(GetMempolicyPlan {
                write_mode: Some(0),
                check_addr: Some(0x1000),
                nodemask_bytes: 0,
            })
        );

        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0, 1 << 3),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0, MPOL_F_MEMS_ALLOWED | MPOL_F_NODE),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0, MPOL_F_MEMS_ALLOWED | MPOL_F_ADDR),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0x1000, MPOL_F_MEMS_ALLOWED),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0, MPOL_F_ADDR),
            Err(KernelError::Fault)
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0x1000, 0),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 64, 0, MPOL_F_NODE),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            plan_get_mempolicy(false, false, 0, 0, 0),
            Err(KernelError::InvalidValue)
        );

        let mask = encode_node0_mask(8);
        assert_eq!(mask[0], 1);
        assert!(mask[1..].iter().all(|&b| b == 0));
        let empty = encode_node0_mask(0);
        assert!(empty.iter().all(|&b| b == 0));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_nodemask_byte_len_bounds() {
        let maxnode: usize = kani::any();
        match nodemask_byte_len(maxnode) {
            None => assert_eq!(maxnode, 0),
            Some(n) => {
                assert!(maxnode > 0);
                if maxnode == 1 {
                    assert_eq!(n, 0);
                } else {
                    assert!(n >= 8 && n <= MAX_NODEMASK_BYTES);
                    assert_eq!(n % 8, 0);
                    let expected_bytes = (maxnode - 1).div_ceil(64).saturating_mul(8);
                    let clamped = if expected_bytes > MAX_NODEMASK_BYTES {
                        MAX_NODEMASK_BYTES
                    } else {
                        expected_bytes
                    };
                    assert_eq!(n, clamped);
                }
            }
        }
    }

    #[kani::proof]
    fn kani_plan_get_mempolicy_invariants() {
        let mode_is_null: bool = kani::any();
        let nodemask_is_null: bool = kani::any();
        let maxnode: usize = kani::any();
        let addr: usize = kani::any();
        let flags: u64 = kani::any();

        match plan_get_mempolicy(mode_is_null, nodemask_is_null, maxnode, addr, flags) {
            Ok(plan) => {
                assert_eq!(flags & !MPOL_F_VALID_MASK, 0);
                assert_eq!(plan.write_mode.is_none(), mode_is_null);
                assert!(plan.nodemask_bytes <= MAX_NODEMASK_BYTES);
                assert_eq!(plan.nodemask_bytes % 8, 0);
                if (flags & MPOL_F_MEMS_ALLOWED) != 0 {
                    assert_eq!(flags & (MPOL_F_NODE | MPOL_F_ADDR), 0);
                    assert_eq!(addr, 0);
                    assert!(plan.check_addr.is_none());
                } else if (flags & MPOL_F_ADDR) != 0 {
                    assert_ne!(addr, 0);
                    assert_eq!(plan.check_addr, Some(addr));
                    if (flags & MPOL_F_NODE) != 0 {
                        assert_eq!(plan.nodemask_bytes, 0);
                    }
                } else {
                    assert_eq!(addr, 0);
                    assert_eq!(flags & MPOL_F_NODE, 0);
                    assert!(plan.check_addr.is_none());
                }
            }
            Err(KernelError::Fault) => {
                assert_eq!(flags & !MPOL_F_VALID_MASK, 0);
                assert_eq!(flags & MPOL_F_MEMS_ALLOWED, 0);
                assert_ne!(flags & MPOL_F_ADDR, 0);
                assert_eq!(addr, 0);
            }
            Err(KernelError::InvalidValue) => {}
            Err(_) => unreachable!(),
        }
    }
}
