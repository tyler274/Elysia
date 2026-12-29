//! Pure-safe Linux `personality(2)` and `PR_GET_KEEPCAPS`/`PR_SET_KEEPCAPS`
//! validation and state transitions.

use crate::PrctlError;

/// Set securebits flags (`prctl(PR_SET_SECUREBITS, bits)`).
pub const PR_SET_SECUREBITS: i32 = 28;
/// Disable special root privilege gain across `execve(2)` (`SECBIT_NOROOT`).
pub const SECBIT_NOROOT: u32 = 1 << 0;
/// Lock bit for `SECBIT_NOROOT` (`SECBIT_NOROOT_LOCKED`).
pub const SECBIT_NOROOT_LOCKED: u32 = 1 << 1;
/// Retain permitted caps across root-to-nonroot UID transitions (`SECBIT_KEEP_CAPS`).
pub const SECBIT_KEEP_CAPS: u32 = 1 << 4;
/// Lock bit for `SECBIT_KEEP_CAPS` (`SECBIT_KEEP_CAPS_LOCKED`).
pub const SECBIT_KEEP_CAPS_LOCKED: u32 = 1 << 5;
/// Mask of all Linux `securebits` lock bits.
pub const SECURE_ALL_LOCKS: u32 = 0xaa;
/// Mask of all valid Linux `securebits` bits (value + lock pairs).
pub const SECUREBITS_MASK: u32 = 0xff;

/// Error returned when updating thread `securebits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecureBitsError {
    /// Caller lacks `CAP_SETPCAP` or tried to modify a locked bit (`EPERM`).
    NotPermitted,
    /// Caller supplied unknown bits (`EINVAL`).
    InvalidValue,
}

/// Validates and applies `prctl(PR_SET_KEEPCAPS, arg1)`, rejecting changes
/// when `SECBIT_KEEP_CAPS_LOCKED` is set.
pub const fn apply_keepcaps(current: u32, arg1: u64) -> Result<u32, SecureBitsError> {
    let Ok(enable) = validate_keepcaps(arg1) else {
        return Err(SecureBitsError::InvalidValue);
    };
    let next = if enable {
        current | SECBIT_KEEP_CAPS
    } else {
        current & !SECBIT_KEEP_CAPS
    };
    if (current & SECBIT_KEEP_CAPS_LOCKED) != 0 && next != current {
        return Err(SecureBitsError::NotPermitted);
    }
    Ok(next)
}

/// Validates and applies `prctl(PR_SET_SECUREBITS, requested)`.
pub const fn apply_securebits(
    current: u32,
    requested: u64,
    has_cap_setpcap: bool,
) -> Result<u32, SecureBitsError> {
    if !has_cap_setpcap {
        return Err(SecureBitsError::NotPermitted);
    }
    if requested > SECUREBITS_MASK as u64 {
        return Err(SecureBitsError::InvalidValue);
    }
    let next = requested as u32;
    let locked = current & SECURE_ALL_LOCKS;
    let immutable = locked | (locked >> 1);
    if ((current ^ next) & immutable) != 0 {
        return Err(SecureBitsError::NotPermitted);
    }
    Ok(next)
}

/// Updates `securebits` on `execve(2)`, clearing `SECBIT_KEEP_CAPS` unless locked.
#[must_use]
pub const fn clear_keepcaps_on_exec(current: u32) -> u32 {
    if (current & SECBIT_KEEP_CAPS_LOCKED) != 0 {
        current
    } else {
        current & !SECBIT_KEEP_CAPS
    }
}

/// Query current thread's `keepcaps` flag (`prctl(PR_GET_KEEPCAPS)`).
pub const PR_GET_KEEPCAPS: i32 = 7;
/// Set current thread's `keepcaps` flag (`prctl(PR_SET_KEEPCAPS, 0|1)`).
pub const PR_SET_KEEPCAPS: i32 = 8;

/// Sentinel passed to `personality(2)` to query without modifying.
pub const PERSONALITY_QUERY: u32 = 0xffff_ffff;
/// Default Linux execution domain (`PER_LINUX`).
pub const PER_LINUX: u32 = 0x0000;
/// 32-bit Linux execution domain (`PER_LINUX32`).
pub const PER_LINUX32: u32 = 0x0008;
/// Mask extracting the execution domain byte (`PER_MASK`).
pub const PER_MASK: u32 = 0x00ff;

/// Report 2.6.x kernel release in `uname(2)`.
pub const UNAME26: u32 = 0x002_0000;
/// Disable address space layout randomization.
pub const ADDR_NO_RANDOMIZE: u32 = 0x004_0000;
/// FDPIC function descriptors.
pub const FDPIC_FUNCPTRS: u32 = 0x008_0000;
/// Map page zero as readable.
pub const MMAP_PAGE_ZERO: u32 = 0x010_0000;
/// Legacy mmap layout.
pub const ADDR_COMPAT_LAYOUT: u32 = 0x020_0000;
/// `PROT_READ` implies `PROT_EXEC`.
pub const READ_IMPLIES_EXEC: u32 = 0x040_0000;
/// Limit user virtual addresses to 32 bits.
pub const ADDR_LIMIT_32BIT: u32 = 0x080_0000;
/// Short inode numbers.
pub const SHORT_INODE: u32 = 0x100_0000;
/// Whole-second timestamps.
pub const WHOLE_SECONDS: u32 = 0x200_0000;
/// Sticky `select(2)` timeouts.
pub const STICKY_TIMEOUTS: u32 = 0x400_0000;
/// Limit user virtual addresses to 3 GiB.
pub const ADDR_LIMIT_3GB: u32 = 0x800_0000;

/// Bitmask of recognized Linux `personality(2)` modifier flags.
pub const SUPPORTED_PERSONALITY_FLAGS: u32 = UNAME26
    | ADDR_NO_RANDOMIZE
    | FDPIC_FUNCPTRS
    | MMAP_PAGE_ZERO
    | ADDR_COMPAT_LAYOUT
    | READ_IMPLIES_EXEC
    | ADDR_LIMIT_32BIT
    | SHORT_INODE
    | WHOLE_SECONDS
    | STICKY_TIMEOUTS
    | ADDR_LIMIT_3GB;

/// Validates `prctl(PR_SET_KEEPCAPS, arg1)`.
pub const fn validate_keepcaps(arg1: u64) -> Result<bool, PrctlError> {
    match arg1 {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(PrctlError::InvalidValue),
    }
}

/// Returns whether permitted capabilities should be retained across a
/// root-to-nonroot UID transition.
#[must_use]
pub const fn keepcaps_retains_permitted(had_root: bool, has_root: bool, keepcaps: bool) -> bool {
    had_root && !has_root && keepcaps
}

/// Returns whether a raw UID/GID syscall parameter equals the `-1` unchanged sentinel.
#[must_use]
pub const fn is_id_unchanged(raw: usize) -> bool {
    (raw as u32) == u32::MAX
}

/// Validates and computes `(new_r, new_e, new_s)` for `setresuid(2)`/`setresgid(2)`.
pub const fn resolve_res_ids(
    cur_r: u32,
    cur_e: u32,
    cur_s: u32,
    req_r: usize,
    req_e: usize,
    req_s: usize,
    capable: bool,
) -> Result<(u32, u32, u32), PrctlError> {
    let ru = is_id_unchanged(req_r);
    let eu = is_id_unchanged(req_e);
    let su = is_id_unchanged(req_s);
    let nr = if ru { cur_r } else { req_r as u32 };
    let ne = if eu { cur_e } else { req_e as u32 };
    let ns = if su { cur_s } else { req_s as u32 };
    if !capable {
        if !ru && nr != cur_r && nr != cur_e && nr != cur_s {
            return Err(PrctlError::InvalidValue);
        }
        if !eu && ne != cur_r && ne != cur_e && ne != cur_s {
            return Err(PrctlError::InvalidValue);
        }
        if !su && ns != cur_r && ns != cur_e && ns != cur_s {
            return Err(PrctlError::InvalidValue);
        }
    }
    Ok((nr, ne, ns))
}

/// Validates and computes `(new_r, new_e, new_s)` for `setreuid(2)`/`setregid(2)`.
pub const fn resolve_re_ids(
    cur_r: u32,
    cur_e: u32,
    cur_s: u32,
    req_r: usize,
    req_e: usize,
    capable: bool,
) -> Result<(u32, u32, u32), PrctlError> {
    let Ok((nr, ne, _)) = resolve_res_ids(
        cur_r,
        cur_e,
        cur_s,
        req_r,
        req_e,
        u32::MAX as usize,
        capable,
    ) else {
        return Err(PrctlError::InvalidValue);
    };
    let ns = if !is_id_unchanged(req_r) || (!is_id_unchanged(req_e) && ne != cur_r) {
        ne
    } else {
        cur_s
    };
    Ok((nr, ne, ns))
}

/// Computes `(new_euid, new_suid, new_egid, new_sgid)` across `execve(2)`
/// honoring POSIX `S_ISUID` (`0o4000`) and executable `S_ISGID` (`0o2010`)
/// when `allow_suid` is true (no `NO_NEW_PRIVS`, not `MS_NOSUID`, not ptraced).
#[must_use]
pub const fn resolve_exec_ids(
    cur_euid: u32,
    cur_egid: u32,
    file_uid: u32,
    file_gid: u32,
    mode: u32,
    allow_suid: bool,
) -> (u32, u32, u32, u32) {
    let mut new_euid = cur_euid;
    let mut new_egid = cur_egid;
    if allow_suid {
        if (mode & 0o4000) != 0 {
            new_euid = file_uid;
        }
        if (mode & 0o2000) != 0 && (mode & 0o0010) != 0 {
            new_egid = file_gid;
        }
    }
    (new_euid, new_euid, new_egid, new_egid)
}

/// Capability transition to perform across `execve(2)` after updating `euid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecCapTransition {
    /// Leave the existing capability set unchanged.
    Keep,
    /// Grant full root capabilities when transitioning `non-zero -> 0` without `SECBIT_NOROOT`.
    GrantRoot,
    /// Clear root capabilities when transitioning `0 -> non-zero` via `S_ISUID`.
    DropRoot,
}

/// Computes the capability transition across `execve(2)` honoring `SECBIT_NOROOT`.
#[must_use]
pub const fn resolve_exec_cap_transition(
    old_euid: u32,
    new_euid: u32,
    securebits: u32,
) -> ExecCapTransition {
    if old_euid != 0 && new_euid == 0 && (securebits & SECBIT_NOROOT) == 0 {
        ExecCapTransition::GrantRoot
    } else if old_euid == 0 && new_euid != 0 {
        ExecCapTransition::DropRoot
    } else {
        ExecCapTransition::Keep
    }
}

/// Validates and applies a `personality(2)` request, returning `(old, new)`.
pub const fn apply_personality(current: u32, requested: u64) -> Result<(u32, u32), PrctlError> {
    let raw = requested as u32;
    if raw == PERSONALITY_QUERY {
        return Ok((current, current));
    }
    let domain = raw & PER_MASK;
    if domain != PER_LINUX && domain != PER_LINUX32 {
        return Err(PrctlError::InvalidValue);
    }
    if (raw & !(PER_MASK | SUPPORTED_PERSONALITY_FLAGS)) != 0 {
        return Err(PrctlError::InvalidValue);
    }
    Ok((current, raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keepcaps_and_personality_match_linux_semantics() {
        assert_eq!(validate_keepcaps(0), Ok(false));
        assert_eq!(validate_keepcaps(1), Ok(true));
        assert_eq!(validate_keepcaps(2), Err(PrctlError::InvalidValue));

        assert!(keepcaps_retains_permitted(true, false, true));
        assert_eq!(
            resolve_exec_ids(1000, 100, 0, 0, 0o4511, true),
            (0, 0, 100, 100)
        );
        assert_eq!(
            resolve_exec_ids(1000, 100, 0, 0, 0o4511, false),
            (1000, 1000, 100, 100)
        );
        assert_eq!(
            resolve_exec_ids(1000, 100, 0, 42, 0o2755, true),
            (1000, 1000, 42, 42)
        );
        assert_eq!(
            resolve_exec_ids(1000, 100, 0, 42, 0o2745, true),
            (1000, 1000, 100, 100)
        );
        assert_eq!(
            resolve_exec_ids(0, 0, 1000, 100, 0o0555, true),
            (0, 0, 0, 0)
        );
        assert_eq!(
            resolve_exec_cap_transition(1000, 0, 0),
            ExecCapTransition::GrantRoot
        );
        assert_eq!(
            resolve_exec_cap_transition(1000, 0, SECBIT_NOROOT),
            ExecCapTransition::Keep
        );
        assert_eq!(
            resolve_exec_cap_transition(0, 1000, 0),
            ExecCapTransition::DropRoot
        );
        assert_eq!(
            resolve_exec_cap_transition(0, 0, 0),
            ExecCapTransition::Keep
        );
        assert!(!keepcaps_retains_permitted(true, false, false));
        assert!(!keepcaps_retains_permitted(true, true, true));
        assert!(!keepcaps_retains_permitted(false, false, true));

        assert_eq!(
            apply_personality(PER_LINUX, u64::from(PERSONALITY_QUERY)),
            Ok((PER_LINUX, PER_LINUX))
        );
        assert_eq!(
            apply_personality(PER_LINUX | ADDR_NO_RANDOMIZE, u64::MAX),
            Ok((PER_LINUX | ADDR_NO_RANDOMIZE, PER_LINUX | ADDR_NO_RANDOMIZE))
        );
        assert_eq!(
            apply_personality(PER_LINUX, u64::from(PER_LINUX | ADDR_NO_RANDOMIZE)),
            Ok((PER_LINUX, PER_LINUX | ADDR_NO_RANDOMIZE))
        );
        assert_eq!(
            apply_personality(PER_LINUX, u64::from(PER_LINUX32)),
            Ok((PER_LINUX, PER_LINUX32))
        );
        assert_eq!(
            apply_personality(PER_LINUX, 0x0001),
            Err(PrctlError::InvalidValue)
        );
        assert_eq!(
            apply_personality(PER_LINUX, 0x1000_0000),
            Err(PrctlError::InvalidValue)
        );

        assert_eq!(
            resolve_res_ids(
                1000,
                1000,
                0,
                u32::MAX as usize,
                0,
                u32::MAX as usize,
                false
            ),
            Ok((1000, 0, 0))
        );
        assert_eq!(
            resolve_res_ids(1000, 1000, 1000, 0, 0, 0, false),
            Err(PrctlError::InvalidValue)
        );
        assert_eq!(
            resolve_res_ids(1000, 1000, 1000, 500, 500, 500, true),
            Ok((500, 500, 500))
        );
        assert_eq!(
            resolve_re_ids(0, 0, 0, u32::MAX as usize, 999, true),
            Ok((0, 999, 999))
        );

        assert_eq!(
            apply_securebits(0, SECBIT_KEEP_CAPS as u64, false),
            Err(SecureBitsError::NotPermitted)
        );
        assert_eq!(
            apply_securebits(0, 0x100, true),
            Err(SecureBitsError::InvalidValue)
        );
        let locked = SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED;
        assert_eq!(apply_securebits(0, locked as u64, true), Ok(locked));
        assert_eq!(
            apply_securebits(locked, 0, true),
            Err(SecureBitsError::NotPermitted)
        );
        assert_eq!(clear_keepcaps_on_exec(SECBIT_KEEP_CAPS), 0);
        assert_eq!(clear_keepcaps_on_exec(locked), locked);
        assert_eq!(apply_keepcaps(0, 1), Ok(SECBIT_KEEP_CAPS));
        assert_eq!(apply_keepcaps(SECBIT_KEEP_CAPS, 0), Ok(0));
        assert_eq!(apply_keepcaps(0, 2), Err(SecureBitsError::InvalidValue));
        assert_eq!(
            apply_keepcaps(SECBIT_KEEP_CAPS_LOCKED, 1),
            Err(SecureBitsError::NotPermitted)
        );
        assert_eq!(
            apply_keepcaps(SECBIT_KEEP_CAPS_LOCKED, 0),
            Ok(SECBIT_KEEP_CAPS_LOCKED)
        );
        assert_eq!(
            apply_keepcaps(locked, 0),
            Err(SecureBitsError::NotPermitted)
        );
        assert_eq!(apply_keepcaps(locked, 1), Ok(locked));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_apply_personality_query_and_domain() {
        let cur: u32 = kani::any();
        let req: u64 = kani::any();
        match apply_personality(cur, req) {
            Ok((old, next)) => {
                assert_eq!(old, cur);
                let raw = req as u32;
                if raw == PERSONALITY_QUERY {
                    assert_eq!(next, cur);
                } else {
                    assert_eq!(next, raw);
                    let domain = next & PER_MASK;
                    assert!(domain == PER_LINUX || domain == PER_LINUX32);
                    assert_eq!(next & !(PER_MASK | SUPPORTED_PERSONALITY_FLAGS), 0);
                }
            }
            Err(PrctlError::InvalidValue) => {
                let raw = req as u32;
                assert_ne!(raw, PERSONALITY_QUERY);
                let domain = raw & PER_MASK;
                assert!(
                    (domain != PER_LINUX && domain != PER_LINUX32)
                        || (raw & !(PER_MASK | SUPPORTED_PERSONALITY_FLAGS)) != 0
                );
            }
        }
    }

    #[kani::proof]
    fn kani_keepcaps_validation_and_policy() {
        let arg1: u64 = kani::any();
        assert_eq!(validate_keepcaps(arg1).is_ok(), arg1 <= 1);
        let had: bool = kani::any();
        let has: bool = kani::any();
        let kc: bool = kani::any();
        assert_eq!(keepcaps_retains_permitted(had, has, kc), had && !has && kc);
    }

    #[kani::proof]
    fn kani_unprivileged_res_ids_stay_in_set() {
        let cr: u32 = kani::any();
        let ce: u32 = kani::any();
        let cs: u32 = kani::any();
        let rr: usize = kani::any();
        let re: usize = kani::any();
        let rs: usize = kani::any();
        if let Ok((nr, ne, ns)) = resolve_res_ids(cr, ce, cs, rr, re, rs, false) {
            assert!(nr == cr || nr == ce || nr == cs);
            assert!(ne == cr || ne == ce || ne == cs);
            assert!(ns == cr || ns == ce || ns == cs);
        }
    }

    #[kani::proof]
    fn kani_securebits_lock_monotonicity() {
        let cur: u32 = kani::any();
        let req: u64 = kani::any();
        let cap: bool = kani::any();
        if let Ok(next) = apply_securebits(cur, req, cap) {
            assert!(cap);
            assert!(req <= SECUREBITS_MASK as u64);
            let locked = cur & SECURE_ALL_LOCKS;
            let immutable = locked | (locked >> 1);
            assert_eq!((cur ^ next) & immutable, 0);
            assert_eq!(next & locked, locked);
        }
    }

    #[kani::proof]
    fn kani_apply_keepcaps_respects_lock() {
        let cur: u32 = kani::any();
        let arg1: u64 = kani::any();
        match apply_keepcaps(cur, arg1) {
            Ok(next) => {
                assert!(arg1 <= 1);
                if (cur & SECBIT_KEEP_CAPS_LOCKED) != 0 {
                    assert_eq!(next, cur);
                } else {
                    assert_eq!((next & SECBIT_KEEP_CAPS) != 0, arg1 == 1);
                }
            }
            Err(SecureBitsError::InvalidValue) => assert!(arg1 > 1),
            Err(SecureBitsError::NotPermitted) => {
                assert!(arg1 <= 1);
                assert_ne!(cur & SECBIT_KEEP_CAPS_LOCKED, 0);
                assert_ne!((cur & SECBIT_KEEP_CAPS) != 0, arg1 == 1);
            }
        }
    }

    #[kani::proof]
    fn kani_resolve_exec_ids_and_caps() {
        let cur_euid: u32 = kani::any();
        let cur_egid: u32 = kani::any();
        let file_uid: u32 = kani::any();
        let file_gid: u32 = kani::any();
        let mode: u32 = kani::any();
        let allow_suid: bool = kani::any();
        let securebits: u32 = kani::any();
        let (ne, ns, ng, nsg) =
            resolve_exec_ids(cur_euid, cur_egid, file_uid, file_gid, mode, allow_suid);
        assert_eq!(ne, ns);
        assert_eq!(ng, nsg);
        if !allow_suid {
            assert_eq!(ne, cur_euid);
            assert_eq!(ng, cur_egid);
        }
        let tr = resolve_exec_cap_transition(cur_euid, ne, securebits);
        if tr == ExecCapTransition::GrantRoot {
            assert!(cur_euid != 0 && ne == 0 && (securebits & SECBIT_NOROOT) == 0);
        }
        if tr == ExecCapTransition::DropRoot {
            assert!(cur_euid == 0 && ne != 0);
        }
    }
}
