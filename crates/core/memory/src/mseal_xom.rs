//! Pure-safe `#![no_std]` primitives for Linux `mseal(2)` (syscall 462) /
//! `mimmutable` permanent VMA sealing (`DAB-401`) and Execute-Only Memory
//! (`XOM` / `xonly`) across AMD Zen 5 `PKU` (`PKRU` + PTE keys `0..16`) and
//! `AArch64` EL0 page-table permissions (`DAB-307`).
//!
//! This module contains zero `unsafe` blocks. Atomic latches switch cleanly
//! between `core::sync::atomic` and `loom::sync::atomic` under `cfg(loom)`.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, AtomicU16, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, AtomicU16, Ordering};

/// Permanent Linux `mseal(2)` seal bit (immutable bounds, protections, and unmap).
pub const SEAL_MSEAL: u8 = 1 << 0;

/// OpenBSD-style `mimmutable` seal bit (permanent VMA immutability).
pub const SEAL_IMMUTABLE: u8 = 1 << 1;

/// Text `W^X` seal bit forbidding writable upgrades on sealed executable mappings.
pub const SEAL_TEXT_WX: u8 = 1 << 2;

/// Bitmask of all recognized VMA seal bits.
pub const SEAL_ALL_MASK: u8 = SEAL_MSEAL | SEAL_IMMUTABLE | SEAL_TEXT_WX;

/// Number of architectural x86_64 / Zen 5 userspace protection keys (`0..16`).
pub const PKEY_COUNT: usize = 16;

/// Bit shift of the 4-bit protection key (`PKEY`) field inside an x86_64 leaf PTE.
pub const X86_64_PKEY_SHIFT: u32 = 59;

/// Mask covering the 4-bit protection key field (bits `59..=62`) in an x86_64 leaf PTE.
pub const X86_64_PKEY_MASK: u64 = 0xF << X86_64_PKEY_SHIFT;

/// `PKRU` Access Disable (`AD`) bit within a key's 2-bit slot.
pub const PKRU_AD_BIT: u32 = 0x1;

/// `PKRU` Write Disable (`WD`) bit within a key's 2-bit slot.
pub const PKRU_WD_BIT: u32 = 0x2;

/// `PKRU` bit pair encoding Execute-Only Memory (`AD=1, WD=1`).
pub const PKRU_XOM_BITS: u32 = PKRU_AD_BIT | PKRU_WD_BIT;

/// VMA mutation operations checked against [`SEAL_MSEAL`] / [`SEAL_IMMUTABLE`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmaMutationOp {
    /// `mprotect(2)` protection change.
    Mprotect,
    /// `munmap(2)` unmap.
    Munmap,
    /// `mremap(2)` resize or move.
    Mremap,
    /// `mmap(2)` with `MAP_FIXED` replacing an existing range.
    MmapFixedReplace,
    /// `pkey_mprotect(2)` protection or key change.
    PkeyMprotect,
    /// Destructive `madvise(2)` (`MADV_DONTNEED`, `MADV_FREE`, `MADV_REMOVE`, etc.).
    MadviseDiscard,
}

/// Errors returned by `mseal(2)` / `mimmutable` policy checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MsealError {
    /// Non-zero or unrecognized `mseal(2)` flags (`EINVAL`).
    InvalidFlags,
    /// Operation rejected because the target VMA is permanently sealed (`EPERM`).
    Sealed,
    /// Unknown seal bit outside [`SEAL_ALL_MASK`] (`EINVAL`).
    InvalidSealBits,
}

/// Errors returned by `PKU` / `XOM` key allocation and encoding helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XomError {
    /// Protection key index is `>= 16` or default key `0` where forbidden (`EINVAL`).
    InvalidKey,
    /// No free non-zero protection keys remain (`ENOSPC`).
    KeysExhausted,
    /// Attempted to free a key that is not currently allocated (`EINVAL`).
    KeyNotAllocated,
    /// Requested permissions violate `W^X` (`write && exec`) (`EPERM`).
    WxViolation,
    /// Execute-only memory (`PROT_EXEC` without `PROT_READ`) requested with default key `0` (`EINVAL`).
    XomRequiresKey,
}

/// Validates Linux `mseal(2)` syscall flags (`flags` must be `0`).
#[inline]
pub const fn check_mseal_flags(flags: u64) -> Result<(), MsealError> {
    if flags != 0 {
        return Err(MsealError::InvalidFlags);
    }
    Ok(())
}

/// Evaluates whether `op` is allowed on a VMA carrying `seal_bits`.
///
/// Mirrors Linux 6.10+ `mseal(2)` and OpenBSD `mimmutable`:
/// - Any sealed/immutable VMA rejects `mprotect`, `munmap`, `mremap`,
///   `MAP_FIXED` replacement, and `pkey_mprotect` with [`MsealError::Sealed`].
/// - Destructive `madvise` discard advice is rejected on sealed private
///   anonymous read-only VMAs (since discarding would zero sealed contents),
///   and unconditionally rejected on `SEAL_IMMUTABLE` VMAs.
#[inline]
pub const fn check_sealed_mutation(
    seal_bits: u8,
    op: VmaMutationOp,
    is_private_anon_ro: bool,
) -> Result<(), MsealError> {
    if (seal_bits & !SEAL_ALL_MASK) != 0 {
        return Err(MsealError::InvalidSealBits);
    }
    let msealed = (seal_bits & SEAL_MSEAL) != 0;
    let immutable = (seal_bits & SEAL_IMMUTABLE) != 0;
    if !msealed && !immutable {
        return Ok(());
    }
    match op {
        VmaMutationOp::MadviseDiscard => {
            if immutable || is_private_anon_ro {
                Err(MsealError::Sealed)
            } else {
                Ok(())
            }
        }
        VmaMutationOp::Mprotect
        | VmaMutationOp::Munmap
        | VmaMutationOp::Mremap
        | VmaMutationOp::MmapFixedReplace
        | VmaMutationOp::PkeyMprotect => Err(MsealError::Sealed),
    }
}

/// Lock-free monotonic VMA seal latch (`0 -> 1` transitions only).
///
/// Once any bit in [`SEAL_ALL_MASK`] is set via [`MsealLatch::seal`], it can
/// never be cleared by any concurrent thread or later syscall.
#[derive(Debug)]
pub struct MsealLatch {
    bits: AtomicU8,
}

impl Default for MsealLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl MsealLatch {
    /// Creates an unsealed latch.
    #[cfg(not(all(test, loom)))]
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    /// Creates an unsealed latch (non-`const` under `cfg(all(test, loom))`).
    #[cfg(all(test, loom))]
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    /// Permanently ORs `new_bits` into this latch, returning the previous value.
    #[inline]
    pub fn seal(&self, new_bits: u8) -> Result<u8, MsealError> {
        if (new_bits & !SEAL_ALL_MASK) != 0 {
            return Err(MsealError::InvalidSealBits);
        }
        Ok(self.bits.fetch_or(new_bits, Ordering::AcqRel))
    }

    /// Reads the current seal bitmask with `Acquire` ordering.
    #[inline]
    #[must_use]
    pub fn load(&self) -> u8 {
        self.bits.load(Ordering::Acquire)
    }

    /// Returns `true` when either [`SEAL_MSEAL`] or [`SEAL_IMMUTABLE`] is set.
    #[inline]
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        (self.load() & (SEAL_MSEAL | SEAL_IMMUTABLE)) != 0
    }

    /// Checks `op` against the currently latched seal bits.
    #[inline]
    pub fn check_mutation(
        &self,
        op: VmaMutationOp,
        is_private_anon_ro: bool,
    ) -> Result<(), MsealError> {
        check_sealed_mutation(self.load(), op, is_private_anon_ro)
    }
}

/// Lock-free userspace `PKU` protection-key bitmap allocator (`1..=15`).
///
/// Bit `0` is permanently reserved for default protection key `0` and is never
/// allocated or freed.
#[derive(Debug)]
pub struct PkeyAllocator {
    in_use: AtomicU16,
}

impl Default for PkeyAllocator {
    fn default() -> Self {
        Self::new()
    }
}

impl PkeyAllocator {
    /// Creates an allocator with only default key `0` reserved.
    #[cfg(not(all(test, loom)))]
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            in_use: AtomicU16::new(1),
        }
    }

    /// Creates an allocator with only default key `0` reserved (non-`const` under `cfg(all(test, loom))`).
    #[cfg(all(test, loom))]
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            in_use: AtomicU16::new(1),
        }
    }

    /// Atomically allocates an unused non-zero protection key in `1..=15`.
    pub fn alloc_key(&self) -> Result<u8, XomError> {
        let mut cur = self.in_use.load(Ordering::Acquire);
        loop {
            let free_mask = !cur;
            if free_mask == 0 {
                return Err(XomError::KeysExhausted);
            }
            let key = free_mask.trailing_zeros();
            if key == 0 || (key as usize) >= PKEY_COUNT {
                return Err(XomError::KeysExhausted);
            }
            let bit = 1u16 << key;
            match self.in_use.compare_exchange_weak(
                cur,
                cur | bit,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(key as u8),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Releases a previously allocated non-zero protection key (`1..=15`).
    pub fn free_key(&self, key: u8) -> Result<(), XomError> {
        if key == 0 || (key as usize) >= PKEY_COUNT {
            return Err(XomError::InvalidKey);
        }
        let bit = 1u16 << key;
        let prev = self.in_use.fetch_and(!bit, Ordering::AcqRel);
        if (prev & bit) == 0 {
            return Err(XomError::KeyNotAllocated);
        }
        Ok(())
    }

    /// Returns `true` if `key` is valid (`< 16`) and currently marked in use.
    #[inline]
    #[must_use]
    pub fn is_allocated(&self, key: u8) -> bool {
        if (key as usize) >= PKEY_COUNT {
            return false;
        }
        (self.in_use.load(Ordering::Acquire) & (1u16 << key)) != 0
    }
}

/// Inserts a validated 4-bit `PKU` protection key into an x86_64 leaf PTE.
#[inline]
pub const fn encode_x86_64_pkey(pte: u64, key: u8) -> Result<u64, XomError> {
    if (key as usize) >= PKEY_COUNT {
        return Err(XomError::InvalidKey);
    }
    Ok((pte & !X86_64_PKEY_MASK) | ((key as u64) << X86_64_PKEY_SHIFT))
}

/// Extracts the 4-bit `PKU` protection key (`0..16`) from an x86_64 leaf PTE.
#[inline]
#[must_use]
pub const fn decode_x86_64_pkey(pte: u64) -> u8 {
    ((pte & X86_64_PKEY_MASK) >> X86_64_PKEY_SHIFT) as u8
}

/// Configures a non-zero protection key in `PKRU` as Execute-Only Memory
/// (`AD=1, WD=1`). Default key `0` cannot be locked out.
#[inline]
pub const fn encode_pkru_xom(pkru: u32, key: u8) -> Result<u32, XomError> {
    if key == 0 || (key as usize) >= PKEY_COUNT {
        return Err(XomError::InvalidKey);
    }
    let shift = (key as u32) * 2;
    Ok(pkru | (PKRU_XOM_BITS << shift))
}

/// Returns `true` iff `key` (`1..=15`) has both `AD` and `WD` set in `pkru`.
#[inline]
#[must_use]
pub const fn is_pkru_xom(pkru: u32, key: u8) -> bool {
    if key == 0 || (key as usize) >= PKEY_COUNT {
        return false;
    }
    let shift = (key as u32) * 2;
    ((pkru >> shift) & PKRU_XOM_BITS) == PKRU_XOM_BITS
}

/// Validated `AArch64` Stage-1 permission bits including EL0 Execute-Only (`XOM`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Aarch64XomPerm {
    /// `AP[2:1]` EL0 readability suppressed (`true` for EL0 `XOM` pages).
    pub el0_no_read: bool,
    /// `UXN` (Unprivileged Execute-Never; `false` when EL0 executable).
    pub uxn: bool,
    /// `PXN` (Privileged Execute-Never; always `true` for user pages).
    pub pxn: bool,
    /// `AP[2]` read-only bit (`true` when non-writable).
    pub read_only: bool,
}

impl Aarch64XomPerm {
    /// Computes `AArch64` EL0 permission bits from `(read, write, exec)`,
    /// rejecting `W^X` (`write && exec`).
    #[inline]
    pub const fn from_user_rwx(read: bool, write: bool, exec: bool) -> Result<Self, XomError> {
        if write && exec {
            return Err(XomError::WxViolation);
        }
        let el0_xom = exec && !read && !write;
        Ok(Self {
            el0_no_read: el0_xom || (!read && !write),
            uxn: !exec,
            pxn: true,
            read_only: !write,
        })
    }

    /// Returns `true` iff this entry grants EL0 execute-only access
    /// (`el0_no_read == true`, `uxn == false`, `pxn == true`, `read_only == true`).
    #[inline]
    #[must_use]
    pub const fn is_el0_xom(self) -> bool {
        self.el0_no_read && !self.uxn && self.pxn && self.read_only
    }
}

/// Validates a `pkey_mprotect(2)` protection/key pair for `XOM` soundness.
///
/// An execute-only request (`PROT_EXEC` without `PROT_READ`/`PROT_WRITE`)
/// requires a non-zero key (`1..=15`) on x86_64 `PKU`.
#[inline]
pub const fn validate_xom_pkey_request(prot: u64, key: u8) -> Result<bool, XomError> {
    if (key as usize) >= PKEY_COUNT {
        return Err(XomError::InvalidKey);
    }
    let read = (prot & 0x1) != 0;
    let write = (prot & 0x2) != 0;
    let exec = (prot & 0x4) != 0;
    if write && exec {
        return Err(XomError::WxViolation);
    }
    let is_xom = exec && !read && !write;
    if is_xom && key == 0 {
        return Err(XomError::XomRequiresKey);
    }
    Ok(is_xom)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn mseal_and_mimmutable_monotonic_policy() {
        assert_eq!(check_mseal_flags(0), Ok(()));
        assert_eq!(check_mseal_flags(1), Err(MsealError::InvalidFlags));

        let latch = MsealLatch::new();
        assert!(!latch.is_sealed());
        assert_eq!(latch.check_mutation(VmaMutationOp::Mprotect, true), Ok(()));

        latch.seal(SEAL_MSEAL).unwrap();
        assert!(latch.is_sealed());
        assert_eq!(
            latch.check_mutation(VmaMutationOp::Mprotect, false),
            Err(MsealError::Sealed)
        );
        assert_eq!(
            latch.check_mutation(VmaMutationOp::Munmap, false),
            Err(MsealError::Sealed)
        );
        assert_eq!(
            latch.check_mutation(VmaMutationOp::Mremap, false),
            Err(MsealError::Sealed)
        );
        assert_eq!(
            latch.check_mutation(VmaMutationOp::MmapFixedReplace, false),
            Err(MsealError::Sealed)
        );
        assert_eq!(
            latch.check_mutation(VmaMutationOp::PkeyMprotect, false),
            Err(MsealError::Sealed)
        );
        // Writable sealed anon may still discard; RO sealed anon may not.
        assert_eq!(
            latch.check_mutation(VmaMutationOp::MadviseDiscard, false),
            Ok(())
        );
        assert_eq!(
            latch.check_mutation(VmaMutationOp::MadviseDiscard, true),
            Err(MsealError::Sealed)
        );
        // mimmutable blocks discard unconditionally.
        latch.seal(SEAL_IMMUTABLE).unwrap();
        assert_eq!(
            latch.check_mutation(VmaMutationOp::MadviseDiscard, false),
            Err(MsealError::Sealed)
        );
    }

    #[test]
    fn pkey_pool_and_xom_encodings() {
        let pool = PkeyAllocator::new();
        assert!(pool.is_allocated(0));
        assert_eq!(pool.free_key(0), Err(XomError::InvalidKey));

        let mut keys = [0u8; PKEY_COUNT - 1];
        for slot in &mut keys {
            let k = pool.alloc_key().unwrap();
            assert!(k >= 1 && (k as usize) < PKEY_COUNT);
            *slot = k;
        }
        assert_eq!(pool.alloc_key(), Err(XomError::KeysExhausted));
        pool.free_key(keys[0]).unwrap();
        assert_eq!(pool.free_key(keys[0]), Err(XomError::KeyNotAllocated));
        assert_eq!(pool.alloc_key(), Ok(keys[0]));

        let pte = encode_x86_64_pkey(0x8000_0000_0000_1005, 7).unwrap();
        assert_eq!(decode_x86_64_pkey(pte), 7);
        assert_eq!(encode_x86_64_pkey(0, 16), Err(XomError::InvalidKey));

        let pkru = encode_pkru_xom(0, 7).unwrap();
        assert!(is_pkru_xom(pkru, 7));
        assert!(!is_pkru_xom(pkru, 0));
        assert_eq!(encode_pkru_xom(0, 0), Err(XomError::InvalidKey));

        let xom_arm = Aarch64XomPerm::from_user_rwx(false, false, true).unwrap();
        assert!(xom_arm.is_el0_xom());
        assert_eq!(
            Aarch64XomPerm::from_user_rwx(false, true, true),
            Err(XomError::WxViolation)
        );
        assert_eq!(
            validate_xom_pkey_request(0x4, 0),
            Err(XomError::XomRequiresKey)
        );
        assert_eq!(validate_xom_pkey_request(0x4, 3), Ok(true));
        assert_eq!(validate_xom_pkey_request(0x5, 0), Ok(false));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_mseal_blocks_all_structural_mutations() {
        let seal_bits: u8 = kani::any();
        let op = match kani::any::<u8>() % 6 {
            0 => VmaMutationOp::Mprotect,
            1 => VmaMutationOp::Munmap,
            2 => VmaMutationOp::Mremap,
            3 => VmaMutationOp::MmapFixedReplace,
            4 => VmaMutationOp::PkeyMprotect,
            _ => VmaMutationOp::MadviseDiscard,
        };
        let is_anon_ro: bool = kani::any();
        let res = check_sealed_mutation(seal_bits, op, is_anon_ro);
        if (seal_bits & !SEAL_ALL_MASK) != 0 {
            assert_eq!(res, Err(MsealError::InvalidSealBits));
        } else if (seal_bits & (SEAL_MSEAL | SEAL_IMMUTABLE)) != 0
            && !matches!(op, VmaMutationOp::MadviseDiscard)
        {
            assert_eq!(res, Err(MsealError::Sealed));
        }
    }

    #[kani::proof]
    fn kani_x86_64_pkey_roundtrip_preserves_other_bits() {
        let pte: u64 = kani::any();
        let key: u8 = kani::any();
        let res = encode_x86_64_pkey(pte, key);
        if (key as usize) < PKEY_COUNT {
            let encoded = res.unwrap();
            assert_eq!(decode_x86_64_pkey(encoded), key);
            assert_eq!(encoded & !X86_64_PKEY_MASK, pte & !X86_64_PKEY_MASK);
        } else {
            assert_eq!(res, Err(XomError::InvalidKey));
        }
    }

    #[kani::proof]
    fn kani_pkru_xom_sets_ad_wd_and_protects_key0() {
        let pkru: u32 = kani::any();
        let key: u8 = kani::any();
        let res = encode_pkru_xom(pkru, key);
        if key == 0 || (key as usize) >= PKEY_COUNT {
            assert_eq!(res, Err(XomError::InvalidKey));
        } else {
            let out = res.unwrap();
            assert!(is_pkru_xom(out, key));
            assert_eq!(out & 0x3, pkru & 0x3);
        }
    }

    #[kani::proof]
    fn kani_aarch64_xom_enforces_wx_and_pxn() {
        let r: bool = kani::any();
        let w: bool = kani::any();
        let x: bool = kani::any();
        let res = Aarch64XomPerm::from_user_rwx(r, w, x);
        if w && x {
            assert_eq!(res, Err(XomError::WxViolation));
        } else {
            let p = res.unwrap();
            assert!(p.pxn);
            assert_eq!(p.is_el0_xom(), x && !r && !w);
        }
    }
}
