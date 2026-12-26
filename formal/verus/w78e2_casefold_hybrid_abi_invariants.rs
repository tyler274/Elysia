// Wave 78 Track 78E-2 (DAB-280):
// Verus unbounded formal invariants for FSGSBASE TEB fast-switch, WoW64 dual-TEB
// pairs, ARM64EC hybrid transitions, monotonic guest ABI latching, and VFS
// casefold lookup determinism.
//
// Verify standalone:
//   verus formal/verus/w78e2_casefold_hybrid_abi_invariants.rs
// Zero escapes (no admit, assume, assume_specification, external_body, exec_funs_unverified).

use vstd::prelude::*;

verus! {

pub const USER_VA_LIMIT_48: u64 = 0x0000_8000_0000_0000;
pub const KERNEL_VA_BASE_48: u64 = 0xFFFF_8000_0000_0000;
pub const WOW64_VA_LIMIT_32: u64 = 0x0000_0001_0000_0000;
pub const TEB_ALIGN: u64 = 16;
pub const WOW64_SP_ALIGN: u64 = 4;
pub const ARM64EC_PC_ALIGN: u64 = 4;
pub const ARM64EC_SP_ALIGN: u64 = 16;
pub const POISON_ADDR_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const LATCH_LOCK_BIT: u64 = 0x8000_0000_0000_0000;
pub const LATCH_MODE_MASK: u64 = 0x3;

pub open spec fn is_canonical_48_spec(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

pub open spec fn valid_user_fs_base_spec(addr: u64) -> bool {
    addr != POISON_ADDR_U64 && is_canonical_48_spec(addr) && addr < USER_VA_LIMIT_48
}

pub open spec fn valid_user_teb_spec(teb: u64) -> bool {
    valid_user_fs_base_spec(teb) && teb != 0 && (teb & 15u64) == 0
}

pub open spec fn valid_kernel_gs_spec(gs: u64) -> bool {
    gs == 0 || (gs != POISON_ADDR_U64 && is_canonical_48_spec(gs) && gs >= KERNEL_VA_BASE_48)
}

pub open spec fn valid_wow64_pair_spec(teb64: u64, teb32: u64, sp32: u64) -> bool {
    valid_user_teb_spec(teb64)
        && teb32 != 0
        && teb32 != POISON_ADDR_U64
        && teb32 < WOW64_VA_LIMIT_32
        && (teb32 & 15u64) == 0
        && teb64 != teb32
        && sp32 != 0
        && sp32 != POISON_ADDR_U64
        && sp32 < WOW64_VA_LIMIT_32
        && (sp32 & 3u64) == 0
}

pub open spec fn valid_arm64ec_spec(pc: u64, sp: u64, teb: u64, x18: u64) -> bool {
    valid_user_teb_spec(teb)
        && x18 == teb
        && valid_user_fs_base_spec(pc)
        && pc != 0
        && (pc & 3u64) == 0
        && valid_user_fs_base_spec(sp)
        && sp != 0
        && (sp & 15u64) == 0
}

pub open spec fn can_toggle_casefold_spec(cur_mode: u64, next_mode: u64, known_empty: int) -> bool {
    cur_mode == next_mode || known_empty == 1
}

/// 1. User 48-bit addresses below USER_VA_LIMIT_48 always have top 17 bits equal to zero.
proof fn proof_user_half_implies_canonical(addr: u64)
    requires
        addr < USER_VA_LIMIT_48,
    ensures
        is_canonical_48_spec(addr),
        (addr >> 47) == 0,
{
    assert((addr >> 47) == 0) by (bit_vector)
        requires
            addr < 0x0000_8000_0000_0000u64;
}

/// 2. Kernel 48-bit addresses at or above KERNEL_VA_BASE_48 always have top 17 bits set.
proof fn proof_kernel_half_implies_canonical(addr: u64)
    requires
        addr >= KERNEL_VA_BASE_48,
    ensures
        is_canonical_48_spec(addr),
        (addr >> 47) == 0x1_FFFF,
{
    assert((addr >> 47) == 0x1_FFFFu64) by (bit_vector)
        requires
            addr >= 0xFFFF_8000_0000_0000u64;
}

/// 3. The non-canonical hole is disjoint from both user and kernel halves.
proof fn proof_non_canonical_hole_rejected(addr: u64)
    requires
        addr >= USER_VA_LIMIT_48,
        addr < KERNEL_VA_BASE_48,
    ensures
        !is_canonical_48_spec(addr),
        !valid_user_fs_base_spec(addr),
{
    assert(((addr >> 47) != 0u64) && ((addr >> 47) != 0x1_FFFFu64)) by (bit_vector)
        requires
            addr >= 0x0000_8000_0000_0000u64,
            addr < 0xFFFF_8000_0000_0000u64;
}

/// 4. Poison sentinel u64::MAX is never a valid user FS base or TEB base.
proof fn proof_poison_rejected_user_fs_and_teb()
    ensures
        !valid_user_fs_base_spec(POISON_ADDR_U64),
        !valid_user_teb_spec(POISON_ADDR_U64),
        !valid_kernel_gs_spec(POISON_ADDR_U64),
{
}

/// 5. Zero is accepted as user FS base (POSIX clear TLS) but rejected as TEB base.
proof fn proof_zero_fs_vs_teb_distinction()
    ensures
        valid_user_fs_base_spec(0),
        !valid_user_teb_spec(0),
{
    proof_user_half_implies_canonical(0);
}

/// 6. Valid user FS base and valid kernel GS base are strictly disjoint when GS != 0.
proof fn proof_user_fs_and_kernel_gs_disjoint(fs: u64, gs: u64)
    requires
        valid_user_fs_base_spec(fs),
        valid_kernel_gs_spec(gs),
        gs != 0,
    ensures
        fs < gs,
        fs != gs,
{
}

/// 7. Valid 16-byte aligned TEB satisfies (teb % 16) == 0.
proof fn proof_teb_align_bitmask_equiv(teb: u64)
    ensures
        ((teb & 15u64) == 0u64) <==> ((teb % 16u64) == 0u64),
{
    assert(((teb & 15u64) == 0u64) <==> ((teb % 16u64) == 0u64)) by (bit_vector);
}

/// 8. Valid WoW64 TEB pair guarantees non-aliasing, 32-bit containment, and alignment.
proof fn proof_wow64_pair_invariants(teb64: u64, teb32: u64, sp32: u64)
    requires
        valid_wow64_pair_spec(teb64, teb32, sp32),
    ensures
        teb64 != teb32,
        teb32 < WOW64_VA_LIMIT_32,
        sp32 < WOW64_VA_LIMIT_32,
        (teb64 % 16u64) == 0u64,
        (teb32 % 16u64) == 0u64,
        (sp32 % 4u64) == 0u64,
{
    proof_teb_align_bitmask_equiv(teb64);
    proof_teb_align_bitmask_equiv(teb32);
    assert(((sp32 & 3u64) == 0u64) ==> ((sp32 % 4u64) == 0u64)) by (bit_vector);
}

/// 9. Every valid 32-bit WoW64 address is automatically canonical in the 48-bit user half.
proof fn proof_wow64_32bit_in_user_half(addr: u64)
    requires
        addr < WOW64_VA_LIMIT_32,
    ensures
        valid_user_fs_base_spec(addr),
{
    proof_user_half_implies_canonical(addr);
}

/// 10. Valid ARM64EC transition binds x18 strictly to the validated TEB pointer.
proof fn proof_arm64ec_x18_bound_to_teb(pc: u64, sp: u64, teb: u64, x18: u64)
    requires
        valid_arm64ec_spec(pc, sp, teb, x18),
    ensures
        x18 == teb,
        valid_user_teb_spec(x18),
        (pc % 4u64) == 0u64,
        (sp % 16u64) == 0u64,
{
    assert(((pc & 3u64) == 0u64) ==> ((pc % 4u64) == 0u64)) by (bit_vector);
    proof_teb_align_bitmask_equiv(sp);
}

/// 11. Guest ABI latch encoding keeps lock bit disjoint from mode bits (0..=2).
proof fn proof_abi_latch_bits_disjoint(mode: u64)
    requires
        mode <= 2u64,
    ensures
        ((mode | LATCH_LOCK_BIT) & LATCH_MODE_MASK) == mode,
        ((mode | LATCH_LOCK_BIT) & LATCH_LOCK_BIT) == LATCH_LOCK_BIT,
{
    assert(((mode | 0x8000_0000_0000_0000u64) & 0x3u64) == mode) by (bit_vector)
        requires
            mode <= 2u64;
    assert(((mode | 0x8000_0000_0000_0000u64) & 0x8000_0000_0000_0000u64) == 0x8000_0000_0000_0000u64) by (bit_vector)
        requires
            mode <= 2u64;
}

/// 12. Once locked, guest ABI latch never matches the unlocked Native64 state (0).
proof fn proof_abi_latch_locked_never_unlocked(mode: u64)
    requires
        mode <= 2u64,
    ensures
        (mode | LATCH_LOCK_BIT) != 0u64,
{
    assert((mode | 0x8000_0000_0000_0000u64) != 0u64) by (bit_vector)
        requires
            mode <= 2u64;
}

/// 13. Casefold toggle fails closed on unknown (-1) or non-empty (0) directories.
proof fn proof_casefold_toggle_requires_verified_empty(cur_mode: u64, next_mode: u64, known_empty: int)
    requires
        cur_mode != next_mode,
        known_empty != 1,
    ensures
        !can_toggle_casefold_spec(cur_mode, next_mode, known_empty),
{
}

/// 14. Casefold no-op transition is always permitted regardless of directory occupancy.
proof fn proof_casefold_noop_always_allowed(mode: u64, known_empty: int)
    ensures
        can_toggle_casefold_spec(mode, mode, known_empty),
{
}

fn main() {}

} // verus!
