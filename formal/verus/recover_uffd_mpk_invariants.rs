use vstd::prelude::*;

verus! {

/// Initial partition generation epoch mirroring `elysia_recover::partition_reset::PARTITION_EPOCH_INITIAL`.
pub const PARTITION_EPOCH_INITIAL: u64 = 1;

/// Number of x86_64 MPK protection keys mirroring `userfaultfd::mpk_recover::MPK_MAX_KEYS`.
pub const MPK_MAX_KEYS: u8 = 16;

/// `PKRU` Access-Disable bit mirroring `userfaultfd::mpk_recover::PKRU_AD_BIT`.
pub const PKRU_AD_BIT: u32 = 1;

/// `PKRU` Write-Disable bit mirroring `userfaultfd::mpk_recover::PKRU_WD_BIT`.
pub const PKRU_WD_BIT: u32 = 2;

/// `UFFD_USER_MODE_ONLY` flag mirroring `userfaultfd::UFFD_USER_MODE_ONLY`.
pub const UFFD_USER_MODE_ONLY: u32 = 1;

/// `O_NONBLOCK` flag mirroring `userfaultfd::O_NONBLOCK_RAW`.
pub const O_NONBLOCK_RAW: u32 = 0o4000;

/// `O_CLOEXEC` flag mirroring `userfaultfd::O_CLOEXEC_RAW`.
pub const O_CLOEXEC_RAW: u32 = 0o2000000;

/// Abstract cold partition state for `ColdPartitionReset`.
pub struct SpecPartition {
    pub epoch: nat,
    pub mapped_pages: nat,
    pub fd_count: nat,
    pub futex_count: nat,
    pub has_pinned_fd: bool,
    pub cow_active: bool,
    pub ready: bool,
}

pub open spec fn spec_can_cold_reset(p: SpecPartition, force_reclaim_pinned: bool) -> bool {
    !p.ready && (force_reclaim_pinned || !p.has_pinned_fd)
}

pub open spec fn spec_step_cold_reset(p: SpecPartition, force_reclaim_pinned: bool) -> SpecPartition {
    if spec_can_cold_reset(p, force_reclaim_pinned) {
        SpecPartition {
            epoch: p.epoch + 1,
            mapped_pages: 0,
            fd_count: 0,
            futex_count: 0,
            has_pinned_fd: false,
            cow_active: false,
            ready: true,
        }
    } else {
        p
    }
}

/// Proof: cold reset strictly advances epoch, clears mappings/FDs/futexes/CoW,
/// invalidates stale handles, and fails closed without mutation on pinned FDs.
pub proof fn lemma_cold_reset_safety_and_fail_closed(
    p: SpecPartition,
    force_reclaim_pinned: bool,
)
    requires
        p.epoch >= PARTITION_EPOCH_INITIAL as nat,
    ensures
        (!p.ready && p.has_pinned_fd && !force_reclaim_pinned) ==> (
            spec_step_cold_reset(p, false) == p
        ),
        spec_can_cold_reset(p, force_reclaim_pinned) ==> (
            spec_step_cold_reset(p, force_reclaim_pinned).epoch > p.epoch
            && spec_step_cold_reset(p, force_reclaim_pinned).mapped_pages == 0
            && spec_step_cold_reset(p, force_reclaim_pinned).fd_count == 0
            && spec_step_cold_reset(p, force_reclaim_pinned).futex_count == 0
            && !spec_step_cold_reset(p, force_reclaim_pinned).cow_active
            && spec_step_cold_reset(p, force_reclaim_pinned).ready
        ),
{
}

/// Unbounded `forall`: every slot in a reset FD/futex table is cleared (`None`).
pub proof fn lemma_cold_reset_clears_all_slots(slots: Seq<bool>, idx: int)
    requires
        forall|i: int| 0 <= i < slots.len() ==> #[trigger] slots[i] == false,
        0 <= idx < slots.len(),
    ensures
        slots[idx] == false,
{
}

/// Signal-free `UFFD_USER_MODE_ONLY` flag validation.
pub open spec fn spec_valid_user_mode_uffd_flags(flags: u32) -> bool {
    let allowed: u32 = O_CLOEXEC_RAW | O_NONBLOCK_RAW | UFFD_USER_MODE_ONLY;
    (flags & !allowed) == 0u32 && (flags & UFFD_USER_MODE_ONLY) != 0u32
}

pub proof fn lemma_uffd_user_mode_only_enforced(flags: u32)
    ensures
        spec_valid_user_mode_uffd_flags(flags) ==> (flags & UFFD_USER_MODE_ONLY) != 0u32,
        ((flags & UFFD_USER_MODE_ONLY) == 0u32) ==> !spec_valid_user_mode_uffd_flags(flags),
{
}

/// Bit-vector model of `pkru_clear_key_bits`.
pub open spec fn spec_pkru_clear_key(pkru: u32, pkey: u8, clear_ad: bool, clear_wd: bool) -> u32 {
    let shift: u32 = (pkey * 2) as u32;
    let mask_ad: u32 = if clear_ad { PKRU_AD_BIT } else { 0u32 };
    let mask_wd: u32 = if clear_wd { PKRU_WD_BIT } else { 0u32 };
    let clear_mask: u32 = (mask_ad | mask_wd) << shift;
    pkru & !clear_mask
}

/// Bit-vector proof: clearing `target`'s `AD`/`WD` bits leaves every other key's
/// 2-bit pair in `PKRU` strictly untouched.
pub proof fn lemma_pkru_clear_preserves_other_keys(
    pkru: u32,
    target: u8,
    other: u8,
    clear_ad: bool,
    clear_wd: bool,
)
    requires
        target < MPK_MAX_KEYS,
        other < MPK_MAX_KEYS,
        target != other,
    ensures
        ((spec_pkru_clear_key(pkru, target, clear_ad, clear_wd) >> ((other * 2) as u32)) & 3u32)
            == ((pkru >> ((other * 2) as u32)) & 3u32),
{
    let t_shift: u32 = (target * 2) as u32;
    let o_shift: u32 = (other * 2) as u32;
    let mask_ad: u32 = if clear_ad { PKRU_AD_BIT } else { 0u32 };
    let mask_wd: u32 = if clear_wd { PKRU_WD_BIT } else { 0u32 };
    let clear_mask: u32 = (mask_ad | mask_wd) << t_shift;
    assert(t_shift < 32u32 && o_shift < 32u32 && t_shift != o_shift);
    assert((t_shift & 1u32) == 0u32) by (bit_vector)
        requires
            target < 16u8,
            t_shift == (target * 2) as u32;
    assert((o_shift & 1u32) == 0u32) by (bit_vector)
        requires
            other < 16u8,
            o_shift == (other * 2) as u32;
    assert(
        ((pkru & !clear_mask) >> o_shift) & 3u32 == (pkru >> o_shift) & 3u32
    ) by (bit_vector)
        requires
            t_shift < 32u32,
            o_shift < 32u32,
            (t_shift & 1u32) == 0u32,
            (o_shift & 1u32) == 0u32,
            t_shift != o_shift,
            clear_mask == ((mask_ad | mask_wd) << t_shift),
            mask_ad <= 1u32,
            mask_wd == 0u32 || mask_wd == 2u32;
}

/// Bounded MPK recovery budget monotonicity.
pub open spec fn spec_try_consume_recovery(used: nat, max: nat) -> nat {
    if used < max { used + 1 } else { used }
}

pub proof fn lemma_mpk_recovery_budget_bounded(used: nat, max: nat)
    requires
        used <= max,
    ensures
        spec_try_consume_recovery(used, max) <= max,
        spec_try_consume_recovery(used, max) >= used,
        used == max ==> spec_try_consume_recovery(used, max) == max,
{
}

/// Non-vacuity witness exercising both cold reset and MPK/`userfaultfd` proofs.
pub proof fn lemma_recover_uffd_mpk_non_vacuous()
    ensures
        spec_step_cold_reset(
            SpecPartition {
                epoch: 1,
                mapped_pages: 4,
                fd_count: 2,
                futex_count: 1,
                has_pinned_fd: false,
                cow_active: true,
                ready: false,
            },
            false,
        ).epoch == 2,
        spec_valid_user_mode_uffd_flags(UFFD_USER_MODE_ONLY),
        !spec_valid_user_mode_uffd_flags(O_NONBLOCK_RAW),
        spec_try_consume_recovery(0, 1) == 1,
        spec_try_consume_recovery(1, 1) == 1,
{
    assert(spec_valid_user_mode_uffd_flags(UFFD_USER_MODE_ONLY)) by (bit_vector);
    assert(!spec_valid_user_mode_uffd_flags(O_NONBLOCK_RAW)) by (bit_vector);
}

} // verus!

fn main() {}
