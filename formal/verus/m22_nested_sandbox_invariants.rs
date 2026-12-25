// Verus invariants for M22.3 nested virtualization and Tier 2 microVM agent
// containment (`DAB-1193`, `DAB-1185`).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const MAX_NESTED_DEPTH: u8 = 2;
pub const MAX_GUEST_VCPUS: u16 = 64;
pub const MAX_GUEST_MEM_MIB: u64 = 65_536;
pub const NPT_FRAME_SIZE: u64 = 4096;
pub const VMADDR_CID_HYPERVISOR: u32 = 0;
pub const VMADDR_CID_LOCAL: u32 = 1;
pub const VMADDR_CID_HOST: u32 = 2;
pub const VMADDR_CID_ANY: u32 = u32::MAX;
pub const MIN_GUEST_VSOCK_CID: u32 = 3;

pub const NESTED_STATE_IDLE: u8 = 0;
pub const NESTED_STATE_ACTIVE_L1: u8 = 1;
pub const NESTED_STATE_ACTIVE_L2: u8 = 2;
pub const NESTED_STATE_TEARING_DOWN: u8 = 3;
pub const NESTED_STATE_TORN_DOWN: u8 = 4;

pub const TIER_ELYSIAN_NS: u8 = 0;
pub const TIER_ELYSIAN_MICROVM: u8 = 1;
pub const TIER_ELYSIAN_VTL1: u8 = 2;

pub open spec fn spec_valid_depth(depth: u8) -> bool {
    depth <= MAX_NESTED_DEPTH
}

pub open spec fn spec_valid_quota(mem_mib: u64, vcpus: u16, depth: u8) -> bool {
    &&& spec_valid_depth(depth)
    &&& mem_mib >= 1
    &&& mem_mib <= MAX_GUEST_MEM_MIB
    &&& vcpus >= 1
    &&& vcpus <= MAX_GUEST_VCPUS
}

pub open spec fn spec_valid_child_quota(
    p_mem: u64,
    p_cpu: u16,
    p_depth: u8,
    c_mem: u64,
    c_cpu: u16,
    c_depth: u8,
) -> bool {
    &&& spec_valid_quota(p_mem, p_cpu, p_depth)
    &&& spec_valid_quota(c_mem, c_cpu, c_depth)
    &&& (p_depth as nat) + 1 <= (MAX_NESTED_DEPTH as nat)
    &&& (c_depth as nat) == (p_depth as nat) + 1
    &&& c_mem <= p_mem
    &&& c_cpu <= p_cpu
}

pub open spec fn spec_valid_frame_range(base: u64, count: u64) -> bool {
    &&& count > 0
    &&& (base as nat) + (count as nat) <= (u64::MAX as nat)
}

pub open spec fn spec_frames_overlap(b1: u64, c1: u64, b2: u64, c2: u64) -> bool {
    (b1 as nat) < (b2 as nat) + (c2 as nat) && (b2 as nat) < (b1 as nat) + (c1 as nat)
}

pub open spec fn spec_valid_guest_cid(cid: u32) -> bool {
    cid >= MIN_GUEST_VSOCK_CID && cid != VMADDR_CID_ANY
}

pub open spec fn spec_vsock_route_allowed(
    bound_cid: u32,
    src_cid: u32,
    dst_cid: u32,
    from_guest: bool,
) -> bool {
    &&& spec_valid_guest_cid(bound_cid)
    &&& if from_guest {
        src_cid == bound_cid && dst_cid == VMADDR_CID_HOST
    } else {
        src_cid == VMADDR_CID_HOST && dst_cid == bound_cid
    }
}

pub open spec fn spec_tier_hw_ok(
    tier: u8,
    has_userns: bool,
    has_seccomp: bool,
    has_landlock: bool,
    has_kvm: bool,
    has_vtl1: bool,
    has_tpm: bool,
) -> bool {
    if tier == TIER_ELYSIAN_NS {
        has_userns && has_seccomp && has_landlock
    } else if tier == TIER_ELYSIAN_MICROVM {
        has_kvm
    } else if tier == TIER_ELYSIAN_VTL1 {
        has_vtl1 && has_tpm
    } else {
        false
    }
}

pub open spec fn spec_tier_upgrade_allowed(
    cur: u8,
    target: u8,
    has_userns: bool,
    has_seccomp: bool,
    has_landlock: bool,
    has_kvm: bool,
    has_vtl1: bool,
    has_tpm: bool,
) -> bool {
    &&& target > cur
    &&& target <= TIER_ELYSIAN_VTL1
    &&& spec_tier_hw_ok(target, has_userns, has_seccomp, has_landlock, has_kvm, has_vtl1, has_tpm)
}

pub open spec fn spec_lifecycle_edge(cur: u8, next: u8) -> bool {
    ||| (cur == NESTED_STATE_IDLE && next == NESTED_STATE_ACTIVE_L1)
    ||| (cur == NESTED_STATE_ACTIVE_L1 && next == NESTED_STATE_ACTIVE_L2)
    ||| (cur == NESTED_STATE_ACTIVE_L2 && next == NESTED_STATE_ACTIVE_L1)
    ||| (cur == NESTED_STATE_ACTIVE_L1 && next == NESTED_STATE_TEARING_DOWN)
    ||| (cur == NESTED_STATE_ACTIVE_L2 && next == NESTED_STATE_TEARING_DOWN)
    ||| (cur == NESTED_STATE_TEARING_DOWN && next == NESTED_STATE_TORN_DOWN)
}

/// Depth above MAX_NESTED_DEPTH (L3+) is always rejected.
proof fn lemma_depth_above_max_rejected(depth: u8)
    requires
        depth > MAX_NESTED_DEPTH,
    ensures
        !spec_valid_depth(depth),
{
}

/// No child can ever spawn beneath an L2 guest.
proof fn lemma_l2_cannot_spawn_l3(
    p_mem: u64,
    p_cpu: u16,
    c_mem: u64,
    c_cpu: u16,
    c_depth: u8,
)
    ensures
        !spec_valid_child_quota(p_mem, p_cpu, MAX_NESTED_DEPTH, c_mem, c_cpu, c_depth),
{
}

/// Valid child quota strictly bounds memory, vCPUs, and depth relative to parent.
proof fn lemma_child_quota_bounded_by_parent(
    p_mem: u64,
    p_cpu: u16,
    p_depth: u8,
    c_mem: u64,
    c_cpu: u16,
    c_depth: u8,
)
    requires
        spec_valid_child_quota(p_mem, p_cpu, p_depth, c_mem, c_cpu, c_depth),
    ensures
        c_mem >= 1 && c_mem <= p_mem && p_mem <= MAX_GUEST_MEM_MIB,
        c_cpu >= 1 && c_cpu <= p_cpu && p_cpu <= MAX_GUEST_VCPUS,
        (c_depth as nat) == (p_depth as nat) + 1,
        c_depth <= MAX_NESTED_DEPTH,
{
}

/// NPT frame overlap relation is symmetric and disjointness implies strict separation.
proof fn lemma_npt_disjointness_symmetric_and_separated(b1: u64, c1: u64, b2: u64, c2: u64)
    requires
        spec_valid_frame_range(b1, c1),
        spec_valid_frame_range(b2, c2),
    ensures
        spec_frames_overlap(b1, c1, b2, c2) == spec_frames_overlap(b2, c2, b1, c1),
        !spec_frames_overlap(b1, c1, b2, c2) ==> (
            (b1 as nat) + (c1 as nat) <= (b2 as nat)
            || (b2 as nat) + (c2 as nat) <= (b1 as nat)
        ),
{
}

/// Direct guest-to-guest AF_VSOCK routing is unconditionally denied.
proof fn lemma_vsock_no_guest_to_guest(bound_cid: u32, src_cid: u32, dst_cid: u32)
    requires
        spec_valid_guest_cid(dst_cid),
    ensures
        !spec_vsock_route_allowed(bound_cid, src_cid, dst_cid, true),
{
}

/// A guest can never spoof the host CID (2) or any reserved CID (0, 1, u32::MAX).
proof fn lemma_vsock_no_host_or_reserved_spoof(bound_cid: u32, src_cid: u32, dst_cid: u32)
    requires
        src_cid == VMADDR_CID_HYPERVISOR
            || src_cid == VMADDR_CID_LOCAL
            || src_cid == VMADDR_CID_HOST
            || src_cid == VMADDR_CID_ANY,
    ensures
        !spec_vsock_route_allowed(bound_cid, src_cid, dst_cid, true),
{
}

/// Containment tier upgrades are strictly monotonic; downgrades and equal-tier no-ops fail.
proof fn lemma_tier_upgrade_no_downgrade(
    cur: u8,
    target: u8,
    has_userns: bool,
    has_seccomp: bool,
    has_landlock: bool,
    has_kvm: bool,
    has_vtl1: bool,
    has_tpm: bool,
)
    requires
        target <= cur,
    ensures
        !spec_tier_upgrade_allowed(
            cur,
            target,
            has_userns,
            has_seccomp,
            has_landlock,
            has_kvm,
            has_vtl1,
            has_tpm,
        ),
{
}

/// Upgrading to elysian-vtl1 requires both VBS/VTL1 and measured TPM attestation.
proof fn lemma_vtl1_requires_vbs_and_tpm(
    cur: u8,
    has_userns: bool,
    has_seccomp: bool,
    has_landlock: bool,
    has_kvm: bool,
    has_vtl1: bool,
    has_tpm: bool,
)
    requires
        spec_tier_upgrade_allowed(
            cur,
            TIER_ELYSIAN_VTL1,
            has_userns,
            has_seccomp,
            has_landlock,
            has_kvm,
            has_vtl1,
            has_tpm,
        ),
    ensures
        has_vtl1 && has_tpm,
{
}

/// TornDown is permanently terminal: no transition leaves NESTED_STATE_TORN_DOWN.
proof fn lemma_torn_down_is_terminal(next: u8)
    ensures
        !spec_lifecycle_edge(NESTED_STATE_TORN_DOWN, next),
{
}

/// TearingDown can only advance to TornDown and can never re-enter L1 or L2.
proof fn lemma_tearing_down_blocks_reentry(next: u8)
    requires
        spec_lifecycle_edge(NESTED_STATE_TEARING_DOWN, next),
    ensures
        next == NESTED_STATE_TORN_DOWN,
        next != NESTED_STATE_ACTIVE_L1,
        next != NESTED_STATE_ACTIVE_L2,
{
}

pub const IOPM_SIZE_BYTES: u64 = 12_288;
pub const MSRPM_SIZE_BYTES: u64 = 8_192;

pub open spec fn spec_frame_byte_end_ok(base: u64, count: u64) -> bool {
    &&& count > 0
    &&& (base as nat) + (count as nat) <= (u64::MAX as nat)
    &&& ((base as nat) + (count as nat)) * (NPT_FRAME_SIZE as nat) <= (u64::MAX as nat)
}

pub open spec fn spec_bitmap_disjoint(b1: u64, s1: u64, b2: u64, s2: u64) -> bool {
    ||| b1 == 0
    ||| b2 == 0
    ||| (
        (b1 as nat) + (s1 as nat) <= (u64::MAX as nat)
        && (b2 as nat) + (s2 as nat) <= (u64::MAX as nat)
        && ((b1 as nat) + (s1 as nat) <= (b2 as nat) || (b2 as nat) + (s2 as nat) <= (b1 as nat))
    )
}

/// Valid NPT byte-space bounds imply end * 4096 never overflows u64.
proof fn lemma_npt_byte_space_no_overflow(base: u64, count: u64)
    requires
        spec_frame_byte_end_ok(base, count),
    ensures
        ((base as nat) + (count as nat)) * (NPT_FRAME_SIZE as nat) <= (u64::MAX as nat),
{
}

/// Partial overlaps (+4 KiB or +8 KiB) within a 12 KiB IOPM are never disjoint.
proof fn lemma_iopm_partial_overlap_rejected(base: u64, offset: u64)
    requires
        base > 0,
        offset == 4096u64 || offset == 8192u64,
        (base as nat) + (offset as nat) + (IOPM_SIZE_BYTES as nat) <= (u64::MAX as nat),
    ensures
        !spec_bitmap_disjoint(base, IOPM_SIZE_BYTES, (base + offset) as u64, IOPM_SIZE_BYTES),
{
}

/// Partial overlap (+4 KiB) within an 8 KiB MSRPM is never disjoint.
proof fn lemma_msrpm_partial_overlap_rejected(base: u64)
    requires
        base > 0,
        (base as nat) + 4096 + (MSRPM_SIZE_BYTES as nat) <= (u64::MAX as nat),
    ensures
        !spec_bitmap_disjoint(base, MSRPM_SIZE_BYTES, (base + 4096u64) as u64, MSRPM_SIZE_BYTES),
{
}

/// Total NPT frame bytes bounded by GuestQuota never exceed MAX_GUEST_MEM_MIB * 1 MiB.
proof fn lemma_frames_sum_within_quota(total_pages: u64, quota_mib: u64)
    requires
        quota_mib >= 1 && quota_mib <= MAX_GUEST_MEM_MIB,
        (total_pages as nat) * (NPT_FRAME_SIZE as nat) <= (quota_mib as nat) * 1_048_576,
    ensures
        (total_pages as nat) * (NPT_FRAME_SIZE as nat) <= (MAX_GUEST_MEM_MIB as nat) * 1_048_576,
{
    assert((quota_mib as nat) * 1_048_576 <= (MAX_GUEST_MEM_MIB as nat) * 1_048_576) by (nonlinear_arith)
        requires quota_mib <= MAX_GUEST_MEM_MIB;
}

fn main() {}

} // verus!
