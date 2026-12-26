// Standalone Verus specification and proof model for `elysia-cpu-hotplug`
// (Wave 83 Track 83A, Refs DAB-1428). Zero escapes (`assume`/`admit`/`external_body`).

use vstd::prelude::*;

verus! {

pub spec const MAX_HOTPLUG_CPUS: usize = 64;
pub spec const BOOT_CPU_ID: usize = 0;
pub spec const MADT_CPU_ENABLED: u32 = 1u32;
pub spec const MADT_CPU_ONLINE_CAPABLE: u32 = 2u32;
pub spec const MPIDR_AFFINITY_MASK: u64 = 0x00FF_00FF_FFFFu64;

#[derive(PartialEq, Eq)]
pub enum CpuState {
    Absent,
    PresentOffline,
    Starting,
    Online,
    Draining,
    Quiesced,
    Parked,
    Faulted,
}

pub open spec fn is_valid_transition(from: CpuState, to: CpuState) -> bool {
    match (from, to) {
        (CpuState::Absent, CpuState::PresentOffline) => true,
        (CpuState::PresentOffline, CpuState::Starting) => true,
        (CpuState::Parked, CpuState::Starting) => true,
        (CpuState::Starting, CpuState::Online) => true,
        (CpuState::Starting, CpuState::Parked) => true,
        (CpuState::Starting, CpuState::Faulted) => true,
        (CpuState::Online, CpuState::Draining) => true,
        (CpuState::Draining, CpuState::Quiesced) => true,
        (CpuState::Draining, CpuState::Online) => true,
        (CpuState::Quiesced, CpuState::Parked) => true,
        (CpuState::Quiesced, CpuState::Faulted) => true,
        _ => false,
    }
}

pub open spec fn masks_invariant_ok(present: u64, online: u64, draining: u64) -> bool {
    (online & !present) == 0u64
        && (draining & !online) == 0u64
        && online != 0u64
}

pub open spec fn can_begin_offline(
    present: u64,
    online: u64,
    draining: u64,
    victim: usize,
) -> bool {
    if victim >= MAX_HOTPLUG_CPUS {
        false
    } else if victim == BOOT_CPU_ID {
        false
    } else {
        let bit = 1u64 << (victim as u64);
        (online & !present) == 0u64
            && (online & bit) != 0u64
            && (draining & bit) == 0u64
            && (online & !draining & !bit) != 0u64
    }
}

pub open spec fn can_begin_online(
    present: u64,
    online: u64,
    draining: u64,
    cpu: usize,
) -> bool {
    if cpu >= MAX_HOTPLUG_CPUS {
        false
    } else {
        let bit = 1u64 << (cpu as u64);
        (online & !present) == 0u64
            && (present & bit) != 0u64
            && (online & bit) == 0u64
            && (draining & bit) == 0u64
    }
}

pub open spec fn is_eligible_target(
    online: u64,
    draining: u64,
    victim: usize,
    target: usize,
) -> bool {
    if victim >= MAX_HOTPLUG_CPUS || target >= MAX_HOTPLUG_CPUS || target == victim {
        false
    } else {
        let bit = 1u64 << (target as u64);
        (online & bit) != 0u64 && (draining & bit) == 0u64
    }
}

pub open spec fn madt_present(flags: u32) -> bool {
    (flags & MADT_CPU_ENABLED) != 0u32 || (flags & MADT_CPU_ONLINE_CAPABLE) != 0u32
}

pub open spec fn mask_mpidr_affinity(mpidr: u64) -> u64 {
    mpidr & MPIDR_AFFINITY_MASK
}

pub proof fn lemma_absent_cannot_jump_to_online()
    ensures
        !is_valid_transition(CpuState::Absent, CpuState::Online),
        !is_valid_transition(CpuState::Parked, CpuState::Draining),
{
}

pub proof fn lemma_faulted_is_terminal(to: CpuState)
    ensures
        !is_valid_transition(CpuState::Faulted, to),
{
}

pub proof fn lemma_boot_cpu_cannot_offline(present: u64, online: u64, draining: u64)
    ensures
        !can_begin_offline(present, online, draining, BOOT_CPU_ID),
{
}

pub proof fn lemma_offline_preserves_invariants(
    present: u64,
    online: u64,
    draining: u64,
    victim: usize,
)
    requires
        masks_invariant_ok(present, online, draining),
        can_begin_offline(present, online, draining, victim),
    ensures
        victim != BOOT_CPU_ID,
        victim < MAX_HOTPLUG_CPUS,
        masks_invariant_ok(present, online, draining | (1u64 << (victim as u64))),
        (online & !(draining | (1u64 << (victim as u64)))) != 0u64,
{
    let shift = victim as u64;
    let bit = 1u64 << shift;
    assert((bit & !online) == 0u64) by (bit_vector)
        requires
            shift < 64u64,
            bit == (1u64 << shift),
            (online & bit) != 0u64,
    ;
    assert(((draining | bit) & !online) == 0u64) by (bit_vector)
        requires
            (draining & !online) == 0u64,
            (bit & !online) == 0u64,
    ;
    assert((online & !(draining | bit)) == (online & !draining & !bit)) by (bit_vector);
}

pub proof fn lemma_finish_offline_preserves_invariants(
    present: u64,
    online: u64,
    draining: u64,
    victim: usize,
)
    requires
        masks_invariant_ok(present, online, draining),
        victim < MAX_HOTPLUG_CPUS,
        victim != BOOT_CPU_ID,
        (draining & (1u64 << (victim as u64))) != 0u64,
        (online & !(1u64 << (victim as u64))) != 0u64,
    ensures
        masks_invariant_ok(
            present,
            online & !(1u64 << (victim as u64)),
            draining & !(1u64 << (victim as u64)),
        ),
{
    let bit = 1u64 << (victim as u64);
    assert(((online & !bit) & !present) == 0u64) by (bit_vector)
        requires
            (online & !present) == 0u64,
    ;
    assert(((draining & !bit) & !(online & !bit)) == 0u64) by (bit_vector)
        requires
            (draining & !online) == 0u64,
    ;
}

pub proof fn lemma_finish_online_preserves_invariants(
    present: u64,
    online: u64,
    draining: u64,
    cpu: usize,
)
    requires
        masks_invariant_ok(present, online, draining),
        can_begin_online(present, online, draining, cpu),
    ensures
        masks_invariant_ok(present, online | (1u64 << (cpu as u64)), draining),
{
    let shift = cpu as u64;
    let bit = 1u64 << shift;
    assert((bit & !present) == 0u64) by (bit_vector)
        requires
            shift < 64u64,
            bit == (1u64 << shift),
            (present & bit) != 0u64,
    ;
    assert(((online | bit) & !present) == 0u64) by (bit_vector)
        requires
            (online & !present) == 0u64,
            (bit & !present) == 0u64,
    ;
    assert((draining & !(online | bit)) == 0u64) by (bit_vector)
        requires
            (draining & !online) == 0u64,
    ;
    assert((online | bit) != 0u64) by (bit_vector)
        requires
            online != 0u64,
    ;
}

pub proof fn lemma_abort_offline_preserves_invariants(
    present: u64,
    online: u64,
    draining: u64,
    victim: usize,
)
    requires
        masks_invariant_ok(present, online, draining),
        victim < MAX_HOTPLUG_CPUS,
    ensures
        masks_invariant_ok(present, online, draining & !(1u64 << (victim as u64))),
{
    let bit = 1u64 << (victim as u64);
    assert(((draining & !bit) & !online) == 0u64) by (bit_vector)
        requires
            (draining & !online) == 0u64,
    ;
}

pub proof fn lemma_madt_flags_sound(flags: u32)
    ensures
        madt_present(flags) <==> ((flags & 0x3u32) != 0u32),
{
    assert(((flags & 1u32) != 0u32 || (flags & 2u32) != 0u32) <==> ((flags & 3u32) != 0u32))
        by (bit_vector);
}

pub proof fn lemma_mpidr_mask_idempotent(mpidr: u64)
    ensures
        mask_mpidr_affinity(mask_mpidr_affinity(mpidr)) == mask_mpidr_affinity(mpidr),
        (mask_mpidr_affinity(mpidr) & !MPIDR_AFFINITY_MASK) == 0u64,
{
    assert(((mpidr & 0x00FF_00FF_FFFFu64) & 0x00FF_00FF_FFFFu64) == (mpidr & 0x00FF_00FF_FFFFu64))
        by (bit_vector);
    assert(((mpidr & 0x00FF_00FF_FFFFu64) & !0x00FF_00FF_FFFFu64) == 0u64) by (bit_vector);
}

pub proof fn lemma_target_not_victim(online: u64, draining: u64, victim: usize, target: usize)
    requires
        is_eligible_target(online, draining, victim, target),
    ensures
        target != victim,
        target < MAX_HOTPLUG_CPUS,
{
}

pub proof fn lemma_register_present_preserves_invariants(
    present: u64,
    online: u64,
    draining: u64,
    cpu: usize,
)
    requires
        masks_invariant_ok(present, online, draining),
        cpu < MAX_HOTPLUG_CPUS,
    ensures
        masks_invariant_ok(present | (1u64 << (cpu as u64)), online, draining),
{
    let bit = 1u64 << (cpu as u64);
    assert((online & !(present | bit)) == 0u64) by (bit_vector)
        requires
            (online & !present) == 0u64,
    ;
}

pub proof fn lemma_online_rollback_sequence()
    ensures
        is_valid_transition(CpuState::Absent, CpuState::PresentOffline),
        is_valid_transition(CpuState::PresentOffline, CpuState::Starting),
        is_valid_transition(CpuState::Starting, CpuState::Parked),
        is_valid_transition(CpuState::Parked, CpuState::Starting),
        is_valid_transition(CpuState::Starting, CpuState::Online),
        is_valid_transition(CpuState::Online, CpuState::Draining),
        is_valid_transition(CpuState::Draining, CpuState::Online),
        is_valid_transition(CpuState::Draining, CpuState::Quiesced),
        is_valid_transition(CpuState::Quiesced, CpuState::Parked),
{
}

} // verus!

fn main() {}
