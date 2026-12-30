use vstd::prelude::*;

verus! {

pub spec const BPF_MAXINSNS: nat = 4096;
pub spec const SECCOMP_DATA_LEN: nat = 64;
pub spec const AUDIT_ARCH_X86_64: u32 = 0xC000_003Eu32;
pub spec const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7u32;
pub spec const X32_SYSCALL_BIT: u64 = 0x4000_0000u64;

pub spec const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000u32;
pub spec const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000u32;
pub spec const SECCOMP_RET_TRAP: u32 = 0x0003_0000u32;
pub spec const SECCOMP_RET_ERRNO: u32 = 0x0005_0000u32;
pub spec const SECCOMP_RET_USER_NOTIF: u32 = 0x7FC0_0000u32;
pub spec const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000u32;
pub spec const SECCOMP_RET_LOG: u32 = 0x7FFC_0000u32;
pub spec const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000u32;
pub spec const SECCOMP_RET_ACTION_FULL: u32 = 0xFFFF_0000u32;

/// Strict forward-only cBPF jump step: next PC is strictly greater than current PC and < len.
pub open spec fn spec_valid_forward_step(pc: nat, next_pc: nat, len: nat) -> bool {
    len > 0 && len <= BPF_MAXINSNS && pc < len && pc < next_pc && next_pc < len
}

pub proof fn lemma_forward_jumps_terminate(pc: nat, next_pc: nat, len: nat)
    requires
        spec_valid_forward_step(pc, next_pc, len),
    ensures
        len - next_pc < len - pc,
        len - pc <= BPF_MAXINSNS,
{
}

/// Valid `SeccompData` 32-bit word load: 4-byte aligned and within `SECCOMP_DATA_LEN`.
pub open spec fn spec_valid_seccomp_data_word(offset: nat) -> bool {
    offset % 4 == 0 && offset + 4 <= SECCOMP_DATA_LEN
}

pub proof fn lemma_seccomp_data_word_in_bounds(offset: nat)
    requires
        spec_valid_seccomp_data_word(offset),
    ensures
        offset < SECCOMP_DATA_LEN,
        offset + 4 <= SECCOMP_DATA_LEN,
        offset <= 60,
{
}

/// Privilege rank: lower is more restrictive.
pub open spec fn spec_action_rank(raw: u32) -> nat {
    let action = raw & SECCOMP_RET_ACTION_FULL;
    if action == SECCOMP_RET_KILL_PROCESS {
        0
    } else if action == SECCOMP_RET_KILL_THREAD {
        1
    } else if action == SECCOMP_RET_TRAP {
        2
    } else if action == SECCOMP_RET_ERRNO {
        3
    } else if action == SECCOMP_RET_USER_NOTIF {
        4
    } else if action == SECCOMP_RET_TRACE {
        5
    } else if action == SECCOMP_RET_LOG {
        6
    } else if action == SECCOMP_RET_ALLOW {
        7
    } else {
        0
    }
}

pub open spec fn spec_stack_results(a: u32, b: u32) -> u32 {
    let ra = spec_action_rank(a);
    let rb = spec_action_rank(b);
    if ra < rb {
        a
    } else if rb < ra {
        b
    } else if a <= b {
        a
    } else {
        b
    }
}

pub proof fn lemma_stack_results_monotone(a: u32, b: u32)
    ensures
        spec_action_rank(spec_stack_results(a, b)) <= spec_action_rank(a),
        spec_action_rank(spec_stack_results(a, b)) <= spec_action_rank(b),
        (spec_action_rank(a) < spec_action_rank(b)) ==> spec_stack_results(a, b) == a,
        (spec_action_rank(b) < spec_action_rank(a)) ==> spec_stack_results(a, b) == b,
{
}

pub open spec fn spec_validate_abi_syscall(
    expected_arch: u32,
    raw_arch: u32,
    raw_nr: u64,
) -> Option<u32> {
    if expected_arch != AUDIT_ARCH_X86_64 && expected_arch != AUDIT_ARCH_AARCH64 {
        None
    } else if raw_arch != expected_arch {
        None
    } else if raw_nr > 0xFFFF_FFFFu64 {
        None
    } else if (raw_nr & X32_SYSCALL_BIT) != 0u64 {
        None
    } else {
        Some(raw_nr as u32)
    }
}

pub proof fn lemma_abi_guard_rejects_x32_and_upper_bits(
    expected_arch: u32,
    raw_arch: u32,
    raw_nr: u64,
)
    ensures
        (raw_arch != expected_arch) ==> spec_validate_abi_syscall(expected_arch, raw_arch, raw_nr).is_none(),
        (raw_nr > 0xFFFF_FFFFu64) ==> spec_validate_abi_syscall(expected_arch, raw_arch, raw_nr).is_none(),
        ((raw_nr & X32_SYSCALL_BIT) != 0u64) ==> spec_validate_abi_syscall(expected_arch, raw_arch, raw_nr).is_none(),
        spec_validate_abi_syscall(expected_arch, raw_arch, raw_nr).is_some() ==> (
            raw_arch == expected_arch
            && raw_nr <= 0xFFFF_FFFFu64
            && (raw_nr & X32_SYSCALL_BIT) == 0u64
        ),
{
}

} // verus!
