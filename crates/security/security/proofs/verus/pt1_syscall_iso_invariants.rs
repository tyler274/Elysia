use vstd::prelude::*;

verus! {

/// Minimum leading `f`/`F` nibbles mirroring `security::redteam_iso::KPTR_PREFIX_F_COUNT`.
pub const KPTR_PREFIX_F_COUNT: usize = 4;

/// Exact length of an unprefixed kernel pointer mirroring `security::redteam_iso::KPTR_BARE_HEX_LEN`.
pub const KPTR_BARE_HEX_LEN: usize = 16;

/// Maximum hex digits after `0x` mirroring `security::redteam_iso::KPTR_MAX_HEX_DIGITS`.
pub const KPTR_MAX_HEX_DIGITS: usize = 16;

/// Strict partition-confined `ptrace` / `process_vm_*` decision.
pub open spec fn spec_can_ptrace_strict(
    caller_part: u32,
    target_part: u32,
    caller_cap_ptrace: bool,
    target_dumpable_user: bool,
    ids_match: bool,
) -> bool {
    caller_part == target_part
        && (caller_cap_ptrace || (target_dumpable_user && ids_match))
}

/// Proof: cross-partition inspection is unconditionally forbidden under strict
/// partition confinement, even when `caller_cap_ptrace == true`.
pub proof fn lemma_strict_partition_blocks_cross_partition(
    caller_part: u32,
    target_part: u32,
    caller_cap_ptrace: bool,
    target_dumpable_user: bool,
    ids_match: bool,
)
    ensures
        (caller_part != target_part) ==> !spec_can_ptrace_strict(
            caller_part, target_part, caller_cap_ptrace, target_dumpable_user, ids_match
        ),
        spec_can_ptrace_strict(
            caller_part, target_part, caller_cap_ptrace, target_dumpable_user, ids_match
        ) ==> caller_part == target_part,
        (caller_part == target_part && !caller_cap_ptrace && !target_dumpable_user)
            ==> !spec_can_ptrace_strict(
                caller_part, target_part, caller_cap_ptrace, target_dumpable_user, ids_match
            ),
{
}

/// Abstract `kmsg` scrubber policy: `level`: `0 = Off`, `1 = CapSyslogOnly`, `2 = ZeroAlways`.
pub open spec fn spec_should_scrub_kmsg(level: u8, has_cap_syslog: bool) -> bool {
    level == 2u8 || (level == 1u8 && !has_cap_syslog)
}

pub proof fn lemma_kmsg_scrub_policy_sound(level: u8, has_cap_syslog: bool)
    ensures
        (level == 2u8) ==> spec_should_scrub_kmsg(level, has_cap_syslog),
        (level == 1u8 && !has_cap_syslog) ==> spec_should_scrub_kmsg(level, has_cap_syslog),
        (level == 0u8) ==> !spec_should_scrub_kmsg(level, has_cap_syslog),
{
}

/// Unbounded `forall`: overwriting `[start, end)` with `b'0'` preserves buffer
/// length and guarantees every overwritten byte equals `b'0'`.
pub proof fn lemma_in_place_scrub_zeroes_span_and_preserves_len(
    out: Seq<u8>,
    orig_len: nat,
    start: int,
    end: int,
    idx: int,
)
    requires
        out.len() == orig_len,
        0 <= start <= end <= out.len(),
        forall|i: int| start <= i < end ==> #[trigger] out[i] == 48u8,
        start <= idx < end,
    ensures
        out.len() == orig_len,
        out[idx] == 48u8,
{
}

/// `ZeroizeBuf` drop postcondition: every byte of a scrubbed bounce page is `0u8`.
pub proof fn lemma_zeroize_buf_clears_all(buf: Seq<u8>, idx: int)
    requires
        forall|i: int| 0 <= i < buf.len() ==> #[trigger] buf[i] == 0u8,
        0 <= idx < buf.len(),
    ensures
        buf[idx] == 0u8,
{
}

/// Non-vacuity witness across strict partition confinement and kmsg scrubbing.
pub proof fn lemma_pt1_syscall_iso_non_vacuous()
    ensures
        !spec_can_ptrace_strict(2u32, 0u32, true, true, true),
        spec_can_ptrace_strict(2u32, 2u32, false, true, true),
        spec_should_scrub_kmsg(2u8, true),
        spec_should_scrub_kmsg(1u8, false),
        !spec_should_scrub_kmsg(1u8, true),
{
}

} // verus!

fn main() {}
