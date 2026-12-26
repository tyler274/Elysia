//! Unbounded Verus invariants for PT-1 follow-up (`DAB-1164`, `DAB-1159`):
//! strict partition-first `ptrace` isolation (`CWE-863`) and fail-closed
//! `/proc/kdebug` authorization (`CWE-200`).
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub mod pt1_followup_ptrace_kdebug_invariants {
    use vstd::prelude::*;

    pub const KDEBUG_DENY: u8 = 0;
    pub const KDEBUG_SELF_PART_ONLY: u8 = 1;
    pub const KDEBUG_FULL: u8 = 2;

    pub open spec fn ptrace_allowed(
        caller_part: u32,
        target_part: u32,
        cap_sys_ptrace: bool,
        same_creds: bool,
        dumpable_user: bool,
    ) -> bool {
        caller_part == target_part
            && (cap_sys_ptrace || (dumpable_user && same_creds))
    }

    pub open spec fn kdebug_access_spec(
        part_id: u32,
        cap_syslog: bool,
        cap_sys_admin: bool,
    ) -> u8 {
        if !(cap_syslog || cap_sys_admin) {
            KDEBUG_DENY
        } else if part_id == 0u32 {
            KDEBUG_FULL
        } else {
            KDEBUG_SELF_PART_ONLY
        }
    }

    pub proof fn lemma_ptrace_partition_first_blocks_even_with_cap(
        caller_part: u32,
        target_part: u32,
        cap_sys_ptrace: bool,
        same_creds: bool,
        dumpable_user: bool,
    )
        requires
            caller_part != target_part,
        ensures
            !ptrace_allowed(caller_part, target_part, cap_sys_ptrace, same_creds, dumpable_user),
    {
        assert(caller_part != target_part);
    }

    pub proof fn lemma_kdebug_full_requires_root_and_cap(
        part_id: u32,
        cap_syslog: bool,
        cap_sys_admin: bool,
    )
        ensures
            kdebug_access_spec(part_id, cap_syslog, cap_sys_admin) == KDEBUG_FULL
                <==> (part_id == 0u32 && (cap_syslog || cap_sys_admin)),
            (!(cap_syslog || cap_sys_admin))
                ==> kdebug_access_spec(part_id, cap_syslog, cap_sys_admin) == KDEBUG_DENY,
            (part_id != 0u32 && (cap_syslog || cap_sys_admin))
                ==> kdebug_access_spec(part_id, cap_syslog, cap_sys_admin) == KDEBUG_SELF_PART_ONLY,
    {
        if !(cap_syslog || cap_sys_admin) {
            assert(kdebug_access_spec(part_id, cap_syslog, cap_sys_admin) == KDEBUG_DENY);
        } else if part_id == 0u32 {
            assert(kdebug_access_spec(part_id, cap_syslog, cap_sys_admin) == KDEBUG_FULL);
        } else {
            assert(kdebug_access_spec(part_id, cap_syslog, cap_sys_admin) == KDEBUG_SELF_PART_ONLY);
        }
    }

    pub proof fn lemma_ptrace_reflexive_on_equal_partition_with_cap(
        part: u32,
        same_creds: bool,
        dumpable_user: bool,
    )
        ensures
            ptrace_allowed(part, part, true, same_creds, dumpable_user),
    {
        assert(part == part);
    }
}

fn main() {}

} // verus!
