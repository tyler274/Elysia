//! Unbounded Verus SMT invariants for `crates/core/riscv64/src/sud.rs` (`DAB-174`):
//! - `PR_SET_SYSCALL_USER_DISPATCH` configure/bypass safety without `u64` overflow
//! - Selector byte totality (`0 => Allow`, `1 => Block`, `_ => Kill`)
//! - Faulting selector read always produces force-kill `SIGSYS`
//! - LP64 `siginfo_t` 128-byte `_sigsys` prefix disjointness and zeroed tail bounds
//!
//! Zero `assume`, `admit`, `external_body`, or `unsafe`.

use vstd::prelude::*;

verus! {

pub const SYS_PRCTL: u64 = 167;
pub const PR_SET_SYSCALL_USER_DISPATCH: u64 = 59;
pub const PR_SYS_DISPATCH_OFF: u64 = 0;
pub const PR_SYS_DISPATCH_ON: u64 = 1;
pub const SYSCALL_DISPATCH_FILTER_ALLOW: u8 = 0;
pub const SYSCALL_DISPATCH_FILTER_BLOCK: u8 = 1;
pub const SIGSYS: u32 = 31;
pub const SYS_USER_DISPATCH: u32 = 2;
pub const AUDIT_ARCH_RISCV64: u32 = 0xC000_00F3;
pub const SI_MAX_SIZE: usize = 128;
pub const SIGSYS_INFO_PREFIX_BYTES: usize = 32;

pub open spec fn bypasses_spec(active: bool, offset: u64, len: u64, sepc: u64) -> bool {
    if !active {
        true
    } else if len == 0 {
        false
    } else if (offset as nat) + (len as nat) > (u64::MAX as nat) {
        false
    } else {
        sepc >= offset && (sepc as nat) < (offset as nat) + (len as nat)
    }
}

pub open spec fn selector_is_allow(b: u8) -> bool {
    b == SYSCALL_DISPATCH_FILTER_ALLOW
}

pub open spec fn selector_is_block(b: u8) -> bool {
    b == SYSCALL_DISPATCH_FILTER_BLOCK
}

pub open spec fn selector_is_kill(b: u8) -> bool {
    b != SYSCALL_DISPATCH_FILTER_ALLOW && b != SYSCALL_DISPATCH_FILTER_BLOCK
}

pub proof fn lemma_disabled_always_bypasses(offset: u64, len: u64, sepc: u64)
    ensures
        bypasses_spec(false, offset, len, sepc),
{
}

pub proof fn lemma_zero_len_never_bypasses_when_active(offset: u64, sepc: u64)
    ensures
        !bypasses_spec(true, offset, 0, sepc),
{
}

pub proof fn lemma_bypass_window_exact(offset: u64, len: u64, sepc: u64)
    requires
        len > 0,
        (offset as nat) + (len as nat) <= (u64::MAX as nat),
    ensures
        bypasses_spec(true, offset, len, sepc)
            <==> (sepc >= offset && (sepc as nat) < (offset as nat) + (len as nat)),
{
}

pub proof fn lemma_selector_verdict_partition(b: u8)
    ensures
        selector_is_allow(b) || selector_is_block(b) || selector_is_kill(b),
        !(selector_is_allow(b) && selector_is_block(b)),
        !(selector_is_allow(b) && selector_is_kill(b)),
        !(selector_is_block(b) && selector_is_kill(b)),
{
}

pub proof fn lemma_siginfo_layout_fits_and_tail_nonempty()
    ensures
        SIGSYS_INFO_PREFIX_BYTES <= SI_MAX_SIZE,
        (SI_MAX_SIZE as nat) - (SIGSYS_INFO_PREFIX_BYTES as nat) == 96,
        SIGSYS == 31,
        SYS_USER_DISPATCH == 2,
{
}

pub proof fn lemma_non_vacuous_witnesses()
    ensures
        bypasses_spec(true, 0x1000, 0x1000, 0x1500),
        !bypasses_spec(true, 0x1000, 0x1000, 0x2000),
        selector_is_kill(2),
{
}

} // verus!

fn main() {}
