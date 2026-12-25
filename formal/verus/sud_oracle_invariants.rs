//! Verus formal invariants for Wave 57 Track 57B (`DAB-166`):
//! - Syscall User Dispatch (SUD) exclusive/inclusive wrapping bypass equivalence.
//! - Selector memory access fail-closed rules (`Unmapped`/`Unreadable` -> `SIGSEGV`,
//!   `0` -> run, `1` -> dispatch or force-kill, `2..=255` -> `SIGSYS` kill).
//! - Default `rt_sigreturn` trampoline bypass uniqueness on `x86_64` and `aarch64`.
//! - Return PC canonicality (rejecting kernel-half PCs except `aarch64` vDSO page).

use vstd::prelude::*;

verus! {

pub const SIGSYS_SIGNUM: i32 = 31;
pub const SIGSYS_PREFIX_BYTES: usize = 32;
pub const X86_64_SYS_RT_SIGRETURN: u64 = 15;
pub const ARM64_SYS_RT_SIGRETURN: u64 = 0x8b;
pub const X86_64_SIGTRAMP_RET_VA: u64 = 0x0000_7f00_0000_0007;
pub const ARM64_VDSO_BASE_VA: u64 = 0xffff_8100_0000_0000;
pub const ARM64_VDSO_PAGE_SIZE: u64 = 4096;
pub const ARM64_VDSO_RET_VA: u64 = 0xffff_8100_0000_0008;
pub const USER_VA_MAX: u64 = 0x0000_7fff_ffff_f000;

pub open spec fn spec_in_range(ip: u64, offset: u64, len: u64) -> bool {
    ip >= offset && ip < offset + len
}

pub open spec fn spec_wrap_bypass(ip: u64, stored_offset: u64, stored_len: u64) -> bool {
    let diff = ((ip as int - stored_offset as int) % 0x1_0000_0000_0000_0000int) as u64;
    diff < stored_len
}

pub proof fn lemma_sud_exclusive_bypass_exact(ip: u64, offset: u64, len: u64)
    requires
        offset as int + len as int <= u64::MAX as int,
    ensures
        spec_wrap_bypass(ip, offset, len) <==> spec_in_range(ip, offset, len),
{
    let m: int = 0x1_0000_0000_0000_0000int;
    if ip >= offset {
        let d: int = ip as int - offset as int;
        assert(d >= 0);
        assert(d < m);
        assert(d % m == d);
    } else {
        let d: int = ip as int - offset as int;
        assert(d > -m);
        assert(d < 0);
        assert(d % m == m + d);
        assert(m + d >= len as int);
    }
}

pub proof fn lemma_sud_inclusive_bypass_exact(ip: u64, offset: u64, len: u64)
    requires
        len > 0,
        offset as int + len as int <= u64::MAX as int,
    ensures
        spec_wrap_bypass(ip, (offset + len) as u64, (0x1_0000_0000_0000_0000int - len as int) as u64)
            <==> !spec_in_range(ip, offset, len),
{
    let m: int = 0x1_0000_0000_0000_0000int;
    let end: int = offset as int + len as int;
    let inv_len: int = m - len as int;
    if ip >= end {
        let d: int = ip as int - end;
        assert(d >= 0);
        assert(d < inv_len);
        assert(d % m == d);
    } else if ip < offset {
        let d: int = ip as int - end;
        assert(d > -m);
        assert(d < -(len as int));
        assert(d % m == m + d);
        assert(m + d < inv_len);
    } else {
        let d: int = ip as int - end;
        assert(d >= -(len as int));
        assert(d < 0);
        assert(d % m == m + d);
        assert(m + d >= inv_len);
    }
}

pub open spec fn spec_selector_verdict(tag: u8, byte: u8, blocked: bool, ignored: bool) -> u8 {
    // 0 = Run, 1 = DispatchSigsys, 2 = KillSigsys, 3 = KillSigsegv
    if tag != 0 {
        3
    } else if byte == 0 {
        0
    } else if byte == 1 {
        if blocked || ignored { 2 } else { 1 }
    } else {
        2
    }
}

pub proof fn lemma_sud_selector_fails_closed(tag: u8, byte: u8, blocked: bool, ignored: bool)
    ensures
        tag != 0 ==> spec_selector_verdict(tag, byte, blocked, ignored) == 3,
        tag == 0 && byte >= 2 ==> spec_selector_verdict(tag, byte, blocked, ignored) == 2,
        tag == 0 && byte == 1 && (blocked || ignored)
            ==> spec_selector_verdict(tag, byte, blocked, ignored) == 2,
        spec_selector_verdict(tag, byte, blocked, ignored) == 0
            ==> (tag == 0 && byte == 0),
        spec_selector_verdict(tag, byte, blocked, ignored) == 1
            ==> (tag == 0 && byte == 1 && !blocked && !ignored),
{
}

pub open spec fn spec_is_default_sigtramp(is_arm64: bool, nr: u64, ip: u64) -> bool {
    if is_arm64 {
        nr == ARM64_SYS_RT_SIGRETURN && ip == ARM64_VDSO_RET_VA
    } else {
        nr == X86_64_SYS_RT_SIGRETURN && ip == X86_64_SIGTRAMP_RET_VA
    }
}

pub proof fn lemma_sud_sigtramp_bypass_unique(is_arm64: bool, nr: u64, ip: u64)
    ensures
        !is_arm64 && nr != X86_64_SYS_RT_SIGRETURN ==> !spec_is_default_sigtramp(is_arm64, nr, ip),
        !is_arm64 && ip != X86_64_SIGTRAMP_RET_VA ==> !spec_is_default_sigtramp(is_arm64, nr, ip),
        is_arm64 && nr != ARM64_SYS_RT_SIGRETURN ==> !spec_is_default_sigtramp(is_arm64, nr, ip),
        is_arm64 && ip != ARM64_VDSO_RET_VA ==> !spec_is_default_sigtramp(is_arm64, nr, ip),
{
}

pub open spec fn spec_valid_return_pc(is_arm64: bool, pc: u64) -> bool {
    if pc < USER_VA_MAX {
        true
    } else {
        is_arm64 && pc >= ARM64_VDSO_BASE_VA && pc < ARM64_VDSO_BASE_VA + ARM64_VDSO_PAGE_SIZE
    }
}

pub proof fn lemma_sud_return_pc_rejects_kernel(is_arm64: bool, pc: u64)
    ensures
        !is_arm64 && pc >= USER_VA_MAX ==> !spec_valid_return_pc(is_arm64, pc),
        is_arm64 && pc >= USER_VA_MAX && pc < ARM64_VDSO_BASE_VA
            ==> !spec_valid_return_pc(is_arm64, pc),
        is_arm64 && pc >= ARM64_VDSO_BASE_VA + ARM64_VDSO_PAGE_SIZE
            ==> !spec_valid_return_pc(is_arm64, pc),
{
}

} // verus!
