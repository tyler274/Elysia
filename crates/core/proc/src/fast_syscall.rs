//! Pure-safe classification and security-invariant guards for the synchronous
//! `x86_64` syscall fast path.
//!
//! Only trivial, non-blocking, read-only identity getters are eligible, and
//! every security, tracing, signal, exit, namespace, recovery, scheduling, and
//! `sysretq` precondition must hold before skipping the full async dispatcher.

/// Linux `x86_64` syscall numbers eligible for the synchronous fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FastPathSyscall {
    /// `getpid(2)` (`nr = 39`).
    GetPid,
    /// `getuid(2)` (`nr = 102`).
    GetUid,
    /// `getgid(2)` (`nr = 104`).
    GetGid,
    /// `geteuid(2)` (`nr = 107`).
    GetEuid,
    /// `getegid(2)` (`nr = 108`).
    GetEgid,
    /// `getppid(2)` (`nr = 110`).
    GetPpid,
    /// `getpgrp(2)` (`nr = 111`) or `getpgid(0)` (`nr = 121`, `arg1 = 0`).
    GetPgrp,
    /// `getsid(0)` (`nr = 124`, `arg1 = 0`).
    GetSid,
    /// `sched_getscheduler(0)` (`nr = 145`, `arg1 = 0`).
    SchedGetScheduler,
    /// `gettid(2)` (`nr = 186`).
    GetTid,
}

/// Classifies an exact 64-bit Linux `x86_64` syscall number.
///
/// Matching on the full `u64` rejects `__X32_SYSCALL_BIT` and upper-32-bit
/// aliasing so non-canonical numbers always fall through to the slow path.
#[must_use]
pub const fn classify_x86_64_fast_syscall(nr: u64) -> Option<FastPathSyscall> {
    match nr {
        39 => Some(FastPathSyscall::GetPid),
        102 => Some(FastPathSyscall::GetUid),
        104 => Some(FastPathSyscall::GetGid),
        107 => Some(FastPathSyscall::GetEuid),
        108 => Some(FastPathSyscall::GetEgid),
        110 => Some(FastPathSyscall::GetPpid),
        186 => Some(FastPathSyscall::GetTid),
        _ => None,
    }
}

/// Classifies an exact 64-bit Linux `x86_64` syscall number and full 64-bit `arg1` (`rdi`).
///
/// Self-query variants (`getpgid(0)`, `getsid(0)`, `sched_getscheduler(0)`) require
/// `arg1 == 0` across all 64 bits; any non-zero value falls through to the slow path.
#[must_use]
pub const fn classify_x86_64_fast_syscall_with_arg(nr: u64, arg1: u64) -> Option<FastPathSyscall> {
    match (nr, arg1) {
        (111, _) | (121, 0) => Some(FastPathSyscall::GetPgrp),
        (124, 0) => Some(FastPathSyscall::GetSid),
        (145, 0) => Some(FastPathSyscall::SchedGetScheduler),
        _ => classify_x86_64_fast_syscall(nr),
    }
}

/// Snapshot of every guard flag required before entering the fast path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FastPathGuardState {
    /// Syscall User Dispatch (`PR_SET_SYSCALL_USER_DISPATCH`) is armed.
    pub sud_armed: bool,
    /// A `ptrace(2)` tracer is attached to this task.
    pub ptrace_active: bool,
    /// Active seccomp mode (`0` = disabled, `1` = strict, `2` = filter).
    pub seccomp_mode: u8,
    /// The scheduler requested a voluntary yield / preemption.
    pub yield_requested: bool,
    /// A task- or process-directed signal is pending (even if masked).
    pub has_pending_signals: bool,
    /// The work item is finished or the thread group is exiting.
    pub exiting: bool,
    /// A fault-recovery context is pending restoration.
    pub has_recovered_ctx: bool,
    /// Runtime `--trace-syscalls` logging is enabled.
    pub trace_syscalls: bool,
    /// Task belongs to a non-root PID namespace requiring ID translation.
    pub has_pid_ns: bool,
    /// Current task is a CPU idle task.
    pub is_idle: bool,
    /// Saved register frame satisfies all hardware `sysretq` preconditions.
    pub can_sysret: bool,
}

/// Returns `true` only when every security, lifecycle, scheduling, and
/// `sysretq` precondition is satisfied.
#[must_use]
pub const fn can_use_fast_path(state: FastPathGuardState) -> bool {
    !state.sud_armed
        && !state.ptrace_active
        && state.seccomp_mode == 0
        && !state.yield_requested
        && !state.has_pending_signals
        && !state.exiting
        && !state.has_recovered_ctx
        && !state.trace_syscalls
        && !state.has_pid_ns
        && !state.is_idle
        && state.can_sysret
}

/// Checks Intel/AMD `sysretq` safety preconditions for a saved Ring-3 frame.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub const fn is_sysret_safe(
    rip: u64,
    rcx: u64,
    rflags: u64,
    r11: u64,
    cs: u64,
    ss: u64,
    user_cs: u64,
    user_ds: u64,
    rflags_tf: u64,
    user_va_limit: u64,
) -> bool {
    rip == rcx
        && rflags == r11
        && cs == user_cs
        && ss == user_ds
        && (rflags & rflags_tf) == 0
        && rip < user_va_limit
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean_state() -> FastPathGuardState {
        FastPathGuardState {
            sud_armed: false,
            ptrace_active: false,
            seccomp_mode: 0,
            yield_requested: false,
            has_pending_signals: false,
            exiting: false,
            has_recovered_ctx: false,
            trace_syscalls: false,
            has_pid_ns: false,
            is_idle: false,
            can_sysret: true,
        }
    }

    #[test]
    fn classifies_exact_fast_syscalls_and_rejects_aliasing() {
        let allowed = [
            (39, FastPathSyscall::GetPid),
            (102, FastPathSyscall::GetUid),
            (104, FastPathSyscall::GetGid),
            (107, FastPathSyscall::GetEuid),
            (108, FastPathSyscall::GetEgid),
            (110, FastPathSyscall::GetPpid),
            (186, FastPathSyscall::GetTid),
        ];
        for (nr, expected) in allowed {
            assert_eq!(classify_x86_64_fast_syscall(nr), Some(expected));
            assert_eq!(classify_x86_64_fast_syscall(nr | 0x4000_0000), None);
            assert_eq!(classify_x86_64_fast_syscall(nr | (1u64 << 32)), None);
        }
        for rejected in [
            0,
            1,
            2,
            38,
            40,
            101,
            103,
            105,
            109,
            111,
            121,
            124,
            145,
            185,
            187,
            u64::MAX,
        ] {
            assert_eq!(classify_x86_64_fast_syscall(rejected), None);
        }
    }

    #[test]
    fn classifies_with_arg_enforces_zero_pid_and_rejects_aliasing() {
        assert_eq!(
            classify_x86_64_fast_syscall_with_arg(111, 0),
            Some(FastPathSyscall::GetPgrp)
        );
        assert_eq!(
            classify_x86_64_fast_syscall_with_arg(111, 42),
            Some(FastPathSyscall::GetPgrp)
        );
        for (nr, expected) in [
            (121, FastPathSyscall::GetPgrp),
            (124, FastPathSyscall::GetSid),
            (145, FastPathSyscall::SchedGetScheduler),
        ] {
            assert_eq!(classify_x86_64_fast_syscall_with_arg(nr, 0), Some(expected));
            for nonzero in [1, 1u64 << 32, u64::MAX] {
                assert_eq!(classify_x86_64_fast_syscall_with_arg(nr, nonzero), None);
            }
            assert_eq!(
                classify_x86_64_fast_syscall_with_arg(nr | 0x4000_0000, 0),
                None
            );
            assert_eq!(
                classify_x86_64_fast_syscall_with_arg(nr | (1u64 << 32), 0),
                None
            );
        }
        assert_eq!(classify_x86_64_fast_syscall_with_arg(228, 0), None);
        assert_eq!(
            classify_x86_64_fast_syscall_with_arg(39, 99),
            Some(FastPathSyscall::GetPid)
        );
    }

    #[test]
    fn every_guard_individually_blocks_fast_path() {
        assert!(can_use_fast_path(clean_state()));

        let mut s = clean_state();
        s.sud_armed = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.ptrace_active = true;
        assert!(!can_use_fast_path(s));

        for mode in [1u8, 2, 255] {
            let mut s = clean_state();
            s.seccomp_mode = mode;
            assert!(!can_use_fast_path(s));
        }

        let mut s = clean_state();
        s.yield_requested = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.has_pending_signals = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.exiting = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.has_recovered_ctx = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.trace_syscalls = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.has_pid_ns = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.is_idle = true;
        assert!(!can_use_fast_path(s));

        let mut s = clean_state();
        s.can_sysret = false;
        assert!(!can_use_fast_path(s));
    }

    #[test]
    fn sysret_safety_checks_all_preconditions() {
        const USER_CS: u64 = 0x23;
        const USER_DS: u64 = 0x1b;
        const RFLAGS_TF: u64 = 1 << 8;
        const LIMIT: u64 = 0x0000_8000_0000_0000;
        const RIP: u64 = 0x401000;
        const RFLAGS: u64 = 0x202;

        assert!(is_sysret_safe(
            RIP, RIP, RFLAGS, RFLAGS, USER_CS, USER_DS, USER_CS, USER_DS, RFLAGS_TF, LIMIT
        ));
        assert!(!is_sysret_safe(
            RIP,
            RIP + 1,
            RFLAGS,
            RFLAGS,
            USER_CS,
            USER_DS,
            USER_CS,
            USER_DS,
            RFLAGS_TF,
            LIMIT
        ));
        assert!(!is_sysret_safe(
            RIP,
            RIP,
            RFLAGS,
            RFLAGS | 1,
            USER_CS,
            USER_DS,
            USER_CS,
            USER_DS,
            RFLAGS_TF,
            LIMIT
        ));
        assert!(!is_sysret_safe(
            RIP, RIP, RFLAGS, RFLAGS, 0x08, USER_DS, USER_CS, USER_DS, RFLAGS_TF, LIMIT
        ));
        assert!(!is_sysret_safe(
            RIP, RIP, RFLAGS, RFLAGS, USER_CS, 0x10, USER_CS, USER_DS, RFLAGS_TF, LIMIT
        ));
        assert!(!is_sysret_safe(
            RIP,
            RIP,
            RFLAGS | RFLAGS_TF,
            RFLAGS | RFLAGS_TF,
            USER_CS,
            USER_DS,
            USER_CS,
            USER_DS,
            RFLAGS_TF,
            LIMIT
        ));
        assert!(!is_sysret_safe(
            LIMIT, LIMIT, RFLAGS, RFLAGS, USER_CS, USER_DS, USER_CS, USER_DS, RFLAGS_TF, LIMIT
        ));
        assert!(!is_sysret_safe(
            u64::MAX,
            u64::MAX,
            RFLAGS,
            RFLAGS,
            USER_CS,
            USER_DS,
            USER_CS,
            USER_DS,
            RFLAGS_TF,
            LIMIT
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_classify_exact_seven() {
        let nr: u64 = kani::any();
        let expected = matches!(nr, 39 | 102 | 104 | 107 | 108 | 110 | 186);
        assert_eq!(classify_x86_64_fast_syscall(nr).is_some(), expected);
    }

    #[kani::proof]
    fn kani_classify_with_arg_exact() {
        let nr: u64 = kani::any();
        let arg1: u64 = kani::any();
        let expected = matches!(nr, 39 | 102 | 104 | 107 | 108 | 110 | 111 | 186)
            || (arg1 == 0 && matches!(nr, 121 | 124 | 145));
        assert_eq!(
            classify_x86_64_fast_syscall_with_arg(nr, arg1).is_some(),
            expected
        );
    }

    #[kani::proof]
    fn kani_can_use_fast_path_exact() {
        let s = FastPathGuardState {
            sud_armed: kani::any(),
            ptrace_active: kani::any(),
            seccomp_mode: kani::any(),
            yield_requested: kani::any(),
            has_pending_signals: kani::any(),
            exiting: kani::any(),
            has_recovered_ctx: kani::any(),
            trace_syscalls: kani::any(),
            has_pid_ns: kani::any(),
            is_idle: kani::any(),
            can_sysret: kani::any(),
        };
        let allowed = can_use_fast_path(s);
        if allowed {
            assert!(!s.sud_armed);
            assert!(!s.ptrace_active);
            assert_eq!(s.seccomp_mode, 0);
            assert!(!s.yield_requested);
            assert!(!s.has_pending_signals);
            assert!(!s.exiting);
            assert!(!s.has_recovered_ctx);
            assert!(!s.trace_syscalls);
            assert!(!s.has_pid_ns);
            assert!(!s.is_idle);
            assert!(s.can_sysret);
        } else {
            assert!(
                s.sud_armed
                    || s.ptrace_active
                    || s.seccomp_mode != 0
                    || s.yield_requested
                    || s.has_pending_signals
                    || s.exiting
                    || s.has_recovered_ctx
                    || s.trace_syscalls
                    || s.has_pid_ns
                    || s.is_idle
                    || !s.can_sysret
            );
        }
    }

    #[kani::proof]
    fn kani_is_sysret_safe_exact() {
        let rip: u64 = kani::any();
        let rcx: u64 = kani::any();
        let rflags: u64 = kani::any();
        let r11: u64 = kani::any();
        let cs: u64 = kani::any();
        let ss: u64 = kani::any();
        let user_cs: u64 = kani::any();
        let user_ds: u64 = kani::any();
        let rflags_tf: u64 = kani::any();
        let user_va_limit: u64 = kani::any();
        let ok = is_sysret_safe(
            rip,
            rcx,
            rflags,
            r11,
            cs,
            ss,
            user_cs,
            user_ds,
            rflags_tf,
            user_va_limit,
        );
        assert_eq!(
            ok,
            rip == rcx
                && rflags == r11
                && cs == user_cs
                && ss == user_ds
                && (rflags & rflags_tf) == 0
                && rip < user_va_limit
        );
    }
}
