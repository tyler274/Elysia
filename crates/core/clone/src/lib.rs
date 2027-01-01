//! Pure-safe Linux `clone(2)` and `unshare(2)` flag definitions, sharing
//! semantics, and argument validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use bitflags::bitflags;

pub mod ifreq;
pub mod ipc_ns;
pub mod net_ns;
pub mod pid_ns;
pub mod pidfd_rseq;

bitflags! {
    /// Linux `clone(2)` / `unshare(2)` creation flags.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CloneFlags: u32 {
        /// Share virtual memory space.
        const CLONE_VM = 0x100;
        /// Share filesystem info (`cwd`, `root`).
        const CLONE_FS = 0x200;
        /// Share file descriptor table.
        const CLONE_FILES = 0x400;
        /// Share signal handlers.
        const CLONE_SIGHAND = 0x800;
        /// Return a pidfd via `parent_tidptr`.
        const CLONE_PIDFD = 0x1000;
        /// Continue tracing the child.
        const CLONE_PTRACE = 0x2000;
        /// Suspend parent until child calls `execve` or `_exit`.
        const CLONE_VFORK = 0x4000;
        /// Parent of the new task is the caller's parent.
        const CLONE_PARENT = 0x8000;
        /// Place child in the caller's thread group.
        const CLONE_THREAD = 0x10000;
        /// Unshare mount namespace.
        const CLONE_NEWNS = 0x20000;
        /// Share SysV undo values.
        const CLONE_SYSVSEM = 0x40000;
        /// Set thread-local storage descriptor.
        const CLONE_SETTLS = 0x80000;
        /// Write child TID to `parent_tidptr`.
        const CLONE_PARENT_SETTID = 0x100000;
        /// Clear `child_tidptr` on exit and wake futex.
        const CLONE_CHILD_CLEARTID = 0x200000;
        /// Unused historical flag.
        const CLONE_DETACHED = 0x400000;
        /// Prevent tracer from forcing `CLONE_PTRACE`.
        const CLONE_UNTRACED = 0x800000;
        /// Write child TID to `child_tidptr`.
        const CLONE_CHILD_SETTID = 0x0100_0000;
        /// Unshare cgroup namespace.
        const CLONE_NEWCGROUP = 0x0200_0000;
        /// Unshare UTS namespace.
        const CLONE_NEWUTS = 0x0400_0000;
        /// Unshare IPC namespace.
        const CLONE_NEWIPC = 0x0800_0000;
        /// Unshare user namespace.
        const CLONE_NEWUSER = 0x1000_0000;
        /// Unshare PID namespace.
        const CLONE_NEWPID = 0x2000_0000;
        /// Unshare network namespace.
        const CLONE_NEWNET = 0x4000_0000;
        /// Share I/O context.
        const CLONE_IO = 0x8000_0000;
    }
}

/// Bitmask of flags supported by `unshare(2)`.
pub const SUPPORTED_UNSHARE_FLAGS: u32 = CloneFlags::CLONE_FILES.bits()
    | CloneFlags::CLONE_FS.bits()
    | CloneFlags::CLONE_SYSVSEM.bits()
    | CloneFlags::CLONE_NEWNS.bits()
    | CloneFlags::CLONE_NEWCGROUP.bits()
    | CloneFlags::CLONE_NEWUTS.bits()
    | CloneFlags::CLONE_NEWIPC.bits()
    | CloneFlags::CLONE_NEWUSER.bits()
    | CloneFlags::CLONE_NEWPID.bits()
    | CloneFlags::CLONE_NEWNET.bits();

/// Validation error mapped to `EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneError {
    /// Incompatible or unsupported flag combination (`EINVAL`).
    InvalidValue,
}

/// Ptrace tracepoint selected for a `clone(2)` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CloneTraceKind {
    /// `CLONE_THREAD` was set.
    Clone,
    /// Process creation (`fork` / `vfork` / non-thread `clone`).
    Fork,
}

/// Validated `clone(2)` resource-sharing plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClonePlan {
    /// Truncated validated flags.
    pub flags: CloneFlags,
    /// Trace point reported to ptrace.
    pub trace_kind: CloneTraceKind,
}

impl ClonePlan {
    /// Validates raw `clone(2)` flags and TLS validity.
    pub fn validate(raw_flags: u32, tls_is_valid: bool) -> Result<Self, CloneError> {
        let flags = CloneFlags::from_bits_truncate(raw_flags);

        if flags.contains(CloneFlags::CLONE_PIDFD)
            && flags.contains(CloneFlags::CLONE_PARENT_SETTID)
        {
            return Err(CloneError::InvalidValue);
        }

        if flags.contains(CloneFlags::CLONE_SETTLS) && !tls_is_valid {
            return Err(CloneError::InvalidValue);
        }

        if flags.contains(CloneFlags::CLONE_THREAD)
            && !flags.contains(CloneFlags::CLONE_SIGHAND | CloneFlags::CLONE_VM)
        {
            return Err(CloneError::InvalidValue);
        }

        if flags.contains(CloneFlags::CLONE_THREAD) && flags.contains(CloneFlags::CLONE_NEWPID) {
            return Err(CloneError::InvalidValue);
        }

        let trace_kind = if flags.contains(CloneFlags::CLONE_THREAD) {
            CloneTraceKind::Clone
        } else {
            CloneTraceKind::Fork
        };

        Ok(Self { flags, trace_kind })
    }

    /// Returns `true` if the child joins the caller's thread group.
    #[must_use]
    pub const fn share_thread_group(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_THREAD)
    }

    /// Returns `true` if the child shares the caller's address space.
    #[must_use]
    pub const fn share_vm(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_VM)
    }

    /// Returns `true` if the child shares the caller's fd table.
    #[must_use]
    pub const fn share_files(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_FILES)
    }

    /// Returns `true` if the child shares `cwd` and `root`.
    #[must_use]
    pub const fn share_fs(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_FS)
    }

    /// Returns `true` if the child shares signal handlers.
    #[must_use]
    pub const fn share_sighand(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_SIGHAND)
    }

    /// Returns `true` if the child inherits the caller's parent.
    #[must_use]
    pub const fn inherit_parent(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_PARENT)
    }

    /// Returns `true` if `child_tidptr` must be cleared and futex-woken on exit.
    #[must_use]
    pub const fn should_clear_child_tid(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_CHILD_CLEARTID)
    }

    /// Returns `true` if the parent must suspend until `execve` / exit.
    #[must_use]
    pub const fn is_vfork(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_VFORK)
    }

    /// Returns `true` if `CLONE_SETTLS` was requested.
    #[must_use]
    pub const fn set_tls(self) -> bool {
        self.flags.contains(CloneFlags::CLONE_SETTLS)
    }
}

/// Minimum accepted `clone3(2)` argument struct size in bytes.
pub const CLONE3_MIN_ARGS_SIZE: usize = 64;

/// Maximum accepted `clone3(2)` argument struct size in bytes.
pub const CLONE3_MAX_ARGS_SIZE: usize = 4096;

/// Required alignment for a non-zero `clone3(2)` child stack base (bytes).
pub const CLONE3_STACK_ALIGN: u64 = 16;

/// Maximum supported `set_tid` array depth (matching Linux `MAX_PID_NS_LEVEL`).
pub const CLONE3_MAX_SET_TID_DEPTH: u64 = 32;

/// Maximum valid Linux signal number allowed for `clone3::exit_signal`.
pub const CLONE3_MAX_EXIT_SIGNAL: u64 = 64;

/// All-ones poisoned pointer sentinel rejected for stack and TLS (`DAB-1213`).
pub const POISON_PTR_64: u64 = 0xFFFF_FFFF_FFFF_FFFF;

/// Subset of Linux `struct clone_args` validated by [`validate_clone3_args`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clone3Args {
    /// Raw 64-bit `clone3` creation flags.
    pub flags: u64,
    /// Exit signal delivered to parent (`0..=64`; must be `0` for threads/CLONE_PARENT).
    pub exit_signal: u64,
    /// Lowest byte address of child stack (`0` = inherit caller stack).
    pub stack: u64,
    /// Size of child stack in bytes (`0` iff `stack == 0`).
    pub stack_size: u64,
    /// Thread-local storage pointer (checked when `CLONE_SETTLS` is set).
    pub tls: u64,
    /// Number of entries in `set_tid` array (`0..=CLONE3_MAX_SET_TID_DEPTH`).
    pub set_tid_size: u64,
}

/// Validates `clone3(2)` arguments fail-closed (unknown flag bits, exit signal,
/// stack alignment/overflow, poison pointers, `set_tid` depth, and `ClonePlan` rules).
pub fn validate_clone3_args(args: Clone3Args, args_size: usize) -> Result<ClonePlan, CloneError> {
    if !(CLONE3_MIN_ARGS_SIZE..=CLONE3_MAX_ARGS_SIZE).contains(&args_size) {
        return Err(CloneError::InvalidValue);
    }
    if (args.flags >> 32) != 0 {
        return Err(CloneError::InvalidValue);
    }
    let low_flags = args.flags as u32;
    if (low_flags & !CloneFlags::all().bits()) != 0 {
        return Err(CloneError::InvalidValue);
    }
    if args.exit_signal > CLONE3_MAX_EXIT_SIGNAL {
        return Err(CloneError::InvalidValue);
    }
    if (args.stack == 0) != (args.stack_size == 0) {
        return Err(CloneError::InvalidValue);
    }
    if args.stack != 0
        && (args.stack == POISON_PTR_64
            || (args.stack & (CLONE3_STACK_ALIGN - 1)) != 0
            || args.stack.checked_add(args.stack_size).is_none())
    {
        return Err(CloneError::InvalidValue);
    }
    if args.set_tid_size > CLONE3_MAX_SET_TID_DEPTH {
        return Err(CloneError::InvalidValue);
    }
    let tls_valid = args.tls != 0 && args.tls != POISON_PTR_64;
    let plan = ClonePlan::validate(low_flags, tls_valid)?;
    if args.exit_signal != 0 && (plan.share_thread_group() || plan.inherit_parent()) {
        return Err(CloneError::InvalidValue);
    }
    Ok(plan)
}

/// Validates `unshare(2)` flags against [`SUPPORTED_UNSHARE_FLAGS`], enforcing
/// Linux's implicit `CLONE_FS` detachment when unsharing mount or user
/// namespaces (`CLONE_NEWNS` or `CLONE_NEWUSER`).
pub fn validate_unshare_flags(raw_flags: u32) -> Result<CloneFlags, CloneError> {
    if (raw_flags & !SUPPORTED_UNSHARE_FLAGS) != 0 {
        return Err(CloneError::InvalidValue);
    }
    let mut flags = CloneFlags::from_bits_truncate(raw_flags);
    if flags.intersects(CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWUSER) {
        flags |= CloneFlags::CLONE_FS;
    }
    Ok(flags)
}

/// Bitmask of namespace flags supported by `setns(2)`.
pub const SUPPORTED_SETNS_FLAGS: u32 = CloneFlags::CLONE_NEWNS.bits()
    | CloneFlags::CLONE_NEWUTS.bits()
    | CloneFlags::CLONE_NEWIPC.bits()
    | CloneFlags::CLONE_NEWUSER.bits()
    | CloneFlags::CLONE_NEWPID.bits()
    | CloneFlags::CLONE_NEWNET.bits();

/// Validation or authorization error returned by `setns(2)` helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetnsError {
    /// Unknown `nstype` bits, mismatched fd namespace type, or unsupported target (`EINVAL`).
    InvalidValue,
    /// Missing required privilege (`EPERM`).
    NotPermitted,
}

/// Namespace kind represented by a `/proc/<pid>/ns/*` descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NsKind {
    /// Mount namespace (`CLONE_NEWNS`).
    Mnt,
    /// UTS namespace (`CLONE_NEWUTS`).
    Uts,
    /// IPC namespace (`CLONE_NEWIPC`).
    Ipc,
    /// User namespace (`CLONE_NEWUSER`).
    User,
    /// PID namespace (`CLONE_NEWPID`).
    Pid,
    /// Network namespace (`CLONE_NEWNET`).
    Net,
}

impl NsKind {
    /// Returns the `CLONE_NEW*` flag bit corresponding to this namespace kind.
    #[must_use]
    pub const fn clone_flag(self) -> CloneFlags {
        match self {
            Self::Mnt => CloneFlags::CLONE_NEWNS,
            Self::Uts => CloneFlags::CLONE_NEWUTS,
            Self::Ipc => CloneFlags::CLONE_NEWIPC,
            Self::User => CloneFlags::CLONE_NEWUSER,
            Self::Pid => CloneFlags::CLONE_NEWPID,
            Self::Net => CloneFlags::CLONE_NEWNET,
        }
    }
}

/// Validates a `setns(2)` `nstype` bitmask (`0` or valid single/combined
/// supported `CLONE_NEW*` flags), rejecting unknown bits with `InvalidValue`.
pub const fn validate_setns_flags(nstype: u32) -> Result<CloneFlags, SetnsError> {
    if (nstype & !SUPPORTED_SETNS_FLAGS) != 0 {
        return Err(SetnsError::InvalidValue);
    }
    Ok(CloneFlags::from_bits_truncate(nstype))
}

/// Validates that a `/proc/<pid>/ns/*` descriptor of kind `fd_ns` matches `nstype`.
///
/// Accepts `nstype == 0` (join whatever supported namespace `fd` refers to) or
/// the single matching `CLONE_NEW*` flag bit; rejects unknown bits, multi-flag
/// masks, and mismatched kinds with `InvalidValue`.
pub const fn validate_setns_nsfd(nstype: u32, fd_ns: NsKind) -> Result<NsKind, SetnsError> {
    if let Err(err) = validate_setns_flags(nstype) {
        return Err(err);
    }
    if nstype != 0 && nstype != fd_ns.clone_flag().bits() {
        return Err(SetnsError::InvalidValue);
    }
    Ok(fd_ns)
}

/// Authorizes joining `target` namespace from a `/proc/<pid>/ns/*` descriptor.
///
/// Enforces fail-closed rules:
/// - `Mnt` and `User` require a single-threaded caller (`InvalidValue`).
/// - Joining the caller's own `User` namespace is rejected (`InvalidValue`).
/// - Without global `CAP_SYS_ADMIN`, a caller inside a user namespace may only
///   enter a private (non-init) non-`User` namespace belonging to the exact same
///   user namespace; all other cases fail closed with `NotPermitted`.
pub const fn check_setns_privilege(
    target: NsKind,
    has_cap_sys_admin: bool,
    caller_in_user_ns: bool,
    target_in_user_ns: bool,
    same_user_ns: bool,
    target_is_private: bool,
    is_single_threaded: bool,
) -> Result<(), SetnsError> {
    if matches!(target, NsKind::Mnt | NsKind::User) && !is_single_threaded {
        return Err(SetnsError::InvalidValue);
    }
    if matches!(target, NsKind::User) && same_user_ns && caller_in_user_ns == target_in_user_ns {
        return Err(SetnsError::InvalidValue);
    }
    if has_cap_sys_admin {
        return Ok(());
    }
    if !matches!(target, NsKind::User)
        && caller_in_user_ns
        && target_in_user_ns
        && same_user_ns
        && target_is_private
    {
        return Ok(());
    }
    Err(SetnsError::NotPermitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_plan_validation_and_rules() {
        assert_eq!(
            ClonePlan::validate(
                (CloneFlags::CLONE_PIDFD | CloneFlags::CLONE_PARENT_SETTID).bits(),
                true
            ),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            ClonePlan::validate(CloneFlags::CLONE_SETTLS.bits(), false),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            ClonePlan::validate(CloneFlags::CLONE_THREAD.bits(), true),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            ClonePlan::validate(
                (CloneFlags::CLONE_THREAD | CloneFlags::CLONE_VM).bits(),
                true
            ),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            ClonePlan::validate(
                (CloneFlags::CLONE_THREAD
                    | CloneFlags::CLONE_VM
                    | CloneFlags::CLONE_SIGHAND
                    | CloneFlags::CLONE_NEWPID)
                    .bits(),
                true
            ),
            Err(CloneError::InvalidValue)
        );

        let plan = ClonePlan::validate(
            (CloneFlags::CLONE_THREAD
                | CloneFlags::CLONE_VM
                | CloneFlags::CLONE_SIGHAND
                | CloneFlags::CLONE_FILES
                | CloneFlags::CLONE_SETTLS)
                .bits(),
            true,
        )
        .unwrap();
        assert_eq!(plan.trace_kind, CloneTraceKind::Clone);
        assert!(plan.share_thread_group());
        assert!(plan.share_vm());
        assert!(plan.share_files());
        assert!(plan.share_sighand());
        assert!(plan.set_tls());
        assert!(!plan.is_vfork());
    }

    #[test]
    fn unshare_flag_gate() {
        let f = validate_unshare_flags(
            (CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWNS).bits(),
        )
        .unwrap();
        assert!(f.contains(CloneFlags::CLONE_NEWUSER));
        assert_eq!(
            validate_unshare_flags(CloneFlags::CLONE_VM.bits()),
            Err(CloneError::InvalidValue)
        );
    }

    #[test]
    fn clone3_validation_rejects_bad_stack_flags_and_poison() {
        let base = Clone3Args {
            flags: (CloneFlags::CLONE_VM | CloneFlags::CLONE_SIGHAND | CloneFlags::CLONE_THREAD)
                .bits() as u64,
            exit_signal: 0,
            stack: 0x0000_7FFF_0000_1000,
            stack_size: 0x0000_0000_0001_0000,
            tls: 0,
            set_tid_size: 0,
        };
        assert!(validate_clone3_args(base, 88).is_ok());
        assert_eq!(
            validate_clone3_args(base, 32),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            validate_clone3_args(
                Clone3Args {
                    exit_signal: 17,
                    ..base
                },
                88
            ),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            validate_clone3_args(
                Clone3Args {
                    stack_size: 0,
                    ..base
                },
                88
            ),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            validate_clone3_args(
                Clone3Args {
                    stack: 0xFFFF_FFFF_FFFF_FFF0,
                    stack_size: 0x20,
                    ..base
                },
                88
            ),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            validate_clone3_args(
                Clone3Args {
                    flags: base.flags | (1u64 << 40),
                    ..base
                },
                88
            ),
            Err(CloneError::InvalidValue)
        );
        assert_eq!(
            validate_clone3_args(
                Clone3Args {
                    flags: base.flags | CloneFlags::CLONE_SETTLS.bits() as u64,
                    tls: POISON_PTR_64,
                    ..base
                },
                88
            ),
            Err(CloneError::InvalidValue)
        );
    }

    #[test]
    fn setns_validation_and_privilege_rules() {
        assert_eq!(validate_setns_flags(0), Ok(CloneFlags::empty()));
        assert_eq!(
            validate_setns_flags(CloneFlags::CLONE_NEWNET.bits()),
            Ok(CloneFlags::CLONE_NEWNET)
        );
        let combined = (CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWPID).bits();
        assert_eq!(
            validate_setns_flags(combined),
            Ok(CloneFlags::CLONE_NEWUTS | CloneFlags::CLONE_NEWPID)
        );
        assert_eq!(
            validate_setns_flags(CloneFlags::CLONE_VM.bits()),
            Err(SetnsError::InvalidValue)
        );
        assert_eq!(
            validate_setns_flags(CloneFlags::CLONE_NEWCGROUP.bits()),
            Err(SetnsError::InvalidValue)
        );
        assert_eq!(
            validate_setns_flags(0x0000_0001),
            Err(SetnsError::InvalidValue)
        );

        assert_eq!(validate_setns_nsfd(0, NsKind::Mnt), Ok(NsKind::Mnt));
        assert_eq!(
            validate_setns_nsfd(CloneFlags::CLONE_NEWUTS.bits(), NsKind::Uts),
            Ok(NsKind::Uts)
        );
        assert_eq!(
            validate_setns_nsfd(CloneFlags::CLONE_NEWNET.bits(), NsKind::Uts),
            Err(SetnsError::InvalidValue)
        );
        assert_eq!(
            validate_setns_nsfd(combined, NsKind::Uts),
            Err(SetnsError::InvalidValue)
        );

        assert_eq!(
            check_setns_privilege(NsKind::Net, true, false, false, true, false, false),
            Ok(())
        );
        assert_eq!(
            check_setns_privilege(NsKind::Mnt, true, false, false, true, true, false),
            Err(SetnsError::InvalidValue)
        );
        assert_eq!(
            check_setns_privilege(NsKind::User, true, false, false, true, true, true),
            Err(SetnsError::InvalidValue)
        );
        assert_eq!(
            check_setns_privilege(NsKind::User, true, false, true, false, true, true),
            Ok(())
        );
        assert_eq!(
            check_setns_privilege(NsKind::Net, false, false, false, true, true, true),
            Err(SetnsError::NotPermitted)
        );
        assert_eq!(
            check_setns_privilege(NsKind::Net, false, true, false, false, true, true),
            Err(SetnsError::NotPermitted)
        );
        assert_eq!(
            check_setns_privilege(NsKind::Net, false, true, true, false, true, true),
            Err(SetnsError::NotPermitted)
        );
        assert_eq!(
            check_setns_privilege(NsKind::Net, false, true, true, true, false, true),
            Err(SetnsError::NotPermitted)
        );
        assert_eq!(
            check_setns_privilege(NsKind::User, false, true, true, false, true, true),
            Err(SetnsError::NotPermitted)
        );
        assert_eq!(
            check_setns_privilege(NsKind::Uts, false, true, true, true, true, false),
            Ok(())
        );
        assert_eq!(
            check_setns_privilege(NsKind::Mnt, false, true, true, true, true, true),
            Ok(())
        );
        assert_eq!(
            check_setns_privilege(NsKind::Mnt, false, true, true, true, true, false),
            Err(SetnsError::InvalidValue)
        );
    }

    #[test]
    fn unshare_mount_or_user_ns_implies_clone_fs() {
        let mnt = validate_unshare_flags(CloneFlags::CLONE_NEWNS.bits()).unwrap();
        assert!(mnt.contains(CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_FS));

        let user = validate_unshare_flags(CloneFlags::CLONE_NEWUSER.bits()).unwrap();
        assert!(user.contains(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_FS));

        let uts = validate_unshare_flags(CloneFlags::CLONE_NEWUTS.bits()).unwrap();
        assert!(uts.contains(CloneFlags::CLONE_NEWUTS));
        assert!(!uts.contains(CloneFlags::CLONE_FS));

        let files = validate_unshare_flags(CloneFlags::CLONE_FILES.bits()).unwrap();
        assert!(files.contains(CloneFlags::CLONE_FILES));
        assert!(!files.contains(CloneFlags::CLONE_FS));

        assert_eq!(
            validate_unshare_flags(1 << 31),
            Err(CloneError::InvalidValue)
        );
    }

    #[test]
    fn should_clear_child_tid_requires_cleartid_flag() {
        let without = ClonePlan::validate(CloneFlags::CLONE_FILES.bits(), false).unwrap();
        assert!(!without.should_clear_child_tid());

        let with = ClonePlan::validate(CloneFlags::CLONE_CHILD_CLEARTID.bits(), false).unwrap();
        assert!(with.should_clear_child_tid());

        let mixed = ClonePlan::validate(
            (CloneFlags::CLONE_FILES | CloneFlags::CLONE_CHILD_SETTID).bits(),
            false,
        )
        .unwrap();
        assert!(!mixed.should_clear_child_tid());
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_clone3_validates_stack_and_flags_fail_closed() {
        let args = Clone3Args {
            flags: kani::any(),
            exit_signal: kani::any(),
            stack: kani::any(),
            stack_size: kani::any(),
            tls: kani::any(),
            set_tid_size: kani::any(),
        };
        let size: usize = kani::any();
        if validate_clone3_args(args, size).is_ok() {
            assert!((CLONE3_MIN_ARGS_SIZE..=CLONE3_MAX_ARGS_SIZE).contains(&size));
            assert_eq!(args.flags >> 32, 0);
            assert!(args.exit_signal <= CLONE3_MAX_EXIT_SIGNAL);
            assert!(args.set_tid_size <= CLONE3_MAX_SET_TID_DEPTH);
            if args.stack != 0 {
                assert!(args.stack != POISON_PTR_64);
                assert_eq!(args.stack & (CLONE3_STACK_ALIGN - 1), 0);
                assert!(args.stack.checked_add(args.stack_size).is_some());
            } else {
                assert_eq!(args.stack_size, 0);
            }
        }
    }

    #[kani::proof]
    fn kani_setns_validation_and_privilege_fail_closed() {
        let nstype: u32 = kani::any();
        let kind_idx: u8 = kani::any();
        let target = match kind_idx & 7 {
            0 => NsKind::Mnt,
            1 => NsKind::Uts,
            2 => NsKind::Ipc,
            3 => NsKind::User,
            4 => NsKind::Pid,
            _ => NsKind::Net,
        };
        if validate_setns_flags(nstype).is_ok() {
            assert_eq!(nstype & !SUPPORTED_SETNS_FLAGS, 0);
        }
        if validate_setns_nsfd(nstype, target).is_ok() {
            assert!(nstype == 0 || nstype == target.clone_flag().bits());
        }
        let has_cap_sys_admin: bool = kani::any();
        let caller_in_user_ns: bool = kani::any();
        let target_in_user_ns: bool = kani::any();
        let same_user_ns: bool = kani::any();
        let target_is_private: bool = kani::any();
        let is_single_threaded: bool = kani::any();
        if check_setns_privilege(
            target,
            has_cap_sys_admin,
            caller_in_user_ns,
            target_in_user_ns,
            same_user_ns,
            target_is_private,
            is_single_threaded,
        )
        .is_ok()
        {
            if matches!(target, NsKind::Mnt | NsKind::User) {
                assert!(is_single_threaded);
            }
            if matches!(target, NsKind::User) {
                assert!(has_cap_sys_admin);
                assert!(!(same_user_ns && caller_in_user_ns == target_in_user_ns));
            }
            if !has_cap_sys_admin {
                assert!(caller_in_user_ns);
                assert!(target_in_user_ns);
                assert!(same_user_ns);
                assert!(target_is_private);
                assert!(!matches!(target, NsKind::User));
            }
        }
    }

    #[kani::proof]
    fn kani_validate_unshare_flags_implies_clone_fs() {
        let raw_flags: u32 = kani::any();
        match validate_unshare_flags(raw_flags) {
            Ok(flags) => {
                assert_eq!(raw_flags & !SUPPORTED_UNSHARE_FLAGS, 0);
                if flags.intersects(CloneFlags::CLONE_NEWNS | CloneFlags::CLONE_NEWUSER) {
                    assert!(flags.contains(CloneFlags::CLONE_FS));
                } else {
                    assert_eq!(flags.bits(), raw_flags);
                }
            }
            Err(CloneError::InvalidValue) => {
                assert_ne!(raw_flags & !SUPPORTED_UNSHARE_FLAGS, 0);
            }
        }
    }

    #[kani::proof]
    fn kani_should_clear_child_tid_matches_flag() {
        let raw_flags: u32 = kani::any();
        let tls_valid: bool = kani::any();
        if let Ok(plan) = ClonePlan::validate(raw_flags, tls_valid) {
            let expected = (raw_flags & CloneFlags::CLONE_CHILD_CLEARTID.bits()) != 0;
            assert_eq!(plan.should_clear_child_tid(), expected);
        }
    }
}
