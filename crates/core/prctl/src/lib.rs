//! Pure-safe Linux `prctl(2)` and `PR_ELYSIA_*` option constants, operation
//! decoding, and scalar argument validation.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod keyctl;
pub mod personality;
pub mod statmount_openat2;

/// Set parent-death signal.
pub const PR_SET_PDEATHSIG: i32 = 1;
/// Get parent-death signal.
pub const PR_GET_PDEATHSIG: i32 = 2;
/// Get dumpable flag.
pub const PR_GET_DUMPABLE: i32 = 3;
/// Set dumpable flag.
pub const PR_SET_DUMPABLE: i32 = 4;
/// Set calling thread name.
pub const PR_SET_NAME: i32 = 15;
/// Get calling thread name.
pub const PR_GET_NAME: i32 = 16;
/// Get seccomp mode.
pub const PR_GET_SECCOMP: i32 = 21;
/// Set seccomp mode.
pub const PR_SET_SECCOMP: i32 = 22;
/// Read capability bounding set bit.
pub const PR_CAPBSET_READ: i32 = 23;
/// Drop capability bounding set bit.
pub const PR_CAPBSET_DROP: i32 = 24;
/// Get securebits flags.
pub const PR_GET_SECUREBITS: i32 = 27;
/// Modify kernel memory-map descriptor fields (`PR_SET_MM`, op 35).
pub const PR_SET_MM: i32 = 35;
/// Set `no_new_privs` attribute.
pub const PR_SET_NO_NEW_PRIVS: i32 = 38;
/// Get `no_new_privs` attribute.
pub const PR_GET_NO_NEW_PRIVS: i32 = 39;
/// Manipulate ambient capability set.
pub const PR_CAP_AMBIENT: i32 = 47;
/// Reset arm64 pointer authentication keys.
pub const PR_PAC_RESET_KEYS: i32 = 54;
/// Set arm64/RISC-V tagged user address controls.
pub const PR_SET_TAGGED_ADDR_CTRL: i32 = 55;
/// Get arm64/RISC-V tagged user address controls.
pub const PR_GET_TAGGED_ADDR_CTRL: i32 = 56;
/// Set enabled arm64 pointer authentication keys.
pub const PR_PAC_SET_ENABLED_KEYS: i32 = 60;
/// Get enabled arm64 pointer authentication keys.
pub const PR_PAC_GET_ENABLED_KEYS: i32 = 61;
/// Get CET shadow-stack status (Linux v7.4).
pub const PR_GET_SHADOW_STACK_STATUS: i32 = 74;
/// Set CET shadow-stack status (Linux v7.4).
pub const PR_SET_SHADOW_STACK_STATUS: i32 = 75;
/// Irreversibly lock CET shadow-stack status bits (Linux v7.4).
pub const PR_LOCK_SHADOW_STACK_STATUS: i32 = 76;

/// Elysia: configure fault recovery policy.
pub const PR_ELYSIA_SET_FAULT_POLICY: i32 = 0x4d4f_5353;
/// Elysia: query fault recovery policy.
pub const PR_ELYSIA_GET_FAULT_POLICY: i32 = 0x4d4f_5354;
/// Elysia: arm task recovery checkpoint.
pub const PR_ELYSIA_SET_CHECKPOINT: i32 = 0x4d4f_5355;
/// Elysia: configure partition QoS CLOS/RMID/CBM/MBA.
pub const PR_ELYSIA_SET_PARTITION_QOS: i32 = 0x4d4f_5356;
/// Elysia: partition ACL operation.
pub const PR_ELYSIA_PARTITION_ACL: i32 = 0x4d4f_5357;
/// Elysia: configure partition CBS budget.
pub const PR_ELYSIA_SET_CBS_BUDGET: i32 = 0x4d4f_5358;
/// Elysia: toggle cache-exclusive partition mode.
pub const PR_ELYSIA_SET_CACHE_EXCLUSIVE: i32 = 0x4d4f_5359;
/// Elysia: enter Capsicum capability mode.
pub const PR_ELYSIA_CAP_ENTER: i32 = 0x4d4f_5360;
/// Elysia: query Capsicum capability mode.
pub const PR_ELYSIA_CAP_GETMODE: i32 = 0x4d4f_5361;
/// Elysia: restrict capability rights on an fd.
pub const PR_ELYSIA_CAP_RIGHTS_LIMIT: i32 = 0x4d4f_5362;
/// Elysia: restrict allowed ioctl commands on an fd.
pub const PR_ELYSIA_CAP_IOCTLS_LIMIT: i32 = 0x4d4f_5363;
/// Elysia: query capability rights on an fd.
pub const PR_ELYSIA_CAP_RIGHTS_GET: i32 = 0x4d4f_5364;
/// Elysia: configure per-core MemGuard bandwidth cap.
pub const PR_ELYSIA_SET_MEMGUARD: i32 = 0x4d4f_5365;
/// Elysia: rootless OCI sandbox subid/peer-auth/3-tier containment lifecycle op.
pub const PR_ELYSIA_OCI_SANDBOX_OP: i32 = 0x454c_5901;
/// Elysia: delegated ZFS `DatasetLease` acquire/query/destroy/reap op.
pub const PR_ELYSIA_ZFS_LEASE_OP: i32 = 0x454c_5902;
/// Elysia: `elysian-eac` monotonic lockdown and BPF LSM hook evaluation op.
pub const PR_ELYSIA_EAC_LOCKDOWN_OP: i32 = 0x454c_5903;
/// Elysia: multi-arch nested virtualization and Hyper-V `hv_sock` probe op.
pub const PR_ELYSIA_VMM_NESTED_PROBE: i32 = 0x454c_5904;
/// Elysia: CVE/advisory regression proofs and storage codec self-test op.
pub const PR_ELYSIA_SECURITY_SELFTEST: i32 = 0x454c_5905;

/// Maximum Linux signal number accepted by `PR_SET_PDEATHSIG`.
pub const MAX_PDEATHSIG: u64 = 64;

/// Validation error mapped to `EINVAL`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrctlError {
    /// Invalid option or argument value.
    InvalidValue,
}

/// Sub-operation for `PR_CAP_AMBIENT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum AmbientCapOp {
    /// `PR_CAP_AMBIENT_IS_SET` (1).
    IsSet = 1,
    /// `PR_CAP_AMBIENT_RAISE` (2).
    Raise = 2,
    /// `PR_CAP_AMBIENT_LOWER` (3).
    Lower = 3,
    /// `PR_CAP_AMBIENT_CLEAR_ALL` (4).
    ClearAll = 4,
}

impl TryFrom<u64> for AmbientCapOp {
    type Error = PrctlError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(AmbientCapOp::IsSet),
            2 => Ok(AmbientCapOp::Raise),
            3 => Ok(AmbientCapOp::Lower),
            4 => Ok(AmbientCapOp::ClearAll),
            _ => Err(PrctlError::InvalidValue),
        }
    }
}

/// Converts a Linux capability index into its single-bit mask without shifting
/// past 63 bits.
pub const fn capability_bit_mask(bit: u64) -> Result<u64, PrctlError> {
    if bit >= 64 {
        return Err(PrctlError::InvalidValue);
    }
    Ok(1u64 << bit)
}

/// Validates the signal argument for `PR_SET_PDEATHSIG`.
pub const fn validate_pdeathsig(sig: u64) -> Result<(), PrctlError> {
    if sig > MAX_PDEATHSIG {
        return Err(PrctlError::InvalidValue);
    }
    Ok(())
}

/// Validates `PR_SET_DUMPABLE` input (`0` or `1`).
pub const fn validate_dumpable(arg1: u64) -> Result<u32, PrctlError> {
    if arg1 > 1 {
        return Err(PrctlError::InvalidValue);
    }
    Ok(arg1 as u32)
}

/// Validates `PR_SET_NO_NEW_PRIVS` arguments (`arg1 == 1`, `arg2 == 0`).
pub const fn validate_no_new_privs(arg1: u64, arg2: u64) -> Result<(), PrctlError> {
    if arg1 != 1 || arg2 != 0 {
        return Err(PrctlError::InvalidValue);
    }
    Ok(())
}

/// Pure transition for the irreversible `PR_SET_NO_NEW_PRIVS` absorbing latch.
///
/// Once `current` is `true`, no valid or invalid request can ever transition it back
/// to `false`.
pub const fn nnp_latch_transition(current: bool, arg1: u64, arg2: u64) -> Result<bool, PrctlError> {
    if let Err(e) = validate_no_new_privs(arg1, arg2) {
        return Err(e);
    }
    let _ = current;
    Ok(true)
}

/// Irreversible lock-free `PR_SET_NO_NEW_PRIVS` absorbing latch.
pub struct AtomicNoNewPrivsLatch {
    latched: core::sync::atomic::AtomicBool,
}

impl Default for AtomicNoNewPrivsLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicNoNewPrivsLatch {
    /// Creates an unlatched `no_new_privs` state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            latched: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Reads whether `no_new_privs` has been irreversibly set (`Acquire`).
    #[must_use]
    pub fn is_set(&self) -> bool {
        self.latched.load(core::sync::atomic::Ordering::Acquire)
    }

    /// Validates `(arg1, arg2)` and irreversibly sets the latch (`Release`).
    /// No method exists to clear it.
    pub fn set_no_new_privs(&self, arg1: u64, arg2: u64) -> Result<(), PrctlError> {
        validate_no_new_privs(arg1, arg2)?;
        self.latched
            .store(true, core::sync::atomic::Ordering::Release);
        Ok(())
    }
}

/// Size in bytes of Linux's 64-bit `struct prctl_mm_map` (13 `u64` fields).
pub const PR_SET_MM_MAP_SIZE_BYTES: u32 = 104;

/// Sub-operation for `PR_SET_MM` (op 35).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum PrSetMmOp {
    /// `PR_SET_MM_START_CODE` (1).
    StartCode = 1,
    /// `PR_SET_MM_END_CODE` (2).
    EndCode = 2,
    /// `PR_SET_MM_START_DATA` (3).
    StartData = 3,
    /// `PR_SET_MM_END_DATA` (4).
    EndData = 4,
    /// `PR_SET_MM_START_STACK` (5).
    StartStack = 5,
    /// `PR_SET_MM_START_BRK` (6).
    StartBrk = 6,
    /// `PR_SET_MM_BRK` (7).
    Brk = 7,
    /// `PR_SET_MM_ARG_START` (8).
    ArgStart = 8,
    /// `PR_SET_MM_ARG_END` (9).
    ArgEnd = 9,
    /// `PR_SET_MM_ENV_START` (10).
    EnvStart = 10,
    /// `PR_SET_MM_ENV_END` (11).
    EnvEnd = 11,
    /// `PR_SET_MM_AUXV` (12).
    Auxv = 12,
    /// `PR_SET_MM_EXE_FILE` (13).
    ExeFile = 13,
    /// `PR_SET_MM_MAP` (14).
    Map = 14,
    /// `PR_SET_MM_MAP_SIZE` (15).
    MapSize = 15,
}

impl TryFrom<u64> for PrSetMmOp {
    type Error = PrctlError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::StartCode),
            2 => Ok(Self::EndCode),
            3 => Ok(Self::StartData),
            4 => Ok(Self::EndData),
            5 => Ok(Self::StartStack),
            6 => Ok(Self::StartBrk),
            7 => Ok(Self::Brk),
            8 => Ok(Self::ArgStart),
            9 => Ok(Self::ArgEnd),
            10 => Ok(Self::EnvStart),
            11 => Ok(Self::EnvEnd),
            12 => Ok(Self::Auxv),
            13 => Ok(Self::ExeFile),
            14 => Ok(Self::Map),
            15 => Ok(Self::MapSize),
            _ => Err(PrctlError::InvalidValue),
        }
    }
}

/// Validates a user-space address supplied to `PR_SET_MM` (must be strictly
/// below `user_limit` so kernel-space pointers are always rejected).
pub const fn validate_pr_set_mm_addr(addr: u64, user_limit: u64) -> Result<(), PrctlError> {
    if addr >= user_limit {
        return Err(PrctlError::InvalidValue);
    }
    Ok(())
}

/// Validates `PR_ELYSIA_SET_CACHE_EXCLUSIVE` arguments and returns the boolean mode.
pub const fn validate_cache_exclusive(
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<bool, PrctlError> {
    if (arg2 | arg3 | arg4) != 0 {
        return Err(PrctlError::InvalidValue);
    }
    match arg1 {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(PrctlError::InvalidValue),
    }
}

/// Ensures all supplied reserved trailing `prctl(2)` arguments are zero.
pub const fn require_zero_args(a: u64, b: u64, c: u64) -> Result<(), PrctlError> {
    if (a | b | c) != 0 {
        Err(PrctlError::InvalidValue)
    } else {
        Ok(())
    }
}

/// Safely narrows a `u64` `prctl(2)` argument to `u32`.
pub const fn narrow_u32(val: u64) -> Result<u32, PrctlError> {
    if val > u32::MAX as u64 {
        Err(PrctlError::InvalidValue)
    } else {
        Ok(val as u32)
    }
}

/// Safely narrows a `u64` `prctl(2)` argument to `u16`.
pub const fn narrow_u16(val: u64) -> Result<u16, PrctlError> {
    if val > u16::MAX as u64 {
        Err(PrctlError::InvalidValue)
    } else {
        Ok(val as u16)
    }
}

/// Validated `PR_ELYSIA_SET_PARTITION_QOS` parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionQosArgs {
    /// Class of Service ID.
    pub clos: u16,
    /// Resource Monitoring ID.
    pub rmid: u16,
    /// Cache Bitmask.
    pub cbm: u32,
    /// Memory Bandwidth Allocation percentage.
    pub mba: u16,
}

/// Validates `PR_ELYSIA_SET_PARTITION_QOS` scalar arguments.
pub const fn validate_partition_qos(
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<PartitionQosArgs, PrctlError> {
    let clos = match narrow_u16(arg1) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let rmid = match narrow_u16(arg2) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let cbm = match narrow_u32(arg3) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let mba = match narrow_u16(arg4) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok(PartitionQosArgs {
        clos,
        rmid,
        cbm,
        mba,
    })
}

/// Validated `PR_SET_MM` request action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrSetMmCheck {
    /// Query `PR_SET_MM_MAP_SIZE`.
    MapSize,
    /// Privileged mm-bound mutation (validated, requires `CAP_SYS_RESOURCE`).
    Privileged(PrSetMmOp),
}

/// Validated hardening `prctl(2)` command (`SHSTK`, `PAC`, `TAGGED_ADDR`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HardeningPrctlOp {
    /// `PR_GET_SHADOW_STACK_STATUS`.
    GetShstk,
    /// `PR_SET_SHADOW_STACK_STATUS`.
    SetShstk(u64),
    /// `PR_LOCK_SHADOW_STACK_STATUS`.
    LockShstk(u64),
    /// `PR_PAC_RESET_KEYS`.
    PacResetKeys(u64),
    /// `PR_PAC_SET_ENABLED_KEYS`.
    PacSetEnabledKeys(u64, u64),
    /// `PR_PAC_GET_ENABLED_KEYS`.
    PacGetEnabledKeys,
    /// `PR_SET_TAGGED_ADDR_CTRL`.
    SetTaggedAddr(u64),
    /// `PR_GET_TAGGED_ADDR_CTRL`.
    GetTaggedAddr,
}

/// Decodes and validates trailing-zero invariants for hardening `prctl(2)` ops.
pub const fn decode_hardening_op(
    op: i32,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> Result<Option<HardeningPrctlOp>, PrctlError> {
    match op {
        PR_GET_SHADOW_STACK_STATUS => {
            if (arg2 | arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::GetShstk))
            }
        }
        PR_SET_SHADOW_STACK_STATUS => {
            if (arg2 | arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::SetShstk(arg1)))
            }
        }
        PR_LOCK_SHADOW_STACK_STATUS => {
            if (arg2 | arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::LockShstk(arg1)))
            }
        }
        PR_PAC_RESET_KEYS => {
            if (arg2 | arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::PacResetKeys(arg1)))
            }
        }
        PR_PAC_SET_ENABLED_KEYS => {
            if (arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::PacSetEnabledKeys(arg1, arg2)))
            }
        }
        PR_PAC_GET_ENABLED_KEYS => {
            if (arg1 | arg2 | arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::PacGetEnabledKeys))
            }
        }
        PR_SET_TAGGED_ADDR_CTRL => {
            if (arg2 | arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::SetTaggedAddr(arg1)))
            }
        }
        PR_GET_TAGGED_ADDR_CTRL => {
            if (arg1 | arg2 | arg3 | arg4) != 0 {
                Err(PrctlError::InvalidValue)
            } else {
                Ok(Some(HardeningPrctlOp::GetTaggedAddr))
            }
        }
        _ => Ok(None),
    }
}

/// Validated `PR_ELYSIA_*` security/partition control operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElysiaPrctlOp {
    /// `PR_ELYSIA_SET_FAULT_POLICY`.
    SetFaultPolicy(u32, u64, u64, u64),
    /// `PR_ELYSIA_GET_FAULT_POLICY`.
    GetFaultPolicy,
    /// `PR_ELYSIA_SET_CHECKPOINT`.
    SetCheckpoint(u64, u64),
    /// `PR_ELYSIA_SET_PARTITION_QOS`.
    SetPartitionQos(PartitionQosArgs),
    /// `PR_ELYSIA_PARTITION_ACL`.
    PartitionAcl(u32, u32),
    /// `PR_ELYSIA_SET_CBS_BUDGET`.
    SetCbsBudget(u64, u64),
    /// `PR_ELYSIA_SET_CACHE_EXCLUSIVE`.
    SetCacheExclusive(bool),
    /// `PR_ELYSIA_CAP_ENTER`.
    CapEnter,
    /// `PR_ELYSIA_CAP_GETMODE`.
    CapGetMode,
    /// `PR_ELYSIA_CAP_RIGHTS_LIMIT`.
    CapRightsLimit(u64, u64),
    /// `PR_ELYSIA_CAP_IOCTLS_LIMIT`.
    CapIoctlsLimit(u64, u64, u64),
    /// `PR_ELYSIA_CAP_RIGHTS_GET`.
    CapRightsGet(u64),
    /// `PR_ELYSIA_SET_MEMGUARD`.
    SetMemguard(usize, u64, u64, u64),
    /// `PR_ELYSIA_OCI_SANDBOX_OP`.
    OciSandbox(u32, u64, u64, u64),
    /// `PR_ELYSIA_ZFS_LEASE_OP`.
    ZfsLease(u32, u64, u64, u64),
    /// `PR_ELYSIA_EAC_LOCKDOWN_OP`.
    EacLockdown(u32, u64, u64, u64),
    /// `PR_ELYSIA_VMM_NESTED_PROBE`.
    VmmNestedProbe(u32, u64, u64, u64),
    /// `PR_ELYSIA_SECURITY_SELFTEST`.
    SecuritySelftest(u32),
}

/// Decodes and validates scalar arguments for `PR_ELYSIA_*` prctl ops.
pub const fn decode_elysia_op(
    op: i32,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
) -> Result<Option<ElysiaPrctlOp>, PrctlError> {
    match op {
        PR_ELYSIA_SET_FAULT_POLICY => match narrow_u32(a1) {
            Ok(p) => Ok(Some(ElysiaPrctlOp::SetFaultPolicy(p, a2, a3, a4))),
            Err(e) => Err(e),
        },
        PR_ELYSIA_GET_FAULT_POLICY => Ok(Some(ElysiaPrctlOp::GetFaultPolicy)),
        PR_ELYSIA_SET_CHECKPOINT => Ok(Some(ElysiaPrctlOp::SetCheckpoint(a1, a2))),
        PR_ELYSIA_SET_PARTITION_QOS => match validate_partition_qos(a1, a2, a3, a4) {
            Ok(q) => Ok(Some(ElysiaPrctlOp::SetPartitionQos(q))),
            Err(e) => Err(e),
        },
        PR_ELYSIA_PARTITION_ACL => match (narrow_u32(a1), narrow_u32(a2)) {
            (Ok(x), Ok(y)) => Ok(Some(ElysiaPrctlOp::PartitionAcl(x, y))),
            _ => Err(PrctlError::InvalidValue),
        },
        PR_ELYSIA_SET_CBS_BUDGET => Ok(Some(ElysiaPrctlOp::SetCbsBudget(a1, a2))),
        PR_ELYSIA_SET_CACHE_EXCLUSIVE => match validate_cache_exclusive(a1, a2, a3, a4) {
            Ok(ex) => Ok(Some(ElysiaPrctlOp::SetCacheExclusive(ex))),
            Err(e) => Err(e),
        },
        PR_ELYSIA_CAP_ENTER => Ok(Some(ElysiaPrctlOp::CapEnter)),
        PR_ELYSIA_CAP_GETMODE => Ok(Some(ElysiaPrctlOp::CapGetMode)),
        PR_ELYSIA_CAP_RIGHTS_LIMIT => Ok(Some(ElysiaPrctlOp::CapRightsLimit(a1, a2))),
        PR_ELYSIA_CAP_IOCTLS_LIMIT => Ok(Some(ElysiaPrctlOp::CapIoctlsLimit(a1, a2, a3))),
        PR_ELYSIA_CAP_RIGHTS_GET => Ok(Some(ElysiaPrctlOp::CapRightsGet(a1))),
        PR_ELYSIA_SET_MEMGUARD => Ok(Some(ElysiaPrctlOp::SetMemguard(a1 as usize, a2, a3, a4))),
        PR_ELYSIA_OCI_SANDBOX_OP => match narrow_u32(a1) {
            Ok(s) => Ok(Some(ElysiaPrctlOp::OciSandbox(s, a2, a3, a4))),
            Err(e) => Err(e),
        },
        PR_ELYSIA_ZFS_LEASE_OP => match narrow_u32(a1) {
            Ok(s) => Ok(Some(ElysiaPrctlOp::ZfsLease(s, a2, a3, a4))),
            Err(e) => Err(e),
        },
        PR_ELYSIA_EAC_LOCKDOWN_OP => match narrow_u32(a1) {
            Ok(s) => Ok(Some(ElysiaPrctlOp::EacLockdown(s, a2, a3, a4))),
            Err(e) => Err(e),
        },
        PR_ELYSIA_VMM_NESTED_PROBE => match narrow_u32(a1) {
            Ok(s) => Ok(Some(ElysiaPrctlOp::VmmNestedProbe(s, a2, a3, a4))),
            Err(e) => Err(e),
        },
        PR_ELYSIA_SECURITY_SELFTEST => match narrow_u32(a1) {
            Ok(s) => Ok(Some(ElysiaPrctlOp::SecuritySelftest(s))),
            Err(e) => Err(e),
        },
        _ => Ok(None),
    }
}

/// Priority target selector: process ID (`PRIO_PROCESS`).
pub const PRIO_PROCESS: i32 = 0;
/// Priority target selector: process group ID (`PRIO_PGRP`).
pub const PRIO_PGRP: i32 = 1;
/// Priority target selector: user ID (`PRIO_USER`).
pub const PRIO_USER: i32 = 2;
/// Lowest (highest scheduling priority) Linux nice value.
pub const NICE_MIN: i32 = -20;
/// Highest (lowest scheduling priority) Linux nice value.
pub const NICE_MAX: i32 = 19;

/// Validates `getpriority(2)` / `setpriority(2)` `which` selector.
pub const fn validate_priority_which(which: i32) -> Result<i32, PrctlError> {
    if which == PRIO_PROCESS || which == PRIO_PGRP || which == PRIO_USER {
        Ok(which)
    } else {
        Err(PrctlError::InvalidValue)
    }
}

/// Clamps a requested nice value into `[NICE_MIN, NICE_MAX]`.
#[must_use]
pub const fn clamp_nice(raw: i32) -> i8 {
    if raw < NICE_MIN {
        NICE_MIN as i8
    } else if raw > NICE_MAX {
        NICE_MAX as i8
    } else {
        raw as i8
    }
}

/// Converts a nice value (`-20..=19`) to Linux `getpriority(2)` return encoding (`1..=40`).
#[must_use]
pub const fn nice_to_getpriority_ret(nice: i8) -> usize {
    (20 - clamp_nice(nice as i32) as i32) as usize
}

/// Maximum entries tracked in [`NiceTable`].
pub const MAX_NICE_ENTRIES: usize = 4096;

/// Bounded pure-safe per-target nice value table for `getpriority`/`setpriority`.
pub struct NiceTable {
    entries: alloc::collections::BTreeMap<u64, i8>,
}

impl NiceTable {
    /// Creates an empty nice table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: alloc::collections::BTreeMap::new(),
        }
    }

    /// Reads the nice value for `key` (defaults to `0`).
    #[must_use]
    pub fn get(&self, key: u64) -> i8 {
        self.entries.get(&key).copied().unwrap_or(0)
    }

    /// Validates and updates the nice value for `key`.
    pub fn set(&mut self, key: u64, raw_prio: i32, has_cap_sys_nice: bool) -> Result<(), i32> {
        let new_nice = clamp_nice(raw_prio);
        let cur = self.get(key);
        if !can_set_nice(cur, new_nice, has_cap_sys_nice) {
            return Err(-1);
        }
        if self.entries.len() >= MAX_NICE_ENTRIES && !self.entries.contains_key(&key) {
            return Err(-28);
        }
        self.entries.insert(key, new_nice);
        Ok(())
    }
}

impl Default for NiceTable {
    fn default() -> Self {
        Self::new()
    }
}

/// Checks whether lowering a nice value (`new_nice < cur_nice`) is permitted.
#[must_use]
pub const fn can_set_nice(cur_nice: i8, new_nice: i8, has_cap_sys_nice: bool) -> bool {
    new_nice >= cur_nice || has_cap_sys_nice
}

/// Decodes and validates scalar arguments for `PR_SET_MM`.
pub fn validate_pr_set_mm_request(arg1: u64, arg2: u64) -> Result<PrSetMmCheck, PrctlError> {
    let subop = PrSetMmOp::try_from(arg1)?;
    if subop == PrSetMmOp::MapSize {
        return Ok(PrSetMmCheck::MapSize);
    }
    if subop != PrSetMmOp::ExeFile {
        validate_pr_set_mm_addr(arg2, 0x0000_8000_0000_0000)?;
    }
    Ok(PrSetMmCheck::Privileged(subop))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ambient_op_decoding() {
        assert_eq!(AmbientCapOp::try_from(1), Ok(AmbientCapOp::IsSet));
        assert_eq!(AmbientCapOp::try_from(2), Ok(AmbientCapOp::Raise));
        assert_eq!(AmbientCapOp::try_from(3), Ok(AmbientCapOp::Lower));
        assert_eq!(AmbientCapOp::try_from(4), Ok(AmbientCapOp::ClearAll));
        assert_eq!(AmbientCapOp::try_from(0), Err(PrctlError::InvalidValue));
        assert_eq!(AmbientCapOp::try_from(5), Err(PrctlError::InvalidValue));
    }

    #[test]
    fn validators_match_linux_semantics() {
        assert_eq!(capability_bit_mask(0), Ok(1));
        assert_eq!(capability_bit_mask(63), Ok(1u64 << 63));
        assert_eq!(capability_bit_mask(64), Err(PrctlError::InvalidValue));

        assert_eq!(validate_pdeathsig(0), Ok(()));
        assert_eq!(validate_pdeathsig(64), Ok(()));
        assert_eq!(validate_pdeathsig(65), Err(PrctlError::InvalidValue));

        assert_eq!(validate_dumpable(0), Ok(0));
        assert_eq!(validate_dumpable(1), Ok(1));
        assert_eq!(validate_dumpable(2), Err(PrctlError::InvalidValue));

        assert_eq!(validate_no_new_privs(1, 0), Ok(()));
        assert_eq!(validate_no_new_privs(0, 0), Err(PrctlError::InvalidValue));
        assert_eq!(validate_no_new_privs(1, 1), Err(PrctlError::InvalidValue));

        assert_eq!(validate_cache_exclusive(0, 0, 0, 0), Ok(false));
        assert_eq!(validate_cache_exclusive(1, 0, 0, 0), Ok(true));
        assert_eq!(
            validate_cache_exclusive(2, 0, 0, 0),
            Err(PrctlError::InvalidValue)
        );
        assert_eq!(
            validate_cache_exclusive(1, 1, 0, 0),
            Err(PrctlError::InvalidValue)
        );

        assert_eq!(PrSetMmOp::try_from(1), Ok(PrSetMmOp::StartCode));
        assert_eq!(PrSetMmOp::try_from(15), Ok(PrSetMmOp::MapSize));
        assert_eq!(PrSetMmOp::try_from(0), Err(PrctlError::InvalidValue));
        assert_eq!(PrSetMmOp::try_from(16), Err(PrctlError::InvalidValue));
        assert_eq!(
            validate_pr_set_mm_addr(0x1000, 0x0000_8000_0000_0000),
            Ok(())
        );
        assert_eq!(
            validate_pr_set_mm_addr(0xffff_8000_0000_0000, 0x0000_8000_0000_0000),
            Err(PrctlError::InvalidValue)
        );

        let latch = AtomicNoNewPrivsLatch::new();
        assert!(!latch.is_set());
        assert_eq!(latch.set_no_new_privs(0, 0), Err(PrctlError::InvalidValue));
        assert!(!latch.is_set());
        assert_eq!(latch.set_no_new_privs(1, 0), Ok(()));
        assert!(latch.is_set());
        assert_eq!(latch.set_no_new_privs(0, 0), Err(PrctlError::InvalidValue));
        assert!(latch.is_set());

        assert_eq!(validate_priority_which(PRIO_PROCESS), Ok(PRIO_PROCESS));
        assert_eq!(validate_priority_which(PRIO_PGRP), Ok(PRIO_PGRP));
        assert_eq!(validate_priority_which(PRIO_USER), Ok(PRIO_USER));
        assert_eq!(validate_priority_which(3), Err(PrctlError::InvalidValue));
        assert_eq!(clamp_nice(-99), -20);
        assert_eq!(clamp_nice(99), 19);
        assert_eq!(clamp_nice(9), 9);
        assert_eq!(nice_to_getpriority_ret(0), 20);
        assert_eq!(nice_to_getpriority_ret(-20), 40);
        assert_eq!(nice_to_getpriority_ret(19), 1);
        assert!(can_set_nice(0, 9, false));
        assert!(!can_set_nice(0, -1, false));
        assert!(can_set_nice(0, -1, true));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_pr_set_mm_op_and_addr_bounds() {
        let raw: u64 = kani::any();
        assert_eq!(PrSetMmOp::try_from(raw).is_ok(), (1..=15).contains(&raw));

        let addr: u64 = kani::any();
        let limit: u64 = kani::any();
        assert_eq!(validate_pr_set_mm_addr(addr, limit).is_ok(), addr < limit);
    }

    #[kani::proof]
    fn kani_no_new_privs_absorbing_latch() {
        let cur: bool = kani::any();
        let arg1: u64 = kani::any();
        let arg2: u64 = kani::any();
        match nnp_latch_transition(cur, arg1, arg2) {
            Ok(next) => {
                assert_eq!(arg1, 1);
                assert_eq!(arg2, 0);
                assert!(next);
            }
            Err(PrctlError::InvalidValue) => {
                assert!(arg1 != 1 || arg2 != 0);
            }
        }
        let latch = AtomicNoNewPrivsLatch::new();
        assert_eq!(latch.set_no_new_privs(1, 0), Ok(()));
        let _ = latch.set_no_new_privs(arg1, arg2);
        assert!(latch.is_set());
    }

    #[kani::proof]
    fn kani_priority_bounds_and_perm() {
        let which: i32 = kani::any();
        assert_eq!(
            validate_priority_which(which).is_ok(),
            (0..=2).contains(&which)
        );
        let raw: i32 = kani::any();
        let clamped = clamp_nice(raw);
        assert!((-20..=19).contains(&clamped));
        let ret = nice_to_getpriority_ret(clamped);
        assert!((1..=40).contains(&ret));
        let cur: i8 = kani::any();
        let cap: bool = kani::any();
        if !cap && clamped < cur {
            assert!(!can_set_nice(cur, clamped, false));
        }
    }
}
