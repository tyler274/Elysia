//! Clean-room Darwin BSD syscall dispatch, `mach_msg2`, `kqueue`, and
//! `libdispatch` capability-bounded ABI contracts plus APFS-to-ZFS hooks.

use crate::MachoError;

/// Shift placing the Darwin syscall class nibble in the upper byte.
pub const BSD_SYSCALL_CLASS_SHIFT: u32 = 24;
/// Darwin class code for Mach traps.
pub const MACH_TRAP_CLASS: u32 = 1;
/// Darwin class code for BSD syscalls.
pub const BSD_SYSCALL_CLASS: u32 = 2;
/// Maximum allowed BSD syscall number accepted by clean-room dispatch.
pub const MAX_BSD_SYSCALL_NUM: u32 = 600;
/// Maximum `mach_msg2` message size in bytes (16 KiB).
pub const MAX_MACH_MSG_BYTES: u32 = 16_384;
/// Maximum `kqueue` events accepted in a single batch.
pub const MAX_KQUEUE_EVENTS: usize = 256;
/// Maximum worker concurrency for a `libdispatch` queue.
pub const MAX_DISPATCH_CONCURRENCY: u32 = 64;
/// Maximum UTF-8 byte length for an APFS hook path.
pub const MAX_APFS_PATH_BYTES: usize = 1_024;

/// Capability bit allowing read/write BSD filesystem syscalls.
pub const CAP_BSD_FS: u64 = 1 << 0;
/// Capability bit allowing BSD process query/exit syscalls.
pub const CAP_BSD_PROC: u64 = 1 << 1;
/// Capability bit allowing `mach_msg2` IPC calls.
pub const CAP_MACH_IPC: u64 = 1 << 2;
/// Capability bit allowing `kqueue` event loops.
pub const CAP_KQUEUE: u64 = 1 << 3;
/// Capability bit allowing `libdispatch` workqueue submission.
pub const CAP_DISPATCH: u64 = 1 << 4;
/// Capability bit allowing APFS `clonefile` mapped onto ZFS reflink clones.
pub const CAP_APFS_CLONE: u64 = 1 << 5;

/// Validated dispatch route for a Darwin syscall or Mach trap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DarwinSyscallRoute {
    /// Routed to Elysia POSIX/VFS backend (`read`, `write`, `openat`, `stat`).
    BsdFilesystem(u32),
    /// Routed to Elysia process/thread control (`getpid`, `exit`, `mmap`).
    BsdProcess(u32),
    /// Routed to capability-bounded `mach_msg2` IPC bridge.
    MachTrap(u32),
}

/// Validated `mach_msg2` header summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachMsg2Header {
    /// Message flags/bits.
    pub bits: u32,
    /// Total message size in bytes (4-byte aligned, `24..=MAX_MACH_MSG_BYTES`).
    pub size: u32,
    /// Destination port handle (non-zero).
    pub remote_port: u32,
    /// Optional reply port handle.
    pub local_port: u32,
    /// Message identifier.
    pub id: u32,
}

/// `kqueue` event batch request specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KqueueEventSpec {
    /// Number of change entries in the batch.
    pub changelist_len: usize,
    /// Number of output event slots requested.
    pub eventlist_len: usize,
}

/// `libdispatch` queue policy descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchQueueConfig {
    /// Maximum concurrent workers (`1..=MAX_DISPATCH_CONCURRENCY`).
    pub max_concurrency: u32,
    /// Whether the queue is serial (`max_concurrency == 1`).
    pub serial: bool,
    /// Worker stack size in bytes (`16_384..=8_388_608`).
    pub stack_bytes: u32,
}

/// APFS filesystem hook operation mapped onto `elysia-zfs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApfsHookOp {
    /// Case-insensitive path lookup.
    LookupCaseInsensitive,
    /// Copy-on-write file clone (`clonefile`).
    CloneFile,
    /// Read-only snapshot access.
    SnapshotRead,
}

/// Request targeting an APFS compatibility hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApfsHookRequest<'a> {
    /// Requested operation.
    pub op: ApfsHookOp,
    /// Absolute POSIX-style path to validate.
    pub path: &'a str,
}

/// Concrete `elysia-zfs` backing target selected by [`validate_apfs_hook`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZfsBackingTarget {
    /// Dataset with `casesensitivity=insensitive`.
    ZfsCaseInsensitiveLookup,
    /// Block-cloning / reflink dataset clone.
    ZfsReflinkClone,
    /// Read-only ZFS snapshot dataset mount.
    ZfsSnapshotRead,
}

/// Decodes and authorizes a raw Darwin syscall number under capability bits.
pub const fn decode_darwin_syscall(
    raw_num: u32,
    caps: u64,
) -> Result<DarwinSyscallRoute, MachoError> {
    let class = raw_num >> BSD_SYSCALL_CLASS_SHIFT;
    let num = raw_num & ((1u32 << BSD_SYSCALL_CLASS_SHIFT) - 1);
    match class {
        MACH_TRAP_CLASS => {
            if num == 0 || num > MAX_BSD_SYSCALL_NUM {
                return Err(MachoError::SyscallDenied);
            }
            if (caps & CAP_MACH_IPC) == 0 {
                return Err(MachoError::CapabilityDenied);
            }
            Ok(DarwinSyscallRoute::MachTrap(num))
        }
        BSD_SYSCALL_CLASS => {
            if num == 0 || num > MAX_BSD_SYSCALL_NUM {
                return Err(MachoError::SyscallDenied);
            }
            match num {
                // Clean-room subset: exit(1), getpid(20), mmap(197).
                1 | 20 | 197 => {
                    if (caps & CAP_BSD_PROC) == 0 {
                        return Err(MachoError::CapabilityDenied);
                    }
                    Ok(DarwinSyscallRoute::BsdProcess(num))
                }
                // Clean-room subset: read(3), write(4), open(5), close(6), stat64(338).
                3 | 4 | 5 | 6 | 338 => {
                    if (caps & CAP_BSD_FS) == 0 {
                        return Err(MachoError::CapabilityDenied);
                    }
                    Ok(DarwinSyscallRoute::BsdFilesystem(num))
                }
                _ => Err(MachoError::SyscallDenied),
            }
        }
        _ => Err(MachoError::SyscallDenied),
    }
}

/// Validates a `mach_msg2` header against size, alignment, port, and capability checks.
pub const fn validate_mach_msg2(header: MachMsg2Header, caps: u64) -> Result<(), MachoError> {
    if (caps & CAP_MACH_IPC) == 0 {
        return Err(MachoError::CapabilityDenied);
    }
    if header.size < 24 || header.size > MAX_MACH_MSG_BYTES || !header.size.is_multiple_of(4) {
        return Err(MachoError::InvalidMachMsg);
    }
    if header.remote_port == 0 {
        return Err(MachoError::InvalidMachMsg);
    }
    Ok(())
}

/// Validates a `kqueue` event batch specification.
pub const fn validate_kqueue_batch(spec: KqueueEventSpec, caps: u64) -> Result<(), MachoError> {
    if (caps & CAP_KQUEUE) == 0 {
        return Err(MachoError::CapabilityDenied);
    }
    if spec.changelist_len > MAX_KQUEUE_EVENTS
        || spec.eventlist_len > MAX_KQUEUE_EVENTS
        || (spec.changelist_len == 0 && spec.eventlist_len == 0)
    {
        return Err(MachoError::InvalidKqueueBatch);
    }
    Ok(())
}

/// Validates a `libdispatch` queue policy descriptor.
pub const fn validate_dispatch_queue(
    cfg: DispatchQueueConfig,
    caps: u64,
) -> Result<(), MachoError> {
    if (caps & CAP_DISPATCH) == 0 {
        return Err(MachoError::CapabilityDenied);
    }
    if cfg.max_concurrency == 0 || cfg.max_concurrency > MAX_DISPATCH_CONCURRENCY {
        return Err(MachoError::InvalidDispatchConfig);
    }
    if cfg.serial && cfg.max_concurrency != 1 {
        return Err(MachoError::InvalidDispatchConfig);
    }
    if cfg.stack_bytes < 16_384 || cfg.stack_bytes > 8_388_608 {
        return Err(MachoError::InvalidDispatchConfig);
    }
    Ok(())
}

fn eq_ascii_icase(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Validates an APFS hook path and maps it onto its `elysia-zfs` backing target.
pub fn validate_apfs_hook(
    req: ApfsHookRequest<'_>,
    caps: u64,
) -> Result<ZfsBackingTarget, MachoError> {
    let bytes = req.path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_APFS_PATH_BYTES || bytes[0] != b'/' {
        return Err(MachoError::InvalidApfsPath);
    }
    if req.path.contains("//") || req.path.contains('\\') {
        return Err(MachoError::InvalidApfsPath);
    }
    for &b in bytes {
        if b < 0x20 || b == 0x7f {
            return Err(MachoError::InvalidApfsPath);
        }
    }
    for seg in req.path.split('/') {
        if seg == "." || seg == ".." {
            return Err(MachoError::InvalidApfsPath);
        }
    }
    let first = req.path.split('/').find(|s| !s.is_empty()).unwrap_or("");
    if eq_ascii_icase(first, "boot")
        || eq_ascii_icase(first, "dev")
        || eq_ascii_icase(first, "etc")
        || eq_ascii_icase(first, "proc")
        || eq_ascii_icase(first, "sys")
        || eq_ascii_icase(first, "rpool")
    {
        return Err(MachoError::InvalidApfsPath);
    }
    let lower_sbctl_check = req.path.len() >= 14;
    if lower_sbctl_check
        && req
            .path
            .split('/')
            .nth(1)
            .is_some_and(|s| s.eq_ignore_ascii_case("var"))
        && req
            .path
            .split('/')
            .nth(2)
            .is_some_and(|s| s.eq_ignore_ascii_case("lib"))
        && req
            .path
            .split('/')
            .nth(3)
            .is_some_and(|s| s.eq_ignore_ascii_case("sbctl"))
    {
        return Err(MachoError::InvalidApfsPath);
    }

    match req.op {
        ApfsHookOp::LookupCaseInsensitive => Ok(ZfsBackingTarget::ZfsCaseInsensitiveLookup),
        ApfsHookOp::CloneFile => {
            if (caps & CAP_APFS_CLONE) == 0 {
                return Err(MachoError::CapabilityDenied);
            }
            Ok(ZfsBackingTarget::ZfsReflinkClone)
        }
        ApfsHookOp::SnapshotRead => Ok(ZfsBackingTarget::ZfsSnapshotRead),
    }
}
