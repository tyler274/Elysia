//! Documented `pub(crate)` wrappers around repeated `libc` process and
//! `prctl(2)` syscall boundaries used across `usertest`.

/// Invokes `SYS_prctl` with raw 64-bit register arguments.
pub(crate) fn prctl_syscall(op: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> i64 {
    // SAFETY: `SYS_prctl` passes integer option and argument words directly to
    // the kernel, which validates option codes, capabilities, and any
    // user-space addresses before dereferencing them.
    unsafe { libc::syscall(libc::SYS_prctl, op, arg1, arg2, arg3, arg4) as i64 }
}

/// Invokes `libc::prctl` with integer option and argument words.
pub(crate) fn prctl(
    option: libc::c_int,
    arg2: u64,
    arg3: u64,
    arg4: u64,
    arg5: u64,
) -> libc::c_int {
    // SAFETY: `prctl` passes integer option and argument words directly to the
    // kernel, which validates option codes and any user-space addresses.
    unsafe { libc::prctl(option, arg2, arg3, arg4, arg5) }
}

/// Spawns an isolated child process with `libc::fork()`.
pub(crate) fn fork() -> libc::pid_t {
    // SAFETY: Each registered `usertest` case runs in its own child process.
    // Callers check the returned PID and execute only async-signal-safe calls
    // (or `_exit`) in the child branch.
    unsafe { libc::fork() }
}

/// Waits for `pid` with `options`, writing the wait status into `status`.
pub(crate) fn waitpid(
    pid: libc::pid_t,
    status: &mut libc::c_int,
    options: libc::c_int,
) -> libc::pid_t {
    // SAFETY: `status` is a valid, exclusively borrowed writable `c_int`.
    unsafe { libc::waitpid(pid, status, options) }
}
