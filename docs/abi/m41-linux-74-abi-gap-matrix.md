# M41 Linux 7.4+ ABI Gap Matrix

Baseline verified against `master@05397fc156d562b75a32cfdd8ef6df34bbdb9b09`.

## Status of `DAB-3496` POSIX / VFS audit items

| Item | Area | Status on `master@05397fc1` | Evidence |
| --- | --- | --- | --- |
| `#122` | `FdTable::take_cloexec_entries` bitmap clear | Already fixed | `crates/core/fd-table/src/lib.rs:510-527` decrements `open_count`, clears `used_bits[idx >> 6]`, and lowers `next_fd_hint`. |
| `#102` | `getxattr`/`setxattr`/`listxattr`/`removexattr` mount-resolved inode | Already fixed | `crates/kernel/src/fs/syscalls/{getxattr,setxattr,listxattr,removexattr}.rs` resolve paths via `VFS.resolve_path` / `resolve_path_nofollow` (and `prepare_xattrat` -> `resolve_path_flags`), which call `walk()` -> `walk_raw(..., enter_final: true, task)` (`crates/kernel/src/fs/mod.rs:801-812,889-891`). |
| `#113` | `RUsage` fields beyond `utime`/`stime` | Open (deferred) | `ThreadGroup` (`crates/kernel/src/process/thread_group.rs:101-130`) tracks only `utime`, `stime`, and `last_account`. `sys_getrusage` (`crates/kernel/src/clock/syscalls/gettime.rs:111-115`) leaves the other 14 fields at `0`; `sys_wait4` (`wait.rs:332`) and `sys_waitid` (`wait.rs:446`) write `RUsage::default()`. Populating `maxrss`/`minflt`/`majflt`/`nvcsw`/`nivcsw`/`nsignals`/`inblock`/`oublock`/`msgsnd`/`msgrcv` requires new `Atomic*` counters on `ThreadGroup`/`Task` plus fault, scheduler, IPC, and block hooks. |
| `#228` | `CLONE_THREAD` `pids.max` enforcement | Fixed in this PR | `crates/fs/fs-cgroup/src/lib.rs` adds `try_reserve_thread`, switches `pending_pids` to `BTreeMap<u32, u32>`, and counts live threads + pending reservations in `check_admission_locked` and `pids.current`; wired in `crates/kernel/src/drivers/fs/cgroup/mod.rs` and `crates/kernel/src/process/clone.rs`. |

## Remaining L1 Linux 7.4+ ABI gaps

| Gap | Syscall / Path | Current behavior | Location | Next step |
| --- | --- | --- | --- | --- |
| `io_uring_setup` | `nr=425..=427` (`io_uring_setup`, `io_uring_enter`, `io_uring_register`) | Returns `Err(KernelError::NotSupported)` (`ENOSYS`); validation helper exists only in `crates/core/epoll/src/uring74.rs:40,64`. | `crates/kernel/src/arch/x86_64/exceptions/syscall.rs:1487` | Implement SQ/CQ ring mmap + submit/complete loop backed by `uring74` validation. |
| Go `gh` `rt_sigaction` | `rt_sigaction` (`SA_RESTORER`, `SA_ONSTACK`) | Stores and returns `action`, `restorer`, `flags`, and `mask` verbatim; validate Go runtime `SA_ONSTACK`/`SA_SIGINFO` signal frame delivery under L1 boot (`gh`). | `crates/kernel/src/process/thread_group/signal/sigaction.rs:21-22,51-63,90-129` | Capture Go `gh` signal-stack/restorer trace on L1 boot and verify altstack trampoline behavior. |
| `pivot_root` | `nr=155` | No dedicated dispatch arm; falls through to the syscall fallback arm (`_ =>`). | `crates/kernel/src/arch/x86_64/exceptions/syscall.rs:1593` | Add pure-safe mount-namespace root swap validation and wire `sys_pivot_root`. |
| `quotactl_fd` | `nr=443` | Returns `Err(KernelError::NotSupported)` (`ENOSYS`). | `crates/kernel/src/arch/x86_64/exceptions/syscall.rs:1487` | Define quota ops interface on `Filesystem` / VFS and wire `sys_quotactl_fd`. |
| `setsockopt(1, 26)` | `SOL_SOCKET` (`1`), `SO_ATTACH_FILTER` (`26`) | Explicitly mapped to `SetSockOptAction::NotSupported` (`EOPNOTSUPP`). | `crates/net/net-sockopt/src/lib.rs:39`, `crates/net/net-sockopt/src/dispatch.rs:64`, `crates/kernel/src/net/syscalls/sockopt.rs:67` | Wire classic BPF filter validation/execution via `crates/security/bpf` or keep fail-closed `EOPNOTSUPP` if unsupported. |
| `fat32fs` | `statfs` / driver split | Kernel driver mounts `elysia_lib::fs::filesystems::fat32::Fat32Filesystem`, separate from `crates/fs/fs-fat32/src/lib.rs:495-515` (which populates `blocks`/`blocks_free` and leaves `files`/`files_free = 0`). | `crates/kernel/src/drivers/fs/fat32.rs:2-4`, `crates/fs/fs-fat32/src/lib.rs:495-515` | Consolidate onto a single FAT32 implementation with accurate `statfs` counters (`#256` tracked separately). |
| `net-fw` TX drop | Outbound Ethernet frame filtering | `allow_eth_frame(frame, false)` drops IPv4/IPv6 frames when `filter_tx_packet("eth0", payload)` returns `None`, logging only at `debug!`. | `crates/kernel/src/net/mod.rs:122-146,556-559` | Audit default route / outbound rule seeding on L1 boot and expose drop counters for diagnosing silent TX drops. |
