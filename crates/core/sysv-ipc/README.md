# elysia-sysv-ipc

Pure-safe `#![no_std]` System V IPC semaphore set and shared-memory metadata
engine (`DAB-3684`, `DAB-3680`) for Elysia. Zero `unsafe`, zero external runtime
dependencies.

## Modules

- `uapi`: Linux `x86_64` SysV IPC constants, permission checks, and pure-safe
  little-endian codecs for `sembuf`, `semid64_ds`, `shmid64_ds`, `seminfo`, and
  `shminfo`.
- `sem`: bounded semaphore set table (`MAX_SEM_SETS = 128`,
  `MAX_SEMS_PER_SET = 64`, `SEMVMX = 32767`) with atomic `semop`/`semtimedop`
  rollback, per-process `SEM_UNDO` tracking, and `semctl` operations.
- `shm`: bounded shared-memory metadata table (`MAX_SHM_SEGS = 128`) with
  attach/detach tracking and deferred `IPC_RMID` reclamation.
