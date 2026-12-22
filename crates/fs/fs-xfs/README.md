# fs-xfs

Pure-safe, zero-dependency, `#![forbid(unsafe_code)]`, `#![no_std]`-compatible
read/write XFS v5 filesystem crate for Elysia.

## Modules

- `crc32c`: Castagnoli CRC32C checksum and XFS v5 metadata header verifier.
- `sb`: XFS v5 superblock (`0x58465342`) big-endian codec with CRC32C validation.
- `ag`: `AGF` (`0x58414746`), `AGI` (`0x58414749`), and `AGFL` (`0x5841474C`)
  headers with exact free-block conservation accounting.
- `extent`: 128-bit XFS `xfs_bmbt_rec` extent codec, overlap detection, and
  split/merge free-extent allocator.
- `inode`: XFS v3 on-disk inode (`0x494e`) big-endian codec with CRC32C.
- `dir`: directory entries (`create`, `lookup`, `readdir`, `unlink`).
- `log`: XFS journal log record framing (`0xFEEDBABA`), LSN ordering, CRC32C
  verification, and idempotent replay.
- `fs`: full RW XFS v5 filesystem (`format`, `mount_from_sectors`, `create`,
  `mkdir`, `write`, `read`, `truncate`, `unlink`, `readdir`, `sync_journal`,
  `replay_journal`, and `check_invariants`).

## Verification

- Host unit tests and live `mkfs.xfs` (`xfsprogs 7.2.1`) differential header
  verification (when `mkfs.xfs` is available on `PATH`).
- Kani formal verification proofs (zero `kani::assume`) covering extent
  non-overlap, CRC32C tamper rejection, AG free-block conservation, and
  non-vacuity witnesses.
- Miri Tree Borrows with leak detection enabled.

## License

Dual-licensed under `MIT OR Apache-2.0`.
