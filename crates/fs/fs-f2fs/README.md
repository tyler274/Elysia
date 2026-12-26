# fs-f2fs

Clean-room, pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` (`alloc`) read/write
implementation of the Flash-Friendly File System (F2FS) on-disk format for Elysia.

License: `MIT OR Apache-2.0`.

## Implemented Components

- Dual superblock parser/encoder (`0xF2F5_2010`, optional CRC32 checksum, poisoned-read rejection)
- Ping-pong checkpoint packs with CRC32 and footer version matching, `NAT`/`SIT` version bitmaps
- `SIT` (512-bit block valid maps), `NAT` (455 entries/block), `SSA` (512 summary entries/block)
- 6-log hot/warm/cold segment allocator (`CursegType`) and queued TRIM/discard ranges
- Node blocks (`Inode`, direct, indirect, double-indirect) with inline data, inline dentry, inline xattr, extra_attr, and bounded cycle-checked walks
- Standard 214-slot dentry blocks, inline dentry blocks, clean-room TEA-based dentry hashing, and ASCII/UTF-8 casefold support
- `fsync` roll-forward recovery along the `WarmNode` `next_blkaddr` chain with `cp_ver` and cycle guards
- Bidirectional `mkfs.f2fs` / `fsck.f2fs` interoperability tests (host)
