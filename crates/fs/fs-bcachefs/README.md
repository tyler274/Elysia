# fs-bcachefs

Clean-room, pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` (`alloc`) read/write
bcachefs crate for Elysia (`MIT OR Apache-2.0`, zero external dependencies).

Implemented strictly from the public bcachefs on-disk format specification with
zero GPL or CDDL source code copied.

## Scope

- Multi-copy `bch_sb` + `bch_sb_layout` superblock parser/encoder with CRC32C
  checksum verification, TLV section walker (`members_v1`, `members_v2`, `ext`,
  `clean`, etc.), and highest-`seq` copy selection. Verified bit-exact against
  `bcachefs-tools 1.39.7` (`format`, `show-super`, `fsck -n`).
- CRC32C (slicing-by-8 `const fn`), SipHash-2-4 directory name hashing, and
  ASCII casefold helpers.
- Clean-room COW btree nodes, `jset` journal ring with strictly monotonic replay
  and cycle/step caps, bucket allocator with generation tracking and TRIM/discard
  queueing, POSIX file/directory/symlink/hardlink/xattr RW operations, and
  poisoned flash-read rejection.
- Note: Full Linux/bcachefs-tools packed bset/varint/LZ4 21-btree interoperability,
  multi-device RAID/erasure coding, snapshots, encryption, and compression are
  outside this initial bring-up crate's scope.
