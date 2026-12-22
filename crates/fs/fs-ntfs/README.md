# fs-ntfs

Pure-safe `#![no_std]` (`alloc`) read-write NTFS (`ntfs3`-compatible) filesystem crate for
[Elysia](https://github.com/tyler274/Elysia).

## Features

- NTFS boot sector parsing, encoding, and geometry validation (`NTFS    ` OEM ID, `0xAA55` trailer,
  record size decoding including negative power-of-two encodings).
- MFT record header and Update Sequence Array (USA) fixup-array application and torn-write checks.
- Resident and non-resident attribute helpers with lossless delta-encoded signed data-run (runlist)
  decoding, encoding, and sparse-run handling.
- `$Bitmap` cluster allocator with strict allocation/free conservation invariants.
- UTF-16LE case folding (`$UpCase` ASCII/Latin-1 subset) for case-insensitive directory lookups.
- In-memory read-write `NtfsVolume` supporting `format`, `create_file`, `mkdir`, `write_file`,
  `read_file`, `delete_file`, `lookup`, `list_dir`, and `verify_volume`.

## Safety and Verification

Enforces `#![no_std]` and `#![forbid(unsafe_code)]` with zero external dependencies.
Verified with host unit tests, Miri strict-provenance Tree Borrows (leak detection enabled), and
zero-`kani::assume` Kani bounded model checking harnesses.

## Links

- Repository: <https://github.com/tyler274/Elysia>
- Stack overview: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License

Dual-licensed under Apache-2.0 OR MIT.
