# fs-exfat

Pure-safe `#![no_std]` (`alloc`) read-write exFAT filesystem crate for
[Elysia](https://github.com/tyler274/Elysia).

## Features

- Main and backup Volume Boot Region (VBR) encoding, parsing, and exact exFAT rolling 32-bit
  checksum verification across sectors 0..11 (skipping `VolumeFlags` and `PercentInUse`).
- FAT table chain traversal with cycle detection (`FREE`, `BAD`, `EOC` markers) and strict
  allocation bitmap conservation invariants.
- Full support for both contiguous `NoFatChain` (`0x02`) fast-path files and fragmented
  FAT-chained files.
- Complete directory entry-set codec (`File` `0x85`, `StreamExtension` `0xC0`, `FileName` `0xC1`
  UTF-16LE chunks) with exact 16-bit entry-set checksum and casefolded UTF-16LE `NameHash`.
- In-memory read-write `ExfatVolume` supporting `format`, `create_file`, `mkdir`, `write_file`,
  `read_file`, `delete`, `lookup`, `list_dir`, and `verify_volume`.

## Safety and Verification

Enforces `#![no_std]` and `#![forbid(unsafe_code)]` with zero external dependencies.
Verified with host unit tests, Miri strict-provenance Tree Borrows (leak detection enabled), and
zero-`kani::assume` Kani bounded model checking harnesses.

## Links

- Repository: <https://github.com/tyler274/Elysia>
- Stack overview: <https://github.com/tyler274/elysian-realm/tree/main/docs/book>

## License

Dual-licensed under Apache-2.0 OR MIT.
