# `libkernel-fuzz`

libFuzzer parser targets, checked-in seed corpora and a corpus replay test for elysia-lib

## Metadata

- **Repository:** [`tyler274/Elysia`](https://github.com/tyler274/Elysia)
- **Path:** `fuzz`
- **Version:** `0.0.0`
- **License:** `MIT`
- **Properties:** Library crate

## Build & Test

```sh
cargo test -p libkernel-fuzz
```

*(Target-specific `no_std`/UEFI crates may require `--target` flags matching repository CI.)*
