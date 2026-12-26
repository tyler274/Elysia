# Wave 76 Track 76E: Independent Filesystem Zen 5 Baseline Profiling (`DAB-1388`)

Independent `--release` paired A/B profiling across `fs-xfs`, `elysia-zfs`, and
`fs-ext4` on AMD Ryzen 9 9950X3D (Zen 5), with `core::hint::black_box` and
31-round p50/p95/p99 sampling (15 rounds for the 2,048-live-inode cache case).

Scope note: `crates/fs/fs-xfs/src/` was inspected **read-only** because Track
`76A` owns RW XFS v5 promotion there; `crates/fs/fs-xfs/tests/pt_w76d_corrupt_xfs.rs`
is owned by Track `76D` and untouched.

## 1. `fs-xfs` Read-Only Finding (`crc32c.rs`, handed to Track `76A`)

`crates/fs/fs-xfs/src/crc32c.rs` (`crc32c_update`) uses a bit-by-bit inner loop
(`while b < 8`) for every XFS v5 metadata checksum (superblock, AG headers,
inodes, directory blocks, and XLOG records). Switching to a compile-time
slicing-by-8 table (`CRC32C_POLY = 0x82f6_3b78`, RFC 3720 vector `0xe306_9283`)
measures:

| Benchmark | Bitwise p50 (p95 / p99) | Slicing-by-8 p50 (p95 / p99) | Throughput | Speedup |
| --- | --- | --- | --- | --- |
| `xfs_crc32c_512b_sb` | `752 ns` (`778` / `800`) | `266 ns` (`273` / `279`) | `0.68 -> 1.92 GB/s` | **`2.83x`** |
| `xfs_crc32c_4k_meta` | `6,199 ns` (`6,374` / `6,436`) | `2,499 ns` (`2,568` / `2,881`) | `0.66 -> 1.64 GB/s` | **`2.48x`** |
| `xfs_crc32c_64k_xlog` | `96,710 ns` (`97,454` / `97,684`) | `36,298 ns` (`39,798` / `39,829`) | `0.68 -> 1.81 GB/s` | **`2.66x`** |

Recommendation for `76A`: adopt slicing-by-8 (or Zen 5 `crc32` intrinsic behind
feature gate with slicing-by-8 fallback) in `fs-xfs/src/crc32c.rs`, keeping
`xfs_verify_crc_value` `checked_add(4)` bounds unchanged.

## 2. `elysia-zfs` Checksum Baseline (`checksum/fletcher.rs`)

| Benchmark | p50 | p95 | p99 | Throughput | Notes |
| --- | --- | --- | --- | --- | --- |
| `zfs_fletcher4_4k` | `215 ns` | `228 ns` | `275 ns` | `19.05 GB/s` | 4-way unroll `216 ns` (`1.00x`, ALU-bound) |
| `zfs_fletcher4_128k` | `6,688 ns` | `6,839 ns` | `7,659 ns` | `19.60 GB/s` | 4-way unroll `6,696 ns` (`1.00x`, ALU-bound) |
| `zfs_fletcher4_bswap_128k` | `7,444 ns` | `14,228 ns` | `14,410 ns` | `17.61 GB/s` | Cross-endian byte-swap path |
| `zfs_fletcher2_128k` | `3,132 ns` | `3,172 ns` | `3,177 ns` | `41.85 GB/s` | Paired 64-bit word scan |

No scalar change made to `fletcher.rs`; existing `as_chunks::<4>()` /
`as_chunks::<16>()` loops already saturate scalar execution on Zen 5.

## 3. `fs-ext4` Optimization Implemented (`crates/fs/fs-ext4/src/cache.rs`)

`InodeCache::get_or_insert_with` previously executed
`self.entries.retain(|_, inode| inode.strong_count() != 0)` on **every** cache
miss, causing `O(N^2)` weak-reference scans when `N` inodes remain live
concurrently. Replacing the unconditional scan with a geometric watermark
(`next_reap_threshold(live_count) = live_count.saturating_mul(2).max(2)`) keeps
transient single-child traversals bounded at `<= 2` entries while amortizing
live-working-set reaping to `O(N)`:

| Benchmark | Before p50 (p95 / p99) | After p50 (p95 / p99) | Speedup |
| --- | --- | --- | --- |
| `ext4_inode_cache_512_live` | `1,043,919 ns` (`1,409,836` / `1,955,950`) | `817,572 ns` (`1,033,519` / `1,741,092`) | **`1.28x`** |
| `ext4_inode_cache_2048_live` | `4,495,035 ns` (`5,170,728` / `5,170,728`) | `2,752,752 ns` (`3,492,495` / `3,492,495`) | **`1.63x`** |
| `ext4_inode_cache_4096_walk` | `4,331,266 ns` (`5,839,491` / `5,908,241`) | `4,355,056 ns` (`5,940,280` / `6,236,067`) | `0.99x` |

## 4. Security-Invariant Preservation Audit

1. **Guard equivalence**: Cache hit path (`self.entries.get(&id).and_then(Weak::upgrade)`) and `remove(id)` are unchanged, preserving inode reuse isolation. `next_reap_threshold` saturates on overflow (`saturating_mul(2)`) and enforces floor `2`.
2. **Happens-before / Loom**: `InodeCache` is internally synchronized by its caller's mutex; zero `Atomic*` or `Ordering::*` operations were added or altered.
3. **Bounded caches / ABA**: Transient traversals with no retained child handles still trigger `retain` at `len == 2`, bounding map growth at `<= 2` entries; concurrent live sets grow at most `2x` past the live count before reaping dead weak pointers.
4. **In-place reuse hygiene**: `Weak::upgrade` returns `None` for dropped inodes, and `remove(id)` drops the entry immediately so reused inode numbers never share unlinked state.
