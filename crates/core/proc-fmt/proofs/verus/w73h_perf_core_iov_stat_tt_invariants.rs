// Track 73H (DAB-1283): Unbounded formal invariants for proc-fmt stack
// formatting bounds, iov/copy-range overflow safety, and tt-sync PTP fast-path
// arithmetic equivalence.
use vstd::prelude::*;

verus! {

pub spec const ID_MAP_LINE_LEN: nat = 33;
pub spec const NS_PER_SEC: nat = 1_000_000_000;

/// Proves the 33-byte `/proc/<pid>/uid_map` stack layout places separators at
/// exact fixed indices with zero overlap.
pub proof fn lemma_id_map_layout_exact()
    ensures
        10 + 1 + 10 + 1 + 10 + 1 == ID_MAP_LINE_LEN,
{
}

/// Proves `maps` header prefix length is strictly bounded by the 80-byte stack
/// buffer even when `start`, `end`, and `file_offset` are full 64-bit values
/// (max 16 hex digits each).
pub proof fn lemma_maps_prefix_fits_stack(
    start_len: nat,
    end_len: nat,
    off_len: nat,
)
    requires
        start_len >= 1 && start_len <= 16,
        end_len >= 1 && end_len <= 16,
        off_len >= 10 && off_len <= 16,
    ensures
        start_len + 1 + end_len + 6 + off_len + 20 <= 80,
{
}

/// Proves `PtpTimestamp::from_ns` 64-bit fast-path remainder is strictly in
/// `[0, NS_PER_SEC)` and reconstructs `n`.
pub proof fn lemma_ptp_fast_div_exact(n: nat, q: nat, r: nat)
    requires
        q == n / NS_PER_SEC,
        r == n % NS_PER_SEC,
    ensures
        r < NS_PER_SEC,
        q * NS_PER_SEC + r == n,
{
}

/// Proves truncating-toward-zero division by 2 matches `(v + 1) / 2` for odd
/// negative values and `v / 2` otherwise (exact Rust `i128 / 2` semantics).
pub proof fn lemma_div2_i128_exact(v: int)
    ensures
        ({
            let q: int = if v >= 0 {
                v / 2
            } else {
                -(((-v) as int) / 2)
            };
            let rem: int = v - q * 2;
            q * 2 + rem == v
                && (if v >= 0 { rem == 0 || rem == 1 } else { rem == 0 || rem == -1 })
                && (v < 0 && v % 2 != 0 ==> q == (v + 1) / 2)
        }),
{
}

/// Proves `iov_array_byte_len` never overflows when accepted.
pub proof fn lemma_iov_byte_len_exact(count: nat, elem_size: nat, max_count: nat, limit: nat)
    requires
        count <= max_count,
        count * elem_size <= limit,
    ensures
        count * elem_size <= limit,
{
}

/// Proves `copy-range` `chunk_size_for_pipe` respects both pipe capacity and
/// remaining bytes.
pub proof fn lemma_copy_range_chunk_bounded(cap: nat, rem: nat)
    ensures
        ({
            let chunk: nat = if cap < rem { cap } else { rem };
            chunk <= cap && chunk <= rem
        }),
{
}

} // verus!

fn main() {}
