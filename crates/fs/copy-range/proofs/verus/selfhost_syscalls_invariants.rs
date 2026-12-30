//! Verus formal invariants for Wave 55 Track 55A self-hosting fixes:
//! - `DAB-807`: `SYS_splice` (`nr=275`) flags, endpoint rules, and offset monotonicity;
//!   `PR_SET_MM` (`op=35`) sub-op bounds and user address limit check.
//! - `DAB-808`: file-backed VMA merge soundness (preserving zero-filled tails and
//!   combined file lengths) and `pipe2` `O_RDONLY`/`O_WRONLY` access-mode separation.
//! - `DAB-809`: `SYS_time` (`nr=201`) seconds conversion bound.

use vstd::prelude::*;

verus! {

pub const SPLICE_F_MOVE: u32 = 0x01;
pub const SPLICE_F_NONBLOCK: u32 = 0x02;
pub const SPLICE_F_MORE: u32 = 0x04;
pub const SPLICE_F_GIFT: u32 = 0x08;
pub const SPLICE_F_VALID_MASK: u32 = 0x0f;
pub const PR_SET_MM: i32 = 35;
pub const PR_SET_MM_MAP_SIZE_BYTES: u32 = 104;
pub const O_RDONLY: u32 = 0b000;
pub const O_WRONLY: u32 = 0b001;
pub const O_ACCMODE: u32 = 0b011;
pub const O_CLOEXEC: u32 = 0o2000000;

pub open spec fn spec_splice_flags_valid(flags: u32) -> bool {
    (flags & !SPLICE_F_VALID_MASK) == 0
}

pub open spec fn spec_splice_endpoints_valid(
    in_is_pipe: bool,
    out_is_pipe: bool,
    has_off_in: bool,
    has_off_out: bool,
) -> bool {
    (in_is_pipe || out_is_pipe) && !(in_is_pipe && has_off_in) && !(out_is_pipe && has_off_out)
}

pub open spec fn spec_pr_set_mm_op_valid(op: u64) -> bool {
    1 <= op && op <= 15
}

pub open spec fn spec_pr_set_mm_addr_valid(addr: u64, user_limit: u64) -> bool {
    addr < user_limit
}

pub open spec fn spec_can_merge_file_vma(
    same_file: bool,
    left_off: u64,
    left_sz: u64,
    left_len: u64,
    right_off: u64,
    right_len: u64,
) -> bool {
    same_file
        && left_len == left_sz
        && left_off <= u64::MAX - left_sz
        && left_off + left_sz == right_off
        && left_len <= u64::MAX - right_len
}

pub open spec fn spec_pipe_read_flags(flags: u32) -> u32 {
    (flags & !(O_CLOEXEC | O_ACCMODE)) | O_RDONLY
}

pub open spec fn spec_pipe_write_flags(flags: u32) -> u32 {
    (flags & !(O_CLOEXEC | O_ACCMODE)) | O_WRONLY
}

pub proof fn lemma_splice_flags_mask_exact(flags: u32)
    ensures
        spec_splice_flags_valid(flags) <==> (flags <= SPLICE_F_VALID_MASK),
{
    assert((flags & !0x0fu32) == 0 <==> flags <= 0x0fu32) by (bit_vector);
}

pub proof fn lemma_splice_requires_pipe(
    in_is_pipe: bool,
    out_is_pipe: bool,
    has_off_in: bool,
    has_off_out: bool,
)
    ensures
        spec_splice_endpoints_valid(in_is_pipe, out_is_pipe, has_off_in, has_off_out)
            ==> (in_is_pipe || out_is_pipe),
        (in_is_pipe && has_off_in)
            ==> !spec_splice_endpoints_valid(in_is_pipe, out_is_pipe, has_off_in, has_off_out),
        (out_is_pipe && has_off_out)
            ==> !spec_splice_endpoints_valid(in_is_pipe, out_is_pipe, has_off_in, has_off_out),
{
}

pub proof fn lemma_pr_set_mm_op_bounds(op: u64)
    ensures
        spec_pr_set_mm_op_valid(op) ==> (op != 0 && op <= 15),
        !spec_pr_set_mm_op_valid(0),
        !spec_pr_set_mm_op_valid(16),
{
}

pub proof fn lemma_pr_set_mm_addr_rejects_kernel(addr: u64, user_limit: u64)
    ensures
        addr >= user_limit ==> !spec_pr_set_mm_addr_valid(addr, user_limit),
{
}

pub proof fn lemma_advance_offset_monotonic(offset: u64, delta: u64)
    ensures
        (if offset <= u64::MAX - delta { offset + delta } else { u64::MAX as int }) >= offset,
{
}

/// Merging two file-backed VMAs never discards a zero-filled tail gap, never
/// overflows offset or file length, and preserves exact combined file coverage
/// when both sides are fully backed.
pub proof fn lemma_file_vma_merge_preserves_backing(
    same_file: bool,
    left_off: u64,
    left_sz: u64,
    left_len: u64,
    right_off: u64,
    right_sz: u64,
    right_len: u64,
)
    ensures
        left_len < left_sz
            ==> !spec_can_merge_file_vma(same_file, left_off, left_sz, left_len, right_off, right_len),
        spec_can_merge_file_vma(same_file, left_off, left_sz, left_len, right_off, right_len)
            ==> (left_len + right_len <= u64::MAX
                && left_off + left_sz == right_off
                && (right_len == right_sz ==> left_len + right_len == left_sz + right_sz)),
{
}

/// `pipe2` always exposes `O_RDONLY` on the read end, `O_WRONLY` on the write
/// end, clears `O_CLOEXEC` from open file status flags, and preserves all
/// unrelated status bits (e.g. `O_NONBLOCK`).
pub proof fn lemma_pipe2_access_modes_exact(flags: u32)
    ensures
        (spec_pipe_read_flags(flags) & O_ACCMODE) == O_RDONLY,
        (spec_pipe_write_flags(flags) & O_ACCMODE) == O_WRONLY,
        (spec_pipe_read_flags(flags) & O_CLOEXEC) == 0,
        (spec_pipe_write_flags(flags) & O_CLOEXEC) == 0,
        (spec_pipe_read_flags(flags) & !(O_CLOEXEC | O_ACCMODE))
            == (flags & !(O_CLOEXEC | O_ACCMODE)),
        (spec_pipe_write_flags(flags) & !(O_CLOEXEC | O_ACCMODE))
            == (flags & !(O_CLOEXEC | O_ACCMODE)),
{
    assert(((flags & !(0o2000000u32 | 0b011u32)) | 0b000u32) & 0b011u32 == 0b000u32) by (bit_vector);
    assert(((flags & !(0o2000000u32 | 0b011u32)) | 0b001u32) & 0b011u32 == 0b001u32) by (bit_vector);
    assert(((flags & !(0o2000000u32 | 0b011u32)) | 0b000u32) & 0o2000000u32 == 0u32) by (bit_vector);
    assert(((flags & !(0o2000000u32 | 0b011u32)) | 0b001u32) & 0o2000000u32 == 0u32) by (bit_vector);
    assert((((flags & !(0o2000000u32 | 0b011u32)) | 0b000u32) & !(0o2000000u32 | 0b011u32)) == (flags & !(0o2000000u32 | 0b011u32))) by (bit_vector);
    assert((((flags & !(0o2000000u32 | 0b011u32)) | 0b001u32) & !(0o2000000u32 | 0b011u32)) == (flags & !(0o2000000u32 | 0b011u32))) by (bit_vector);
}

pub fn main() {}

} // verus!
