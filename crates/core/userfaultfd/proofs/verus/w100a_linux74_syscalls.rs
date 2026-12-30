// Standalone Verus formal model for Wave 100 Track 100A (DAB-1840):
// Linux 7.4+ syscall ABI parity contracts (io_uring setup/PBUF_RING/ZC/futex,
// userfaultfd WP/minor, rseq & pidfd v7.4, openat2/statmount/listmount).

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const IORING_SETUP_SQPOLL: u32 = 2u32;
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 4_096u32;
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 8_192u32;
pub const IORING_SETUP_VALID_MASK: u32 = 15_618u32;
pub const MAX_URING_ENTRIES: u32 = 32_768u32;
pub const MAX_PBUF_RING_ENTRIES: u32 = 32_768u32;
pub const MAX_URING_FUTEX_WAITV: u32 = 128u32;
pub const UFFDIO_WRITEPROTECT_MODE_MASK: u64 = 3u64;
pub const UFFDIO_CONTINUE_MODE_MASK: u64 = 3u64;
pub const RSEQ_ALIGN: u64 = 32u64;
pub const RSEQ_MIN_STRUCT_SIZE: u32 = 32u32;
pub const RSEQ_MAX_STRUCT_SIZE: u32 = 64u32;
pub const USER_VA_LIMIT_48: u64 = 0x0000_8000_0000_0000u64;
pub const MAX_PIDFD_SIGNAL: i32 = 64i32;
pub const OPEN_HOW_SIZE_VER0: usize = 24usize;
pub const OPEN_HOW_MAX_SIZE: usize = 256usize;
pub const RESOLVE_BENEATH: u64 = 8u64;
pub const RESOLVE_IN_ROOT: u64 = 16u64;
pub const RESOLVE_VALID_MASK: u64 = 63u64;
pub const MNT_ID_REQ_SIZE_VER0: usize = 24usize;
pub const MNT_ID_REQ_SIZE_VER1: usize = 32usize;
pub const MAX_LISTMOUNT_BATCH: usize = 4_096usize;
pub const MAX_STATMOUNT_BUF: usize = 65_536usize;

pub fn check_defer_taskrun(flags: u32) -> (ok: bool)
    ensures
        ok == ((flags & !IORING_SETUP_VALID_MASK) == 0u32
            && ((flags & IORING_SETUP_DEFER_TASKRUN) == 0u32
                || ((flags & IORING_SETUP_SINGLE_ISSUER) != 0u32
                    && (flags & IORING_SETUP_SQPOLL) == 0u32))),
{
    if (flags & !IORING_SETUP_VALID_MASK) != 0u32 {
        return false;
    }
    let defer = (flags & IORING_SETUP_DEFER_TASKRUN) != 0u32;
    let single = (flags & IORING_SETUP_SINGLE_ISSUER) != 0u32;
    let sqpoll = (flags & IORING_SETUP_SQPOLL) != 0u32;
    !defer || (single && !sqpoll)
}

pub fn check_pbuf_push(available: u32, capacity: u32) -> (ok: bool)
    requires
        capacity > 0u32,
        capacity <= MAX_PBUF_RING_ENTRIES,
    ensures
        ok == (available < capacity),
        ok ==> (available as int) + 1 <= (capacity as int),
{
    available < capacity
}

pub fn check_pbuf_pop(available: u32) -> (ok: bool)
    ensures
        ok == (available > 0u32),
        ok ==> (available as int) - 1 >= 0,
{
    available > 0u32
}

pub fn check_rseq_cs(start_ip: u64, post_commit_offset: u64, abort_ip: u64) -> (ok: bool)
    ensures
        ok ==> (start_ip > 0u64
            && post_commit_offset > 0u64
            && abort_ip > 0u64
            && (start_ip as int) + (post_commit_offset as int) <= USER_VA_LIMIT_48 as int
            && abort_ip < USER_VA_LIMIT_48
            && (abort_ip < start_ip || abort_ip >= start_ip + post_commit_offset)),
{
    if start_ip == 0u64 || post_commit_offset == 0u64 || abort_ip == 0u64 {
        return false;
    }
    let end_ip = match start_ip.checked_add(post_commit_offset) {
        Some(end) if end <= USER_VA_LIMIT_48 => end,
        _ => return false,
    };
    if abort_ip >= USER_VA_LIMIT_48 {
        return false;
    }
    abort_ip < start_ip || abort_ip >= end_ip
}

pub fn check_open_how_resolve(size: usize, resolve: u64) -> (ok: bool)
    ensures
        ok == (size >= OPEN_HOW_SIZE_VER0
            && size <= OPEN_HOW_MAX_SIZE
            && (resolve & !RESOLVE_VALID_MASK) == 0u64
            && !((resolve & RESOLVE_BENEATH) != 0u64 && (resolve & RESOLVE_IN_ROOT) != 0u64)),
{
    if size < OPEN_HOW_SIZE_VER0 || size > OPEN_HOW_MAX_SIZE {
        return false;
    }
    if (resolve & !RESOLVE_VALID_MASK) != 0u64 {
        return false;
    }
    !((resolve & RESOLVE_BENEATH) != 0u64 && (resolve & RESOLVE_IN_ROOT) != 0u64)
}

pub fn check_listmount_bounds(size: usize, spare: u32, nr_mnt_ids: usize, flags: u64) -> (ok: bool)
    ensures
        ok == ((size == MNT_ID_REQ_SIZE_VER0 || size == MNT_ID_REQ_SIZE_VER1)
            && spare == 0u32
            && flags == 0u64
            && nr_mnt_ids > 0usize
            && nr_mnt_ids <= MAX_LISTMOUNT_BATCH),
{
    (size == MNT_ID_REQ_SIZE_VER0 || size == MNT_ID_REQ_SIZE_VER1)
        && spare == 0u32
        && flags == 0u64
        && nr_mnt_ids > 0usize
        && nr_mnt_ids <= MAX_LISTMOUNT_BATCH
}

pub fn check_pidfd_sig(sig: i32) -> (ok: bool)
    ensures
        ok == (sig >= 0i32 && sig <= MAX_PIDFD_SIGNAL),
{
    sig >= 0i32 && sig <= MAX_PIDFD_SIGNAL
}

pub proof fn proof_constants_consistent()
    ensures
        IORING_SETUP_SQPOLL == 2u32,
        IORING_SETUP_SINGLE_ISSUER == 4_096u32,
        IORING_SETUP_DEFER_TASKRUN == 8_192u32,
        IORING_SETUP_VALID_MASK == 15_618u32,
        MAX_URING_ENTRIES == 32_768u32,
        MAX_PBUF_RING_ENTRIES == 32_768u32,
        MAX_URING_FUTEX_WAITV == 128u32,
        UFFDIO_WRITEPROTECT_MODE_MASK == 3u64,
        UFFDIO_CONTINUE_MODE_MASK == 3u64,
        RSEQ_ALIGN == 32u64,
        RSEQ_MIN_STRUCT_SIZE == 32u32,
        RSEQ_MAX_STRUCT_SIZE == 64u32,
        USER_VA_LIMIT_48 == 0x0000_8000_0000_0000u64,
        MAX_PIDFD_SIGNAL == 64i32,
        OPEN_HOW_SIZE_VER0 == 24usize,
        OPEN_HOW_MAX_SIZE == 256usize,
        RESOLVE_BENEATH == 8u64,
        RESOLVE_IN_ROOT == 16u64,
        RESOLVE_VALID_MASK == 63u64,
        MNT_ID_REQ_SIZE_VER0 == 24usize,
        MNT_ID_REQ_SIZE_VER1 == 32usize,
        MAX_LISTMOUNT_BATCH == 4_096usize,
        MAX_STATMOUNT_BUF == 65_536usize,
{
    assert((2u32 | 256u32 | 1024u32 | 2048u32 | 4096u32 | 8192u32) == 15_618u32) by (bit_vector);
    assert((1u64 | 2u64) == 3u64) by (bit_vector);
    assert((1u64 | 2u64 | 4u64 | 8u64 | 16u64 | 32u64) == 63u64) by (bit_vector);
}

} // verus!

fn main() {}
