use vstd::prelude::*;

verus! {

pub const USER_VA_MAX: u64 = 0x0000_7FFF_FFFF_F000;
pub const MAX_USER_ARRAY_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_EXEC_PH_TABLE_BYTES: u64 = 64 * 1024;
pub const MAX_EXEC_INTERP_BYTES: u64 = 4096;
pub const MAX_EXEC_ARGS: u64 = 4096;
pub const MAX_EXEC_ENVP: u64 = 4096;
pub const MAX_EXEC_TOTAL_BYTES: u64 = 1024 * 1024;
pub const SCHED_ATTR_SIZE_VER0: u32 = 48;
pub const SCHED_ATTR_SIZE_VER1: u32 = 56;
pub const SCHED_ATTR_SIZE_MAX: u32 = 4096;

pub open spec fn spec_check_user_array_bytes(len: u64, elem_size: u64) -> Option<u64> {
    if len == 0 {
        Some(0)
    } else if elem_size == 0 {
        None
    } else if (len as int) * (elem_size as int) > (u64::MAX as int) {
        None
    } else {
        let total = (len * elem_size) as u64;
        if total > MAX_USER_ARRAY_BYTES {
            None
        } else {
            Some(total)
        }
    }
}

pub open spec fn spec_cstr_slice_in_bounds(buf_len: u64, cstr_len: u64) -> bool {
    cstr_len < buf_len
}

pub open spec fn spec_checked_ph_table_size(phoff: u64, phnum: u16, phentsize: u16) -> Option<u64> {
    if phnum == 0 || phentsize == 0 {
        None
    } else {
        let entries = (phnum as int) * (phentsize as int);
        let total = (phoff as int) + entries;
        if entries > (u64::MAX as int) || total > (u64::MAX as int) || total > (MAX_EXEC_PH_TABLE_BYTES as int) {
            None
        } else {
            Some(total as u64)
        }
    }
}

pub open spec fn spec_checked_exec_bias_va(vaddr: u64, bias: u64) -> Option<u64> {
    let addr = (vaddr as int) + (bias as int);
    if addr > (u64::MAX as int) || addr >= (USER_VA_MAX as int) {
        None
    } else {
        Some(addr as u64)
    }
}

pub open spec fn spec_at_secure(uid: u32, euid: u32, gid: u32, egid: u32) -> u64 {
    if uid != euid || gid != egid {
        1
    } else {
        0
    }
}

pub open spec fn spec_pin_sched_attr_copy_len(size_val: u32) -> Option<u32> {
    if size_val != 0 && size_val < SCHED_ATTR_SIZE_VER0 {
        None
    } else if size_val > SCHED_ATTR_SIZE_MAX {
        None
    } else if size_val >= SCHED_ATTR_SIZE_VER1 {
        Some(SCHED_ATTR_SIZE_VER1)
    } else {
        Some(SCHED_ATTR_SIZE_VER0)
    }
}

pub open spec fn spec_cpu_mask_idx_in_bounds(mask_bytes: u64, cpu: u64) -> bool {
    if (mask_bytes as int) * 8 > (u64::MAX as int) {
        false
    } else {
        cpu < mask_bytes * 8 && (cpu / 8) < mask_bytes
    }
}

proof fn uaccess_array_bytes_zero_len_ok(elem_size: u64)
    ensures
        spec_check_user_array_bytes(0, elem_size) == Some(0u64),
{
}

proof fn uaccess_array_bytes_zst_nonzero_rejected(len: u64)
    requires
        len > 0,
    ensures
        spec_check_user_array_bytes(len, 0).is_none(),
{
}

proof fn uaccess_array_bytes_overflow_rejected(len: u64, elem_size: u64)
    requires
        len > 0,
        elem_size > 0,
        (len as int) * (elem_size as int) > (u64::MAX as int),
    ensures
        spec_check_user_array_bytes(len, elem_size).is_none(),
{
}

proof fn uaccess_array_bytes_accepts_iff_bounded(len: u64, elem_size: u64, total: u64)
    requires
        spec_check_user_array_bytes(len, elem_size) == Some(total),
    ensures
        total <= MAX_USER_ARRAY_BYTES,
        total as int == (len as int) * (elem_size as int),
{
}

proof fn cstr_decode_bounds_require_strict_lt(buf_len: u64, cstr_len: u64)
    requires
        cstr_len >= buf_len,
    ensures
        !spec_cstr_slice_in_bounds(buf_len, cstr_len),
{
}

proof fn cstr_slice_end_within_buf(buf_len: u64, cstr_len: u64)
    requires
        spec_cstr_slice_in_bounds(buf_len, cstr_len),
    ensures
        buf_len >= 1,
        (cstr_len as int) + 1 <= (buf_len as int),
{
}

proof fn exec_ph_table_overflow_rejected(phoff: u64, phnum: u16, phentsize: u16)
    requires
        phnum > 0,
        phentsize > 0,
        (phoff as int) + (phnum as int) * (phentsize as int) > (MAX_EXEC_PH_TABLE_BYTES as int),
    ensures
        spec_checked_ph_table_size(phoff, phnum, phentsize).is_none(),
{
}

proof fn exec_ph_table_bounded_implies_exact_sum(
    phoff: u64,
    phnum: u16,
    phentsize: u16,
    total: u64,
)
    requires
        spec_checked_ph_table_size(phoff, phnum, phentsize) == Some(total),
    ensures
        phnum > 0,
        phentsize > 0,
        total <= MAX_EXEC_PH_TABLE_BYTES,
        total as int == (phoff as int) + (phnum as int) * (phentsize as int),
{
}

proof fn exec_bias_va_rejects_overflow_and_kernel_va(vaddr: u64, bias: u64)
    requires
        (vaddr as int) + (bias as int) >= (USER_VA_MAX as int),
    ensures
        spec_checked_exec_bias_va(vaddr, bias).is_none(),
{
}

proof fn exec_at_secure_iff_cred_mismatch(uid: u32, euid: u32, gid: u32, egid: u32)
    ensures
        spec_at_secure(uid, euid, gid, egid) == 1u64 <==> (uid != euid || gid != egid),
        spec_at_secure(uid, euid, gid, egid) == 0u64 <==> (uid == euid && gid == egid),
{
}

proof fn sched_attr_pin_size_zero_maps_to_ver0()
    ensures
        spec_pin_sched_attr_copy_len(0) == Some(SCHED_ATTR_SIZE_VER0),
{
}

proof fn sched_attr_pin_rejects_out_of_range(size_val: u32)
    requires
        (size_val > 0 && size_val < SCHED_ATTR_SIZE_VER0) || size_val > SCHED_ATTR_SIZE_MAX,
    ensures
        spec_pin_sched_attr_copy_len(size_val).is_none(),
{
}

proof fn sched_attr_pin_prevents_double_fetch_mismatch(initial_size: u32, copy_len: u32)
    requires
        spec_pin_sched_attr_copy_len(initial_size) == Some(copy_len),
    ensures
        copy_len == SCHED_ATTR_SIZE_VER0 || copy_len == SCHED_ATTR_SIZE_VER1,
        initial_size >= SCHED_ATTR_SIZE_VER1 ==> copy_len == SCHED_ATTR_SIZE_VER1,
        initial_size < SCHED_ATTR_SIZE_VER1 ==> copy_len == SCHED_ATTR_SIZE_VER0,
        initial_size <= SCHED_ATTR_SIZE_MAX,
{
}

proof fn sched_cpu_mask_bounds_reject_oob(mask_bytes: u64, cpu: u64)
    requires
        mask_bytes <= 1024,
        cpu < mask_bytes * 8,
    ensures
        spec_cpu_mask_idx_in_bounds(mask_bytes, cpu),
        (cpu / 8) < mask_bytes,
{
}

} // verus!

fn main() {}
