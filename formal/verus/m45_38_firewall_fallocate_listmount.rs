// SPDX-License-Identifier: MIT
// Standalone Verus model for DAB-3435 (M45.38):
// - fallocate(2) mode/offset/length validation (copy-range)
// - listmount(2) mnt_id_req bounds and cursor pagination (mount)
// - NFNL_MSG_COMPAT_GET allowlist/revision bounds (net-fw)
// - BpfRefTracker release condition (bpf)

use vstd::prelude::*;

verus! {

pub const MNT_ID_REQ_SIZE_VER0: usize = 24;
pub const MNT_ID_REQ_SIZE_VER1: usize = 32;
pub const LISTMOUNT_REVERSE: u32 = 1;
pub const MAX_LISTMOUNT_NR: usize = 4096;
pub const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
pub const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;
pub const FALLOC_FL_ZERO_RANGE: i32 = 0x10;
pub const NFNL_SUBSYS_NFT_COMPAT: u8 = 11;
pub const NFNL_MSG_COMPAT_GET: u8 = 0;

pub open spec fn spec_falloc_valid(
    keep_size: bool,
    punch_hole: bool,
    zero_range: bool,
    has_unknown: bool,
    offset: int,
    len: int,
) -> bool {
    offset >= 0
        && len > 0
        && offset + len <= 0x7fff_ffff_ffff_ffffint
        && !has_unknown
        && (!punch_hole || keep_size)
        && !(punch_hole && zero_range)
}

pub open spec fn spec_falloc_extend_to(end: nat, cur_size: nat, keep_size: bool, is_punch: bool) -> Option<nat> {
    if !is_punch && !keep_size && end > cur_size {
        Some(end)
    } else {
        None
    }
}

pub open spec fn spec_listmount_cap(max_out: nat) -> nat {
    if max_out < 4096 { max_out } else { 4096 }
}

pub open spec fn spec_listmount_req_ok(size: nat, spare: nat, flags: nat, ns_id: nat) -> bool {
    size >= 24 && spare == 0 && flags <= 1 && ns_id == 0
}

pub open spec fn spec_compat_get_ok(supported: bool, rev: nat, compat_type: nat) -> bool {
    supported && rev <= 5 && compat_type <= 1
}

pub open spec fn spec_bpf_can_free(fds_left: nat, pins_left: nat) -> bool {
    fds_left == 0 && pins_left == 0
}

proof fn lemma_falloc_punch_never_extends(end: nat, cur_size: nat, keep_size: bool)
    ensures
        spec_falloc_extend_to(end, cur_size, keep_size, true) is None,
{
}

proof fn lemma_falloc_keep_size_never_extends(end: nat, cur_size: nat, is_punch: bool)
    ensures
        spec_falloc_extend_to(end, cur_size, true, is_punch) is None,
{
}

proof fn lemma_falloc_valid_implies_nonneg_no_overflow(
    keep_size: bool,
    punch_hole: bool,
    zero_range: bool,
    has_unknown: bool,
    offset: int,
    len: int,
)
    requires
        spec_falloc_valid(keep_size, punch_hole, zero_range, has_unknown, offset, len),
    ensures
        offset >= 0,
        len > 0,
        offset + len > offset,
        offset + len <= 0x7fff_ffff_ffff_ffffint,
{
}

proof fn lemma_falloc_punch_requires_keep_size(
    keep_size: bool,
    punch_hole: bool,
    zero_range: bool,
    has_unknown: bool,
    offset: int,
    len: int,
)
    requires
        spec_falloc_valid(keep_size, punch_hole, zero_range, has_unknown, offset, len),
        punch_hole,
    ensures
        keep_size,
        !zero_range,
{
}

proof fn lemma_listmount_cap_bounded(max_out: nat)
    ensures
        spec_listmount_cap(max_out) <= 4096,
        spec_listmount_cap(max_out) <= max_out,
{
}

proof fn lemma_listmount_req_rejects_nonzero_spare(size: nat, spare: nat, flags: nat, ns_id: nat)
    requires
        spare != 0,
    ensures
        !spec_listmount_req_ok(size, spare, flags, ns_id),
{
}

proof fn lemma_listmount_req_rejects_unknown_flags(size: nat, spare: nat, flags: nat, ns_id: nat)
    requires
        flags > 1,
    ensures
        !spec_listmount_req_ok(size, spare, flags, ns_id),
{
}

proof fn lemma_compat_get_fail_closed(supported: bool, rev: nat, compat_type: nat)
    requires
        !supported || rev > 5 || compat_type > 1,
    ensures
        !spec_compat_get_ok(supported, rev, compat_type),
{
}

proof fn lemma_bpf_free_only_when_unreferenced(fds_left: nat, pins_left: nat)
    ensures
        spec_bpf_can_free(fds_left, pins_left) <==> (fds_left == 0 && pins_left == 0),
{
}

proof fn lemma_bpf_pin_prevents_free(fds_left: nat, pins_left: nat)
    requires
        pins_left > 0,
    ensures
        !spec_bpf_can_free(fds_left, pins_left),
{
}

} // verus!

fn main() {}
