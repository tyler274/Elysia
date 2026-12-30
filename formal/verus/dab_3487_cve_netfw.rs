// Verus specification for DAB-3487 (CVE-2026-157642, CVE-2026-137688):
// IPv6 extension-header chain monotonicity, duplicate Fragment (44) rejection,
// and RFC 4302 AH (51) byte-length bounds.

use vstd::prelude::*;

verus! {

pub const MAX_IPV6_EXT_HDRS: usize = 8;
pub const MAX_IPV6_EXT_HEADERS: usize = 8;

pub open spec fn ah_hdr_bytes(ext_len: u8) -> int {
    ((ext_len as int) + 2) * 4
}

pub open spec fn opt_hdr_bytes(ext_len: u8) -> int {
    ((ext_len as int) + 1) * 8
}

#[derive(Clone, Copy)]
pub struct FragChainState {
    pub seen_frag: bool,
    pub is_fragment: bool,
    pub ext_count: usize,
}

pub open spec fn step_valid(
    prev: FragChainState,
    next_hdr: u8,
    ext_len: u8,
    frag_offset: u16,
    more_frags: bool,
) -> bool {
    prev.ext_count < MAX_IPV6_EXT_HDRS
        && !(next_hdr == 44 && prev.seen_frag)
        && ((next_hdr == 0 || next_hdr == 43 || next_hdr == 60)
            ==> opt_hdr_bytes(ext_len) >= 8)
        && (next_hdr == 51 ==> ah_hdr_bytes(ext_len) >= 8)
}

pub proof fn lemma_frag_latch_monotone(
    prev: FragChainState,
    next: FragChainState,
    next_hdr: u8,
    frag_offset: u16,
    more_frags: bool,
)
    requires
        step_valid(prev, next_hdr, 0, frag_offset, more_frags),
        next.seen_frag == (prev.seen_frag || next_hdr == 44),
        next.is_fragment == (prev.is_fragment || (next_hdr == 44 && (frag_offset != 0 || more_frags))),
        next.ext_count == prev.ext_count + 1,
    ensures
        prev.seen_frag ==> next.seen_frag,
        prev.is_fragment ==> next.is_fragment,
        next.ext_count <= MAX_IPV6_EXT_HDRS,
{
}

pub proof fn lemma_ah_length_exact_and_bounded(ext_len: u8)
    ensures
        ah_hdr_bytes(ext_len) >= 8,
        ah_hdr_bytes(ext_len) <= 1028,
        ah_hdr_bytes(ext_len) % 4 == 0,
{
}

} // verus!

fn main() {}
