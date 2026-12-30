use vstd::prelude::*;

verus! {

pub const MAX_RULE_EXPRS: usize = 32;
pub const MAX_COMPILED_MATCHES: usize = 8;
pub const MAX_XT_INFO_LEN: usize = 256;
pub const MAX_REG_BYTES: usize = 16;
pub const NFT_MAX_REG: u32 = 23;
pub const NFT_CMP_GTE: u32 = 5;
pub const SO_RCVTIMEO_OLD: i32 = 20;
pub const SO_SNDTIMEO_OLD: i32 = 21;
pub const TIMEVAL_SIZE: usize = 16;
pub const MAX_TIMEVAL_USEC: i64 = 999_999;

pub fn check_valid_reg(reg: u32) -> (ok: bool)
    ensures
        ok == (reg <= NFT_MAX_REG),
{
    reg <= NFT_MAX_REG
}

pub fn check_valid_cmp_op(op: u32) -> (ok: bool)
    ensures
        ok == (op <= NFT_CMP_GTE),
{
    op <= NFT_CMP_GTE
}

pub fn check_timeval(sec: i64, usec: i64) -> (ok: bool)
    ensures
        ok == (sec >= 0 && usec >= 0 && usec <= MAX_TIMEVAL_USEC),
{
    sec >= 0 && usec >= 0 && usec <= MAX_TIMEVAL_USEC
}

pub fn check_expr_limit(cur: usize) -> (ok: bool)
    ensures
        ok == (cur < MAX_RULE_EXPRS),
        ok ==> cur + 1 <= MAX_RULE_EXPRS,
{
    cur < MAX_RULE_EXPRS
}

pub fn smoke_checks() {
    assert(MAX_RULE_EXPRS == 32usize);
    assert(MAX_COMPILED_MATCHES == 8usize);
    assert(MAX_XT_INFO_LEN == 256usize);
    assert(MAX_REG_BYTES == 16usize);
    assert(NFT_MAX_REG == 23u32);
    assert(SO_RCVTIMEO_OLD == 20i32);
    assert(SO_SNDTIMEO_OLD == 21i32);
    assert(TIMEVAL_SIZE == 16usize);
    assert(MAX_TIMEVAL_USEC == 999_999i64);
}

} // verus!

fn main() {}
