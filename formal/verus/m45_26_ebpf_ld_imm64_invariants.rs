// Standalone Verus invariants for RFC 9669 LD_IMM64 pseudo encodings (M45.26, DAB-3423).
use vstd::prelude::*;

verus! {

pub const NUM_REGS: usize = 11;
pub const BPF_REG_FP: u8 = 10;
pub const BPF_PSEUDO_IMM64: u8 = 0;
pub const BPF_PSEUDO_MAP_FD: u8 = 1;
pub const BPF_PSEUDO_MAP_VALUE: u8 = 2;
pub const BPF_PSEUDO_BTF_ID: u8 = 3;
pub const BPF_PSEUDO_FUNC: u8 = 4;
pub const BPF_PSEUDO_MAP_IDX: u8 = 5;
pub const BPF_PSEUDO_MAP_IDX_VALUE: u8 = 6;

pub open spec fn spec_is_valid_ld_imm64_src(src: u8) -> bool {
    src <= BPF_PSEUDO_MAP_IDX_VALUE
}

pub open spec fn spec_ld_imm64_regs_ok(dst: u8, src: u8) -> bool {
    (dst as usize) < NUM_REGS
        && dst != BPF_REG_FP
        && (src as usize) < NUM_REGS
        && spec_is_valid_ld_imm64_src(src)
}

pub fn is_valid_ld_imm64_src(src: u8) -> (ok: bool)
    ensures
        ok <==> spec_is_valid_ld_imm64_src(src),
{
    src <= BPF_PSEUDO_MAP_IDX_VALUE
}

pub open spec fn spec_ld_imm64_encoding_ok(dst: u8, src: u8, off: i16, imm: i32, tail_imm: i32) -> bool {
    spec_ld_imm64_regs_ok(dst, src)
        && off == 0i16
        && if src == BPF_PSEUDO_MAP_FD || src == BPF_PSEUDO_MAP_IDX {
            imm >= 0i32 && tail_imm == 0i32
        } else if src == BPF_PSEUDO_MAP_VALUE || src == BPF_PSEUDO_MAP_IDX_VALUE {
            imm >= 0i32 && tail_imm >= 0i32
        } else if src == BPF_PSEUDO_BTF_ID {
            imm > 0i32 && tail_imm >= 0i32
        } else if src == BPF_PSEUDO_FUNC {
            tail_imm == 0i32
        } else {
            true
        }
}

pub fn check_ld_imm64_encoding(dst: u8, src: u8, off: i16, imm: i32, tail_imm: i32) -> (ok: bool)
    ensures
        ok <==> spec_ld_imm64_encoding_ok(dst, src, off, imm, tail_imm),
        ok ==> spec_ld_imm64_regs_ok(dst, src),
        ok ==> off == 0i16,
        (dst == BPF_REG_FP || src > BPF_PSEUDO_MAP_IDX_VALUE) ==> !ok,
        (src == BPF_PSEUDO_MAP_FD && (imm < 0i32 || tail_imm != 0i32)) ==> !ok,
        (src == BPF_PSEUDO_MAP_VALUE && (imm < 0i32 || tail_imm < 0i32)) ==> !ok,
{
    if (dst as usize) >= NUM_REGS || (src as usize) >= NUM_REGS {
        return false;
    }
    if dst == BPF_REG_FP || !is_valid_ld_imm64_src(src) {
        return false;
    }
    if off != 0i16 {
        return false;
    }
    if src == BPF_PSEUDO_MAP_FD || src == BPF_PSEUDO_MAP_IDX {
        return imm >= 0i32 && tail_imm == 0i32;
    }
    if src == BPF_PSEUDO_MAP_VALUE || src == BPF_PSEUDO_MAP_IDX_VALUE {
        return imm >= 0i32 && tail_imm >= 0i32;
    }
    if src == BPF_PSEUDO_BTF_ID {
        return imm > 0i32 && tail_imm >= 0i32;
    }
    if src == BPF_PSEUDO_FUNC {
        return tail_imm == 0i32;
    }
    true
}

pub fn smoke_checks() {
    let map_fd = check_ld_imm64_encoding(1, BPF_PSEUDO_MAP_FD, 0, 3, 0);
    assert(map_fd);
    let map_val = check_ld_imm64_encoding(2, BPF_PSEUDO_MAP_VALUE, 0, 4, 8);
    assert(map_val);
    let bad_fp = check_ld_imm64_encoding(BPF_REG_FP, BPF_PSEUDO_MAP_FD, 0, 3, 0);
    assert(!bad_fp);
    let bad_src = check_ld_imm64_encoding(1, 7, 0, 0, 0);
    assert(!bad_src);
    let bad_tail = check_ld_imm64_encoding(1, BPF_PSEUDO_MAP_FD, 0, 3, 5);
    assert(!bad_tail);
    let bad_neg = check_ld_imm64_encoding(2, BPF_PSEUDO_MAP_VALUE, 0, 4, -1);
    assert(!bad_neg);
}

} // verus!

fn main() {}
