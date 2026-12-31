//! Pure-safe `#![no_std]` classic BPF (`sock_filter` / `sock_fprog`) validator
//! and bounded packet filter interpreter for `SO_ATTACH_FILTER` /
//! `SO_DETACH_FILTER` (e.g. `systemd` / `sd-device-monitor` udev bloom filters
//! on `NETLINK_KOBJECT_UEVENT`).

use alloc::vec::Vec;

use crate::SockOptError;

/// Maximum instructions permitted in a classic BPF socket filter (`BPF_MAXINSNS`).
pub const CBPF_MAX_INSNS: usize = 4096;
/// Number of 32-bit scratch memory slots (`BPF_MEMWORDS`).
pub const CBPF_MEMWORDS: usize = 16;
/// Byte size of Linux `struct sock_filter`.
pub const SOCK_FILTER_SIZE: usize = 8;
/// Byte size of Linux LP64 `struct sock_fprog`.
pub const SOCK_FPROG_SIZE: usize = 16;

/// Classic BPF instruction class: load into accumulator `A`.
pub const BPF_LD: u16 = 0x00;
/// Classic BPF instruction class: load into index register `X`.
pub const BPF_LDX: u16 = 0x01;
/// Classic BPF instruction class: store accumulator `A` to scratch memory.
pub const BPF_ST: u16 = 0x02;
/// Classic BPF instruction class: store index register `X` to scratch memory.
pub const BPF_STX: u16 = 0x03;
/// Classic BPF instruction class: arithmetic/logic operation on `A`.
pub const BPF_ALU: u16 = 0x04;
/// Classic BPF instruction class: jump.
pub const BPF_JMP: u16 = 0x05;
/// Classic BPF instruction class: return packet acceptance length.
pub const BPF_RET: u16 = 0x06;
/// Classic BPF instruction class: misc register transfer (`TAX` / `TXA`).
pub const BPF_MISC: u16 = 0x07;

/// Classic BPF 32-bit word operand size.
pub const BPF_W: u16 = 0x00;
/// Classic BPF 16-bit halfword operand size.
pub const BPF_H: u16 = 0x08;
/// Classic BPF 8-bit byte operand size.
pub const BPF_B: u16 = 0x10;

/// Classic BPF immediate addressing mode.
pub const BPF_IMM: u16 = 0x00;
/// Classic BPF absolute packet offset mode.
pub const BPF_ABS: u16 = 0x20;
/// Classic BPF indirect (`X + k`) packet offset mode.
pub const BPF_IND: u16 = 0x40;
/// Classic BPF scratch memory (`M[k]`) mode.
pub const BPF_MEM: u16 = 0x60;
/// Classic BPF packet length mode.
pub const BPF_LEN: u16 = 0x80;
/// Classic BPF IP header length macro (`4 * (pkt[k] & 0x0F)`).
pub const BPF_MSH: u16 = 0xA0;

/// ALU add.
pub const BPF_ADD: u16 = 0x00;
/// ALU subtract.
pub const BPF_SUB: u16 = 0x10;
/// ALU multiply.
pub const BPF_MUL: u16 = 0x20;
/// ALU divide.
pub const BPF_DIV: u16 = 0x30;
/// ALU bitwise OR.
pub const BPF_OR: u16 = 0x40;
/// ALU bitwise AND.
pub const BPF_AND: u16 = 0x50;
/// ALU left shift.
pub const BPF_LSH: u16 = 0x60;
/// ALU right shift.
pub const BPF_RSH: u16 = 0x70;
/// ALU unary negate.
pub const BPF_NEG: u16 = 0x80;
/// ALU modulo.
pub const BPF_MOD: u16 = 0x90;
/// ALU bitwise XOR.
pub const BPF_XOR: u16 = 0xA0;

/// Unconditional forward jump.
pub const BPF_JA: u16 = 0x00;
/// Jump if equal.
pub const BPF_JEQ: u16 = 0x10;
/// Jump if unsigned greater than.
pub const BPF_JGT: u16 = 0x20;
/// Jump if unsigned greater or equal.
pub const BPF_JGE: u16 = 0x30;
/// Jump if bitwise AND is non-zero.
pub const BPF_JSET: u16 = 0x40;

/// Operand source: immediate `k`.
pub const BPF_K: u16 = 0x00;
/// Operand source: index register `X`.
pub const BPF_X: u16 = 0x08;
/// Return value source: accumulator `A`.
pub const BPF_A: u16 = 0x10;

/// Misc transfer `X = A`.
pub const BPF_TAX: u16 = 0x00;
/// Misc transfer `A = X`.
pub const BPF_TXA: u16 = 0x80;

/// One classic BPF instruction matching Linux `struct sock_filter`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFilter {
    /// Opcode (`class | size/op | mode/src`).
    pub code: u16,
    /// Relative forward jump distance when branch condition is true.
    pub jt: u8,
    /// Relative forward jump distance when branch condition is false.
    pub jf: u8,
    /// Immediate operand, packet offset, scratch slot, or unconditional jump distance.
    pub k: u32,
}

/// Decoded Linux LP64 `struct sock_fprog` header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockFprog {
    /// Number of `struct sock_filter` instructions (`1..=CBPF_MAX_INSNS`).
    pub len: u16,
    /// Non-zero userspace address of the `struct sock_filter` array.
    pub filter_ptr: u64,
}

/// Validation failure returned by [`validate_cbpf`] and [`ValidatedCbpf::compile`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CbpfError {
    /// Program length is zero or exceeds [`CBPF_MAX_INSNS`].
    InvalidLength,
    /// Unknown or disallowed instruction class, size, mode, or opcode.
    InvalidOpcode,
    /// Jump target falls out of bounds, overflows, or executes past end without `BPF_RET`.
    InvalidJump,
    /// Constant division or modulo by zero (`BPF_DIV | BPF_K` / `BPF_MOD | BPF_K`, `k == 0`).
    DivByZero,
    /// Scratch memory index is `>= CBPF_MEMWORDS`.
    InvalidMemSlot,
    /// Constant shift count is `>= 32`.
    InvalidShift,
}

/// Decodes and validates a Linux LP64 `struct sock_fprog` byte buffer.
///
/// Layout: `len: u16` at offset `0..2`, 6 padding bytes (ignored, matching C ABI),
/// `filter: *const sock_filter` (`u64`) at offset `8..16`.
pub const fn decode_sock_fprog(raw: &[u8]) -> Result<SockFprog, SockOptError> {
    if raw.len() < SOCK_FPROG_SIZE {
        return Err(SockOptError::InvalidValue);
    }
    let len = u16::from_ne_bytes([raw[0], raw[1]]);
    let filter_ptr = u64::from_ne_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    if len == 0 || (len as usize) > CBPF_MAX_INSNS || filter_ptr == 0 {
        return Err(SockOptError::InvalidValue);
    }
    Ok(SockFprog { len, filter_ptr })
}

/// Decodes a single 8-byte native-endian `struct sock_filter`.
pub const fn decode_sock_filter(raw: &[u8]) -> Result<SockFilter, SockOptError> {
    if raw.len() < SOCK_FILTER_SIZE {
        return Err(SockOptError::InvalidValue);
    }
    let code = u16::from_ne_bytes([raw[0], raw[1]]);
    let jt = raw[2];
    let jf = raw[3];
    let k = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
    Ok(SockFilter { code, jt, jf, k })
}

/// Validates a classic BPF program for bounded, acyclic execution and guaranteed
/// `BPF_RET` termination.
pub fn validate_cbpf(insns: &[SockFilter]) -> Result<(), CbpfError> {
    let len = insns.len();
    if len == 0 || len > CBPF_MAX_INSNS {
        return Err(CbpfError::InvalidLength);
    }
    let mut pc = 0usize;
    while pc < len {
        validate_insn(pc, insns[pc], len)?;
        pc += 1;
    }
    Ok(())
}

const fn validate_insn(pc: usize, insn: SockFilter, len: usize) -> Result<(), CbpfError> {
    if (insn.code & !0xFF) != 0 {
        return Err(CbpfError::InvalidOpcode);
    }
    let class = insn.code & 0x07;
    match class {
        BPF_LD => {
            let size = insn.code & 0x18;
            let mode = insn.code & 0xE0;
            match (mode, size) {
                (BPF_IMM | BPF_LEN, BPF_W) => {}
                (BPF_ABS | BPF_IND, BPF_W | BPF_H | BPF_B) => {}
                (BPF_MEM, BPF_W) => {
                    if (insn.k as usize) >= CBPF_MEMWORDS {
                        return Err(CbpfError::InvalidMemSlot);
                    }
                }
                _ => return Err(CbpfError::InvalidOpcode),
            }
            if pc + 1 >= len {
                return Err(CbpfError::InvalidJump);
            }
            Ok(())
        }
        BPF_LDX => {
            let size = insn.code & 0x18;
            let mode = insn.code & 0xE0;
            match (mode, size) {
                (BPF_IMM | BPF_LEN, BPF_W) | (BPF_MSH, BPF_B) => {}
                (BPF_MEM, BPF_W) => {
                    if (insn.k as usize) >= CBPF_MEMWORDS {
                        return Err(CbpfError::InvalidMemSlot);
                    }
                }
                _ => return Err(CbpfError::InvalidOpcode),
            }
            if pc + 1 >= len {
                return Err(CbpfError::InvalidJump);
            }
            Ok(())
        }
        BPF_ST | BPF_STX => {
            if insn.code != class {
                return Err(CbpfError::InvalidOpcode);
            }
            if (insn.k as usize) >= CBPF_MEMWORDS {
                return Err(CbpfError::InvalidMemSlot);
            }
            if pc + 1 >= len {
                return Err(CbpfError::InvalidJump);
            }
            Ok(())
        }
        BPF_ALU => {
            let op = insn.code & 0xF0;
            let src = insn.code & 0x08;
            match op {
                BPF_NEG => {
                    if src != BPF_K {
                        return Err(CbpfError::InvalidOpcode);
                    }
                }
                BPF_DIV | BPF_MOD => {
                    if src == BPF_K && insn.k == 0 {
                        return Err(CbpfError::DivByZero);
                    }
                }
                BPF_LSH | BPF_RSH => {
                    if src == BPF_K && insn.k >= 32 {
                        return Err(CbpfError::InvalidShift);
                    }
                }
                BPF_ADD | BPF_SUB | BPF_MUL | BPF_OR | BPF_AND | BPF_XOR => {}
                _ => return Err(CbpfError::InvalidOpcode),
            }
            if pc + 1 >= len {
                return Err(CbpfError::InvalidJump);
            }
            Ok(())
        }
        BPF_JMP => {
            let op = insn.code & 0xF0;
            let src = insn.code & 0x08;
            match op {
                BPF_JA => {
                    if src != BPF_K {
                        return Err(CbpfError::InvalidOpcode);
                    }
                    let Some(target) = pc
                        .checked_add(1)
                        .and_then(|n| n.checked_add(insn.k as usize))
                    else {
                        return Err(CbpfError::InvalidJump);
                    };
                    if target >= len {
                        return Err(CbpfError::InvalidJump);
                    }
                }
                BPF_JEQ | BPF_JGT | BPF_JGE | BPF_JSET => {
                    let Some(jt) = pc
                        .checked_add(1)
                        .and_then(|n| n.checked_add(insn.jt as usize))
                    else {
                        return Err(CbpfError::InvalidJump);
                    };
                    let Some(jf) = pc
                        .checked_add(1)
                        .and_then(|n| n.checked_add(insn.jf as usize))
                    else {
                        return Err(CbpfError::InvalidJump);
                    };
                    if jt >= len || jf >= len {
                        return Err(CbpfError::InvalidJump);
                    }
                }
                _ => return Err(CbpfError::InvalidOpcode),
            }
            Ok(())
        }
        BPF_RET => {
            let rval = insn.code & 0x18;
            if (insn.code & 0xE0) != 0 || !matches!(rval, BPF_K | BPF_X | BPF_A) {
                return Err(CbpfError::InvalidOpcode);
            }
            Ok(())
        }
        BPF_MISC => {
            if insn.code != (BPF_MISC | BPF_TAX) && insn.code != (BPF_MISC | BPF_TXA) {
                return Err(CbpfError::InvalidOpcode);
            }
            if pc + 1 >= len {
                return Err(CbpfError::InvalidJump);
            }
            Ok(())
        }
        _ => Err(CbpfError::InvalidOpcode),
    }
}

/// Validated classic BPF socket filter program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedCbpf {
    insns: Vec<SockFilter>,
}

impl ValidatedCbpf {
    /// Validates and wraps a classic BPF instruction sequence.
    pub fn compile(insns: Vec<SockFilter>) -> Result<Self, CbpfError> {
        validate_cbpf(&insns)?;
        Ok(Self { insns })
    }

    /// Returns the number of instructions in this filter.
    #[must_use]
    pub fn len(&self) -> usize {
        self.insns.len()
    }

    /// Always returns `false` because empty filters are rejected at validation time.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Evaluates this filter against `pkt`, returning the raw cBPF verdict (`0` = drop,
    /// `> 0` = accept up to that many bytes).
    ///
    /// Out-of-bounds packet loads and runtime `DIV`/`MOD` by `X == 0` fail closed
    /// by returning `0` (drop), matching Linux classic BPF semantics.
    #[must_use]
    pub fn eval(&self, pkt: &[u8]) -> u32 {
        let mut a: u32 = 0;
        let mut x: u32 = 0;
        let mut mem = [0u32; CBPF_MEMWORDS];
        let mut pc: usize = 0;
        let mut steps: usize = 0;
        let max_steps = self.insns.len();

        while steps < max_steps {
            let Some(&insn) = self.insns.get(pc) else {
                return 0;
            };
            steps += 1;
            let class = insn.code & 0x07;
            match class {
                BPF_LD => {
                    let size = insn.code & 0x18;
                    let mode = insn.code & 0xE0;
                    match mode {
                        BPF_IMM => a = insn.k,
                        BPF_LEN => a = pkt.len() as u32,
                        BPF_MEM => {
                            let Some(&v) = mem.get(insn.k as usize) else {
                                return 0;
                            };
                            a = v;
                        }
                        BPF_ABS => {
                            let Some(v) = load_pkt_be(pkt, insn.k as usize, size) else {
                                return 0;
                            };
                            a = v;
                        }
                        BPF_IND => {
                            let Some(off) = (x as usize).checked_add(insn.k as usize) else {
                                return 0;
                            };
                            let Some(v) = load_pkt_be(pkt, off, size) else {
                                return 0;
                            };
                            a = v;
                        }
                        _ => return 0,
                    }
                    pc += 1;
                }
                BPF_LDX => {
                    let mode = insn.code & 0xE0;
                    match mode {
                        BPF_IMM => x = insn.k,
                        BPF_LEN => x = pkt.len() as u32,
                        BPF_MEM => {
                            let Some(&v) = mem.get(insn.k as usize) else {
                                return 0;
                            };
                            x = v;
                        }
                        BPF_MSH => {
                            let Some(&b) = pkt.get(insn.k as usize) else {
                                return 0;
                            };
                            x = ((b & 0x0F) as u32) << 2;
                        }
                        _ => return 0,
                    }
                    pc += 1;
                }
                BPF_ST => {
                    let Some(slot) = mem.get_mut(insn.k as usize) else {
                        return 0;
                    };
                    *slot = a;
                    pc += 1;
                }
                BPF_STX => {
                    let Some(slot) = mem.get_mut(insn.k as usize) else {
                        return 0;
                    };
                    *slot = x;
                    pc += 1;
                }
                BPF_ALU => {
                    let op = insn.code & 0xF0;
                    let rhs = if (insn.code & 0x08) == BPF_X {
                        x
                    } else {
                        insn.k
                    };
                    a = match op {
                        BPF_ADD => a.wrapping_add(rhs),
                        BPF_SUB => a.wrapping_sub(rhs),
                        BPF_MUL => a.wrapping_mul(rhs),
                        BPF_DIV => {
                            if rhs == 0 {
                                return 0;
                            }
                            a / rhs
                        }
                        BPF_MOD => {
                            if rhs == 0 {
                                return 0;
                            }
                            a % rhs
                        }
                        BPF_OR => a | rhs,
                        BPF_AND => a & rhs,
                        BPF_XOR => a ^ rhs,
                        BPF_LSH => {
                            if rhs >= 32 {
                                0
                            } else {
                                a << rhs
                            }
                        }
                        BPF_RSH => {
                            if rhs >= 32 {
                                0
                            } else {
                                a >> rhs
                            }
                        }
                        BPF_NEG => a.wrapping_neg(),
                        _ => return 0,
                    };
                    pc += 1;
                }
                BPF_JMP => {
                    let op = insn.code & 0xF0;
                    if op == BPF_JA {
                        let Some(next) = pc
                            .checked_add(1)
                            .and_then(|n| n.checked_add(insn.k as usize))
                        else {
                            return 0;
                        };
                        pc = next;
                    } else {
                        let rhs = if (insn.code & 0x08) == BPF_X {
                            x
                        } else {
                            insn.k
                        };
                        let cond = match op {
                            BPF_JEQ => a == rhs,
                            BPF_JGT => a > rhs,
                            BPF_JGE => a >= rhs,
                            BPF_JSET => (a & rhs) != 0,
                            _ => return 0,
                        };
                        let off = if cond { insn.jt } else { insn.jf } as usize;
                        let Some(next) = pc.checked_add(1).and_then(|n| n.checked_add(off)) else {
                            return 0;
                        };
                        pc = next;
                    }
                }
                BPF_RET => {
                    return match insn.code & 0x18 {
                        BPF_K => insn.k,
                        BPF_A => a,
                        BPF_X => x,
                        _ => 0,
                    };
                }
                BPF_MISC => {
                    if insn.code == (BPF_MISC | BPF_TAX) {
                        x = a;
                    } else if insn.code == (BPF_MISC | BPF_TXA) {
                        a = x;
                    } else {
                        return 0;
                    }
                    pc += 1;
                }
                _ => return 0,
            }
        }
        0
    }

    /// Evaluates `pkt` and returns `None` to drop or `Some(retained_len)` to accept
    /// (truncated to `pkt.len()`).
    #[must_use]
    pub fn filter_packet(&self, pkt: &[u8]) -> Option<usize> {
        let verdict = self.eval(pkt);
        if verdict == 0 {
            None
        } else {
            Some((verdict as usize).min(pkt.len()))
        }
    }
}

fn load_pkt_be(pkt: &[u8], off: usize, size: u16) -> Option<u32> {
    match size {
        BPF_W => {
            let end = off.checked_add(4)?;
            let b = pkt.get(off..end)?;
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        }
        BPF_H => {
            let end = off.checked_add(2)?;
            let b = pkt.get(off..end)?;
            Some(u16::from_be_bytes([b[0], b[1]]) as u32)
        }
        BPF_B => pkt.get(off).map(|&b| b as u32),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const fn insn(code: u16, jt: u8, jf: u8, k: u32) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    #[test]
    fn decode_sock_fprog_and_filter_layout() {
        let mut raw = [0u8; SOCK_FPROG_SIZE];
        raw[0..2].copy_from_slice(&4u16.to_ne_bytes());
        // Non-zero garbage in ABI padding bytes must be ignored.
        raw[2..8].fill(0xAA);
        raw[8..16].copy_from_slice(&0x1000_2000u64.to_ne_bytes());
        let prog = decode_sock_fprog(&raw).unwrap();
        assert_eq!(prog.len, 4);
        assert_eq!(prog.filter_ptr, 0x1000_2000);

        raw[0..2].copy_from_slice(&0u16.to_ne_bytes());
        assert_eq!(decode_sock_fprog(&raw), Err(SockOptError::InvalidValue));
        raw[0..2].copy_from_slice(&((CBPF_MAX_INSNS as u16) + 1).to_ne_bytes());
        assert_eq!(decode_sock_fprog(&raw), Err(SockOptError::InvalidValue));
        raw[0..2].copy_from_slice(&1u16.to_ne_bytes());
        raw[8..16].copy_from_slice(&0u64.to_ne_bytes());
        assert_eq!(decode_sock_fprog(&raw), Err(SockOptError::InvalidValue));

        let mut fraw = [0u8; SOCK_FILTER_SIZE];
        fraw[0..2].copy_from_slice(&(BPF_RET | BPF_K).to_ne_bytes());
        fraw[2] = 1;
        fraw[3] = 2;
        fraw[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_ne_bytes());
        assert_eq!(
            decode_sock_filter(&fraw),
            Ok(insn(BPF_RET | BPF_K, 1, 2, 0xDEAD_BEEF))
        );
    }

    #[test]
    fn rejects_invalid_len_jumps_div_zero_and_opcodes() {
        assert_eq!(validate_cbpf(&[]), Err(CbpfError::InvalidLength));
        let too_long = vec![insn(BPF_RET | BPF_K, 0, 0, 0); CBPF_MAX_INSNS + 1];
        assert_eq!(validate_cbpf(&too_long), Err(CbpfError::InvalidLength));

        // Unconditional jump past end or wrapping.
        assert_eq!(
            validate_cbpf(&[
                insn(BPF_JMP | BPF_JA, 0, 0, 1),
                insn(BPF_RET | BPF_K, 0, 0, 0),
            ]),
            Err(CbpfError::InvalidJump)
        );
        assert_eq!(
            validate_cbpf(&[
                insn(BPF_JMP | BPF_JA, 0, 0, u32::MAX),
                insn(BPF_RET | BPF_K, 0, 0, 0),
            ]),
            Err(CbpfError::InvalidJump)
        );
        // Conditional jump out of bounds.
        assert_eq!(
            validate_cbpf(&[
                insn(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 42),
                insn(BPF_RET | BPF_K, 0, 0, 0),
            ]),
            Err(CbpfError::InvalidJump)
        );
        // Fall-through at end without BPF_RET.
        assert_eq!(
            validate_cbpf(&[insn(BPF_LD | BPF_W | BPF_IMM, 0, 0, 1)]),
            Err(CbpfError::InvalidJump)
        );
        // Constant divide/modulo by zero.
        assert_eq!(
            validate_cbpf(&[
                insn(BPF_ALU | BPF_DIV | BPF_K, 0, 0, 0),
                insn(BPF_RET | BPF_K, 0, 0, 0),
            ]),
            Err(CbpfError::DivByZero)
        );
        assert_eq!(
            validate_cbpf(&[
                insn(BPF_ALU | BPF_MOD | BPF_K, 0, 0, 0),
                insn(BPF_RET | BPF_K, 0, 0, 0),
            ]),
            Err(CbpfError::DivByZero)
        );
        // Out-of-range shift and scratch memory slot.
        assert_eq!(
            validate_cbpf(&[
                insn(BPF_ALU | BPF_LSH | BPF_K, 0, 0, 32),
                insn(BPF_RET | BPF_K, 0, 0, 0),
            ]),
            Err(CbpfError::InvalidShift)
        );
        assert_eq!(
            validate_cbpf(&[
                insn(BPF_ST, 0, 0, CBPF_MEMWORDS as u32),
                insn(BPF_RET | BPF_K, 0, 0, 0),
            ]),
            Err(CbpfError::InvalidMemSlot)
        );
        // Unknown opcode class/high bits.
        assert_eq!(
            validate_cbpf(&[insn(0x0106, 0, 0, 0)]),
            Err(CbpfError::InvalidOpcode)
        );
        assert_eq!(
            validate_cbpf(&[insn(BPF_RET | 0x18, 0, 0, 0)]),
            Err(CbpfError::InvalidOpcode)
        );
    }

    #[test]
    fn udev_bloom_filter_accepts_truncates_and_drops() {
        // Mirrors systemd sd-device-monitor bloom filtering:
        // offset 8:  magic == 0xFEAD_CAFE
        // offset 20: subsystem hash == 0x1234_5678
        // offset 28: tag bloom hi bit 0x0001_0000
        let prog = ValidatedCbpf::compile(vec![
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 8),
            insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 6, 0xFEAD_CAFE),
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 20),
            insn(BPF_ST, 0, 0, 0),
            insn(BPF_LD | BPF_W | BPF_MEM, 0, 0, 0),
            insn(BPF_JMP | BPF_JEQ | BPF_K, 0, 2, 0x1234_5678),
            insn(BPF_LD | BPF_W | BPF_ABS, 0, 0, 28),
            insn(BPF_JMP | BPF_JSET | BPF_K, 1, 0, 0x0001_0000),
            insn(BPF_RET | BPF_K, 0, 0, 0),
            insn(BPF_RET | BPF_K, 0, 0, 16),
        ])
        .unwrap();

        let mut pkt = [0u8; 40];
        pkt[8..12].copy_from_slice(&0xFEAD_CAFEu32.to_be_bytes());
        pkt[20..24].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&0x0001_0004u32.to_be_bytes());
        assert_eq!(prog.filter_packet(&pkt), Some(16));

        // Non-matching bloom bit -> dropped.
        pkt[28..32].copy_from_slice(&0x0000_0004u32.to_be_bytes());
        assert_eq!(prog.filter_packet(&pkt), None);

        // Wrong subsystem hash -> dropped.
        pkt[28..32].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        pkt[20..24].copy_from_slice(&0x9999_9999u32.to_be_bytes());
        assert_eq!(prog.filter_packet(&pkt), None);

        // Truncated packet (OOB absolute load) -> dropped cleanly.
        assert_eq!(prog.filter_packet(&pkt[..10]), None);
    }

    #[test]
    fn runtime_div_by_x_zero_and_register_ops() {
        let div_prog = ValidatedCbpf::compile(vec![
            insn(BPF_LD | BPF_W | BPF_IMM, 0, 0, 100),
            insn(BPF_LDX | BPF_W | BPF_IMM, 0, 0, 0),
            insn(BPF_ALU | BPF_DIV | BPF_X, 0, 0, 0),
            insn(BPF_RET | BPF_A, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(div_prog.eval(&[1, 2, 3]), 0);

        let math_prog = ValidatedCbpf::compile(vec![
            insn(BPF_LD | BPF_W | BPF_LEN, 0, 0, 0),
            insn(BPF_MISC | BPF_TAX, 0, 0, 0),
            insn(BPF_LD | BPF_B | BPF_ABS, 0, 0, 0),
            insn(BPF_ALU | BPF_ADD | BPF_X, 0, 0, 0),
            insn(BPF_RET | BPF_A, 0, 0, 0),
        ])
        .unwrap();
        assert_eq!(math_prog.eval(&[10, 20, 30, 40]), 14);
        assert_eq!(math_prog.filter_packet(&[10, 20, 30, 40]), Some(4));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_decode_sock_fprog_bounds() {
        let len: u16 = kani::any();
        let ptr: u64 = kani::any();
        let mut raw = [0u8; SOCK_FPROG_SIZE];
        raw[0..2].copy_from_slice(&len.to_ne_bytes());
        raw[8..16].copy_from_slice(&ptr.to_ne_bytes());
        match decode_sock_fprog(&raw) {
            Ok(p) => {
                assert!(p.len >= 1 && (p.len as usize) <= CBPF_MAX_INSNS);
                assert_ne!(p.filter_ptr, 0);
            }
            Err(SockOptError::InvalidValue) => {
                assert!(len == 0 || (len as usize) > CBPF_MAX_INSNS || ptr == 0);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_validate_cbpf_single_insn_must_be_ret() {
        let code: u16 = kani::any();
        let jt: u8 = kani::any();
        let jf: u8 = kani::any();
        let k: u32 = kani::any();
        let res = validate_cbpf(&[SockFilter { code, jt, jf, k }]);
        let is_valid_ret = (code & !0xFF) == 0
            && (code & 0x07) == BPF_RET
            && (code & 0xE0) == 0
            && matches!(code & 0x18, BPF_K | BPF_X | BPF_A);
        assert_eq!(res.is_ok(), is_valid_ret);
    }

    #[kani::proof]
    fn kani_validate_cbpf_rejects_div_zero_and_oob_jumps() {
        let is_mod: bool = kani::any();
        let op = if is_mod { BPF_MOD } else { BPF_DIV };
        let res = validate_cbpf(&[
            SockFilter {
                code: BPF_ALU | op | BPF_K,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: 1,
            },
        ]);
        assert_eq!(res, Err(CbpfError::DivByZero));

        let ja: u32 = kani::any();
        let jres = validate_cbpf(&[
            SockFilter {
                code: BPF_JMP | BPF_JA,
                jt: 0,
                jf: 0,
                k: ja,
            },
            SockFilter {
                code: BPF_RET | BPF_K,
                jt: 0,
                jf: 0,
                k: 1,
            },
        ]);
        if ja == 0 {
            assert!(jres.is_ok());
        } else {
            assert_eq!(jres, Err(CbpfError::InvalidJump));
        }
    }

    #[kani::proof]
    fn kani_eval_single_ret_exact() {
        let rval_idx: u8 = kani::any();
        let rval = match rval_idx % 3 {
            0 => BPF_K,
            1 => BPF_A,
            _ => BPF_X,
        };
        let k: u32 = kani::any();
        let prog = ValidatedCbpf {
            insns: alloc::vec![SockFilter {
                code: BPF_RET | rval,
                jt: 0,
                jf: 0,
                k,
            }],
        };
        let out = prog.eval(&[1, 2, 3, 4]);
        if rval == BPF_K {
            assert_eq!(out, k);
        } else {
            assert_eq!(out, 0);
        }
    }
}
