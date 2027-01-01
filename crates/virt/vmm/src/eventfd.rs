//! Pure-safe `#![no_std]` `KVM_IOEVENTFD` matcher, `KVM_IRQFD` ExtInt encoder,
//! and lock-free `GsiPendingBitmap` for direct VM-exit wake and interrupt injection.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU32, Ordering};

/// Maximum supported IOAPIC/PIC GSI lines per VM.
pub const MAX_IRQCHIP_GSI: usize = 24;
/// Valid bitmask covering GSI indices `0..MAX_IRQCHIP_GSI`.
pub const GSI_VALID_MASK: u32 = (1u32 << MAX_IRQCHIP_GSI) - 1;
/// Base external interrupt vector assigned to GSI `0` (`0x20..=0x37`).
pub const KVM_IRQ_BASE_VECTOR: u8 = 0x20;
/// AMD VMCB `EVENTINJ` valid bit (bit 31).
pub const EVENT_INJ_VALID: u64 = 1u64 << 31;
/// AMD VMCB `EVENTINJ` type for external maskable interrupt (`EXTINT = 0`).
pub const EVENT_INJ_TYPE_EXTINT: u64 = 0u64 << 8;
/// Architectural `RFLAGS.IF` interrupt-enable bit (bit 9).
pub const RFLAGS_IF: u64 = 1u64 << 9;
/// `KVM_IOEVENTFD_FLAG_DATAMATCH` (match write payload against `datamatch`).
pub const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1 << 0;
/// `KVM_IOEVENTFD_FLAG_PIO` (port I/O address space rather than MMIO).
pub const KVM_IOEVENTFD_FLAG_PIO: u32 = 1 << 1;
/// `KVM_IOEVENTFD_FLAG_DEASSIGN` (remove matching registration).
pub const KVM_IOEVENTFD_FLAG_DEASSIGN: u32 = 1 << 2;

/// Returns the byte-width bitmask for `len` (`0`, `1`, `2`, `4`, or `8`).
#[must_use]
pub const fn ioeventfd_width_mask(len: u32) -> u64 {
    match len {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => u64::MAX,
    }
}

/// Checks whether a guest PIO or MMIO write matches a registered `KVM_IOEVENTFD` entry.
#[allow(clippy::too_many_arguments)]
#[must_use]
pub const fn matches_ioeventfd(
    entry_addr: u64,
    entry_len: u32,
    entry_datamatch: u64,
    entry_flags: u32,
    access_addr: u64,
    access_len: u32,
    access_val: u64,
    is_pio: bool,
) -> bool {
    let entry_is_pio = (entry_flags & KVM_IOEVENTFD_FLAG_PIO) != 0;
    if entry_is_pio != is_pio || entry_addr != access_addr {
        return false;
    }
    if entry_len != 0 && entry_len != access_len {
        return false;
    }
    if (entry_flags & KVM_IOEVENTFD_FLAG_DATAMATCH) != 0 {
        let mask = ioeventfd_width_mask(access_len);
        (access_val & mask) == (entry_datamatch & mask)
    } else {
        true
    }
}

/// Checks whether a guest MMIO write matches a registered `KVM_IOEVENTFD` entry,
/// failing closed when `KVM_IOEVENTFD_FLAG_DATAMATCH` is set and the written
/// operand could not be decoded (`decoded == None`).
#[must_use]
pub const fn matches_mmio_ioeventfd(
    entry_addr: u64,
    entry_len: u32,
    entry_datamatch: u64,
    entry_flags: u32,
    gpa: u64,
    decoded: Option<(u32, u64)>,
) -> bool {
    if (entry_flags & KVM_IOEVENTFD_FLAG_PIO) != 0 || entry_addr != gpa {
        return false;
    }
    match decoded {
        Some((len, val)) => matches_ioeventfd(
            entry_addr,
            entry_len,
            entry_datamatch,
            entry_flags,
            gpa,
            len,
            val,
            false,
        ),
        None => {
            if (entry_flags & KVM_IOEVENTFD_FLAG_DATAMATCH) != 0 {
                false
            } else {
                entry_len == 0 || entry_len == 4
            }
        }
    }
}

/// Decodes a clean-room subset of x86-64 `MOV reg, [mem]` instructions used for
/// xAPIC MMIO register reads.
///
/// Returns `Some((width_bytes, dst_gpr_idx, insn_len))` where `dst_gpr_idx`
/// uses architectural encoding order (`0 = rax, 1 = rcx, ..., 15 = r15`).
#[must_use]
pub fn decode_x86_mov_read_dest(insn: &[u8]) -> Option<(u32, usize, usize)> {
    let mut i = 0usize;
    let mut op_size_16 = false;
    let mut rex = 0u8;

    while i < insn.len() {
        let b = insn[i];
        match b {
            0x66 => {
                op_size_16 = true;
                i += 1;
            }
            0x40..=0x4F => {
                rex = b;
                i += 1;
            }
            _ => break,
        }
    }
    if i >= insn.len() {
        return None;
    }
    let opcode = insn[i];
    i += 1;
    if opcode != 0x8B && opcode != 0x8A {
        return None;
    }
    if i >= insn.len() {
        return None;
    }
    let modrm = insn[i];
    i += 1;
    let mode = (modrm >> 6) & 0x3;
    let reg_field = ((modrm >> 3) & 0x7) as usize;
    let rm = modrm & 0x7;
    if mode == 0b11 {
        return None;
    }
    if rm == 0b100 {
        if i >= insn.len() {
            return None;
        }
        let sib = insn[i];
        i += 1;
        if mode == 0 && (sib & 0x7) == 0b101 {
            i = i.checked_add(4)?;
        }
    } else if mode == 0 && rm == 0b101 {
        i = i.checked_add(4)?;
    }
    match mode {
        1 => i = i.checked_add(1)?,
        2 => i = i.checked_add(4)?,
        _ => {}
    }
    if i > insn.len() {
        return None;
    }
    if opcode == 0x8A && rex == 0 && reg_field >= 4 {
        return None;
    }
    let rex_w = (rex & 0x08) != 0;
    let rex_r = ((rex & 0x04) != 0) as usize;
    let dst_idx = (rex_r << 3) | reg_field;
    if dst_idx >= 16 {
        return None;
    }
    let width = if opcode == 0x8A {
        1
    } else if rex_w {
        8
    } else if op_size_16 {
        2
    } else {
        4
    };
    Some((width, dst_idx, i))
}

/// Decodes a clean-room subset of x86-64 `MOV [mem], reg/imm` instructions used
/// for MMIO doorbell writes under `KVM_IOEVENTFD_FLAG_DATAMATCH`.
///
/// `gprs` holds architectural registers in hardware encoding order:
/// `[rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15]`.
/// Returns `Some((width_bytes, value, insn_len))`, or `None` if `insn` is
/// truncated, malformed, or uses an unsupported opcode (fail-closed).
#[must_use]
pub fn decode_x86_mov_write_operand(insn: &[u8], gprs: &[u64; 16]) -> Option<(u32, u64, usize)> {
    let mut i = 0usize;
    let mut op_size_16 = false;
    let mut rex = 0u8;

    while i < insn.len() {
        let b = insn[i];
        match b {
            0x66 => {
                op_size_16 = true;
                i += 1;
            }
            0x40..=0x4F => {
                rex = b;
                i += 1;
            }
            _ => break,
        }
    }
    if i >= insn.len() {
        return None;
    }
    let opcode = insn[i];
    i += 1;

    // Require ModRM byte and memory operand (mod != 0b11).
    if i >= insn.len() {
        return None;
    }
    let modrm = insn[i];
    i += 1;
    let mode = (modrm >> 6) & 0x3;
    let reg_field = ((modrm >> 3) & 0x7) as usize;
    let rm = modrm & 0x7;
    if mode == 0b11 {
        return None;
    }

    // Advance past optional SIB and displacement bytes.
    if rm == 0b100 {
        if i >= insn.len() {
            return None;
        }
        let sib = insn[i];
        i += 1;
        if mode == 0 && (sib & 0x7) == 0b101 {
            i = i.checked_add(4)?;
        }
    } else if mode == 0 && rm == 0b101 {
        i = i.checked_add(4)?;
    }
    match mode {
        1 => i = i.checked_add(1)?,
        2 => i = i.checked_add(4)?,
        _ => {}
    }
    if i > insn.len() {
        return None;
    }

    let rex_w = (rex & 0x08) != 0;
    let rex_r = ((rex & 0x04) != 0) as usize;
    let reg_idx = (rex_r << 3) | reg_field;

    match opcode {
        // MOV r/m8, r8
        0x88 => {
            if reg_idx >= 16 {
                return None;
            }
            let val = gprs[reg_idx] & 0xFF;
            Some((1, val, i))
        }
        // MOV r/m{16,32,64}, r{16,32,64}
        0x89 => {
            if reg_idx >= 16 {
                return None;
            }
            let (width, mask) = if rex_w {
                (8, u64::MAX)
            } else if op_size_16 {
                (2, 0xFFFF)
            } else {
                (4, 0xFFFF_FFFF)
            };
            Some((width, gprs[reg_idx] & mask, i))
        }
        // MOV r/m8, imm8 (/0)
        0xC6 if reg_field == 0 => {
            let imm = *insn.get(i)? as u64;
            i = i.checked_add(1)?;
            Some((1, imm, i))
        }
        // MOV r/m{16,32,64}, imm{16,32} (/0)
        0xC7 if reg_field == 0 => {
            if op_size_16 && !rex_w {
                let end = i.checked_add(2)?;
                let b = insn.get(i..end)?;
                let val = u16::from_le_bytes([b[0], b[1]]) as u64;
                Some((2, val, end))
            } else {
                let end = i.checked_add(4)?;
                let b = insn.get(i..end)?;
                let imm32 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let (width, val) = if rex_w {
                    (8, imm32 as i32 as i64 as u64)
                } else {
                    (4, imm32 as u64)
                };
                Some((width, val, end))
            }
        }
        _ => None,
    }
}

/// Encodes an AMD VMCB `EVENTINJ` word for an external interrupt on `gsi`.
///
/// Fails closed returning `None` when `gsi >= MAX_IRQCHIP_GSI`.
#[must_use]
pub const fn encode_extint_event_inj(gsi: u32) -> Option<u64> {
    if (gsi as usize) >= MAX_IRQCHIP_GSI {
        return None;
    }
    let vector = (KVM_IRQ_BASE_VECTOR as u64) + (gsi as u64);
    Some(EVENT_INJ_VALID | EVENT_INJ_TYPE_EXTINT | vector)
}

/// Returns `true` iff a guest vCPU can accept an injected external interrupt.
#[must_use]
pub const fn can_inject_extint(rflags: u64, current_event_inj: u64) -> bool {
    (rflags & RFLAGS_IF) != 0 && (current_event_inj & EVENT_INJ_VALID) == 0
}

/// Lock-free bitmap of asserted, not-yet-injected GSI lines (`0..MAX_IRQCHIP_GSI`).
pub struct GsiPendingBitmap {
    bits: AtomicU32,
}

impl Default for GsiPendingBitmap {
    fn default() -> Self {
        Self::new()
    }
}

impl GsiPendingBitmap {
    /// Creates an empty pending-GSI bitmap.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bits: AtomicU32::new(0),
        }
    }

    /// Creates an empty pending-GSI bitmap under `cfg(all(test, loom))`.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            bits: AtomicU32::new(0),
        }
    }

    /// Asserts `gsi` and returns `true` if `gsi` is in `0..MAX_IRQCHIP_GSI`.
    pub fn assert_gsi(&self, gsi: u32) -> bool {
        if (gsi as usize) >= MAX_IRQCHIP_GSI {
            return false;
        }
        self.bits.fetch_or(1u32 << gsi, Ordering::Release);
        true
    }

    /// Deasserts `gsi` and returns `true` if `gsi` is in `0..MAX_IRQCHIP_GSI`.
    pub fn deassert_gsi(&self, gsi: u32) -> bool {
        if (gsi as usize) >= MAX_IRQCHIP_GSI {
            return false;
        }
        self.bits.fetch_and(!(1u32 << gsi), Ordering::Release);
        true
    }

    /// Atomically claims and clears the lowest asserted GSI in `0..MAX_IRQCHIP_GSI`.
    pub fn take_next_gsi(&self) -> Option<u32> {
        let mut cur = self.bits.load(Ordering::Acquire) & GSI_VALID_MASK;
        while cur != 0 {
            let gsi = cur.trailing_zeros();
            if (gsi as usize) >= MAX_IRQCHIP_GSI {
                return None;
            }
            let next = cur & !(1u32 << gsi);
            match self
                .bits
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Some(gsi),
                Err(actual) => cur = actual & GSI_VALID_MASK,
            }
        }
        None
    }

    /// Returns the currently pending valid GSI mask without clearing it.
    #[must_use]
    pub fn peek_mask(&self) -> u32 {
        self.bits.load(Ordering::Acquire) & GSI_VALID_MASK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nested::Vmcb12;
    use crate::vmcb::{CR0_PG, Vmcb};

    #[test]
    fn ioeventfd_matching_respects_space_len_and_datamatch() {
        // Exact PIO datamatch hit and miss.
        assert!(matches_ioeventfd(
            0x3F8,
            4,
            0x1234,
            KVM_IOEVENTFD_FLAG_PIO | KVM_IOEVENTFD_FLAG_DATAMATCH,
            0x3F8,
            4,
            0x0000_0000_0000_1234,
            true
        ));
        assert!(!matches_ioeventfd(
            0x3F8,
            4,
            0x1234,
            KVM_IOEVENTFD_FLAG_PIO | KVM_IOEVENTFD_FLAG_DATAMATCH,
            0x3F8,
            4,
            0x5678,
            true
        ));
        // Wrong address space (MMIO vs PIO).
        assert!(!matches_ioeventfd(
            0x3F8,
            4,
            0x1234,
            KVM_IOEVENTFD_FLAG_PIO,
            0x3F8,
            4,
            0x1234,
            false
        ));
        // Wildcard length (0) MMIO doorbell without datamatch.
        assert!(matches_ioeventfd(
            0xD000_0050,
            0,
            0,
            0,
            0xD000_0050,
            4,
            0xDEAD_BEEF,
            false
        ));
        // Upper bits ignored for 1-byte datamatch.
        assert!(matches_ioeventfd(
            0xE0,
            1,
            0xAA,
            KVM_IOEVENTFD_FLAG_PIO | KVM_IOEVENTFD_FLAG_DATAMATCH,
            0xE0,
            1,
            0xFFFF_00AA,
            true
        ));
    }

    #[test]
    fn irqfd_extint_encoding_and_dual_l2_vmcb_check() {
        assert_eq!(encode_extint_event_inj(MAX_IRQCHIP_GSI as u32), None);
        let inj = encode_extint_event_inj(4).expect("gsi 4 valid");
        assert_eq!(inj, EVENT_INJ_VALID | (0x24u64));
        assert!(can_inject_extint(RFLAGS_IF, 0));
        assert!(!can_inject_extint(0, 0));
        assert!(!can_inject_extint(RFLAGS_IF, inj));

        // Dual L1 Elysia -> L2 PhiLia093+Elysia VMCB12 + ExtInt contract check.
        let mut raw_l2 = Vmcb::default();
        raw_l2.save.cr0 = CR0_PG | 1;
        raw_l2.save.rflags = RFLAGS_IF;
        raw_l2.control.guest_asid = 2;
        raw_l2.control.np_enable = 1;
        raw_l2.control.ncr3 = 0x0020_0000;
        let feats = crate::nested::SvmFeatures {
            np: true,
            ..Default::default()
        };
        let l2 = Vmcb12::new(0x0010_0000, raw_l2, feats).expect("valid l2 vmcb12");
        assert!(can_inject_extint(
            l2.raw.save.rflags,
            l2.raw.control.event_inj
        ));

        let gsi_map = GsiPendingBitmap::new();
        assert!(!gsi_map.assert_gsi(MAX_IRQCHIP_GSI as u32));
        assert!(gsi_map.assert_gsi(11));
        assert!(gsi_map.assert_gsi(4));
        assert_eq!(gsi_map.take_next_gsi(), Some(4));
        assert_eq!(gsi_map.take_next_gsi(), Some(11));
        assert_eq!(gsi_map.take_next_gsi(), None);
    }

    #[test]
    fn x86_mov_decode_and_mmio_datamatch_fail_closed() {
        let mut gprs = [0u64; 16];
        gprs[0] = 0x1122_3344_5566_7788; // rax
        gprs[8] = 0xDEAD_BEEF_CAFE_BABE; // r8

        // MOV [rdi], eax -> 89 07
        assert_eq!(
            decode_x86_mov_write_operand(&[0x89, 0x07], &gprs),
            Some((4, 0x5566_7788, 2))
        );
        // MOV [rdi], r8 -> 4C 89 07
        assert_eq!(
            decode_x86_mov_write_operand(&[0x4C, 0x89, 0x07], &gprs),
            Some((8, 0xDEAD_BEEF_CAFE_BABE, 3))
        );
        // MOV word ptr [rdi], ax -> 66 89 07
        assert_eq!(
            decode_x86_mov_write_operand(&[0x66, 0x89, 0x07], &gprs),
            Some((2, 0x7788, 3))
        );
        // MOV byte ptr [rdi], al -> 88 07
        assert_eq!(
            decode_x86_mov_write_operand(&[0x88, 0x07], &gprs),
            Some((1, 0x88, 2))
        );
        // MOV dword ptr [rdi+0x50], 0x12345678 -> C7 47 50 78 56 34 12
        assert_eq!(
            decode_x86_mov_write_operand(&[0xC7, 0x47, 0x50, 0x78, 0x56, 0x34, 0x12], &gprs),
            Some((4, 0x1234_5678, 7))
        );
        // MOV byte ptr [rdi], 0x42 -> C6 07 42
        assert_eq!(
            decode_x86_mov_write_operand(&[0xC6, 0x07, 0x42], &gprs),
            Some((1, 0x42, 3))
        );
        // Truncated or register-to-register MOV fails closed.
        assert_eq!(
            decode_x86_mov_write_operand(&[0xC7, 0x07, 0x01], &gprs),
            None
        );
        assert_eq!(decode_x86_mov_write_operand(&[0x89, 0xC0], &gprs), None);
        assert_eq!(decode_x86_mov_write_operand(&[], &gprs), None);

        // Fail-closed: DATAMATCH on MMIO with undecodable insn never matches 0.
        assert!(!matches_mmio_ioeventfd(
            0xD000_0050,
            4,
            0,
            KVM_IOEVENTFD_FLAG_DATAMATCH,
            0xD000_0050,
            None
        ));
        assert!(matches_mmio_ioeventfd(
            0xD000_0050,
            4,
            0x1234_5678,
            KVM_IOEVENTFD_FLAG_DATAMATCH,
            0xD000_0050,
            Some((4, 0x1234_5678))
        ));
        assert!(matches_mmio_ioeventfd(
            0xD000_0050,
            0,
            0,
            0,
            0xD000_0050,
            None
        ));
        assert_eq!(decode_x86_mov_read_dest(&[0x8B, 0x03]), Some((4, 0, 2)));
        assert_eq!(
            decode_x86_mov_read_dest(&[0x44, 0x8B, 0x00]),
            Some((4, 8, 3))
        );
        assert_eq!(decode_x86_mov_read_dest(&[0x89, 0x03]), None);
        assert_eq!(decode_x86_mov_read_dest(&[0x8A, 0x20]), None);
        assert_eq!(
            decode_x86_mov_read_dest(&[0x40, 0x8A, 0x20]),
            Some((1, 4, 3))
        );
    }
}
