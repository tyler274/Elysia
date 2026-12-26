//! Pure-safe `#![no_std]` validators for `riscv64-virt` Sv39 GPA windows,
//! PLIC MMIO/IRQ bounds, SBI hart masks, and `rt_sigframe` (`ucontext_t`,
//! `fpsimd_context`, `sigmask`) ABI alignment and canonical-PC invariants
//! (`DAB-114`, `DAB-1213`).

/// Exclusive upper bound of the positive Sv39 user virtual-address half (`2^38`).
pub const SV39_USER_VA_MAX: u64 = 1u64 << 38;
/// Standard QEMU `virt` PLIC window length (4 MiB).
pub const QEMU_VIRT_PLIC_LEN: u64 = 0x0040_0000;
/// Maximum valid PLIC interrupt source ID (1..=1023).
pub const PLIC_MAX_IRQ: u32 = 1023;
/// Maximum valid PLIC context count.
pub const PLIC_MAX_CONTEXT: u32 = 15_872;
/// Maximum PLIC interrupt priority (0 = disabled, 1..=7 valid).
pub const PLIC_MAX_PRIORITY: u32 = 7;
/// Required byte alignment for `rt_sigframe` and `fpsimd_context`.
pub const SIGFRAME_ALIGN: u64 = 16;
/// Linux `FPSIMD_MAGIC` (`ucontext` extension record tag).
pub const FPSIMD_MAGIC: u32 = 0x4650_8001;
/// Exact byte size of `struct fpsimd_context` (16-byte header + 32 x 16-byte regs).
pub const FPSIMD_CTX_SIZE: u32 = 528;
/// Terminating record magic in `__reserved` context chain.
pub const END_MAGIC: u32 = 0;
/// Minimum valid `rt_sigframe` size covering `ucontext_t` metadata.
pub const UCONTEXT_MIN_SIZE: usize = 128;
/// Maximum accepted `rt_sigframe` size (16 KiB anti-DoS cap).
pub const MAX_SIGFRAME_SIZE: usize = 16 * 1024;
/// Bitmask for unblockable signals `SIGKILL` (9) and `SIGSTOP` (19).
pub const UNMASKABLE_SIG_BITS: u64 = (1u64 << 8) | (1u64 << 18);

const PAGE_SIZE: u64 = 4096;

/// Errors returned by `riscv64-virt` GPA/PLIC/SBI/`rt_sigframe` validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rv64VirtError {
    /// GPA or frame range is empty, unaligned, or overflows `u64`.
    InvalidRange,
    /// GPA window extends outside guest RAM bounds.
    OutsideRamWindow,
    /// PLIC IRQ ID, context index, or priority is out of range.
    InvalidPlicParams,
    /// PLIC MMIO access is misaligned, wrong size, or out of window.
    InvalidPlicMmio,
    /// SBI hart mask is empty, overflows, or targets out-of-range harts.
    InvalidSbiHartMask,
    /// `rt_sigframe` base/size/alignment is invalid or overflows user VA space.
    InvalidSigframeLayout,
    /// Saved PC or SP is null, misaligned, or non-canonical / kernel-space.
    InvalidSigframePcOrSp,
    /// `fpsimd_context` magic, size, alignment, offset, or terminator is invalid.
    InvalidFpsimdContext,
}

/// Metadata header describing an `rt_sigframe` (`ucontext_t` + optional `fpsimd_context`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RtSigframeHeader {
    /// User-space base virtual address of `rt_sigframe`.
    pub frame_va: u64,
    /// Total byte size of the signal frame.
    pub frame_size: usize,
    /// Saved user program counter (`scpc` / `elr_el1`).
    pub saved_pc: u64,
    /// Saved user stack pointer.
    pub saved_sp: u64,
    /// Signal mask to restore on `rt_sigreturn`.
    pub sigmask: u64,
    /// Whether an `fpsimd_context` record is present inside the frame.
    pub has_fpsimd: bool,
    /// Extension record magic tag.
    pub fpsimd_magic: u32,
    /// Extension record declared byte size.
    pub fpsimd_size: u32,
    /// Offset of the `fpsimd_context` record from `frame_va`.
    pub fpsimd_offset: usize,
    /// Magic value of the record immediately following `fpsimd_context`.
    pub terminator_magic: u32,
}

/// Returns `true` if `va` lies strictly in the canonical Sv39 user half (`< 2^38`).
#[inline]
pub const fn is_canonical_sv39_user_va(va: u64) -> bool {
    va < SV39_USER_VA_MAX
}

/// Strips unblockable `SIGKILL` and `SIGSTOP` bits from a restored `sigmask`.
#[inline]
pub const fn sanitize_sigmask(sigmask: u64) -> u64 {
    sigmask & !UNMASKABLE_SIG_BITS
}

/// Validates a 4 KiB-aligned Sv39 guest-physical window strictly inside `[ram_base, ram_base + ram_len)`.
#[inline]
pub const fn validate_sv39_gpa_window(
    base: u64,
    len: u64,
    ram_base: u64,
    ram_len: u64,
) -> Result<u64, Rv64VirtError> {
    if len == 0 || ram_len == 0 {
        return Err(Rv64VirtError::InvalidRange);
    }
    if (base & (PAGE_SIZE - 1)) != 0 || (len & (PAGE_SIZE - 1)) != 0 {
        return Err(Rv64VirtError::InvalidRange);
    }
    let end = match base.checked_add(len) {
        Some(v) => v,
        None => return Err(Rv64VirtError::InvalidRange),
    };
    let ram_end = match ram_base.checked_add(ram_len) {
        Some(v) => v,
        None => return Err(Rv64VirtError::InvalidRange),
    };
    if base < ram_base || end > ram_end {
        return Err(Rv64VirtError::OutsideRamWindow);
    }
    Ok(end)
}

/// Validates PLIC interrupt source ID, context index, and priority level.
#[inline]
pub const fn validate_plic_irq_and_context(
    irq: u32,
    context: u32,
    priority: u32,
) -> Result<(), Rv64VirtError> {
    if irq == 0 || irq > PLIC_MAX_IRQ || context >= PLIC_MAX_CONTEXT || priority > PLIC_MAX_PRIORITY
    {
        return Err(Rv64VirtError::InvalidPlicParams);
    }
    Ok(())
}

/// Validates a 32-bit aligned PLIC MMIO register access inside QEMU `virt`'s 4 MiB window.
#[inline]
pub const fn validate_plic_mmio_offset(offset: u64, len: u32) -> Result<(), Rv64VirtError> {
    if len != 4 || (offset & 3) != 0 {
        return Err(Rv64VirtError::InvalidPlicMmio);
    }
    let end = match offset.checked_add(4) {
        Some(v) => v,
        None => return Err(Rv64VirtError::InvalidPlicMmio),
    };
    if end > QEMU_VIRT_PLIC_LEN {
        return Err(Rv64VirtError::InvalidPlicMmio);
    }
    Ok(())
}

/// Validates an SBI hart-mask `(mask, mask_base)` against `max_harts`.
#[inline]
pub const fn validate_sbi_hart_mask(
    mask: u64,
    mask_base: u64,
    max_harts: u64,
) -> Result<(), Rv64VirtError> {
    if mask == 0 || max_harts == 0 {
        return Err(Rv64VirtError::InvalidSbiHartMask);
    }
    if mask_base >= max_harts {
        return Err(Rv64VirtError::InvalidSbiHartMask);
    }
    let remaining = max_harts - mask_base;
    if remaining < 64 {
        let valid_bits = (1u64 << remaining) - 1;
        if (mask & !valid_bits) != 0 {
            return Err(Rv64VirtError::InvalidSbiHartMask);
        }
    }
    Ok(())
}

/// Validates an `rt_sigframe` (`ucontext_t`, optional `fpsimd_context`, and
/// `sigmask`) on `rt_sigreturn`, returning the sanitized `sigmask`.
#[inline]
pub const fn validate_rt_sigframe(
    hdr: &RtSigframeHeader,
    user_va_limit: u64,
) -> Result<u64, Rv64VirtError> {
    if hdr.frame_va == 0 || (hdr.frame_va & (SIGFRAME_ALIGN - 1)) != 0 {
        return Err(Rv64VirtError::InvalidSigframeLayout);
    }
    if hdr.frame_size < UCONTEXT_MIN_SIZE || hdr.frame_size > MAX_SIGFRAME_SIZE {
        return Err(Rv64VirtError::InvalidSigframeLayout);
    }
    let frame_end = match hdr.frame_va.checked_add(hdr.frame_size as u64) {
        Some(v) => v,
        None => return Err(Rv64VirtError::InvalidSigframeLayout),
    };
    if frame_end > user_va_limit || user_va_limit > SV39_USER_VA_MAX {
        return Err(Rv64VirtError::InvalidSigframeLayout);
    }
    if hdr.saved_pc == 0 || (hdr.saved_pc & 1) != 0 || hdr.saved_pc >= user_va_limit {
        return Err(Rv64VirtError::InvalidSigframePcOrSp);
    }
    if hdr.saved_sp == 0
        || (hdr.saved_sp & (SIGFRAME_ALIGN - 1)) != 0
        || hdr.saved_sp >= user_va_limit
    {
        return Err(Rv64VirtError::InvalidSigframePcOrSp);
    }
    if hdr.has_fpsimd {
        if hdr.fpsimd_magic != FPSIMD_MAGIC || hdr.fpsimd_size != FPSIMD_CTX_SIZE {
            return Err(Rv64VirtError::InvalidFpsimdContext);
        }
        if (hdr.fpsimd_offset as u64 & (SIGFRAME_ALIGN - 1)) != 0 {
            return Err(Rv64VirtError::InvalidFpsimdContext);
        }
        if hdr.fpsimd_offset < UCONTEXT_MIN_SIZE {
            return Err(Rv64VirtError::InvalidFpsimdContext);
        }
        let fp_end = match hdr.fpsimd_offset.checked_add(hdr.fpsimd_size as usize) {
            Some(v) => v,
            None => return Err(Rv64VirtError::InvalidFpsimdContext),
        };
        if fp_end > hdr.frame_size || hdr.terminator_magic != END_MAGIC {
            return Err(Rv64VirtError::InvalidFpsimdContext);
        }
    }
    Ok(sanitize_sigmask(hdr.sigmask))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_frame() -> RtSigframeHeader {
        RtSigframeHeader {
            frame_va: 0x10_0000,
            frame_size: 1024,
            saved_pc: 0x1_0040,
            saved_sp: 0x1F_0000,
            sigmask: 0xFFFF_FFFF,
            has_fpsimd: true,
            fpsimd_magic: FPSIMD_MAGIC,
            fpsimd_size: FPSIMD_CTX_SIZE,
            fpsimd_offset: 128,
            terminator_magic: END_MAGIC,
        }
    }

    #[test]
    fn sv39_plic_and_sbi_validators_fail_closed() {
        assert_eq!(
            validate_sv39_gpa_window(0x8000_0000, 0x1000, 0x8000_0000, 0x1000_0000),
            Ok(0x8000_1000)
        );
        assert_eq!(
            validate_sv39_gpa_window(0x8000_0001, 0x1000, 0x8000_0000, 0x1000_0000),
            Err(Rv64VirtError::InvalidRange)
        );
        assert_eq!(
            validate_sv39_gpa_window(0x7FFF_F000, 0x2000, 0x8000_0000, 0x1000_0000),
            Err(Rv64VirtError::OutsideRamWindow)
        );
        assert_eq!(validate_plic_irq_and_context(1, 0, 7), Ok(()));
        assert_eq!(
            validate_plic_irq_and_context(0, 0, 1),
            Err(Rv64VirtError::InvalidPlicParams)
        );
        assert_eq!(
            validate_plic_irq_and_context(1024, 0, 1),
            Err(Rv64VirtError::InvalidPlicParams)
        );
        assert_eq!(
            validate_plic_irq_and_context(1, 0, 8),
            Err(Rv64VirtError::InvalidPlicParams)
        );
        assert_eq!(validate_plic_mmio_offset(0, 4), Ok(()));
        assert_eq!(
            validate_plic_mmio_offset(2, 4),
            Err(Rv64VirtError::InvalidPlicMmio)
        );
        assert_eq!(
            validate_plic_mmio_offset(QEMU_VIRT_PLIC_LEN, 4),
            Err(Rv64VirtError::InvalidPlicMmio)
        );
        assert_eq!(validate_sbi_hart_mask(0b11, 0, 4), Ok(()));
        assert_eq!(
            validate_sbi_hart_mask(0b1_0000, 0, 4),
            Err(Rv64VirtError::InvalidSbiHartMask)
        );
        assert_eq!(
            validate_sbi_hart_mask(0, 0, 4),
            Err(Rv64VirtError::InvalidSbiHartMask)
        );
        assert!(is_canonical_sv39_user_va(0x1_0000));
        assert!(!is_canonical_sv39_user_va(SV39_USER_VA_MAX));
    }

    #[test]
    fn rt_sigframe_alignment_fpsimd_canonical_pc_and_sigmask() {
        let ok = valid_frame();
        let mask = validate_rt_sigframe(&ok, 0x20_0000).unwrap();
        assert_eq!(mask & UNMASKABLE_SIG_BITS, 0);

        let mut bad_align = ok;
        bad_align.frame_va += 8;
        assert_eq!(
            validate_rt_sigframe(&bad_align, 0x20_0000),
            Err(Rv64VirtError::InvalidSigframeLayout)
        );

        let mut kernel_pc = ok;
        kernel_pc.saved_pc = 0xFFFF_FFFF_8000_0000;
        assert_eq!(
            validate_rt_sigframe(&kernel_pc, 0x20_0000),
            Err(Rv64VirtError::InvalidSigframePcOrSp)
        );

        let mut odd_pc = ok;
        odd_pc.saved_pc = 0x1_0041;
        assert_eq!(
            validate_rt_sigframe(&odd_pc, 0x20_0000),
            Err(Rv64VirtError::InvalidSigframePcOrSp)
        );

        let mut bad_sp = ok;
        bad_sp.saved_sp = 0x1F_0008;
        assert_eq!(
            validate_rt_sigframe(&bad_sp, 0x20_0000),
            Err(Rv64VirtError::InvalidSigframePcOrSp)
        );

        let mut bad_magic = ok;
        bad_magic.fpsimd_magic = 0xDEAD_BEEF;
        assert_eq!(
            validate_rt_sigframe(&bad_magic, 0x20_0000),
            Err(Rv64VirtError::InvalidFpsimdContext)
        );

        let mut bad_term = ok;
        bad_term.terminator_magic = 1;
        assert_eq!(
            validate_rt_sigframe(&bad_term, 0x20_0000),
            Err(Rv64VirtError::InvalidFpsimdContext)
        );

        let mut fp_oob = ok;
        fp_oob.fpsimd_offset = 640;
        assert_eq!(
            validate_rt_sigframe(&fp_oob, 0x20_0000),
            Err(Rv64VirtError::InvalidFpsimdContext)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_rt_sigframe_validation_sound() {
        let hdr = RtSigframeHeader {
            frame_va: kani::any(),
            frame_size: kani::any(),
            saved_pc: kani::any(),
            saved_sp: kani::any(),
            sigmask: kani::any(),
            has_fpsimd: kani::any(),
            fpsimd_magic: kani::any(),
            fpsimd_size: kani::any(),
            fpsimd_offset: kani::any(),
            terminator_magic: kani::any(),
        };
        let limit: u64 = kani::any();
        if let Ok(mask) = validate_rt_sigframe(&hdr, limit) {
            assert_eq!(hdr.frame_va & (SIGFRAME_ALIGN - 1), 0);
            assert!(hdr.frame_size >= UCONTEXT_MIN_SIZE && hdr.frame_size <= MAX_SIGFRAME_SIZE);
            assert!(hdr.saved_pc != 0 && (hdr.saved_pc & 1) == 0 && hdr.saved_pc < limit);
            assert!(
                hdr.saved_sp != 0
                    && (hdr.saved_sp & (SIGFRAME_ALIGN - 1)) == 0
                    && hdr.saved_sp < limit
            );
            assert!(limit <= SV39_USER_VA_MAX);
            assert_eq!(mask & UNMASKABLE_SIG_BITS, 0);
            if hdr.has_fpsimd {
                assert_eq!(hdr.fpsimd_magic, FPSIMD_MAGIC);
                assert_eq!(hdr.fpsimd_size, FPSIMD_CTX_SIZE);
                assert_eq!(hdr.fpsimd_offset as u64 & (SIGFRAME_ALIGN - 1), 0);
                assert!(hdr.fpsimd_offset >= UCONTEXT_MIN_SIZE);
                assert!(
                    hdr.fpsimd_offset
                        .checked_add(hdr.fpsimd_size as usize)
                        .unwrap()
                        <= hdr.frame_size
                );
                assert_eq!(hdr.terminator_magic, END_MAGIC);
            }
        }
    }

    #[kani::proof]
    fn kani_sv39_plic_and_sbi_bounds_sound() {
        let base: u64 = kani::any();
        let len: u64 = kani::any();
        let ram_base: u64 = kani::any();
        let ram_len: u64 = kani::any();
        if let Ok(end) = validate_sv39_gpa_window(base, len, ram_base, ram_len) {
            let ram_end = ram_base.checked_add(ram_len).unwrap();
            assert!(base >= ram_base && end <= ram_end);
            assert_eq!(base & 4095, 0);
            assert_eq!(len & 4095, 0);
        }

        let irq: u32 = kani::any();
        let ctx: u32 = kani::any();
        let prio: u32 = kani::any();
        if validate_plic_irq_and_context(irq, ctx, prio).is_ok() {
            assert!(irq >= 1 && irq <= PLIC_MAX_IRQ);
            assert!(ctx < PLIC_MAX_CONTEXT);
            assert!(prio <= PLIC_MAX_PRIORITY);
        }

        let off: u64 = kani::any();
        let mlen: u32 = kani::any();
        if validate_plic_mmio_offset(off, mlen).is_ok() {
            assert_eq!(mlen, 4);
            assert_eq!(off & 3, 0);
            assert!(off.checked_add(4).unwrap() <= QEMU_VIRT_PLIC_LEN);
        }
    }
}
