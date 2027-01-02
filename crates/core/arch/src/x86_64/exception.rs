//! Pure-safe `x86_64` architectural exception vector metadata and register formatting.

use core::fmt;

/// Human-readable name for an `x86_64` architectural exception vector.
#[must_use]
pub const fn exception_name(vector: u64) -> &'static str {
    match vector {
        0 => "#DE Divide Error",
        1 => "#DB Debug",
        2 => "NMI",
        3 => "#BP Breakpoint",
        4 => "#OF Overflow",
        5 => "#BR Bound Range Exceeded",
        6 => "#UD Invalid Opcode",
        7 => "#NM Device Not Available",
        8 => "#DF Double Fault",
        10 => "#TS Invalid TSS",
        11 => "#NP Segment Not Present",
        12 => "#SS Stack-Segment Fault",
        13 => "#GP General Protection Fault",
        14 => "#PF Page Fault",
        16 => "#MF x87 FPU Error",
        17 => "#AC Alignment Check",
        18 => "#MC Machine Check",
        19 => "#XM SIMD Floating-Point",
        _ => "CPU Exception",
    }
}

/// Writes the 16 general-purpose registers (`RAX..R15`, including `RSP`) in 2-column format.
///
/// # Errors
/// Returns any formatter error produced by `f`.
pub fn fmt_gpr_pairs(f: &mut fmt::Formatter<'_>, gprs: &[u64; 16]) -> fmt::Result {
    const NAMES: [&str; 16] = [
        "RAX:", "RBX:", "RCX:", "RDX:", "RSI:", "RDI:", "RBP:", "RSP:", "R8: ", "R9: ", "R10:",
        "R11:", "R12:", "R13:", "R14:", "R15:",
    ];
    for i in (0..16).step_by(2) {
        writeln!(
            f,
            "{} 0x{:016x}, {} 0x{:016x}",
            NAMES[i],
            gprs[i],
            NAMES[i + 1],
            gprs[i + 1]
        )?;
    }
    Ok(())
}

/// Formats a fatal `x86_64` exception register block (matching emergency serial output).
///
/// `gprs` order is `[rax, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15]`.
/// `sys` order is `[rip, cs, rflags, rsp, ss, cr2, cr3]`.
#[must_use]
pub const fn fatal_dump_fmt(
    vector: u64,
    error_code: u64,
    sys: [u64; 7],
    gprs: [u64; 15],
) -> FatalExceptionDump {
    FatalExceptionDump {
        vector,
        error_code,
        sys,
        gprs,
    }
}

/// Displayable wrapper for fatal `x86_64` exception dumps.
#[derive(Clone, Copy, Debug)]
pub struct FatalExceptionDump {
    vector: u64,
    error_code: u64,
    sys: [u64; 7],
    gprs: [u64; 15],
}

impl fmt::Display for FatalExceptionDump {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [rip, cs, rflags, rsp, ss, cr2, cr3] = self.sys;
        let g = self.gprs;
        writeln!(
            f,
            "\n=== FATAL x86_64 EXCEPTION: {} (vector={}, err=0x{:x}) ===",
            exception_name(self.vector),
            self.vector,
            self.error_code
        )?;
        writeln!(
            f,
            "RIP: 0x{rip:016x}  CS:  0x{cs:04x}  RFLAGS: 0x{rflags:016x}"
        )?;
        writeln!(
            f,
            "RSP: 0x{rsp:016x}  SS:  0x{ss:04x}  CR2: 0x{cr2:016x}  CR3: 0x{cr3:016x}"
        )?;
        writeln!(
            f,
            "RAX: 0x{:016x}  RBX: 0x{:016x}  RCX: 0x{:016x}  RDX: 0x{:016x}",
            g[0], g[1], g[2], g[3]
        )?;
        writeln!(
            f,
            "RSI: 0x{:016x}  RDI: 0x{:016x}  RBP: 0x{:016x}  R8:  0x{:016x}",
            g[4], g[5], g[6], g[7]
        )?;
        writeln!(
            f,
            "R9:  0x{:016x}  R10: 0x{:016x}  R11: 0x{:016x}  R12: 0x{:016x}",
            g[8], g[9], g[10], g[11]
        )?;
        writeln!(
            f,
            "R13: 0x{:016x}  R14: 0x{:016x}  R15: 0x{:016x}",
            g[12], g[13], g[14]
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{exception_name, fatal_dump_fmt, fmt_gpr_pairs};
    use core::fmt::{self, Write};

    struct Buf<const N: usize> {
        data: [u8; N],
        len: usize,
    }

    impl<const N: usize> Buf<N> {
        const fn new() -> Self {
            Self {
                data: [0; N],
                len: 0,
            }
        }
        fn as_str(&self) -> &str {
            core::str::from_utf8(&self.data[..self.len]).unwrap()
        }
    }

    impl<const N: usize> Write for Buf<N> {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let b = s.as_bytes();
            self.data[self.len..self.len + b.len()].copy_from_slice(b);
            self.len += b.len();
            Ok(())
        }
    }

    #[test]
    fn maps_known_and_unknown_vectors() {
        assert_eq!(exception_name(0), "#DE Divide Error");
        assert_eq!(exception_name(6), "#UD Invalid Opcode");
        assert_eq!(exception_name(13), "#GP General Protection Fault");
        assert_eq!(exception_name(14), "#PF Page Fault");
        assert_eq!(exception_name(19), "#XM SIMD Floating-Point");
        assert_eq!(exception_name(9), "CPU Exception");
        assert_eq!(exception_name(15), "CPU Exception");
        assert_eq!(exception_name(255), "CPU Exception");
    }

    #[test]
    fn formats_gpr_pairs_and_fatal_dump() {
        let mut gprs16 = [0u64; 16];
        for (i, slot) in gprs16.iter_mut().enumerate() {
            *slot = (i as u64) + 1;
        }
        struct PairWrap<'a>(&'a [u64; 16]);
        impl fmt::Display for PairWrap<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt_gpr_pairs(f, self.0)
            }
        }
        let mut b = Buf::<1024>::new();
        write!(&mut b, "{}", PairWrap(&gprs16)).unwrap();
        assert!(
            b.as_str()
                .contains("RAX: 0x0000000000000001, RBX: 0x0000000000000002\n")
        );
        assert!(
            b.as_str()
                .contains("RBP: 0x0000000000000007, RSP: 0x0000000000000008\n")
        );
        assert!(
            b.as_str()
                .contains("R8:  0x0000000000000009, R9:  0x000000000000000a\n")
        );
        assert!(
            b.as_str()
                .contains("R14: 0x000000000000000f, R15: 0x0000000000000010\n")
        );

        let mut gprs = [0u64; 15];
        for (i, slot) in gprs.iter_mut().enumerate() {
            *slot = (i as u64) + 1;
        }
        let mut d = Buf::<1024>::new();
        write!(
            &mut d,
            "{}",
            fatal_dump_fmt(14, 2, [0x10, 0x08, 0x202, 0x30, 0x10, 0x40, 0x50], gprs)
        )
        .unwrap();
        assert!(
            d.as_str()
                .contains("=== FATAL x86_64 EXCEPTION: #PF Page Fault (vector=14, err=0x2) ===")
        );
        assert!(d.as_str().contains(
            "R13: 0x000000000000000d  R14: 0x000000000000000e  R15: 0x000000000000000f\n"
        ));
    }
}
