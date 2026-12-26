//! Bounded, overflow-safe cross-OS/cross-arch binary header parsers
//! (ELF32/ia32, ELF64, PE32/PE32+, Mach-O 64/Fat) and compatibility matrix evaluator.

use crate::compat_profile::vbs_profile::VbsProfile;

/// Recognized executable container format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryFormat {
    /// Linux/POSIX ELF32 little-endian binary (e.g. `ia32` / `i386`).
    Elf32,
    /// Linux/POSIX ELF64 little-endian binary.
    Elf64,
    /// Windows PE32 (32-bit, e.g. WoW64 `i386`).
    Pe32,
    /// Windows PE32+ (64-bit, e.g. `AMD64`, `ARM64`, `ARM64EC`).
    Pe32Plus,
    /// macOS 64-bit Mach-O thin binary.
    MachO64,
    /// macOS universal Fat Mach-O binary.
    MachOFat,
}

/// Target ISA encoded inside a parsed binary header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryArch {
    /// 32-bit x86 (`i386`, WoW64).
    X86,
    /// 64-bit x86 (`x86_64` / `AMD64`).
    X86_64,
    /// 64-bit ARM (`AArch64` / `ARM64`).
    Aarch64,
    /// Windows `ARM64EC` hybrid ABI.
    Arm64Ec,
    /// 64-bit RISC-V (`RV64`).
    Riscv64,
}

/// Host CPU architecture running Elysia.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostArch {
    /// `x86_64` host.
    X86_64,
    /// `aarch64` host.
    Aarch64,
    /// `riscv64` host.
    Riscv64,
}

/// Execution or binary-translation path selected by the compatibility matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TranslationPath {
    /// Native direct execution on matching host ISA.
    Native,
    /// 32-bit x86 `ia32` ELF compatibility mode on `x86_64`.
    Ia32Compat,
    /// 32-bit x86 WoW64 compatibility thunking on `x86_64`.
    Wow64,
    /// Hybrid `ARM64EC` execution on `aarch64`.
    Arm64EcHybrid,
    /// Cross-ISA dynamic binary translation (requires JIT policy allowance).
    DynamicBinaryTranslate,
    /// Unsupported format/architecture combination.
    Unsupported,
}

/// Parsed summary of an executable container header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedBinary {
    /// Container format.
    pub format: BinaryFormat,
    /// Architecture extracted from the header.
    pub arch: BinaryArch,
    /// Number of program headers, sections, load commands, or fat slices.
    pub entry_count: u32,
}

/// Decision produced by [`evaluate_compat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompatDecision {
    /// Selected execution or translation mechanism.
    pub path: TranslationPath,
    /// Whether this binary is allowed under the active [`VbsProfile`].
    pub vbs_allowed: bool,
}

/// Errors returned by binary header parsers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryError {
    /// Input slice is shorter than the required header or referenced table.
    Truncated,
    /// Magic bytes do not match any supported format.
    BadMagic,
    /// Unsupported ELF class, endianness, or optional-header magic.
    UnsupportedVariant,
    /// Architecture machine code is unknown or unsupported.
    UnsupportedArch,
    /// Header offset or table extent overflowed `usize`.
    BoundsOverflow,
}

const fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    if let Some(end) = off.checked_add(2)
        && end <= buf.len()
    {
        return Some(u16::from_le_bytes([buf[off], buf[off + 1]]));
    }
    None
}

const fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    if let Some(end) = off.checked_add(4)
        && end <= buf.len()
    {
        return Some(u32::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
        ]));
    }
    None
}

const fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    if let Some(end) = off.checked_add(4)
        && end <= buf.len()
    {
        return Some(u32::from_be_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
        ]));
    }
    None
}

const fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    if let Some(end) = off.checked_add(8)
        && end <= buf.len()
    {
        return Some(u64::from_le_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]));
    }
    None
}

const ELF_EHDR32_SIZE: usize = 52;
const ELF_PHDR32_SIZE: u16 = 32;
const ELF_EHDR64_SIZE: usize = 64;
const ELF_PHDR64_SIZE: u16 = 56;
const ELF_ET_EXEC: u16 = 2;
const ELF_ET_DYN: u16 = 3;
const ELF_EV_CURRENT: u32 = 1;
const ELF_EM_386: u16 = 0x0003;
const ELF_EM_X86_64: u16 = 0x003E;
const ELF_EM_AARCH64: u16 = 0x00B7;
const ELF_EM_RISCV: u16 = 0x00F3;

/// Parses and bounds-checks a little-endian ELF32 header (`ia32` / `i386`).
pub const fn parse_elf32_header(buf: &[u8]) -> Result<ParsedBinary, BinaryError> {
    if buf.len() < ELF_EHDR32_SIZE {
        return Err(BinaryError::Truncated);
    }
    if buf[0] != 0x7F || buf[1] != b'E' || buf[2] != b'L' || buf[3] != b'F' {
        return Err(BinaryError::BadMagic);
    }
    // ELFCLASS32 == 1, ELFDATA2LSB == 1, EI_VERSION == EV_CURRENT (1).
    if buf[4] != 1 || buf[5] != 1 || buf[6] != 1 {
        return Err(BinaryError::UnsupportedVariant);
    }
    let (Some(e_type), Some(machine), Some(version), Some(ehsize)) = (
        read_u16_le(buf, 16),
        read_u16_le(buf, 18),
        read_u32_le(buf, 20),
        read_u16_le(buf, 40),
    ) else {
        return Err(BinaryError::Truncated);
    };
    if (e_type != ELF_ET_EXEC && e_type != ELF_ET_DYN)
        || version != ELF_EV_CURRENT
        || ehsize as usize != ELF_EHDR32_SIZE
    {
        return Err(BinaryError::UnsupportedVariant);
    }
    let arch = match machine {
        ELF_EM_386 => BinaryArch::X86,
        _ => return Err(BinaryError::UnsupportedArch),
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (
        read_u32_le(buf, 28),
        read_u16_le(buf, 42),
        read_u16_le(buf, 44),
    ) else {
        return Err(BinaryError::Truncated);
    };
    if phnum > 0 {
        if phentsize != ELF_PHDR32_SIZE {
            return Err(BinaryError::UnsupportedVariant);
        }
        if (phoff as usize) < ELF_EHDR32_SIZE {
            return Err(BinaryError::BoundsOverflow);
        }
        let Some(table_bytes) = (phentsize as u64).checked_mul(phnum as u64) else {
            return Err(BinaryError::BoundsOverflow);
        };
        let Some(end) = (phoff as u64).checked_add(table_bytes) else {
            return Err(BinaryError::BoundsOverflow);
        };
        if end > buf.len() as u64 {
            return Err(BinaryError::Truncated);
        }
    }
    Ok(ParsedBinary {
        format: BinaryFormat::Elf32,
        arch,
        entry_count: phnum as u32,
    })
}

/// Parses and bounds-checks a little-endian ELF64 header (`x86_64`, `aarch64`, `riscv64`).
pub const fn parse_elf64_header(buf: &[u8]) -> Result<ParsedBinary, BinaryError> {
    if buf.len() < ELF_EHDR64_SIZE {
        return Err(BinaryError::Truncated);
    }
    if buf[0] != 0x7F || buf[1] != b'E' || buf[2] != b'L' || buf[3] != b'F' {
        return Err(BinaryError::BadMagic);
    }
    // ELFCLASS64 == 2, ELFDATA2LSB == 1, EI_VERSION == EV_CURRENT (1).
    if buf[4] != 2 || buf[5] != 1 || buf[6] != 1 {
        return Err(BinaryError::UnsupportedVariant);
    }
    let (Some(e_type), Some(machine), Some(version), Some(ehsize)) = (
        read_u16_le(buf, 16),
        read_u16_le(buf, 18),
        read_u32_le(buf, 20),
        read_u16_le(buf, 52),
    ) else {
        return Err(BinaryError::Truncated);
    };
    if (e_type != ELF_ET_EXEC && e_type != ELF_ET_DYN)
        || version != ELF_EV_CURRENT
        || ehsize as usize != ELF_EHDR64_SIZE
    {
        return Err(BinaryError::UnsupportedVariant);
    }
    let arch = match machine {
        ELF_EM_X86_64 => BinaryArch::X86_64,
        ELF_EM_AARCH64 => BinaryArch::Aarch64,
        ELF_EM_RISCV => BinaryArch::Riscv64,
        _ => return Err(BinaryError::UnsupportedArch),
    };
    let (Some(phoff), Some(phentsize), Some(phnum)) = (
        read_u64_le(buf, 32),
        read_u16_le(buf, 54),
        read_u16_le(buf, 56),
    ) else {
        return Err(BinaryError::Truncated);
    };
    if phnum > 0 {
        if phentsize != ELF_PHDR64_SIZE {
            return Err(BinaryError::UnsupportedVariant);
        }
        if phoff < ELF_EHDR64_SIZE as u64 {
            return Err(BinaryError::BoundsOverflow);
        }
        let Some(table_bytes) = (phentsize as u64).checked_mul(phnum as u64) else {
            return Err(BinaryError::BoundsOverflow);
        };
        let Some(end) = phoff.checked_add(table_bytes) else {
            return Err(BinaryError::BoundsOverflow);
        };
        if end > buf.len() as u64 {
            return Err(BinaryError::Truncated);
        }
    }
    Ok(ParsedBinary {
        format: BinaryFormat::Elf64,
        arch,
        entry_count: phnum as u32,
    })
}

/// Dispatches ELF32 (`ia32`) or ELF64 header parsing based on `EI_CLASS`.
pub const fn parse_elf_header(buf: &[u8]) -> Result<ParsedBinary, BinaryError> {
    if buf.len() < 5 {
        return Err(BinaryError::Truncated);
    }
    if buf[0] != 0x7F || buf[1] != b'E' || buf[2] != b'L' || buf[3] != b'F' {
        return Err(BinaryError::BadMagic);
    }
    match buf[4] {
        1 => parse_elf32_header(buf),
        2 => parse_elf64_header(buf),
        _ => Err(BinaryError::UnsupportedVariant),
    }
}

/// Parses and bounds-checks a PE32 or PE32+ header (`i386` WoW64, `AMD64`, `ARM64`, `ARM64EC`).
pub const fn parse_pe_header(buf: &[u8]) -> Result<ParsedBinary, BinaryError> {
    if buf.len() < 64 {
        return Err(BinaryError::Truncated);
    }
    if buf[0] != b'M' || buf[1] != b'Z' {
        return Err(BinaryError::BadMagic);
    }
    let Some(pe_off_u32) = read_u32_le(buf, 60) else {
        return Err(BinaryError::Truncated);
    };
    let pe_off = pe_off_u32 as usize;
    let Some(coff_end) = pe_off.checked_add(24) else {
        return Err(BinaryError::BoundsOverflow);
    };
    if coff_end > buf.len() {
        return Err(BinaryError::Truncated);
    }
    if buf[pe_off] != b'P'
        || buf[pe_off + 1] != b'E'
        || buf[pe_off + 2] != 0
        || buf[pe_off + 3] != 0
    {
        return Err(BinaryError::BadMagic);
    }
    let (Some(machine), Some(num_sections), Some(opt_hdr_size)) = (
        read_u16_le(buf, pe_off + 4),
        read_u16_le(buf, pe_off + 6),
        read_u16_le(buf, pe_off + 20),
    ) else {
        return Err(BinaryError::Truncated);
    };
    let arch = match machine {
        0x014C => BinaryArch::X86,
        0x8664 => BinaryArch::X86_64,
        0xAA64 => BinaryArch::Aarch64,
        0xA641 => BinaryArch::Arm64Ec,
        _ => return Err(BinaryError::UnsupportedArch),
    };
    if opt_hdr_size < 2 {
        return Err(BinaryError::Truncated);
    }
    let Some(opt_magic) = read_u16_le(buf, coff_end) else {
        return Err(BinaryError::Truncated);
    };
    let format = match opt_magic {
        0x010B => BinaryFormat::Pe32,
        0x020B => BinaryFormat::Pe32Plus,
        _ => return Err(BinaryError::UnsupportedVariant),
    };
    let Some(sec_start) = coff_end.checked_add(opt_hdr_size as usize) else {
        return Err(BinaryError::BoundsOverflow);
    };
    let Some(sec_bytes) = (num_sections as usize).checked_mul(40) else {
        return Err(BinaryError::BoundsOverflow);
    };
    let Some(sec_end) = sec_start.checked_add(sec_bytes) else {
        return Err(BinaryError::BoundsOverflow);
    };
    if sec_end > buf.len() {
        return Err(BinaryError::Truncated);
    }
    Ok(ParsedBinary {
        format,
        arch,
        entry_count: num_sections as u32,
    })
}

/// Parses and bounds-checks a 64-bit Mach-O or Fat universal header.
pub const fn parse_macho_header(buf: &[u8]) -> Result<ParsedBinary, BinaryError> {
    if buf.len() < 8 {
        return Err(BinaryError::Truncated);
    }
    let Some(magic_le) = read_u32_le(buf, 0) else {
        return Err(BinaryError::Truncated);
    };
    let Some(magic_be) = read_u32_be(buf, 0) else {
        return Err(BinaryError::Truncated);
    };
    if magic_le == 0xFEED_FACF {
        if buf.len() < 32 {
            return Err(BinaryError::Truncated);
        }
        let (Some(cputype), Some(ncmds), Some(sizeofcmds)) = (
            read_u32_le(buf, 4),
            read_u32_le(buf, 16),
            read_u32_le(buf, 20),
        ) else {
            return Err(BinaryError::Truncated);
        };
        let arch = match cputype {
            0x0100_0007 => BinaryArch::X86_64,
            0x0100_000C => BinaryArch::Aarch64,
            _ => return Err(BinaryError::UnsupportedArch),
        };
        let Some(cmd_end) = 32usize.checked_add(sizeofcmds as usize) else {
            return Err(BinaryError::BoundsOverflow);
        };
        if cmd_end > buf.len() {
            return Err(BinaryError::Truncated);
        }
        return Ok(ParsedBinary {
            format: BinaryFormat::MachO64,
            arch,
            entry_count: ncmds,
        });
    }
    if magic_be == 0xCAFE_BABE {
        let Some(nfat) = read_u32_be(buf, 4) else {
            return Err(BinaryError::Truncated);
        };
        let Some(table_bytes) = (nfat as usize).checked_mul(20) else {
            return Err(BinaryError::BoundsOverflow);
        };
        let Some(end) = 8usize.checked_add(table_bytes) else {
            return Err(BinaryError::BoundsOverflow);
        };
        if end > buf.len() || nfat == 0 {
            return Err(BinaryError::Truncated);
        }
        let Some(cputype) = read_u32_be(buf, 8) else {
            return Err(BinaryError::Truncated);
        };
        let arch = match cputype {
            0x0100_0007 => BinaryArch::X86_64,
            0x0100_000C => BinaryArch::Aarch64,
            _ => return Err(BinaryError::UnsupportedArch),
        };
        return Ok(ParsedBinary {
            format: BinaryFormat::MachOFat,
            arch,
            entry_count: nfat,
        });
    }
    Err(BinaryError::BadMagic)
}

/// Auto-detects container format and parses its header.
pub const fn parse_binary_header(buf: &[u8]) -> Result<ParsedBinary, BinaryError> {
    if buf.len() >= 4 && buf[0] == 0x7F && buf[1] == b'E' && buf[2] == b'L' && buf[3] == b'F' {
        parse_elf_header(buf)
    } else if buf.len() >= 2 && buf[0] == b'M' && buf[1] == b'Z' {
        parse_pe_header(buf)
    } else {
        parse_macho_header(buf)
    }
}

/// Classifies execution/translation path and VBS policy eligibility.
#[must_use]
pub const fn evaluate_compat(
    bin: ParsedBinary,
    host: HostArch,
    profile: VbsProfile,
    signed: bool,
) -> CompatDecision {
    let cfg = profile.config();
    let path = match (host, bin.format, bin.arch) {
        (HostArch::X86_64, _, BinaryArch::X86_64) => TranslationPath::Native,
        (HostArch::Aarch64, _, BinaryArch::Aarch64) => TranslationPath::Native,
        (HostArch::Riscv64, _, BinaryArch::Riscv64) => TranslationPath::Native,
        (HostArch::X86_64, BinaryFormat::Elf32, BinaryArch::X86) => TranslationPath::Ia32Compat,
        (HostArch::X86_64, BinaryFormat::Pe32, BinaryArch::X86) => TranslationPath::Wow64,
        (HostArch::Aarch64, BinaryFormat::Pe32Plus, BinaryArch::Arm64Ec) => {
            TranslationPath::Arm64EcHybrid
        }
        (HostArch::Aarch64, _, BinaryArch::X86_64)
        | (HostArch::Aarch64, BinaryFormat::Elf32, BinaryArch::X86)
        | (HostArch::Aarch64, BinaryFormat::Pe32, BinaryArch::X86)
        | (HostArch::X86_64, _, BinaryArch::Aarch64)
        | (HostArch::Riscv64, _, BinaryArch::X86_64) => TranslationPath::DynamicBinaryTranslate,
        _ => TranslationPath::Unsupported,
    };
    let vbs_allowed = match path {
        TranslationPath::Unsupported => false,
        TranslationPath::DynamicBinaryTranslate => {
            cfg.allow_user_jit_transitions && (!cfg.require_signed_kernel_modules || signed)
        }
        TranslationPath::Native
        | TranslationPath::Ia32Compat
        | TranslationPath::Wow64
        | TranslationPath::Arm64EcHybrid => !cfg.require_signed_kernel_modules || signed,
    };
    CompatDecision { path, vbs_allowed }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn parses_elf64_pe_and_macho_headers_and_evaluates_compat() {
        // ELF64 x86_64 with 0 program headers.
        let mut elf = [0u8; 64];
        elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        elf[4] = 2;
        elf[5] = 1;
        elf[6] = 1;
        elf[16..18].copy_from_slice(&ELF_ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&ELF_EM_X86_64.to_le_bytes());
        elf[20..24].copy_from_slice(&ELF_EV_CURRENT.to_le_bytes());
        elf[52..54].copy_from_slice(&(ELF_EHDR64_SIZE as u16).to_le_bytes());
        let parsed_elf = parse_binary_header(&elf).unwrap();
        assert_eq!(parsed_elf.format, BinaryFormat::Elf64);
        assert_eq!(parsed_elf.arch, BinaryArch::X86_64);
        assert_eq!(
            evaluate_compat(parsed_elf, HostArch::X86_64, VbsProfile::Strict, true),
            CompatDecision {
                path: TranslationPath::Native,
                vbs_allowed: true,
            }
        );
        // Cross-ISA DBT is blocked under Strict (no user JIT transitions).
        assert!(
            !evaluate_compat(parsed_elf, HostArch::Aarch64, VbsProfile::Strict, true).vbs_allowed
        );
        // Allowed under Balanced when signed.
        assert!(
            evaluate_compat(parsed_elf, HostArch::Aarch64, VbsProfile::Balanced, true).vbs_allowed
        );

        // PE32+ ARM64EC header.
        let mut pe = [0u8; 128];
        pe[0..2].copy_from_slice(b"MZ");
        pe[60..64].copy_from_slice(&64u32.to_le_bytes());
        pe[64..68].copy_from_slice(b"PE\0\0");
        pe[68..70].copy_from_slice(&0xA641u16.to_le_bytes());
        pe[84..86].copy_from_slice(&2u16.to_le_bytes());
        pe[88..90].copy_from_slice(&0x020Bu16.to_le_bytes());
        let parsed_pe = parse_binary_header(&pe).unwrap();
        assert_eq!(parsed_pe.format, BinaryFormat::Pe32Plus);
        assert_eq!(parsed_pe.arch, BinaryArch::Arm64Ec);
        assert_eq!(
            evaluate_compat(parsed_pe, HostArch::Aarch64, VbsProfile::Strict, true).path,
            TranslationPath::Arm64EcHybrid
        );

        // Mach-O Fat header (1 arm64 slice).
        let mut fat = [0u8; 28];
        fat[0..4].copy_from_slice(&0xCAFE_BABEu32.to_be_bytes());
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x0100_000Cu32.to_be_bytes());
        let parsed_fat = parse_binary_header(&fat).unwrap();
        assert_eq!(parsed_fat.format, BinaryFormat::MachOFat);
        assert_eq!(parsed_fat.arch, BinaryArch::Aarch64);
        assert_eq!(parsed_fat.entry_count, 1);
    }

    #[test]
    fn parses_elf32_ia32_and_rejects_malformed_elf_headers() {
        let mut elf32 = [0u8; 52 + 32];
        elf32[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        elf32[4] = 1; // ELFCLASS32
        elf32[5] = 1; // ELFDATA2LSB
        elf32[6] = 1; // EV_CURRENT
        elf32[16..18].copy_from_slice(&ELF_ET_DYN.to_le_bytes());
        elf32[18..20].copy_from_slice(&ELF_EM_386.to_le_bytes());
        elf32[20..24].copy_from_slice(&ELF_EV_CURRENT.to_le_bytes());
        elf32[28..32].copy_from_slice(&(ELF_EHDR32_SIZE as u32).to_le_bytes());
        elf32[40..42].copy_from_slice(&(ELF_EHDR32_SIZE as u16).to_le_bytes());
        elf32[42..44].copy_from_slice(&ELF_PHDR32_SIZE.to_le_bytes());
        elf32[44..46].copy_from_slice(&1u16.to_le_bytes());

        let parsed = parse_binary_header(&elf32).unwrap();
        assert_eq!(parsed.format, BinaryFormat::Elf32);
        assert_eq!(parsed.arch, BinaryArch::X86);
        assert_eq!(parsed.entry_count, 1);
        assert_eq!(
            evaluate_compat(parsed, HostArch::X86_64, VbsProfile::Strict, true),
            CompatDecision {
                path: TranslationPath::Ia32Compat,
                vbs_allowed: true,
            }
        );
        assert!(!evaluate_compat(parsed, HostArch::X86_64, VbsProfile::Strict, false).vbs_allowed);
        assert_eq!(
            evaluate_compat(parsed, HostArch::Aarch64, VbsProfile::Strict, true),
            CompatDecision {
                path: TranslationPath::DynamicBinaryTranslate,
                vbs_allowed: false,
            }
        );

        // Overlapping phoff (< ELF_EHDR32_SIZE) must fail closed.
        let mut overlap = elf32;
        overlap[28..32].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(
            parse_elf32_header(&overlap),
            Err(BinaryError::BoundsOverflow)
        );

        // Zero phentsize with phnum > 0 must fail closed.
        let mut zero_ent = elf32;
        zero_ent[42..44].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            parse_elf32_header(&zero_ent),
            Err(BinaryError::UnsupportedVariant)
        );

        // Invalid e_type and wrong EI_CLASS must fail closed.
        let mut bad_type = elf32;
        bad_type[16..18].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            parse_elf32_header(&bad_type),
            Err(BinaryError::UnsupportedVariant)
        );
        let mut bad_class = elf32;
        bad_class[4] = 3;
        assert_eq!(
            parse_elf_header(&bad_class),
            Err(BinaryError::UnsupportedVariant)
        );

        // Multi-arch ELF64: aarch64 and riscv64 native checks + bad phoff/phentsize.
        for (machine, arch, host) in [
            (ELF_EM_AARCH64, BinaryArch::Aarch64, HostArch::Aarch64),
            (ELF_EM_RISCV, BinaryArch::Riscv64, HostArch::Riscv64),
        ] {
            let mut elf64 = [0u8; 64 + 56];
            elf64[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
            elf64[4] = 2;
            elf64[5] = 1;
            elf64[6] = 1;
            elf64[16..18].copy_from_slice(&ELF_ET_EXEC.to_le_bytes());
            elf64[18..20].copy_from_slice(&machine.to_le_bytes());
            elf64[20..24].copy_from_slice(&ELF_EV_CURRENT.to_le_bytes());
            elf64[32..40].copy_from_slice(&(ELF_EHDR64_SIZE as u64).to_le_bytes());
            elf64[52..54].copy_from_slice(&(ELF_EHDR64_SIZE as u16).to_le_bytes());
            elf64[54..56].copy_from_slice(&ELF_PHDR64_SIZE.to_le_bytes());
            elf64[56..58].copy_from_slice(&1u16.to_le_bytes());
            let p = parse_binary_header(&elf64).unwrap();
            assert_eq!(p.format, BinaryFormat::Elf64);
            assert_eq!(p.arch, arch);
            assert_eq!(
                evaluate_compat(p, host, VbsProfile::Strict, true).path,
                TranslationPath::Native
            );

            let mut bad_phoff = elf64;
            bad_phoff[32..40].copy_from_slice(&32u64.to_le_bytes());
            assert_eq!(
                parse_elf64_header(&bad_phoff),
                Err(BinaryError::BoundsOverflow)
            );
            let mut bad_phent = elf64;
            bad_phent[54..56].copy_from_slice(&8u16.to_le_bytes());
            assert_eq!(
                parse_elf64_header(&bad_phent),
                Err(BinaryError::UnsupportedVariant)
            );
        }
    }
}
