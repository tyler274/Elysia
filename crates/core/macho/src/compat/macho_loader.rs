//! Bounds- and overflow-checked Universal/Fat Mach-O (`x86_64`, `arm64`)
//! parser, W^X segment validator, and `dyld4` chained-fixups loader contracts.

use alloc::vec::Vec;

use super::MachoError;

/// Fat32 universal binary magic (big-endian on disk).
pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
/// Fat32 universal binary byte-swapped magic.
pub const FAT_CIGAM: u32 = 0xBEBA_FECA;
/// Fat64 universal binary magic (big-endian on disk).
pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
/// Fat64 universal binary byte-swapped magic.
pub const FAT_CIGAM_64: u32 = 0xBFBA_FECA;
/// 64-bit little-endian Mach-O header magic.
pub const MH_MAGIC_64: u32 = 0xFEED_FACF;

/// CPU type identifier for `x86_64`.
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
/// CPU type identifier for `arm64`.
pub const CPU_TYPE_ARM64: u32 = 0x0100_000C;

/// Load command: 64-bit segment mapping.
pub const LC_SEGMENT_64: u32 = 0x19;
/// Load command: main entry point offset.
pub const LC_MAIN: u32 = 0x8000_0028;
/// Load command: `dyld4` chained fixups linkedit blob.
pub const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;

/// VM protection bit: read.
pub const VM_PROT_READ: u32 = 1;
/// VM protection bit: write.
pub const VM_PROT_WRITE: u32 = 2;
/// VM protection bit: execute.
pub const VM_PROT_EXECUTE: u32 = 4;

/// Maximum slices allowed in a Universal/Fat archive.
pub const MAX_FAT_SLICES: usize = 8;
/// Maximum load commands parsed from a single Mach-O slice.
pub const MAX_LOAD_COMMANDS: u32 = 128;
/// Maximum `sizeofcmds` bytes permitted in a single Mach-O header.
pub const MAX_SIZEOFCMDS: u32 = 65_536;
/// Maximum chained fixup records processed in a single load.
pub const MAX_CHAINED_FIXUPS: u32 = 4_096;
/// Maximum permitted slice size in bytes (256 MiB).
pub const MAX_SLICE_BYTES: u64 = 268_435_456;

/// Canonical 4 KiB page alignment (`x86_64`).
pub const PAGE_ALIGN_4K: u64 = 4_096;
/// Canonical 16 KiB page alignment (`arm64`).
pub const PAGE_ALIGN_16K: u64 = 16_384;

/// Supported target architectures in Universal Mach-O images.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchKind {
    /// 64-bit x86 (`x86_64`).
    X86_64,
    /// 64-bit ARM (`arm64`).
    Arm64,
}

/// Validated slice descriptor extracted from a Fat32/Fat64 universal header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FatSlice {
    /// Decoded slice architecture.
    pub arch: ArchKind,
    /// Byte offset from the start of the universal binary.
    pub offset: u64,
    /// Slice length in bytes.
    pub size: u64,
    /// Required power-of-two alignment exponent (`align`).
    pub align: u32,
}

/// Parsed 32-byte `mach_header_64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachoHeader64 {
    /// Decoded architecture.
    pub arch: ArchKind,
    /// File type (`MH_EXECUTE`, `MH_DYLIB`, etc.).
    pub filetype: u32,
    /// Number of load commands following the header.
    pub ncmds: u32,
    /// Total byte length of all load commands.
    pub sizeofcmds: u32,
    /// Header flags.
    pub flags: u32,
}

/// Validated `LC_SEGMENT_64` mapping descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment64 {
    /// Segment name (raw 16-byte ASCII label).
    pub segname: [u8; 16],
    /// Virtual memory base address.
    pub vmaddr: u64,
    /// Virtual memory span in bytes.
    pub vmsize: u64,
    /// File offset within the slice.
    pub fileoff: u64,
    /// File-backed byte length within the slice.
    pub filesize: u64,
    /// Maximum VM protection (W^X validated).
    pub maxprot: u32,
    /// Initial VM protection (W^X validated).
    pub initprot: u32,
}

/// Validated `LC_MAIN` entry point descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryPoint {
    /// Offset relative to the start of the `__TEXT` segment / image base.
    pub entryoff: u64,
    /// Requested initial stack size (0 for runtime default).
    pub stacksize: u64,
}

/// Validated `dyld_chained_fixups_header` descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainedFixupsHeader {
    /// Fixups format version (must be `0`).
    pub fixups_version: u32,
    /// Byte offset to starts-in-image table.
    pub starts_offset: u32,
    /// Byte offset to imported symbols table.
    pub imports_offset: u32,
    /// Byte offset to symbol strings table.
    pub symbols_offset: u32,
    /// Number of import entries (`<= MAX_CHAINED_FIXUPS`).
    pub imports_count: u32,
}

/// Complete validated summary of a thin 64-bit Mach-O slice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedMacho64 {
    /// Header metadata.
    pub header: MachoHeader64,
    /// Parsed `LC_SEGMENT_64` records (all W^X verified).
    pub segments: Vec<Segment64>,
    /// Optional `LC_MAIN` entry point.
    pub entry: Option<EntryPoint>,
    /// Optional `(dataoff, datasize)` range for `LC_DYLD_CHAINED_FIXUPS`.
    pub chained_fixups_blob: Option<(u32, u32)>,
}

const fn decode_arch(cputype: u32) -> Result<ArchKind, MachoError> {
    match cputype {
        CPU_TYPE_X86_64 => Ok(ArchKind::X86_64),
        CPU_TYPE_ARM64 => Ok(ArchKind::Arm64),
        _ => Err(MachoError::UnsupportedArch),
    }
}

/// Enforces strict W^X protection rules (no simultaneous write and execute).
pub const fn validate_wx_prot(initprot: u32, maxprot: u32) -> Result<(), MachoError> {
    let valid_mask = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
    if (initprot & !valid_mask) != 0 || (maxprot & !valid_mask) != 0 {
        return Err(MachoError::WxViolation);
    }
    if (initprot & VM_PROT_WRITE) != 0 && (initprot & VM_PROT_EXECUTE) != 0 {
        return Err(MachoError::WxViolation);
    }
    if (maxprot & VM_PROT_WRITE) != 0 && (maxprot & VM_PROT_EXECUTE) != 0 {
        return Err(MachoError::WxViolation);
    }
    if (initprot & !maxprot) != 0 {
        return Err(MachoError::WxViolation);
    }
    Ok(())
}

/// Parses Fat32 or Fat64 universal binary slice headers with overlap checks.
pub fn parse_fat_slices(bytes: &[u8]) -> Result<Vec<FatSlice>, MachoError> {
    if bytes.len() < 8 {
        return Err(MachoError::TruncatedBuffer);
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let is_fat64 = match magic {
        FAT_MAGIC => false,
        FAT_MAGIC_64 => true,
        _ => return Err(MachoError::BadMagic),
    };
    let nfat = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if nfat == 0 || nfat > MAX_FAT_SLICES {
        return Err(MachoError::InvalidSliceCount);
    }
    let entry_size = if is_fat64 { 32usize } else { 20usize };
    let table_bytes = nfat
        .checked_mul(entry_size)
        .and_then(|n| n.checked_add(8))
        .ok_or(MachoError::ArithmeticOverflow)?;
    if bytes.len() < table_bytes {
        return Err(MachoError::TruncatedBuffer);
    }

    let mut slices: Vec<FatSlice> = Vec::with_capacity(nfat);
    let img_len = bytes.len() as u64;
    for i in 0..nfat {
        let base = 8 + i * entry_size;
        let cputype = u32::from_be_bytes([
            bytes[base],
            bytes[base + 1],
            bytes[base + 2],
            bytes[base + 3],
        ]);
        let arch = decode_arch(cputype)?;
        let (offset, size, align) = if is_fat64 {
            let off = u64::from_be_bytes([
                bytes[base + 8],
                bytes[base + 9],
                bytes[base + 10],
                bytes[base + 11],
                bytes[base + 12],
                bytes[base + 13],
                bytes[base + 14],
                bytes[base + 15],
            ]);
            let sz = u64::from_be_bytes([
                bytes[base + 16],
                bytes[base + 17],
                bytes[base + 18],
                bytes[base + 19],
                bytes[base + 20],
                bytes[base + 21],
                bytes[base + 22],
                bytes[base + 23],
            ]);
            let al = u32::from_be_bytes([
                bytes[base + 24],
                bytes[base + 25],
                bytes[base + 26],
                bytes[base + 27],
            ]);
            (off, sz, al)
        } else {
            let off = u32::from_be_bytes([
                bytes[base + 8],
                bytes[base + 9],
                bytes[base + 10],
                bytes[base + 11],
            ]) as u64;
            let sz = u32::from_be_bytes([
                bytes[base + 12],
                bytes[base + 13],
                bytes[base + 14],
                bytes[base + 15],
            ]) as u64;
            let al = u32::from_be_bytes([
                bytes[base + 16],
                bytes[base + 17],
                bytes[base + 18],
                bytes[base + 19],
            ]);
            (off, sz, al)
        };
        if size == 0 || size > MAX_SLICE_BYTES || offset < (table_bytes as u64) || align > 30 {
            return Err(MachoError::InvalidSliceBounds);
        }
        let end = offset
            .checked_add(size)
            .ok_or(MachoError::ArithmeticOverflow)?;
        if end > img_len {
            return Err(MachoError::InvalidSliceBounds);
        }
        for prev in &slices {
            let prev_end = prev.offset + prev.size;
            if offset < prev_end && prev.offset < end {
                return Err(MachoError::InvalidSliceBounds);
            }
        }
        slices.push(FatSlice {
            arch,
            offset,
            size,
            align,
        });
    }
    Ok(slices)
}

/// Selects the slice matching `preferred` architecture from parsed Fat slices.
pub fn select_fat_slice(slices: &[FatSlice], preferred: ArchKind) -> Option<FatSlice> {
    slices.iter().copied().find(|s| s.arch == preferred)
}

/// Parses a thin 64-bit little-endian Mach-O image slice.
pub fn parse_macho64(bytes: &[u8]) -> Result<ParsedMacho64, MachoError> {
    if bytes.len() < 32 {
        return Err(MachoError::TruncatedBuffer);
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != MH_MAGIC_64 {
        return Err(MachoError::BadMagic);
    }
    let cputype = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    let arch = decode_arch(cputype)?;
    let filetype = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let ncmds = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let sizeofcmds = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    let flags = u32::from_le_bytes([bytes[24], bytes[25], bytes[26], bytes[27]]);

    if ncmds > MAX_LOAD_COMMANDS || sizeofcmds > MAX_SIZEOFCMDS {
        return Err(MachoError::InvalidLoadCommand);
    }
    let cmds_end = 32usize
        .checked_add(sizeofcmds as usize)
        .ok_or(MachoError::ArithmeticOverflow)?;
    if bytes.len() < cmds_end {
        return Err(MachoError::TruncatedBuffer);
    }

    let mut cursor = 32usize;
    let mut segments: Vec<Segment64> = Vec::new();
    let mut entry = None;
    let mut chained_fixups_blob = None;
    let file_len = bytes.len() as u64;

    for _ in 0..ncmds {
        if cursor + 8 > cmds_end {
            return Err(MachoError::InvalidLoadCommand);
        }
        let cmd = u32::from_le_bytes([
            bytes[cursor],
            bytes[cursor + 1],
            bytes[cursor + 2],
            bytes[cursor + 3],
        ]);
        let cmdsize = u32::from_le_bytes([
            bytes[cursor + 4],
            bytes[cursor + 5],
            bytes[cursor + 6],
            bytes[cursor + 7],
        ]) as usize;
        if cmdsize < 8 {
            return Err(MachoError::InvalidLoadCommand);
        }
        let next = cursor
            .checked_add(cmdsize)
            .ok_or(MachoError::ArithmeticOverflow)?;
        if next > cmds_end {
            return Err(MachoError::InvalidLoadCommand);
        }
        let body = &bytes[cursor..next];
        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    return Err(MachoError::InvalidLoadCommand);
                }
                let mut segname = [0u8; 16];
                segname.copy_from_slice(&body[8..24]);
                let vmaddr = u64::from_le_bytes([
                    body[24], body[25], body[26], body[27], body[28], body[29], body[30], body[31],
                ]);
                let vmsize = u64::from_le_bytes([
                    body[32], body[33], body[34], body[35], body[36], body[37], body[38], body[39],
                ]);
                let fileoff = u64::from_le_bytes([
                    body[40], body[41], body[42], body[43], body[44], body[45], body[46], body[47],
                ]);
                let filesize = u64::from_le_bytes([
                    body[48], body[49], body[50], body[51], body[52], body[53], body[54], body[55],
                ]);
                let maxprot = u32::from_le_bytes([body[56], body[57], body[58], body[59]]);
                let initprot = u32::from_le_bytes([body[60], body[61], body[62], body[63]]);
                let nsects = u32::from_le_bytes([body[64], body[65], body[66], body[67]]);
                let sects_end = (nsects as usize)
                    .checked_mul(crate::load_cmd::SECTION_64_SIZE)
                    .and_then(|s| s.checked_add(crate::load_cmd::SEGMENT_COMMAND_64_SIZE))
                    .ok_or(MachoError::InvalidLoadCommand)?;
                if sects_end > cmdsize {
                    return Err(MachoError::InvalidLoadCommand);
                }
                validate_wx_prot(initprot, maxprot)?;
                let vm_end = vmaddr
                    .checked_add(vmsize)
                    .ok_or(MachoError::InvalidSegmentBounds)?;
                if vmsize > 0 {
                    for prev in &segments {
                        if prev.vmsize > 0 {
                            let prev_end = prev.vmaddr + prev.vmsize;
                            if vmaddr < prev_end && prev.vmaddr < vm_end {
                                return Err(MachoError::InvalidSegmentBounds);
                            }
                        }
                    }
                }
                let file_end = fileoff
                    .checked_add(filesize)
                    .ok_or(MachoError::InvalidSegmentBounds)?;
                if file_end > file_len || filesize > vmsize {
                    return Err(MachoError::InvalidSegmentBounds);
                }
                segments.push(Segment64 {
                    segname,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    maxprot,
                    initprot,
                });
            }
            LC_MAIN => {
                if entry.is_some() || cmdsize < 24 {
                    return Err(MachoError::InvalidLoadCommand);
                }
                let entryoff = u64::from_le_bytes([
                    body[8], body[9], body[10], body[11], body[12], body[13], body[14], body[15],
                ]);
                let stacksize = u64::from_le_bytes([
                    body[16], body[17], body[18], body[19], body[20], body[21], body[22], body[23],
                ]);
                if entryoff >= file_len {
                    return Err(MachoError::InvalidEntryPoint);
                }
                entry = Some(EntryPoint {
                    entryoff,
                    stacksize,
                });
            }
            LC_DYLD_CHAINED_FIXUPS => {
                if chained_fixups_blob.is_some() || cmdsize < 16 {
                    return Err(MachoError::InvalidLoadCommand);
                }
                let dataoff = u32::from_le_bytes([body[8], body[9], body[10], body[11]]);
                let datasize = u32::from_le_bytes([body[12], body[13], body[14], body[15]]);
                let end = (dataoff as u64)
                    .checked_add(datasize as u64)
                    .ok_or(MachoError::InvalidFixup)?;
                if end > file_len || datasize < 28 {
                    return Err(MachoError::InvalidFixup);
                }
                chained_fixups_blob = Some((dataoff, datasize));
            }
            _ => {}
        }
        cursor = next;
    }

    Ok(ParsedMacho64 {
        header: MachoHeader64 {
            arch,
            filetype,
            ncmds,
            sizeofcmds,
            flags,
        },
        segments,
        entry,
        chained_fixups_blob,
    })
}

/// Validates a `dyld_chained_fixups_header` blob extracted from `LC_DYLD_CHAINED_FIXUPS`.
pub const fn validate_chained_fixups_header(
    blob: &[u8],
) -> Result<ChainedFixupsHeader, MachoError> {
    if blob.len() < 28 {
        return Err(MachoError::InvalidFixup);
    }
    let fixups_version = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let starts_offset = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    let imports_offset = u32::from_le_bytes([blob[8], blob[9], blob[10], blob[11]]);
    let symbols_offset = u32::from_le_bytes([blob[12], blob[13], blob[14], blob[15]]);
    let imports_count = u32::from_le_bytes([blob[16], blob[17], blob[18], blob[19]]);
    if fixups_version != 0 || imports_count > MAX_CHAINED_FIXUPS {
        return Err(MachoError::InvalidFixup);
    }
    let len = blob.len();
    if (starts_offset as usize) > len
        || (imports_offset as usize) > len
        || (symbols_offset as usize) > len
        || (starts_offset != 0 && (starts_offset as usize) < 28)
        || (imports_offset != 0 && (imports_offset as usize) < 28)
        || (symbols_offset != 0 && (symbols_offset as usize) < 28)
    {
        return Err(MachoError::InvalidFixup);
    }
    if imports_offset != 0 && imports_count > 0 {
        let Some(imports_bytes) = (imports_count as usize).checked_mul(4) else {
            return Err(MachoError::InvalidFixup);
        };
        let Some(imports_end) = (imports_offset as usize).checked_add(imports_bytes) else {
            return Err(MachoError::InvalidFixup);
        };
        if imports_end > len {
            return Err(MachoError::InvalidFixup);
        }
    }
    Ok(ChainedFixupsHeader {
        fixups_version,
        starts_offset,
        imports_offset,
        symbols_offset,
        imports_count,
    })
}

/// Resolves a `dyld4` rebase offset relative to `image_base` without overflow.
pub const fn resolve_chained_rebase(
    image_base: u64,
    target_offset: u64,
    max_image_size: u64,
) -> Result<u64, MachoError> {
    if max_image_size == 0 || target_offset >= max_image_size {
        return Err(MachoError::InvalidFixup);
    }
    match image_base.checked_add(target_offset) {
        Some(addr) => Ok(addr),
        None => Err(MachoError::ArithmeticOverflow),
    }
}
