//! Bounds-checked `LC_DYLD_CHAINED_FIXUPS` header, segment starts, import
//! table, pointer decoder, and bounded page-chain validator.
//!
//! All parsing is overflow-checked, strictly bounded, and panic-free on
//! untrusted byte slices with zero `unsafe` code (`DAB-288`, `M7.10c`).

use alloc::vec::Vec;

use crate::header::Endian;
use crate::load_cmd::LinkeditData;

/// Exact size of `struct dyld_chained_fixups_header` (28 bytes).
pub const DYLD_CHAINED_FIXUPS_HEADER_SIZE: usize = 28;
/// Minimum size of `struct dyld_chained_starts_in_segment` (24 bytes).
pub const DYLD_CHAINED_STARTS_IN_SEGMENT_MIN_SIZE: usize = 24;

/// `DYLD_CHAINED_IMPORT` (4 bytes per entry).
pub const DYLD_CHAINED_IMPORT: u32 = 1;
/// `DYLD_CHAINED_IMPORT_ADDEND` (8 bytes per entry).
pub const DYLD_CHAINED_IMPORT_ADDEND: u32 = 2;
/// `DYLD_CHAINED_IMPORT_ADDEND64` (16 bytes per entry).
pub const DYLD_CHAINED_IMPORT_ADDEND64: u32 = 3;

/// `DYLD_CHAINED_PTR_ARM64E`.
pub const DYLD_CHAINED_PTR_ARM64E: u16 = 1;
/// `DYLD_CHAINED_PTR_64`.
pub const DYLD_CHAINED_PTR_64: u16 = 2;
/// `DYLD_CHAINED_PTR_64_OFFSET`.
pub const DYLD_CHAINED_PTR_64_OFFSET: u16 = 6;
/// `DYLD_CHAINED_PTR_ARM64E_USERLAND`.
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND: u16 = 7;
/// `DYLD_CHAINED_PTR_ARM64E_USERLAND24`.
pub const DYLD_CHAINED_PTR_ARM64E_USERLAND24: u16 = 12;

/// Sentinel in `page_start` indicating a page contains no fixup chain.
pub const DYLD_CHAINED_PTR_START_NONE: u16 = 0xFFFF;
/// Flag in `page_start` indicating multiple chains via `dyld_chained_starts_offsets`.
pub const DYLD_CHAINED_PTR_START_MULTI: u16 = 0x8000;

/// Maximum number of imports accepted in a single chained-fixups payload.
pub const MAX_CHAINED_IMPORTS: u32 = 65_536;
/// Maximum number of segments accepted in `dyld_chained_starts_in_image`.
pub const MAX_CHAINED_SEGMENTS: u32 = 128;
/// Maximum number of pages accepted per segment starts table.
pub const MAX_CHAINED_PAGES: u16 = 16_384;
/// Hard ceiling on chain steps walked per page to prevent loop DoS.
pub const MAX_CHAIN_STEPS: usize = 65_536;

/// Errors returned while parsing or validating `LC_DYLD_CHAINED_FIXUPS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainedFixupsError {
    /// Input slice is shorter than the required structure.
    Truncated,
    /// Arithmetic overflow while computing offsets, sizes, or strides.
    Overflow,
    /// Unsupported `fixups_version`, `imports_format`, `symbols_format`, or `pointer_format`.
    UnsupportedFormat,
    /// Header sub-table offset/size is out of bounds or overlaps another table.
    InvalidLayout,
    /// Import count, segment count, or page count exceeded hardened caps.
    LimitExceeded,
    /// Import symbol name offset is out of bounds, unterminated, or invalid UTF-8.
    InvalidSymbolName,
    /// Segment `page_size` is not a supported power of two (`4096` or `16384`).
    InvalidPageSize,
    /// Bind pointer ordinal is `>= imports_count`.
    InvalidImportOrdinal,
    /// Fixup chain step exceeds segment bounds, wraps, cycles, or hits `MAX_CHAIN_STEPS`.
    InvalidChain,
}

/// Parsed 28-byte `struct dyld_chained_fixups_header`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainedFixupsHeader {
    /// Format version (must be `0`).
    pub fixups_version: u32,
    /// Offset to `dyld_chained_starts_in_image`.
    pub starts_offset: u32,
    /// Offset to `dyld_chained_import*` array.
    pub imports_offset: u32,
    /// Offset to NUL-terminated symbol string pool.
    pub symbols_offset: u32,
    /// Number of entries in the imports array.
    pub imports_count: u32,
    /// Entry format (`DYLD_CHAINED_IMPORT*`).
    pub imports_format: u32,
    /// Symbol pool encoding (`0` = uncompressed).
    pub symbols_format: u32,
}

impl ChainedFixupsHeader {
    /// Byte size of one import table entry for `imports_format`.
    #[must_use]
    pub const fn import_entry_size(imports_format: u32) -> Option<usize> {
        match imports_format {
            DYLD_CHAINED_IMPORT => Some(4),
            DYLD_CHAINED_IMPORT_ADDEND => Some(8),
            DYLD_CHAINED_IMPORT_ADDEND64 => Some(16),
            _ => None,
        }
    }

    /// Parse and strictly bounds-check a `dyld_chained_fixups_header` inside `blob`.
    pub fn parse(blob: &[u8]) -> Result<Self, ChainedFixupsError> {
        if blob.len() < DYLD_CHAINED_FIXUPS_HEADER_SIZE {
            return Err(ChainedFixupsError::Truncated);
        }
        let read = |off: usize| {
            Endian::Little
                .read_u32(blob, off)
                .ok_or(ChainedFixupsError::Truncated)
        };
        let hdr = Self {
            fixups_version: read(0)?,
            starts_offset: read(4)?,
            imports_offset: read(8)?,
            symbols_offset: read(12)?,
            imports_count: read(16)?,
            imports_format: read(20)?,
            symbols_format: read(24)?,
        };
        hdr.validate(blob.len())?;
        Ok(hdr)
    }

    /// Validate version, format, caps, bounds, and sub-table non-overlap.
    pub fn validate(&self, blob_len: usize) -> Result<(), ChainedFixupsError> {
        if self.fixups_version != 0 || self.symbols_format != 0 {
            return Err(ChainedFixupsError::UnsupportedFormat);
        }
        let entry_size = Self::import_entry_size(self.imports_format)
            .ok_or(ChainedFixupsError::UnsupportedFormat)?;
        if self.imports_count > MAX_CHAINED_IMPORTS {
            return Err(ChainedFixupsError::LimitExceeded);
        }
        let starts =
            usize::try_from(self.starts_offset).map_err(|_| ChainedFixupsError::Overflow)?;
        let imports =
            usize::try_from(self.imports_offset).map_err(|_| ChainedFixupsError::Overflow)?;
        let symbols =
            usize::try_from(self.symbols_offset).map_err(|_| ChainedFixupsError::Overflow)?;

        if starts < DYLD_CHAINED_FIXUPS_HEADER_SIZE
            || imports < DYLD_CHAINED_FIXUPS_HEADER_SIZE
            || symbols < DYLD_CHAINED_FIXUPS_HEADER_SIZE
        {
            return Err(ChainedFixupsError::InvalidLayout);
        }
        let imports_bytes = usize::try_from(self.imports_count)
            .map_err(|_| ChainedFixupsError::Overflow)?
            .checked_mul(entry_size)
            .ok_or(ChainedFixupsError::Overflow)?;
        let imports_end = imports
            .checked_add(imports_bytes)
            .ok_or(ChainedFixupsError::Overflow)?;

        if starts > blob_len || imports_end > blob_len || symbols > blob_len {
            return Err(ChainedFixupsError::InvalidLayout);
        }
        // Require non-overlapping ordering: starts (+4 for seg_count) <= imports <= imports_end <= symbols.
        if starts.checked_add(4).is_none_or(|s_min| s_min > imports) || imports_end > symbols {
            return Err(ChainedFixupsError::InvalidLayout);
        }
        Ok(())
    }
}

/// Decoded `struct dyld_chained_starts_in_segment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainedStartsInSegment {
    /// Segment index inside `dyld_chained_starts_in_image`.
    pub seg_index: u32,
    /// Declared byte size of this record.
    pub size: u32,
    /// Page size (`4096` or `16384`).
    pub page_size: u16,
    /// Pointer format (`DYLD_CHAINED_PTR_*`).
    pub pointer_format: u16,
    /// Offset of this segment from `__TEXT` base.
    pub segment_offset: u64,
    /// Maximum valid pointer offset for rebases.
    pub max_valid_pointer: u32,
    /// Number of pages covered by `page_starts`.
    pub page_count: u16,
    /// Per-page starting offsets (or `DYLD_CHAINED_PTR_START_NONE`).
    pub page_starts: Vec<u16>,
}

/// Return the stride in bytes between consecutive chained pointers for a format.
#[must_use]
pub const fn chained_ptr_stride(pointer_format: u16) -> Option<usize> {
    match pointer_format {
        DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET => Some(4),
        DYLD_CHAINED_PTR_ARM64E
        | DYLD_CHAINED_PTR_ARM64E_USERLAND
        | DYLD_CHAINED_PTR_ARM64E_USERLAND24 => Some(8),
        _ => None,
    }
}

/// Parse and validate `dyld_chained_starts_in_image` and all non-zero segments.
pub fn parse_chained_starts_in_image(
    blob: &[u8],
    hdr: &ChainedFixupsHeader,
) -> Result<Vec<ChainedStartsInSegment>, ChainedFixupsError> {
    let starts_off =
        usize::try_from(hdr.starts_offset).map_err(|_| ChainedFixupsError::Overflow)?;
    let imports_off =
        usize::try_from(hdr.imports_offset).map_err(|_| ChainedFixupsError::Overflow)?;
    let starts_region = blob
        .get(starts_off..imports_off)
        .ok_or(ChainedFixupsError::InvalidLayout)?;

    let seg_count = Endian::Little
        .read_u32(starts_region, 0)
        .ok_or(ChainedFixupsError::Truncated)?;
    if seg_count > MAX_CHAINED_SEGMENTS {
        return Err(ChainedFixupsError::LimitExceeded);
    }
    let table_bytes = usize::try_from(seg_count)
        .map_err(|_| ChainedFixupsError::Overflow)?
        .checked_mul(4)
        .ok_or(ChainedFixupsError::Overflow)?;
    let table_end = 4usize
        .checked_add(table_bytes)
        .ok_or(ChainedFixupsError::Overflow)?;
    if table_end > starts_region.len() {
        return Err(ChainedFixupsError::Truncated);
    }

    let mut segments = Vec::new();
    for seg_index in 0..seg_count {
        let entry_pos = 4 + (seg_index as usize) * 4;
        let rel_off = Endian::Little
            .read_u32(starts_region, entry_pos)
            .ok_or(ChainedFixupsError::Truncated)?;
        if rel_off == 0 {
            continue;
        }
        let seg_off = usize::try_from(rel_off).map_err(|_| ChainedFixupsError::Overflow)?;
        if seg_off < table_end {
            return Err(ChainedFixupsError::InvalidLayout);
        }
        let seg_slice = starts_region
            .get(seg_off..)
            .ok_or(ChainedFixupsError::InvalidLayout)?;
        if seg_slice.len() < DYLD_CHAINED_STARTS_IN_SEGMENT_MIN_SIZE {
            return Err(ChainedFixupsError::Truncated);
        }
        let size = Endian::Little
            .read_u32(seg_slice, 0)
            .ok_or(ChainedFixupsError::Truncated)?;
        let size_usize = usize::try_from(size).map_err(|_| ChainedFixupsError::Overflow)?;
        if size_usize < DYLD_CHAINED_STARTS_IN_SEGMENT_MIN_SIZE || size_usize > seg_slice.len() {
            return Err(ChainedFixupsError::InvalidLayout);
        }
        let page_size_raw = u16::from_le_bytes([seg_slice[4], seg_slice[5]]);
        if page_size_raw != 4096 && page_size_raw != 16_384 {
            return Err(ChainedFixupsError::InvalidPageSize);
        }
        let pointer_fmt = u16::from_le_bytes([seg_slice[6], seg_slice[7]]);
        let stride =
            chained_ptr_stride(pointer_fmt).ok_or(ChainedFixupsError::UnsupportedFormat)?;
        let segment_offset = Endian::Little
            .read_u64(seg_slice, 8)
            .ok_or(ChainedFixupsError::Truncated)?;
        let max_valid_pointer = Endian::Little
            .read_u32(seg_slice, 16)
            .ok_or(ChainedFixupsError::Truncated)?;
        let page_count = u16::from_le_bytes([seg_slice[20], seg_slice[21]]);
        if page_count > MAX_CHAINED_PAGES {
            return Err(ChainedFixupsError::LimitExceeded);
        }
        let starts_bytes = usize::from(page_count)
            .checked_mul(2)
            .ok_or(ChainedFixupsError::Overflow)?;
        let need_len = 22usize
            .checked_add(starts_bytes)
            .ok_or(ChainedFixupsError::Overflow)?;
        if need_len > size_usize {
            return Err(ChainedFixupsError::InvalidLayout);
        }
        let mut page_starts = Vec::with_capacity(usize::from(page_count));
        for p in 0..usize::from(page_count) {
            let p_off = 22 + p * 2;
            let val = u16::from_le_bytes([seg_slice[p_off], seg_slice[p_off + 1]]);
            if val != DYLD_CHAINED_PTR_START_NONE
                && (val & DYLD_CHAINED_PTR_START_MULTI) == 0
                && (val >= page_size_raw || (usize::from(val) % stride) != 0)
            {
                return Err(ChainedFixupsError::InvalidChain);
            }
            page_starts.push(val);
        }
        segments.push(ChainedStartsInSegment {
            seg_index,
            size,
            page_size: page_size_raw,
            pointer_format: pointer_fmt,
            segment_offset,
            max_valid_pointer,
            page_count,
            page_starts,
        });
    }
    Ok(segments)
}

/// Decoded entry from `dyld_chained_import*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainedImportEntry<'a> {
    /// Target dylib ordinal (`0` = self, `253` = flat, `254` = main executable).
    pub lib_ordinal: u8,
    /// Weak import flag.
    pub weak_import: bool,
    /// Symbol name offset relative to `symbols_offset`.
    pub name_offset: u32,
    /// Signed addend (zero for `DYLD_CHAINED_IMPORT`).
    pub addend: i64,
    /// Validated UTF-8 symbol name inside the symbol pool.
    pub symbol_name: &'a str,
}

/// Parse and validate every import record and its symbol string reference.
pub fn parse_chained_imports<'a>(
    blob: &'a [u8],
    hdr: &ChainedFixupsHeader,
) -> Result<Vec<ChainedImportEntry<'a>>, ChainedFixupsError> {
    let entry_size = ChainedFixupsHeader::import_entry_size(hdr.imports_format)
        .ok_or(ChainedFixupsError::UnsupportedFormat)?;
    let imports_off =
        usize::try_from(hdr.imports_offset).map_err(|_| ChainedFixupsError::Overflow)?;
    let symbols_off =
        usize::try_from(hdr.symbols_offset).map_err(|_| ChainedFixupsError::Overflow)?;
    let sym_pool = blob
        .get(symbols_off..)
        .ok_or(ChainedFixupsError::InvalidLayout)?;

    let mut out = Vec::with_capacity(hdr.imports_count as usize);
    for i in 0..hdr.imports_count as usize {
        let base = imports_off
            .checked_add(
                i.checked_mul(entry_size)
                    .ok_or(ChainedFixupsError::Overflow)?,
            )
            .ok_or(ChainedFixupsError::Overflow)?;
        let raw0 = Endian::Little
            .read_u32(blob, base)
            .ok_or(ChainedFixupsError::Truncated)?;
        let lib_ordinal = (raw0 & 0xFF) as u8;
        let weak_import = (raw0 & (1 << 8)) != 0;
        let (name_offset, addend) = match hdr.imports_format {
            DYLD_CHAINED_IMPORT => (raw0 >> 9, 0i64),
            DYLD_CHAINED_IMPORT_ADDEND => {
                let add = Endian::Little
                    .read_u32(blob, base + 4)
                    .ok_or(ChainedFixupsError::Truncated)? as i32;
                (raw0 >> 9, i64::from(add))
            }
            DYLD_CHAINED_IMPORT_ADDEND64 => {
                let w1 = Endian::Little
                    .read_u32(blob, base + 4)
                    .ok_or(ChainedFixupsError::Truncated)?;
                let add_u64 = Endian::Little
                    .read_u64(blob, base + 8)
                    .ok_or(ChainedFixupsError::Truncated)?;
                (w1, add_u64 as i64)
            }
            _ => return Err(ChainedFixupsError::UnsupportedFormat),
        };
        let sym_start = usize::try_from(name_offset).map_err(|_| ChainedFixupsError::Overflow)?;
        let tail = sym_pool
            .get(sym_start..)
            .ok_or(ChainedFixupsError::InvalidSymbolName)?;
        let nul = tail
            .iter()
            .position(|&b| b == 0)
            .ok_or(ChainedFixupsError::InvalidSymbolName)?;
        let symbol_name = core::str::from_utf8(&tail[..nul])
            .map_err(|_| ChainedFixupsError::InvalidSymbolName)?;
        out.push(ChainedImportEntry {
            lib_ordinal,
            weak_import,
            name_offset,
            addend,
            symbol_name,
        });
    }
    Ok(out)
}

/// Decoded chained fixup pointer entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChainedPtrDecode {
    /// Non-auth rebase (`target` is VM offset or address, `high8` top byte tag).
    Rebase {
        /// Rebase target value.
        target: u64,
        /// Top 8 bits metadata tag.
        high8: u8,
        /// Relative stride units to the next fixup (`0` ends chain).
        next: u16,
    },
    /// Non-auth bind referencing `imports[ordinal]`.
    Bind {
        /// Index into the validated import table.
        ordinal: u32,
        /// Inline signed addend.
        addend: u8,
        /// Relative stride units to the next fixup (`0` ends chain).
        next: u16,
    },
    /// PAC-authenticated arm64e rebase.
    AuthRebase {
        /// Rebase target offset.
        target: u32,
        /// 16-bit PAC diversity discriminator.
        diversity: u16,
        /// Whether address diversity is mixed into signing.
        addr_div: bool,
        /// PAC key selector (`0..=3`).
        key: u8,
        /// Relative stride units to the next fixup (`0` ends chain).
        next: u16,
    },
    /// PAC-authenticated arm64e bind referencing `imports[ordinal]`.
    AuthBind {
        /// Index into the validated import table.
        ordinal: u32,
        /// 16-bit PAC diversity discriminator.
        diversity: u16,
        /// Whether address diversity is mixed into signing.
        addr_div: bool,
        /// PAC key selector (`0..=3`).
        key: u8,
        /// Relative stride units to the next fixup (`0` ends chain).
        next: u16,
    },
}

impl ChainedPtrDecode {
    /// Return the raw `next` stride count to advance to the following fixup.
    #[must_use]
    pub const fn next_stride(self) -> u16 {
        match self {
            Self::Rebase { next, .. }
            | Self::Bind { next, .. }
            | Self::AuthRebase { next, .. }
            | Self::AuthBind { next, .. } => next,
        }
    }
}

/// Decode and bounds-check one 64-bit chained fixup pointer word.
pub fn decode_chained_ptr_64(
    raw: u64,
    pointer_format: u16,
    imports_count: u32,
) -> Result<ChainedPtrDecode, ChainedFixupsError> {
    match pointer_format {
        DYLD_CHAINED_PTR_64 | DYLD_CHAINED_PTR_64_OFFSET => {
            let is_bind = (raw & (1u64 << 63)) != 0;
            let next = ((raw >> 51) & 0x0FFF) as u16;
            if is_bind {
                let ordinal = (raw & 0x00FF_FFFF) as u32;
                if ordinal >= imports_count {
                    return Err(ChainedFixupsError::InvalidImportOrdinal);
                }
                let addend = ((raw >> 24) & 0xFF) as u8;
                Ok(ChainedPtrDecode::Bind {
                    ordinal,
                    addend,
                    next,
                })
            } else {
                let target = raw & 0x000F_FFFF_FFFF; // 36-bit target
                let high8 = ((raw >> 36) & 0xFF) as u8;
                Ok(ChainedPtrDecode::Rebase {
                    target,
                    high8,
                    next,
                })
            }
        }
        DYLD_CHAINED_PTR_ARM64E
        | DYLD_CHAINED_PTR_ARM64E_USERLAND
        | DYLD_CHAINED_PTR_ARM64E_USERLAND24 => {
            let is_auth = (raw & (1u64 << 63)) != 0;
            let is_bind = (raw & (1u64 << 62)) != 0;
            let next = ((raw >> 51) & 0x07FF) as u16;
            if is_auth {
                let diversity = ((raw >> 32) & 0xFFFF) as u16;
                let addr_div = (raw & (1u64 << 48)) != 0;
                let key = ((raw >> 49) & 0x3) as u8;
                if is_bind {
                    let ord_mask = if pointer_format == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
                        0x00FF_FFFF
                    } else {
                        0xFFFF
                    };
                    let ordinal = (raw & ord_mask) as u32;
                    if ordinal >= imports_count {
                        return Err(ChainedFixupsError::InvalidImportOrdinal);
                    }
                    Ok(ChainedPtrDecode::AuthBind {
                        ordinal,
                        diversity,
                        addr_div,
                        key,
                        next,
                    })
                } else {
                    let target = (raw & 0xFFFF_FFFF) as u32;
                    Ok(ChainedPtrDecode::AuthRebase {
                        target,
                        diversity,
                        addr_div,
                        key,
                        next,
                    })
                }
            } else if is_bind {
                let ord_mask = if pointer_format == DYLD_CHAINED_PTR_ARM64E_USERLAND24 {
                    0x00FF_FFFF
                } else {
                    0xFFFF
                };
                let ordinal = (raw & ord_mask) as u32;
                if ordinal >= imports_count {
                    return Err(ChainedFixupsError::InvalidImportOrdinal);
                }
                let addend = ((raw >> 32) & 0xFF) as u8;
                Ok(ChainedPtrDecode::Bind {
                    ordinal,
                    addend,
                    next,
                })
            } else {
                let target = raw & 0x07FF_FFFF_FFFF; // 43-bit target
                let high8 = ((raw >> 43) & 0xFF) as u8;
                Ok(ChainedPtrDecode::Rebase {
                    target,
                    high8,
                    next,
                })
            }
        }
        _ => Err(ChainedFixupsError::UnsupportedFormat),
    }
}

/// Walk and validate a single fixup chain inside `page_bytes`, enforcing strict
/// forward progress, bounds, alignment, import-ordinal range, and step ceiling.
pub fn walk_chained_fixups_page(
    page_bytes: &[u8],
    page_start: u16,
    pointer_format: u16,
    imports_count: u32,
) -> Result<Vec<ChainedPtrDecode>, ChainedFixupsError> {
    if page_start == DYLD_CHAINED_PTR_START_NONE {
        return Ok(Vec::new());
    }
    if (page_start & DYLD_CHAINED_PTR_START_MULTI) != 0 {
        return Err(ChainedFixupsError::UnsupportedFormat);
    }
    let stride = chained_ptr_stride(pointer_format).ok_or(ChainedFixupsError::UnsupportedFormat)?;
    let mut off = usize::from(page_start);
    if (off % stride) != 0 {
        return Err(ChainedFixupsError::InvalidChain);
    }
    let mut decoded = Vec::new();
    for _ in 0..MAX_CHAIN_STEPS {
        if off.checked_add(8).is_none_or(|end| end > page_bytes.len()) {
            return Err(ChainedFixupsError::InvalidChain);
        }
        let raw = Endian::Little
            .read_u64(page_bytes, off)
            .ok_or(ChainedFixupsError::InvalidChain)?;
        let entry = decode_chained_ptr_64(raw, pointer_format, imports_count)?;
        let next_units = usize::from(entry.next_stride());
        decoded.push(entry);
        if next_units == 0 {
            return Ok(decoded);
        }
        let delta = next_units
            .checked_mul(stride)
            .ok_or(ChainedFixupsError::Overflow)?;
        // `next_units > 0` and `stride >= 4` guarantees strictly increasing offset.
        off = off.checked_add(delta).ok_or(ChainedFixupsError::Overflow)?;
    }
    Err(ChainedFixupsError::LimitExceeded)
}

/// Fully validated summary of an `LC_DYLD_CHAINED_FIXUPS` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedChainedFixups<'a> {
    /// Parsed fixups header.
    pub header: ChainedFixupsHeader,
    /// Validated per-segment starts metadata.
    pub segments: Vec<ChainedStartsInSegment>,
    /// Validated import records and symbol names.
    pub imports: Vec<ChainedImportEntry<'a>>,
}

/// Validate an entire `LC_DYLD_CHAINED_FIXUPS` payload slice.
pub fn validate_chained_fixups(
    blob: &[u8],
) -> Result<ValidatedChainedFixups<'_>, ChainedFixupsError> {
    let header = ChainedFixupsHeader::parse(blob)?;
    let segments = parse_chained_starts_in_image(blob, &header)?;
    let imports = parse_chained_imports(blob, &header)?;
    Ok(ValidatedChainedFixups {
        header,
        segments,
        imports,
    })
}

/// Validate the `LC_DYLD_CHAINED_FIXUPS` payload referenced by `range` inside `image`.
pub fn validate_chained_fixups_from_image(
    image: &[u8],
    range: LinkeditData,
) -> Result<ValidatedChainedFixups<'_>, ChainedFixupsError> {
    let start = usize::try_from(range.dataoff).map_err(|_| ChainedFixupsError::Overflow)?;
    let len = usize::try_from(range.datasize).map_err(|_| ChainedFixupsError::Overflow)?;
    let end = start.checked_add(len).ok_or(ChainedFixupsError::Overflow)?;
    let blob = image
        .get(start..end)
        .ok_or(ChainedFixupsError::InvalidLayout)?;
    validate_chained_fixups(blob)
}
