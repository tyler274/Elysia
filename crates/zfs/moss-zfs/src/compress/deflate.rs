//! Pure-Rust `#![no_std]` RFC 1951 DEFLATE/INFLATE and RFC 1952 GZIP decoder
//! for OpenZFS `gzip-1..=9` compressed blocks.
//!
//! Supports all three valid RFC 1951 block encodings:
//! - `BTYPE = 0`: stored uncompressed blocks (with `LEN`/`NLEN` check)
//! - `BTYPE = 1`: fixed Huffman codes (RFC 1951 §3.2.6)
//! - `BTYPE = 2`: dynamic Huffman codes (RFC 1951 §3.2.7, RLE opcodes 16/17/18)
//!
//! Also parses optional RFC 1952 GZIP header fields (`FEXTRA`, `FNAME`,
//! `FCOMMENT`, and `FHCRC` CRC-16 verification), enforces `max_output` / `lsize`
//! on every literal and match copy, and validates the trailing CRC-32 and ISIZE.

use alloc::vec;
use alloc::vec::Vec;

use crate::codec_ddt::crc32_ieee;
use crate::error::ZfsError;

const GZIP_HDR_LEN: usize = 10;
const GZIP_TRL_LEN: usize = 8;

const GZIP_FLG_FTEXT: u8 = 1 << 0;
const GZIP_FLG_FHCRC: u8 = 1 << 1;
const GZIP_FLG_FEXTRA: u8 = 1 << 2;
const GZIP_FLG_FNAME: u8 = 1 << 3;
const GZIP_FLG_FCOMMENT: u8 = 1 << 4;
const GZIP_FLG_RESERVED: u8 = 0xE0;

const MAX_BITS: usize = 15;
const NUM_LITLEN_SYMS: usize = 288;
const NUM_DIST_SYMS: usize = 32;
const NUM_CODELEN_SYMS: usize = 19;

const CODELEN_ORDER: [usize; NUM_CODELEN_SYMS] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// LSB-first bitstream reader for RFC 1951 DEFLATE streams.
struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    bit_buf: u64,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn fill(&mut self) {
        while self.bit_count <= 56 && self.pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.pos]) << self.bit_count;
            self.pos += 1;
            self.bit_count += 8;
        }
    }

    #[inline]
    fn read_bits(&mut self, n: u8) -> Result<u32, ZfsError> {
        if n == 0 {
            return Ok(0);
        }
        if self.bit_count < n {
            self.fill();
            if self.bit_count < n {
                return Err(ZfsError::DecompressionFailed("deflate bitstream truncated"));
            }
        }
        let mask = (1u64 << n) - 1;
        let val = (self.bit_buf & mask) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    #[inline]
    fn align_to_byte(&mut self) {
        let drop_bits = self.bit_count & 7;
        self.bit_buf >>= drop_bits;
        self.bit_count -= drop_bits;
    }

    fn read_bytes(&mut self, n: usize) -> Result<Vec<u8>, ZfsError> {
        self.align_to_byte();
        let mut out = Vec::with_capacity(n);
        let mut remaining = n;
        while remaining > 0 && self.bit_count >= 8 {
            out.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            let end = self
                .pos
                .checked_add(remaining)
                .ok_or(ZfsError::DecompressionFailed("deflate byte read overflow"))?;
            let slice = self
                .data
                .get(self.pos..end)
                .ok_or(ZfsError::DecompressionFailed(
                    "deflate stored block truncated",
                ))?;
            out.extend_from_slice(slice);
            self.pos = end;
        }
        Ok(out)
    }

    fn read_bytes_into(&mut self, dst: &mut Vec<u8>, n: usize) -> Result<(), ZfsError> {
        self.align_to_byte();
        let mut remaining = n;
        while remaining > 0 && self.bit_count >= 8 {
            dst.push((self.bit_buf & 0xFF) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            let end = self
                .pos
                .checked_add(remaining)
                .ok_or(ZfsError::DecompressionFailed("deflate byte read overflow"))?;
            let slice = self
                .data
                .get(self.pos..end)
                .ok_or(ZfsError::DecompressionFailed(
                    "deflate stored block truncated",
                ))?;
            dst.extend_from_slice(slice);
            self.pos = end;
        }
        Ok(())
    }

    /// Returns total unread bytes remaining after byte alignment.
    fn bytes_consumed(&self) -> usize {
        self.pos - usize::from(self.bit_count / 8)
    }
}

/// Canonical Huffman table decoder (RFC 1951 §3.2.2) with zero `unsafe`.
struct HuffmanTable {
    count: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
    max_len: usize,
}

impl HuffmanTable {
    fn from_code_lengths(lengths: &[u8]) -> Result<Self, ZfsError> {
        let mut count = [0u16; MAX_BITS + 1];
        let mut max_len = 0usize;
        for &len in lengths {
            let l = len as usize;
            if l > MAX_BITS {
                return Err(ZfsError::DecompressionFailed(
                    "deflate Huffman code length > 15",
                ));
            }
            if l > 0 {
                count[l] = count[l]
                    .checked_add(1)
                    .ok_or(ZfsError::DecompressionFailed(
                        "deflate Huffman count overflow",
                    ))?;
                if l > max_len {
                    max_len = l;
                }
            }
        }

        // Check oversubscription / completeness per RFC 1951 §3.2.2.
        let mut left: i32 = 1;
        for c in &count[1..=MAX_BITS] {
            left <<= 1;
            left -= i32::from(*c);
            if left < 0 {
                return Err(ZfsError::DecompressionFailed(
                    "deflate oversubscribed Huffman tree",
                ));
            }
        }

        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for bits in 1..=MAX_BITS {
            offsets[bits] = total;
            total += usize::from(count[bits]);
        }

        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let l = len as usize;
                let idx = offsets[l];
                symbols[idx] = sym as u16;
                offsets[l] += 1;
            }
        }

        Ok(Self {
            count,
            symbols,
            max_len,
        })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, ZfsError> {
        if self.max_len == 0 {
            return Err(ZfsError::DecompressionFailed("deflate empty Huffman tree"));
        }
        let mut code: u32 = 0;
        let mut first: u32 = 0;
        let mut index: usize = 0;
        for len in 1..=self.max_len {
            code |= br.read_bits(1)?;
            let c = u32::from(self.count[len]);
            if code < first + c {
                let sym_idx = index + (code - first) as usize;
                return self
                    .symbols
                    .get(sym_idx)
                    .copied()
                    .ok_or(ZfsError::DecompressionFailed(
                        "deflate Huffman symbol out of bounds",
                    ));
            }
            index += c as usize;
            first = (first + c) << 1;
            code <<= 1;
        }
        Err(ZfsError::DecompressionFailed(
            "deflate invalid Huffman code",
        ))
    }
}

fn fixed_tables() -> Result<(HuffmanTable, HuffmanTable), ZfsError> {
    let mut litlen = [0u8; NUM_LITLEN_SYMS];
    litlen[0..=143].fill(8);
    litlen[144..=255].fill(9);
    litlen[256..=279].fill(7);
    litlen[280..=287].fill(8);
    let dist = [5u8; NUM_DIST_SYMS];
    Ok((
        HuffmanTable::from_code_lengths(&litlen)?,
        HuffmanTable::from_code_lengths(&dist)?,
    ))
}

fn dynamic_tables(br: &mut BitReader<'_>) -> Result<(HuffmanTable, HuffmanTable), ZfsError> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(ZfsError::DecompressionFailed(
            "deflate dynamic header symbol count out of range",
        ));
    }

    let mut codelen_lens = [0u8; NUM_CODELEN_SYMS];
    for &slot in &CODELEN_ORDER[..hclen] {
        codelen_lens[slot] = br.read_bits(3)? as u8;
    }
    let codelen_table = HuffmanTable::from_code_lengths(&codelen_lens)?;

    let total_syms = hlit + hdist;
    let mut lengths = Vec::with_capacity(total_syms);
    while lengths.len() < total_syms {
        let sym = codelen_table.decode(br)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let &prev = lengths.last().ok_or(ZfsError::DecompressionFailed(
                    "deflate code-length repeat 16 with no previous length",
                ))?;
                let repeat = br.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total_syms {
                    return Err(ZfsError::DecompressionFailed(
                        "deflate code-length repeat 16 overflows table",
                    ));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = br.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total_syms {
                    return Err(ZfsError::DecompressionFailed(
                        "deflate code-length repeat 17 overflows table",
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = br.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total_syms {
                    return Err(ZfsError::DecompressionFailed(
                        "deflate code-length repeat 18 overflows table",
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => {
                return Err(ZfsError::DecompressionFailed(
                    "deflate invalid code-length symbol",
                ));
            }
        }
    }

    let litlen_table = HuffmanTable::from_code_lengths(&lengths[..hlit])?;
    let dist_table = HuffmanTable::from_code_lengths(&lengths[hlit..])?;
    Ok((litlen_table, dist_table))
}

fn inflate_codes(
    br: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: &HuffmanTable,
    dst: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), ZfsError> {
    loop {
        let sym = litlen.decode(br)?;
        if sym < 256 {
            if dst.len() >= max_output {
                return Err(ZfsError::DecompressionFailed(
                    "deflate decompressed data exceeds lsize",
                ));
            }
            dst.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let len_idx = usize::from(sym) - 257;
            if len_idx >= LENGTH_BASE.len() {
                return Err(ZfsError::DecompressionFailed(
                    "deflate invalid length symbol",
                ));
            }
            let length =
                usize::from(LENGTH_BASE[len_idx]) + br.read_bits(LENGTH_EXTRA[len_idx])? as usize;

            let dist_sym = dist.decode(br)? as usize;
            if dist_sym >= DIST_BASE.len() {
                return Err(ZfsError::DecompressionFailed(
                    "deflate invalid distance symbol",
                ));
            }
            let distance =
                usize::from(DIST_BASE[dist_sym]) + br.read_bits(DIST_EXTRA[dist_sym])? as usize;

            if distance == 0 || distance > dst.len() {
                return Err(ZfsError::DecompressionFailed(
                    "deflate back-reference distance out of bounds",
                ));
            }
            let next_len = dst
                .len()
                .checked_add(length)
                .ok_or(ZfsError::DecompressionFailed("deflate output overflow"))?;
            if next_len > max_output {
                return Err(ZfsError::DecompressionFailed(
                    "deflate decompressed data exceeds lsize",
                ));
            }

            // Byte-by-byte copy handles overlapping matches (distance < length).
            let start = dst.len() - distance;
            for i in start..start + length {
                let b = dst[i];
                dst.push(b);
            }
        }
    }
}

/// Decompress a raw RFC 1951 DEFLATE stream, returning `(output, bytes_consumed)`.
///
/// Enforces `max_output` on every literal, stored block, and match copy.
pub fn inflate_raw(src: &[u8], max_output: usize) -> Result<(Vec<u8>, usize), ZfsError> {
    let mut br = BitReader::new(src);
    let mut dst = Vec::with_capacity(max_output.min(64 * 1024));

    loop {
        let bfinal = br.read_bits(1)? != 0;
        let btype = br.read_bits(2)?;
        match btype {
            0 => {
                // Stored block: LEN and one's-complement NLEN.
                let hdr = br.read_bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err(ZfsError::DecompressionFailed(
                        "deflate stored block LEN/NLEN mismatch",
                    ));
                }
                let n = usize::from(len);
                if dst.len().checked_add(n).is_none_or(|t| t > max_output) {
                    return Err(ZfsError::DecompressionFailed(
                        "deflate decompressed data exceeds lsize",
                    ));
                }
                br.read_bytes_into(&mut dst, n)?;
            }
            1 => {
                let (litlen, dist) = fixed_tables()?;
                inflate_codes(&mut br, &litlen, &dist, &mut dst, max_output)?;
            }
            2 => {
                let (litlen, dist) = dynamic_tables(&mut br)?;
                inflate_codes(&mut br, &litlen, &dist, &mut dst, max_output)?;
            }
            _ => {
                return Err(ZfsError::DecompressionFailed(
                    "deflate reserved block type 3",
                ));
            }
        }
        if bfinal {
            break;
        }
    }

    br.align_to_byte();
    Ok((dst, br.bytes_consumed()))
}

/// Decompress an RFC 1952 GZIP stream (`BTYPE=0/1/2` and optional header flags
/// `FTEXT`/`FEXTRA`/`FNAME`/`FCOMMENT`/`FHCRC`), verifying CRC-32, ISIZE, and
/// exact `lsize`.
pub fn gzip_decompress(src: &[u8], lsize: usize) -> Result<Vec<u8>, ZfsError> {
    if src.len() < GZIP_HDR_LEN + GZIP_TRL_LEN {
        return Err(ZfsError::DecompressionFailed("gzip stream truncated"));
    }
    if src[0] != 0x1F || src[1] != 0x8B || src[2] != 0x08 {
        return Err(ZfsError::DecompressionFailed("invalid gzip magic/method"));
    }
    let flg = src[3];
    if (flg & GZIP_FLG_RESERVED) != 0 {
        return Err(ZfsError::DecompressionFailed(
            "gzip reserved header flag set",
        ));
    }
    let _ = flg & GZIP_FLG_FTEXT;

    let trailer_start = src.len() - GZIP_TRL_LEN;
    let mut pos = GZIP_HDR_LEN;

    if (flg & GZIP_FLG_FEXTRA) != 0 {
        if pos + 2 > trailer_start {
            return Err(ZfsError::DecompressionFailed("gzip FEXTRA truncated"));
        }
        let xlen = u16::from_le_bytes([src[pos], src[pos + 1]]) as usize;
        pos += 2;
        if pos + xlen > trailer_start {
            return Err(ZfsError::DecompressionFailed("gzip FEXTRA out of bounds"));
        }
        pos += xlen;
    }
    if (flg & GZIP_FLG_FNAME) != 0 {
        let Some(nul) = src[pos..trailer_start].iter().position(|&b| b == 0) else {
            return Err(ZfsError::DecompressionFailed("gzip FNAME unterminated"));
        };
        pos += nul + 1;
    }
    if (flg & GZIP_FLG_FCOMMENT) != 0 {
        let Some(nul) = src[pos..trailer_start].iter().position(|&b| b == 0) else {
            return Err(ZfsError::DecompressionFailed("gzip FCOMMENT unterminated"));
        };
        pos += nul + 1;
    }
    if (flg & GZIP_FLG_FHCRC) != 0 {
        if pos + 2 > trailer_start {
            return Err(ZfsError::DecompressionFailed("gzip FHCRC truncated"));
        }
        let expected_hcrc = u16::from_le_bytes([src[pos], src[pos + 1]]);
        let computed_hcrc = (crc32_ieee(&src[..pos]) & 0xFFFF) as u16;
        if expected_hcrc != computed_hcrc {
            return Err(ZfsError::DecompressionFailed("gzip FHCRC mismatch"));
        }
        pos += 2;
    }

    let (dst, consumed) = inflate_raw(&src[pos..trailer_start], lsize)?;
    if pos + consumed != trailer_start {
        return Err(ZfsError::DecompressionFailed(
            "gzip stream trailing bytes before trailer",
        ));
    }
    if dst.len() != lsize {
        return Err(ZfsError::DecompressionFailed(
            "gzip decoded size does not match lsize",
        ));
    }

    let expected_crc = u32::from_le_bytes([
        src[trailer_start],
        src[trailer_start + 1],
        src[trailer_start + 2],
        src[trailer_start + 3],
    ]);
    let expected_isize = u32::from_le_bytes([
        src[trailer_start + 4],
        src[trailer_start + 5],
        src[trailer_start + 6],
        src[trailer_start + 7],
    ]);
    if crc32_ieee(&dst) != expected_crc {
        return Err(ZfsError::DecompressionFailed("gzip CRC-32 mismatch"));
    }
    if (dst.len() as u32) != expected_isize {
        return Err(ZfsError::DecompressionFailed("gzip ISIZE mismatch"));
    }
    Ok(dst)
}
