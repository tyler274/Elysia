//! Bounded RFC 4506 XDR encoder and decoder with strict zero-padding checks.

use alloc::string::String;
use alloc::vec::Vec;

use crate::NfsError;

/// Maximum opaque byte payload accepted by the bounded XDR codec (`64 KiB`).
pub const MAX_XDR_OPAQUE: usize = 65_536;

/// Returns the number of padding bytes required to round `len` up to a 4-byte boundary.
#[inline]
pub const fn xdr_pad_len(len: usize) -> usize {
    (4 - (len & 3)) & 3
}

/// Bounded XDR encoder writing big-endian 4-byte-aligned fields into a `Vec<u8>`.
#[derive(Clone, Debug, Default)]
pub struct XdrEncoder {
    buf: Vec<u8>,
}

impl XdrEncoder {
    /// Creates an empty encoder.
    #[inline]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Consumes the encoder and returns the encoded byte buffer.
    #[inline]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Returns the currently encoded byte slice.
    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Encodes a 32-bit unsigned integer (RFC 4506 section 4.2).
    #[inline]
    pub fn write_u32(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Encodes a 64-bit unsigned integer (RFC 4506 section 4.5).
    #[inline]
    pub fn write_u64(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Encodes a boolean (`0` = false, `1` = true).
    #[inline]
    pub fn write_bool(&mut self, value: bool) {
        self.write_u32(u32::from(value));
    }

    /// Encodes variable-length opaque data with 4-byte zero padding.
    pub fn write_opaque(&mut self, bytes: &[u8]) -> Result<(), NfsError> {
        if bytes.len() > MAX_XDR_OPAQUE {
            return Err(NfsError::LengthOverflow);
        }
        let len = u32::try_from(bytes.len()).map_err(|_| NfsError::LengthOverflow)?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        let pad = xdr_pad_len(bytes.len());
        for _ in 0..pad {
            self.buf.push(0);
        }
        Ok(())
    }

    /// Encodes a fixed-length opaque byte array with 4-byte zero padding.
    pub fn write_fixed_opaque(&mut self, bytes: &[u8]) -> Result<(), NfsError> {
        if bytes.len() > MAX_XDR_OPAQUE {
            return Err(NfsError::LengthOverflow);
        }
        self.buf.extend_from_slice(bytes);
        let pad = xdr_pad_len(bytes.len());
        for _ in 0..pad {
            self.buf.push(0);
        }
        Ok(())
    }

    /// Encodes a UTF-8 string as variable-length XDR opaque data.
    pub fn write_str(&mut self, value: &str) -> Result<(), NfsError> {
        self.write_opaque(value.as_bytes())
    }
}

/// Bounded zero-copy XDR decoder enforcing alignment, bounds, and zero padding.
#[derive(Clone, Copy, Debug)]
pub struct XdrDecoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> XdrDecoder<'a> {
    /// Wraps `buf` for sequential decoding.
    #[inline]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the number of unread bytes remaining.
    #[inline]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Returns `true` iff all input bytes have been consumed.
    #[inline]
    pub const fn is_finished(&self) -> bool {
        self.pos == self.buf.len()
    }

    /// Ensures zero trailing unparsed bytes remain.
    #[inline]
    pub const fn expect_finished(&self) -> Result<(), NfsError> {
        if self.is_finished() {
            Ok(())
        } else {
            Err(NfsError::TrailingBytes)
        }
    }

    /// Decodes a 32-bit big-endian unsigned integer.
    pub fn read_u32(&mut self) -> Result<u32, NfsError> {
        let end = self.pos.checked_add(4).ok_or(NfsError::LengthOverflow)?;
        let slice = self.buf.get(self.pos..end).ok_or(NfsError::Truncated)?;
        let bytes: [u8; 4] = slice.try_into().map_err(|_| NfsError::Truncated)?;
        self.pos = end;
        Ok(u32::from_be_bytes(bytes))
    }

    /// Decodes a 64-bit big-endian unsigned integer.
    pub fn read_u64(&mut self) -> Result<u64, NfsError> {
        let end = self.pos.checked_add(8).ok_or(NfsError::LengthOverflow)?;
        let slice = self.buf.get(self.pos..end).ok_or(NfsError::Truncated)?;
        let bytes: [u8; 8] = slice.try_into().map_err(|_| NfsError::Truncated)?;
        self.pos = end;
        Ok(u64::from_be_bytes(bytes))
    }

    /// Decodes a strict XDR boolean (`0` or `1` only).
    pub fn read_bool(&mut self) -> Result<bool, NfsError> {
        match self.read_u32()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(NfsError::InvalidXdrBool),
        }
    }

    /// Decodes variable-length opaque data, validating bounds and zero padding.
    pub fn read_opaque(&mut self) -> Result<&'a [u8], NfsError> {
        let len = self.read_u32()? as usize;
        if len > MAX_XDR_OPAQUE {
            return Err(NfsError::LengthOverflow);
        }
        self.read_fixed_opaque(len)
    }

    /// Decodes `len` bytes of fixed-length opaque data plus zero padding.
    pub fn read_fixed_opaque(&mut self, len: usize) -> Result<&'a [u8], NfsError> {
        if len > MAX_XDR_OPAQUE {
            return Err(NfsError::LengthOverflow);
        }
        let pad = xdr_pad_len(len);
        let data_end = self.pos.checked_add(len).ok_or(NfsError::LengthOverflow)?;
        let total_end = data_end.checked_add(pad).ok_or(NfsError::LengthOverflow)?;
        let data = self
            .buf
            .get(self.pos..data_end)
            .ok_or(NfsError::Truncated)?;
        let padding = self
            .buf
            .get(data_end..total_end)
            .ok_or(NfsError::Truncated)?;
        for &b in padding {
            if b != 0 {
                return Err(NfsError::NonZeroPadding);
            }
        }
        self.pos = total_end;
        Ok(data)
    }

    /// Decodes a UTF-8 string from variable-length XDR opaque bytes.
    pub fn read_string(&mut self) -> Result<String, NfsError> {
        let bytes = self.read_opaque()?;
        let s = core::str::from_utf8(bytes).map_err(|_| NfsError::InvalidUtf8)?;
        Ok(String::from(s))
    }
}
