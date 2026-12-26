//! RFC 1813 NFSv3 XDR procedure codecs (`GETATTR`, `LOOKUP`, `READ`, `WRITE`, `COMMIT`).

use alloc::string::String;
use alloc::vec::Vec;

use crate::xdr::{XdrDecoder, XdrEncoder};
use crate::{NfsError, NfsStatus};

/// NFSv3 procedure: `GETATTR` (`1`).
pub const NFSPROC3_GETATTR: u32 = 1;
/// NFSv3 procedure: `LOOKUP` (`3`).
pub const NFSPROC3_LOOKUP: u32 = 3;
/// NFSv3 procedure: `READ` (`6`).
pub const NFSPROC3_READ: u32 = 6;
/// NFSv3 procedure: `WRITE` (`7`).
pub const NFSPROC3_WRITE: u32 = 7;
/// NFSv3 procedure: `COMMIT` (`21`).
pub const NFSPROC3_COMMIT: u32 = 21;

/// NFSv3 filehandle (opaque, RFC 1813 max 64 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nfs3FileHandle(pub Vec<u8>);

impl Nfs3FileHandle {
    /// Encodes the filehandle, enforcing the RFC 1813 64-byte bound.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        if self.0.len() > 64 {
            return Err(NfsError::LengthOverflow);
        }
        enc.write_opaque(&self.0)
    }

    /// Decodes a bounded NFSv3 filehandle.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let bytes = dec.read_opaque()?;
        if bytes.len() > 64 {
            return Err(NfsError::LengthOverflow);
        }
        Ok(Self(bytes.to_vec()))
    }
}

/// NFSv3 `READ` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read3Args {
    /// Target filehandle.
    pub file: Nfs3FileHandle,
    /// Byte offset to read from.
    pub offset: u64,
    /// Maximum bytes requested.
    pub count: u32,
}

impl Read3Args {
    /// Encodes `READ3args`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        self.file.encode(enc)?;
        enc.write_u64(self.offset);
        enc.write_u32(self.count);
        Ok(())
    }

    /// Decodes `READ3args`, rejecting `offset + count` overflow (`CWE-190`).
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let file = Nfs3FileHandle::decode(dec)?;
        let offset = dec.read_u64()?;
        let count = dec.read_u32()?;
        if offset.checked_add(u64::from(count)).is_none() {
            return Err(NfsError::LengthOverflow);
        }
        Ok(Self {
            file,
            offset,
            count,
        })
    }
}

/// NFSv3 `WRITE` arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Write3Args {
    /// Target filehandle.
    pub file: Nfs3FileHandle,
    /// Byte offset to write to.
    pub offset: u64,
    /// Stability level (`0` = UNSTABLE, `1` = DATA_SYNC, `2` = FILE_SYNC).
    pub stable: u32,
    /// Payload bytes.
    pub data: Vec<u8>,
}

impl Write3Args {
    /// Encodes `WRITE3args`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        let len = u32::try_from(self.data.len()).map_err(|_| NfsError::LengthOverflow)?;
        if self.stable > 2 || self.offset.checked_add(u64::from(len)).is_none() {
            return Err(NfsError::InvalidArgument);
        }
        self.file.encode(enc)?;
        enc.write_u64(self.offset);
        enc.write_u32(len);
        enc.write_u32(self.stable);
        enc.write_opaque(&self.data)
    }

    /// Decodes `WRITE3args`, rejecting mismatched count/data lengths, invalid `stable`, and overflow.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let file = Nfs3FileHandle::decode(dec)?;
        let offset = dec.read_u64()?;
        let count = dec.read_u32()? as usize;
        let stable = dec.read_u32()?;
        let data = dec.read_opaque()?.to_vec();
        if count != data.len() || stable > 2 {
            return Err(NfsError::InvalidArgument);
        }
        if offset.checked_add(data.len() as u64).is_none() {
            return Err(NfsError::LengthOverflow);
        }
        Ok(Self {
            file,
            offset,
            stable,
            data,
        })
    }
}

/// Minimal NFSv3 `LOOKUP` request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup3Args {
    /// Directory filehandle.
    pub dir: Nfs3FileHandle,
    /// Child filename component.
    pub name: String,
}

impl Lookup3Args {
    /// Encodes `LOOKUP3args`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        self.dir.encode(enc)?;
        enc.write_str(&self.name)
    }

    /// Decodes `LOOKUP3args`, rejecting empty, `.`, `..`, `/`, `\`, and NUL path traversal names.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let dir = Nfs3FileHandle::decode(dec)?;
        let name = dec.read_string()?;
        if name.is_empty()
            || name == "."
            || name == ".."
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
        {
            return Err(NfsError::PathTraversal);
        }
        Ok(Self { dir, name })
    }
}

/// NFSv3 `READ` reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Read3Res {
    /// Operation status.
    pub status: NfsStatus,
    /// `true` when end-of-file was reached.
    pub eof: bool,
    /// Bytes returned.
    pub data: Vec<u8>,
}

impl Read3Res {
    /// Encodes `READ3res`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        enc.write_u32(self.status as u32);
        if self.status == NfsStatus::Ok {
            enc.write_u32(self.data.len() as u32);
            enc.write_bool(self.eof);
            enc.write_opaque(&self.data)?;
        }
        Ok(())
    }

    /// Decodes `READ3res`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let status = NfsStatus::from_u32(dec.read_u32()?)?;
        if status != NfsStatus::Ok {
            return Ok(Self {
                status,
                eof: false,
                data: Vec::new(),
            });
        }
        let count = dec.read_u32()? as usize;
        let eof = dec.read_bool()?;
        let data = dec.read_opaque()?.to_vec();
        if count != data.len() {
            return Err(NfsError::InvalidArgument);
        }
        Ok(Self { status, eof, data })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfs3_rejects_offset_overflow_invalid_stable_and_traversal() {
        let fh = Nfs3FileHandle(alloc::vec![1, 2, 3, 4]);

        // READ3 offset + count wraparound (CWE-190).
        let mut enc = XdrEncoder::new();
        fh.encode(&mut enc).unwrap();
        enc.write_u64(u64::MAX - 4);
        enc.write_u32(16);
        assert_eq!(
            Read3Args::decode(&mut XdrDecoder::new(enc.as_bytes())),
            Err(NfsError::LengthOverflow)
        );

        // WRITE3 invalid stable flag (> 2).
        let mut enc2 = XdrEncoder::new();
        fh.encode(&mut enc2).unwrap();
        enc2.write_u64(0);
        enc2.write_u32(2);
        enc2.write_u32(99);
        enc2.write_opaque(&[1, 2]).unwrap();
        assert_eq!(
            Write3Args::decode(&mut XdrDecoder::new(enc2.as_bytes())),
            Err(NfsError::InvalidArgument)
        );

        // LOOKUP3 traversal names rejected.
        for bad in ["", ".", "..", "a/b", "a\\b", "a\0b"] {
            let mut enc3 = XdrEncoder::new();
            fh.encode(&mut enc3).unwrap();
            enc3.write_str(bad).unwrap();
            assert_eq!(
                Lookup3Args::decode(&mut XdrDecoder::new(enc3.as_bytes())),
                Err(NfsError::PathTraversal)
            );
        }
    }
}
