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

    /// Decodes `READ3args`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        Ok(Self {
            file: Nfs3FileHandle::decode(dec)?,
            offset: dec.read_u64()?,
            count: dec.read_u32()?,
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
        self.file.encode(enc)?;
        enc.write_u64(self.offset);
        enc.write_u32(self.data.len() as u32);
        enc.write_u32(self.stable);
        enc.write_opaque(&self.data)
    }

    /// Decodes `WRITE3args`, rejecting mismatched count/data lengths.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let file = Nfs3FileHandle::decode(dec)?;
        let offset = dec.read_u64()?;
        let count = dec.read_u32()? as usize;
        let stable = dec.read_u32()?;
        let data = dec.read_opaque()?.to_vec();
        if count != data.len() {
            return Err(NfsError::InvalidArgument);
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

    /// Decodes `LOOKUP3args`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        Ok(Self {
            dir: Nfs3FileHandle::decode(dec)?,
            name: dec.read_string()?,
        })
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
