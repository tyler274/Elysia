//! RFC 5531 ONC RPC call/reply headers and record-marking framing.

use alloc::vec::Vec;

use crate::NfsError;
use crate::xdr::{XdrDecoder, XdrEncoder};

/// ONC RPC protocol version (`2`).
pub const RPC_VERSION: u32 = 2;
/// Standard NFS program number (`100003`).
pub const NFS_PROGRAM: u32 = 100_003;
/// NFS protocol version 3.
pub const NFS_V3: u32 = 3;
/// NFS protocol version 4.
pub const NFS_V4: u32 = 4;

/// RPC message type: Call (`0`).
pub const MSG_CALL: u32 = 0;
/// RPC message type: Reply (`1`).
pub const MSG_REPLY: u32 = 1;

/// Authentication flavor: `AUTH_NONE` (`0`).
pub const AUTH_NONE: u32 = 0;
/// Authentication flavor: `AUTH_SYS` (`1`).
pub const AUTH_SYS: u32 = 1;
/// Authentication flavor: `RPCSEC_GSS` (`6`).
pub const RPCSEC_GSS: u32 = 6;

/// ONC RPC record-marking last-fragment flag (bit 31).
pub const RECORD_LAST_FRAG: u32 = 1 << 31;

/// Opaque RPC credential or verifier pair (`flavor` + `body`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpaqueAuth {
    /// Security flavor (`AUTH_NONE`, `AUTH_SYS`, or `RPCSEC_GSS`).
    pub flavor: u32,
    /// Raw flavor-specific body bytes.
    pub body: Vec<u8>,
}

impl OpaqueAuth {
    /// Constructs an empty `AUTH_NONE` credential/verifier.
    #[inline]
    pub const fn none() -> Self {
        Self {
            flavor: AUTH_NONE,
            body: Vec::new(),
        }
    }

    /// Encodes the auth pair into `enc`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        enc.write_u32(self.flavor);
        enc.write_opaque(&self.body)
    }

    /// Decodes an auth pair from `dec`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let flavor = dec.read_u32()?;
        let body = dec.read_opaque()?.to_vec();
        Ok(Self { flavor, body })
    }
}

/// Decoded `AUTH_SYS` (RFC 5531 Appendix A) Unix credential snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthSysCred {
    /// Caller timestamp stamp.
    pub stamp: u32,
    /// Client hostname (informational).
    pub machine_name: alloc::string::String,
    /// Caller numeric UID.
    pub uid: u32,
    /// Caller primary GID.
    pub gid: u32,
    /// Auxiliary GID list (bounded to 16 per RFC 5531).
    pub gids: Vec<u32>,
}

impl AuthSysCred {
    /// Encodes this credential into an [`OpaqueAuth`] body.
    pub fn to_opaque_auth(&self) -> Result<OpaqueAuth, NfsError> {
        if self.gids.len() > 16 {
            return Err(NfsError::InvalidArgument);
        }
        let mut enc = XdrEncoder::new();
        enc.write_u32(self.stamp);
        enc.write_str(&self.machine_name)?;
        enc.write_u32(self.uid);
        enc.write_u32(self.gid);
        enc.write_u32(self.gids.len() as u32);
        for &g in &self.gids {
            enc.write_u32(g);
        }
        Ok(OpaqueAuth {
            flavor: AUTH_SYS,
            body: enc.into_bytes(),
        })
    }

    /// Decodes an `AUTH_SYS` credential from raw body bytes.
    pub fn decode(body: &[u8]) -> Result<Self, NfsError> {
        let mut dec = XdrDecoder::new(body);
        let stamp = dec.read_u32()?;
        let machine_name = dec.read_string()?;
        let uid = dec.read_u32()?;
        let gid = dec.read_u32()?;
        let count = dec.read_u32()? as usize;
        if count > 16 {
            return Err(NfsError::LengthOverflow);
        }
        let mut gids = Vec::with_capacity(count);
        for _ in 0..count {
            gids.push(dec.read_u32()?);
        }
        dec.expect_finished()?;
        Ok(Self {
            stamp,
            machine_name,
            uid,
            gid,
            gids,
        })
    }
}

/// ONC RPC call header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RpcCallHeader {
    /// Transaction identifier matching reply `xid`.
    pub xid: u32,
    /// RPC program number (`NFS_PROGRAM`).
    pub prog: u32,
    /// Program version (`NFS_V3` or `NFS_V4`).
    pub vers: u32,
    /// Procedure number.
    pub proc_num: u32,
    /// Credential pair.
    pub cred: OpaqueAuth,
    /// Verifier pair.
    pub verf: OpaqueAuth,
}

impl RpcCallHeader {
    /// Encodes the call header into `enc`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        enc.write_u32(self.xid);
        enc.write_u32(MSG_CALL);
        enc.write_u32(RPC_VERSION);
        enc.write_u32(self.prog);
        enc.write_u32(self.vers);
        enc.write_u32(self.proc_num);
        self.cred.encode(enc)?;
        self.verf.encode(enc)
    }

    /// Decodes a call header from `dec`, validating `MSG_CALL` and `RPC_VERSION == 2`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let xid = dec.read_u32()?;
        if dec.read_u32()? != MSG_CALL {
            return Err(NfsError::InvalidRpcMessage);
        }
        if dec.read_u32()? != RPC_VERSION {
            return Err(NfsError::UnsupportedVersion);
        }
        let prog = dec.read_u32()?;
        let vers = dec.read_u32()?;
        let proc_num = dec.read_u32()?;
        let cred = OpaqueAuth::decode(dec)?;
        let verf = OpaqueAuth::decode(dec)?;
        Ok(Self {
            xid,
            prog,
            vers,
            proc_num,
            cred,
            verf,
        })
    }
}

/// ONC RPC reply accept status (`MSG_ACCEPTED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AcceptStat {
    /// RPC executed successfully.
    Success = 0,
    /// Program unavailable.
    ProgUnavail = 1,
    /// Program version mismatch.
    ProgMismatch = 2,
    /// Procedure unavailable.
    ProcUnavail = 3,
    /// Undecodable procedure arguments.
    GarbageArgs = 4,
}

/// Wraps an RPC message payload in a single TCP record-marking fragment (RFC 5531 section 11).
pub fn frame_record(payload: &[u8]) -> Result<Vec<u8>, NfsError> {
    let len = u32::try_from(payload.len()).map_err(|_| NfsError::LengthOverflow)?;
    if (len & RECORD_LAST_FRAG) != 0 {
        return Err(NfsError::LengthOverflow);
    }
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.extend_from_slice(&(len | RECORD_LAST_FRAG).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Unwraps a single last-fragment TCP record-marking frame.
pub fn unframe_record(frame: &[u8]) -> Result<&[u8], NfsError> {
    if frame.len() < 4 {
        return Err(NfsError::Truncated);
    }
    let hdr = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]);
    if (hdr & RECORD_LAST_FRAG) == 0 {
        return Err(NfsError::InvalidRpcMessage);
    }
    let len = (hdr & !RECORD_LAST_FRAG) as usize;
    let body = frame.get(4..).ok_or(NfsError::Truncated)?;
    if body.len() != len {
        return Err(NfsError::Truncated);
    }
    Ok(body)
}

/// Encodes an accepted RPC reply header (`MSG_REPLY`, `MSG_ACCEPTED`).
pub fn encode_reply_header(
    enc: &mut XdrEncoder,
    xid: u32,
    verf: &OpaqueAuth,
    accept_stat: AcceptStat,
) -> Result<(), NfsError> {
    enc.write_u32(xid);
    enc.write_u32(MSG_REPLY);
    enc.write_u32(0); // MSG_ACCEPTED
    verf.encode(enc)?;
    enc.write_u32(accept_stat as u32);
    Ok(())
}

/// Decodes an accepted RPC reply header returning `(xid, verf, accept_stat_raw)`.
pub fn decode_reply_header(dec: &mut XdrDecoder<'_>) -> Result<(u32, OpaqueAuth, u32), NfsError> {
    let xid = dec.read_u32()?;
    if dec.read_u32()? != MSG_REPLY {
        return Err(NfsError::InvalidRpcMessage);
    }
    let reply_stat = dec.read_u32()?;
    if reply_stat != 0 {
        return Err(NfsError::RpcDenied);
    }
    let verf = OpaqueAuth::decode(dec)?;
    let accept_stat = dec.read_u32()?;
    Ok((xid, verf, accept_stat))
}
