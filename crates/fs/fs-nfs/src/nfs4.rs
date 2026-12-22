//! RFC 7530 / 8881 NFSv4.x `COMPOUND` codecs and pure-safe client/server state
//! machine backed by [`ExportTable`] and `RPCSEC_GSS` replay/MIC checks.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use crate::kerberos::{
    GssService, MIC_TAG_LEN, ReplayCache, RpcGssCred, compute_mic, verify_mic, xor_privacy_stream,
};
use crate::rpc::{
    AUTH_SYS, AcceptStat, AuthSysCred, NFS_PROGRAM, NFS_V4, OpaqueAuth, RPCSEC_GSS, RpcCallHeader,
    decode_reply_header, encode_reply_header, frame_record, unframe_record,
};
use crate::xdr::{XdrDecoder, XdrEncoder};
use crate::zfs_interop::{ExportTable, normalize_and_confine_path, squash_credentials};
use crate::{NfsError, NfsStatus};

/// NFSv4 `COMPOUND` procedure number (`1`).
pub const NFSPROC4_COMPOUND: u32 = 1;
/// Maximum operations allowed inside one `COMPOUND` call (bounded anti-DoS).
pub const MAX_COMPOUND_OPS: usize = 32;

/// NFSv4 opcodes (RFC 7530 / RFC 8881).
pub const OP_CLOSE: u32 = 4;
/// `COMMIT` opcode (`5`).
pub const OP_COMMIT: u32 = 5;
/// `GETATTR` opcode (`9`).
pub const OP_GETATTR: u32 = 9;
/// `GETFH` opcode (`10`).
pub const OP_GETFH: u32 = 10;
/// `LOOKUP` opcode (`15`).
pub const OP_LOOKUP: u32 = 15;
/// `OPEN` opcode (`18`).
pub const OP_OPEN: u32 = 18;
/// `PUTFH` opcode (`22`).
pub const OP_PUTFH: u32 = 22;
/// `PUTROOTFH` opcode (`24`).
pub const OP_PUTROOTFH: u32 = 24;
/// `READ` opcode (`25`).
pub const OP_READ: u32 = 25;
/// `WRITE` opcode (`38`).
pub const OP_WRITE: u32 = 38;
/// `SEQUENCE` opcode (`53`, NFSv4.1).
pub const OP_SEQUENCE: u32 = 53;

/// `OPEN4_SHARE_ACCESS_READ` bit.
pub const OPEN4_SHARE_ACCESS_READ: u32 = 1;
/// `OPEN4_SHARE_ACCESS_WRITE` bit.
pub const OPEN4_SHARE_ACCESS_WRITE: u32 = 2;

/// NFSv4 `stateid4` (monotonically increasing `seqid` + 12-byte opaque identifier).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateId {
    /// Sequence identifier (`>= 1` for active server-issued stateids).
    pub seqid: u32,
    /// Opaque handle identifier (`other`).
    pub other: [u8; 12],
}

impl StateId {
    /// Encodes `stateid4`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        enc.write_u32(self.seqid);
        enc.write_fixed_opaque(&self.other)
    }

    /// Decodes `stateid4`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let seqid = dec.read_u32()?;
        let bytes = dec.read_fixed_opaque(12)?;
        let other: [u8; 12] = bytes.try_into().map_err(|_| NfsError::Truncated)?;
        Ok(Self { seqid, other })
    }
}

/// Supported NFSv4.x `COMPOUND` operation requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Nfs4Op {
    /// Sets current filehandle to the pseudo-root (`/`).
    PutRootFh,
    /// Sets current filehandle to an explicit opaque handle.
    PutFh(Vec<u8>),
    /// Returns the current filehandle.
    GetFh,
    /// Resolves a path component relative to the current filehandle.
    Lookup(String),
    /// Queries basic metadata (size, read-only flag, owner UID/GID).
    GetAttr,
    /// Opens the file at the current filehandle for read and/or write.
    Open {
        /// `OPEN4_SHARE_ACCESS_*` bitmask.
        share_access: u32,
    },
    /// Reads up to `count` bytes from `offset` using `stateid`.
    Read {
        /// Open stateid.
        stateid: StateId,
        /// Byte offset.
        offset: u64,
        /// Maximum bytes to read.
        count: u32,
    },
    /// Writes `data` at `offset` using `stateid`.
    Write {
        /// Open stateid.
        stateid: StateId,
        /// Byte offset.
        offset: u64,
        /// Payload bytes.
        data: Vec<u8>,
    },
    /// Commits pending unstable writes on the current filehandle.
    Commit {
        /// Starting byte offset.
        offset: u64,
        /// Byte count (`0` means entire file).
        count: u32,
    },
    /// Closes an open `stateid`.
    Close {
        /// Open stateid to close.
        stateid: StateId,
    },
    /// NFSv4.1 `SEQUENCE` session slot check.
    Sequence {
        /// 16-byte session identifier.
        session_id: [u8; 16],
        /// Monotonic slot sequence number.
        seqid: u32,
        /// Slot index.
        slotid: u32,
    },
}

impl Nfs4Op {
    /// Encodes a single NFSv4 operation into `enc`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        match self {
            Self::PutRootFh => {
                enc.write_u32(OP_PUTROOTFH);
                Ok(())
            }
            Self::PutFh(fh) => {
                enc.write_u32(OP_PUTFH);
                enc.write_opaque(fh)
            }
            Self::GetFh => {
                enc.write_u32(OP_GETFH);
                Ok(())
            }
            Self::Lookup(name) => {
                enc.write_u32(OP_LOOKUP);
                enc.write_str(name)
            }
            Self::GetAttr => {
                enc.write_u32(OP_GETATTR);
                Ok(())
            }
            Self::Open { share_access } => {
                enc.write_u32(OP_OPEN);
                enc.write_u32(*share_access);
                Ok(())
            }
            Self::Read {
                stateid,
                offset,
                count,
            } => {
                enc.write_u32(OP_READ);
                stateid.encode(enc)?;
                enc.write_u64(*offset);
                enc.write_u32(*count);
                Ok(())
            }
            Self::Write {
                stateid,
                offset,
                data,
            } => {
                enc.write_u32(OP_WRITE);
                stateid.encode(enc)?;
                enc.write_u64(*offset);
                enc.write_opaque(data)
            }
            Self::Commit { offset, count } => {
                enc.write_u32(OP_COMMIT);
                enc.write_u64(*offset);
                enc.write_u32(*count);
                Ok(())
            }
            Self::Close { stateid } => {
                enc.write_u32(OP_CLOSE);
                stateid.encode(enc)
            }
            Self::Sequence {
                session_id,
                seqid,
                slotid,
            } => {
                enc.write_u32(OP_SEQUENCE);
                enc.write_fixed_opaque(session_id)?;
                enc.write_u32(*seqid);
                enc.write_u32(*slotid);
                Ok(())
            }
        }
    }

    /// Decodes a single NFSv4 operation from `dec`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        match dec.read_u32()? {
            OP_PUTROOTFH => Ok(Self::PutRootFh),
            OP_PUTFH => Ok(Self::PutFh(dec.read_opaque()?.to_vec())),
            OP_GETFH => Ok(Self::GetFh),
            OP_LOOKUP => Ok(Self::Lookup(dec.read_string()?)),
            OP_GETATTR => Ok(Self::GetAttr),
            OP_OPEN => Ok(Self::Open {
                share_access: dec.read_u32()?,
            }),
            OP_READ => Ok(Self::Read {
                stateid: StateId::decode(dec)?,
                offset: dec.read_u64()?,
                count: dec.read_u32()?,
            }),
            OP_WRITE => Ok(Self::Write {
                stateid: StateId::decode(dec)?,
                offset: dec.read_u64()?,
                data: dec.read_opaque()?.to_vec(),
            }),
            OP_COMMIT => Ok(Self::Commit {
                offset: dec.read_u64()?,
                count: dec.read_u32()?,
            }),
            OP_CLOSE => Ok(Self::Close {
                stateid: StateId::decode(dec)?,
            }),
            OP_SEQUENCE => {
                let raw = dec.read_fixed_opaque(16)?;
                let session_id: [u8; 16] = raw.try_into().map_err(|_| NfsError::Truncated)?;
                Ok(Self::Sequence {
                    session_id,
                    seqid: dec.read_u32()?,
                    slotid: dec.read_u32()?,
                })
            }
            _ => Err(NfsError::InvalidRpcMessage),
        }
    }
}

/// Per-operation result inside an NFSv4 `COMPOUND` reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Nfs4OpResult {
    /// `PUTROOTFH` status.
    PutRootFh(NfsStatus),
    /// `PUTFH` status.
    PutFh(NfsStatus),
    /// `GETFH` status and opaque filehandle.
    GetFh {
        /// Status code.
        status: NfsStatus,
        /// Current filehandle bytes on `Ok`.
        fh: Vec<u8>,
    },
    /// `LOOKUP` status.
    Lookup(NfsStatus),
    /// `GETATTR` status and snapshot metadata.
    GetAttr {
        /// Status code.
        status: NfsStatus,
        /// File byte size.
        size: u64,
        /// `true` for read-only export or `.zfs/snapshot/*`.
        read_only: bool,
        /// Effective owner UID after export squashing.
        uid: u32,
        /// Effective owner GID after export squashing.
        gid: u32,
    },
    /// `OPEN` status and allocated `stateid`.
    Open {
        /// Status code.
        status: NfsStatus,
        /// Server-issued `stateid` on `Ok`.
        stateid: Option<StateId>,
    },
    /// `READ` status, EOF flag, and bytes.
    Read {
        /// Status code.
        status: NfsStatus,
        /// `true` if EOF was reached.
        eof: bool,
        /// Returned data bytes.
        data: Vec<u8>,
    },
    /// `WRITE` status and bytes written.
    Write {
        /// Status code.
        status: NfsStatus,
        /// Bytes written.
        count: u32,
    },
    /// `COMMIT` status.
    Commit(NfsStatus),
    /// `CLOSE` status.
    Close(NfsStatus),
    /// `SEQUENCE` status.
    Sequence(NfsStatus),
}

impl Nfs4OpResult {
    /// Returns the status code carried by this operation result.
    pub const fn status(&self) -> NfsStatus {
        match self {
            Self::PutRootFh(s)
            | Self::PutFh(s)
            | Self::Lookup(s)
            | Self::Commit(s)
            | Self::Close(s)
            | Self::Sequence(s) => *s,
            Self::GetFh { status, .. }
            | Self::GetAttr { status, .. }
            | Self::Open { status, .. }
            | Self::Read { status, .. }
            | Self::Write { status, .. } => *status,
        }
    }

    /// Encodes this operation result into `enc`.
    pub fn encode(&self, enc: &mut XdrEncoder) -> Result<(), NfsError> {
        match self {
            Self::PutRootFh(s) => {
                enc.write_u32(OP_PUTROOTFH);
                enc.write_u32(*s as u32);
            }
            Self::PutFh(s) => {
                enc.write_u32(OP_PUTFH);
                enc.write_u32(*s as u32);
            }
            Self::GetFh { status, fh } => {
                enc.write_u32(OP_GETFH);
                enc.write_u32(*status as u32);
                if *status == NfsStatus::Ok {
                    enc.write_opaque(fh)?;
                }
            }
            Self::Lookup(s) => {
                enc.write_u32(OP_LOOKUP);
                enc.write_u32(*s as u32);
            }
            Self::GetAttr {
                status,
                size,
                read_only,
                uid,
                gid,
            } => {
                enc.write_u32(OP_GETATTR);
                enc.write_u32(*status as u32);
                if *status == NfsStatus::Ok {
                    enc.write_u64(*size);
                    enc.write_bool(*read_only);
                    enc.write_u32(*uid);
                    enc.write_u32(*gid);
                }
            }
            Self::Open { status, stateid } => {
                enc.write_u32(OP_OPEN);
                enc.write_u32(*status as u32);
                if *status == NfsStatus::Ok
                    && let Some(sid) = stateid
                {
                    sid.encode(enc)?;
                }
            }
            Self::Read { status, eof, data } => {
                enc.write_u32(OP_READ);
                enc.write_u32(*status as u32);
                if *status == NfsStatus::Ok {
                    enc.write_bool(*eof);
                    enc.write_opaque(data)?;
                }
            }
            Self::Write { status, count } => {
                enc.write_u32(OP_WRITE);
                enc.write_u32(*status as u32);
                if *status == NfsStatus::Ok {
                    enc.write_u32(*count);
                }
            }
            Self::Commit(s) => {
                enc.write_u32(OP_COMMIT);
                enc.write_u32(*s as u32);
            }
            Self::Close(s) => {
                enc.write_u32(OP_CLOSE);
                enc.write_u32(*s as u32);
            }
            Self::Sequence(s) => {
                enc.write_u32(OP_SEQUENCE);
                enc.write_u32(*s as u32);
            }
        }
        Ok(())
    }

    /// Decodes a single operation result from `dec`.
    pub fn decode(dec: &mut XdrDecoder<'_>) -> Result<Self, NfsError> {
        let op = dec.read_u32()?;
        let status = NfsStatus::from_u32(dec.read_u32()?)?;
        match op {
            OP_PUTROOTFH => Ok(Self::PutRootFh(status)),
            OP_PUTFH => Ok(Self::PutFh(status)),
            OP_GETFH => {
                let fh = if status == NfsStatus::Ok {
                    dec.read_opaque()?.to_vec()
                } else {
                    Vec::new()
                };
                Ok(Self::GetFh { status, fh })
            }
            OP_LOOKUP => Ok(Self::Lookup(status)),
            OP_GETATTR => {
                if status == NfsStatus::Ok {
                    Ok(Self::GetAttr {
                        status,
                        size: dec.read_u64()?,
                        read_only: dec.read_bool()?,
                        uid: dec.read_u32()?,
                        gid: dec.read_u32()?,
                    })
                } else {
                    Ok(Self::GetAttr {
                        status,
                        size: 0,
                        read_only: false,
                        uid: 0,
                        gid: 0,
                    })
                }
            }
            OP_OPEN => {
                let stateid = if status == NfsStatus::Ok {
                    Some(StateId::decode(dec)?)
                } else {
                    None
                };
                Ok(Self::Open { status, stateid })
            }
            OP_READ => {
                if status == NfsStatus::Ok {
                    let eof = dec.read_bool()?;
                    let data = dec.read_opaque()?.to_vec();
                    Ok(Self::Read { status, eof, data })
                } else {
                    Ok(Self::Read {
                        status,
                        eof: false,
                        data: Vec::new(),
                    })
                }
            }
            OP_WRITE => {
                let count = if status == NfsStatus::Ok {
                    dec.read_u32()?
                } else {
                    0
                };
                Ok(Self::Write { status, count })
            }
            OP_COMMIT => Ok(Self::Commit(status)),
            OP_CLOSE => Ok(Self::Close(status)),
            OP_SEQUENCE => Ok(Self::Sequence(status)),
            _ => Err(NfsError::InvalidRpcMessage),
        }
    }
}

/// Encodes `COMPOUND4args`.
pub fn encode_compound_args(
    enc: &mut XdrEncoder,
    minorversion: u32,
    ops: &[Nfs4Op],
) -> Result<(), NfsError> {
    if ops.len() > MAX_COMPOUND_OPS {
        return Err(NfsError::LengthOverflow);
    }
    enc.write_str("")?; // tag
    enc.write_u32(minorversion);
    enc.write_u32(ops.len() as u32);
    for op in ops {
        op.encode(enc)?;
    }
    Ok(())
}

/// Decodes `COMPOUND4args` returning `(minorversion, ops)`.
pub fn decode_compound_args(dec: &mut XdrDecoder<'_>) -> Result<(u32, Vec<Nfs4Op>), NfsError> {
    let _tag = dec.read_string()?;
    let minorversion = dec.read_u32()?;
    let count = dec.read_u32()? as usize;
    if count > MAX_COMPOUND_OPS {
        return Err(NfsError::LengthOverflow);
    }
    let mut ops = Vec::with_capacity(count);
    for _ in 0..count {
        ops.push(Nfs4Op::decode(dec)?);
    }
    Ok((minorversion, ops))
}

/// Decoded `COMPOUND4res`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompoundReply {
    /// Transaction ID echoed from the call.
    pub xid: u32,
    /// Overall compound status (last executed op status).
    pub status: NfsStatus,
    /// Executed operation results in order.
    pub results: Vec<Nfs4OpResult>,
}

/// Pure-safe NFSv4.x client framing `COMPOUND` calls over ONC RPC / `RPCSEC_GSS`.
#[derive(Clone, Debug, Default)]
pub struct Nfs4Client {
    next_gss_seq: u32,
}

impl Nfs4Client {
    /// Creates a new NFSv4 client.
    #[inline]
    pub const fn new() -> Self {
        Self { next_gss_seq: 1 }
    }

    /// Encodes an `AUTH_SYS`-authenticated `COMPOUND` call framed as a TCP RPC record.
    pub fn encode_compound_sys(
        &self,
        xid: u32,
        minorversion: u32,
        uid: u32,
        gid: u32,
        ops: &[Nfs4Op],
    ) -> Result<Vec<u8>, NfsError> {
        let cred = AuthSysCred {
            stamp: xid,
            machine_name: String::from("elysia-client"),
            uid,
            gid,
            gids: Vec::new(),
        }
        .to_opaque_auth()?;
        let hdr = RpcCallHeader {
            xid,
            prog: NFS_PROGRAM,
            vers: NFS_V4,
            proc_num: NFSPROC4_COMPOUND,
            cred,
            verf: OpaqueAuth::none(),
        };
        let mut enc = XdrEncoder::new();
        hdr.encode(&mut enc)?;
        encode_compound_args(&mut enc, minorversion, ops)?;
        frame_record(enc.as_bytes())
    }

    /// Encodes a Kerberos `RPCSEC_GSS` (`krb5`/`krb5i`/`krb5p`) `COMPOUND` call.
    pub fn encode_compound_gss(
        &mut self,
        xid: u32,
        minorversion: u32,
        service: GssService,
        handle: &[u8],
        session_key: &[u8; 32],
        ops: &[Nfs4Op],
    ) -> Result<Vec<u8>, NfsError> {
        let seq_num = self.next_gss_seq;
        self.next_gss_seq = self
            .next_gss_seq
            .checked_add(1)
            .ok_or(NfsError::InvalidSequence)?;
        let gss_cred = RpcGssCred {
            gss_proc: 0,
            seq_num,
            service,
            handle: handle.to_vec(),
        };
        let cred = gss_cred.to_opaque_auth()?;
        let mut body_enc = XdrEncoder::new();
        encode_compound_args(&mut body_enc, minorversion, ops)?;
        let mut body_bytes = body_enc.into_bytes();

        let verf_mic = compute_mic(session_key, seq_num, &cred.body);
        let verf = OpaqueAuth {
            flavor: RPCSEC_GSS,
            body: verf_mic.to_vec(),
        };
        let hdr = RpcCallHeader {
            xid,
            prog: NFS_PROGRAM,
            vers: NFS_V4,
            proc_num: NFSPROC4_COMPOUND,
            cred,
            verf,
        };
        let mut enc = XdrEncoder::new();
        hdr.encode(&mut enc)?;

        match service {
            GssService::None => {
                enc.write_opaque(&body_bytes)?;
            }
            GssService::Integrity => {
                let tag = compute_mic(session_key, seq_num, &body_bytes);
                enc.write_opaque(&body_bytes)?;
                enc.write_fixed_opaque(&tag)?;
            }
            GssService::Privacy => {
                xor_privacy_stream(session_key, seq_num, &mut body_bytes);
                let tag = compute_mic(session_key, seq_num, &body_bytes);
                enc.write_opaque(&body_bytes)?;
                enc.write_fixed_opaque(&tag)?;
            }
        }
        frame_record(enc.as_bytes())
    }

    /// Decodes a framed `COMPOUND` reply produced by [`Nfs4Server`].
    pub fn decode_compound_reply(&self, frame: &[u8]) -> Result<CompoundReply, NfsError> {
        let payload = unframe_record(frame)?;
        let mut dec = XdrDecoder::new(payload);
        let (xid, _verf, accept_stat) = decode_reply_header(&mut dec)?;
        if accept_stat != AcceptStat::Success as u32 {
            return Err(NfsError::InvalidRpcMessage);
        }
        let status = NfsStatus::from_u32(dec.read_u32()?)?;
        let _tag = dec.read_string()?;
        let count = dec.read_u32()? as usize;
        if count > MAX_COMPOUND_OPS {
            return Err(NfsError::LengthOverflow);
        }
        let mut results = Vec::with_capacity(count);
        for _ in 0..count {
            results.push(Nfs4OpResult::decode(&mut dec)?);
        }
        dec.expect_finished()?;
        Ok(CompoundReply {
            xid,
            status,
            results,
        })
    }
}

/// Checks NFSv4 current-FH requirement, minimum `RPCSEC_GSS` flavor, export
/// confinement, and read-only / snapshot write policy for an `OPEN` request.
pub(crate) fn check_open_policy(
    has_fh: bool,
    export: Option<&crate::zfs_interop::ExportEntry>,
    rel_path: &str,
    share_access: u32,
    gss_level: Option<GssService>,
) -> Result<bool, NfsStatus> {
    if !has_fh {
        return Err(NfsStatus::NoFileHandle);
    }
    let Some(export) = export else {
        return Err(NfsStatus::NoEnt);
    };
    if let Some(required) = export.min_gss {
        let ok = gss_level.is_some_and(|lvl| lvl.satisfies(required));
        if !ok {
            return Err(NfsStatus::WrongSec);
        }
    }
    let is_write = (share_access & OPEN4_SHARE_ACCESS_WRITE) != 0;
    if let Err(err) = export.authorize_path(rel_path, is_write) {
        return Err(match err {
            NfsError::ReadOnlyExport => NfsStatus::Rofs,
            _ => NfsStatus::Access,
        });
    }
    Ok(is_write)
}

/// Active open file state stored by [`Nfs4Server`].
#[derive(Clone, Debug)]
struct OpenState {
    path: String,
    share_access: u32,
    seqid: u32,
    dirty: bool,
}

/// Established `RPCSEC_GSS` session context registered on [`Nfs4Server`].
#[derive(Clone, Debug)]
pub struct GssServerContext {
    /// Context handle bytes matched against incoming `RpcGssCred::handle`.
    pub handle: Vec<u8>,
    /// Shared session key for MIC and privacy framing.
    pub session_key: [u8; 32],
    /// Mapped caller UID.
    pub uid: u32,
    /// Mapped caller GID.
    pub gid: u32,
    /// Negotiated security level.
    pub service: GssService,
    /// Sliding-window replay cache preventing replayed `seq_num` values.
    pub replay: ReplayCache<64>,
}

/// Pure-safe in-memory NFSv4.x server backed by [`ExportTable`].
#[derive(Clone, Debug)]
pub struct Nfs4Server {
    exports: ExportTable,
    files: BTreeMap<String, (Vec<u8>, u32, u32)>,
    snapshots: BTreeMap<String, Vec<u8>>,
    open_states: BTreeMap<[u8; 12], OpenState>,
    next_state_id: u64,
    gss_contexts: Vec<GssServerContext>,
    slot_seqids: BTreeMap<([u8; 16], u32), u32>,
}

impl Nfs4Server {
    /// Creates a new NFSv4.x server exporting `exports`.
    pub fn new(exports: ExportTable) -> Self {
        Self {
            exports,
            files: BTreeMap::new(),
            snapshots: BTreeMap::new(),
            open_states: BTreeMap::new(),
            next_state_id: 1,
            gss_contexts: Vec::new(),
            slot_seqids: BTreeMap::new(),
        }
    }

    /// Installs an established `RPCSEC_GSS` context.
    pub fn register_gss_context(&mut self, ctx: GssServerContext) {
        self.gss_contexts.push(ctx);
    }

    /// Seeds a read-only `.zfs/snapshot/<snap>/<file>` entry under `export_path`.
    pub fn seed_snapshot_file(&mut self, export_path: &str, relative_path: &str, content: Vec<u8>) {
        let key = alloc::format!("{}/{}", export_path.trim_end_matches('/'), relative_path);
        self.snapshots.insert(key, content);
    }

    /// Processes a single TCP record-marked ONC RPC frame and returns a framed reply.
    pub fn handle_rpc_frame(&mut self, frame: &[u8]) -> Result<Vec<u8>, NfsError> {
        let payload = unframe_record(frame)?;
        let mut dec = XdrDecoder::new(payload);
        let hdr = RpcCallHeader::decode(&mut dec)?;
        if hdr.prog != NFS_PROGRAM || hdr.vers != NFS_V4 || hdr.proc_num != NFSPROC4_COMPOUND {
            return Err(NfsError::UnsupportedVersion);
        }

        let (caller_uid, caller_gid, gss_level, minorversion, ops) = match hdr.cred.flavor {
            AUTH_SYS => {
                let cred = AuthSysCred::decode(&hdr.cred.body)?;
                let (mv, ops) = decode_compound_args(&mut dec)?;
                dec.expect_finished()?;
                (cred.uid, cred.gid, None, mv, ops)
            }
            RPCSEC_GSS => {
                let gss = RpcGssCred::decode(&hdr.cred)?;
                let ctx = self
                    .gss_contexts
                    .iter_mut()
                    .find(|c| c.handle == gss.handle)
                    .ok_or(NfsError::InvalidGssCred)?;
                if !ctx.service.satisfies(gss.service) {
                    return Err(NfsError::InvalidGssCred);
                }
                verify_mic(&ctx.session_key, gss.seq_num, &hdr.cred.body, &hdr.verf)?;
                ctx.replay.check_and_record(gss.seq_num)?;

                let mut body = dec.read_opaque()?.to_vec();
                match gss.service {
                    GssService::None => {}
                    GssService::Integrity => {
                        let tag = dec.read_fixed_opaque(MIC_TAG_LEN)?;
                        let expected = compute_mic(&ctx.session_key, gss.seq_num, &body);
                        if !crate::kerberos::ct_eq_mic(tag, &expected) {
                            return Err(NfsError::BadIntegrityTag);
                        }
                    }
                    GssService::Privacy => {
                        let tag = dec.read_fixed_opaque(MIC_TAG_LEN)?;
                        let expected = compute_mic(&ctx.session_key, gss.seq_num, &body);
                        if !crate::kerberos::ct_eq_mic(tag, &expected) {
                            return Err(NfsError::BadIntegrityTag);
                        }
                        xor_privacy_stream(&ctx.session_key, gss.seq_num, &mut body);
                    }
                }
                dec.expect_finished()?;
                let mut body_dec = XdrDecoder::new(&body);
                let (mv, ops) = decode_compound_args(&mut body_dec)?;
                body_dec.expect_finished()?;
                (ctx.uid, ctx.gid, Some(gss.service), mv, ops)
            }
            _ => return Err(NfsError::RpcDenied),
        };

        let (overall_status, results) =
            self.execute_compound(minorversion, caller_uid, caller_gid, gss_level, &ops);

        let mut enc = XdrEncoder::new();
        encode_reply_header(&mut enc, hdr.xid, &OpaqueAuth::none(), AcceptStat::Success)?;
        enc.write_u32(overall_status as u32);
        enc.write_str("")?;
        enc.write_u32(results.len() as u32);
        for res in &results {
            res.encode(&mut enc)?;
        }
        frame_record(enc.as_bytes())
    }

    /// Executes a sequence of NFSv4 `COMPOUND` operations directly against server state.
    pub fn execute_compound(
        &mut self,
        minorversion: u32,
        raw_uid: u32,
        raw_gid: u32,
        gss_level: Option<GssService>,
        ops: &[Nfs4Op],
    ) -> (NfsStatus, Vec<Nfs4OpResult>) {
        if minorversion > 2 {
            return (NfsStatus::MinorVersMismatch, Vec::new());
        }
        let mut current_fh: Option<String> = None;
        let mut results = Vec::with_capacity(ops.len());
        let mut last_status = NfsStatus::Ok;

        for op in ops {
            let res = self.exec_one_op(op, &mut current_fh, raw_uid, raw_gid, gss_level);
            last_status = res.status();
            results.push(res);
            if last_status != NfsStatus::Ok {
                break;
            }
        }
        (last_status, results)
    }

    fn resolve_export<'a, 'b>(
        &'a self,
        full_path: &'b str,
    ) -> Option<(&'a crate::zfs_interop::ExportEntry, &'b str)> {
        if full_path == "/" {
            return None;
        }
        let mut best: Option<(&crate::zfs_interop::ExportEntry, &str)> = None;
        for entry in self.exports.entries() {
            let ep = entry.export_path.trim_end_matches('/');
            if full_path == ep {
                return Some((entry, ""));
            }
            if let Some(rest) = full_path.strip_prefix(ep)
                && let Some(rel) = rest.strip_prefix('/')
            {
                best = Some((entry, rel));
            }
        }
        best
    }

    fn exec_one_op(
        &mut self,
        op: &Nfs4Op,
        current_fh: &mut Option<String>,
        raw_uid: u32,
        raw_gid: u32,
        gss_level: Option<GssService>,
    ) -> Nfs4OpResult {
        match op {
            Nfs4Op::PutRootFh => {
                *current_fh = Some(String::from("/"));
                Nfs4OpResult::PutRootFh(NfsStatus::Ok)
            }
            Nfs4Op::PutFh(fh) => match core::str::from_utf8(fh) {
                Ok(s) if s.starts_with('/') => {
                    *current_fh = Some(String::from(s));
                    Nfs4OpResult::PutFh(NfsStatus::Ok)
                }
                _ => Nfs4OpResult::PutFh(NfsStatus::Inval),
            },
            Nfs4Op::GetFh => match current_fh.as_ref() {
                Some(fh) => Nfs4OpResult::GetFh {
                    status: NfsStatus::Ok,
                    fh: fh.as_bytes().to_vec(),
                },
                None => Nfs4OpResult::GetFh {
                    status: NfsStatus::NoFileHandle,
                    fh: Vec::new(),
                },
            },
            Nfs4Op::Sequence {
                session_id,
                seqid,
                slotid,
            } => {
                let key = (*session_id, *slotid);
                if let Some(&prev) = self.slot_seqids.get(&key)
                    && *seqid <= prev
                {
                    return Nfs4OpResult::Sequence(NfsStatus::BadSeqId);
                }
                self.slot_seqids.insert(key, *seqid);
                Nfs4OpResult::Sequence(NfsStatus::Ok)
            }
            Nfs4Op::Lookup(name) => {
                let Some(base) = current_fh.clone() else {
                    return Nfs4OpResult::Lookup(NfsStatus::NoFileHandle);
                };
                if base == "/" {
                    let candidate = alloc::format!("/{}", name.trim_start_matches('/'));
                    let Ok(confined) = normalize_and_confine_path(&candidate) else {
                        return Nfs4OpResult::Lookup(NfsStatus::Access);
                    };
                    let full = alloc::format!("/{}", confined.relative);
                    if self.resolve_export(&full).is_none() {
                        return Nfs4OpResult::Lookup(NfsStatus::NoEnt);
                    }
                    *current_fh = Some(full);
                    return Nfs4OpResult::Lookup(NfsStatus::Ok);
                }
                let Some((export, rel_base)) = self.resolve_export(&base) else {
                    return Nfs4OpResult::Lookup(NfsStatus::NoEnt);
                };
                let joined = if rel_base.is_empty() {
                    name.clone()
                } else {
                    alloc::format!("{}/{}", rel_base, name)
                };
                let Ok(confined) = export.authorize_path(&joined, false) else {
                    return Nfs4OpResult::Lookup(NfsStatus::Access);
                };
                let next = if confined.relative.is_empty() {
                    export.export_path.clone()
                } else {
                    alloc::format!(
                        "{}/{}",
                        export.export_path.trim_end_matches('/'),
                        confined.relative
                    )
                };
                *current_fh = Some(next);
                Nfs4OpResult::Lookup(NfsStatus::Ok)
            }
            Nfs4Op::GetAttr => {
                let Some(fh) = current_fh.clone() else {
                    return Nfs4OpResult::GetAttr {
                        status: NfsStatus::NoFileHandle,
                        size: 0,
                        read_only: false,
                        uid: 0,
                        gid: 0,
                    };
                };
                let Some((export, rel)) = self.resolve_export(&fh) else {
                    return Nfs4OpResult::GetAttr {
                        status: NfsStatus::NoEnt,
                        size: 0,
                        read_only: true,
                        uid: 0,
                        gid: 0,
                    };
                };
                let Ok(confined) = export.authorize_path(rel, false) else {
                    return Nfs4OpResult::GetAttr {
                        status: NfsStatus::Access,
                        size: 0,
                        read_only: true,
                        uid: 0,
                        gid: 0,
                    };
                };
                let (sq_uid, sq_gid) = squash_credentials(raw_uid, raw_gid, export.squash);
                if confined.is_snapshot {
                    let size = self.snapshots.get(&fh).map_or(0, |b| b.len() as u64);
                    return Nfs4OpResult::GetAttr {
                        status: NfsStatus::Ok,
                        size,
                        read_only: true,
                        uid: sq_uid,
                        gid: sq_gid,
                    };
                }
                let (size, uid, gid) = match self.files.get(&fh) {
                    Some((data, u, g)) => (data.len() as u64, *u, *g),
                    None => (0, sq_uid, sq_gid),
                };
                Nfs4OpResult::GetAttr {
                    status: NfsStatus::Ok,
                    size,
                    read_only: export.read_only,
                    uid,
                    gid,
                }
            }
            Nfs4Op::Open { share_access } => {
                let Some(fh) = current_fh.clone() else {
                    return Nfs4OpResult::Open {
                        status: NfsStatus::NoFileHandle,
                        stateid: None,
                    };
                };
                let resolved = self.resolve_export(&fh);
                let (export, rel) = match resolved {
                    Some((e, r)) => (Some(e), r),
                    None => (None, ""),
                };
                let is_write = match check_open_policy(true, export, rel, *share_access, gss_level)
                {
                    Ok(w) => w,
                    Err(status) => {
                        return Nfs4OpResult::Open {
                            status,
                            stateid: None,
                        };
                    }
                };
                let Some((export, _)) = resolved else {
                    return Nfs4OpResult::Open {
                        status: NfsStatus::NoEnt,
                        stateid: None,
                    };
                };
                let (uid, gid) = squash_credentials(raw_uid, raw_gid, export.squash);
                if is_write {
                    self.files
                        .entry(fh.clone())
                        .or_insert((Vec::new(), uid, gid));
                }
                let id_num = self.next_state_id;
                self.next_state_id = self.next_state_id.saturating_add(1);
                let mut other = [0u8; 12];
                other[..8].copy_from_slice(&id_num.to_le_bytes());
                let sid = StateId { seqid: 1, other };
                self.open_states.insert(
                    other,
                    OpenState {
                        path: fh,
                        share_access: *share_access,
                        seqid: 1,
                        dirty: false,
                    },
                );
                Nfs4OpResult::Open {
                    status: NfsStatus::Ok,
                    stateid: Some(sid),
                }
            }
            Nfs4Op::Read {
                stateid,
                offset,
                count,
            } => {
                let Some(fh) = current_fh.clone() else {
                    return Nfs4OpResult::Read {
                        status: NfsStatus::NoFileHandle,
                        eof: false,
                        data: Vec::new(),
                    };
                };
                let Some(st) = self.open_states.get(&stateid.other) else {
                    return Nfs4OpResult::Read {
                        status: NfsStatus::BadStateId,
                        eof: false,
                        data: Vec::new(),
                    };
                };
                if st.path != fh || st.seqid != stateid.seqid {
                    return Nfs4OpResult::Read {
                        status: NfsStatus::BadStateId,
                        eof: false,
                        data: Vec::new(),
                    };
                }
                let bytes = self
                    .snapshots
                    .get(&fh)
                    .or_else(|| self.files.get(&fh).map(|(b, _, _)| b));
                let Some(data) = bytes else {
                    return Nfs4OpResult::Read {
                        status: NfsStatus::NoEnt,
                        eof: false,
                        data: Vec::new(),
                    };
                };
                let start = (*offset as usize).min(data.len());
                let end = start.saturating_add(*count as usize).min(data.len());
                Nfs4OpResult::Read {
                    status: NfsStatus::Ok,
                    eof: end >= data.len(),
                    data: data[start..end].to_vec(),
                }
            }
            Nfs4Op::Write {
                stateid,
                offset,
                data,
            } => {
                let Some(fh) = current_fh.clone() else {
                    return Nfs4OpResult::Write {
                        status: NfsStatus::NoFileHandle,
                        count: 0,
                    };
                };
                let Some(st) = self.open_states.get_mut(&stateid.other) else {
                    return Nfs4OpResult::Write {
                        status: NfsStatus::BadStateId,
                        count: 0,
                    };
                };
                if st.path != fh || st.seqid != stateid.seqid {
                    return Nfs4OpResult::Write {
                        status: NfsStatus::BadStateId,
                        count: 0,
                    };
                }
                if (st.share_access & OPEN4_SHARE_ACCESS_WRITE) == 0 {
                    return Nfs4OpResult::Write {
                        status: NfsStatus::Access,
                        count: 0,
                    };
                }
                let Some((buf, _, _)) = self.files.get_mut(&fh) else {
                    return Nfs4OpResult::Write {
                        status: NfsStatus::Rofs,
                        count: 0,
                    };
                };
                let start = *offset as usize;
                let end = start.saturating_add(data.len());
                if end > buf.len() {
                    buf.resize(end, 0);
                }
                buf[start..end].copy_from_slice(data);
                st.dirty = true;
                Nfs4OpResult::Write {
                    status: NfsStatus::Ok,
                    count: data.len() as u32,
                }
            }
            Nfs4Op::Commit { .. } => {
                let Some(fh) = current_fh.as_ref() else {
                    return Nfs4OpResult::Commit(NfsStatus::NoFileHandle);
                };
                for st in self.open_states.values_mut() {
                    if st.path == *fh {
                        st.dirty = false;
                    }
                }
                Nfs4OpResult::Commit(NfsStatus::Ok)
            }
            Nfs4Op::Close { stateid } => {
                let Some(st) = self.open_states.get(&stateid.other) else {
                    return Nfs4OpResult::Close(NfsStatus::BadStateId);
                };
                if st.seqid != stateid.seqid {
                    return Nfs4OpResult::Close(NfsStatus::BadStateId);
                }
                self.open_states.remove(&stateid.other);
                Nfs4OpResult::Close(NfsStatus::Ok)
            }
        }
    }
}
