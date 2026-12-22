//! Pure-safe `#![no_std]` (`alloc`) NFSv3/v4.x client and server, Kerberos 5 /
//! `RPCSEC_GSS` authenticator and replay cache, and `elysia-zfs` export interop
//! crate for Elysia.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod kerberos;
pub mod nfs3;
pub mod nfs4;
pub mod rpc;
pub mod xdr;
pub mod zfs_interop;

#[cfg(kani)]
mod kani_proofs;

pub use kerberos::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, GssService, Krb5Authenticator, Krb5Principal, MIC_TAG_LEN,
    RPCSEC_GSS_MAXSEQ, ReplayCache, RpcGssCred, compute_mic, ct_eq_mic, verify_mic,
    xor_privacy_stream,
};
pub use nfs4::{MAX_COMPOUND_OPS, Nfs4Client, Nfs4Op, Nfs4OpResult, Nfs4Server, StateId};
pub use rpc::{
    AUTH_NONE, AUTH_SYS, AcceptStat, AuthSysCred, NFS_PROGRAM, NFS_V3, NFS_V4, OpaqueAuth,
    RPC_VERSION, RPCSEC_GSS, RpcCallHeader, frame_record, unframe_record,
};
pub use xdr::{MAX_XDR_OPAQUE, XdrDecoder, XdrEncoder, xdr_pad_len};
pub use zfs_interop::{
    ACE4_APPEND_DATA, ACE4_EXECUTE, ACE4_READ_DATA, ACE4_WRITE_DATA, ConfinedPath, ExportEntry,
    ExportTable, Nfs4Ace, Nfs4AceType, SQUASH_NOBODY_ID, SquashMode, ZfsAce, nfs4_ace_to_zfs,
    normalize_and_confine_path, squash_credentials, zfs_ace_to_nfs4,
};

/// Errors produced by XDR, ONC RPC, Kerberos/`RPCSEC_GSS`, and export checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NfsError {
    /// Input ended before the expected field completed.
    Truncated,
    /// Unconsumed trailing bytes remained after decoding.
    TrailingBytes,
    /// Length exceeded safe protocol bound or integer arithmetic overflowed.
    LengthOverflow,
    /// XDR opaque padding contained non-zero bytes.
    NonZeroPadding,
    /// XDR boolean was neither `0` nor `1`.
    InvalidXdrBool,
    /// String payload was not valid UTF-8.
    InvalidUtf8,
    /// Malformed or unexpected ONC RPC message.
    InvalidRpcMessage,
    /// Unsupported RPC, `RPCSEC_GSS`, or NFS version.
    UnsupportedVersion,
    /// RPC reply indicated `MSG_DENIED`.
    RpcDenied,
    /// Invalid or malformed Kerberos principal string.
    InvalidPrincipal,
    /// Client/service Kerberos realm did not match server realm.
    RealmMismatch,
    /// Kerberos authenticator timestamp exceeded permitted skew.
    ClockSkew,
    /// Malformed or mismatched `RPCSEC_GSS` credential/verifier.
    InvalidGssCred,
    /// Invalid `RPCSEC_GSS` sequence number (`0` or `> MAXSEQ`).
    InvalidSequence,
    /// Duplicate or out-of-window sequence number detected.
    ReplayDetected,
    /// `RPCSEC_GSS` integrity MIC verification failed.
    BadIntegrityTag,
    /// Path escaped export root, contained null/backslash, or exceeded depth.
    PathTraversal,
    /// Export or `.zfs/snapshot/*` target is read-only.
    ReadOnlyExport,
    /// Caller lacks required security level or export permission.
    AccessDenied,
    /// Duplicate export or object already exists.
    AlreadyExists,
    /// Invalid caller-supplied argument.
    InvalidArgument,
}

/// NFSv3/v4 wire status codes (RFC 1813 / RFC 7530 section 13.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum NfsStatus {
    /// `NFS4_OK` / `NFS3_OK` (`0`).
    Ok = 0,
    /// `NFS4ERR_PERM` (`1`).
    Perm = 1,
    /// `NFS4ERR_NOENT` (`2`).
    NoEnt = 2,
    /// `NFS4ERR_ACCES` (`13`).
    Access = 13,
    /// `NFS4ERR_EXIST` (`17`).
    Exist = 17,
    /// `NFS4ERR_NOTDIR` (`20`).
    NotDir = 20,
    /// `NFS4ERR_ISDIR` (`21`).
    IsDir = 21,
    /// `NFS4ERR_INVAL` (`22`).
    Inval = 22,
    /// `NFS4ERR_ROFS` (`30`).
    Rofs = 30,
    /// `NFS4ERR_NOFILEHANDLE` (`10020`).
    NoFileHandle = 10_020,
    /// `NFS4ERR_BAD_STATEID` (`10025`).
    BadStateId = 10_025,
    /// `NFS4ERR_BAD_SEQID` (`10026`).
    BadSeqId = 10_026,
    /// `NFS4ERR_MINOR_VERS_MISMATCH` (`10021`).
    MinorVersMismatch = 10_021,
    /// `NFS4ERR_WRONGSEC` (`10016`).
    WrongSec = 10_016,
}

impl NfsStatus {
    /// Decodes a raw wire status code into [`NfsStatus`].
    pub const fn from_u32(value: u32) -> Result<Self, NfsError> {
        match value {
            0 => Ok(Self::Ok),
            1 => Ok(Self::Perm),
            2 => Ok(Self::NoEnt),
            13 => Ok(Self::Access),
            17 => Ok(Self::Exist),
            20 => Ok(Self::NotDir),
            21 => Ok(Self::IsDir),
            22 => Ok(Self::Inval),
            30 => Ok(Self::Rofs),
            10_016 => Ok(Self::WrongSec),
            10_020 => Ok(Self::NoFileHandle),
            10_021 => Ok(Self::MinorVersMismatch),
            10_025 => Ok(Self::BadStateId),
            10_026 => Ok(Self::BadSeqId),
            _ => Err(NfsError::InvalidRpcMessage),
        }
    }
}
