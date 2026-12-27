//! Clean-room GSP-RM RPC message framing and bounds-checked parser.
//!
//! Uses a fixed 24-byte little-endian header followed by a bounded payload
//! (`<= MAX_RPC_PAYLOAD_BYTES`). Designed to return structured errors without
//! panicking on any adversarial byte slice.

use crate::VgspError;

/// Clean-room RPC header magic (`"VGSP"`).
pub const VGSP_RPC_MAGIC: u32 = 0x5647_5350;
/// Supported RPC framing version.
pub const VGSP_RPC_VERSION: u16 = 1;
/// Fixed RPC header size in bytes.
pub const RPC_HEADER_BYTES: usize = 24;
/// Maximum permitted RPC payload length in bytes (64 KiB).
pub const MAX_RPC_PAYLOAD_BYTES: usize = 65_536;
/// Maximum permitted total RPC frame size in bytes.
pub const MAX_RPC_FRAME_BYTES: usize = 65_560;
const _: () = assert!(MAX_RPC_FRAME_BYTES == RPC_HEADER_BYTES + MAX_RPC_PAYLOAD_BYTES);

/// Frame carries a tenant-to-GSP request.
pub const RPC_FLAG_REQUEST: u16 = 0x0001;
/// Frame carries a GSP-to-tenant response.
pub const RPC_FLAG_RESPONSE: u16 = 0x0002;
/// Frame carries an asynchronous event notification.
pub const RPC_FLAG_EVENT: u16 = 0x0004;
/// Mask of all valid RPC header flags.
pub const RPC_VALID_FLAGS_MASK: u16 = RPC_FLAG_REQUEST | RPC_FLAG_RESPONSE | RPC_FLAG_EVENT;

/// Decoded 24-byte clean-room vGSP RPC header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcHeader {
    /// Framing version (must equal [`VGSP_RPC_VERSION`]).
    pub version: u16,
    /// Frame type bitfield (exactly one of request, response, or event).
    pub flags: u16,
    /// Clean-room RPC command identifier checked by [`crate::allowlist`].
    pub function_id: u32,
    /// Correlation sequence ID (must be non-zero for requests and responses).
    pub sequence_id: u32,
    /// Payload length in bytes (`<= MAX_RPC_PAYLOAD_BYTES`).
    pub payload_len: u32,
    /// Completion status code (must be `0` on requests and events).
    pub status: u32,
}

/// Borrowed parsed RPC frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RpcFrame<'a> {
    /// Validated header.
    pub header: RpcHeader,
    /// Validated payload slice.
    pub payload: &'a [u8],
}

/// Validates RPC header invariants before authorization or dispatch.
pub const fn validate_rpc_header(header: RpcHeader) -> Result<(), VgspError> {
    if header.version != VGSP_RPC_VERSION {
        return Err(VgspError::UnsupportedVersion);
    }
    if (header.flags & !RPC_VALID_FLAGS_MASK) != 0 || header.flags.count_ones() != 1 {
        return Err(VgspError::InvalidFlags);
    }
    if (header.payload_len as usize) > MAX_RPC_PAYLOAD_BYTES {
        return Err(VgspError::OversizedPayload);
    }
    if (header.flags == RPC_FLAG_REQUEST || header.flags == RPC_FLAG_RESPONSE)
        && header.sequence_id == 0
    {
        return Err(VgspError::InvalidSequence);
    }
    if (header.flags == RPC_FLAG_REQUEST || header.flags == RPC_FLAG_EVENT) && header.status != 0 {
        return Err(VgspError::InvalidSequence);
    }
    Ok(())
}

/// Parses and validates a complete RPC frame from an untrusted byte slice.
pub fn parse_rpc_frame(bytes: &[u8]) -> Result<RpcFrame<'_>, VgspError> {
    if bytes.len() < RPC_HEADER_BYTES {
        return Err(VgspError::TruncatedFrame);
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != VGSP_RPC_MAGIC {
        return Err(VgspError::BadMagic);
    }
    let header = RpcHeader {
        version: u16::from_le_bytes([bytes[4], bytes[5]]),
        flags: u16::from_le_bytes([bytes[6], bytes[7]]),
        function_id: u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        sequence_id: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
        payload_len: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
        status: u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]),
    };
    validate_rpc_header(header)?;
    let payload_len = header.payload_len as usize;
    let total_len = RPC_HEADER_BYTES
        .checked_add(payload_len)
        .ok_or(VgspError::ArithmeticOverflow)?;
    if bytes.len() < total_len {
        return Err(VgspError::TruncatedFrame);
    }
    if bytes.len() != total_len {
        return Err(VgspError::LengthMismatch);
    }
    let payload = bytes
        .get(RPC_HEADER_BYTES..total_len)
        .ok_or(VgspError::TruncatedFrame)?;
    Ok(RpcFrame { header, payload })
}

/// Encodes a validated header and payload into caller-supplied buffer `out`.
pub fn encode_rpc_frame(
    header: RpcHeader,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, VgspError> {
    validate_rpc_header(header)?;
    if payload.len() != (header.payload_len as usize) {
        return Err(VgspError::LengthMismatch);
    }
    let total_len = RPC_HEADER_BYTES
        .checked_add(payload.len())
        .ok_or(VgspError::ArithmeticOverflow)?;
    if out.len() < total_len {
        return Err(VgspError::TruncatedFrame);
    }
    out[0..4].copy_from_slice(&VGSP_RPC_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&header.version.to_le_bytes());
    out[6..8].copy_from_slice(&header.flags.to_le_bytes());
    out[8..12].copy_from_slice(&header.function_id.to_le_bytes());
    out[12..16].copy_from_slice(&header.sequence_id.to_le_bytes());
    out[16..20].copy_from_slice(&header.payload_len.to_le_bytes());
    out[20..24].copy_from_slice(&header.status.to_le_bytes());
    out[RPC_HEADER_BYTES..total_len].copy_from_slice(payload);
    Ok(total_len)
}
