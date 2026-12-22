//! Ceph `msgr2` frame encoding and decoding with preamble and epilogue CRC32C.

use alloc::vec::Vec;

use crate::CephError;
use crate::crc32c;

/// Standard `msgr2` banner prefix exchanged before framed messages.
pub const MSGR2_BANNER_PREFIX: &[u8; 8] = b"ceph v2\n";
/// Maximum segments permitted in a single `msgr2` frame (control, front, middle, data).
pub const MAX_SEGMENTS: usize = 4;
/// Fixed preamble header size in bytes (excluding trailing 4-byte header CRC).
pub const PREAMBLE_BODY_LEN: usize = 32;
/// Fixed preamble wire size including CRC32C.
pub const PREAMBLE_WIRE_LEN: usize = PREAMBLE_BODY_LEN + 4;
/// Fixed epilogue wire size: `late_flags` (1) + 4 segment CRCs (16) + pad (3) = 20 bytes.
pub const EPILOGUE_WIRE_LEN: usize = 20;
/// Maximum total payload across all segments in one frame (16 MiB).
pub const MAX_FRAME_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;
/// Late flag indicating a frame was intentionally aborted by sender.
pub const LATE_STATUS_ABORTED: u8 = 0x01;

/// `msgr2` message frame tags (protocol v2 subset + client/server RPC tags).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameTag {
    Hello = 1,
    AuthRequest = 2,
    AuthReply = 4,
    Message = 10,
    Ack = 11,
    Keepalive2 = 12,
    Keepalive2Ack = 13,
    MonGetMap = 20,
    OsdOp = 21,
    OsdOpReply = 22,
    MdsOp = 23,
    MdsOpReply = 24,
    MdsRevokeCap = 25,
}

impl FrameTag {
    #[must_use]
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Hello),
            2 => Some(Self::AuthRequest),
            4 => Some(Self::AuthReply),
            10 => Some(Self::Message),
            11 => Some(Self::Ack),
            12 => Some(Self::Keepalive2),
            13 => Some(Self::Keepalive2Ack),
            20 => Some(Self::MonGetMap),
            21 => Some(Self::OsdOp),
            22 => Some(Self::OsdOpReply),
            23 => Some(Self::MdsOp),
            24 => Some(Self::MdsOpReply),
            25 => Some(Self::MdsRevokeCap),
            _ => None,
        }
    }
}

/// Decoded segment descriptor in the `msgr2` preamble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentDesc {
    pub length: u32,
    pub alignment: u16,
}

/// Decoded `msgr2` frame owning its segment payloads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub tag: FrameTag,
    pub late_flags: u8,
    pub segments: Vec<Vec<u8>>,
}

/// Encode a `msgr2` frame with preamble CRC32C and per-segment epilogue CRC32C.
pub fn encode_frame(
    tag: FrameTag,
    segments: &[&[u8]],
    late_flags: u8,
) -> Result<Vec<u8>, CephError> {
    if segments.is_empty() || segments.len() > MAX_SEGMENTS {
        return Err(CephError::InvalidFrame);
    }
    let mut total_payload = 0usize;
    for seg in segments {
        total_payload = total_payload
            .checked_add(seg.len())
            .ok_or(CephError::Overflow)?;
    }
    if total_payload > MAX_FRAME_PAYLOAD_BYTES {
        return Err(CephError::FrameTooLarge);
    }

    let total_wire = PREAMBLE_WIRE_LEN
        .checked_add(total_payload)
        .and_then(|v| v.checked_add(EPILOGUE_WIRE_LEN))
        .ok_or(CephError::Overflow)?;
    let mut out = Vec::with_capacity(total_wire);

    let mut preamble = [0u8; PREAMBLE_BODY_LEN];
    preamble[0] = tag as u8;
    preamble[1] = segments.len() as u8;
    // bytes 2..4 reserved = 0; segment descriptors start at byte 4 (6 bytes each, 4 max = 24 bytes).
    for (idx, seg) in segments.iter().enumerate() {
        let base = 4 + idx * 6;
        let len_u32 = u32::try_from(seg.len()).map_err(|_| CephError::FrameTooLarge)?;
        preamble[base..base + 4].copy_from_slice(&len_u32.to_le_bytes());
        // Standard 16-byte logical alignment descriptor.
        preamble[base + 4..base + 6].copy_from_slice(&16u16.to_le_bytes());
    }
    let hdr_crc = crc32c::checksum(&preamble);
    out.extend_from_slice(&preamble);
    out.extend_from_slice(&hdr_crc.to_le_bytes());

    let mut seg_crcs = [0u32; MAX_SEGMENTS];
    for (idx, seg) in segments.iter().enumerate() {
        out.extend_from_slice(seg);
        seg_crcs[idx] = crc32c::checksum(seg);
    }

    let mut epilogue = [0u8; EPILOGUE_WIRE_LEN];
    epilogue[0] = late_flags;
    for (idx, &crc) in seg_crcs.iter().enumerate() {
        let base = 1 + idx * 4;
        epilogue[base..base + 4].copy_from_slice(&crc.to_le_bytes());
    }
    out.extend_from_slice(&epilogue);
    Ok(out)
}

/// Decode and CRC-verify a single `msgr2` frame from `wire`.
/// Returns `(frame, bytes_consumed)`.
pub fn decode_frame(wire: &[u8]) -> Result<(Frame, usize), CephError> {
    if wire.len() < PREAMBLE_WIRE_LEN + EPILOGUE_WIRE_LEN {
        return Err(CephError::Truncated);
    }
    let preamble = &wire[..PREAMBLE_BODY_LEN];
    let expected_hdr_crc = u32::from_le_bytes([
        wire[PREAMBLE_BODY_LEN],
        wire[PREAMBLE_BODY_LEN + 1],
        wire[PREAMBLE_BODY_LEN + 2],
        wire[PREAMBLE_BODY_LEN + 3],
    ]);
    if crc32c::checksum(preamble) != expected_hdr_crc {
        return Err(CephError::CrcMismatch);
    }

    let tag = FrameTag::from_u8(preamble[0]).ok_or(CephError::InvalidFrame)?;
    let num_segments = preamble[1] as usize;
    if num_segments == 0 || num_segments > MAX_SEGMENTS {
        return Err(CephError::InvalidFrame);
    }
    if preamble[2] != 0 || preamble[3] != 0 {
        return Err(CephError::InvalidFrame);
    }

    let mut descs = [SegmentDesc {
        length: 0,
        alignment: 0,
    }; MAX_SEGMENTS];
    let mut total_payload = 0usize;
    for (idx, desc) in descs.iter_mut().enumerate() {
        let base = 4 + idx * 6;
        let len = u32::from_le_bytes([
            preamble[base],
            preamble[base + 1],
            preamble[base + 2],
            preamble[base + 3],
        ]);
        let align = u16::from_le_bytes([preamble[base + 4], preamble[base + 5]]);
        if idx < num_segments {
            *desc = SegmentDesc {
                length: len,
                alignment: align,
            };
            total_payload = total_payload
                .checked_add(len as usize)
                .ok_or(CephError::Overflow)?;
        } else if len != 0 || align != 0 {
            return Err(CephError::InvalidFrame);
        }
    }
    if total_payload > MAX_FRAME_PAYLOAD_BYTES {
        return Err(CephError::FrameTooLarge);
    }

    let epilogue_off = PREAMBLE_WIRE_LEN
        .checked_add(total_payload)
        .ok_or(CephError::Overflow)?;
    let frame_end = epilogue_off
        .checked_add(EPILOGUE_WIRE_LEN)
        .ok_or(CephError::Overflow)?;
    if wire.len() < frame_end {
        return Err(CephError::Truncated);
    }

    let epilogue = &wire[epilogue_off..frame_end];
    let late_flags = epilogue[0];
    if epilogue[17] != 0 || epilogue[18] != 0 || epilogue[19] != 0 {
        return Err(CephError::InvalidFrame);
    }

    let mut cursor = PREAMBLE_WIRE_LEN;
    let mut segments = Vec::with_capacity(num_segments);
    for (idx, desc) in descs.iter().enumerate().take(num_segments) {
        let seg_len = desc.length as usize;
        let seg_end = cursor.checked_add(seg_len).ok_or(CephError::Overflow)?;
        let seg_bytes = &wire[cursor..seg_end];
        let base = 1 + idx * 4;
        let expected_crc = u32::from_le_bytes([
            epilogue[base],
            epilogue[base + 1],
            epilogue[base + 2],
            epilogue[base + 3],
        ]);
        if crc32c::checksum(seg_bytes) != expected_crc {
            return Err(CephError::CrcMismatch);
        }
        segments.push(seg_bytes.to_vec());
        cursor = seg_end;
    }
    // Unused epilogue CRCs must be zero.
    for idx in num_segments..MAX_SEGMENTS {
        let base = 1 + idx * 4;
        let unused = u32::from_le_bytes([
            epilogue[base],
            epilogue[base + 1],
            epilogue[base + 2],
            epilogue[base + 3],
        ]);
        if unused != 0 {
            return Err(CephError::InvalidFrame);
        }
    }

    Ok((
        Frame {
            tag,
            late_flags,
            segments,
        },
        frame_end,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper_rejection() {
        let wire = encode_frame(FrameTag::OsdOp, &[b"hdr", b"payload-bytes"], 0).expect("encode");
        let (frame, consumed) = decode_frame(&wire).expect("decode");
        assert_eq!(consumed, wire.len());
        assert_eq!(frame.tag, FrameTag::OsdOp);
        assert_eq!(frame.late_flags, 0);
        assert_eq!(frame.segments.len(), 2);
        assert_eq!(frame.segments[0], b"hdr");
        assert_eq!(frame.segments[1], b"payload-bytes");

        // Preamble tamper fails CRC check.
        let mut bad_hdr = wire.clone();
        bad_hdr[0] ^= 0x01;
        assert_eq!(decode_frame(&bad_hdr), Err(CephError::CrcMismatch));

        // Payload tamper fails epilogue CRC check.
        let mut bad_body = wire.clone();
        bad_body[PREAMBLE_WIRE_LEN + 4] ^= 0x80;
        assert_eq!(decode_frame(&bad_body), Err(CephError::CrcMismatch));

        // Truncated frame rejected cleanly.
        assert_eq!(
            decode_frame(&wire[..wire.len() - 1]),
            Err(CephError::Truncated)
        );

        // Invalid segment count rejected.
        assert_eq!(
            encode_frame(FrameTag::Hello, &[], 0),
            Err(CephError::InvalidFrame)
        );
    }
}
