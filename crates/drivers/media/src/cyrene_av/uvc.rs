//! Zero-copy UVC payload header parser and bounded-DMA frame accumulator.

/// Minimum valid UVC payload header size in bytes.
pub const UVC_MIN_HEADER_LEN: usize = 2;

/// Cyrene EMEET SmartCam C960 USB vendor ID (`328f:00e2`).
pub const EMEET_C960_VID: u16 = 0x328f;
/// Cyrene EMEET SmartCam C960 USB product ID (`328f:00e2`).
pub const EMEET_C960_PID: u16 = 0x00e2;

/// Returns `true` if `(vid, pid)` matches the Cyrene EMEET SmartCam C960 (`328f:00e2`).
#[must_use]
pub const fn is_emeet_c960(vid: u16, pid: u16) -> bool {
    vid == EMEET_C960_VID && pid == EMEET_C960_PID
}

/// UVC header flag: Frame Identifier (toggles per video frame).
pub const UVC_BM_FID: u8 = 1 << 0;
/// UVC header flag: End of Frame.
pub const UVC_BM_EOF: u8 = 1 << 1;
/// UVC header flag: Error bit set by camera.
pub const UVC_BM_ERR: u8 = 1 << 6;

/// Errors returned by UVC payload parsing or bounded-DMA accumulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UvcError {
    /// Packet shorter than [`UVC_MIN_HEADER_LEN`].
    PacketTooShort,
    /// `bHeaderLength` invalid (`< 2` or `> packet.len()`).
    InvalidHeaderLength,
    /// Camera reported `UVC_BM_ERR`.
    DeviceError,
    /// Frame accumulator would exceed the configured DMA buffer ceiling.
    DmaOverflow,
}

/// Validated zero-copy UVC payload header + slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UvcPacket<'a> {
    /// Raw header length (`>= 2`).
    pub header_len: usize,
    /// Frame ID bit (`0` or `1`).
    pub fid: bool,
    /// End-of-frame marker.
    pub eof: bool,
    /// Video payload bytes strictly after the header.
    pub payload: &'a [u8],
}

/// Parse one UVC isochronous/bulk payload packet without copying or allocating.
pub fn parse_uvc_packet(packet: &[u8]) -> Result<UvcPacket<'_>, UvcError> {
    if packet.len() < UVC_MIN_HEADER_LEN {
        return Err(UvcError::PacketTooShort);
    }
    let hlen = packet[0] as usize;
    if hlen < UVC_MIN_HEADER_LEN || hlen > packet.len() {
        return Err(UvcError::InvalidHeaderLength);
    }
    let bm = packet[1];
    if (bm & UVC_BM_ERR) != 0 {
        return Err(UvcError::DeviceError);
    }
    Ok(UvcPacket {
        header_len: hlen,
        fid: (bm & UVC_BM_FID) != 0,
        eof: (bm & UVC_BM_EOF) != 0,
        payload: &packet[hlen..],
    })
}

/// Bounded-DMA frame byte counter preventing overflow across fragmented UVC packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UvcFrameAccumulator {
    /// Maximum DMA buffer bytes allowed per frame.
    max_frame_bytes: usize,
    /// Accumulated payload bytes in the current frame.
    bytes_written: usize,
    /// Last seen FID bit.
    active_fid: Option<bool>,
    /// Total completed frames.
    completed_frames: u64,
}

impl UvcFrameAccumulator {
    /// Create an accumulator capped at `max_frame_bytes`.
    #[must_use]
    pub const fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            bytes_written: 0,
            active_fid: None,
            completed_frames: 0,
        }
    }

    /// Bytes accumulated for the in-progress frame (`<= max_frame_bytes`).
    #[must_use]
    pub const fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    /// Completed frame count.
    #[must_use]
    pub const fn completed_frames(&self) -> u64 {
        self.completed_frames
    }

    /// Account one parsed UVC packet; returns `Ok(true)` when EOF completes a frame.
    pub fn ingest(&mut self, pkt: UvcPacket<'_>) -> Result<bool, UvcError> {
        if let Some(prev_fid) = self.active_fid
            && prev_fid != pkt.fid
        {
            self.bytes_written = 0;
        }
        self.active_fid = Some(pkt.fid);

        let next = self
            .bytes_written
            .checked_add(pkt.payload.len())
            .ok_or(UvcError::DmaOverflow)?;
        if next > self.max_frame_bytes {
            return Err(UvcError::DmaOverflow);
        }
        self.bytes_written = next;
        if pkt.eof {
            self.completed_frames = self.completed_frames.saturating_add(1);
            self.bytes_written = 0;
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn uvc_parser_and_bounded_accumulator() {
        assert!(is_emeet_c960(EMEET_C960_VID, EMEET_C960_PID));
        assert!(!is_emeet_c960(0x0000, 0x0000));
        let p1 = [2u8, UVC_BM_FID, 1, 2, 3];
        let p2 = [2u8, UVC_BM_FID | UVC_BM_EOF, 4, 5];
        let mut acc = UvcFrameAccumulator::new(5);
        assert_eq!(acc.ingest(parse_uvc_packet(&p1).unwrap()), Ok(false));
        assert_eq!(acc.bytes_written(), 3);
        assert_eq!(acc.ingest(parse_uvc_packet(&p2).unwrap()), Ok(true));
        assert_eq!(acc.completed_frames(), 1);
        assert_eq!(acc.bytes_written(), 0);

        let err_pkt = [2u8, UVC_BM_ERR, 0];
        assert_eq!(parse_uvc_packet(&err_pkt), Err(UvcError::DeviceError));
        let overflow = [2u8, 0, 1, 2, 3, 4, 5, 6];
        assert_eq!(
            acc.ingest(parse_uvc_packet(&overflow).unwrap()),
            Err(UvcError::DmaOverflow)
        );
    }
}
