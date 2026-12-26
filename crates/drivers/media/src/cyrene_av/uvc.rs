//! Zero-copy UVC payload header parser and bounded-DMA frame accumulator.

/// Minimum valid UVC payload header size in bytes.
pub const UVC_MIN_HEADER_LEN: usize = 2;
/// Minimum UVC 1.0 VideoStreaming Probe/Commit control block length in bytes.
pub const UVC_PROBE_MIN_LEN: usize = 26;
/// Hard ceiling on negotiated `dwMaxVideoFrameSize` in bytes (32 MiB).
pub const UVC_MAX_FRAME_BYTES: u32 = 33_554_432;
/// Hard ceiling on negotiated `dwMaxPayloadTransferSize` in bytes (1 MiB).
pub const UVC_MAX_PAYLOAD_TRANSFER_BYTES: u32 = 1_048_576;
/// Minimum allowed frame interval in 100 ns units (~240 fps cap; prevents zero/flood).
pub const UVC_MIN_FRAME_INTERVAL_100NS: u32 = 41_666;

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
    /// VideoStreaming Probe/Commit descriptor or frame dimensions were invalid.
    InvalidProbe,
}

/// Validated subset of a UVC VideoStreaming Probe/Commit control block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UvcVideoProbe {
    /// Non-zero video format index.
    pub format_index: u8,
    /// Non-zero frame descriptor index.
    pub frame_index: u8,
    /// Frame interval in 100 ns units (`>= UVC_MIN_FRAME_INTERVAL_100NS`, non-poison).
    pub frame_interval_100ns: u32,
    /// Maximum video frame size in bytes (`1..=UVC_MAX_FRAME_BYTES`).
    pub max_video_frame_size: u32,
    /// Maximum payload transfer size in bytes (`1..=min(UVC_MAX_PAYLOAD_TRANSFER_BYTES, max_video_frame_size)`).
    pub max_payload_transfer_size: u32,
}

/// Parses and validates a UVC 1.0/1.1/1.5 Probe/Commit control buffer (`>= 26` bytes).
pub fn parse_and_validate_probe(buf: &[u8]) -> Result<UvcVideoProbe, UvcError> {
    if buf.len() < UVC_PROBE_MIN_LEN {
        return Err(UvcError::InvalidProbe);
    }
    let format_index = buf[2];
    let frame_index = buf[3];
    let frame_interval_100ns = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let max_video_frame_size = u32::from_le_bytes([buf[18], buf[19], buf[20], buf[21]]);
    let max_payload_transfer_size = u32::from_le_bytes([buf[22], buf[23], buf[24], buf[25]]);
    if format_index == 0 || frame_index == 0 {
        return Err(UvcError::InvalidProbe);
    }
    if frame_interval_100ns < UVC_MIN_FRAME_INTERVAL_100NS || frame_interval_100ns == u32::MAX {
        return Err(UvcError::InvalidProbe);
    }
    if max_video_frame_size == 0 || max_video_frame_size > UVC_MAX_FRAME_BYTES {
        return Err(UvcError::InvalidProbe);
    }
    if max_payload_transfer_size == 0
        || max_payload_transfer_size > UVC_MAX_PAYLOAD_TRANSFER_BYTES
        || max_payload_transfer_size > max_video_frame_size
    {
        return Err(UvcError::InvalidProbe);
    }
    Ok(UvcVideoProbe {
        format_index,
        frame_index,
        frame_interval_100ns,
        max_video_frame_size,
        max_payload_transfer_size,
    })
}

/// Overflow-checked uncompressed UVC frame byte count capped at [`UVC_MAX_FRAME_BYTES`].
pub const fn checked_uvc_frame_bytes(
    width: u32,
    height: u32,
    bytes_per_pixel: u32,
) -> Result<u32, UvcError> {
    if width == 0 || height == 0 || bytes_per_pixel == 0 {
        return Err(UvcError::InvalidProbe);
    }
    let Some(pixels) = width.checked_mul(height) else {
        return Err(UvcError::DmaOverflow);
    };
    let Some(total) = pixels.checked_mul(bytes_per_pixel) else {
        return Err(UvcError::DmaOverflow);
    };
    if total > UVC_MAX_FRAME_BYTES {
        return Err(UvcError::DmaOverflow);
    }
    Ok(total)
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

        // Probe descriptor and frame-size overflow checks.
        let mut probe = [0u8; UVC_PROBE_MIN_LEN];
        probe[2] = 1;
        probe[3] = 1;
        probe[4..8].copy_from_slice(&333_333u32.to_le_bytes()); // ~30 fps
        probe[18..22].copy_from_slice(&4_147_200u32.to_le_bytes()); // 1920x1080x2
        probe[22..26].copy_from_slice(&3072u32.to_le_bytes());
        assert!(parse_and_validate_probe(&probe).is_ok());
        assert_eq!(
            parse_and_validate_probe(&probe[..10]),
            Err(UvcError::InvalidProbe)
        );
        probe[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse_and_validate_probe(&probe),
            Err(UvcError::InvalidProbe)
        );
        probe[4..8].copy_from_slice(&333_333u32.to_le_bytes());
        probe[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            parse_and_validate_probe(&probe),
            Err(UvcError::InvalidProbe)
        );
        assert_eq!(checked_uvc_frame_bytes(1920, 1080, 2), Ok(4_147_200));
        assert_eq!(
            checked_uvc_frame_bytes(u32::MAX, 2, 2),
            Err(UvcError::DmaOverflow)
        );
        assert_eq!(
            checked_uvc_frame_bytes(16384, 16384, 4),
            Err(UvcError::DmaOverflow)
        );
    }
}
