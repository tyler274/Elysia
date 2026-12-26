//! Video codec (`AV1` / `HEVC`) 64-byte descriptor wire protocol and ring buffer.

use crate::common::{
    AccelError, DESCRIPTOR_BYTES, MAX_OFFLOAD_BYTES, get_u16_le, get_u32_le, get_u64_le,
    put_u16_le, put_u32_le, put_u64_le, validate_dma_span,
};

/// Wire magic identifying an `AV1` / `HEVC` codec descriptor (`"AVHE"`).
pub const VIDEO_DESC_MAGIC: u32 = 0x4156_4845;
/// Descriptor format version.
pub const VIDEO_DESC_VERSION: u8 = 1;
/// Minimum supported video frame dimension (pixels).
pub const VIDEO_MIN_DIM: u16 = 16;
/// Maximum supported video frame dimension (8K DCI ceiling, pixels).
pub const VIDEO_MAX_DIM: u16 = 8192;

/// Video coding standard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VideoCodecKind {
    /// Alliance for Open Media AV1.
    Av1 = 1,
    /// ITU-T H.265 / HEVC.
    Hevc = 2,
}

/// Codec pipeline direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VideoDirection {
    /// Bitstream to pixel surface decode.
    Decode = 0,
    /// Pixel surface to bitstream encode.
    Encode = 1,
}

/// Output/input pixel layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum VideoPixelFormat {
    /// 8-bit 4:2:0 semi-planar (`1.5` bytes/pixel).
    Nv12 = 1,
    /// 10-bit 4:2:0 semi-planar in 16-bit containers (`3` bytes/pixel).
    P010 = 2,
    /// 10-bit 4:4:4 planar in 16-bit containers (`6` bytes/pixel).
    Yuv444p10 = 3,
}

/// Validated 64-byte LE video codec frame descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VideoFrameDesc {
    /// Video coding standard.
    pub codec: VideoCodecKind,
    /// Encode or decode.
    pub direction: VideoDirection,
    /// Pixel surface layout.
    pub format: VideoPixelFormat,
    /// Frame width in pixels (`16..=8192`, even).
    pub width: u16,
    /// Frame height in pixels (`16..=8192`, even).
    pub height: u16,
    /// DMA physical/IOVA address of bitstream buffer (64-byte aligned).
    pub bitstream_addr: u64,
    /// Bitstream payload length (bytes).
    pub bitstream_len: u32,
    /// DMA physical/IOVA address of pixel surface (64-byte aligned).
    pub surface_addr: u64,
    /// Pixel surface capacity (bytes).
    pub surface_len: u32,
    /// Presentation timestamp.
    pub pts: u64,
    /// Monotonic submission sequence identifier.
    pub seq_id: u32,
}

impl VideoFrameDesc {
    /// Computes the minimum required pixel surface size in bytes for `(w, h, fmt)`.
    pub const fn min_surface_bytes(
        width: u16,
        height: u16,
        format: VideoPixelFormat,
    ) -> Result<u32, AccelError> {
        let Some(pixels) = (width as u64).checked_mul(height as u64) else {
            return Err(AccelError::SizeOverflow);
        };
        let bytes = match format {
            VideoPixelFormat::Nv12 => {
                let Some(scaled) = pixels.checked_mul(3) else {
                    return Err(AccelError::SizeOverflow);
                };
                scaled / 2
            }
            VideoPixelFormat::P010 => match pixels.checked_mul(3) {
                Some(v) => v,
                None => return Err(AccelError::SizeOverflow),
            },
            VideoPixelFormat::Yuv444p10 => match pixels.checked_mul(6) {
                Some(v) => v,
                None => return Err(AccelError::SizeOverflow),
            },
        };
        if bytes > MAX_OFFLOAD_BYTES as u64 {
            return Err(AccelError::LengthExceeded);
        }
        Ok(bytes as u32)
    }

    /// Validates dimensions, DMA alignment, bounds, and minimum surface capacity.
    pub const fn validate(&self) -> Result<(), AccelError> {
        if self.width < VIDEO_MIN_DIM
            || self.width > VIDEO_MAX_DIM
            || self.height < VIDEO_MIN_DIM
            || self.height > VIDEO_MAX_DIM
            || !self.width.is_multiple_of(2)
            || !self.height.is_multiple_of(2)
        {
            return Err(AccelError::InvalidRegion);
        }
        if let Err(e) =
            validate_dma_span(self.bitstream_addr, self.bitstream_len, MAX_OFFLOAD_BYTES)
        {
            return Err(e);
        }
        if let Err(e) = validate_dma_span(self.surface_addr, self.surface_len, MAX_OFFLOAD_BYTES) {
            return Err(e);
        }
        let min_bytes = match Self::min_surface_bytes(self.width, self.height, self.format) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if self.surface_len < min_bytes {
            return Err(AccelError::LengthExceeded);
        }
        Ok(())
    }

    /// Encodes a validated descriptor into its 64-byte little-endian wire image.
    pub fn encode_le(&self) -> Result<[u8; DESCRIPTOR_BYTES], AccelError> {
        self.validate()?;
        let mut out = [0u8; DESCRIPTOR_BYTES];
        put_u32_le(&mut out, 0, VIDEO_DESC_MAGIC);
        out[4] = VIDEO_DESC_VERSION;
        out[5] = self.codec as u8;
        out[6] = self.direction as u8;
        out[7] = self.format as u8;
        put_u16_le(&mut out, 8, self.width);
        put_u16_le(&mut out, 10, self.height);
        put_u32_le(&mut out, 12, self.seq_id);
        put_u64_le(&mut out, 16, self.bitstream_addr);
        put_u32_le(&mut out, 24, self.bitstream_len);
        put_u32_le(&mut out, 28, self.surface_len);
        put_u64_le(&mut out, 32, self.surface_addr);
        put_u64_le(&mut out, 40, self.pts);
        Ok(out)
    }

    /// Decodes and strictly validates a 64-byte little-endian wire descriptor.
    pub fn decode_le(raw: &[u8; DESCRIPTOR_BYTES]) -> Result<Self, AccelError> {
        if get_u32_le(raw, 0) != VIDEO_DESC_MAGIC || raw[4] != VIDEO_DESC_VERSION {
            return Err(AccelError::InvalidDescriptor);
        }
        // Reject non-zero reserved tail bytes.
        if raw[48..64].iter().any(|&b| b != 0) {
            return Err(AccelError::InvalidDescriptor);
        }
        let codec = match raw[5] {
            1 => VideoCodecKind::Av1,
            2 => VideoCodecKind::Hevc,
            _ => return Err(AccelError::UnsupportedCodec),
        };
        let direction = match raw[6] {
            0 => VideoDirection::Decode,
            1 => VideoDirection::Encode,
            _ => return Err(AccelError::UnsupportedCodec),
        };
        let format = match raw[7] {
            1 => VideoPixelFormat::Nv12,
            2 => VideoPixelFormat::P010,
            3 => VideoPixelFormat::Yuv444p10,
            _ => return Err(AccelError::UnsupportedFormat),
        };
        let desc = Self {
            codec,
            direction,
            format,
            width: get_u16_le(raw, 8),
            height: get_u16_le(raw, 10),
            seq_id: get_u32_le(raw, 12),
            bitstream_addr: get_u64_le(raw, 16),
            bitstream_len: get_u32_le(raw, 24),
            surface_len: get_u32_le(raw, 28),
            surface_addr: get_u64_le(raw, 32),
            pts: get_u64_le(raw, 40),
        };
        desc.validate()?;
        Ok(desc)
    }
}
