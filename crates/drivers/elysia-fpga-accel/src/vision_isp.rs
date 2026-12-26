//! AI vision and Bayer ISP offload pipeline descriptor protocol.

use crate::common::{
    AccelError, DESCRIPTOR_BYTES, MAX_OFFLOAD_BYTES, get_u16_le, get_u32_le, get_u64_le,
    put_u16_le, put_u32_le, put_u64_le, validate_dma_span,
};

/// Wire magic identifying an ISP pipeline descriptor (`"ISP1"`).
pub const ISP_DESC_MAGIC: u32 = 0x4953_5031;
/// Descriptor format version.
pub const ISP_DESC_VERSION: u8 = 1;

/// ISP stage enable bit: optical black-level subtraction.
pub const ISP_STAGE_BLACK_LEVEL: u32 = 1 << 0;
/// ISP stage enable bit: Bayer demosaic interpolation.
pub const ISP_STAGE_DEMOSAIC: u32 = 1 << 1;
/// ISP stage enable bit: automatic white balance gain.
pub const ISP_STAGE_AWB: u32 = 1 << 2;
/// ISP stage enable bit: spatial/temporal denoise.
pub const ISP_STAGE_DENOISE: u32 = 1 << 3;
/// ISP stage enable bit: HDR/gamma tone mapping.
pub const ISP_STAGE_TONEMAP: u32 = 1 << 4;
/// ISP stage enable bit: bilinear resize to model input resolution.
pub const ISP_STAGE_RESIZE: u32 = 1 << 5;
/// ISP stage enable bit: NCHW/NHWC FP16/INT8 tensor normalization.
pub const ISP_STAGE_TENSOR_NORM: u32 = 1 << 6;
/// Bitmask of all defined ISP stages.
pub const ISP_STAGE_VALID_MASK: u32 = 0x7F;

/// Minimum ISP image dimension (pixels).
pub const ISP_MIN_DIM: u16 = 16;
/// Maximum ISP image dimension (pixels).
pub const ISP_MAX_DIM: u16 = 8192;

/// Sensor Bayer color filter array layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BayerPattern {
    /// Red-Green / Green-Blue.
    Rggb = 0,
    /// Blue-Green / Green-Red.
    Bggr = 1,
    /// Green-Red / Blue-Green.
    Grbg = 2,
    /// Green-Blue / Red-Green.
    Gbrg = 3,
}

/// Validated 64-byte LE AI vision / ISP descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IspFrameDesc {
    /// Bayer mosaic ordering.
    pub bayer: BayerPattern,
    /// Enabled processing stage bitmask (subset of [`ISP_STAGE_VALID_MASK`]).
    pub stages: u32,
    /// Input width (pixels, even, `16..=8192`).
    pub width: u16,
    /// Input height (pixels, even, `16..=8192`).
    pub height: u16,
    /// Raw Bayer input buffer address (64-byte aligned).
    pub raw_addr: u64,
    /// Raw Bayer input buffer byte length.
    pub raw_len: u32,
    /// Output RGB/tensor buffer address (64-byte aligned).
    pub out_addr: u64,
    /// Output RGB/tensor buffer byte length.
    pub out_len: u32,
    /// Monotonic sequence identifier.
    pub seq_id: u32,
}

impl IspFrameDesc {
    /// Validates geometry, stage bits, and DMA spans.
    pub const fn validate(&self) -> Result<(), AccelError> {
        if (self.stages & !ISP_STAGE_VALID_MASK) != 0 || self.stages == 0 {
            return Err(AccelError::UnsupportedFormat);
        }
        if self.width < ISP_MIN_DIM
            || self.width > ISP_MAX_DIM
            || self.height < ISP_MIN_DIM
            || self.height > ISP_MAX_DIM
            || !self.width.is_multiple_of(2)
            || !self.height.is_multiple_of(2)
        {
            return Err(AccelError::InvalidRegion);
        }
        if let Err(e) = validate_dma_span(self.raw_addr, self.raw_len, MAX_OFFLOAD_BYTES) {
            return Err(e);
        }
        if let Err(e) = validate_dma_span(self.out_addr, self.out_len, MAX_OFFLOAD_BYTES) {
            return Err(e);
        }
        let min_raw = (self.width as u64) * (self.height as u64);
        if (self.raw_len as u64) < min_raw {
            return Err(AccelError::LengthExceeded);
        }
        Ok(())
    }

    /// Encodes a validated ISP descriptor into 64-byte LE format.
    pub fn encode_le(&self) -> Result<[u8; DESCRIPTOR_BYTES], AccelError> {
        self.validate()?;
        let mut out = [0u8; DESCRIPTOR_BYTES];
        put_u32_le(&mut out, 0, ISP_DESC_MAGIC);
        out[4] = ISP_DESC_VERSION;
        out[5] = self.bayer as u8;
        put_u16_le(&mut out, 8, self.width);
        put_u16_le(&mut out, 10, self.height);
        put_u32_le(&mut out, 12, self.seq_id);
        put_u32_le(&mut out, 16, self.stages);
        put_u32_le(&mut out, 20, self.raw_len);
        put_u64_le(&mut out, 24, self.raw_addr);
        put_u64_le(&mut out, 32, self.out_addr);
        put_u32_le(&mut out, 40, self.out_len);
        Ok(out)
    }

    /// Decodes and validates a 64-byte LE ISP descriptor.
    pub fn decode_le(raw: &[u8; DESCRIPTOR_BYTES]) -> Result<Self, AccelError> {
        if get_u32_le(raw, 0) != ISP_DESC_MAGIC || raw[4] != ISP_DESC_VERSION {
            return Err(AccelError::InvalidDescriptor);
        }
        if raw[6] != 0 || raw[7] != 0 || raw[44..64].iter().any(|&b| b != 0) {
            return Err(AccelError::InvalidDescriptor);
        }
        let bayer = match raw[5] {
            0 => BayerPattern::Rggb,
            1 => BayerPattern::Bggr,
            2 => BayerPattern::Grbg,
            3 => BayerPattern::Gbrg,
            _ => return Err(AccelError::UnsupportedFormat),
        };
        let desc = Self {
            bayer,
            stages: get_u32_le(raw, 16),
            width: get_u16_le(raw, 8),
            height: get_u16_le(raw, 10),
            raw_addr: get_u64_le(raw, 24),
            raw_len: get_u32_le(raw, 20),
            out_addr: get_u64_le(raw, 32),
            out_len: get_u32_le(raw, 40),
            seq_id: get_u32_le(raw, 12),
        };
        desc.validate()?;
        Ok(desc)
    }
}
