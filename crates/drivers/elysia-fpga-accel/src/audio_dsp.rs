//! AI audio and Voicebox DSP offload descriptor protocol.

use crate::common::{
    AccelError, DESCRIPTOR_BYTES, MAX_OFFLOAD_BYTES, get_u16_le, get_u32_le, get_u64_le,
    put_u16_le, put_u32_le, put_u64_le, validate_dma_span,
};

/// Wire magic identifying an audio DSP descriptor (`"AUD1"`).
pub const AUDIO_DESC_MAGIC: u32 = 0x4155_4431;
/// Descriptor format version.
pub const AUDIO_DESC_VERSION: u8 = 1;
/// Maximum audio channel count per streaming block.
pub const MAX_AUDIO_CHANNELS: u8 = 8;
/// Maximum PCM frames per streaming descriptor block.
pub const MAX_AUDIO_FRAMES: u32 = 16_384;

/// Supported audio sample rates (Hz).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AudioSampleRate {
    /// 16 kHz wideband voice.
    Hz16000 = 16_000,
    /// 24 kHz Voicebox synthesis/inference.
    Hz24000 = 24_000,
    /// 48 kHz studio/system audio.
    Hz48000 = 48_000,
    /// 96 kHz high-resolution capture.
    Hz96000 = 96_000,
}

/// DSP accelerator operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AudioDspOp {
    /// Spectral/neural noise suppression.
    Denoise = 1,
    /// Acoustic echo cancellation.
    EchoCancel = 2,
    /// Voice activity detection scoring.
    Vad = 3,
    /// Log-mel spectrogram feature extraction.
    MelSpectrogram = 4,
    /// Polyphase sample-rate conversion.
    Resample = 5,
}

/// Validated 64-byte LE audio/Voicebox DSP descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AudioDspDesc {
    /// DSP operation.
    pub op: AudioDspOp,
    /// Channel count (`1..=8`).
    pub channels: u8,
    /// Stream sample rate.
    pub sample_rate: AudioSampleRate,
    /// PCM frame count per block (`1..=16_384`).
    pub frames: u32,
    /// Input PCM DMA address (64-byte aligned).
    pub in_addr: u64,
    /// Input PCM byte length (must cover `frames * channels * 4` bytes for `f32` PCM).
    pub in_len: u32,
    /// Output PCM or feature DMA address (64-byte aligned).
    pub out_addr: u64,
    /// Output byte length.
    pub out_len: u32,
    /// Monotonic sequence identifier.
    pub seq_id: u32,
}

impl AudioDspDesc {
    /// Validates channel count, frame budget, and DMA spans.
    pub const fn validate(&self) -> Result<(), AccelError> {
        if self.channels == 0 || self.channels > MAX_AUDIO_CHANNELS {
            return Err(AccelError::InvalidRegion);
        }
        if self.frames == 0 || self.frames > MAX_AUDIO_FRAMES {
            return Err(AccelError::InvalidRegion);
        }
        if let Err(e) = validate_dma_span(self.in_addr, self.in_len, MAX_OFFLOAD_BYTES) {
            return Err(e);
        }
        if let Err(e) = validate_dma_span(self.out_addr, self.out_len, MAX_OFFLOAD_BYTES) {
            return Err(e);
        }
        let min_in = (self.frames as u64) * (self.channels as u64) * 4;
        if (self.in_len as u64) < min_in {
            return Err(AccelError::LengthExceeded);
        }
        Ok(())
    }

    /// Encodes a validated audio DSP descriptor into 64-byte LE format.
    pub fn encode_le(&self) -> Result<[u8; DESCRIPTOR_BYTES], AccelError> {
        self.validate()?;
        let mut out = [0u8; DESCRIPTOR_BYTES];
        put_u32_le(&mut out, 0, AUDIO_DESC_MAGIC);
        out[4] = AUDIO_DESC_VERSION;
        out[5] = self.op as u8;
        out[6] = self.channels;
        put_u16_le(&mut out, 8, (self.sample_rate as u32 / 1000) as u16);
        put_u32_le(&mut out, 12, self.seq_id);
        put_u32_le(&mut out, 16, self.frames);
        put_u32_le(&mut out, 20, self.in_len);
        put_u64_le(&mut out, 24, self.in_addr);
        put_u64_le(&mut out, 32, self.out_addr);
        put_u32_le(&mut out, 40, self.out_len);
        Ok(out)
    }

    /// Decodes and validates a 64-byte LE audio DSP descriptor.
    pub fn decode_le(raw: &[u8; DESCRIPTOR_BYTES]) -> Result<Self, AccelError> {
        if get_u32_le(raw, 0) != AUDIO_DESC_MAGIC || raw[4] != AUDIO_DESC_VERSION {
            return Err(AccelError::InvalidDescriptor);
        }
        if raw[7] != 0 || raw[10] != 0 || raw[11] != 0 || raw[44..64].iter().any(|&b| b != 0) {
            return Err(AccelError::InvalidDescriptor);
        }
        let op = match raw[5] {
            1 => AudioDspOp::Denoise,
            2 => AudioDspOp::EchoCancel,
            3 => AudioDspOp::Vad,
            4 => AudioDspOp::MelSpectrogram,
            5 => AudioDspOp::Resample,
            _ => return Err(AccelError::UnsupportedFormat),
        };
        let sample_rate = match get_u16_le(raw, 8) {
            16 => AudioSampleRate::Hz16000,
            24 => AudioSampleRate::Hz24000,
            48 => AudioSampleRate::Hz48000,
            96 => AudioSampleRate::Hz96000,
            _ => return Err(AccelError::UnsupportedFormat),
        };
        let desc = Self {
            op,
            channels: raw[6],
            sample_rate,
            frames: get_u32_le(raw, 16),
            in_addr: get_u64_le(raw, 24),
            in_len: get_u32_le(raw, 20),
            out_addr: get_u64_le(raw, 32),
            out_len: get_u32_le(raw, 40),
            seq_id: get_u32_le(raw, 12),
        };
        desc.validate()?;
        Ok(desc)
    }
}
