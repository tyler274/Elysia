//! Clean-room CoreAudio to `elysian-pipewire` and Metal (`MTLB` / AIR) to
//! Vulkan 1.3 SPIR-V lowering trait and validation contracts.

use crate::MachoError;

/// Minimum supported CoreAudio sample rate in Hz.
pub const MIN_AUDIO_SAMPLE_RATE: u32 = 8_000;
/// Maximum supported CoreAudio sample rate in Hz.
pub const MAX_AUDIO_SAMPLE_RATE: u32 = 192_000;
/// Maximum supported audio channel count.
pub const MAX_AUDIO_CHANNELS: u32 = 32;
/// Maximum frames per CoreAudio callback quantum.
pub const MAX_AUDIO_FRAMES: u32 = 4_096;

/// Clean-room Metal library container magic (`"MTLB"`).
pub const METALLIB_MAGIC: [u8; 4] = *b"MTLB";
/// Maximum accepted `MTLB` container byte length (16 MiB).
pub const MAX_METALLIB_BYTES: u32 = 16_777_216;
/// Maximum SPIR-V words accepted from a shader lowering backend.
pub const MAX_SPIRV_WORDS: usize = 1_048_576;
/// Maximum shader entry functions declared in one `MTLB` container.
pub const MAX_SHADER_FUNCTIONS: u32 = 512;

/// CoreAudio PCM stream descriptor validated before bridging to PipeWire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreAudioStreamDesc {
    /// Sample rate in Hz (`8_000..=192_000`).
    pub sample_rate_hz: u32,
    /// Interleaved channel count (`1..=32`).
    pub channels: u32,
    /// Bits per sample (`16`, `24`, or `32`).
    pub bits_per_sample: u16,
    /// Frames per IOProc callback (`1..=4_096`).
    pub frames_per_callback: u32,
}

/// Planned `elysian-pipewire` stream parameters derived from CoreAudio input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipewireBridgePlan {
    /// Negotiated sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Negotiated channel count.
    pub channels: u32,
    /// Bytes per callback frame buffer.
    pub buffer_bytes: u64,
    /// Target quantum duration in nanoseconds.
    pub quantum_ns: u64,
}

/// Shader stage targeted by a Metal-to-Vulkan lowering request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalStage {
    /// Vertex shader stage.
    Vertex,
    /// Fragment shader stage.
    Fragment,
    /// Compute kernel stage.
    Compute,
}

/// Validated Metal library (`MTLB`) container header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetallibHeader {
    /// Format major version.
    pub version_major: u16,
    /// Format minor version.
    pub version_minor: u16,
    /// Total container size in bytes (`<= MAX_METALLIB_BYTES`).
    pub file_size: u32,
    /// Number of declared shader functions (`1..=MAX_SHADER_FUNCTIONS`).
    pub function_count: u32,
}

/// Validated summary of a lowered Vulkan 1.3 SPIR-V module.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoweredSpirvSummary {
    /// Target shader stage.
    pub stage: MetalStage,
    /// Number of 32-bit SPIR-V words produced (`5..=MAX_SPIRV_WORDS`).
    pub word_count: usize,
    /// SPIR-V target version encoded as `(major << 16) | (minor << 8)`.
    pub spirv_version: u32,
}

/// Clean-room lowering trait bridging Metal AIR/`MTLB` shaders to Vulkan 1.3 SPIR-V.
pub trait MetalSpirvLowerer {
    /// Lowers a validated `MTLB` container slice for `stage` into a SPIR-V summary.
    fn lower_metallib(
        &self,
        header: MetallibHeader,
        stage: MetalStage,
        air_payload: &[u8],
    ) -> Result<LoweredSpirvSummary, MachoError>;
}

/// Deterministic stub lowerer enforcing contract checks before Phase 2 lowering lands.
#[derive(Clone, Copy, Debug, Default)]
pub struct StubMetalLowerer;

impl MetalSpirvLowerer for StubMetalLowerer {
    fn lower_metallib(
        &self,
        header: MetallibHeader,
        _stage: MetalStage,
        air_payload: &[u8],
    ) -> Result<LoweredSpirvSummary, MachoError> {
        if header.function_count == 0 || air_payload.is_empty() {
            return Err(MachoError::InvalidMetallib);
        }
        Err(MachoError::UnsupportedShader)
    }
}

/// Validates a CoreAudio PCM stream descriptor.
pub const fn validate_coreaudio_stream(desc: CoreAudioStreamDesc) -> Result<(), MachoError> {
    if desc.sample_rate_hz < MIN_AUDIO_SAMPLE_RATE || desc.sample_rate_hz > MAX_AUDIO_SAMPLE_RATE {
        return Err(MachoError::InvalidAudioFormat);
    }
    if desc.channels == 0 || desc.channels > MAX_AUDIO_CHANNELS {
        return Err(MachoError::InvalidAudioFormat);
    }
    if !matches!(desc.bits_per_sample, 16 | 24 | 32) {
        return Err(MachoError::InvalidAudioFormat);
    }
    if desc.frames_per_callback == 0 || desc.frames_per_callback > MAX_AUDIO_FRAMES {
        return Err(MachoError::InvalidAudioFormat);
    }
    Ok(())
}

/// Validates CoreAudio parameters and builds a bounded `elysian-pipewire` bridge plan.
pub const fn plan_coreaudio_to_pipewire(
    desc: CoreAudioStreamDesc,
) -> Result<PipewireBridgePlan, MachoError> {
    if let Err(err) = validate_coreaudio_stream(desc) {
        return Err(err);
    }
    let bytes_per_sample = (desc.bits_per_sample / 8) as u64;
    let buffer_bytes =
        (desc.frames_per_callback as u64) * (desc.channels as u64) * bytes_per_sample;
    let quantum_ns = ((desc.frames_per_callback as u128) * 1_000_000_000u128
        / (desc.sample_rate_hz as u128)) as u64;
    Ok(PipewireBridgePlan {
        sample_rate_hz: desc.sample_rate_hz,
        channels: desc.channels,
        buffer_bytes,
        quantum_ns,
    })
}

/// Parses and validates a 16-byte clean-room `MTLB` container header.
pub const fn validate_metallib_header(bytes: &[u8]) -> Result<MetallibHeader, MachoError> {
    if bytes.len() < 16 {
        return Err(MachoError::InvalidMetallib);
    }
    if bytes[0] != METALLIB_MAGIC[0]
        || bytes[1] != METALLIB_MAGIC[1]
        || bytes[2] != METALLIB_MAGIC[2]
        || bytes[3] != METALLIB_MAGIC[3]
    {
        return Err(MachoError::InvalidMetallib);
    }
    let version_major = u16::from_le_bytes([bytes[4], bytes[5]]);
    let version_minor = u16::from_le_bytes([bytes[6], bytes[7]]);
    let file_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    let function_count = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    if file_size < 16 || file_size > MAX_METALLIB_BYTES || (file_size as usize) > bytes.len() {
        return Err(MachoError::InvalidMetallib);
    }
    if function_count == 0 || function_count > MAX_SHADER_FUNCTIONS {
        return Err(MachoError::InvalidMetallib);
    }
    Ok(MetallibHeader {
        version_major,
        version_minor,
        file_size,
        function_count,
    })
}
