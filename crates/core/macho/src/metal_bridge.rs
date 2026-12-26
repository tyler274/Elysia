//! Pure-safe `MTLDevice` / `MTLCommandBuffer` / SPIR-V Metal-over-Vulkan
//! bridge state machine.

/// Maximum descriptor bindings allowed per translated Metal shader argument table.
pub const MAX_METAL_BINDINGS: u32 = 32;
/// Maximum total threads permitted per Metal compute threadgroup.
pub const MAX_METAL_THREADS_PER_GROUP: u32 = 1024;

/// Lifecycle phase of a translated `MTLCommandBuffer` backed by a `VkCommandBuffer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmdBufPhase {
    /// Newly created command buffer awaiting an encoder.
    Created,
    /// Actively recording inside a render/compute/blit encoder.
    Encoding,
    /// All encoders ended; ready for submission or already submitted.
    Committed,
    /// Scheduled onto the underlying Vulkan queue.
    Scheduled,
    /// GPU fence signaled completion (terminal).
    Completed,
}

/// Errors returned by [`MetalCommandBuffer`] and pipeline lowering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalBridgeError {
    /// Operation is illegal in the current [`CmdBufPhase`].
    InvalidPhase,
    /// Translated shader exceeded [`MAX_METAL_BINDINGS`].
    TooManyBindings,
    /// SPIR-V word count was zero or invalid magic.
    InvalidSpirv,
    /// Draw/dispatch/blit command does not match the active encoder kind.
    EncoderMismatch,
    /// Unsupported or unknown Metal pixel format.
    UnsupportedPixelFormat,
    /// MSAA sample count is not one of `{1, 2, 4, 8}`.
    InvalidSampleCount,
    /// Compute threadgroup dimensions are zero, overflow, or exceed `MAX_METAL_THREADS_PER_GROUP`.
    InvalidThreadgroupSize,
    /// Blit buffer copy range overflows or exceeds source/destination buffer bounds.
    OutOfBoundsCopy,
}

/// Active Metal command encoder category mapped to a Vulkan queue/bind point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalEncoderKind {
    /// `MTLRenderCommandEncoder` -> `VK_PIPELINE_BIND_POINT_GRAPHICS`.
    Render,
    /// `MTLComputeCommandEncoder` -> `VK_PIPELINE_BIND_POINT_COMPUTE`.
    Compute,
    /// `MTLBlitCommandEncoder` -> Vulkan transfer commands.
    Blit,
}

/// Corresponding Vulkan pipeline/command domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VulkanBindPoint {
    /// `VK_PIPELINE_BIND_POINT_GRAPHICS`.
    Graphics,
    /// `VK_PIPELINE_BIND_POINT_COMPUTE`.
    Compute,
    /// Transfer queue commands (`vkCmdCopyBuffer`, etc.).
    Transfer,
}

impl MetalEncoderKind {
    /// Lower a Metal encoder kind to its Vulkan bind point.
    #[must_use]
    pub const fn to_vulkan_bind_point(self) -> VulkanBindPoint {
        match self {
            Self::Render => VulkanBindPoint::Graphics,
            Self::Compute => VulkanBindPoint::Compute,
            Self::Blit => VulkanBindPoint::Transfer,
        }
    }
}

/// Supported Metal pixel formats lowered to Vulkan `VkFormat` identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalPixelFormat {
    /// `MTLPixelFormatBGRA8Unorm` -> `VK_FORMAT_B8G8R8A8_UNORM`.
    Bgra8Unorm,
    /// `MTLPixelFormatRGBA8Unorm` -> `VK_FORMAT_R8G8B8A8_UNORM`.
    Rgba8Unorm,
    /// `MTLPixelFormatRGBA16Float` -> `VK_FORMAT_R16G16B16A16_SFLOAT`.
    Rgba16Float,
    /// `MTLPixelFormatR32Float` -> `VK_FORMAT_R32_SFLOAT`.
    R32Float,
    /// `MTLPixelFormatDepth32Float` -> `VK_FORMAT_D32_SFLOAT`.
    Depth32Float,
    /// `MTLPixelFormatStencil8` -> `VK_FORMAT_S8_UINT`.
    Stencil8,
    /// Unknown/unsupported raw `MTLPixelFormat` value.
    Unknown(u32),
}

/// Target Vulkan `VkFormat` representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VulkanFormat {
    /// `VK_FORMAT_B8G8R8A8_UNORM` (44).
    B8G8R8A8Unorm,
    /// `VK_FORMAT_R8G8B8A8_UNORM` (37).
    R8G8B8A8Unorm,
    /// `VK_FORMAT_R16G16B16A16_SFLOAT` (97).
    R16G16B16A16Sfloat,
    /// `VK_FORMAT_R32_SFLOAT` (100).
    R32Sfloat,
    /// `VK_FORMAT_D32_SFLOAT` (126).
    D32Sfloat,
    /// `VK_FORMAT_S8_UINT` (127).
    S8Uint,
}

impl MetalPixelFormat {
    /// Lower a Metal pixel format strictly, failing closed on unknown values.
    pub const fn try_to_vulkan(self) -> Result<VulkanFormat, MetalBridgeError> {
        match self {
            Self::Bgra8Unorm => Ok(VulkanFormat::B8G8R8A8Unorm),
            Self::Rgba8Unorm => Ok(VulkanFormat::R8G8B8A8Unorm),
            Self::Rgba16Float => Ok(VulkanFormat::R16G16B16A16Sfloat),
            Self::R32Float => Ok(VulkanFormat::R32Sfloat),
            Self::Depth32Float => Ok(VulkanFormat::D32Sfloat),
            Self::Stencil8 => Ok(VulkanFormat::S8Uint),
            Self::Unknown(_) => Err(MetalBridgeError::UnsupportedPixelFormat),
        }
    }
}

/// Metal render pipeline state descriptor to validate and lower to Vulkan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalRenderPipelineDesc {
    /// Lowered vertex shader SPIR-V descriptor.
    pub vertex_shader: MetalShaderDesc,
    /// Lowered fragment shader SPIR-V descriptor.
    pub fragment_shader: MetalShaderDesc,
    /// Color attachment pixel format.
    pub color_format: MetalPixelFormat,
    /// Optional depth attachment pixel format.
    pub depth_format: Option<MetalPixelFormat>,
    /// Rasterization sample count (`1`, `2`, `4`, or `8`).
    pub sample_count: u32,
    /// Whether alpha blending is enabled on color attachment 0.
    pub blend_enabled: bool,
}

/// Validated Vulkan graphics pipeline mapping produced from Metal state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VulkanGraphicsPipelineDesc {
    /// Always [`VulkanBindPoint::Graphics`].
    pub bind_point: VulkanBindPoint,
    /// Lowered color attachment format.
    pub color_format: VulkanFormat,
    /// Lowered optional depth format.
    pub depth_format: Option<VulkanFormat>,
    /// Validated MSAA sample count.
    pub sample_count: u32,
    /// Total descriptor bindings across vertex + fragment stages.
    pub total_bindings: u32,
    /// Whether attachment 0 blending is enabled.
    pub blend_enabled: bool,
}

impl MetalRenderPipelineDesc {
    /// Validate shaders, formats, MSAA sample count, and combined binding budget.
    pub const fn validate_and_lower(&self) -> Result<VulkanGraphicsPipelineDesc, MetalBridgeError> {
        if let Err(e) = self.vertex_shader.validate() {
            return Err(e);
        }
        if let Err(e) = self.fragment_shader.validate() {
            return Err(e);
        }
        let color_format = match self.color_format.try_to_vulkan() {
            Ok(fmt) => fmt,
            Err(e) => return Err(e),
        };
        let depth_format = match self.depth_format {
            Some(df) => match df.try_to_vulkan() {
                Ok(fmt) => Some(fmt),
                Err(e) => return Err(e),
            },
            None => None,
        };
        if !matches!(self.sample_count, 1 | 2 | 4 | 8) {
            return Err(MetalBridgeError::InvalidSampleCount);
        }
        let total_bindings = match self
            .vertex_shader
            .binding_count
            .checked_add(self.fragment_shader.binding_count)
        {
            Some(n) if n <= MAX_METAL_BINDINGS => n,
            _ => return Err(MetalBridgeError::TooManyBindings),
        };
        Ok(VulkanGraphicsPipelineDesc {
            bind_point: VulkanBindPoint::Graphics,
            color_format,
            depth_format,
            sample_count: self.sample_count,
            total_bindings,
            blend_enabled: self.blend_enabled,
        })
    }
}

/// Metal compute pipeline descriptor to validate and lower to Vulkan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalComputePipelineDesc {
    /// Lowered compute shader SPIR-V descriptor.
    pub compute_shader: MetalShaderDesc,
    /// Local threadgroup dimensions `[x, y, z]`.
    pub threads_per_threadgroup: [u32; 3],
}

/// Validated Vulkan compute pipeline mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VulkanComputePipelineDesc {
    /// Always [`VulkanBindPoint::Compute`].
    pub bind_point: VulkanBindPoint,
    /// Validated local workgroup size.
    pub local_size: [u32; 3],
    /// Product `x * y * z` (`1..=MAX_METAL_THREADS_PER_GROUP`).
    pub total_threads: u32,
    /// Lowered descriptor binding count.
    pub binding_count: u32,
}

impl MetalComputePipelineDesc {
    /// Validate SPIR-V header, binding cap, and overflow-free threadgroup size.
    pub const fn validate_and_lower(&self) -> Result<VulkanComputePipelineDesc, MetalBridgeError> {
        if let Err(e) = self.compute_shader.validate() {
            return Err(e);
        }
        let [x, y, z] = self.threads_per_threadgroup;
        if x == 0 || y == 0 || z == 0 {
            return Err(MetalBridgeError::InvalidThreadgroupSize);
        }
        let xy = match x.checked_mul(y) {
            Some(v) => v,
            None => return Err(MetalBridgeError::InvalidThreadgroupSize),
        };
        let total = match xy.checked_mul(z) {
            Some(v) if v <= MAX_METAL_THREADS_PER_GROUP => v,
            _ => return Err(MetalBridgeError::InvalidThreadgroupSize),
        };
        Ok(VulkanComputePipelineDesc {
            bind_point: VulkanBindPoint::Compute,
            local_size: [x, y, z],
            total_threads: total,
            binding_count: self.compute_shader.binding_count,
        })
    }
}

/// Bounds-checked `MTLBlitCommandEncoder` buffer copy descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalBufferCopyDesc {
    /// Source byte offset.
    pub src_offset: u64,
    /// Destination byte offset.
    pub dst_offset: u64,
    /// Copy byte count.
    pub size: u64,
    /// Total source buffer length in bytes.
    pub src_len: u64,
    /// Total destination buffer length in bytes.
    pub dst_len: u64,
}

impl MetalBufferCopyDesc {
    /// Verify non-zero overflow-free source and destination byte intervals.
    pub const fn validate(&self) -> Result<(), MetalBridgeError> {
        if self.size == 0 {
            return Err(MetalBridgeError::OutOfBoundsCopy);
        }
        match self.src_offset.checked_add(self.size) {
            Some(end) if end <= self.src_len => {}
            _ => return Err(MetalBridgeError::OutOfBoundsCopy),
        }
        match self.dst_offset.checked_add(self.size) {
            Some(end) if end <= self.dst_len => {}
            _ => return Err(MetalBridgeError::OutOfBoundsCopy),
        }
        Ok(())
    }
}

/// Validated Metal-to-SPIR-V translation descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalShaderDesc {
    /// First word of lowered SPIR-V module (must be `0x0723_0203`).
    pub spirv_magic: u32,
    /// Total SPIR-V word count (`>= 5`).
    pub word_count: u32,
    /// Number of bound buffers/textures/samplers (`<= MAX_METAL_BINDINGS`).
    pub binding_count: u32,
}

impl MetalShaderDesc {
    /// Validates basic SPIR-V framing and Metal binding table bounds.
    pub const fn validate(&self) -> Result<(), MetalBridgeError> {
        if self.spirv_magic != 0x0723_0203 || self.word_count < 5 {
            return Err(MetalBridgeError::InvalidSpirv);
        }
        if self.binding_count > MAX_METAL_BINDINGS {
            return Err(MetalBridgeError::TooManyBindings);
        }
        Ok(())
    }
}

/// Pure-safe `MTLCommandBuffer` state machine enforcing strict phase order,
/// typed encoder dispatch isolation, and balanced encoder begin/end transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalCommandBuffer {
    phase: CmdBufPhase,
    open_encoders: u32,
    active_encoder: Option<MetalEncoderKind>,
    encoded_draws: u32,
}

impl Default for MetalCommandBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl MetalCommandBuffer {
    /// Creates a new command buffer in [`CmdBufPhase::Created`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: CmdBufPhase::Created,
            open_encoders: 0,
            active_encoder: None,
            encoded_draws: 0,
        }
    }

    /// Returns the current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> CmdBufPhase {
        self.phase
    }

    /// Returns the currently open typed encoder kind, if any.
    #[must_use]
    pub const fn active_encoder(&self) -> Option<MetalEncoderKind> {
        self.active_encoder
    }

    /// Opens an untyped legacy encoder (`Created -> Encoding`).
    pub fn begin_encoder(&mut self) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Created || self.open_encoders != 0 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.phase = CmdBufPhase::Encoding;
        self.open_encoders = 1;
        self.active_encoder = None;
        Ok(())
    }

    /// Opens a typed render/compute/blit encoder (`Created -> Encoding`).
    pub fn begin_typed_encoder(&mut self, kind: MetalEncoderKind) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Created || self.open_encoders != 0 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.phase = CmdBufPhase::Encoding;
        self.open_encoders = 1;
        self.active_encoder = Some(kind);
        Ok(())
    }

    /// Records a validated draw/dispatch inside an active encoder.
    pub fn record_dispatch(&mut self, shader: &MetalShaderDesc) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Encoding || self.open_encoders != 1 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        shader.validate()?;
        self.encoded_draws = self.encoded_draws.saturating_add(1);
        Ok(())
    }

    /// Records a validated graphics draw strictly inside a [`MetalEncoderKind::Render`] encoder.
    pub fn record_render_draw(
        &mut self,
        pipeline: &MetalRenderPipelineDesc,
    ) -> Result<VulkanGraphicsPipelineDesc, MetalBridgeError> {
        if self.phase != CmdBufPhase::Encoding || self.open_encoders != 1 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        if self.active_encoder != Some(MetalEncoderKind::Render) {
            return Err(MetalBridgeError::EncoderMismatch);
        }
        let lowered = pipeline.validate_and_lower()?;
        self.encoded_draws = self.encoded_draws.saturating_add(1);
        Ok(lowered)
    }

    /// Records a validated compute dispatch strictly inside a [`MetalEncoderKind::Compute`] encoder.
    pub fn record_compute_dispatch(
        &mut self,
        pipeline: &MetalComputePipelineDesc,
    ) -> Result<VulkanComputePipelineDesc, MetalBridgeError> {
        if self.phase != CmdBufPhase::Encoding || self.open_encoders != 1 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        if self.active_encoder != Some(MetalEncoderKind::Compute) {
            return Err(MetalBridgeError::EncoderMismatch);
        }
        let lowered = pipeline.validate_and_lower()?;
        self.encoded_draws = self.encoded_draws.saturating_add(1);
        Ok(lowered)
    }

    /// Records a validated buffer copy strictly inside a [`MetalEncoderKind::Blit`] encoder.
    pub fn record_blit_copy(&mut self, copy: &MetalBufferCopyDesc) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Encoding || self.open_encoders != 1 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        if self.active_encoder != Some(MetalEncoderKind::Blit) {
            return Err(MetalBridgeError::EncoderMismatch);
        }
        copy.validate()?;
        self.encoded_draws = self.encoded_draws.saturating_add(1);
        Ok(())
    }

    /// Closes the active encoder (`Encoding -> Created` ready to commit or open another).
    pub fn end_encoder(&mut self) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Encoding || self.open_encoders != 1 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.open_encoders = 0;
        self.active_encoder = None;
        self.phase = CmdBufPhase::Created;
        Ok(())
    }

    /// Commits the command buffer (`Created` with zero open encoders -> `Committed`).
    pub fn commit(&mut self) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Created || self.open_encoders != 0 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.phase = CmdBufPhase::Committed;
        Ok(())
    }

    /// Marks the command buffer scheduled onto the Vulkan queue.
    pub fn mark_scheduled(&mut self) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Committed {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.phase = CmdBufPhase::Scheduled;
        Ok(())
    }

    /// Marks the command buffer completed once its Vulkan fence signals.
    pub fn mark_completed(&mut self) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Scheduled {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.phase = CmdBufPhase::Completed;
        Ok(())
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn metal_cmdbuf_enforces_encoder_pairing_and_phase_order() {
        let mut cb = MetalCommandBuffer::new();
        let shader = MetalShaderDesc {
            spirv_magic: 0x0723_0203,
            word_count: 16,
            binding_count: 4,
        };
        cb.begin_encoder().unwrap();
        assert_eq!(cb.commit(), Err(MetalBridgeError::InvalidPhase));
        cb.record_dispatch(&shader).unwrap();
        cb.end_encoder().unwrap();
        cb.commit().unwrap();
        cb.mark_scheduled().unwrap();
        cb.mark_completed().unwrap();
        assert_eq!(cb.phase(), CmdBufPhase::Completed);
        assert_eq!(cb.begin_encoder(), Err(MetalBridgeError::InvalidPhase));
    }
}
