//! Pure-safe `MTLDevice` / `MTLCommandBuffer` / SPIR-V Metal-over-Vulkan
//! bridge state machine.

/// Maximum descriptor bindings allowed per translated Metal shader argument table.
pub const MAX_METAL_BINDINGS: u32 = 32;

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

/// Errors returned by [`MetalCommandBuffer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetalBridgeError {
    /// Operation is illegal in the current [`CmdBufPhase`].
    InvalidPhase,
    /// Translated shader exceeded [`MAX_METAL_BINDINGS`].
    TooManyBindings,
    /// SPIR-V word count was zero or invalid magic.
    InvalidSpirv,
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

/// Pure-safe `MTLCommandBuffer` state machine enforcing strict phase order and
/// balanced encoder begin/end transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MetalCommandBuffer {
    phase: CmdBufPhase,
    open_encoders: u32,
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
            encoded_draws: 0,
        }
    }

    /// Returns the current lifecycle phase.
    #[must_use]
    pub const fn phase(&self) -> CmdBufPhase {
        self.phase
    }

    /// Opens a render/compute/blit encoder (`Created -> Encoding`).
    pub fn begin_encoder(&mut self) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Created || self.open_encoders != 0 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.phase = CmdBufPhase::Encoding;
        self.open_encoders = 1;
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

    /// Closes the active encoder (`Encoding -> Created` ready to commit or open another).
    pub fn end_encoder(&mut self) -> Result<(), MetalBridgeError> {
        if self.phase != CmdBufPhase::Encoding || self.open_encoders != 1 {
            return Err(MetalBridgeError::InvalidPhase);
        }
        self.open_encoders = 0;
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
