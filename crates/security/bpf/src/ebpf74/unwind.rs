//! Rust panic `unwind_goto` and `unwind_exit` frame-balance checker.

use crate::ebpf74::VerifyError;

/// Maximum nested eBPF subprogram frame depth (`0..=7`).
pub const MAX_FRAME_DEPTH: u8 = 8;

/// Verified resource-balance state for one active eBPF call frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameState {
    /// Current frame depth (`0..MAX_FRAME_DEPTH`).
    pub depth: u8,
    /// First instruction index of this frame's landing-pad region.
    pub pad_start_insn: u32,
    /// Exclusive end instruction index of this frame's landing-pad region.
    pub pad_end_insn: u32,
    /// Number of spinlocks currently held in this frame.
    pub locks_held: u16,
    /// Number of live kernel/map references held in this frame.
    pub refs_held: u16,
}

/// Validate an `unwind_goto` jump to `target_insn` within the current frame.
pub const fn validate_unwind_goto(frame: FrameState, target_insn: u32) -> Result<(), VerifyError> {
    if frame.depth >= MAX_FRAME_DEPTH {
        return Err(VerifyError::UnwindDepthInvalid);
    }
    if frame.pad_start_insn >= frame.pad_end_insn {
        return Err(VerifyError::UnwindPadOutOfBounds);
    }
    if target_insn < frame.pad_start_insn || target_insn >= frame.pad_end_insn {
        return Err(VerifyError::UnwindPadOutOfBounds);
    }
    Ok(())
}

/// Validate an `unwind_exit` terminating a frame, failing closed if any lock
/// or object reference remains held.
pub const fn validate_unwind_exit(frame: FrameState) -> Result<(), VerifyError> {
    if frame.depth >= MAX_FRAME_DEPTH {
        return Err(VerifyError::UnwindDepthInvalid);
    }
    if frame.locks_held != 0 || frame.refs_held != 0 {
        return Err(VerifyError::UnwindResourceLeak);
    }
    Ok(())
}
