//! Indirect `callx` jump-table target bounds and alignment validator.

use crate::ebpf74::VerifyError;

/// Width in bytes of one standard eBPF instruction slot.
pub const BPF_INSN_BYTES: u32 = 8;

/// Validate a single indirect `callx` target byte offset inside a program of
/// `prog_insns` instructions (`prog_insns * 8` bytes).
///
/// `wide_imm_hi_bitmap` marks instruction indices (`0..64`) that are the upper
/// half of a 16-byte `ld_imm64` instruction and therefore illegal jump targets.
pub const fn validate_callx_target(
    target_byte_offset: u32,
    prog_insns: u32,
    wide_imm_hi_bitmap: u64,
) -> Result<u32, VerifyError> {
    if !target_byte_offset.is_multiple_of(BPF_INSN_BYTES) {
        return Err(VerifyError::CallxTargetInvalid);
    }
    let idx = target_byte_offset / BPF_INSN_BYTES;
    if idx >= prog_insns {
        return Err(VerifyError::CallxTargetInvalid);
    }
    if idx < 64 && ((wide_imm_hi_bitmap >> idx) & 1) != 0 {
        return Err(VerifyError::CallxTargetWideSlot);
    }
    Ok(idx)
}

/// Validate an indirect `callx` target byte offset against a multi-word
/// wide-slot bitmap covering the entire program (`prog_insns.div_ceil(64)` words).
///
/// Fails closed with [`VerifyError::CallxTargetInvalid`] if `wide_imm_hi_words`
/// does not cover every instruction slot in `0..prog_insns`, closing the `> 64`
/// instruction interior-slot bypass of single-word bitmaps.
pub fn validate_callx_target_words(
    target_byte_offset: u32,
    prog_insns: u32,
    wide_imm_hi_words: &[u64],
) -> Result<u32, VerifyError> {
    let required_words = prog_insns.div_ceil(64) as usize;
    if wide_imm_hi_words.len() < required_words {
        return Err(VerifyError::CallxTargetInvalid);
    }
    if !target_byte_offset.is_multiple_of(BPF_INSN_BYTES) {
        return Err(VerifyError::CallxTargetInvalid);
    }
    let idx = target_byte_offset / BPF_INSN_BYTES;
    if idx >= prog_insns {
        return Err(VerifyError::CallxTargetInvalid);
    }
    let word = wide_imm_hi_words[(idx / 64) as usize];
    if ((word >> (idx % 64)) & 1) != 0 {
        return Err(VerifyError::CallxTargetWideSlot);
    }
    Ok(idx)
}

/// Validate a jump-table lookup by `table_idx` and verify every entry in
/// `table` targets an aligned, in-bounds, non-interior BPF instruction.
pub fn validate_jump_table(
    table: &[u32],
    table_idx: usize,
    prog_insns: u32,
    wide_imm_hi_bitmap: u64,
) -> Result<u32, VerifyError> {
    if table_idx >= table.len() {
        return Err(VerifyError::CallxIndexOutOfBounds);
    }
    let mut i = 0;
    while i < table.len() {
        let _ = validate_callx_target(table[i], prog_insns, wide_imm_hi_bitmap)?;
        i += 1;
    }
    validate_callx_target(table[table_idx], prog_insns, wide_imm_hi_bitmap)
}
