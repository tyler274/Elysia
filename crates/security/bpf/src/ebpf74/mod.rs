//! Pure-safe `#![no_std]` Linux 7.4 eBPF verifier models covering SCEV loop
//! bounds, indirect `callx` jump-table validation, `unwind_goto`/`unwind_exit`
//! frame balancing, and ML-DSA post-quantum signed loader envelopes (`DAB-539`).

pub mod callx;
pub mod loader;
pub mod mldsa;
pub mod scev;
pub mod unwind;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use callx::{
    BPF_INSN_BYTES, validate_callx_target, validate_callx_target_words, validate_jump_table,
};
pub use loader::{
    LoaderSlotTable, SLOT_EMPTY, SLOT_LOADED, SLOT_REJECTED, SLOT_VERIFIED, SLOT_VERIFYING,
};
pub use mldsa::{
    MLDSA44_PK_LEN, MLDSA44_SIG_LEN, MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA87_PK_LEN,
    MLDSA87_SIG_LEN, MlDsaLevel, PQ_BPF_HEADER_LEN, PQ_BPF_MAGIC, PqBpfEnvelopeHeader,
    validate_pq_envelope,
};
pub use scev::{ScevLoop, verify_scev_bound};
pub use unwind::{FrameState, MAX_FRAME_DEPTH, validate_unwind_exit, validate_unwind_goto};

/// Fail-closed verification error returned by `elysian-ebpf74-verifier`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Zero stride prevents monotonic progress.
    ZeroStride,
    /// Affine induction variable would overflow `i64`.
    ScevOverflow,
    /// Loop does not converge toward `limit` within `max_iters`.
    UnboundedLoop,
    /// Indirect `callx` table index out of bounds.
    CallxIndexOutOfBounds,
    /// Indirect `callx` target outside program text or unaligned.
    CallxTargetInvalid,
    /// Indirect `callx` target lands inside a wide `ld_imm64` slot.
    CallxTargetWideSlot,
    /// Unwind frame depth out of range.
    UnwindDepthInvalid,
    /// Unwind landing pad target outside current frame bounds.
    UnwindPadOutOfBounds,
    /// `unwind_exit` attempted with leaked locks or references.
    UnwindResourceLeak,
    /// Invalid PQ envelope magic or header length.
    PqHeaderInvalid,
    /// Envelope length mismatch or arithmetic overflow.
    PqLengthMismatch,
    /// Security epoch regressed below minimum allowed epoch.
    PqEpochRollback,
    /// Program digest is all zeroes (unbound signature).
    PqZeroDigest,
}
