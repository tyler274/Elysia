//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use crate::ebpf74::callx::{BPF_INSN_BYTES, validate_callx_target, validate_callx_target_words};
use crate::ebpf74::loader::{LoaderSlotTable, SLOT_LOADED, SLOT_REJECTED};
use crate::ebpf74::mldsa::{
    MlDsaLevel, PQ_BPF_HEADER_LEN, PqBpfEnvelopeHeader, validate_pq_envelope,
};
use crate::ebpf74::scev::{ScevLoop, verify_scev_bound};
use crate::ebpf74::unwind::{
    FrameState, MAX_FRAME_DEPTH, validate_unwind_exit, validate_unwind_goto,
};

#[kani::proof]
fn kani_scev_verified_loop_respects_max_and_no_zero_stride() {
    let init: i16 = kani::any();
    let stride: i8 = kani::any();
    let limit: i16 = kani::any();
    let max_iters: u16 = kani::any();
    let spec = ScevLoop {
        init: init as i64,
        stride: stride as i64,
        limit: limit as i64,
        max_iters: max_iters as u64,
    };
    if let Ok(trip) = verify_scev_bound(spec) {
        assert!(spec.stride != 0);
        assert!(trip <= spec.max_iters);
        if trip > 0 {
            let end = (spec.init as i128) + (trip as i128) * (spec.stride as i128);
            assert!(end >= i64::MIN as i128 && end <= i64::MAX as i128);
        }
    } else if spec.stride == 0 {
        assert!(verify_scev_bound(spec).is_err());
    }
    assert!(
        verify_scev_bound(ScevLoop {
            init: i64::MAX - 2,
            stride: 4,
            limit: i64::MAX,
            max_iters: 4,
        })
        .is_err()
    );
}

#[kani::proof]
fn kani_callx_target_aligned_in_bounds_no_wide_slot() {
    let off: u32 = kani::any();
    let prog_insns: u32 = kani::any();
    let wide: u64 = kani::any();
    if let Ok(idx) = validate_callx_target(off, prog_insns, wide) {
        assert!(off % BPF_INSN_BYTES == 0);
        assert!(idx == off / BPF_INSN_BYTES);
        assert!(idx < prog_insns);
        if idx < 64 {
            assert!(((wide >> idx) & 1) == 0);
        }
    }
}

#[kani::proof]
fn kani_callx_target_words_covers_above_64() {
    let off: u32 = kani::any();
    let prog_insns: u32 = kani::any();
    let w0: u64 = kani::any();
    let w1: u64 = kani::any();
    let words = [w0, w1];
    if let Ok(idx) = validate_callx_target_words(off, prog_insns, &words) {
        assert!(off % BPF_INSN_BYTES == 0);
        assert!(idx < prog_insns);
        assert!(prog_insns <= 128);
        let bit = (words[(idx / 64) as usize] >> (idx % 64)) & 1;
        assert_eq!(bit, 0);
    }
}

#[kani::proof]
fn kani_unwind_balance_checks_sound() {
    let frame = FrameState {
        depth: kani::any(),
        pad_start_insn: kani::any(),
        pad_end_insn: kani::any(),
        locks_held: kani::any(),
        refs_held: kani::any(),
    };
    let target: u32 = kani::any();
    if validate_unwind_goto(frame, target).is_ok() {
        assert!(frame.depth < MAX_FRAME_DEPTH);
        assert!(target >= frame.pad_start_insn && target < frame.pad_end_insn);
    }
    if validate_unwind_exit(frame).is_ok() {
        assert!(frame.depth < MAX_FRAME_DEPTH);
        assert!(frame.locks_held == 0 && frame.refs_held == 0);
    }
}

#[kani::proof]
fn kani_pq_envelope_length_and_epoch_sound() {
    let sel: u8 = kani::any();
    let level = match sel % 3 {
        0 => MlDsaLevel::MlDsa44,
        1 => MlDsaLevel::MlDsa65,
        _ => MlDsaLevel::MlDsa87,
    };
    let mut digest = [0u8; 32];
    digest[0] = kani::any();
    let header = PqBpfEnvelopeHeader {
        magic: *b"EBPF74PQ",
        level,
        security_epoch: kani::any(),
        prog_len: kani::any(),
        prog_sha256: digest,
    };
    let total: usize = kani::any();
    let min_epoch: u32 = kani::any();
    if let Ok(expected) = validate_pq_envelope(header, total, min_epoch) {
        assert!(header.security_epoch >= min_epoch);
        assert!(header.prog_len > 0 && header.prog_len % 8 == 0);
        assert!(digest[0] != 0);
        assert_eq!(expected, total);
        assert!(expected > PQ_BPF_HEADER_LEN);
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_loader_table_terminal_states_absorbing() {
    let table: LoaderSlotTable<2> = LoaderSlotTable::new();
    let idx: usize = kani::any();
    let reject: bool = kani::any();
    if idx >= 2 {
        assert!(!table.try_begin_verify(idx));
        return;
    }
    assert!(table.try_begin_verify(idx));
    assert!(!table.try_begin_verify(idx));
    assert!(table.mark_verified(idx));
    if reject {
        assert!(table.try_reject(idx));
        assert!(!table.try_commit_load(idx));
        assert_eq!(table.raw(idx), Some(SLOT_REJECTED));
    } else {
        assert!(table.try_commit_load(idx));
        assert!(!table.try_reject(idx));
        assert_eq!(table.raw(idx), Some(SLOT_LOADED));
    }
}
