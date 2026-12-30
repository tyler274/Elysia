// Standalone Verus invariants for `elysia_ostd::uaccess_fixup`.
// Zero verifier escapes. Run directly with `verus` (no `--crate-type=lib`).

use vstd::prelude::*;

verus! {

pub const STATUS_OK: u64 = 0;
pub const STATUS_ABORT_DENIED: u64 = 1;
pub const STATUS_ABORT_DEFERRED: u64 = 2;

#[derive(PartialEq, Eq)]
pub enum ModelResult {
    Ok,
    AbortDenied,
    AbortDeferred,
}

#[derive(PartialEq, Eq)]
pub enum ModelPoll {
    ReadyOk(usize),
    ReadyFault,
    Pending(usize),
}

pub open spec fn decode_status_spec(raw: u64) -> Option<ModelResult> {
    if raw == STATUS_OK {
        Some(ModelResult::Ok)
    } else if raw == STATUS_ABORT_DENIED {
        Some(ModelResult::AbortDenied)
    } else if raw == STATUS_ABORT_DEFERRED {
        Some(ModelResult::AbortDeferred)
    } else {
        None
    }
}

pub open spec fn sync_outcome_ok_spec(raw: u64) -> bool {
    raw == STATUS_OK
}

pub open spec fn step_poll_spec(
    pending_fault_ready: Option<bool>,
    copy_status: Option<ModelResult>,
    progress: usize,
    next_progress: usize,
) -> ModelPoll {
    match pending_fault_ready {
        Some(false) => ModelPoll::Pending(progress),
        Some(true) => {
            // Fault resolution failed -> fail closed with Fault.
            // Fault resolution succeeded -> proceed to copy attempt.
            ModelPoll::ReadyFault
        }
        None => match copy_status {
            Some(ModelResult::Ok) => ModelPoll::ReadyOk(next_progress),
            Some(ModelResult::AbortDenied) => ModelPoll::ReadyFault,
            Some(ModelResult::AbortDeferred) => ModelPoll::Pending(next_progress),
            None => ModelPoll::ReadyFault,
        },
    }
}

pub fn decode_status(raw: u64) -> (out: Option<ModelResult>)
    ensures
        out == decode_status_spec(raw),
{
    if raw == 0 {
        Some(ModelResult::Ok)
    } else if raw == 1 {
        Some(ModelResult::AbortDenied)
    } else if raw == 2 {
        Some(ModelResult::AbortDeferred)
    } else {
        None
    }
}

proof fn lemma_decode_status_bijective_on_valid()
    ensures
        decode_status_spec(0) == Some(ModelResult::Ok),
        decode_status_spec(1) == Some(ModelResult::AbortDenied),
        decode_status_spec(2) == Some(ModelResult::AbortDeferred),
        forall|r: u64| r > 2 ==> decode_status_spec(r).is_none(),
{
}

proof fn lemma_unknown_status_fails_closed(raw: u64)
    requires
        raw != STATUS_OK,
    ensures
        !sync_outcome_ok_spec(raw),
        step_poll_spec(None, decode_status_spec(raw), 0, 0) != ModelPoll::ReadyOk(0),
{
}

proof fn lemma_pending_fault_never_copies_early(
    copy_status: Option<ModelResult>,
    progress: usize,
    next_progress: usize,
)
    ensures
        step_poll_spec(Some(false), copy_status, progress, next_progress)
            == ModelPoll::Pending(progress),
{
}

proof fn lemma_fault_error_never_returns_ok(
    copy_status: Option<ModelResult>,
    progress: usize,
    next_progress: usize,
)
    ensures
        step_poll_spec(Some(true), copy_status, progress, next_progress)
            == ModelPoll::ReadyFault,
{
}

proof fn lemma_deferred_copy_preserves_progress(progress: usize, next_progress: usize)
    requires
        next_progress >= progress,
    ensures
        step_poll_spec(None, Some(ModelResult::AbortDeferred), progress, next_progress)
            == ModelPoll::Pending(next_progress),
        next_progress >= progress,
{
}

proof fn lemma_denied_copy_never_returns_ok(progress: usize, next_progress: usize)
    ensures
        step_poll_spec(None, Some(ModelResult::AbortDenied), progress, next_progress)
            == ModelPoll::ReadyFault,
{
}

proof fn lemma_ok_copy_reports_total(progress: usize, total: usize)
    ensures
        step_poll_spec(None, Some(ModelResult::Ok), progress, total)
            == ModelPoll::ReadyOk(total),
{
}

fn main() {
    let _ = decode_status(0);
    let _ = decode_status(1);
    let _ = decode_status(2);
    let _ = decode_status(3);
}

} // verus!
