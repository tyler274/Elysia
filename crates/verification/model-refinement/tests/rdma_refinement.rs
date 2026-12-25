//! Stateful model-to-implementation refinement tests for `rdma` against
//! `formal/verus/rdma_dma_pin_invariants.rs`.

use std::sync::Arc;

use model_refinement::{RefinementPair, const_matches_u64, run_refinement_trace};
use rdma::handle::ObjectKind;
use rdma::pin::{DmaGate, DmaTicket, PinPhase};
use rdma::quota::PAGE_SIZE;
use rdma::table::ResourceTable;

// Spec phase ordinals from `formal/verus/rdma_dma_pin_invariants.rs`.
const SPEC_PINNED: u8 = 0;
const SPEC_MAPPED: u8 = 1;
const SPEC_REVOKING: u8 = 2;
const SPEC_UNMAPPED: u8 = 3;
const SPEC_QUIESCED: u8 = 4;
const SPEC_RELEASED: u8 = 5;

#[derive(Clone, Debug)]
struct RdmaPinModel {
    phase: u8,
    inflight: u64,
    unmapped: bool,
    freed: bool,
}

enum PinOp {
    CompleteMap,
    BeginDma,
    EndDma,
    Revoke,
    CompleteUnmap,
    TryQuiesce,
    Release,
}

struct RdmaPinPair {
    model: RdmaPinModel,
    gate: Arc<DmaGate>,
    tickets: Vec<DmaTicket>,
}

impl RdmaPinPair {
    fn new() -> Self {
        Self {
            model: RdmaPinModel {
                phase: SPEC_PINNED,
                inflight: 0,
                unmapped: false,
                freed: false,
            },
            gate: Arc::new(DmaGate::new()),
            tickets: Vec::new(),
        }
    }
}

impl RefinementPair<PinOp> for RdmaPinPair {
    fn model_invariant(&self) -> bool {
        // Core Verus safety invariants:
        // - freed => phase == RELEASED && unmapped && inflight == 0
        // - unmapped => phase >= UNMAPPED
        (!self.model.freed
            || (self.model.phase == SPEC_RELEASED
                && self.model.unmapped
                && self.model.inflight == 0))
            && (!self.model.unmapped || self.model.phase >= SPEC_UNMAPPED)
    }

    fn impl_invariant(&self) -> bool {
        self.gate.inflight() == self.tickets.len() as u64
    }

    fn refines(&self) -> bool {
        (self.gate.phase() as u8) == self.model.phase && self.gate.inflight() == self.model.inflight
    }

    fn step_model(&mut self, op: &PinOp) -> bool {
        match op {
            PinOp::CompleteMap if self.model.phase == SPEC_PINNED => {
                self.model.phase = SPEC_MAPPED;
                true
            }
            PinOp::BeginDma if self.model.phase == SPEC_MAPPED => {
                self.model.inflight += 1;
                true
            }
            PinOp::EndDma if self.model.inflight > 0 => {
                self.model.inflight -= 1;
                true
            }
            PinOp::Revoke if self.model.phase < SPEC_REVOKING => {
                self.model.phase = SPEC_REVOKING;
                true
            }
            PinOp::CompleteUnmap if self.model.phase == SPEC_REVOKING => {
                self.model.phase = SPEC_UNMAPPED;
                self.model.unmapped = true;
                true
            }
            PinOp::TryQuiesce if self.model.phase == SPEC_UNMAPPED && self.model.inflight == 0 => {
                self.model.phase = SPEC_QUIESCED;
                true
            }
            PinOp::Release if self.model.phase == SPEC_QUIESCED => {
                self.model.phase = SPEC_RELEASED;
                self.model.freed = true;
                true
            }
            _ => false,
        }
    }

    fn step_impl(&mut self, op: &PinOp) -> bool {
        match op {
            PinOp::CompleteMap => self.gate.complete_map().is_ok(),
            PinOp::BeginDma => match self.gate.try_begin_dma() {
                Ok(t) => {
                    self.tickets.push(t);
                    true
                }
                Err(_) => false,
            },
            PinOp::EndDma => self.tickets.pop().is_some(),
            PinOp::Revoke => self.gate.revoke(),
            PinOp::CompleteUnmap => self.gate.complete_unmap().is_ok(),
            PinOp::TryQuiesce => self.gate.try_quiesce().is_ok(),
            PinOp::Release => self.gate.release().is_ok(),
        }
    }
}

#[test]
fn rdma_constant_parity_matches_verus_specs() {
    assert!(const_matches_u64(
        SPEC_PINNED as u64,
        PinPhase::Pinned as u64
    ));
    assert!(const_matches_u64(
        SPEC_MAPPED as u64,
        PinPhase::Mapped as u64
    ));
    assert!(const_matches_u64(
        SPEC_REVOKING as u64,
        PinPhase::Revoking as u64
    ));
    assert!(const_matches_u64(
        SPEC_UNMAPPED as u64,
        PinPhase::Unmapped as u64
    ));
    assert!(const_matches_u64(
        SPEC_QUIESCED as u64,
        PinPhase::Quiesced as u64
    ));
    assert!(const_matches_u64(
        SPEC_RELEASED as u64,
        PinPhase::Released as u64
    ));
    assert!(const_matches_u64(4096, PAGE_SIZE));
}

#[test]
fn rdma_dma_pin_trace_refines_revoke_before_free() {
    let mut pair = RdmaPinPair::new();
    let trace = [
        // Cannot admit DMA or release before mapping.
        PinOp::BeginDma,
        PinOp::CompleteUnmap,
        PinOp::TryQuiesce,
        PinOp::Release,
        // Map and admit two inflight DMA ops.
        PinOp::CompleteMap,
        PinOp::CompleteMap,
        PinOp::BeginDma,
        PinOp::BeginDma,
        // Revoke blocks new DMA immediately.
        PinOp::Revoke,
        PinOp::BeginDma,
        PinOp::Revoke,
        // Cannot quiesce or release while DMA is inflight.
        PinOp::TryQuiesce,
        PinOp::Release,
        // Unmap while inflight is allowed, quiesce must still wait.
        PinOp::CompleteUnmap,
        PinOp::TryQuiesce,
        PinOp::EndDma,
        PinOp::TryQuiesce,
        PinOp::EndDma,
        // Now quiesce and release succeed in strict order.
        PinOp::TryQuiesce,
        PinOp::Release,
        PinOp::Release,
    ];
    let stats = run_refinement_trace(&mut pair, &trace).expect("rdma pin trace refines");
    assert_eq!(stats.steps, trace.len());
    assert_eq!(pair.gate.phase(), PinPhase::Released);
    assert_eq!(pair.gate.inflight(), 0);
}

#[test]
fn rdma_resource_table_dag_invariants() {
    let mut table = ResourceTable::<16>::new();
    assert!(table.check_invariants());
    let dev = table.create_device().expect("create device");
    let ctx = table.create_context(dev).expect("create context");
    let pd = table.alloc_pd(ctx).expect("alloc pd");
    assert!(table.check_invariants());

    // Parent with live dependent cannot be destroyed.
    assert!(table.destroy(ctx).is_err());
    assert!(table.destroy(dev).is_err());
    assert_eq!(ObjectKind::Pd, ObjectKind::Pd);

    table.destroy(pd).expect("destroy pd");
    table.destroy(ctx).expect("destroy ctx");
    table.destroy(dev).expect("destroy dev");
    assert!(table.check_invariants());
}
