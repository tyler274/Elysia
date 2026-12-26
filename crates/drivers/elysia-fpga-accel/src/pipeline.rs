//! Unified FPGA accelerator dispatch runtime with fail-closed poison latching
//! and automatic graceful GPU/CPU fallback.

use crate::common::{
    AccelBackend, AccelError, AccelHealth, AccelKind, AtomicAccelGate, DESCRIPTOR_BYTES,
    OffloadRing, is_poison_u32, resolve_dispatch_backend,
};

/// Result of submitting a validated 64-byte descriptor through the runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DispatchOutcome {
    /// Backend that executed (or should execute) the request.
    pub backend: AccelBackend,
    /// `true` iff a fallback path was selected instead of the FPGA hardware core.
    pub used_fallback: bool,
    /// Sequence identifier of the dispatched request.
    pub seq_id: u32,
}

/// Hardware completion status returned by an FPGA slot driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompletionEvent {
    /// Sequence identifier matching the submitted descriptor.
    pub seq_id: u32,
    /// Hardware status register value (`0` = OK, `0xFFFF_FFFF` = link poison).
    pub status: u32,
}

/// Pure-safe accelerator runtime managing health gating, bounded ring queueing,
/// and deterministic fallback counters.
pub struct FpgaAccelRuntime {
    kind: AccelKind,
    gpu_available: bool,
    gate: AtomicAccelGate,
    ring: OffloadRing<(u32, [u8; DESCRIPTOR_BYTES]), 16>,
    fpga_submitted: u64,
    gpu_fallbacks: u64,
    cpu_fallbacks: u64,
    poison_events: u64,
}

impl FpgaAccelRuntime {
    /// Creates a new accelerator runtime for `kind`.
    #[cfg(not(all(test, loom)))]
    pub const fn new(kind: AccelKind, initial_health: AccelHealth, gpu_available: bool) -> Self {
        Self {
            kind,
            gpu_available,
            gate: AtomicAccelGate::new(initial_health),
            ring: OffloadRing::new(),
            fpga_submitted: 0,
            gpu_fallbacks: 0,
            cpu_fallbacks: 0,
            poison_events: 0,
        }
    }

    /// Creates a new accelerator runtime for `kind`.
    #[cfg(all(test, loom))]
    pub fn new(kind: AccelKind, initial_health: AccelHealth, gpu_available: bool) -> Self {
        Self {
            kind,
            gpu_available,
            gate: AtomicAccelGate::new(initial_health),
            ring: OffloadRing::new(),
            fpga_submitted: 0,
            gpu_fallbacks: 0,
            cpu_fallbacks: 0,
            poison_events: 0,
        }
    }

    /// Returns the accelerator family managed by this runtime.
    #[inline]
    pub const fn kind(&self) -> AccelKind {
        self.kind
    }

    /// Returns the current observed accelerator health.
    #[inline]
    pub fn health(&self) -> AccelHealth {
        self.gate.health()
    }

    /// Returns the number of requests queued on the FPGA hardware ring.
    #[inline]
    pub const fn pending_fpga(&self) -> usize {
        self.ring.len()
    }

    /// Returns `(fpga_submitted, gpu_fallbacks, cpu_fallbacks, poison_events)`.
    #[inline]
    pub const fn stats(&self) -> (u64, u64, u64, u64) {
        (
            self.fpga_submitted,
            self.gpu_fallbacks,
            self.cpu_fallbacks,
            self.poison_events,
        )
    }

    /// Latches a fault/poison/absent state and drains any pending FPGA requests
    /// into fallback counters so no queued work is silently lost.
    pub fn latch_and_drain(&mut self, health: AccelHealth) -> usize {
        if matches!(health, AccelHealth::Poisoned) {
            self.poison_events = self.poison_events.saturating_add(1);
        }
        let effective = self.gate.latch_health(health);
        let fallback_backend = resolve_dispatch_backend(effective, self.kind, self.gpu_available);
        let mut drained = 0usize;
        self.ring.drain_with(|_| {
            drained += 1;
            match fallback_backend {
                AccelBackend::GpuFallback => {
                    self.gpu_fallbacks = self.gpu_fallbacks.saturating_add(1);
                }
                AccelBackend::CpuFallback | AccelBackend::Fpga => {
                    self.cpu_fallbacks = self.cpu_fallbacks.saturating_add(1);
                }
            }
        });
        drained
    }

    /// Submits an encoded 64-byte descriptor with automatic fail-closed fallback.
    ///
    /// If the FPGA is healthy and has ring capacity, enqueues the frame on the
    /// hardware ring; otherwise routes cleanly to `GpuFallback` or `CpuFallback`.
    pub fn submit(
        &mut self,
        seq_id: u32,
        frame: [u8; DESCRIPTOR_BYTES],
    ) -> Result<DispatchOutcome, AccelError> {
        let backend = resolve_dispatch_backend(self.gate.health(), self.kind, self.gpu_available);
        if matches!(backend, AccelBackend::Fpga) {
            if self.ring.push((seq_id, frame)).is_ok() {
                self.fpga_submitted = self.fpga_submitted.saturating_add(1);
                return Ok(DispatchOutcome {
                    backend: AccelBackend::Fpga,
                    used_fallback: false,
                    seq_id,
                });
            }
            // Ring saturated: gracefully fall back instead of dropping work.
            let fb = resolve_dispatch_backend(AccelHealth::Degraded, self.kind, self.gpu_available);
            self.record_fallback(fb);
            return Ok(DispatchOutcome {
                backend: fb,
                used_fallback: true,
                seq_id,
            });
        }
        self.record_fallback(backend);
        Ok(DispatchOutcome {
            backend,
            used_fallback: true,
            seq_id,
        })
    }

    /// Processes a hardware completion event, auto-latching `Poisoned` and
    /// draining queued work on `0xFFFF_FFFF` status or sequence mismatch.
    pub fn complete(&mut self, event: CompletionEvent) -> Result<(), AccelError> {
        if is_poison_u32(event.status) {
            self.latch_and_drain(AccelHealth::Poisoned);
            return Err(AccelError::DevicePoisoned);
        }
        let (expected_seq, _) = self.ring.pop()?;
        if expected_seq != event.seq_id {
            self.latch_and_drain(AccelHealth::Faulted);
            return Err(AccelError::SequenceMismatch);
        }
        if event.status != 0 {
            self.latch_and_drain(AccelHealth::Faulted);
            return Err(AccelError::InvalidDescriptor);
        }
        Ok(())
    }

    #[inline]
    fn record_fallback(&mut self, backend: AccelBackend) {
        match backend {
            AccelBackend::GpuFallback => {
                self.gpu_fallbacks = self.gpu_fallbacks.saturating_add(1);
            }
            AccelBackend::CpuFallback | AccelBackend::Fpga => {
                self.cpu_fallbacks = self.cpu_fallbacks.saturating_add(1);
            }
        }
    }
}
