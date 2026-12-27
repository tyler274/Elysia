/-
  Core Lean 4 mechanization of monotonic TCP handle liveness, deferred reap,
  and slot-reuse ABA-freedom mirroring `crates/net/net-sockopt/src/tcp_liveness.rs`
  and `formal/verus/tcp_handle_liveness_and_virtio_net.rs` (`DAB-1829`).

  Zero external dependencies (core Lean 4 only; no Mathlib, zero `sorry`,
  zero `admit`, zero custom `axiom`).
-/

namespace Elysia.TcpHandleReapLiveness

/-- Lifecycle state of an owned `smoltcp` `SocketHandle` guard. -/
structure HandleState where
  alive  : Bool
  reaped : Bool
deriving DecidableEq, Repr

/-- Safety invariant: a handle can never be simultaneously alive and reaped. -/
def validState (s : HandleState) : Prop :=
  ¬(s.alive = true ∧ s.reaped = true)

/-- Initial state created by `TcpHandleLiveness::new`. -/
def initState : HandleState :=
  { alive := true, reaped := false }

/-- Teardown transition performed by `TcpHandleLiveness::mark_dead`. -/
def markDead (s : HandleState) : HandleState :=
  { alive := false, reaped := s.reaped }

/-- Deferred-reap transition performed by `TcpHandleLiveness::try_mark_reaped`. -/
def tryReap (s : HandleState) : HandleState :=
  if s.alive = false ∧ s.reaped = false then
    { alive := false, reaped := true }
  else
    s

/-- Slot polling guard mirroring `can_poll_tcp_slot`. -/
def canPollSlot (s : HandleState) (slotPresent : Bool) : Bool :=
  s.alive && slotPresent

/-- Narrow `eth0` default inbound firewall rule mirroring `is_default_eth0_input_allowed`. -/
def sshPort : Nat := 22

def eth0InputAllowed (isEth0 isTcp : Bool) (dstPort : Nat) : Bool :=
  isEth0 && isTcp && decide (dstPort = sshPort)

/-- Single-step lifecycle events. -/
inductive Event where
  | drop
  | reap
deriving DecidableEq, Repr

def step (s : HandleState) (e : Event) : HandleState :=
  match e with
  | .drop => markDead s
  | .reap => tryReap s

def runTrace : HandleState → List Event → HandleState
  | s, [] => s
  | s, e :: es => runTrace (step s e) es

/-- Initial state satisfies the safety invariant. -/
theorem initState_valid : validState initState := by
  intro h
  cases h with
  | intro _ hr => cases hr

/-- `markDead` preserves `validState`. -/
theorem markDead_preserves_valid (s : HandleState) (_hv : validState s) :
    validState (markDead s) := by
  intro h
  cases h with
  | intro ha _ => cases ha

/-- `tryReap` preserves `validState`. -/
theorem tryReap_preserves_valid (s : HandleState) (hv : validState s) :
    validState (tryReap s) := by
  unfold tryReap
  by_cases hc : s.alive = false ∧ s.reaped = false
  · simp [hc, validState]
  · simp [hc]
    exact hv

/-- Any arbitrary-length trace preserves `validState` (unbounded induction). -/
theorem trace_preserves_valid (s : HandleState) (es : List Event) (hv : validState s) :
    validState (runTrace s es) := by
  induction es generalizing s with
  | nil => exact hv
  | cons e rest ih =>
    apply ih
    cases e with
    | drop => exact markDead_preserves_valid s hv
    | reap => exact tryReap_preserves_valid s hv

/-- Monotonicity: once `alive = false`, no event can ever resurrect the handle. -/
theorem dead_never_resurrects (s : HandleState) (es : List Event) (hd : s.alive = false) :
    (runTrace s es).alive = false := by
  induction es generalizing s with
  | nil => exact hd
  | cons e rest ih =>
    apply ih
    cases e with
    | drop => rfl
    | reap =>
      unfold step tryReap
      by_cases hr : s.reaped = false
      · simp [hd, hr]
      · simp [hd, hr]

/-- Monotonicity: once `reaped = true`, `tryReap` is a no-op and never double-reaps. -/
theorem reaped_never_unreaps (s : HandleState) (es : List Event) (hr : s.reaped = true) :
    (runTrace s es).reaped = true := by
  induction es generalizing s with
  | nil => exact hr
  | cons e rest ih =>
    apply ih
    cases e with
    | drop => exact hr
    | reap =>
      unfold step tryReap
      simp [hr]

/-- ABA freedom: after `markDead`, polling is rejected even if the slot index is reused. -/
theorem dead_rejects_aba_poll (s : HandleState) (slotPresent : Bool) :
    canPollSlot (markDead s) slotPresent = false := by
  simp [canPollSlot, markDead]

/-- Deferred reap strictly requires a dead handle. -/
theorem alive_blocks_reap (s : HandleState) (ha : s.alive = true) :
    tryReap s = s := by
  unfold tryReap
  have hc : ¬(s.alive = false ∧ s.reaped = false) := by
    intro h
    cases h with
    | intro hf _ => rw [ha] at hf; cases hf
  simp [hc]

/-- Narrow firewall rule admits only TCP port 22 on `eth0`. -/
theorem eth0_firewall_only_ssh (isEth0 isTcp : Bool) (dstPort : Nat) :
    eth0InputAllowed isEth0 isTcp dstPort = true →
      isEth0 = true ∧ isTcp = true ∧ dstPort = sshPort := by
  intro h
  simp only [eth0InputAllowed, Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

#print axioms trace_preserves_valid
#print axioms dead_never_resurrects
#print axioms reaped_never_unreaps
#print axioms dead_rejects_aba_poll
#print axioms alive_blocks_reap
#print axioms eth0_firewall_only_ssh

end Elysia.TcpHandleReapLiveness
