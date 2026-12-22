/-
  Core Lean 4 specification and proofs for Elysia DRM/KMS HDCP 1.4/2.2/2.3
  security invariants mirroring `crates/drivers/drm/src/hdcp.rs`.

  Zero external dependencies (core Lean 4 only; no Mathlib, zero `sorry`,
  zero `admit`, zero custom `axiom`).
-/

namespace Elysia.HdcpStateMachine

/-- Linux DRM/KMS `Content Protection` connector property states. -/
inductive ContentProtection where
  | undesired
  | desired
  | enabled
deriving DecidableEq, Repr

/-- Linux DRM/KMS `HDCP Content Type` connector property values. -/
inductive ContentType where
  | type0
  | type1
deriving DecidableEq, Repr

/-- HDCP protocol version. -/
inductive HdcpVersion where
  | v14
  | v22
  | v23
deriving DecidableEq, Repr

/-- Maximum allowed Locality Check round-trip latency in nanoseconds (20 ms). -/
def lcMaxRttNs : Nat := 20000000

/-- Maximum allowed repeater cascade depth. -/
def maxRepeaterDepth : Nat := 4

/-- Maximum allowed downstream repeater device count. -/
def maxRepeaterDevices : Nat := 31

/-- Whether `ver` satisfies `ct` without downgrade. -/
def versionSatisfies (ver : HdcpVersion) (ct : ContentType) : Bool :=
  match ct with
  | .type0 => true
  | .type1 =>
    match ver with
    | .v14 => false
    | .v22 => true
    | .v23 => true

/-- Bounded repeater topology validity check. -/
def validTopology (depth deviceCount : Nat) (cascadeExc maxDevsExc : Bool) : Bool :=
  (!cascadeExc) && (!maxDevsExc) && (depth <= maxRepeaterDepth) && (deviceCount <= maxRepeaterDevices)

/-- Fail-closed authentication decision function matching `HdcpConnectorState::authenticate`. -/
def authenticate
    (connected : Bool)
    (ver : HdcpVersion)
    (ct : ContentType)
    (revoked : Bool)
    (lcRttNs : Nat)
    (depth deviceCount : Nat)
    (cascadeExc maxDevsExc : Bool) : ContentProtection :=
  if !connected then
    .desired
  else if !versionSatisfies ver ct then
    .desired
  else if revoked then
    .desired
  else if !validTopology depth deviceCount cascadeExc maxDevsExc then
    .desired
  else if (ver == .v22 || ver == .v23) && decide (lcRttNs > lcMaxRttNs) then
    .desired
  else
    .enabled

/-- Fail-closed `CP_IRQ` teardown transition. -/
def onCpIrq (connected : Bool) (st : ContentProtection) : ContentProtection :=
  match st with
  | .enabled => if connected then .desired else .undesired
  | other => other

/-- Fail-closed hotplug unplug transition. -/
def onHotplugDisconnect (_st : ContentProtection) : ContentProtection :=
  .undesired

/-- Type-1 downgrade impossibility: HDCP 1.4 can never yield `Enabled` for `Type1`. -/
theorem type1_hdcp14_never_enabled
    (connected revoked : Bool) (lcRttNs depth deviceCount : Nat) (cascadeExc maxDevsExc : Bool) :
    authenticate connected .v14 .type1 revoked lcRttNs depth deviceCount cascadeExc maxDevsExc ≠ .enabled := by
  unfold authenticate versionSatisfies
  cases connected <;> simp

/-- SRM revocation fail-closed: a revoked `ReceiverID` can never yield `Enabled`. -/
theorem srm_revoked_never_enabled
    (connected : Bool) (ver : HdcpVersion) (ct : ContentType)
    (lcRttNs depth deviceCount : Nat) (cascadeExc maxDevsExc : Bool) :
    authenticate connected ver ct true lcRttNs depth deviceCount cascadeExc maxDevsExc ≠ .enabled := by
  unfold authenticate
  cases connected <;> cases versionSatisfies ver ct <;> simp

/-- Locality Check RTT bound: HDCP 2.2/2.3 with RTT > 20 ms can never yield `Enabled`. -/
theorem lc_rtt_exceeded_never_enabled
    (connected revoked : Bool) (ver : HdcpVersion) (ct : ContentType)
    (lcRttNs depth deviceCount : Nat) (cascadeExc maxDevsExc : Bool)
    (hVer : ver = .v22 ∨ ver = .v23)
    (hRtt : lcRttNs > lcMaxRttNs) :
    authenticate connected ver ct revoked lcRttNs depth deviceCount cascadeExc maxDevsExc ≠ .enabled := by
  unfold authenticate
  rcases hVer with rfl | rfl <;>
    cases connected <;> cases ct <;> cases revoked <;>
    cases validTopology depth deviceCount cascadeExc maxDevsExc <;>
    simp [versionSatisfies, hRtt]

/-- Repeater topology bound: depth > 4 or deviceCount > 31 never yields `Enabled`. -/
theorem invalid_topology_never_enabled
    (connected revoked : Bool) (ver : HdcpVersion) (ct : ContentType)
    (lcRttNs depth deviceCount : Nat) (cascadeExc maxDevsExc : Bool)
    (hBad : depth > maxRepeaterDepth ∨ deviceCount > maxRepeaterDevices) :
    authenticate connected ver ct revoked lcRttNs depth deviceCount cascadeExc maxDevsExc ≠ .enabled := by
  unfold authenticate validTopology
  have hFalse : (!cascadeExc && !maxDevsExc && decide (depth <= maxRepeaterDepth) && decide (deviceCount <= maxRepeaterDevices)) = false := by
    rcases hBad with hd | hdc
    · have : ¬(depth <= maxRepeaterDepth) := by omega
      simp [this]
    · have : ¬(deviceCount <= maxRepeaterDevices) := by omega
      simp [this]
  cases connected <;> cases versionSatisfies ver ct <;> cases revoked <;> simp [hFalse]

/-- `CP_IRQ` teardown never leaves a connector in `Enabled`. -/
theorem cp_irq_teardown_clears_enabled (connected : Bool) :
    onCpIrq connected .enabled ≠ .enabled := by
  unfold onCpIrq
  cases connected <;> simp

/-- Hotplug disconnect always forces `Undesired`. -/
theorem hotplug_unplug_forces_undesired (st : ContentProtection) :
    onHotplugDisconnect st = .undesired := by
  rfl

/-- Non-vacuity witness: valid HDCP 2.2 Type1 link reaches `Enabled`. -/
theorem valid_type1_hdcp22_enables :
    authenticate true .v22 .type1 false 5000000 0 1 false false = .enabled := by
  decide

/-- Counterexample witness: naive policy omitting version check would wrongly allow HDCP 1.4 Type1. -/
def naiveAuthenticateNoVersionCheck (connected revoked : Bool) : ContentProtection :=
  if connected && !revoked then .enabled else .desired

theorem naive_hdcp14_type1_downgrade_counterexample :
    naiveAuthenticateNoVersionCheck true false = .enabled ∧
    authenticate true .v14 .type1 false 0 0 1 false false = .desired := by
  constructor <;> decide

end Elysia.HdcpStateMachine
