/-
  Core Lean 4 formal proof of safety invariants for Elysia's direct
  NVMe <-> GPU dma-buf P2P ZFS bridge (`DAB-755`):

  - Fail-closed PCIe ACS / AMD-Vi quarantine eligibility.
  - Compressed, encrypted, and RAIDZ extents never bypass host bounce.
  - CoW TXG write planning never aliases active/snapshotted blocks and
    strictly advances TXG birth epoch.
  - Pin-vs-TXG-commit fence rejects new pins once committing begins and
    signals drain strictly when committing and pinCount = 0.
  - Non-vacuity witnesses and a concrete counterexample demonstrating why
    naive in-place GPU -> NVMe writes corrupt ZFS snapshots.

  Zero external dependencies (core Lean 4 only; no Mathlib).
-/

namespace Elysia.ZfsNvmeP2p

/-- Routing decision mirroring `P2pPlanOutcome` / `ZfsBridgeRoute`. -/
inductive RouteDecision where
  | directP2p
  | hostBounce
  | quarantineDenied
  deriving DecidableEq, Repr

/-- Minimal route policy input snapshot. -/
structure RouteInput where
  iommuPresent : Bool
  passthrough : Bool
  dmaRemapping : Bool
  faultQuarantined : Bool
  acsSvTbOk : Bool
  acsDirectOk : Bool
  sameDomain : Bool
  deriving DecidableEq, Repr

/-- Extent transform and offload flags. -/
structure ExtentSpec where
  compressed : Bool
  encrypted : Bool
  raidzParity : Bool
  snapshotted : Bool
  activeRoot : Bool
  inlineCsum : Bool
  gpuCsum : Bool
  oldLba : Nat
  lenSectors : Nat
  txgBorn : Nat
  deriving DecidableEq, Repr

/-- Fail-closed ACS / AMD-Vi + ZFS extent route planner. -/
def planRoute (r : RouteInput) (e : ExtentSpec) : RouteDecision :=
  if !r.iommuPresent || r.passthrough || !r.dmaRemapping || r.faultQuarantined then
    .quarantineDenied
  else if !r.acsSvTbOk || !r.acsDirectOk then
    if r.sameDomain then .hostBounce else .quarantineDenied
  else if e.compressed || e.encrypted || e.raidzParity || (!e.inlineCsum && !e.gpuCsum) then
    .hostBounce
  else
    .directP2p

/-- Theorem 1: Missing IOMMU, passthrough, disabled remapping, or fault
    quarantine always fail closed to `quarantineDenied`. -/
theorem quarantine_always_denies (r : RouteInput) (e : ExtentSpec)
    (h : r.iommuPresent = false ∨ r.passthrough = true ∨
         r.dmaRemapping = false ∨ r.faultQuarantined = true) :
    planRoute r e = .quarantineDenied := by
  unfold planRoute
  rcases h with h1 | h2 | h3 | h4
  · simp [h1]
  · simp [h2]
  · simp [h3]
  · simp [h4]

/-- Theorem 2: Compressed, encrypted, and RAIDZ extents never take `directP2p`. -/
theorem transformed_extents_never_direct (r : RouteInput) (e : ExtentSpec)
    (h : e.compressed = true ∨ e.encrypted = true ∨ e.raidzParity = true) :
    planRoute r e ≠ .directP2p := by
  unfold planRoute
  have hTrans : (e.compressed || e.encrypted || e.raidzParity || (!e.inlineCsum && !e.gpuCsum)) = true := by
    rcases h with hc | he | hrz
    · simp [hc]
    · simp [he]
    · simp [hrz]
  rw [hTrans]
  split
  · simp
  · split
    · split <;> simp
    · simp

/-- Disjointness predicate on non-empty LBA intervals `[a, a+la)` and `[b, b+lb)`. -/
def rangesOverlap (a la b lb : Nat) : Bool :=
  decide (a < b + lb ∧ b < a + la)

/-- CoW TXG write acceptance predicate. -/
def acceptCowWrite (e : ExtentSpec) (newLba newTxg : Nat) : Bool :=
  decide (e.lenSectors > 0) &&
  decide (newTxg > e.txgBorn) &&
  !rangesOverlap e.oldLba e.lenSectors newLba e.lenSectors

/-- Theorem 3: Any accepted CoW write is strictly disjoint from the source
    physical block and advances the TXG epoch. -/
theorem cow_preserves_snapshot (e : ExtentSpec) (newLba newTxg : Nat)
    (h : acceptCowWrite e newLba newTxg = true) :
    newTxg > e.txgBorn ∧
    (newLba + e.lenSectors ≤ e.oldLba ∨ e.oldLba + e.lenSectors ≤ newLba) := by
  unfold acceptCowWrite rangesOverlap at h
  simp only [Bool.and_eq_true, Bool.not_eq_true', decide_eq_true_eq, decide_eq_false_iff_not] at h
  rcases h with ⟨⟨_, htxg⟩, hno⟩
  refine ⟨htxg, ?_⟩
  omega

/-- Abstract pin-vs-TXG-commit fence state. -/
structure FenceState where
  committing : Bool
  pinCount : Nat
  fenceDone : Bool
  deriving DecidableEq, Repr

/-- Whether a new P2P pin may be acquired in state `s`. -/
def canAcquirePin (s : FenceState) : Bool :=
  !s.committing && !s.fenceDone

/-- Whether the commit fence drain condition holds. -/
def canSignalDrain (s : FenceState) : Bool :=
  s.committing && s.pinCount == 0 && !s.fenceDone

/-- Theorem 4: Once committing starts, no new P2P pin can be acquired, and
    drain cannot fire while any pin remains active. -/
theorem fence_safety (s : FenceState) :
    (s.committing = true → canAcquirePin s = false) ∧
    (s.pinCount > 0 → canSignalDrain s = false) := by
  constructor
  · intro hc
    simp [canAcquirePin, hc]
  · intro hp
    simp [canSignalDrain]
    omega

/-- Non-vacuity witnesses: clean direct P2P, encrypted bounce, valid CoW write,
    and active drain transition are all inhabited. -/
theorem witnesses_inhabited :
    let cleanRoute : RouteInput :=
      { iommuPresent := true, passthrough := false, dmaRemapping := true,
        faultQuarantined := false, acsSvTbOk := true, acsDirectOk := true,
        sameDomain := true }
    let plainExt : ExtentSpec :=
      { compressed := false, encrypted := false, raidzParity := false,
        snapshotted := true, activeRoot := false, inlineCsum := true,
        gpuCsum := false, oldLba := 100, lenSectors := 16, txgBorn := 10 }
    let encExt : ExtentSpec := { plainExt with encrypted := true }
    planRoute cleanRoute plainExt = .directP2p ∧
    planRoute cleanRoute encExt = .hostBounce ∧
    acceptCowWrite plainExt 200 11 = true ∧
    canSignalDrain { committing := true, pinCount := 0, fenceDone := false } = true := by
  decide

/-- Counterexample: a naive in-place GPU -> NVMe write reusing `oldLba` at the
    same TXG aliases the snapshotted block and is rejected by `acceptCowWrite`. -/
theorem naive_inplace_snapshot_mutation_counterexample :
    let snap : ExtentSpec :=
      { compressed := false, encrypted := false, raidzParity := false,
        snapshotted := true, activeRoot := false, inlineCsum := true,
        gpuCsum := false, oldLba := 100, lenSectors := 16, txgBorn := 10 }
    rangesOverlap snap.oldLba snap.lenSectors snap.oldLba snap.lenSectors = true ∧
    acceptCowWrite snap snap.oldLba snap.txgBorn = false := by
  decide

end Elysia.ZfsNvmeP2p
