/-
  Core Lean 4 certificate for the offline Cyrene 9950X3D + NVMe + RTX 5090
  ATG placement simulator (`DAB-585`, hardened for live Lean 4 CI in `DAB-694`).

  Non-TCB guardrail:
  - Zero external dependencies (core Lean 4 only; no Mathlib required).
  - Zero `sorry`, zero `admit`, and zero custom `axiom` declarations.
  - Mirrors the Rust certificate schema in
    `crates/sched/elysia-atg-cyrene-sim/src/cert.rs` and cut-rank algebra in
    `crates/sched/elysia-atg-cyrene-sim/src/raidz_cut_rank.rs`.
-/

namespace Elysia.AtgCyrene

/-- Closed-form MDS cut-rank `rho(A) = min(|A|, k) + min(n - |A|, k) - k`
    (equivalently `min(|A|, n - |A|, k, n - k)` for `a ≤ n` and `k ≤ n`). -/
def cutRankFormula (n k a : Nat) : Nat :=
  min a k + min (n - a) k - k

/-- Empty subset has cut-rank 0. -/
theorem cutRank_empty (n k : Nat) : cutRankFormula n k 0 = 0 := by
  simp only [cutRankFormula, Nat.zero_min, Nat.sub_zero, Nat.zero_add]
  exact Nat.sub_eq_zero_of_le (Nat.min_le_right n k)

/-- Full subset has cut-rank 0. -/
theorem cutRank_full (n k : Nat) : cutRankFormula n k n = 0 := by
  simp only [cutRankFormula, Nat.sub_self, Nat.zero_min, Nat.add_zero]
  exact Nat.sub_eq_zero_of_le (Nat.min_le_right n k)

/-- Cut-rank is bounded by the data dimension `k`. -/
theorem cutRank_le_k (n k a : Nat) : cutRankFormula n k a ≤ k := by
  unfold cutRankFormula
  have h1 : min a k ≤ k := Nat.min_le_right a k
  have h2 : min (n - a) k ≤ k := Nat.min_le_right (n - a) k
  omega

/-- Cut-rank is bounded by the parity dimension `n - k`. -/
theorem cutRank_le_parity (n k a : Nat) (hk : k ≤ n) (ha : a ≤ n) :
    cutRankFormula n k a ≤ n - k := by
  unfold cutRankFormula
  have h1 : min a k ≤ a := Nat.min_le_left a k
  have h2 : min (n - a) k ≤ n - a := Nat.min_le_left (n - a) k
  omega

/-- Cut-rank is bounded by the subset cardinality `a`. -/
theorem cutRank_le_card (n k a : Nat) : cutRankFormula n k a ≤ a := by
  unfold cutRankFormula
  have h1 : min a k ≤ a := Nat.min_le_left a k
  have h2 : min (n - a) k ≤ k := Nat.min_le_right (n - a) k
  omega

/-- Cut-rank is bounded by the complement cardinality `n - a`. -/
theorem cutRank_le_compl (n k a : Nat) : cutRankFormula n k a ≤ n - a := by
  unfold cutRankFormula
  have h1 : min a k ≤ k := Nat.min_le_right a k
  have h2 : min (n - a) k ≤ n - a := Nat.min_le_left (n - a) k
  omega

/-- Equivalence with `min(|A|, n - |A|, k, n - k)` for `k ≤ n` and `a ≤ n`. -/
theorem cutRank_eq_min4 (n k a : Nat) (hk : k ≤ n) (ha : a ≤ n) :
    cutRankFormula n k a = min (min a (n - a)) (min k (n - k)) := by
  unfold cutRankFormula
  omega

/-- Symmetry: `rho(a) = rho(n - a)` for `a ≤ n`. -/
theorem cutRank_symm (n k a : Nat) (ha : a ≤ n) :
    cutRankFormula n k a = cutRankFormula n k (n - a) := by
  unfold cutRankFormula
  rw [Nat.sub_sub_self ha, Nat.add_comm]

/-- Concavity of `x ↦ min x c` on subset cardinalities (`i ≤ min a b`). -/
private theorem min_concave (c a b i : Nat) (hi : i ≤ min a b) :
    min (a + b - i) c + min i c ≤ min a c + min b c := by
  omega

/-- General submodularity of the cardinality-only MDS cut-rank for all `n, k, a, b, i`:
    if `k ≤ n`, `i ≤ min a b`, and union cardinality `u = a + b - i ≤ n`, then
    `rho(u) + rho(i) ≤ rho(a) + rho(b)`. -/
theorem cutRank_submodular_general (n k a b i : Nat)
    (hk : k ≤ n) (hi : i ≤ min a b) (hu : a + b - i ≤ n) :
    cutRankFormula n k (a + b - i) + cutRankFormula n k i ≤
      cutRankFormula n k a + cutRankFormula n k b := by
  have ha : a ≤ n := by omega
  have hb : b ≤ n := by omega
  have hi_le : i ≤ n := by omega
  have h1 : min (a + b - i) k + min i k ≤ min a k + min b k :=
    min_concave k a b i hi
  have hci : n - (a + b - i) ≤ min (n - a) (n - b) := by omega
  have hcu : (n - a) + (n - b) - (n - (a + b - i)) = n - i := by omega
  have h2 : min (n - i) k + min (n - (a + b - i)) k ≤ min (n - a) k + min (n - b) k := by
    rw [← hcu]
    exact min_concave k (n - a) (n - b) (n - (a + b - i)) hci
  unfold cutRankFormula
  have hs1 : k ≤ min (a + b - i) k + min (n - (a + b - i)) k := by omega
  have hs2 : k ≤ min i k + min (n - i) k := by omega
  have hs3 : k ≤ min a k + min (n - a) k := by omega
  have hs4 : k ≤ min b k + min (n - b) k := by omega
  omega

/-- Cyrene 4xNVMe RAIDZ2 (`n = 4, k = 2`) cut-rank table verified by kernel reduction. -/
theorem cyrene_raidz2_cut_rank_table :
    cutRankFormula 4 2 0 = 0 ∧
    cutRankFormula 4 2 1 = 1 ∧
    cutRankFormula 4 2 2 = 2 ∧
    cutRankFormula 4 2 3 = 1 ∧
    cutRankFormula 4 2 4 = 0 := by
  decide

/-- Cyrene 4xNVMe RAIDZ1 (`n = 4, k = 3`) cut-rank table verified by kernel reduction. -/
theorem cyrene_raidz1_cut_rank_table :
    cutRankFormula 4 3 0 = 0 ∧
    cutRankFormula 4 3 1 = 1 ∧
    cutRankFormula 4 3 2 = 1 ∧
    cutRankFormula 4 3 3 = 1 ∧
    cutRankFormula 4 3 4 = 0 := by
  decide

/-- Cyrene 2-way NVMe mirror (`n = 2, k = 1`) cut-rank table verified by kernel reduction. -/
theorem cyrene_mirror_cut_rank_table :
    cutRankFormula 2 1 0 = 0 ∧
    cutRankFormula 2 1 1 = 1 ∧
    cutRankFormula 2 1 2 = 0 := by
  decide

/-- Submodularity of the cardinality-only MDS cut-rank on `[4, 2]`:
    for all `a, b ≤ 4` and `i ≤ min a b`, with union size `u = a + b - i ≤ 4`,
    `rho(u) + rho(i) ≤ rho(a) + rho(b)`. -/
theorem cyrene_raidz2_mds_submodular :
    ∀ a : Fin 5, ∀ b : Fin 5, ∀ i : Fin 5,
      i.val ≤ min a.val b.val →
      a.val + b.val - i.val ≤ 4 →
      cutRankFormula 4 2 (a.val + b.val - i.val) + cutRankFormula 4 2 i.val ≤
        cutRankFormula 4 2 a.val + cutRankFormula 4 2 b.val := by
  intro a b i hi hu
  exact cutRank_submodular_general 4 2 a.val b.val i.val (by omega) hi hu

/-- Positive-weight edge in the Cyrene `CAT(0)` metric tree (mirrors `TreeEdge`). -/
structure Cat0TreeEdge where
  u : Nat
  v : Nat
  weightNs : Nat
  positive : 0 < weightNs

/-- Finite-dimensional placement certificate mirroring `AtgCyreneCertificate`. -/
structure PlacementCert where
  vramUsedMib : Nat
  vramCapMib : Nat
  meanWidthQ10 : Nat
  frechetVariance : Nat
  parityBaysDistinct : Bool
  raidzMdsHolds : Bool
  raidzSubmodularHolds : Bool

/-- VRAM budget predicate (mirrors `cert::check_vram_budget`). -/
def checkVramBudget (usedMib capMib : Nat) : Bool :=
  decide (usedMib ≤ capMib)

/-- Soundness of `checkVramBudget`. -/
theorem checkVramBudget_iff (usedMib capMib : Nat) :
    checkVramBudget usedMib capMib = true ↔ usedMib ≤ capMib := by
  simp [checkVramBudget]

/-- Acceptance predicate for a finite-dimensional Cyrene placement certificate. -/
def isValidCert (c : PlacementCert) : Bool :=
  checkVramBudget c.vramUsedMib c.vramCapMib &&
  c.parityBaysDistinct &&
  c.raidzMdsHolds &&
  c.raidzSubmodularHolds

/-- Any accepted certificate obeys the physical RTX 5090 VRAM budget. -/
theorem valid_cert_vram_bounded (c : PlacementCert) (h : isValidCert c = true) :
    c.vramUsedMib ≤ c.vramCapMib := by
  simp [isValidCert, checkVramBudget] at h
  exact h.1.1.1

/-- Any accepted certificate satisfies VRAM budget and all three structural booleans. -/
theorem valid_cert_all_flags (c : PlacementCert) (h : isValidCert c = true) :
    c.vramUsedMib ≤ c.vramCapMib ∧
    c.parityBaysDistinct = true ∧
    c.raidzMdsHolds = true ∧
    c.raidzSubmodularHolds = true := by
  simp [isValidCert, checkVramBudget] at h
  exact ⟨h.1.1.1, h.1.1.2, h.1.2, h.2⟩

end Elysia.AtgCyrene
