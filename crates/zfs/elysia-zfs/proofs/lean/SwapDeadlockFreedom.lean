/-
  Core Lean 4 formal proof of deadlock freedom for Elysia's direct
  Swap-on-ZFS bypass layer (`DAB-754`):

  - Strict reclaim lock-rank DAG:
      Reclaim (3) -> SwapBypass (2) -> SwapMempool (1) -> VdevDirectIo (0)
  - Disjointness from forbidden re-entrant resources:
      {ArcLock, TxgSyncLock, HeapAlloc, ZilLock}
  - Pinned-extent protection:
      destroy / snapshot / free / cow-relocate are impossible when pinCount > 0.
  - Explicit non-vacuity witnesses and a concrete counterexample modeling why
    standard OpenZFS CoW/ARC swap deadlocks (cycle Reclaim -> ArcLock -> HeapAlloc -> Reclaim).

  Zero external dependencies (core Lean 4 only; no Mathlib, zero `sorry`,
  zero `admit`, zero custom `axiom`).
-/

namespace Elysia.SwapDeadlockFreedom

/-- Lock / subsystem resources involved in memory reclaim and swap I/O. -/
inductive Resource where
  | vdevDirectIo
  | swapMempool
  | swapBypass
  | reclaim
  | arcLock
  | txgSyncLock
  | heapAlloc
  | zilLock
  deriving DecidableEq, Repr

/-- Strict numeric rank assigned to the deadlock-free reclaim bypass path. -/
def bypassRank : Resource → Option Nat
  | .reclaim      => some 3
  | .swapBypass   => some 2
  | .swapMempool  => some 1
  | .vdevDirectIo => some 0
  | .arcLock      => none
  | .txgSyncLock  => none
  | .heapAlloc    => none
  | .zilLock      => none

/-- Allowed wait-for edge on the Elysia direct swap bypass path. -/
inductive BypassEdge : Resource → Resource → Prop where
  | reclaimToBypass  : BypassEdge .reclaim .swapBypass
  | bypassToMempool  : BypassEdge .swapBypass .swapMempool
  | mempoolToDirect  : BypassEdge .swapMempool .vdevDirectIo

/-- Every edge strictly decreases the finite natural-number bypass rank. -/
theorem bypassEdge_rank_decreases {a b : Resource} (h : BypassEdge a b) :
    ∃ ra rb : Nat, bypassRank a = some ra ∧ bypassRank b = some rb ∧ rb < ra := by
  cases h with
  | reclaimToBypass => exact ⟨3, 2, rfl, rfl, by omega⟩
  | bypassToMempool => exact ⟨2, 1, rfl, rfl, by omega⟩
  | mempoolToDirect => exact ⟨1, 0, rfl, rfl, by omega⟩

/-- Transitive closure of allowed wait-for edges. -/
inductive Reachable (E : Resource → Resource → Prop) : Resource → Resource → Prop where
  | step {a b} : E a b → Reachable E a b
  | trans {a b c} : Reachable E a b → Reachable E b c → Reachable E a c

/-- Reachability along `BypassEdge` strictly decreases rank. -/
theorem reachable_rank_decreases {a b : Resource} (h : Reachable BypassEdge a b) :
    ∃ ra rb : Nat, bypassRank a = some ra ∧ bypassRank b = some rb ∧ rb < ra := by
  induction h with
  | step e => exact bypassEdge_rank_decreases e
  | trans _ _ ih1 ih2 =>
    rcases ih1 with ⟨ra, rb, ha, hb, hab⟩
    rcases ih2 with ⟨rb', rc, hb', hc, hbc⟩
    have hEq : rb = rb' := by
      rw [hb] at hb'
      exact Option.some.inj hb'
    subst hEq
    exact ⟨ra, rc, ha, hc, by omega⟩

/-- Theorem 1: No cycle (deadlock) exists in the direct swap bypass wait-for graph. -/
theorem bypass_acyclic (r : Resource) : ¬ Reachable BypassEdge r r := by
  intro h
  rcases reachable_rank_decreases h with ⟨ra, rb, ha, hb, hlt⟩
  have hEq : ra = rb := by
    rw [ha] at hb
    exact Option.some.inj hb
  omega

/-- Resources forbidden on the swap bypass path because they can re-enter reclaim. -/
def isForbiddenReentrant : Resource → Bool
  | .arcLock     => true
  | .txgSyncLock => true
  | .heapAlloc   => true
  | .zilLock     => true
  | _            => false

/-- Theorem 2: The direct swap bypass path is completely disjoint from `{ArcLock, TxgSyncLock, HeapAlloc, ZilLock}`. -/
theorem bypass_disjoint_from_reentrant {a b : Resource} (h : BypassEdge a b) :
    isForbiddenReentrant a = false ∧ isForbiddenReentrant b = false := by
  cases h <;> decide

/-- Administrative operation on a swap-backing ZFS extent. -/
inductive AdminOp where
  | snapshot
  | destroy
  | freeExtent
  | cowRelocate
  deriving DecidableEq, Repr

/-- Guard allowing administrative mutation strictly when `pinCount == 0`. -/
def allowAdminOp (pinCount : Nat) (_op : AdminOp) : Bool :=
  pinCount == 0

/-- Theorem 3: Pinned swap extents reject all mutating administrative operations. -/
theorem pinned_extent_blocks_admin (pinCount : Nat) (op : AdminOp) (h : pinCount > 0) :
    allowAdminOp pinCount op = false := by
  simp [allowAdminOp]
  omega

/-- Non-vacuity witness: an unpinned extent (`pinCount = 0`) permits snapshots,
    and a full 3-hop bypass path `reclaim -> swapBypass -> swapMempool -> vdevDirectIo` exists. -/
theorem witnesses_inhabited :
    allowAdminOp 0 .snapshot = true ∧
    Reachable BypassEdge .reclaim .vdevDirectIo := by
  refine ⟨by decide, ?_⟩
  exact Reachable.trans
    (Reachable.step BypassEdge.reclaimToBypass)
    (Reachable.trans
      (Reachable.step BypassEdge.bypassToMempool)
      (Reachable.step BypassEdge.mempoolToDirect))

/-- Standard OpenZFS CoW/ARC swap wait-for graph (without bypass). -/
inductive StandardZfsSwapEdge : Resource → Resource → Prop where
  | reclaimToArc   : StandardZfsSwapEdge .reclaim .arcLock
  | arcToHeap      : StandardZfsSwapEdge .arcLock .heapAlloc
  | heapToReclaim  : StandardZfsSwapEdge .heapAlloc .reclaim

/-- Necessity counterexample: dropping the bypass isolation admits a concrete deadlock cycle. -/
theorem standard_zfs_swap_can_deadlock :
    Reachable StandardZfsSwapEdge .reclaim .reclaim := by
  exact Reachable.trans
    (Reachable.step StandardZfsSwapEdge.reclaimToArc)
    (Reachable.trans
      (Reachable.step StandardZfsSwapEdge.arcToHeap)
      (Reachable.step StandardZfsSwapEdge.heapToReclaim))

end Elysia.SwapDeadlockFreedom
