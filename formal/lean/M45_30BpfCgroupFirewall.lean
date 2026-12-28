/-
  Core-only Lean 4 invariants for DAB-3427 (M45.30): BPF_PROG_ATTACH flag policy,
  bounded table capacity, and monotonic cgroup v2 controller delegation.
  Zero external imports; core logic only.
-/

namespace M45_30BpfCgroupFirewall

def MAX_CGROUP_ATTACHES : Nat := 256
def BPF_F_ALLOW_OVERRIDE : Nat := 1
def BPF_F_ALLOW_MULTI : Nat := 2
def BPF_F_REPLACE : Nat := 4

def attachFlagsAllowed (override multi unknown : Bool) : Bool :=
  !unknown && !(override && multi)

def delegationAllowed (childSubsetOfParent : Bool) : Bool :=
  childSubsetOfParent

def attachCapacityOk (len : Nat) : Bool :=
  decide (len < MAX_CGROUP_ATTACHES)

theorem attach_rejects_override_and_multi (unknown : Bool) :
    attachFlagsAllowed true true unknown = false := by
  simp [attachFlagsAllowed]

theorem attach_rejects_unknown_flag (override multi : Bool) :
    attachFlagsAllowed override multi true = false := rfl

theorem attach_accepts_multi_only :
    attachFlagsAllowed false true false = true := rfl

theorem delegation_rejects_non_subset :
    delegationAllowed false = false := rfl

theorem capacity_rejects_at_limit :
    attachCapacityOk MAX_CGROUP_ATTACHES = false := by
  simp [attachCapacityOk, MAX_CGROUP_ATTACHES]

theorem capacity_positive :
    MAX_CGROUP_ATTACHES > 0 := by
  decide

end M45_30BpfCgroupFirewall
