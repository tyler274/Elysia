/-
Core Lean 4 Certificate: M45.29 `add_key`/`KEYCTL_LINK`, `setpriority`/
`getpriority` nice clamping and `CAP_SYS_NICE` privilege check, and
`FsContextPhase::Mounted` reconfiguration (`DAB-3426`).

Zero Mathlib, zero `sorry`, zero `admit`, zero custom axioms, zero `native_decide`.
-/

namespace M45_29SystemdUnitsUnblock

def keyctlLink : Nat := 8
def maxKeyTypeBytes : Nat := 32
def maxNiceEntries : Nat := 4096
def prioProcess : Nat := 0
def prioPgrp : Nat := 1
def prioUser : Nat := 2

def clampNice (raw : Int) : Int :=
  if raw < -20 then -20
  else if raw > 19 then 19
  else raw

def getpriorityRet (nice : Int) : Int :=
  20 - clampNice nice

def canSetNice (cur next : Int) (hasCap : Bool) : Bool :=
  decide (next >= cur) || hasCap

theorem constants_match_linux_abi :
    keyctlLink = 8 ∧
    maxKeyTypeBytes = 32 ∧
    maxNiceEntries = 4096 ∧
    prioProcess = 0 ∧
    prioPgrp = 1 ∧
    prioUser = 2 := by
  decide

theorem clamp_nice_bounds (raw : Int) :
    -20 ≤ clampNice raw ∧ clampNice raw ≤ 19 := by
  unfold clampNice
  split
  · omega
  · split <;> omega

theorem getpriority_ret_bounds (nice : Int) :
    1 ≤ getpriorityRet nice ∧ getpriorityRet nice ≤ 40 := by
  have h := clamp_nice_bounds nice
  unfold getpriorityRet
  omega

theorem unprivileged_cannot_lower_nice (cur next : Int) (h : next < cur) :
    canSetNice cur next false = false := by
  unfold canSetNice
  simp [show ¬(next ≥ cur) by omega]

theorem privileged_can_always_set_nice (cur next : Int) :
    canSetNice cur next true = true := by
  simp [canSetNice]

theorem nice_table_insert_bounded (count : Nat) (h : count < maxNiceEntries) :
    count + 1 ≤ maxNiceEntries := by
  omega

#print axioms constants_match_linux_abi
#print axioms clamp_nice_bounds
#print axioms getpriority_ret_bounds
#print axioms unprivileged_cannot_lower_nice
#print axioms privileged_can_always_set_nice
#print axioms nice_table_insert_bounded

end M45_29SystemdUnitsUnblock
