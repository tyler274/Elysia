/-
Core Lean 4 Certificate: Pseudofs, Mount, SUID Remount, Ramfs Quota & Cgroup pids.max Bounds (`DAB-3378`).

Zero Mathlib, zero `sorry`, zero `admit`, zero custom axioms.
Proves safety properties mirroring `crates/fs/mount/src/lib.rs`,
`crates/fs/fs-dev/src/devpts.rs`, and `crates/fs/fs-cgroup/src/lib.rs`.
-/

namespace PseudofsMountParity

def allowsSuidMount (hasNosuid hasCap inUserNs : Bool) : Bool :=
  hasNosuid || (hasCap && !inUserNs)

theorem remount_suid_requires_cap (hasNosuid hasCap inUserNs : Bool)
    (hAllow : allowsSuidMount hasNosuid hasCap inUserNs = true)
    (hNoNosuid : hasNosuid = false) :
    hasCap = true ∧ inUserNs = false := by
  simp [allowsSuidMount, hNoNosuid] at hAllow
  exact hAllow

def validateSuidRemount (lockedNosuid curNosuid reqNosuid hasCap inUserNs : Bool) : Bool :=
  (!(lockedNosuid && curNosuid) || reqNosuid) &&
  (!(curNosuid && !reqNosuid) || (hasCap && !inUserNs))

theorem clearing_nosuid_requires_unlocked_and_init_cap
    (lockedNosuid curNosuid reqNosuid hasCap inUserNs : Bool)
    (hOk : validateSuidRemount lockedNosuid curNosuid reqNosuid hasCap inUserNs = true)
    (hCur : curNosuid = true)
    (hReq : reqNosuid = false) :
    lockedNosuid = false ∧ hasCap = true ∧ inUserNs = false := by
  simp [validateSuidRemount, hCur, hReq] at hOk
  exact ⟨hOk.1, hOk.2.1, hOk.2.2⟩

def tryAllocQuota (used delta cap : Nat) : Option Nat :=
  if used + delta <= cap then some (used + delta) else none

theorem ramfs_quota_bounded (used delta cap next : Nat)
    (h : tryAllocQuota used delta cap = some next) :
    next = used + delta ∧ next <= cap := by
  unfold tryAllocQuota at h
  by_cases hle : used + delta <= cap
  · simp [hle] at h
    exact ⟨h.symm, by omega⟩
  · simp [hle] at h

theorem ramfs_quota_reject_preserves (used delta cap : Nat)
    (h : used + delta > cap) :
    tryAllocQuota used delta cap = none := by
  unfold tryAllocQuota
  simp [Nat.not_le_of_gt h]

def pidsAdmissionAllowed (current : Nat) (limit : Option Nat) : Bool :=
  match limit with
  | none => true
  | some maxVal => current < maxVal

theorem pids_max_admission_sound (current maxVal : Nat)
    (h : pidsAdmissionAllowed current (some maxVal) = true) :
    current + 1 <= maxVal := by
  simp [pidsAdmissionAllowed] at h
  omega

theorem pids_max_ancestor_enforced (selfCur ancCur maxVal : Nat)
    (hSub : selfCur <= ancCur)
    (hOk : pidsAdmissionAllowed ancCur (some maxVal) = true) :
    selfCur + 1 <= maxVal := by
  have hAnc := pids_max_admission_sound ancCur maxVal hOk
  omega

def devptsMaxPtys : Nat := 1024

theorem devpts_alloc_below_cap (active : Nat) (h : active < devptsMaxPtys) :
    active + 1 <= devptsMaxPtys := by
  omega

end PseudofsMountParity
