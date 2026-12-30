-- M51.1 (DAB-3439): Pure Core Lean 4 model of RISC-V 64 arch primitives.
namespace M51_1Riscv64Arch

def maxHwprobePairs : Nat := 64
def plicMaxSources : Nat := 1023
def rvvNumRegs : Nat := 32

def priorityIsMasked (priority threshold : Nat) : Bool :=
  priority == 0 || priority ≤ threshold

def nextTimerDeadline (now delta : Nat) : Option Nat :=
  if delta == 0 then none else some (now + delta)

def validateHwprobePairs (pairCount : Nat) : Bool :=
  pairCount ≤ maxHwprobePairs

def rvvContextBytes (vlen : Nat) : Nat :=
  (vlen / 8) * rvvNumRegs

def hsmCanStart (state : Nat) : Bool := state == 1
def hsmCanStop (state : Nat) : Bool := state == 0

theorem plic_zero_priority_always_masked (t : Nat) :
    priorityIsMasked 0 t = true := by
  simp [priorityIsMasked]

theorem plic_above_threshold_unmasked (p t : Nat) (hp : p > t) :
    priorityIsMasked p t = false := by
  unfold priorityIsMasked
  have h1 : p ≠ 0 := by omega
  have h2 : ¬ p ≤ t := by omega
  simp [h1, h2]

theorem timer_deadline_zero_delta_none (now : Nat) :
    nextTimerDeadline now 0 = none := by
  simp [nextTimerDeadline]

theorem timer_deadline_strictly_advances (now delta dl : Nat)
    (h : nextTimerDeadline now delta = some dl) :
    delta > 0 ∧ dl > now := by
  unfold nextTimerDeadline at h
  split at h
  · cases h
  · injection h with heq
    have hd : delta ≠ 0 := by
      rename_i hne
      simpa using hne
    omega

theorem hwprobe_pairs_bounded (n : Nat) (h : validateHwprobePairs n = true) :
    n ≤ maxHwprobePairs := by
  unfold validateHwprobePairs at h
  simpa using h

theorem rvv_context_bytes_bounded (vlen : Nat) (h : vlen ≤ 65536) :
    rvvContextBytes vlen ≤ 262144 := by
  unfold rvvContextBytes rvvNumRegs
  omega

theorem hsm_start_stop_disjoint (s : Nat) :
    ¬ (hsmCanStart s = true ∧ hsmCanStop s = true) := by
  unfold hsmCanStart hsmCanStop
  intro ⟨h1, h2⟩
  have a : s = 1 := by simpa using h1
  have b : s = 0 := by simpa using h2
  omega

end M51_1Riscv64Arch
