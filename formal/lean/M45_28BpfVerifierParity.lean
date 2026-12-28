/-
  Core-only Lean 4 invariants for DAB-3425 (M45.28): BPF_PROG_DETACH EBADF,
  map value access safety, and bounded monotonic loop termination cap.
  Zero external imports; core logic only.
-/

namespace M45_28BpfVerifierParity

def MAX_BOUNDED_LOOP_ITERS : Nat := 256
def BPF_PROG_DETACH_ATTR_SIZE_V1 : Nat := 20

def detachFdAllowed (isNonNegative : Bool) : Bool := isNonNegative

def mapValueAccessAllowed (nullable readOnly isWrite : Bool) (off size valueSize : Nat) : Bool :=
  !nullable && !(isWrite && readOnly) && decide (off + size <= valueSize)

def loopProgressAllowed (prevUmin prevUmax umin umax hits : Nat) : Bool :=
  decide (hits < MAX_BOUNDED_LOOP_ITERS) && decide (umin <= umax) &&
    ((decide (umin > prevUmin) && (decide (umin == umax) || decide (umax <= prevUmax))) ||
     (decide (umax < prevUmax) && (decide (umin == umax) || decide (umin >= prevUmin))))

theorem detach_rejects_negative_fd :
    detachFdAllowed false = false := rfl

theorem map_value_rejects_nullable (readOnly isWrite : Bool) (off size valueSize : Nat) :
    mapValueAccessAllowed true readOnly isWrite off size valueSize = false := rfl

theorem map_value_rejects_readonly_write (off size valueSize : Nat) :
    mapValueAccessAllowed false true true off size valueSize = false := rfl

theorem map_value_accepts_bounded_read :
    mapValueAccessAllowed false true false 8 4 16 = true := by
  decide

theorem loop_rejects_at_iter_cap (prevUmin prevUmax umin umax : Nat) :
    loopProgressAllowed prevUmin prevUmax umin umax MAX_BOUNDED_LOOP_ITERS = false := by
  simp [loopProgressAllowed, MAX_BOUNDED_LOOP_ITERS]

theorem loop_accepts_strict_up_step :
    loopProgressAllowed 0 3 1 3 1 = true := by
  decide

end M45_28BpfVerifierParity
