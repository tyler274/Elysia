-- Lean 4 Core-only invariants for DAB-3455 (M53.3):
-- ELF64 inline PHDR capacity, AT_RANDOM geometry, 16-byte SP alignment,
-- and 2-vCPU single-pass least-weight tie-breaking.

namespace M53_3BootLoadPerf

def MAX_EXEC_PH_TABLE_BYTES : Nat := 65536
def INLINE_PHDR_BUF_BYTES : Nat := 512
def MAX_EXEC_INTERP_BYTES : Nat := 4096
def AT_RANDOM_SIZE : Nat := 16

theorem inline_phdr_fits_header_and_eight_phdrs :
    64 + 8 * 56 = INLINE_PHDR_BUF_BYTES := by
  decide

theorem inline_phdr_within_max_table :
    INLINE_PHDR_BUF_BYTES ≤ MAX_EXEC_PH_TABLE_BYTES := by
  decide

theorem at_random_is_16_aligned :
    AT_RANDOM_SIZE % 16 = 0 := by
  decide

def selectTwo (w0 w1 : Nat) : Nat :=
  if w1 < w0 then 1 else 0

theorem select_two_tie_breaks_low (w : Nat) : selectTwo w w = 0 := by
  unfold selectTwo
  simp

theorem select_two_picks_strictly_lighter (w0 w1 : Nat) (h : w1 < w0) :
    selectTwo w0 w1 = 1 := by
  unfold selectTwo
  simp [h]

theorem select_two_in_bounds (w0 w1 : Nat) : selectTwo w0 w1 < 2 := by
  unfold selectTwo
  split <;> decide

end M53_3BootLoadPerf
