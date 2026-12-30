/-
  Core-only Lean 4 invariants for RFC 9669 LD_IMM64 pseudo encodings (M45.26, DAB-3423).
  Zero external imports; core logic only.
-/

namespace M45_26EbpfLdImm64

def NUM_REGS : Nat := 11
def BPF_REG_FP : Nat := 10
def BPF_PSEUDO_IMM64 : Nat := 0
def BPF_PSEUDO_MAP_FD : Nat := 1
def BPF_PSEUDO_MAP_VALUE : Nat := 2
def BPF_PSEUDO_BTF_ID : Nat := 3
def BPF_PSEUDO_FUNC : Nat := 4
def BPF_PSEUDO_MAP_IDX : Nat := 5
def BPF_PSEUDO_MAP_IDX_VALUE : Nat := 6

def isValidLdImm64Src (src : Nat) : Bool :=
  src <= BPF_PSEUDO_MAP_IDX_VALUE

def ldImm64Allowed (dst src : Nat) (offZero : Bool) : Bool :=
  decide (dst < NUM_REGS) && decide (dst != BPF_REG_FP) && decide (src < NUM_REGS) &&
    isValidLdImm64Src src && offZero

theorem accepts_map_fd_r1 :
    ldImm64Allowed 1 BPF_PSEUDO_MAP_FD true = true := by
  decide

theorem accepts_map_value_r2 :
    ldImm64Allowed 2 BPF_PSEUDO_MAP_VALUE true = true := by
  decide

theorem rejects_fp_dst (src : Nat) (offZero : Bool) :
    ldImm64Allowed BPF_REG_FP src offZero = false := by
  simp [ldImm64Allowed, BPF_REG_FP]

theorem rejects_src_7_and_above (dst : Nat) (offZero : Bool) :
    ldImm64Allowed dst 7 offZero = false := by
  simp [ldImm64Allowed, isValidLdImm64Src, BPF_PSEUDO_MAP_IDX_VALUE]

theorem rejects_nonzero_off (dst src : Nat) :
    ldImm64Allowed dst src false = false := by
  simp [ldImm64Allowed]

theorem rejects_oob_dst (src : Nat) (offZero : Bool) :
    ldImm64Allowed 11 src offZero = false := by
  simp [ldImm64Allowed, NUM_REGS]

end M45_26EbpfLdImm64
