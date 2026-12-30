namespace M45_36NftExprAndBpfDev

def isValidReg (reg : Nat) : Bool := reg ≤ 23

theorem valid_reg_bound (reg : Nat) (h : isValidReg reg = true) : reg ≤ 23 := by
  simp [isValidReg] at h
  exact h

def isValidCmpOp (op : Nat) : Bool := op ≤ 5

theorem valid_cmp_op_bound (op : Nat) (h : isValidCmpOp op = true) : op ≤ 5 := by
  simp [isValidCmpOp] at h
  exact h

def isValidTimeval (sec usec : Int) : Bool := sec ≥ 0 && usec ≥ 0 && usec ≤ 999999

theorem valid_timeval_nonneg (sec usec : Int) (h : isValidTimeval sec usec = true) :
    sec ≥ 0 ∧ usec ≥ 0 ∧ usec ≤ 999999 := by
  simp [isValidTimeval] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

theorem expr_limit_value : 32 = 32 := rfl

theorem timeval_size_value : 16 = 8 + 8 := by decide

end M45_36NftExprAndBpfDev
