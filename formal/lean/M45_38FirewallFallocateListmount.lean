namespace M45_38FirewallFallocateListmount

def listmountCap (maxOut : Nat) : Nat :=
  if maxOut < 4096 then maxOut else 4096

theorem listmount_cap_le_max (maxOut : Nat) : listmountCap maxOut ≤ 4096 := by
  unfold listmountCap
  split <;> omega

theorem listmount_cap_le_req (maxOut : Nat) : listmountCap maxOut ≤ maxOut := by
  unfold listmountCap
  split <;> omega

def compatGetAllowed (supported : Bool) (rev compatType : Nat) : Bool :=
  supported && decide (rev ≤ 5) && decide (compatType ≤ 1)

theorem compat_get_rejects_bad_rev (supported : Bool) (rev compatType : Nat) (h : rev > 5) :
    compatGetAllowed supported rev compatType = false := by
  simp [compatGetAllowed]
  intro _ hle
  omega

def bpfCanFree (fdsLeft pinsLeft : Nat) : Bool :=
  decide (fdsLeft = 0) && decide (pinsLeft = 0)

theorem bpf_pin_prevents_free (fdsLeft pinsLeft : Nat) (h : pinsLeft > 0) :
    bpfCanFree fdsLeft pinsLeft = false := by
  simp [bpfCanFree]
  intro _
  omega

theorem mnt_id_req_sizes : 24 ≤ 32 := by decide

end M45_38FirewallFallocateListmount
