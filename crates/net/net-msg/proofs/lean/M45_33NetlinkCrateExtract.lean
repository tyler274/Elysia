namespace M45_33NetlinkCrateExtract

def canEnqueue (cur cap : Nat) : Bool := cur < cap

theorem enqueue_preserves_cap (cur cap : Nat) (h : canEnqueue cur cap = true) :
    cur + 1 ≤ cap := by
  simp [canEnqueue] at h
  omega

theorem enqueue_rejects_at_cap (cap : Nat) : canEnqueue cap cap = false := by
  simp [canEnqueue]

theorem enqueue_rejects_zero_cap (cur : Nat) : canEnqueue cur 0 = false := by
  simp [canEnqueue]

theorem af_netlink_value : 16 = 0x10 := by decide

theorem nl_addr_len_value : 12 = 2 + 2 + 4 + 4 := by decide

theorem eopnotsupp_negative : (-95 : Int) < 0 := by decide

theorem nlmsg_error_len_value : 36 = 16 + 4 + 16 := by decide

def recvResultLen (msgLen bufLen : Nat) (trunc : Bool) : Nat :=
  if trunc || msgLen < bufLen then msgLen else bufLen

theorem recv_trunc_returns_full (msgLen bufLen : Nat) :
    recvResultLen msgLen bufLen true = msgLen := by
  simp [recvResultLen]

theorem recv_non_trunc_bounds (msgLen bufLen : Nat) :
    recvResultLen msgLen bufLen false ≤ msgLen ∧
    recvResultLen msgLen bufLen false ≤ bufLen := by
  simp [recvResultLen]
  split <;> omega

end M45_33NetlinkCrateExtract
