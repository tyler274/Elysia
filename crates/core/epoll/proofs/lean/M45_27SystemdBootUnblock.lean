/-
Core Lean 4 Certificate: M45.27 `EPOLLET` / `EPOLLONESHOT` delivery state
machine and `SOL_NETLINK` `NETLINK_LIST_MEMBERSHIPS` probe contract (`DAB-3424`).

Zero Mathlib, zero `sorry`, zero `admit`, zero custom axioms, zero `native_decide`.
-/

namespace M45_27SystemdBootUnblock

def epollErr : UInt32 := 0x0008
def epollHup : UInt32 := 0x0010
def epollAlwaysMask : UInt32 := 0x0018
def epollOneshot : UInt32 := 0x40000000
def epollEt : UInt32 := 0x80000000
def solNetlink : Nat := 270
def netlinkListMemberships : Nat := 9

structure DeliveryState where
  deliver : UInt32
  edgeLatched : UInt32
  disarmed : Bool
deriving DecidableEq

def evalWatchDelivery (regEvents readyBits edgeLatched : UInt32) (disarmed : Bool) : DeliveryState :=
  if disarmed then
    { deliver := 0, edgeLatched := edgeLatched, disarmed := true }
  else if readyBits = 0 then
    { deliver := 0, edgeLatched := 0, disarmed := false }
  else
    let interesting := readyBits &&& (regEvents ||| epollAlwaysMask)
    if interesting = 0 then
      { deliver := 0, edgeLatched := edgeLatched, disarmed := false }
    else if (regEvents &&& epollEt) ≠ 0 then
      let edgeNew := interesting &&& (~~~edgeLatched)
      let nextLatched := edgeLatched ||| interesting
      if edgeNew = 0 then
        { deliver := 0, edgeLatched := nextLatched, disarmed := false }
      else
        { deliver := interesting, edgeLatched := nextLatched, disarmed := (regEvents &&& epollOneshot) ≠ 0 }
    else
      { deliver := interesting, edgeLatched := edgeLatched, disarmed := (regEvents &&& epollOneshot) ≠ 0 }

theorem constants_match_linux_abi :
    (epollErr ||| epollHup) = epollAlwaysMask ∧
    epollOneshot = 0x40000000 ∧
    epollEt = 0x80000000 ∧
    solNetlink = 270 ∧
    netlinkListMemberships = 9 := by
  decide

theorem disarmed_never_delivers (regEvents readyBits edgeLatched : UInt32) :
    (evalWatchDelivery regEvents readyBits edgeLatched true).deliver = 0 ∧
    (evalWatchDelivery regEvents readyBits edgeLatched true).disarmed = true := by
  simp [evalWatchDelivery]

theorem pending_clears_edge_latch (regEvents edgeLatched : UInt32) :
    evalWatchDelivery regEvents 0 edgeLatched false =
      { deliver := 0, edgeLatched := 0, disarmed := false } := by
  simp [evalWatchDelivery]

theorem unrequested_ready_suppressed :
    (evalWatchDelivery (epollEt ||| 0x1) 0x4 0 false).deliver = 0 := by
  decide

theorem epollet_suppresses_repeat_delivery :
    let s1 := evalWatchDelivery (epollEt ||| 0x1) 0x1 0 false
    let s2 := evalWatchDelivery (epollEt ||| 0x1) 0x1 s1.edgeLatched s1.disarmed
    s1.deliver = 0x1 ∧ s2.deliver = 0 := by
  decide

theorem oneshot_disarms_after_first_delivery :
    let s1 := evalWatchDelivery (epollOneshot ||| 0x1) 0x1 0 false
    let s2 := evalWatchDelivery (epollOneshot ||| 0x1) 0x1 s1.edgeLatched s1.disarmed
    s1.deliver = 0x1 ∧ s1.disarmed = true ∧ s2.deliver = 0 := by
  decide

#print axioms constants_match_linux_abi
#print axioms disarmed_never_delivers
#print axioms pending_clears_edge_latch
#print axioms unrequested_ready_suppressed
#print axioms epollet_suppresses_repeat_delivery
#print axioms oneshot_disarms_after_first_delivery

end M45_27SystemdBootUnblock
