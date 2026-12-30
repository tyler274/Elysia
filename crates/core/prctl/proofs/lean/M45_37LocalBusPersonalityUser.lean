namespace M45_37LocalBusPersonalityUser

def unixPathMinLen : Nat := 2
def unixPathMaxLen : Nat := 110
def defaultUnixBufSize : Nat := 212992
def secbitKeepCaps : Nat := 16
def secbitKeepCapsLocked : Nat := 32
def secureAllLocks : Nat := 0xaa
def securebitsMask : Nat := 0xff

def unixPathLen (totalLen : Nat) : Option Nat :=
  if totalLen < unixPathMinLen || totalLen > unixPathMaxLen then none else some (totalLen - 2)

theorem unix_path_len_exact (totalLen plen : Nat) (h : unixPathLen totalLen = some plen) :
    2 ≤ totalLen ∧ totalLen ≤ 110 ∧ plen = totalLen - 2 ∧ plen ≤ 108 := by
  unfold unixPathLen unixPathMinLen unixPathMaxLen at h
  split at h <;> simp_all <;> omega

theorem notify_and_private_len_preserved :
    unixPathLen 22 = some 20 ∧ unixPathLen 23 = some 21 ∧ unixPathLen 29 = some 27 := by
  decide

theorem unix_path_len_rejects_short_and_long :
    unixPathLen 0 = none ∧ unixPathLen 1 = none ∧ unixPathLen 111 = none := by
  decide

def clearKeepcapsOnExec (cur : Nat) : Nat :=
  if (cur &&& secbitKeepCapsLocked) != 0 then cur else cur &&& (securebitsMask - secbitKeepCaps)

theorem clear_keepcaps_preserves_when_locked (cur : Nat) (h : (cur &&& secbitKeepCapsLocked) != 0) :
    clearKeepcapsOnExec cur = cur := by
  simp [clearKeepcapsOnExec, h]

theorem clear_keepcaps_unlocked_clears_bit :
    clearKeepcapsOnExec secbitKeepCaps = 0 ∧
    clearKeepcapsOnExec (secbitKeepCaps ||| secbitKeepCapsLocked) =
      (secbitKeepCaps ||| secbitKeepCapsLocked) := by
  decide

theorem securebits_constants_valid :
    secbitKeepCaps = 16 ∧ secbitKeepCapsLocked = 32 ∧
    (secbitKeepCapsLocked &&& secureAllLocks) = secbitKeepCapsLocked ∧
    (secbitKeepCaps &&& secureAllLocks) = 0 := by
  decide

theorem dgram_buf_cap_positive : 0 < defaultUnixBufSize := by decide

theorem personality_query_sentinel : 0xffffffff = 4294967295 := by decide

end M45_37LocalBusPersonalityUser
