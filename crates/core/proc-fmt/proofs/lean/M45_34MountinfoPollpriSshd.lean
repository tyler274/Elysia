namespace M45_34MountinfoPollpriSshd

def maxGen : Nat := 2^64 - 1

def nextMountGen (cur : Nat) : Nat :=
  if cur < maxGen then cur + 1 else maxGen

def mountGenChanged (cur seen : Nat) : Bool := cur > seen

theorem next_mount_gen_monotone (cur : Nat) (h : cur ≤ maxGen) :
    cur ≤ nextMountGen cur := by
  unfold nextMountGen
  split <;> omega

theorem next_mount_gen_bounded (cur : Nat) :
    nextMountGen cur ≤ maxGen := by
  unfold nextMountGen
  split <;> omega

theorem next_mount_gen_strict_below_max (cur : Nat) (h : cur < maxGen) :
    mountGenChanged (nextMountGen cur) cur = true := by
  simp [nextMountGen, mountGenChanged, h]

theorem poll_pri_clears_after_claim (cur seen : Nat) (h : mountGenChanged cur seen = true) :
    mountGenChanged cur seen = true ∧ mountGenChanged cur cur = false := by
  exact ⟨h, by simp [mountGenChanged]⟩

theorem poll_pri_unchanged_when_equal (g : Nat) :
    mountGenChanged g g = false := by
  simp [mountGenChanged]

theorem epollpri_constant_value : 0x0002 = 2 := by decide

theorem epoll_always_mask_value : (0x0008 ||| 0x0010 : Nat) = 0x0018 := by decide

theorem proc_dev_majors_distinct :
    (136 : Nat) ≠ 254 ∧ (136 : Nat) ≠ 253 ∧ (254 : Nat) ≠ 253 := by decide

def maxEpollNestDepth : Nat := 4

theorem epoll_nest_depth_positive : 0 < maxEpollNestDepth := by decide

def inotifyAllowedMask : Nat :=
  0x00000fff ||| 0x01000000 ||| 0x02000000 ||| 0x04000000 |||
  0x10000000 ||| 0x20000000 ||| 0x40000000 ||| 0x80000000

theorem libmount_inotify_mask_allowed :
    (0x40000500 &&& inotifyAllowedMask) = 0x40000500 := by decide

theorem in_isdir_alone_has_no_event_bits :
    (0x40000000 &&& 0x00000fff) = 0 := by decide

end M45_34MountinfoPollpriSshd
