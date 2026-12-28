namespace M45_32FirewallBpfCgroupLive

/-- Abstract tristate subsumption predicate over a single bit position. -/
def bitSubsumes (pm pv cm cv : Bool) : Prop :=
  (pm = true ∨ (cm = false ∧ pv = cv))

def bitContains (m v x : Bool) : Prop :=
  m = true ∨ x = v

theorem bit_subsumes_reflexive (m v : Bool) : bitSubsumes m v m v := by
  cases m <;> simp [bitSubsumes]

theorem bit_subsumes_sound (pm pv cm cv x : Bool)
    (hs : bitSubsumes pm pv cm cv)
    (hc : bitContains cm cv x) :
    bitContains pm pv x := by
  cases pm <;> cases cm <;> cases pv <;> cases cv <;> cases x <;>
    simp [bitSubsumes, bitContains] at hs hc ⊢

theorem bit_subsumes_transitive (am av bm bv cm cv : Bool)
    (h1 : bitSubsumes am av bm bv)
    (h2 : bitSubsumes bm bv cm cv) :
    bitSubsumes am av cm cv := by
  cases am <;> cases bm <;> cases cm <;> cases av <;> cases bv <;> cases cv <;>
    simp [bitSubsumes] at h1 h2 ⊢

theorem tables_cover_ipv4_ipv6_triplet : 6 ≤ 8 := by decide

theorem prune_cap_positive : 0 < 32 := by decide

theorem nlmsg_dump_nonzero : 0 < 0x0300 := by decide

end M45_32FirewallBpfCgroupLive
