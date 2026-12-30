namespace M52_2ProcStatfsNproc

def maxProcCpus : Nat := 256
def maxCommBytes : Nat := 15
def maxEntropyAvailBits : Nat := 4096

def clampProcCpus (cpuCount : Nat) : Nat :=
  if cpuCount < 1 then 1
  else if cpuCount > maxProcCpus then maxProcCpus
  else cpuCount

theorem clamp_proc_cpus_range (cpuCount : Nat) :
    1 ≤ clampProcCpus cpuCount ∧ clampProcCpus cpuCount ≤ maxProcCpus := by
  unfold clampProcCpus maxProcCpus
  split
  · omega
  · split <;> omega

def clampEntropyAvail (bits : Nat) : Nat :=
  if bits > maxEntropyAvailBits then maxEntropyAvailBits else bits

theorem clamp_entropy_avail_bounded (bits : Nat) :
    clampEntropyAvail bits ≤ maxEntropyAvailBits ∧
    (bits ≤ maxEntropyAvailBits → clampEntropyAvail bits = bits) := by
  unfold clampEntropyAvail maxEntropyAvailBits
  constructor
  · split <;> omega
  · intro h
    split <;> omega

def clampCommLen (baseLen : Nat) : Nat :=
  if baseLen > maxCommBytes then maxCommBytes else baseLen

theorem clamp_comm_len_bounded (baseLen : Nat) :
    clampCommLen baseLen ≤ maxCommBytes := by
  unfold clampCommLen maxCommBytes
  split <;> omega

def saturatingBlocksAvailable (freeBlocks reserved : Nat) : Nat :=
  freeBlocks - reserved

theorem blocks_available_le_free (freeBlocks reserved : Nat) :
    saturatingBlocksAvailable freeBlocks reserved ≤ freeBlocks := by
  unfold saturatingBlocksAvailable
  exact Nat.sub_le _ _

def maskOnlineCpuActive (byteIdx activeCpus : Nat) : Bool :=
  byteIdx * 8 < activeCpus

theorem offline_byte_zeroed (byteIdx activeCpus : Nat)
    (h : byteIdx * 8 ≥ activeCpus) :
    maskOnlineCpuActive byteIdx activeCpus = false := by
  simp [maskOnlineCpuActive]
  omega

end M52_2ProcStatfsNproc
