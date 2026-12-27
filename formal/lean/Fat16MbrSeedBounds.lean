/-
Core Lean 4 Certificate: MBR Partition Bounds & FAT16 Seed Geometry (`DAB-1920`).

Zero Mathlib, zero `sorry`, zero `admit`, zero custom axioms.
Proves safety properties mirroring `crates/drivers/nvme-core/src/gpt.rs`
(`parse_mbr_partitions`) and `crates/fs/fs-fat32/src/{bpb,fat}.rs`.
-/

namespace Fat16MbrSeedBounds

def mbrTypeProtectiveGpt : Nat := 0xEE
def mbrTypeEmpty : Nat := 0x00
def maxFat16Clusters : Nat := 65524

def mbrEntryValid (ptype firstLba count numLbas : Nat) : Bool :=
  ptype != mbrTypeProtectiveGpt &&
  ptype != mbrTypeEmpty &&
  firstLba >= 1 &&
  count >= 1 &&
  firstLba + (count - 1) < numLbas

theorem mbr_valid_within_disk (ptype firstLba count numLbas : Nat)
    (h : mbrEntryValid ptype firstLba count numLbas = true) :
    firstLba >= 1 ∧ firstLba <= firstLba + (count - 1) ∧ firstLba + (count - 1) < numLbas := by
  simp only [mbrEntryValid, Bool.and_eq_true, bne_iff_ne, decide_eq_true_eq] at h
  omega

theorem mbr_protective_rejected (firstLba count numLbas : Nat) :
    mbrEntryValid mbrTypeProtectiveGpt firstLba count numLbas = false := by
  simp [mbrEntryValid]

theorem mbr_vvfat_layout_accepted :
    mbrEntryValid 0x06 63 1032129 1032192 = true := by
  decide

inductive Fat16Class where
  | free
  | reserved
  | next (c : Nat)
  | bad
  | eoc
  deriving DecidableEq, Repr

def classifyFat16 (raw : Nat) : Fat16Class :=
  if raw = 0 then .free
  else if raw = 1 then .reserved
  else if raw <= 0xFFF6 then .next raw
  else if raw = 0xFFF7 then .bad
  else .eoc

theorem fat16_next_range_valid (raw : Nat)
    (h : classifyFat16 raw = .next raw) :
    2 <= raw ∧ raw <= 0xFFF6 := by
  unfold classifyFat16 at h
  by_cases h0 : raw = 0
  · simp [h0] at h
  · by_cases h1 : raw = 1
    · simp [h0, h1] at h
    · by_cases h2 : raw <= 0xFFF6
      · omega
      · by_cases h3 : raw = 0xFFF7
        · simp [h0, h1, h2, h3] at h
        · simp [h0, h1, h2, h3] at h

theorem fat16_eoc_lower_bound (raw : Nat)
    (h : classifyFat16 raw = .eoc) :
    0xFFF8 <= raw := by
  unfold classifyFat16 at h
  by_cases h0 : raw = 0
  · simp [h0] at h
  · by_cases h1 : raw = 1
    · simp [h0, h1] at h
    · by_cases h2 : raw <= 0xFFF6
      · simp [h0, h1, h2] at h
      · by_cases h3 : raw = 0xFFF7
        · simp [h0, h1, h2, h3] at h
        · omega

def fat16DataStart (reserved numFats fatSize rootEntries bps : Nat) : Nat :=
  reserved + numFats * fatSize + ((rootEntries * 32 + bps - 1) / bps)

theorem fat16_root_precedes_data (reserved numFats fatSize rootEntries bps : Nat)
    (hr : rootEntries >= 1) (hb : bps = 512) :
    reserved + numFats * fatSize < fat16DataStart reserved numFats fatSize rootEntries bps := by
  unfold fat16DataStart
  subst hb
  omega

theorem fat16_vvfat_data_start_eq :
    fat16DataStart 1 2 252 512 512 = 537 := by
  unfold fat16DataStart
  omega

theorem fat16_vvfat_cluster_count_in_range :
    (1032129 - fat16DataStart 1 2 252 512 512) / 16 <= maxFat16Clusters := by
  unfold fat16DataStart maxFat16Clusters
  omega

#print axioms mbr_valid_within_disk
#print axioms mbr_protective_rejected
#print axioms fat16_next_range_valid
#print axioms fat16_eoc_lower_bound
#print axioms fat16_root_precedes_data

end Fat16MbrSeedBounds
