-- Lean 4 Core-only invariants for DAB-3450 (M52.3):
-- FAT32 reserved top-nibble preservation, FSInfo signature gating,
-- virtio-fs read-only FUSE_WRITE denial, and UDP socket protocol soundness.

namespace M52_3EspVirtiofsNet

def VIRTIO_FS_MAX_TAG_LEN : Nat := 36
def FUSE_IN_HEADER_LEN : Nat := 40
def MAX_FUSE_PAYLOAD_BYTES : Nat := 1048576
def FUSE_WRITE : Nat := 16
def IPPROTO_UDP : Nat := 17
def FSINFO_LEAD_SIG : UInt32 := 0x41615252
def FSINFO_STRUC_SIG : UInt32 := 0x61417272
def FSINFO_TRAIL_SIG : UInt32 := 0xAA550000

def fat32Encode (prevRaw nextCluster : UInt32) : UInt32 :=
  (prevRaw &&& 0xF0000000) ||| (nextCluster &&& 0x0FFFFFFF)

theorem fat32_preserves_top_nibble (prevRaw nextCluster : UInt32) :
    (fat32Encode prevRaw nextCluster) &&& 0xF0000000 = prevRaw &&& 0xF0000000 := by
  unfold fat32Encode
  apply UInt32.eq_of_toBitVec_eq
  simp only [UInt32.toBitVec_and, UInt32.toBitVec_or]
  ext i
  simp only [BitVec.getElem_and, BitVec.getElem_or]
  cases h : (4026531840#32)[i]
  · simp [h]
  · have hzero : (268435455#32)[i] = false := by
      revert i h; decide
    simp [h, hzero]

theorem fat32_masks_cluster_index (prevRaw nextCluster : UInt32) :
    (fat32Encode prevRaw nextCluster) &&& 0x0FFFFFFF = nextCluster &&& 0x0FFFFFFF := by
  unfold fat32Encode
  apply UInt32.eq_of_toBitVec_eq
  simp only [UInt32.toBitVec_and, UInt32.toBitVec_or]
  ext i
  simp only [BitVec.getElem_and, BitVec.getElem_or]
  cases h : (268435455#32)[i]
  · simp [h]
  · have hzero : (4026531840#32)[i] = false := by
      revert i h; decide
    simp [h, hzero]

def fsinfoValid (lead struc trail : UInt32) : Bool :=
  lead == FSINFO_LEAD_SIG && struc == FSINFO_STRUC_SIG && trail == FSINFO_TRAIL_SIG

theorem fsinfo_requires_all_sigs (lead struc trail : UInt32)
    (h : fsinfoValid lead struc trail = true) :
    lead = FSINFO_LEAD_SIG ∧ struc = FSINFO_STRUC_SIG ∧ trail = FSINFO_TRAIL_SIG := by
  unfold fsinfoValid at h
  simp only [Bool.and_eq_true, beq_iff_eq] at h
  exact ⟨h.1.1, h.1.2, h.2⟩

def roAllows (opcode : Nat) (readOnly : Bool) : Bool :=
  !(readOnly && opcode == FUSE_WRITE)

theorem ro_denies_fuse_write : roAllows FUSE_WRITE true = false := by
  decide

theorem tag_len_bounds : VIRTIO_FS_MAX_TAG_LEN = 36 ∧ FUSE_IN_HEADER_LEN = 40 ∧ MAX_FUSE_PAYLOAD_BYTES = 1048576 := by
  decide

def udpProtoOk (proto : Nat) : Bool :=
  proto == 0 || proto == IPPROTO_UDP

theorem udp_proto_sound (proto : Nat) (h : udpProtoOk proto = true) :
    proto = 0 ∨ proto = 17 := by
  unfold udpProtoOk IPPROTO_UDP at h
  simp only [Bool.or_eq_true, beq_iff_eq] at h
  exact h

end M52_3EspVirtiofsNet
