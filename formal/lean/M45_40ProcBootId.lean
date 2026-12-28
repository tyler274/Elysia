namespace M45_40ProcBootId

def uioMaxIov : Nat := 1024

def clampSendmmsgVlen (vlen : Nat) : Nat :=
  if vlen > uioMaxIov then uioMaxIov else vlen

theorem clamp_sendmmsg_bounded (vlen : Nat) :
    clampSendmmsgVlen vlen ≤ uioMaxIov := by
  unfold clampSendmmsgVlen uioMaxIov
  split <;> omega

theorem clamp_sendmmsg_identity (vlen : Nat) (h : vlen ≤ uioMaxIov) :
    clampSendmmsgVlen vlen = vlen := by
  unfold clampSendmmsgVlen
  split
  · omega
  · rfl

def clearEdgeBits (edgeLatched pendingBits : Nat) : Nat :=
  edgeLatched &&& (Nat.xor pendingBits (0xFFFFFFFF : Nat))

theorem clear_edge_bits_clears_pending_in_u32 :
    clearEdgeBits 0x5 0x1 = 0x4 ∧
    clearEdgeBits 0x5 0x5 = 0x0 ∧
    clearEdgeBits 0x4 0x1 = 0x4 := by
  decide

def bootIdVersionByte (b6 : Nat) : Nat :=
  (b6 % 16) + 64

def bootIdVariantByte (b8 : Nat) : Nat :=
  (b8 % 64) + 128

theorem boot_id_version_is_v4 (b6 : Nat) :
    bootIdVersionByte b6 / 16 = 4 := by
  unfold bootIdVersionByte
  omega

theorem boot_id_variant_is_rfc4122 (b8 : Nat) :
    bootIdVariantByte b8 / 64 = 2 := by
  unfold bootIdVariantByte
  omega

def copySliceLen (dataLen offset dstLen : Nat) : Nat :=
  if offset ≥ dataLen then 0
  else Nat.min (dataLen - offset) dstLen

theorem copy_slice_len_bounded (dataLen offset dstLen : Nat) :
    copySliceLen dataLen offset dstLen ≤ dstLen ∧
    (offset < dataLen → copySliceLen dataLen offset dstLen ≤ dataLen - offset) := by
  unfold copySliceLen
  constructor
  · split
    · exact Nat.zero_le _
    · exact Nat.min_le_right _ _
  · intro h
    split
    · omega
    · exact Nat.min_le_left _ _

def isPeerNoProtoOpt (optname : Int) : Bool :=
  optname == 31 || optname == 59 || optname == 77

theorem peer_sockopts_return_noprotoopt :
    isPeerNoProtoOpt 31 = true ∧
    isPeerNoProtoOpt 59 = true ∧
    isPeerNoProtoOpt 77 = true ∧
    isPeerNoProtoOpt 17 = false := by
  decide

end M45_40ProcBootId
