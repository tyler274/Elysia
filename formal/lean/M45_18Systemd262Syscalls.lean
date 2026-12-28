/-
Core Lean 4 Certificate: systemd 262 Syscall Parity & Capability Gates (`DAB-3379`, `M45.18`).

Zero Mathlib, zero `sorry`, zero `admit`, zero custom axioms.
Proves safety invariants mirroring:
- `crates/core/prctl/src/statmount_openat2.rs` (`openat2_step_depth`)
- `crates/core/prctl/src/keyctl.rs` (`check_key_access`, `validate_keyring_insert`)
- `crates/fs/mount/src/lib.rs` (`apply_mount_setattr`)
- `crates/fs/xattr/src/lib.rs` (`validate_xattrat_args`)
- `crates/net/net-fw/src/control.rs` (`authorize_netfilter_op`)
-/

namespace M45_18Systemd262Syscalls

def maxKeyringEntries : Nat := 64
def maxKeyPayloadBytes : Nat := 4096
def maxKeyDescBytes : Nat := 128
def maxXattrValueSize : Nat := 2097152

/-- `openat2(2)` `RESOLVE_BENEATH` depth step: returns `none` on escape below depth 0. -/
def stepBeneath (isDot isDotDot : Bool) (depth : Nat) : Option Nat :=
  if isDot then some depth
  else if isDotDot then
    if depth = 0 then none else some (depth - 1)
  else
    some (depth + 1)

theorem beneath_never_escapes (isDotDot : Bool) (depth next : Nat)
    (h : stepBeneath false isDotDot depth = some next) :
    (isDotDot = true → depth > 0 ∧ next = depth - 1) ∧
    (isDotDot = false → next = depth + 1) := by
  cases isDotDot
  · simp [stepBeneath] at h
    exact ⟨fun hc => Bool.noConfusion hc, fun _ => h.symm⟩
  · simp [stepBeneath] at h
    by_cases hz : depth = 0
    · simp [hz] at h
    · simp [hz] at h
      exact ⟨fun _ => ⟨Nat.pos_of_ne_zero hz, h.symm⟩, fun hc => Bool.noConfusion hc⟩

theorem beneath_dotdot_at_root_rejected :
    stepBeneath false true 0 = none := by
  rfl

/-- Abstract `mount_setattr` lock monotonicity over a single security bit. -/
def applyLockedBit (locked cur setBit clrBit : Bool) : Option Bool :=
  let next := (cur && !clrBit) || setBit
  if locked && cur && !next then none else some next

theorem mount_setattr_preserves_locked_bit (locked cur setBit clrBit next : Bool)
    (h : applyLockedBit locked cur setBit clrBit = some next) :
    locked = true → cur = true → next = true := by
  cases locked <;> cases cur <;> cases setBit <;> cases clrBit <;>
    simp [applyLockedBit] at h ⊢ <;> omega

/-- Abstract `xattrat` request validation. -/
def validXattrAt (argsSize : Nat) (rawFlags : Nat) (valueSize : Nat) (isSet : Bool) : Bool :=
  argsSize >= 16 && argsSize <= 256 &&
  valueSize <= maxXattrValueSize &&
  (if isSet then rawFlags <= 2 else rawFlags = 0)

theorem getxattrat_requires_zero_flags (argsSize rawFlags valueSize : Nat)
    (h : validXattrAt argsSize rawFlags valueSize false = true) :
    rawFlags = 0 := by
  simp [validXattrAt] at h
  exact h.2

theorem setxattrat_rejects_mutual_flags (argsSize valueSize : Nat) :
    validXattrAt argsSize 3 valueSize true = false := by
  simp [validXattrAt]

/-- Abstract `keyctl` access gate: revoked keys are unconditionally denied. -/
def keyAccessAllowed (hasCap revoked allowed : Bool) : Bool :=
  if revoked then false else hasCap || allowed

theorem revoked_key_always_denied (hasCap allowed : Bool) :
    keyAccessAllowed hasCap true allowed = false := by
  rfl

/-- Abstract `keyctl` bounded quota admission. -/
def keyringCanInsert (count payloadLen descLen : Nat) : Bool :=
  count < maxKeyringEntries &&
  payloadLen <= maxKeyPayloadBytes &&
  descLen >= 1 &&
  descLen <= maxKeyDescBytes

theorem keyring_insert_bounded (count payloadLen descLen : Nat)
    (h : keyringCanInsert count payloadLen descLen = true) :
    count < maxKeyringEntries ∧ payloadLen <= maxKeyPayloadBytes ∧
    1 <= descLen ∧ descLen <= maxKeyDescBytes := by
  simp only [keyringCanInsert, Bool.and_eq_true, decide_eq_true_eq] at h
  omega

/-- Abstract `NETLINK_NETFILTER` `CAP_NET_ADMIN` authorization gate. -/
def authorizeNetfilter (euid : Nat) (hasCapNetAdmin : Bool) : Bool :=
  euid == 0 || hasCapNetAdmin

theorem non_root_without_cap_net_admin_denied (euid : Nat) (hne : euid ≠ 0) :
    authorizeNetfilter euid false = false := by
  simp [authorizeNetfilter, hne]

theorem root_or_cap_net_admin_allowed :
    authorizeNetfilter 0 false = true ∧ authorizeNetfilter 1000 true = true := by
  decide

end M45_18Systemd262Syscalls
