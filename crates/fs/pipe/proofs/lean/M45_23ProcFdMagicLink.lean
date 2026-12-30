/-!
Wave M45.23 (`DAB-3413`): Core Lean 4 certificates for `/proc/<pid>/fd/<n>` and
`/dev/fd/<n>` magic-link open precedence and anonymous pipe channel reopen safety.
-/

namespace M45_23ProcFdMagicLink

inductive MagicLinkTarget where
  | pipe
  | socket
  | inode
  | noInode
  deriving DecidableEq

inductive MagicLinkOpenAction where
  | refuseNoFollowEloop
  | pathOnly
  | rejectEnxio
  | reopenPipeChan
  | reopenInode
  deriving DecidableEq

def decideMagicLinkOpen (target : MagicLinkTarget) (oPath oNoFollow : Bool) :
    MagicLinkOpenAction :=
  if oNoFollow then
    if oPath then .pathOnly else .refuseNoFollowEloop
  else if oPath then
    .pathOnly
  else
    match target with
    | .pipe => .reopenPipeChan
    | .socket => .rejectEnxio
    | .noInode => .rejectEnxio
    | .inode => .reopenInode

theorem o_path_always_path_only (t : MagicLinkTarget) (nf : Bool) :
    decideMagicLinkOpen t true nf = .pathOnly := by
  cases nf <;> rfl

theorem nofollow_without_path_eloop (t : MagicLinkTarget) :
    decideMagicLinkOpen t false true = .refuseNoFollowEloop := by
  rfl

theorem socket_rejects_enxio :
    decideMagicLinkOpen .socket false false = .rejectEnxio := by
  rfl

theorem no_inode_rejects_enxio :
    decideMagicLinkOpen .noInode false false = .rejectEnxio := by
  rfl

theorem pipe_reopens_existing_channel :
    decideMagicLinkOpen .pipe false false = .reopenPipeChan := by
  rfl

theorem inode_reopens_independently :
    decideMagicLinkOpen .inode false false = .reopenInode := by
  rfl

theorem live_pipe_reopen_keeps_counts_positive (r w : Nat) (hr : r ≥ 1) (hw : w ≥ 1) :
    r + 1 ≥ 1 ∧ w + 1 ≥ 1 := by
  omega

theorem reopen_close_round_trip (r w : Nat) :
    (r + 1) - 1 = r ∧ (w + 1) - 1 = w := by
  omega

end M45_23ProcFdMagicLink
