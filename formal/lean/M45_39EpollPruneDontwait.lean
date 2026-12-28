namespace M45_39EpollPruneDontwait

def msgPeek : Nat := 0x2
def msgTrunc : Nat := 0x20
def msgDontWait : Nat := 0x40
def msgNoSignal : Nat := 0x4000
def sendFlagsMask : Nat := 0xc8c5
def recvFlagsMask : Nat := 0x62

inductive EpollAddAction where
  | insert
  | replaceStale
  | rejectExists
  deriving DecidableEq, Repr

def classifyEpollAdd (occupied sameFile : Bool) : EpollAddAction :=
  if !occupied then .insert
  else if sameFile then .rejectExists
  else .replaceStale

theorem epoll_add_empty_inserts (sameFile : Bool) :
    classifyEpollAdd false sameFile = .insert := by
  simp [classifyEpollAdd]

theorem epoll_add_same_rejects :
    classifyEpollAdd true true = .rejectExists := by
  decide

theorem epoll_add_stale_replaces :
    classifyEpollAdd true false = .replaceStale := by
  decide

inductive UnixPipeSendOutcome where
  | writeOk
  | brokenPipe
  | tryAgain
  deriving DecidableEq, Repr

def classifyUnixPipeSend (peerReadClosed nonblock : Bool) (written : Nat) : UnixPipeSendOutcome :=
  if peerReadClosed then .brokenPipe
  else if nonblock && written == 0 then .tryAgain
  else .writeOk

theorem pipe_send_closed_returns_epipe (nonblock : Bool) (written : Nat) :
    classifyUnixPipeSend true nonblock written = .brokenPipe := by
  simp [classifyUnixPipeSend]

theorem pipe_send_nonblock_full_returns_tryagain :
    classifyUnixPipeSend false true 0 = .tryAgain := by
  decide

theorem pipe_send_nonblock_progress_ok (n : Nat) (h : n > 0) :
    classifyUnixPipeSend false true n = .writeOk := by
  unfold classifyUnixPipeSend
  have hne : (n == 0) = false := by
    cases n with
    | zero => omega
    | succ _ => rfl
  simp [hne]

def shutdownPeerClose (how : Nat) : Bool × Bool :=
  if how == 0 then (true, false)
  else if how == 1 then (false, true)
  else (true, true)

theorem shutdown_wr_preserves_peer_send :
    shutdownPeerClose 1 = (false, true) := by
  decide

theorem shutdown_rd_breaks_peer_send :
    shutdownPeerClose 0 = (true, false) := by
  decide

theorem msg_flag_masks_cover_dontwait_and_nosignal :
    (sendFlagsMask &&& msgDontWait) = msgDontWait ∧
    (sendFlagsMask &&& msgNoSignal) = msgNoSignal ∧
    (recvFlagsMask &&& msgDontWait) = msgDontWait ∧
    (recvFlagsMask &&& msgPeek) = msgPeek ∧
    (recvFlagsMask &&& msgTrunc) = msgTrunc := by
  decide

end M45_39EpollPruneDontwait
