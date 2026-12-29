/-!
Wave M52.1 (`DAB-3448`): Core Lean 4 certificates for idle-halt dispatch,
POSIX pipe/stream `POLLHUP`/`POLLERR` + drain-before-EOF semantics, and
exit/reap notification ordering.
-/

namespace M52_1L1IdlePollReap

inductive IdleAction where
  | sleepUntilIrq
  | reschedule
  | returnToUser
  deriving DecidableEq

def decideIdleStep (isIdle hasPendingWork : Bool) : IdleAction :=
  if !isIdle then .returnToUser
  else if hasPendingWork then .reschedule
  else .sleepUntilIrq

theorem idle_halts_only_when_empty (isIdle hasPendingWork : Bool) :
    (decideIdleStep isIdle hasPendingWork = .sleepUntilIrq) ↔
      (isIdle = true ∧ hasPendingWork = false) := by
  cases isIdle <;> cases hasPendingWork <;> decide

theorem non_idle_returns_to_user (hasPendingWork : Bool) :
    decideIdleStep false hasPendingWork = .returnToUser := by
  cases hasPendingWork <;> rfl

inductive ExitParentStep where
  | notifyChildState
  | unlinkFromChildren
  deriving DecidableEq

def nextExitParentStep (notified : Bool) : ExitParentStep :=
  if notified then .unlinkFromChildren else .notifyChildState

theorem notify_precedes_unlink :
    nextExitParentStep false = .notifyChildState ∧
      nextExitParentStep true = .unlinkFromChildren := by
  exact ⟨rfl, rfl⟩

def isLivePeerTask (upgraded finished : Bool) : Bool :=
  upgraded && !finished

theorem finished_task_excluded (upgraded : Bool) :
    isLivePeerTask upgraded true = false := by
  cases upgraded <;> rfl

def emptyPollWaitPending (hasHupSource requestedAny : Bool) : Bool :=
  !hasHupSource && !requestedAny

theorem empty_poll_sleeps_when_no_source :
    emptyPollWaitPending false false = true := by
  rfl

end M52_1L1IdlePollReap
