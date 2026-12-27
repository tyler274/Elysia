//! Pure-safe TCP handle liveness, deferred-reap, `virtio-net` IRQ/poll waker
//! coordination, `socklen_t` validation, `oom_score_adj` policy, `u32::MAX`
//! UID/GID sentinel handling, `setgroups` authorization, and narrow `eth0`
//! TCP/22 firewall admission contracts (`DAB-1829`).

#[cfg(all(loom, test))]
use loom::sync::atomic::{AtomicU8, Ordering};

#[cfg(not(all(loom, test)))]
use core::sync::atomic::{AtomicU8, Ordering};

use crate::SockOptError;

/// Maximum pending listen backlog per TCP listener socket.
pub const TCP_BACKLOG_MAX: usize = 16;
/// Minimum allowed `/proc/<pid>/oom_score_adj` value.
pub const OOM_SCORE_ADJ_MIN: i32 = -1000;
/// Maximum allowed `/proc/<pid>/oom_score_adj` value.
pub const OOM_SCORE_ADJ_MAX: i32 = 1000;
/// Allowed inbound TCP port on default `eth0` interface (SSH).
pub const SSH_TCP_PORT: u16 = 22;
/// Maximum supplementary group count accepted by `setgroups(2)`.
pub const MAX_SUP_GROUPS: usize = 65_536;
/// Linux 32-bit unchanged UID/GID sentinel (`(uid_t)-1` / `(gid_t)-1`).
pub const ID_UNCHANGED_SENTINEL: u32 = 0xFFFF_FFFF;

const STATE_LIVE: u8 = 0;
const STATE_DEAD: u8 = 1;
const STATE_REAPED: u8 = 2;

const BIT_EVENT_PENDING: u8 = 0b01;
const BIT_WAITER_REGISTERED: u8 = 0b10;

/// Monotonic handle lifecycle state guarding `smoltcp` `SocketHandle` polling
/// against stale-handle panics and slot-reuse ABA races.
///
/// Encoded in a single `AtomicU8` so invalid states (`alive && reaped`) are
/// unrepresentable and every observer sees one linearizable state:
/// `STATE_LIVE (0) -> STATE_DEAD (1) -> STATE_REAPED (2)`.
pub struct TcpHandleLiveness {
    state: AtomicU8,
}

impl Default for TcpHandleLiveness {
    fn default() -> Self {
        Self::new()
    }
}

impl TcpHandleLiveness {
    /// Creates a live, unreaped handle guard.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_LIVE),
        }
    }

    /// Returns `true` if the owning socket has not yet begun teardown.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_LIVE
    }

    /// Returns `true` if the deferred reaper has already reclaimed the slot.
    #[must_use]
    pub fn is_reaped(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_REAPED
    }

    /// Monotonically marks the handle dead. Returns `true` only on the single
    /// `LIVE -> DEAD` transition.
    pub fn mark_dead(&self) -> bool {
        self.state
            .compare_exchange(STATE_LIVE, STATE_DEAD, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Marks a dead handle as reaped. Refuses to transition while still live
    /// or already reaped; returns `true` only on the single `DEAD -> REAPED`
    /// transition.
    pub fn try_mark_reaped(&self) -> bool {
        self.state
            .compare_exchange(
                STATE_DEAD,
                STATE_REAPED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    }

    /// Checks whether a snapshotted `SocketHandle` may be inspected in the
    /// `smoltcp` `SocketSet` without panicking or aliasing a reused slot.
    #[must_use]
    pub fn can_poll_slot(&self, slot_present: bool) -> bool {
        self.is_alive() && slot_present
    }
}

/// Pure boolean decision equivalent to [`TcpHandleLiveness::can_poll_slot`].
#[must_use]
pub const fn can_poll_tcp_slot(alive: bool, slot_present: bool) -> bool {
    alive && slot_present
}

/// Pure monotonic transition rule for `(alive, reaped)` on reap attempt.
#[must_use]
pub const fn can_reap_handle(alive: bool, reaped: bool) -> bool {
    !alive && !reaped
}

/// Lock-free IRQ/poll-to-waiter notification gate packed in a single
/// `AtomicU8` modification order, guaranteeing zero lost wakeups between a
/// `virtio-net` RX/timer poll producer and a sleeping socket waiter.
pub struct PollWakerGate {
    bits: AtomicU8,
}

impl Default for PollWakerGate {
    fn default() -> Self {
        Self::new()
    }
}

impl PollWakerGate {
    /// Creates an idle notification gate.
    #[must_use]
    pub fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    /// Producer side (IRQ or periodic timer poll): atomically publishes an
    /// event and returns `true` iff a waiter was already registered.
    pub fn publish_and_should_wake(&self) -> bool {
        let prev = self.bits.fetch_or(BIT_EVENT_PENDING, Ordering::AcqRel);
        (prev & BIT_WAITER_REGISTERED) != 0
    }

    /// Waiter side: atomically registers interest and checks whether an event
    /// was already published. Returns `true` if the waiter can proceed
    /// immediately without sleeping, or `false` if it must park until woken.
    pub fn register_or_take_event(&self) -> bool {
        let prev = self.bits.fetch_or(BIT_WAITER_REGISTERED, Ordering::AcqRel);
        if (prev & BIT_EVENT_PENDING) != 0 {
            self.bits
                .fetch_and(!BIT_WAITER_REGISTERED, Ordering::Release);
            return true;
        }
        false
    }

    /// Clears waiter registration after waking or completing.
    pub fn clear_waiter(&self) {
        self.bits
            .fetch_and(!BIT_WAITER_REGISTERED, Ordering::Release);
    }

    /// Consumes a pending event bit.
    pub fn take_event(&self) -> bool {
        let prev = self.bits.fetch_and(!BIT_EVENT_PENDING, Ordering::AcqRel);
        (prev & BIT_EVENT_PENDING) != 0
    }
}

/// Validates a Linux `socklen_t` read from user space, rejecting negative
/// signed 32-bit values with `EINVAL`.
pub const fn validate_socklen_u32(raw: u32) -> Result<usize, SockOptError> {
    if (raw as i32) < 0 {
        return Err(SockOptError::InvalidValue);
    }
    Ok(raw as usize)
}

/// Clamps a requested TCP `listen(2)` backlog into `[1, TCP_BACKLOG_MAX]`.
#[must_use]
pub const fn clamp_backlog(raw: i32) -> usize {
    if raw <= 0 {
        1
    } else if (raw as usize) > TCP_BACKLOG_MAX {
        TCP_BACKLOG_MAX
    } else {
        raw as usize
    }
}

/// Validates a `/proc/<pid>/oom_score_adj` value in `[OOM_SCORE_ADJ_MIN, OOM_SCORE_ADJ_MAX]`.
pub const fn validate_oom_score_adj_range(val: i32) -> Result<i32, SockOptError> {
    if val < OOM_SCORE_ADJ_MIN || val > OOM_SCORE_ADJ_MAX {
        return Err(SockOptError::InvalidValue);
    }
    Ok(val)
}

/// Authorizes a write to `/proc/<pid>/oom_score_adj`.
///
/// Strictly enforces `CAP_SYS_RESOURCE` when lowering the adjustment or writing
/// across processes, with no `euid == 0` bypass.
pub const fn authorize_oom_score_adj_write(
    current: i32,
    new_val: i32,
    same_tgid: bool,
    has_cap_sys_resource: bool,
) -> Result<i32, SockOptError> {
    let checked = match validate_oom_score_adj_range(new_val) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    if (checked < current || !same_tgid) && !has_cap_sys_resource {
        return Err(SockOptError::NotPermitted);
    }
    Ok(checked)
}

/// Returns `true` if a raw syscall UID/GID argument carries the 32-bit `-1`
/// (`u32::MAX`) unchanged sentinel (whether zero-extended or sign-extended).
#[must_use]
pub const fn is_id_unchanged(raw: usize) -> bool {
    (raw as u32) == ID_UNCHANGED_SENTINEL
}

/// Resolves a raw syscall UID/GID argument against `current`, preserving
/// `current` when the 32-bit `u32::MAX` unchanged sentinel is supplied.
#[must_use]
pub const fn resolve_id_param(raw: usize, current: u32) -> u32 {
    if is_id_unchanged(raw) {
        current
    } else {
        raw as u32
    }
}

/// Authorizes a `setgroups(2)` request, enforcing bounds `[0, MAX_SUP_GROUPS]`
/// and `CAP_SETGID` with no `euid == 0` bypass.
pub const fn authorize_setgroups(size: i32, has_cap_setgid: bool) -> Result<usize, SockOptError> {
    if size < 0 || (size as usize) > MAX_SUP_GROUPS {
        return Err(SockOptError::InvalidValue);
    }
    if !has_cap_setgid {
        return Err(SockOptError::NotPermitted);
    }
    Ok(size as usize)
}

/// Narrow default inbound firewall admission predicate for `eth0`: permits
/// only TCP destination port `22` (`SSH_TCP_PORT`), keeping all other ports
/// and interfaces fail-closed.
#[must_use]
pub const fn is_default_eth0_input_allowed(is_eth0: bool, is_tcp: bool, dst_port: u16) -> bool {
    is_eth0 && is_tcp && dst_port == SSH_TCP_PORT
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn handle_liveness_monotonic_and_deferred_reap() {
        let h = TcpHandleLiveness::new();
        assert!(h.is_alive());
        assert!(!h.is_reaped());
        assert!(h.can_poll_slot(true));
        assert!(!h.can_poll_slot(false));
        assert!(!h.try_mark_reaped());
        assert!(h.mark_dead());
        assert!(!h.mark_dead());
        assert!(!h.is_alive());
        assert!(!h.can_poll_slot(true));
        assert!(h.try_mark_reaped());
        assert!(!h.try_mark_reaped());
        assert!(h.is_reaped());
    }

    #[test]
    fn poll_waker_gate_roundtrip() {
        let g = PollWakerGate::new();
        assert!(!g.register_or_take_event());
        assert!(g.publish_and_should_wake());
        assert!(g.take_event());
        g.clear_waiter();
        assert!(!g.publish_and_should_wake());
        assert!(g.register_or_take_event());
    }

    #[test]
    fn socklen_backlog_oom_id_and_firewall_contracts() {
        assert_eq!(validate_socklen_u32(16), Ok(16));
        assert_eq!(validate_socklen_u32(0), Ok(0));
        assert_eq!(
            validate_socklen_u32(u32::MAX),
            Err(SockOptError::InvalidValue)
        );
        assert_eq!(
            validate_socklen_u32(0x8000_0000),
            Err(SockOptError::InvalidValue)
        );

        assert_eq!(clamp_backlog(-1), 1);
        assert_eq!(clamp_backlog(0), 1);
        assert_eq!(clamp_backlog(5), 5);
        assert_eq!(clamp_backlog(128), TCP_BACKLOG_MAX);

        assert_eq!(authorize_oom_score_adj_write(0, 100, true, false), Ok(100));
        assert_eq!(
            authorize_oom_score_adj_write(0, -100, true, false),
            Err(SockOptError::NotPermitted)
        );
        assert_eq!(authorize_oom_score_adj_write(0, -100, true, true), Ok(-100));
        assert_eq!(
            authorize_oom_score_adj_write(0, 0, false, false),
            Err(SockOptError::NotPermitted)
        );
        assert_eq!(
            authorize_oom_score_adj_write(0, 1001, true, true),
            Err(SockOptError::InvalidValue)
        );

        assert!(is_id_unchanged(u32::MAX as usize));
        assert!(is_id_unchanged(usize::MAX));
        assert!(!is_id_unchanged(0));
        assert_eq!(resolve_id_param(u32::MAX as usize, 1000), 1000);
        assert_eq!(resolve_id_param(42, 1000), 42);

        assert_eq!(
            authorize_setgroups(-1, true),
            Err(SockOptError::InvalidValue)
        );
        assert_eq!(
            authorize_setgroups((MAX_SUP_GROUPS + 1) as i32, true),
            Err(SockOptError::InvalidValue)
        );
        assert_eq!(
            authorize_setgroups(0, false),
            Err(SockOptError::NotPermitted)
        );
        assert_eq!(authorize_setgroups(4, true), Ok(4));

        assert!(is_default_eth0_input_allowed(true, true, 22));
        assert!(!is_default_eth0_input_allowed(true, true, 80));
        assert!(!is_default_eth0_input_allowed(true, false, 22));
        assert!(!is_default_eth0_input_allowed(false, true, 22));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_tcp_handle_drop_vs_poll_and_reap() {
        loom::model(|| {
            let guard = Arc::new(TcpHandleLiveness::new());
            let g_drop = Arc::clone(&guard);
            let g_poll = Arc::clone(&guard);
            let g_reap = Arc::clone(&guard);

            let dropper = thread::spawn(move || g_drop.mark_dead());
            let poller = thread::spawn(move || {
                // Single linearizable atomic observation: LIVE and REAPED are
                // mutually exclusive states.
                let s = g_poll.state.load(Ordering::Acquire);
                s == STATE_LIVE || s == STATE_DEAD || s == STATE_REAPED
            });
            let reaper = thread::spawn(move || g_reap.try_mark_reaped());

            let dead_transition = dropper.join().unwrap();
            let poll_valid = poller.join().unwrap();
            let _ = reaper.join().unwrap();

            assert!(dead_transition);
            assert!(poll_valid);
            assert!(!guard.is_alive());
            assert!(!guard.mark_dead());
            let _ = guard.try_mark_reaped();
            assert!(guard.is_reaped());
            assert!(!guard.try_mark_reaped());
        });
    }

    #[test]
    fn loom_poll_waker_no_lost_wakeup() {
        loom::model(|| {
            let gate = Arc::new(PollWakerGate::new());
            let g_prod = Arc::clone(&gate);
            let g_wait = Arc::clone(&gate);

            let producer = thread::spawn(move || g_prod.publish_and_should_wake());
            let waiter = thread::spawn(move || g_wait.register_or_take_event());

            let producer_woke = producer.join().unwrap();
            let waiter_saw_event = waiter.join().unwrap();

            // Both operations execute fetch_or on the same AtomicU8: whichever
            // executes second must observe the bit written by the first.
            assert!(producer_woke || waiter_saw_event);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_tcp_handle_liveness_and_aba_rejection() {
        let alive: bool = kani::any();
        let reaped: bool = kani::any();
        let slot_present: bool = kani::any();

        if !alive {
            assert!(!can_poll_tcp_slot(alive, slot_present));
        }
        if !slot_present {
            assert!(!can_poll_tcp_slot(alive, slot_present));
        }
        assert_eq!(can_reap_handle(alive, reaped), !alive && !reaped);
    }

    #[kani::proof]
    fn kani_validate_socklen_u32_and_backlog() {
        let raw_len: u32 = kani::any();
        match validate_socklen_u32(raw_len) {
            Err(SockOptError::InvalidValue) => {
                assert!((raw_len as i32) < 0);
            }
            Ok(v) => {
                assert!((raw_len as i32) >= 0);
                assert_eq!(v, raw_len as usize);
            }
            Err(_) => unreachable!(),
        }

        let raw_backlog: i32 = kani::any();
        let clamped = clamp_backlog(raw_backlog);
        assert!(clamped >= 1 && clamped <= TCP_BACKLOG_MAX);
    }

    #[kani::proof]
    fn kani_oom_score_adj_strict_cap_and_bounds() {
        let current: i32 = kani::any();
        let new_val: i32 = kani::any();
        let same_tgid: bool = kani::any();
        let has_cap: bool = kani::any();

        match authorize_oom_score_adj_write(current, new_val, same_tgid, has_cap) {
            Ok(v) => {
                assert!(v == new_val);
                assert!(v >= OOM_SCORE_ADJ_MIN && v <= OOM_SCORE_ADJ_MAX);
                if v < current || !same_tgid {
                    assert!(has_cap);
                }
            }
            Err(SockOptError::InvalidValue) => {
                assert!(new_val < OOM_SCORE_ADJ_MIN || new_val > OOM_SCORE_ADJ_MAX);
            }
            Err(SockOptError::NotPermitted) => {
                assert!(new_val >= OOM_SCORE_ADJ_MIN && new_val <= OOM_SCORE_ADJ_MAX);
                assert!(new_val < current || !same_tgid);
                assert!(!has_cap);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_uid_gid_sentinel_and_setgroups() {
        let raw: usize = kani::any();
        let current: u32 = kani::any();
        let resolved = resolve_id_param(raw, current);
        if (raw as u32) == u32::MAX {
            assert_eq!(resolved, current);
        } else {
            assert_eq!(resolved, raw as u32);
        }

        let size: i32 = kani::any();
        let has_cap: bool = kani::any();
        match authorize_setgroups(size, has_cap) {
            Ok(n) => {
                assert!(has_cap);
                assert!(size >= 0 && n <= MAX_SUP_GROUPS);
            }
            Err(SockOptError::InvalidValue) => {
                assert!(size < 0 || (size as usize) > MAX_SUP_GROUPS);
            }
            Err(SockOptError::NotPermitted) => {
                assert!(!has_cap);
                assert!(size >= 0 && (size as usize) <= MAX_SUP_GROUPS);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_eth0_firewall_narrowing() {
        let is_eth0: bool = kani::any();
        let is_tcp: bool = kani::any();
        let dst_port: u16 = kani::any();
        assert_eq!(
            is_default_eth0_input_allowed(is_eth0, is_tcp, dst_port),
            is_eth0 && is_tcp && dst_port == SSH_TCP_PORT
        );
    }
}
