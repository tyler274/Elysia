//! Pure-safe `#![no_std]` netlink socket address framing, errno mapping, and
//! bounded wakeable RX queue primitives shared across kernel netlink sockets
//! (`NETLINK_ROUTE`, `NETLINK_NETFILTER`, `NETLINK_GENERIC`, and
//! `NETLINK_KOBJECT_UEVENT`).

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};

use elysia_core::CpuOps;
use sync::spinlock::SpinLockIrq;
use sync::waker_set::{OVERFLOW_TOKEN, WakerSet};

/// Netlink address family constant (`AF_NETLINK = 16`).
pub const AF_NETLINK: u16 = 16;
/// Wire length in bytes of Linux `struct sockaddr_nl`.
pub const NL_ADDR_LEN: usize = 12;
/// Default bounded reply queue depth per open netlink socket.
pub const DEFAULT_NL_RX_CAP: usize = 64;

/// Negative `NLMSG_ERROR` errno for permission denied (`-EPERM`).
pub const NL_EPERM: i32 = -1;
/// Negative `NLMSG_ERROR` errno for missing object (`-ENOENT`).
pub const NL_ENOENT: i32 = -2;
/// Negative `NLMSG_ERROR` errno for generic I/O failure (`-EIO`).
pub const NL_EIO: i32 = -5;
/// Negative `NLMSG_ERROR` errno for busy resource (`-EBUSY`).
pub const NL_EBUSY: i32 = -16;
/// Negative `NLMSG_ERROR` errno for duplicate object (`-EEXIST`).
pub const NL_EEXIST: i32 = -17;
/// Negative `NLMSG_ERROR` errno for invalid argument (`-EINVAL`).
pub const NL_EINVAL: i32 = -22;
/// Negative `NLMSG_ERROR` errno for exhausted space (`-ENOSPC`).
pub const NL_ENOSPC: i32 = -28;
/// Negative `NLMSG_ERROR` errno for unsupported operation (`-EOPNOTSUPP`).
pub const NL_EOPNOTSUPP: i32 = -95;

/// Protocol-neutral Linux `struct sockaddr_nl` representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NlAddr {
    /// Address family (always [`AF_NETLINK`]).
    pub family: u16,
    /// Padding field (always `0`).
    pub pad: u16,
    /// Port ID (`0` for kernel).
    pub pid: u32,
    /// Multicast group bitmask.
    pub groups: u32,
}

impl Default for NlAddr {
    fn default() -> Self {
        Self::unspec()
    }
}

impl NlAddr {
    /// Creates an `AF_NETLINK` address for `(pid, groups)`.
    #[inline]
    #[must_use]
    pub const fn new(pid: u32, groups: u32) -> Self {
        Self {
            family: AF_NETLINK,
            pad: 0,
            pid,
            groups,
        }
    }

    /// Creates an unspecified kernel `AF_NETLINK` address (`pid = 0, groups = 0`).
    #[inline]
    #[must_use]
    pub const fn unspec() -> Self {
        Self::new(0, 0)
    }

    /// Encodes this address into its 12-byte native-endian `sockaddr_nl` layout.
    #[inline]
    #[must_use]
    pub const fn to_bytes(self) -> [u8; NL_ADDR_LEN] {
        let fam = self.family.to_ne_bytes();
        let pad = self.pad.to_ne_bytes();
        let pid = self.pid.to_ne_bytes();
        let grp = self.groups.to_ne_bytes();
        [
            fam[0], fam[1], pad[0], pad[1], pid[0], pid[1], pid[2], pid[3], grp[0], grp[1], grp[2],
            grp[3],
        ]
    }

    /// Decodes a 12-byte native-endian `sockaddr_nl`, rejecting non-netlink families.
    #[inline]
    #[must_use]
    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < NL_ADDR_LEN {
            return None;
        }
        let family = u16::from_ne_bytes([raw[0], raw[1]]);
        if family != AF_NETLINK {
            return None;
        }
        let pad = u16::from_ne_bytes([raw[2], raw[3]]);
        let pid = u32::from_ne_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let groups = u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]);
        Some(Self {
            family,
            pad,
            pid,
            groups,
        })
    }
}

/// Abstract netlink error categories mapped to negative `NLMSG_ERROR` errnos.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetlinkErrKind {
    /// Invalid argument or malformed message (`-EINVAL`).
    InvalidValue,
    /// Caller lacks required privilege (`-EPERM`).
    PermissionDenied,
    /// Capacity or quota exhausted (`-ENOSPC`).
    NoSpace,
    /// Referenced interface or object not found (`-ENOENT`).
    NotFound,
    /// Object already exists (`-EEXIST`).
    AlreadyExists,
    /// Resource currently busy (`-EBUSY`).
    Busy,
    /// Operation not supported (`-EOPNOTSUPP`).
    NotSupported,
    /// Fallback generic I/O error (`-EIO`).
    Io,
}

/// Maps a [`NetlinkErrKind`] to its negative Linux `NLMSG_ERROR` errno value.
#[inline]
#[must_use]
pub const fn netlink_errno(kind: NetlinkErrKind) -> i32 {
    match kind {
        NetlinkErrKind::InvalidValue => NL_EINVAL,
        NetlinkErrKind::PermissionDenied => NL_EPERM,
        NetlinkErrKind::NoSpace => NL_ENOSPC,
        NetlinkErrKind::NotFound => NL_ENOENT,
        NetlinkErrKind::AlreadyExists => NL_EEXIST,
        NetlinkErrKind::Busy => NL_EBUSY,
        NetlinkErrKind::NotSupported => NL_EOPNOTSUPP,
        NetlinkErrKind::Io => NL_EIO,
    }
}

/// Error returned when enqueueing into a bounded [`NetlinkRxQueue`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetlinkQueueError {
    /// Queue already holds `cap` unread messages.
    Full,
}

/// Returns `true` when pushing one item into a queue of length `cur_len` stays within `cap`.
#[inline]
#[must_use]
pub const fn can_enqueue(cur_len: usize, cap: usize) -> bool {
    cur_len < cap
}

/// Computes the byte count returned from a datagram/netlink `recv` call.
///
/// With `MSG_TRUNC`, Linux returns the full queued message length even when it
/// exceeds `buf_len`; otherwise it returns `msg_len.min(buf_len)`.
#[inline]
#[must_use]
pub const fn recv_result_len(msg_len: usize, buf_len: usize, trunc: bool) -> usize {
    if trunc || msg_len < buf_len {
        msg_len
    } else {
        buf_len
    }
}

type RxQueueState = (VecDeque<Vec<u8>>, WakerSet);

/// Shared bounded netlink reply queue with `WakerSet` poll-readiness notification.
///
/// Waiters are always drained under the spinlock and woken after releasing it
/// to avoid lock-order inversions. On waker-set overflow the polling task is
/// immediately re-woken so no readiness edge is ever lost.
pub struct NetlinkRxQueue<C: CpuOps> {
    inner: Arc<SpinLockIrq<RxQueueState, C>>,
}

impl<C: CpuOps> Clone for NetlinkRxQueue<C> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C: CpuOps> Default for NetlinkRxQueue<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: CpuOps> NetlinkRxQueue<C> {
    /// Creates an empty wakeable netlink RX queue.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(SpinLockIrq::new((VecDeque::new(), WakerSet::new()))),
        }
    }

    /// Enqueues `msg` if `len() < cap`, then wakes any waiting readers outside the lock.
    pub fn try_push(&self, msg: Vec<u8>, cap: usize) -> Result<(), NetlinkQueueError> {
        let waiters = {
            let mut g = self.inner.lock_save_irq();
            if !can_enqueue(g.0.len(), cap) {
                return Err(NetlinkQueueError::Full);
            }
            g.0.push_back(msg);
            g.1.take_all()
        };
        for (_, (w, _)) in waiters {
            w.wake();
        }
        Ok(())
    }

    /// Pops the oldest unread message in FIFO order, if any.
    pub fn pop(&self) -> Option<Vec<u8>> {
        self.inner.lock_save_irq().0.pop_front()
    }

    /// Clones the oldest unread message without removing it from the queue (`MSG_PEEK`).
    pub fn peek(&self) -> Option<Vec<u8>> {
        self.inner.lock_save_irq().0.front().cloned()
    }

    /// Returns the front message for `recv`: peeks when `peek` is `true`, otherwise pops.
    pub fn take_for_recv(&self, peek: bool) -> Option<Vec<u8>> {
        if peek { self.peek() } else { self.pop() }
    }

    /// Prepares the front message for `recv`, returning `(msg, copy_len, ret_len)`.
    pub fn recv_front(
        &self,
        buf_len: usize,
        peek: bool,
        trunc: bool,
    ) -> Option<(Vec<u8>, usize, usize)> {
        let msg = self.take_for_recv(peek)?;
        let copy_len = msg.len().min(buf_len);
        let ret_len = recv_result_len(msg.len(), buf_len, trunc);
        Some((msg, copy_len, ret_len))
    }

    /// Returns the number of unread messages currently queued.
    pub fn len(&self) -> usize {
        self.inner.lock_save_irq().0.len()
    }

    /// Returns `true` when no unread messages are queued.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the number of currently registered read-readiness waiters.
    pub fn waiter_count(&self) -> usize {
        self.inner.lock_save_irq().1.len()
    }

    /// Returns a `'static + Send` future resolving once at least one message is queued.
    ///
    /// Dropping the future removes its registered token from the [`WakerSet`]
    /// so timed `poll` / canceled `epoll` calls never leak waiter entries.
    pub fn poll_read_ready<E: Send + 'static>(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<(), E>> + 'static + Send>> {
        Box::pin(PollReadReady {
            inner: Arc::clone(&self.inner),
            token: OVERFLOW_TOKEN,
            _err: core::marker::PhantomData,
        })
    }

    /// Returns a `'static + Send` future that resolves immediately (writes are non-blocking).
    pub fn poll_write_ready<E: Send + 'static>(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<(), E>> + 'static + Send>> {
        Box::pin(async { Ok(()) })
    }
}

struct PollReadReady<C: CpuOps, E> {
    inner: Arc<SpinLockIrq<RxQueueState, C>>,
    token: u64,
    _err: core::marker::PhantomData<fn() -> E>,
}

impl<C: CpuOps, E> Future for PollReadReady<C, E> {
    type Output = Result<(), E>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut g = self.inner.lock_save_irq();
        if !g.0.is_empty() {
            g.1.remove(self.token);
            drop(g);
            self.token = OVERFLOW_TOKEN;
            return Poll::Ready(Ok(()));
        }
        match g.1.refresh_or_register(self.token, cx.waker()) {
            Some(t) => {
                drop(g);
                self.token = t;
                Poll::Pending
            }
            None => {
                drop(g);
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
}

impl<C: CpuOps, E> Drop for PollReadReady<C, E> {
    fn drop(&mut self) {
        if self.token != OVERFLOW_TOKEN {
            self.inner.lock_save_irq().1.remove(self.token);
            self.token = OVERFLOW_TOKEN;
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use alloc::vec;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use core::task::{Context, Waker};
    use elysia_core::test::MockCpuOps;

    struct CountWaker(AtomicUsize);

    impl alloc::task::Wake for CountWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn make_counter_waker() -> (Arc<CountWaker>, Waker) {
        let state = Arc::new(CountWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&state));
        (state, waker)
    }

    #[test]
    fn nl_addr_and_errno_roundtrip() {
        let addr = NlAddr::new(1234, 0x55);
        assert_eq!(addr.family, AF_NETLINK);
        assert_eq!(addr.pad, 0);
        let bytes = addr.to_bytes();
        assert_eq!(NlAddr::from_bytes(&bytes), Some(addr));
        assert_eq!(NlAddr::from_bytes(&bytes[..4]), None);
        let mut wrong = bytes;
        wrong[0..2].copy_from_slice(&2u16.to_ne_bytes());
        assert_eq!(NlAddr::from_bytes(&wrong), None);

        assert_eq!(netlink_errno(NetlinkErrKind::PermissionDenied), NL_EPERM);
        assert_eq!(netlink_errno(NetlinkErrKind::NotFound), NL_ENOENT);
        assert_eq!(netlink_errno(NetlinkErrKind::Io), NL_EIO);
        assert_eq!(netlink_errno(NetlinkErrKind::Busy), NL_EBUSY);
        assert_eq!(netlink_errno(NetlinkErrKind::AlreadyExists), NL_EEXIST);
        assert_eq!(netlink_errno(NetlinkErrKind::InvalidValue), NL_EINVAL);
        assert_eq!(netlink_errno(NetlinkErrKind::NoSpace), NL_ENOSPC);
        assert_eq!(netlink_errno(NetlinkErrKind::NotSupported), NL_EOPNOTSUPP);
    }

    #[test]
    fn rx_queue_fifo_capacity_and_zero_cap() {
        let q: NetlinkRxQueue<MockCpuOps> = NetlinkRxQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.try_push(vec![1], 0), Err(NetlinkQueueError::Full));
        assert_eq!(q.try_push(vec![1, 2], 2), Ok(()));
        assert_eq!(q.try_push(vec![3, 4], 2), Ok(()));
        assert_eq!(q.len(), 2);
        assert_eq!(q.try_push(vec![5], 2), Err(NetlinkQueueError::Full));
        assert_eq!(q.pop(), Some(vec![1, 2]));
        assert_eq!(q.pop(), Some(vec![3, 4]));
        assert_eq!(q.pop(), None);
        assert!(q.is_empty());
    }

    #[test]
    fn rx_queue_poll_read_ready_parks_and_wakes_on_push() {
        let (wakes, waker) = make_counter_waker();
        let mut cx = Context::from_waker(&waker);

        let q: NetlinkRxQueue<MockCpuOps> = NetlinkRxQueue::new();
        let mut fut = q.poll_read_ready::<()>();
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);

        q.try_push(vec![42], DEFAULT_NL_RX_CAP).unwrap();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        assert_eq!(q.pop(), Some(vec![42]));

        let mut wfut = q.poll_write_ready::<()>();
        assert_eq!(wfut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
    }

    #[test]
    fn rx_queue_drop_removes_registered_waiter() {
        let (wakes, waker) = make_counter_waker();
        let mut cx = Context::from_waker(&waker);

        let q: NetlinkRxQueue<MockCpuOps> = NetlinkRxQueue::new();
        {
            let mut fut = q.poll_read_ready::<()>();
            assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
            assert_eq!(q.waiter_count(), 1);
        }
        assert_eq!(q.waiter_count(), 0);
        q.try_push(vec![9], DEFAULT_NL_RX_CAP).unwrap();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
    }
    #[test]
    fn rx_queue_peek_and_recv_result_len() {
        let q = NetlinkRxQueue::<MockCpuOps>::new();
        assert_eq!(q.peek(), None);
        assert_eq!(q.take_for_recv(true), None);
        q.try_push(vec![10, 20, 30, 40], 2).unwrap();
        assert_eq!(q.take_for_recv(true), Some(vec![10, 20, 30, 40]));
        assert_eq!(q.len(), 1);
        assert_eq!(recv_result_len(4, 0, true), 4);
        assert_eq!(recv_result_len(4, 2, true), 4);
        assert_eq!(recv_result_len(4, 2, false), 2);
        assert_eq!(recv_result_len(4, 8, false), 4);
        assert_eq!(recv_result_len(4, 8, true), 4);
        assert_eq!(q.take_for_recv(false), Some(vec![10, 20, 30, 40]));
        assert!(q.is_empty());
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use alloc::vec;
    use elysia_core::test::MockCpuOps;
    use loom::sync::Arc as LoomArc;
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::thread;

    #[test]
    fn loom_netlink_queue_push_pop_respects_cap() {
        loom::model(|| {
            let q = NetlinkRxQueue::<MockCpuOps>::new();
            let q1 = q.clone();
            let q2 = q.clone();
            let ok_count = LoomArc::new(AtomicUsize::new(0));
            let c1 = LoomArc::clone(&ok_count);
            let c2 = LoomArc::clone(&ok_count);

            let t1 = thread::spawn(move || {
                if q1.try_push(vec![1], 1).is_ok() {
                    c1.fetch_add(1, Ordering::Relaxed);
                }
            });
            let t2 = thread::spawn(move || {
                if q2.try_push(vec![2], 1).is_ok() {
                    c2.fetch_add(1, Ordering::Relaxed);
                }
            });
            t1.join().unwrap();
            t2.join().unwrap();

            assert_eq!(ok_count.load(Ordering::Relaxed), 1);
            assert_eq!(q.len(), 1);
            let val = q.pop().unwrap();
            assert!(val == vec![1] || val == vec![2]);
            assert!(q.is_empty());
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_nl_addr_roundtrip() {
        let pid: u32 = kani::any();
        let groups: u32 = kani::any();
        let addr = NlAddr::new(pid, groups);
        assert_eq!(addr.family, AF_NETLINK);
        assert_eq!(addr.pad, 0);
        let raw = addr.to_bytes();
        let decoded = NlAddr::from_bytes(&raw).unwrap();
        assert_eq!(decoded, addr);
    }

    #[kani::proof]
    fn kani_netlink_errno_strictly_negative() {
        let tag: u8 = kani::any();
        let kind = match tag % 8 {
            0 => NetlinkErrKind::InvalidValue,
            1 => NetlinkErrKind::PermissionDenied,
            2 => NetlinkErrKind::NoSpace,
            3 => NetlinkErrKind::NotFound,
            4 => NetlinkErrKind::AlreadyExists,
            5 => NetlinkErrKind::Busy,
            6 => NetlinkErrKind::NotSupported,
            _ => NetlinkErrKind::Io,
        };
        assert!(netlink_errno(kind) < 0);
    }

    #[kani::proof]
    fn kani_nl_queue_admit_bound() {
        let cur: usize = kani::any();
        let cap: usize = kani::any();
        assert_eq!(can_enqueue(cur, cap), cur < cap);
        if can_enqueue(cur, cap) {
            assert!(cur.checked_add(1).unwrap() <= cap);
        }
    }

    #[kani::proof]
    fn kani_recv_result_len_contract() {
        let msg_len: usize = kani::any();
        let buf_len: usize = kani::any();
        let trunc: bool = kani::any();
        let ret = recv_result_len(msg_len, buf_len, trunc);
        if trunc {
            assert_eq!(ret, msg_len);
        } else {
            assert_eq!(ret, msg_len.min(buf_len));
            assert!(ret <= buf_len);
            assert!(ret <= msg_len);
        }
    }
}
