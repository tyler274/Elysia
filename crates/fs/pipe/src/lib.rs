//! Pure-safe POSIX pipe read, write, EOF, `EAGAIN`, and `SIGPIPE` / `EPIPE`
//! decision policy.
//!
//! Async ring-buffer waiting (`KPipe` / `CondVar`) stays in `src/fs/pipe.rs`.
//! This crate encodes the exact ordering rule that readers drain buffered data
//! before observing EOF, while writers check reader closure before enqueueing.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use core::future::{Future, poll_fn};
use core::pin::pin;
use core::task::Poll;

/// Default inode mode bits for anonymous POSIX pipes (`0o0600`).
pub const PIPE_INODE_MODE: u16 = 0o0600;

/// Outcome of a non-blocking pipe read attempt after checking the buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonblockReadDecision {
    /// Bytes were read from the ring buffer.
    Bytes(usize),
    /// Buffer is empty and writer end is closed (`EOF`).
    Eof,
    /// Buffer is empty and writer end is still open (`EAGAIN`).
    WouldBlock,
}

/// Outcome of polling a blocking pipe reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockingReadPoll {
    /// Ring buffer produced data (checked before `writer_gone`).
    DataReady,
    /// Ring buffer is empty and writer end is closed (`EOF`).
    Eof,
    /// Keep waiting.
    Pending,
}

/// Outcome of polling a pipe writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritePoll {
    /// Reader end is closed — raise `SIGPIPE` and return `EPIPE`.
    BrokenPipe,
    /// Ring buffer accepted or can accept data.
    DataReady,
    /// Keep waiting.
    Pending,
}

/// Hard cap on simultaneously tracked named FIFO channels (`CWE-400`).
pub const MAX_NAMED_FIFOS: usize = 256;

/// Reader/writer open-end reference counts for a shared pipe or named FIFO.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FifoCounts {
    /// Active read-capable descriptors.
    pub readers: usize,
    /// Active write-capable descriptors.
    pub writers: usize,
}

/// Outcome of deciding whether opening a named FIFO may proceed immediately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FifoOpenAction {
    /// Open completes immediately.
    Ready,
    /// Block waiting for a writer to open.
    WaitWriter,
    /// Block waiting for a reader to open.
    WaitReader,
    /// Reject with `ENXIO` (`O_WRONLY | O_NONBLOCK` with no reader).
    NoReaderEnxio,
}

/// Applies POSIX named FIFO `open(2)` rules to `counts`.
///
/// Updates `counts` in place when the open is accepted (even if it must wait
/// for a peer) and leaves `counts` unchanged when returning
/// [`FifoOpenAction::NoReaderEnxio`].
pub const fn try_open_fifo(
    counts: &mut FifoCounts,
    can_read: bool,
    can_write: bool,
    nonblock: bool,
) -> FifoOpenAction {
    if can_write && !can_read && nonblock && counts.readers == 0 {
        return FifoOpenAction::NoReaderEnxio;
    }
    if can_read {
        counts.readers = counts.readers.saturating_add(1);
    }
    if can_write {
        counts.writers = counts.writers.saturating_add(1);
    }
    if nonblock || can_read == can_write {
        FifoOpenAction::Ready
    } else if can_read {
        if counts.writers > 0 {
            FifoOpenAction::Ready
        } else {
            FifoOpenAction::WaitWriter
        }
    } else if counts.readers > 0 {
        FifoOpenAction::Ready
    } else {
        FifoOpenAction::WaitReader
    }
}

/// Decrements active reader/writer counts and returns `true` when both reach zero.
pub const fn close_fifo_end(counts: &mut FifoCounts, can_read: bool, can_write: bool) -> bool {
    if can_read {
        counts.readers = counts.readers.saturating_sub(1);
    }
    if can_write {
        counts.writers = counts.writers.saturating_sub(1);
    }
    counts.readers == 0 && counts.writers == 0
}

/// Kind of underlying open file description referenced by a `/proc/<pid>/fd/<n>` magic link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MagicLinkTarget {
    /// Anonymous pipe or named FIFO sharing an existing live channel.
    Pipe,
    /// Network or Unix socket.
    Socket,
    /// Inode-backed file, directory, char device, or memfd.
    Inode,
    /// Descriptor with no backing inode (e.g. eventfd, epoll, signalfd, timerfd).
    NoInode,
}

/// Action taken when opening a `/proc/<pid>/fd/<n>` magic link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MagicLinkOpenAction {
    /// Refuse to follow because `O_NOFOLLOW` was set without `O_PATH` (`ELOOP`).
    RefuseNoFollowEloop,
    /// Return an `O_PATH` descriptor without blocking or mutating target reference counts.
    PathOnly,
    /// Reject with `ENXIO` because the target is a socket or inode-less descriptor.
    RejectEnxio,
    /// Attach a new pipe/FIFO endpoint to the existing live channel.
    ReopenPipeChan,
    /// Re-open the underlying live inode or memfd with an independent file description.
    ReopenInode,
}

/// Decides how `open(2)` handles a `/proc/<pid>/fd/<n>` magic link.
///
/// Precedence:
/// 1. `O_PATH | O_NOFOLLOW` returns a path-only descriptor without following.
/// 2. `O_NOFOLLOW` without `O_PATH` fails with `ELOOP`.
/// 3. `O_PATH` returns a path-only descriptor without blocking or updating pipe counts.
/// 4. Sockets and inode-less descriptors fail with `ENXIO`.
/// 5. Pipes/FIFOs re-attach to the existing live channel.
/// 6. Inode-backed descriptors re-open the live inode with an independent offset and flags.
#[must_use]
pub const fn decide_magic_link_open(
    target: MagicLinkTarget,
    o_path: bool,
    o_nofollow: bool,
) -> MagicLinkOpenAction {
    if o_nofollow {
        return if o_path {
            MagicLinkOpenAction::PathOnly
        } else {
            MagicLinkOpenAction::RefuseNoFollowEloop
        };
    }
    if o_path {
        return MagicLinkOpenAction::PathOnly;
    }
    match target {
        MagicLinkTarget::Pipe => MagicLinkOpenAction::ReopenPipeChan,
        MagicLinkTarget::Socket | MagicLinkTarget::NoInode => MagicLinkOpenAction::RejectEnxio,
        MagicLinkTarget::Inode => MagicLinkOpenAction::ReopenInode,
    }
}

/// Decides the result of an `O_NONBLOCK` pipe read.
#[must_use]
pub const fn decide_nonblock_read(bytes_read: usize, writer_gone: bool) -> NonblockReadDecision {
    if bytes_read > 0 {
        NonblockReadDecision::Bytes(bytes_read)
    } else if writer_gone {
        NonblockReadDecision::Eof
    } else {
        NonblockReadDecision::WouldBlock
    }
}

/// Decides the poll order for a blocking pipe reader (drain before EOF).
#[must_use]
pub const fn decide_blocking_read(read_ready: bool, writer_gone: bool) -> BlockingReadPoll {
    if read_ready {
        BlockingReadPoll::DataReady
    } else if writer_gone {
        BlockingReadPoll::Eof
    } else {
        BlockingReadPoll::Pending
    }
}

/// Linux `POLLIN` event bit.
pub const POLLIN_BIT: i16 = 0x0001;
/// Linux `POLLOUT` event bit.
pub const POLLOUT_BIT: i16 = 0x0004;
/// Linux `POLLERR` event bit (always reported on write-end with no readers).
pub const POLLERR_BIT: i16 = 0x0008;
/// Linux `POLLHUP` event bit (always reported on read-end with no writers).
pub const POLLHUP_BIT: i16 = 0x0010;
/// Linux `POLLRDNORM` event bit.
pub const POLLRDNORM_BIT: i16 = 0x0040;
/// Linux `POLLWRNORM` event bit.
pub const POLLWRNORM_BIT: i16 = 0x0100;

/// Returns `true` when `requested` asks for read readiness (`POLLIN | POLLRDNORM`).
#[must_use]
pub const fn poll_wants_read(requested: i16) -> bool {
    (requested & (POLLIN_BIT | POLLRDNORM_BIT)) != 0
}

/// Returns `true` when `requested` asks for write readiness (`POLLOUT | POLLWRNORM`).
#[must_use]
pub const fn poll_wants_write(requested: i16) -> bool {
    (requested & (POLLOUT_BIT | POLLWRNORM_BIT)) != 0
}

/// Returns `true` when a `poll(2)` entry with negative `fd` must be ignored.
#[must_use]
pub const fn is_poll_fd_active(raw_fd: i32) -> bool {
    raw_fd >= 0
}

/// Returns `true` when a poll with no event futures must stay `Pending`
/// until timeout or signal instead of returning immediately with `revents = 0`.
#[must_use]
pub const fn empty_poll_wait_pending(has_hup_source: bool, requested_any: bool) -> bool {
    !has_hup_source && !requested_any
}

/// Computes exact Linux `pipe_poll()` `revents` bits for a pipe or stream unix channel.
///
/// Guarantees:
/// - Buffered data always raises requested `POLLIN | POLLRDNORM` even after writer close.
/// - Closed writer (`writer_gone`) always raises `POLLHUP` regardless of `requested`,
///   and does NOT synthesize spurious `POLLIN` when the buffer is empty.
/// - Closed reader (`reader_gone`) on a writable end always raises `POLLERR`.
#[must_use]
pub const fn pipe_poll_revents(
    can_read: bool,
    can_write: bool,
    has_data: bool,
    has_space: bool,
    writer_gone: bool,
    reader_gone: bool,
    requested: i16,
) -> i16 {
    let mut revents: i16 = 0;
    if can_read && has_data {
        revents |= requested & (POLLIN_BIT | POLLRDNORM_BIT);
    }
    if can_write && has_space {
        revents |= requested & (POLLOUT_BIT | POLLWRNORM_BIT);
    }
    if can_read && writer_gone {
        revents |= POLLHUP_BIT;
    }
    if can_write && reader_gone {
        revents |= POLLERR_BIT;
    }
    revents
}

/// Waits until `read_fut` (data available) or `eof_fut` (writer closed),
/// checking `read_fut` first so buffered data is observed before EOF.
/// Returns `false` when `read_fut` resolved and `true` when `eof_fut` resolved.
pub async fn wait_read_or_eof_with<R, G>(read_fut: R, eof_fut: G) -> bool
where
    R: Future<Output = ()>,
    G: Future<Output = ()>,
{
    let mut rf = pin!(read_fut);
    let mut gf = pin!(eof_fut);
    poll_fn(|cx| {
        if rf.as_mut().poll(cx).is_ready() {
            Poll::Ready(false)
        } else if gf.as_mut().poll(cx).is_ready() {
            Poll::Ready(true)
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Drains buffered bytes before waiting on `wait_eof`, re-attempting the
/// non-blocking copy after wakeup so a page fault during copy-to-user never
/// discards already-popped bytes on writer close.
pub async fn read_pipe_blocking<E, TryRead, TryFut, Wait, WaitFut>(
    mut try_read: TryRead,
    mut wait_eof: Wait,
) -> Result<usize, E>
where
    TryRead: FnMut() -> TryFut,
    TryFut: Future<Output = Result<usize, E>>,
    Wait: FnMut() -> WaitFut,
    WaitFut: Future<Output = Result<bool, E>>,
{
    loop {
        let n = try_read().await?;
        if n > 0 {
            return Ok(n);
        }
        let gone = wait_eof().await?;
        let n = try_read().await?;
        match decide_nonblock_read(n, gone) {
            NonblockReadDecision::Bytes(b) => return Ok(b),
            NonblockReadDecision::Eof => return Ok(0),
            NonblockReadDecision::WouldBlock => {}
        }
    }
}

/// Polls a pipe or stream socket channel until [`pipe_poll_revents`] yields
/// non-zero `revents`, ensuring `POLLHUP`/`POLLERR` are reported even when
/// `requested == 0` and buffered data is never masked by hangup.
///
/// Accepts future factories so each wake cycle constructs fresh stack-pinned
/// futures and never re-polls a completed single-shot `async fn` / `async {}`.
#[allow(clippy::too_many_arguments)]
pub async fn poll_pipe_channel<R, W, RC, WC, FR, FW, FRC, FWC, S>(
    mut mk_read: FR,
    mut mk_write: FW,
    mut mk_rc: FRC,
    mut mk_wc: FWC,
    mut snapshot: S,
    can_read: bool,
    can_write: bool,
    requested: i16,
) -> i16
where
    FR: FnMut() -> R,
    FW: FnMut() -> W,
    FRC: FnMut() -> RC,
    FWC: FnMut() -> WC,
    R: Future<Output = ()>,
    W: Future<Output = ()>,
    RC: Future<Output = ()>,
    WC: Future<Output = ()>,
    S: FnMut() -> (bool, bool, bool, bool),
{
    loop {
        let (has_data, has_space, writer_gone, reader_gone) = snapshot();
        let rev = pipe_poll_revents(
            can_read,
            can_write,
            has_data,
            has_space,
            writer_gone,
            reader_gone,
            requested,
        );
        if rev != 0 {
            return rev;
        }
        let (mut rf, mut wf, mut rcf, mut wcf) = (
            pin!(mk_read()),
            pin!(mk_write()),
            pin!(mk_rc()),
            pin!(mk_wc()),
        );
        let (mut rf_done, mut wf_done, mut rcf_done, mut wcf_done) = (false, false, false, false);
        poll_fn(|cx| {
            let (d, s, wg, rg) = snapshot();
            if pipe_poll_revents(can_read, can_write, d, s, wg, rg, requested) != 0 {
                return Poll::Ready(());
            }
            if can_read {
                if !rcf_done && rcf.as_mut().poll(cx).is_ready() {
                    rcf_done = true;
                }
                if poll_wants_read(requested) && !rf_done && rf.as_mut().poll(cx).is_ready() {
                    rf_done = true;
                }
            }
            if can_write {
                if !wcf_done && wcf.as_mut().poll(cx).is_ready() {
                    wcf_done = true;
                }
                if poll_wants_write(requested) && !wf_done && wf.as_mut().poll(cx).is_ready() {
                    wf_done = true;
                }
            }
            if rf_done || wf_done || rcf_done || wcf_done {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// Decides the poll order for a pipe writer (check closed reader before write).
#[must_use]
pub const fn decide_write(reader_gone: bool, write_ready: bool) -> WritePoll {
    if reader_gone {
        WritePoll::BrokenPipe
    } else if write_ready {
        WritePoll::DataReady
    } else {
        WritePoll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_drains_before_eof_and_writer_checks_closed_first() {
        assert_eq!(
            decide_nonblock_read(16, true),
            NonblockReadDecision::Bytes(16)
        );
        assert_eq!(decide_nonblock_read(0, true), NonblockReadDecision::Eof);
        assert_eq!(
            decide_nonblock_read(0, false),
            NonblockReadDecision::WouldBlock
        );

        assert_eq!(
            decide_blocking_read(true, true),
            BlockingReadPoll::DataReady
        );
        assert_eq!(decide_blocking_read(false, true), BlockingReadPoll::Eof);
        assert_eq!(
            decide_blocking_read(false, false),
            BlockingReadPoll::Pending
        );

        assert_eq!(decide_write(true, true), WritePoll::BrokenPipe);
        assert_eq!(decide_write(false, true), WritePoll::DataReady);
        assert_eq!(decide_write(false, false), WritePoll::Pending);
    }

    #[test]
    fn pipe_poll_reports_data_with_hup_and_no_spurious_pollin_when_empty() {
        let read_req = POLLIN_BIT | POLLRDNORM_BIT;
        assert_eq!(
            pipe_poll_revents(true, false, true, true, true, false, read_req),
            POLLIN_BIT | POLLRDNORM_BIT | POLLHUP_BIT
        );
        assert_eq!(
            pipe_poll_revents(true, false, false, true, true, false, read_req),
            POLLHUP_BIT
        );
        assert_eq!(
            pipe_poll_revents(true, false, false, true, true, false, 0),
            POLLHUP_BIT
        );
        assert_eq!(
            pipe_poll_revents(false, true, false, true, false, true, POLLOUT_BIT),
            POLLOUT_BIT | POLLERR_BIT
        );
        assert_eq!(
            pipe_poll_revents(false, true, false, false, false, true, 0),
            POLLERR_BIT
        );
        assert!(!is_poll_fd_active(-1));
        assert!(is_poll_fd_active(3));
        assert!(empty_poll_wait_pending(false, false));
        assert!(!empty_poll_wait_pending(false, true));
        assert!(poll_wants_read(POLLRDNORM_BIT));
        assert!(poll_wants_write(POLLWRNORM_BIT));
    }

    #[test]
    fn async_read_pipe_blocking_and_poll_pipe_channel_semantics() {
        use core::cell::Cell;
        use core::future::poll_fn;
        use core::pin::pin;
        use core::task::{Context, Poll, Waker};

        let w = Waker::noop().clone();
        let mut cx = Context::from_waker(&w);

        // `read_pipe_blocking` delivers popped bytes even when EOF is already ready.
        let calls = Cell::new(0u8);
        let mut rfut = pin!(read_pipe_blocking::<(), _, _, _, _>(
            || async {
                let n = calls.get();
                calls.set(n + 1);
                Ok(if n == 1 { 6 } else { 0 })
            },
            || async { Ok(true) },
        ));
        assert_eq!(rfut.as_mut().poll(&mut cx), Poll::Ready(Ok(6)));

        // `poll_pipe_channel` stays Pending when requested == 0 and no hangup occurred.
        let writer_gone = Cell::new(false);
        let has_data = Cell::new(false);
        let mut pfut = pin!(poll_pipe_channel(
            || {
                poll_fn(|_| {
                    if has_data.get() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
            },
            core::future::pending,
            || {
                poll_fn(|_| {
                    if writer_gone.get() {
                        Poll::Ready(())
                    } else {
                        Poll::Pending
                    }
                })
            },
            core::future::pending,
            || (has_data.get(), true, writer_gone.get(), false),
            true,
            false,
            0,
        ));
        assert_eq!(pfut.as_mut().poll(&mut cx), Poll::Pending);
        has_data.set(true);
        assert_eq!(pfut.as_mut().poll(&mut cx), Poll::Pending);
        writer_gone.set(true);
        assert_eq!(pfut.as_mut().poll(&mut cx), Poll::Ready(POLLHUP_BIT));

        // Data + closed writer reports POLLIN | POLLHUP.
        let mut pfut2 = pin!(poll_pipe_channel(
            || poll_fn(|_| Poll::Ready(())),
            core::future::pending,
            || poll_fn(|_| Poll::Ready(())),
            core::future::pending,
            || (true, true, true, false),
            true,
            false,
            POLLIN_BIT,
        ));
        assert_eq!(
            pfut2.as_mut().poll(&mut cx),
            Poll::Ready(POLLIN_BIT | POLLHUP_BIT)
        );

        // Regression (#6665): single-shot `async {}` future completes while snapshot()
        // transiently reports `has_data = false`; must recreate fresh future instead of
        // re-polling the completed future and panicking.
        let snap_calls = Cell::new(0u8);
        let mk_calls = Cell::new(0u8);
        let mut pfut3 = pin!(poll_pipe_channel(
            || {
                mk_calls.set(mk_calls.get() + 1);
                async {}
            },
            core::future::pending,
            core::future::pending,
            core::future::pending,
            || {
                let n = snap_calls.get();
                snap_calls.set(n + 1);
                (n >= 3, true, false, false)
            },
            true,
            false,
            POLLIN_BIT,
        ));
        assert_eq!(pfut3.as_mut().poll(&mut cx), Poll::Ready(POLLIN_BIT));
        assert_eq!(mk_calls.get(), 2);
    }

    #[test]
    fn fifo_open_close_posix_matrix() {
        let mut c = FifoCounts::default();
        assert_eq!(
            try_open_fifo(&mut c, false, true, true),
            FifoOpenAction::NoReaderEnxio
        );
        assert_eq!(c, FifoCounts::default());
        assert_eq!(
            try_open_fifo(&mut c, true, false, false),
            FifoOpenAction::WaitWriter
        );
        assert_eq!(
            c,
            FifoCounts {
                readers: 1,
                writers: 0
            }
        );
        assert_eq!(
            try_open_fifo(&mut c, false, true, true),
            FifoOpenAction::Ready
        );
        assert_eq!(
            c,
            FifoCounts {
                readers: 1,
                writers: 1
            }
        );
        assert!(!close_fifo_end(&mut c, true, false));
        assert!(close_fifo_end(&mut c, false, true));
        assert_eq!(
            try_open_fifo(&mut c, true, true, false),
            FifoOpenAction::Ready
        );
        assert!(close_fifo_end(&mut c, true, true));
    }
    #[test]
    fn magic_link_open_precedence_matrix() {
        let targets = [
            MagicLinkTarget::Pipe,
            MagicLinkTarget::Socket,
            MagicLinkTarget::Inode,
            MagicLinkTarget::NoInode,
        ];
        for t in targets {
            assert_eq!(
                decide_magic_link_open(t, true, true),
                MagicLinkOpenAction::PathOnly
            );
            assert_eq!(
                decide_magic_link_open(t, false, true),
                MagicLinkOpenAction::RefuseNoFollowEloop
            );
            assert_eq!(
                decide_magic_link_open(t, true, false),
                MagicLinkOpenAction::PathOnly
            );
        }
        assert_eq!(
            decide_magic_link_open(MagicLinkTarget::Pipe, false, false),
            MagicLinkOpenAction::ReopenPipeChan
        );
        assert_eq!(
            decide_magic_link_open(MagicLinkTarget::Socket, false, false),
            MagicLinkOpenAction::RejectEnxio
        );
        assert_eq!(
            decide_magic_link_open(MagicLinkTarget::NoInode, false, false),
            MagicLinkOpenAction::RejectEnxio
        );
        assert_eq!(
            decide_magic_link_open(MagicLinkTarget::Inode, false, false),
            MagicLinkOpenAction::ReopenInode
        );
    }

    #[test]
    fn anonymous_pipe_reopen_via_magic_link_keeps_peer_and_eof() {
        let mut c = FifoCounts {
            readers: 1,
            writers: 1,
        };
        assert_eq!(
            try_open_fifo(&mut c, false, true, false),
            FifoOpenAction::Ready
        );
        assert_eq!(
            c,
            FifoCounts {
                readers: 1,
                writers: 2
            }
        );
        assert!(!close_fifo_end(&mut c, false, true));
        assert_eq!(
            c,
            FifoCounts {
                readers: 1,
                writers: 1
            }
        );
        assert!(!close_fifo_end(&mut c, false, true));
        assert_eq!(
            c,
            FifoCounts {
                readers: 1,
                writers: 0
            }
        );
        let mut wr_only = FifoCounts {
            readers: 0,
            writers: 1,
        };
        assert_eq!(
            try_open_fifo(&mut wr_only, false, true, true),
            FifoOpenAction::NoReaderEnxio
        );
        assert_eq!(
            wr_only,
            FifoCounts {
                readers: 0,
                writers: 1
            }
        );
        assert!(close_fifo_end(&mut c, true, false));
    }

    #[test]
    fn proc_pipe_link_helpers() {
        assert!(!is_nonempty_proc_path(""));
        assert!(is_nonempty_proc_path("/tmp/foo"));
        let mut buf = [0u8; 32];
        assert_eq!(format_proc_pipe_link(0, &mut buf), Some(8));
        assert_eq!(&buf[..8], b"pipe:[0]");
        assert_eq!(format_proc_pipe_link(42, &mut buf), Some(9));
        assert_eq!(&buf[..9], b"pipe:[42]");
        assert_eq!(format_proc_pipe_link(42, &mut buf[..8]), None);
    }
}

/// Returns `true` when a stored `OpenFile` pathname is non-empty and safe to
/// expose verbatim from `/proc/<pid>/fd/<n>` `readlink`.
#[must_use]
pub const fn is_nonempty_proc_path(path: &str) -> bool {
    !path.is_empty()
}

/// Formats a Linux-style anonymous pipe magic-link target (`pipe:[<ino>]`).
/// Returns the byte length written into `out`, or `None` if `out` is too small.
#[must_use]
pub fn format_proc_pipe_link(inode_id: u64, out: &mut [u8]) -> Option<usize> {
    const PREFIX: &[u8] = b"pipe:[";
    let mut digits = [0u8; 20];
    let mut n = inode_id;
    let mut pos = digits.len();
    if n == 0 {
        pos -= 1;
        digits[pos] = b'0';
    } else {
        while n > 0 {
            pos -= 1;
            digits[pos] = b'0' + (n % 10) as u8;
            n /= 10;
        }
    }
    let dlen = digits.len() - pos;
    let total = PREFIX.len() + dlen + 1;
    if out.len() < total {
        return None;
    }
    out[..PREFIX.len()].copy_from_slice(PREFIX);
    out[PREFIX.len()..PREFIX.len() + dlen].copy_from_slice(&digits[pos..]);
    out[PREFIX.len() + dlen] = b']';
    Some(total)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_drain_before_eof_and_epipe_priority() {
        let n: usize = kani::any();
        let gone: bool = kani::any();
        if n > 0 {
            assert_eq!(
                decide_nonblock_read(n, gone),
                NonblockReadDecision::Bytes(n)
            );
        }
        let rw: bool = kani::any();
        if gone {
            assert_eq!(decide_write(true, rw), WritePoll::BrokenPipe);
        }
    }

    #[kani::proof]
    fn kani_fifo_enxio_preserves_counts() {
        let r: usize = kani::any();
        let w: usize = kani::any();
        let mut c = FifoCounts {
            readers: r,
            writers: w,
        };
        if r == 0 && w < usize::MAX {
            assert_eq!(
                try_open_fifo(&mut c, false, true, true),
                FifoOpenAction::NoReaderEnxio
            );
            assert_eq!(c.readers, 0);
            assert_eq!(c.writers, w);
        }
    }

    #[kani::proof]
    fn kani_magic_link_open_policy_exhaustive() {
        let tag: u8 = kani::any();
        let target = match tag & 3 {
            0 => MagicLinkTarget::Pipe,
            1 => MagicLinkTarget::Socket,
            2 => MagicLinkTarget::Inode,
            _ => MagicLinkTarget::NoInode,
        };
        let o_path: bool = kani::any();
        let o_nofollow: bool = kani::any();
        let act = decide_magic_link_open(target, o_path, o_nofollow);
        if o_path {
            assert_eq!(act, MagicLinkOpenAction::PathOnly);
        } else if o_nofollow {
            assert_eq!(act, MagicLinkOpenAction::RefuseNoFollowEloop);
        } else {
            match target {
                MagicLinkTarget::Pipe => assert_eq!(act, MagicLinkOpenAction::ReopenPipeChan),
                MagicLinkTarget::Socket | MagicLinkTarget::NoInode => {
                    assert_eq!(act, MagicLinkOpenAction::RejectEnxio)
                }
                MagicLinkTarget::Inode => assert_eq!(act, MagicLinkOpenAction::ReopenInode),
            }
        }
    }

    #[kani::proof]
    fn kani_pipe_reopen_with_live_peer_is_ready() {
        let r: usize = kani::any();
        let w: usize = kani::any();
        let can_read: bool = kani::any();
        let can_write: bool = kani::any();
        let nonblock: bool = kani::any();
        if r >= 1 && w >= 1 && r < usize::MAX && w < usize::MAX {
            let mut c = FifoCounts {
                readers: r,
                writers: w,
            };
            let act = try_open_fifo(&mut c, can_read, can_write, nonblock);
            assert_eq!(act, FifoOpenAction::Ready);
            assert_eq!(c.readers, r + usize::from(can_read));
            assert_eq!(c.writers, w + usize::from(can_write));
        }
    }

    #[kani::proof]
    fn kani_pipe_poll_revents_preserves_drain_and_hup() {
        let can_read: bool = kani::any();
        let can_write: bool = kani::any();
        let has_data: bool = kani::any();
        let has_space: bool = kani::any();
        let writer_gone: bool = kani::any();
        let reader_gone: bool = kani::any();
        let req: i16 = kani::any();
        let rev = pipe_poll_revents(
            can_read,
            can_write,
            has_data,
            has_space,
            writer_gone,
            reader_gone,
            req,
        );
        assert_eq!((rev & POLLHUP_BIT) != 0, can_read && writer_gone);
        assert_eq!((rev & POLLERR_BIT) != 0, can_write && reader_gone);
        if can_read && has_data && (req & POLLIN_BIT) != 0 {
            assert!((rev & POLLIN_BIT) != 0);
        }
        if can_read && !has_data {
            assert!((rev & (POLLIN_BIT | POLLRDNORM_BIT)) == 0);
        }
        assert_eq!(is_poll_fd_active(-1), false);
        assert!(is_poll_fd_active(0));
        assert!(empty_poll_wait_pending(false, false));
        assert!(!empty_poll_wait_pending(true, false));
    }
}
