//! Pure-safe POSIX pipe read, write, EOF, `EAGAIN`, and `SIGPIPE` / `EPIPE`
//! decision policy.
//!
//! Async ring-buffer waiting (`KPipe` / `CondVar`) stays in `src/fs/pipe.rs`.
//! This crate encodes the exact ordering rule that readers drain buffered data
//! before observing EOF, while writers check reader closure before enqueueing.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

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
}
