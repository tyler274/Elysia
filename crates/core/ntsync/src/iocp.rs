//! Clean-room IOCP / `XAsync` bounded completion port queue and
//! `WaitOnAddress` / `SRWLock` spin-backoff policy (`DAB-1716`).

use alloc::collections::VecDeque;

/// Maximum queued completion packets in one IOCP / `XAsync` port.
pub const MAX_IOCP_ENTRIES: usize = 1_024;
/// Maximum spin iterations before yielding on contended `WaitOnAddress`/`SRWLock`.
pub const MAX_SRWLOCK_SPIN_ITERS: u32 = 64;

/// Completion packet posted to an IOCP / `XAsync` port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IocpPacket {
    /// Caller-supplied completion key.
    pub key: u64,
    /// Number of bytes transferred.
    pub bytes_transferred: u32,
    /// NTSTATUS / HRESULT completion code (`0` = success).
    pub status: i32,
    /// Opaque overlapped / `XAsyncBlock` user token.
    pub overlapped_token: u64,
}

/// Errors returned by IOCP / `XAsync` operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IocpError {
    /// Completion ring is at [`MAX_IOCP_ENTRIES`].
    QueueFull,
    /// Invalid concurrency hint (`0` or oversized).
    InvalidConcurrency,
}

/// Bounded FIFO IOCP / `XAsync` completion port.
#[derive(Clone, Debug)]
pub struct IocpPort {
    max_concurrency: u32,
    queue: VecDeque<IocpPacket>,
}

impl IocpPort {
    /// Creates a new completion port with validated `max_concurrency` (`1..=256`).
    pub fn new(max_concurrency: u32) -> Result<Self, IocpError> {
        if max_concurrency == 0 || max_concurrency > 256 {
            return Err(IocpError::InvalidConcurrency);
        }
        Ok(Self {
            max_concurrency,
            queue: VecDeque::new(),
        })
    }

    /// Posts one completion packet, failing closed when full.
    pub fn post(&mut self, pkt: IocpPacket) -> Result<(), IocpError> {
        if self.queue.len() >= MAX_IOCP_ENTRIES {
            return Err(IocpError::QueueFull);
        }
        self.queue.push_back(pkt);
        Ok(())
    }

    /// Dequeues the oldest completion packet in strict FIFO order.
    pub fn dequeue(&mut self) -> Option<IocpPacket> {
        self.queue.pop_front()
    }

    /// Returns the configured max concurrency hint.
    #[must_use]
    pub const fn max_concurrency(&self) -> u32 {
        self.max_concurrency
    }

    /// Returns the number of queued packets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

/// Bounded backoff decision for contended `WaitOnAddress` / `SRWLock` loops.
#[must_use]
pub const fn srwlock_should_yield(spin_attempt: u32) -> bool {
    spin_attempt >= MAX_SRWLOCK_SPIN_ITERS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iocp_fifo_and_bounds_check() {
        assert_eq!(IocpPort::new(0).unwrap_err(), IocpError::InvalidConcurrency);
        let mut p = IocpPort::new(4).unwrap();
        let a = IocpPacket {
            key: 1,
            bytes_transferred: 64,
            status: 0,
            overlapped_token: 0xAA,
        };
        let b = IocpPacket {
            key: 2,
            bytes_transferred: 128,
            status: 0,
            overlapped_token: 0xBB,
        };
        p.post(a).unwrap();
        p.post(b).unwrap();
        assert_eq!(p.dequeue(), Some(a));
        assert_eq!(p.dequeue(), Some(b));
        assert_eq!(p.dequeue(), None);
        assert!(!srwlock_should_yield(0));
        assert!(srwlock_should_yield(MAX_SRWLOCK_SPIN_ITERS));
    }
}
