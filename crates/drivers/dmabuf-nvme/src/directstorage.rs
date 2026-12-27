//! Clean-room DirectStorage NVMe-to-VRAM P2P read queue and ZFS
//! `casesensitivity=insensitive` mount hook policy (`DAB-1716`).

extern crate alloc;
use alloc::collections::VecDeque;

/// Maximum queued DirectStorage read requests.
pub const MAX_DIRECTSTORAGE_QUEUE_DEPTH: usize = 256;
/// Required sector/DMA alignment for NVMe-to-VRAM P2P reads.
pub const DIRECTSTORAGE_DMA_ALIGN: u64 = 4_096;

/// Backend selected for a DirectStorage read request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectStorageBackend {
    /// Zero-copy NVMe-to-VRAM `dma-buf` P2P submission.
    NvmeVramP2p,
    /// Automatic fallback through `io_uring` when P2P is unavailable.
    IoUringFallback,
}

/// ZFS dataset case-sensitivity mode for Windows/GDK prefix mounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZfsCaseSensitivity {
    /// POSIX case-sensitive.
    Sensitive,
    /// Windows/NTFS-compatible case-insensitive (`casesensitivity=insensitive`).
    Insensitive,
    /// Mixed lookup semantics.
    Mixed,
}

/// One validated DirectStorage read submission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectStorageReadReq {
    /// Request identifier.
    pub req_id: u64,
    /// File offset in bytes (4 KiB aligned for P2P).
    pub file_offset: u64,
    /// Transfer size in bytes (non-zero, 4 KiB aligned for P2P).
    pub len: u64,
    /// Selected execution backend.
    pub backend: DirectStorageBackend,
}

/// Errors returned by DirectStorage queue validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectStorageError {
    /// Zero-length transfer or arithmetic overflow.
    InvalidRange,
    /// Queue depth reached [`MAX_DIRECTSTORAGE_QUEUE_DEPTH`].
    QueueFull,
    /// Prefix mount does not use `casesensitivity=insensitive`.
    CaseSensitivePrefixRejected,
}

/// Validates a Windows/GDK game prefix mount hook requires `casesensitivity=insensitive`.
pub const fn validate_win_prefix_case_policy(
    mode: ZfsCaseSensitivity,
) -> Result<(), DirectStorageError> {
    if matches!(mode, ZfsCaseSensitivity::Insensitive) {
        Ok(())
    } else {
        Err(DirectStorageError::CaseSensitivePrefixRejected)
    }
}

/// Bounded DirectStorage read submission queue with automatic `io_uring` fallback.
#[derive(Clone, Debug, Default)]
pub struct DirectStorageQueue {
    pending: VecDeque<DirectStorageReadReq>,
}

impl DirectStorageQueue {
    /// Creates an empty DirectStorage queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a read request, selecting P2P when supported and aligned, else `io_uring`.
    pub fn enqueue(
        &mut self,
        req_id: u64,
        file_offset: u64,
        len: u64,
        p2p_capable: bool,
    ) -> Result<DirectStorageBackend, DirectStorageError> {
        if len == 0 || file_offset.checked_add(len).is_none() {
            return Err(DirectStorageError::InvalidRange);
        }
        if self.pending.len() >= MAX_DIRECTSTORAGE_QUEUE_DEPTH {
            return Err(DirectStorageError::QueueFull);
        }
        let aligned = (file_offset & (DIRECTSTORAGE_DMA_ALIGN - 1)) == 0
            && (len & (DIRECTSTORAGE_DMA_ALIGN - 1)) == 0;
        let backend = if p2p_capable && aligned {
            DirectStorageBackend::NvmeVramP2p
        } else {
            DirectStorageBackend::IoUringFallback
        };
        self.pending.push_back(DirectStorageReadReq {
            req_id,
            file_offset,
            len,
            backend,
        });
        Ok(backend)
    }

    /// Pops the next queued request in FIFO order.
    pub fn dequeue(&mut self) -> Option<DirectStorageReadReq> {
        self.pending.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directstorage_selects_p2p_or_fallback_and_enforces_case_insensitive() {
        assert!(validate_win_prefix_case_policy(ZfsCaseSensitivity::Insensitive).is_ok());
        assert_eq!(
            validate_win_prefix_case_policy(ZfsCaseSensitivity::Sensitive),
            Err(DirectStorageError::CaseSensitivePrefixRejected)
        );
        let mut q = DirectStorageQueue::new();
        assert_eq!(
            q.enqueue(1, 0x1000, 0x4000, true),
            Ok(DirectStorageBackend::NvmeVramP2p)
        );
        assert_eq!(
            q.enqueue(2, 0x1200, 0x4000, true),
            Ok(DirectStorageBackend::IoUringFallback)
        );
        assert_eq!(
            q.enqueue(3, u64::MAX, 16, true),
            Err(DirectStorageError::InvalidRange)
        );
        assert_eq!(q.dequeue().unwrap().req_id, 1);
    }
}
