//! A page-backed async-aware circular kernel buffer.

use alloc::sync::Arc;
use core::num::NonZeroUsize;
use core::{cmp::min, future, mem::MaybeUninit, task::Poll};
use elysia_core::CpuOps;
use ringbuf::{
    SharedRb,
    storage::Storage,
    traits::{Consumer, Observer, Producer, SplitRef},
};
use sync::{
    spinlock::SpinLockIrq,
    waker_set::{WakerSet, wait_until},
};

struct KBufInner<T, S: Storage<Item = T>> {
    buf: SharedRb<S>,
    read_waiters: WakerSet,
    write_waiters: WakerSet,
    read_edge_gen: u64,
    write_edge_gen: u64,
}

/// A page-backed, async-aware circular kernel buffer.
pub struct KBufCore<T, S: Storage<Item = T>, C: CpuOps> {
    inner: Arc<SpinLockIrq<KBufInner<T, S>, C>>,
}

impl<T, S: Storage<Item = T>, C: CpuOps> Clone for KBufCore<T, S, C> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<T, S: Storage<Item = T>, C: CpuOps> KBufCore<T, S, C> {
    /// Creates a new kernel buffer backed by the given storage.
    pub fn new(storage: S) -> Self {
        // SAFETY: Initial read and write indices are both `0`, representing an
        // empty ring buffer over `storage`.
        let rb = unsafe { SharedRb::from_raw_parts(storage, 0, 0) };

        Self {
            inner: Arc::new(SpinLockIrq::new(KBufInner {
                buf: rb,
                read_waiters: WakerSet::new(),
                write_waiters: WakerSet::new(),
                read_edge_gen: 0,
                write_edge_gen: 0,
            })),
        }
    }

    /// Returns a future that resolves when data is available for reading.
    pub fn read_ready(&self) -> impl Future<Output = ()> + use<T, S, C> {
        let lock = self.inner.clone();

        wait_until(
            lock,
            |inner| &mut inner.read_waiters,
            |inner| {
                if inner.buf.is_empty() { None } else { Some(()) }
            },
        )
    }

    /// Waits until at least one slot is available for writing.
    pub async fn write_ready(&self) {
        wait_until(
            self.inner.clone(),
            |inner| &mut inner.write_waiters,
            |inner| if inner.buf.is_full() { None } else { Some(()) },
        )
        .await;
    }

    /// Pushes a value of type `T` into the buffer. If the buffer is full, this
    /// function will wait for a slot.
    pub async fn push(&self, mut obj: T) {
        loop {
            self.write_ready().await;

            match self.try_push(obj) {
                Ok(()) => return,
                Err(o) => obj = o,
            }
        }
    }

    /// Returns `true` when the ring buffer currently holds zero items.
    pub fn is_empty(&self) -> bool {
        self.inner.lock_save_irq().buf.is_empty()
    }

    /// Returns `true` when the ring buffer currently has no vacant slots.
    pub fn is_full(&self) -> bool {
        self.inner.lock_save_irq().buf.is_full()
    }

    /// Returns the number of items currently buffered.
    pub fn occupied_len(&self) -> usize {
        self.inner.lock_save_irq().buf.occupied_len()
    }

    /// Returns the monotonic read-readiness edge counter (incremented on every push).
    pub fn read_edge_gen(&self) -> u64 {
        self.inner.lock_save_irq().read_edge_gen
    }

    /// Returns the monotonic write-readiness edge counter (incremented on every pop).
    pub fn write_edge_gen(&self) -> u64 {
        self.inner.lock_save_irq().write_edge_gen
    }

    /// Attempts to push `obj` into the buffer without waiting. Returns `Err(obj)` if full.
    pub fn try_push(&self, obj: T) -> core::result::Result<(), T> {
        let (res, wake_readers, wake_one) = {
            let mut inner = self.inner.lock_save_irq();
            let was_empty = inner.buf.is_empty();
            let res = inner.buf.try_push(obj);
            if res.is_ok() {
                inner.read_edge_gen = inner.read_edge_gen.wrapping_add(1);
                if was_empty {
                    (res, inner.read_waiters.take_all(), None)
                } else {
                    (res, Default::default(), inner.read_waiters.take_first())
                }
            } else {
                (res, Default::default(), None)
            }
        };
        for (_, (waker, ())) in wake_readers {
            waker.wake();
        }
        if let Some((waker, ())) = wake_one {
            waker.wake();
        }
        res
    }

    /// Pops a value from the buffer, waiting asynchronously if it is empty.
    pub async fn pop(&self) -> T {
        loop {
            self.read_ready().await;

            if let Some(obj) = self.try_pop() {
                return obj;
            }
        }
    }

    /// Attempts to pop a value without blocking, returning `None` if the buffer is empty.
    pub fn try_pop(&self) -> Option<T> {
        let (res, wake_writers, wake_one) = {
            let mut inner = self.inner.lock_save_irq();
            let was_full = inner.buf.is_full();
            let res = inner.buf.try_pop();
            if res.is_some() {
                inner.write_edge_gen = inner.write_edge_gen.wrapping_add(1);
                if was_full {
                    (res, inner.write_waiters.take_all(), None)
                } else {
                    (res, Default::default(), inner.write_waiters.take_first())
                }
            } else {
                (res, Default::default(), None)
            }
        };
        for (_, (waker, ())) in wake_writers {
            waker.wake();
        }
        if let Some((waker, ())) = wake_one {
            waker.wake();
        }
        res
    }

    /// Returns the capacity of the underlying ring buffer.
    pub fn capacity(&self) -> NonZeroUsize {
        self.inner.lock_save_irq().buf.capacity()
    }
}

impl<T: Copy, S: Storage<Item = T>, C: CpuOps> KBufCore<T, S, C> {
    async fn read_slice_mode(&self, buf: &mut [T], peek: bool) -> usize {
        struct ReadGuard<'a, T, S: Storage<Item = T>, C: CpuOps> {
            lock: &'a SpinLockIrq<KBufInner<T, S>, C>,
            token: Option<u64>,
        }
        impl<T, S: Storage<Item = T>, C: CpuOps> Drop for ReadGuard<'_, T, S, C> {
            fn drop(&mut self) {
                if let Some(id) = self.token.take() {
                    let removed = self.lock.lock_save_irq().read_waiters.take_token(id);
                    drop(removed);
                }
            }
        }
        let mut reg = ReadGuard {
            lock: &self.inner,
            token: None,
        };
        future::poll_fn(|cx| {
            let (res, old_waker, wake_writers, wake_writer) = {
                let mut inner = self.inner.lock_save_irq();
                let was_full = inner.buf.is_full();
                let size = if peek {
                    let (a, b) = inner.buf.as_slices();
                    let n1 = a.len().min(buf.len());
                    buf[..n1].copy_from_slice(&a[..n1]);
                    let n2 = b.len().min(buf.len() - n1);
                    buf[n1..n1 + n2].copy_from_slice(&b[..n2]);
                    n1 + n2
                } else {
                    inner.buf.pop_slice(buf)
                };

                if size != 0 {
                    if !peek {
                        inner.write_edge_gen = inner.write_edge_gen.wrapping_add(1);
                    }
                    let old = reg
                        .token
                        .take()
                        .and_then(|id| inner.read_waiters.take_token(id));
                    // Extract the waiting writer(s) while locked, then wake/drop
                    // strictly after releasing the `SpinLockIrqGuard`.
                    let (wake_writers, wake_writer) = if peek {
                        (Default::default(), None)
                    } else if was_full {
                        (inner.write_waiters.take_all(), None)
                    } else {
                        (Default::default(), inner.write_waiters.take_first())
                    };
                    (Poll::Ready(size), old, wake_writers, wake_writer)
                } else {
                    let old = reg.token.and_then(|id| inner.read_waiters.take_token(id));
                    reg.token = Some(inner.read_waiters.register(cx.waker()));
                    (Poll::Pending, old, Default::default(), None)
                }
            };
            drop(old_waker);
            for (_, (waker, ())) in wake_writers {
                waker.wake();
            }
            if let Some((waker, ())) = wake_writer {
                waker.wake();
            }
            res
        })
        .await
    }

    /// Asynchronously pops up to `buf.len()` items into `buf`, blocking until at least one is available.
    pub async fn pop_slice(&self, buf: &mut [T]) -> usize {
        self.read_slice_mode(buf, false).await
    }

    /// Asynchronously copies up to `buf.len()` items into `buf` without consuming them.
    pub async fn peek_slice(&self, buf: &mut [T]) -> usize {
        self.read_slice_mode(buf, true).await
    }

    /// Attempts to copy up to `buf.len()` items into `buf` without consuming them.
    pub fn try_peek_slice(&self, buf: &mut [T]) -> usize {
        let guard = self.inner.lock_save_irq();
        let (a, b) = guard.buf.as_slices();
        let n1 = a.len().min(buf.len());
        buf[..n1].copy_from_slice(&a[..n1]);
        let n2 = b.len().min(buf.len() - n1);
        buf[n1..n1 + n2].copy_from_slice(&b[..n2]);
        n1 + n2
    }

    /// Attempts to pop up to `buf.len()` items without blocking.
    pub fn try_pop_slice(&self, buf: &mut [T]) -> usize {
        let (size, wake_writers, wake_writer) = {
            let mut guard = self.inner.lock_save_irq();
            let was_full = guard.buf.is_full();
            let size = guard.buf.pop_slice(buf);
            if size > 0 {
                guard.write_edge_gen = guard.write_edge_gen.wrapping_add(1);
                if was_full {
                    (size, guard.write_waiters.take_all(), None)
                } else {
                    (size, Default::default(), guard.write_waiters.take_first())
                }
            } else {
                (size, Default::default(), None)
            }
        };
        for (_, (waker, ())) in wake_writers {
            waker.wake();
        }
        if let Some((waker, ())) = wake_writer {
            waker.wake();
        }
        size
    }

    /// Asynchronously pushes items from `buf`, blocking until space is available.
    pub async fn push_slice(&self, buf: &[T]) -> usize {
        struct WriteGuard<'a, T, S: Storage<Item = T>, C: CpuOps> {
            lock: &'a SpinLockIrq<KBufInner<T, S>, C>,
            token: Option<u64>,
        }
        impl<T, S: Storage<Item = T>, C: CpuOps> Drop for WriteGuard<'_, T, S, C> {
            fn drop(&mut self) {
                if let Some(id) = self.token.take() {
                    let removed = self.lock.lock_save_irq().write_waiters.take_token(id);
                    drop(removed);
                }
            }
        }
        let mut reg = WriteGuard {
            lock: &self.inner,
            token: None,
        };
        future::poll_fn(|cx| {
            let (res, old_waker, wake_writer, wake_readers, wake_reader) = {
                let mut inner = self.inner.lock_save_irq();
                let was_empty = inner.buf.is_empty();
                let bytes_written = inner.buf.push_slice(buf);

                // Extract waiters while locked, then wake/drop them strictly
                // after releasing the `SpinLockIrqGuard`.
                let wake_writer = if !inner.buf.is_full() {
                    inner.write_waiters.take_first()
                } else {
                    None
                };

                if bytes_written > 0 {
                    inner.read_edge_gen = inner.read_edge_gen.wrapping_add(1);
                    let old = reg
                        .token
                        .take()
                        .and_then(|id| inner.write_waiters.take_token(id));
                    let (wake_readers, wake_reader) = if was_empty {
                        (inner.read_waiters.take_all(), None)
                    } else {
                        (Default::default(), inner.read_waiters.take_first())
                    };
                    (
                        Poll::Ready(bytes_written),
                        old,
                        wake_writer,
                        wake_readers,
                        wake_reader,
                    )
                } else {
                    let old = reg.token.and_then(|id| inner.write_waiters.take_token(id));
                    reg.token = Some(inner.write_waiters.register(cx.waker()));
                    (Poll::Pending, old, wake_writer, Default::default(), None)
                }
            };
            drop(old_waker);
            if let Some((waker, ())) = wake_writer {
                waker.wake();
            }
            for (_, (waker, ())) in wake_readers {
                waker.wake();
            }
            if let Some((waker, ())) = wake_reader {
                waker.wake();
            }
            res
        })
        .await
    }

    /// Attempts to push items from `buf` without blocking.
    pub fn try_push_slice(&self, buf: &[T]) -> usize {
        let (size, wake_readers, wake_reader) = {
            let mut guard = self.inner.lock_save_irq();
            let was_empty = guard.buf.is_empty();
            let size = guard.buf.push_slice(buf);
            if size > 0 {
                guard.read_edge_gen = guard.read_edge_gen.wrapping_add(1);
                if was_empty {
                    (size, guard.read_waiters.take_all(), None)
                } else {
                    (size, Default::default(), guard.read_waiters.take_first())
                }
            } else {
                (size, Default::default(), None)
            }
        };
        for (_, (waker, ())) in wake_readers {
            waker.wake();
        }
        if let Some((waker, ())) = wake_reader {
            waker.wake();
        }
        size
    }

    /// Moves up to `count` objs from `source` KBuf into `self`.
    ///
    /// It performs a direct memory copy between the kernel buffers without an
    /// intermediate stack buffer. It also handles async waiting and deadlock
    /// avoidance.
    pub async fn splice_from(&self, source: &KBufCore<T, S, C>, count: usize) -> usize {
        if count == 0 {
            return 0;
        }

        // Splicing from a buffer to itself is a no-op that would instantly
        // deadlock.
        if Arc::ptr_eq(&self.inner, &source.inner) {
            return 0;
        }

        future::poll_fn(|cx| -> Poll<usize> {
            // Lock two KBufs with the lower memory address first to prevent
            // AB-BA deadlocks.
            let self_ptr = Arc::as_ptr(&self.inner);
            let source_ptr = Arc::as_ptr(&source.inner);

            let (mut self_guard, mut source_guard) = if self_ptr < source_ptr {
                (self.inner.lock_save_irq(), source.inner.lock_save_irq())
            } else {
                let source_g = source.inner.lock_save_irq();
                let self_g = self.inner.lock_save_irq();
                (self_g, source_g)
            };

            let (_, source_consumer) = source_guard.buf.split_ref();
            let (mut self_producer, _) = self_guard.buf.split_ref();

            // Determine the maximum number of bytes we can move in one go.
            let bytes_to_move = min(
                count,
                min(source_consumer.occupied_len(), self_producer.vacant_len()),
            );

            if bytes_to_move > 0 {
                // We can move data. Get the memory slices for direct copy.
                let (src_head, src_tail) = source_consumer.occupied_slices();
                let (dst_head, dst_tail) = self_producer.vacant_slices_mut();

                // Perform the copy, which may involve multiple steps if the
                // source or destination wraps around the end of the ring
                // buffer.
                let copied =
                    Self::copy_slices((src_head, src_tail), (dst_head, dst_tail), bytes_to_move);

                // SAFETY: `copied <= bytes_to_move`, which is bounded by both
                // `source_consumer`'s occupied length and `self_producer`'s
                // vacant capacity, and `copy_slices` initialized those `copied`
                // slots in `self_producer`.
                unsafe {
                    source_consumer.advance_read_index(copied);
                    self_producer.advance_write_index(copied);
                }

                drop(source_consumer);
                drop(self_producer);

                self_guard.read_edge_gen = self_guard.read_edge_gen.wrapping_add(1);
                source_guard.write_edge_gen = source_guard.write_edge_gen.wrapping_add(1);

                // Wake up anyone waiting for the opposite condition strictly after
                // dropping both ring spinlocks.
                let wake_readers = self_guard.read_waiters.take_all();
                let wake_writers = source_guard.write_waiters.take_all();
                drop(self_guard);
                drop(source_guard);
                for (_, (waker, ())) in wake_readers {
                    waker.wake();
                }
                for (_, (waker, ())) in wake_writers {
                    waker.wake();
                }

                Poll::Ready(copied)
            } else {
                // We can't move data. We need to wait. If source is empty, we
                // must wait for a writer on the source.
                if source_consumer.is_empty() {
                    drop(source_consumer);
                    source_guard.read_waiters.register(cx.waker());
                }

                // If destination is full, we must wait for a reader on the
                // destination.
                if self_producer.is_full() {
                    drop(self_producer);
                    self_guard.write_waiters.register(cx.waker());
                }

                Poll::Pending
            }
        })
        .await
    }

    /// Helper function to copy data between pairs of buffer slices.
    fn copy_slices(
        (src_head, src_tail): (&[MaybeUninit<T>], &[MaybeUninit<T>]),
        (dst_head, dst_tail): (&mut [MaybeUninit<T>], &mut [MaybeUninit<T>]),
        mut amount: usize,
    ) -> usize {
        let original_amount = amount;

        // Copy from src_head to dst_head
        let n1 = min(amount, min(src_head.len(), dst_head.len()));
        if n1 > 0 {
            dst_head[..n1].copy_from_slice(&src_head[..n1]);
            amount -= n1;
        }

        if amount == 0 {
            return original_amount;
        }

        // Copy from the remainder of src_head to dst_tail
        let src_after_head = &src_head[n1..];
        let n2 = min(amount, min(src_after_head.len(), dst_tail.len()));
        if n2 > 0 {
            dst_tail[..n2].copy_from_slice(&src_after_head[..n2]);
            amount -= n2;
        }

        if amount == 0 {
            return original_amount;
        }

        // Copy from src_tail to the remainder of dst_head
        let dst_after_head = &mut dst_head[n1..];
        let n3 = min(amount, min(src_tail.len(), dst_after_head.len()));
        if n3 > 0 {
            dst_after_head[..n3].copy_from_slice(&src_tail[..n3]);
            amount -= n3;
        }

        original_amount - amount
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PAGE_SIZE;
    use elysia_core::test::MockCpuOps;
    use ringbuf::storage::Heap;
    use tokio::time::{Duration, timeout};

    // Helper to create a KBufCore backed by a dynamically allocated buffer for testing.
    fn make_kbuf(size: usize) -> KBufCore<u8, Heap<u8>, MockCpuOps> {
        let storage = Heap::new(size);
        KBufCore::new(storage)
    }

    #[tokio::test]
    async fn simple_read_write() {
        let kbuf = make_kbuf(16);
        let in_buf = [1, 2, 3];
        let mut out_buf = [0; 3];

        let written = kbuf.push_slice(&in_buf).await;
        assert_eq!(written, 3);

        // read_ready should complete immediately since there's data.
        kbuf.read_ready().await;

        let read = kbuf.pop_slice(&mut out_buf).await;
        assert_eq!(read, 3);

        assert_eq!(in_buf, out_buf);
    }

    #[tokio::test]
    async fn read_blocks_when_empty() {
        let kbuf = make_kbuf(16);
        let mut out_buf = [0; 3];

        // We expect the read to time out because the buffer is empty and it should block.
        let result = timeout(Duration::from_millis(10), kbuf.pop_slice(&mut out_buf)).await;
        assert!(result.is_err(), "Read should have blocked and timed out");
    }

    #[tokio::test]
    async fn write_blocks_when_full() {
        let kbuf = make_kbuf(16);
        let big_buf = [0; 16];
        let small_buf = [1];

        // Fill the buffer completely.
        let written = kbuf.push_slice(&big_buf).await;
        assert_eq!(written, 16);
        assert!(kbuf.inner.lock_save_irq().buf.is_full());

        // The next write should block.
        let result = timeout(Duration::from_millis(10), kbuf.push_slice(&small_buf)).await;
        assert!(result.is_err(), "Write should have blocked and timed out");
    }

    #[tokio::test]
    async fn write_wakes_reader() {
        let kbuf = make_kbuf(16);
        let kbuf_clone = kbuf.clone();

        // Spawn a task that will block reading from the empty buffer.
        let reader_task = tokio::spawn(async move {
            assert_eq!(kbuf_clone.pop().await, 10);
            assert_eq!(kbuf_clone.pop().await, 20);
            assert_eq!(kbuf_clone.pop().await, 30);
            assert_eq!(kbuf_clone.pop().await, 40);
        });

        // Give the reader a moment to start and block.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Now, write to the buffer. This should wake up the reader.
        kbuf.push(10).await;

        // Give the reader a moment to block again.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Now, write to the buffer. This should wake up the reader.
        kbuf.push(20).await;

        assert!(kbuf.try_push(30).is_ok());
        assert!(kbuf.try_push(40).is_ok());

        reader_task.await.unwrap();
    }

    #[tokio::test]
    async fn write_slice_wakes_reader() {
        let kbuf = make_kbuf(16);
        let kbuf_clone = kbuf.clone();
        let in_buf = [10, 20, 30];
        let mut out_buf = [0; 3];

        // Spawn a task that will block reading from the empty buffer.
        let reader_task = tokio::spawn(async move {
            kbuf_clone.pop_slice(&mut out_buf).await;
            out_buf // Return the buffer to check the result
        });

        // Give the reader a moment to start and block.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Now, write to the buffer. This should wake up the reader.
        kbuf.push_slice(&in_buf).await;

        // The reader task should now complete.
        let result_buf = reader_task.await.unwrap();
        assert_eq!(result_buf, in_buf);
    }

    #[tokio::test]
    async fn read_wakes_writer() {
        let kbuf = make_kbuf(8);
        let kbuf_clone = kbuf.clone();
        let mut buf = [0; 8];

        // Fill the buffer.
        kbuf.push_slice(&[1; 8]).await;
        assert!(kbuf.inner.lock_save_irq().buf.is_full());

        // Spawn a task that will block reading from the empty buffer.
        let reader_task = tokio::spawn(async move {
            kbuf_clone.push(10).await;
            kbuf_clone.push(20).await;
            kbuf_clone.push(30).await;
            kbuf_clone.push(40).await;
        });

        // Give the writer a moment to start and block.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Now, read from the buffer. This should wake up the writer.
        assert_eq!(kbuf.pop().await, 1);

        // Give the writer a moment to block again.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Now, write to the buffer. This should wake up the reader.
        assert_eq!(kbuf.pop().await, 1);

        assert!(kbuf.try_pop().is_some());
        assert!(kbuf.try_pop().is_some());

        reader_task.await.unwrap();

        kbuf.pop_slice(&mut buf).await;
        assert_eq!(&buf, &[1, 1, 1, 1, 10, 20, 30, 40]);
    }

    #[tokio::test]
    async fn read_slice_wakes_writer() {
        let kbuf = make_kbuf(8);
        let kbuf_clone = kbuf.clone();
        let mut out_buf = [0; 4];

        // Fill the buffer.
        kbuf.push_slice(&[1; 8]).await;
        assert!(kbuf.inner.lock_save_irq().buf.is_full());

        // Spawn a task that will block trying to write to the full buffer.
        let writer_task = tokio::spawn(async move {
            let written = kbuf_clone.push_slice(&[2; 4]).await;
            assert_eq!(written, 4);
        });

        // Give the writer a moment to start and block.
        tokio::time::sleep(Duration::from_millis(5)).await;

        // Now, read from the buffer. This should make space and wake the writer.
        let read = kbuf.pop_slice(&mut out_buf).await;
        assert_eq!(read, 4);

        // The writer task should now complete.
        writer_task.await.unwrap();

        // The buffer should contain the remaining 4 ones and the 4 twos from the writer.
        kbuf.pop_slice(&mut out_buf).await;
        assert_eq!(out_buf, [1, 1, 1, 1]);
        kbuf.pop_slice(&mut out_buf).await;
        assert_eq!(out_buf, [2, 2, 2, 2]);
    }

    #[tokio::test]
    async fn concurrent_producer_consumer() {
        const ITERATIONS: usize = 5000;
        let kbuf = make_kbuf(PAGE_SIZE);
        let producer_kbuf = kbuf.clone();
        let consumer_kbuf = kbuf.clone();

        let producer = tokio::spawn(async move {
            for i in 0..ITERATIONS {
                let byte = (i % 256) as u8;
                producer_kbuf.push_slice(&[byte]).await;
            }
        });

        let consumer = tokio::spawn(async move {
            let mut received = 0;
            while received < ITERATIONS {
                let mut buf = [0; 1];
                let count = consumer_kbuf.pop_slice(&mut buf).await;
                if count > 0 {
                    let expected_byte = (received % 256) as u8;
                    assert_eq!(buf[0], expected_byte);
                    received += 1;
                }
            }
        });

        let (prod_res, cons_res) = tokio::join!(producer, consumer);
        prod_res.unwrap();
        cons_res.unwrap();
    }

    // --- Splice Tests ---

    #[tokio::test]
    async fn splice_simple_transfer() {
        let src = make_kbuf(PAGE_SIZE);
        let dest = make_kbuf(PAGE_SIZE);
        let data: Vec<u8> = (0..100).collect();
        let mut out_buf = vec![0; 100];

        src.push_slice(&data).await;
        assert_eq!(src.inner.lock_save_irq().buf.occupied_len(), 100);
        assert_eq!(dest.inner.lock_save_irq().buf.occupied_len(), 0);

        let spliced = dest.splice_from(&src, 100).await;
        assert_eq!(spliced, 100);

        assert_eq!(src.inner.lock_save_irq().buf.occupied_len(), 0);
        assert_eq!(dest.inner.lock_save_irq().buf.occupied_len(), 100);

        dest.pop_slice(&mut out_buf).await;
        assert_eq!(out_buf, data);
    }

    #[tokio::test]
    async fn splice_limited_by_count() {
        let src = make_kbuf(PAGE_SIZE);
        let dest = make_kbuf(PAGE_SIZE);
        let data: Vec<u8> = (0..100).collect();

        src.push_slice(&data).await;
        let spliced = dest.splice_from(&src, 50).await;
        assert_eq!(spliced, 50);

        assert_eq!(src.inner.lock_save_irq().buf.occupied_len(), 50);
        assert_eq!(dest.inner.lock_save_irq().buf.occupied_len(), 50);

        let mut out_buf = vec![0; 50];
        dest.pop_slice(&mut out_buf).await;
        assert_eq!(out_buf, &data[0..50]);
    }

    #[tokio::test]
    async fn splice_limited_by_dest_capacity() {
        let src = make_kbuf(200);
        let dest = make_kbuf(100); // Smaller destination
        let data: Vec<u8> = (0..200).collect();

        src.push_slice(&data).await;
        // Splice more than dest has capacity for.
        let spliced = dest.splice_from(&src, 200).await;
        assert_eq!(spliced, 100);

        assert_eq!(src.inner.lock_save_irq().buf.occupied_len(), 100);
        assert_eq!(dest.inner.lock_save_irq().buf.occupied_len(), 100);
        assert!(dest.inner.lock_save_irq().buf.is_full());
    }

    #[tokio::test]
    async fn splice_blocks_on_full_dest_and_wakes() {
        let src = make_kbuf(100);
        let dest = make_kbuf(50);
        let dest_clone = dest.clone();

        src.push_slice(&(0..100).collect::<Vec<u8>>()).await;
        dest.push_slice(&(0..50).collect::<Vec<u8>>()).await;
        assert!(dest.inner.lock_save_irq().buf.is_full());

        // This splice will block because dest is full.
        let splice_task = tokio::spawn(async move {
            // It will only be able to splice 0 bytes initially, then block,
            // then it will splice 25 bytes once space is made.
            let spliced_bytes = dest_clone.splice_from(&src, 100).await;
            assert_eq!(spliced_bytes, 25);
        });

        tokio::time::sleep(Duration::from_millis(5)).await;

        // Make space in the destination buffer.
        let mut read_buf = [0; 25];
        let read_bytes = dest.pop_slice(&mut read_buf).await;
        assert_eq!(read_bytes, 25);

        // The splice task should now unblock and complete.
        timeout(Duration::from_millis(50), splice_task)
            .await
            .expect("Splice task should have completed")
            .unwrap();
    }

    #[tokio::test]
    async fn splice_to_self_is_noop_and_doesnt_deadlock() {
        let kbuf = make_kbuf(100);
        let data = [1, 2, 3, 4, 5];
        kbuf.push_slice(&data).await;

        // This should return immediately with 0 and not deadlock.
        let spliced = kbuf.splice_from(&kbuf, 50).await;
        assert_eq!(spliced, 0);

        // Verify data is untouched.
        let mut out_buf = [0; 5];
        kbuf.pop_slice(&mut out_buf).await;
        assert_eq!(out_buf, data);
    }

    #[tokio::test]
    async fn splice_into_partially_full_buffer() {
        let src = make_kbuf(PAGE_SIZE);
        let dest = make_kbuf(PAGE_SIZE);

        // Setup: `dest` already has 20 bytes of data.
        let old_data = vec![255; 20];
        dest.push_slice(&old_data).await;

        // `src` has 50 bytes of new data to be spliced.
        let splice_data: Vec<u8> = (0..50).collect();
        src.push_slice(&splice_data).await;

        // Action: Splice the 50 bytes from `src` into `dest`.
        // There is enough room, so the full amount should be spliced.
        let spliced = dest.splice_from(&src, 50).await;

        // Assertions:
        assert_eq!(spliced, 50, "Should have spliced the requested 50 bytes");

        // `src` should now be empty.
        assert!(src.inner.lock_save_irq().buf.is_empty());

        // `dest` should contain the old data followed by the new data.
        assert_eq!(
            dest.inner.lock_save_irq().buf.occupied_len(),
            old_data.len() + splice_data.len()
        );

        let mut final_dest_data = vec![0; 70];
        dest.pop_slice(&mut final_dest_data).await;

        // Check that the original data is at the start.
        assert_eq!(&final_dest_data[0..20], &old_data[..]);
        // Check that the spliced data comes after it.
        assert_eq!(&final_dest_data[20..70], &splice_data[..]);
    }

    #[tokio::test]
    async fn splice_into_almost_full_buffer_is_limited() {
        let src = make_kbuf(PAGE_SIZE);
        // Use a smaller destination buffer to make capacity relevant.
        let dest = make_kbuf(100);

        // `dest` has 80 bytes, leaving only 20 bytes of free space.
        let old_data = vec![255; 80];
        dest.push_slice(&old_data).await;

        // `src` has 50 bytes, more than the available space in `dest`.
        let splice_data: Vec<u8> = (0..50).collect();
        src.push_slice(&splice_data).await;

        // Attempt to splice 50 bytes. This should be limited by `dest`'s
        // capacity.
        let spliced = dest.splice_from(&src, 50).await;

        assert_eq!(
            spliced, 20,
            "Splice should be limited to the 20 bytes of available space"
        );

        // `dest` should now be completely full.
        assert!(dest.inner.lock_save_irq().buf.is_full());

        // `src` should have the remaining 30 bytes that couldn't be spliced.
        assert_eq!(src.inner.lock_save_irq().buf.occupied_len(), 30);

        // Verify the contents of `dest`.
        let mut final_dest_data = vec![0; 100];
        dest.pop_slice(&mut final_dest_data).await;
        assert_eq!(&final_dest_data[0..80], &old_data[..]);
        assert_eq!(&final_dest_data[80..100], &splice_data[0..20]); // Only the first 20 bytes

        // Verify the remaining contents of `src`.
        let mut remaining_src_data = vec![0; 30];
        src.pop_slice(&mut remaining_src_data).await;
        assert_eq!(&remaining_src_data[..], &splice_data[20..50]); // The last 30 bytes
    }

    #[test]
    fn pop_and_push_slice_release_lock_before_waker_wake_and_drop() {
        use core::sync::atomic::{AtomicBool, Ordering};
        use core::task::{Context, RawWaker, RawWakerVTable, Waker};

        struct Probe {
            kbuf: KBufCore<u8, Heap<u8>, MockCpuOps>,
            woke_unlocked: AtomicBool,
            dropped_unlocked: AtomicBool,
        }

        unsafe fn clone_probe(data: *const ()) -> RawWaker {
            // SAFETY: `data` originated from `Arc::into_raw` in this test.
            let arc = unsafe { Arc::from_raw(data.cast::<Probe>()) };
            let cloned = Arc::clone(&arc);
            core::mem::forget(arc);
            RawWaker::new(Arc::into_raw(cloned).cast(), &VTABLE)
        }
        unsafe fn wake_probe(data: *const ()) {
            // SAFETY: `data` originated from `Arc::into_raw` in this test.
            let arc = unsafe { Arc::from_raw(data.cast::<Probe>()) };
            // Re-acquiring the spinlock inside `wake` would deadlock if the
            // caller still held `SpinLockIrqGuard`.
            let _g = arc.kbuf.inner.lock_save_irq();
            arc.woke_unlocked.store(true, Ordering::SeqCst);
        }
        unsafe fn wake_by_ref_probe(data: *const ()) {
            // SAFETY: `data` originated from a live `Arc<Probe>` in this test.
            let probe = unsafe { &*data.cast::<Probe>() };
            let _g = probe.kbuf.inner.lock_save_irq();
            probe.woke_unlocked.store(true, Ordering::SeqCst);
        }
        unsafe fn drop_probe(data: *const ()) {
            // SAFETY: `data` originated from `Arc::into_raw` in this test.
            let arc = unsafe { Arc::from_raw(data.cast::<Probe>()) };
            let _g = arc.kbuf.inner.lock_save_irq();
            arc.dropped_unlocked.store(true, Ordering::SeqCst);
        }
        static VTABLE: RawWakerVTable =
            RawWakerVTable::new(clone_probe, wake_probe, wake_by_ref_probe, drop_probe);

        let kbuf = make_kbuf(2);
        let probe = Arc::new(Probe {
            kbuf: kbuf.clone(),
            woke_unlocked: AtomicBool::new(false),
            dropped_unlocked: AtomicBool::new(false),
        });
        // SAFETY: `VTABLE` properly manages the `Arc<Probe>` refcount.
        let waker =
            unsafe { Waker::from_raw(RawWaker::new(Arc::into_raw(probe.clone()).cast(), &VTABLE)) };
        let mut cx = Context::from_waker(&waker);

        // Register a reader waiter on empty buffer, then wake it via `push_slice`.
        {
            let mut rbuf = [0u8; 2];
            let mut rf = core::pin::pin!(kbuf.pop_slice(&mut rbuf));
            assert!(matches!(rf.as_mut().poll(&mut cx), Poll::Pending));
            let mut wf = core::pin::pin!(kbuf.push_slice(&[7, 8]));
            assert!(matches!(wf.as_mut().poll(&mut cx), Poll::Ready(2)));
            assert!(probe.woke_unlocked.load(Ordering::SeqCst));
        }

        // Reset flag, register a writer waiter on full buffer, then wake it via `pop_slice`.
        probe.woke_unlocked.store(false, Ordering::SeqCst);
        let mut out = [0u8; 2];
        {
            let mut wf2 = core::pin::pin!(kbuf.push_slice(&[9]));
            assert!(matches!(wf2.as_mut().poll(&mut cx), Poll::Pending));
            let mut rf2 = core::pin::pin!(kbuf.pop_slice(&mut out));
            assert!(matches!(rf2.as_mut().poll(&mut cx), Poll::Ready(2)));
        }
        assert_eq!(out, [7, 8]);
        assert!(probe.woke_unlocked.load(Ordering::SeqCst));
        drop(waker);
        assert!(probe.dropped_unlocked.load(Ordering::SeqCst));
    }

    #[test]
    fn peek_and_wake_all_on_empty_to_nonempty() {
        use core::sync::atomic::{AtomicBool, Ordering};
        use core::task::{Context, RawWaker, RawWakerVTable, Waker};

        unsafe fn clone_w(p: *const ()) -> RawWaker {
            RawWaker::new(p, &VT)
        }
        unsafe fn wake_w(p: *const ()) {
            // SAFETY: pointer targets the stack `AtomicBool` alive for the test.
            unsafe { &*p.cast::<AtomicBool>() }.store(true, Ordering::SeqCst);
        }
        unsafe fn noop(_: *const ()) {}
        static VT: RawWakerVTable = RawWakerVTable::new(clone_w, wake_w, wake_w, noop);

        let kbuf = make_kbuf(2);
        assert!(kbuf.is_empty());
        assert!(!kbuf.is_full());
        assert_eq!(kbuf.try_push_slice(&[11, 22]), 2);
        assert!(!kbuf.is_empty());
        assert!(kbuf.is_full());
        let woke = AtomicBool::new(false);
        // SAFETY: `VT` does not own or drop `woke`.
        let waker = unsafe { Waker::from_raw(RawWaker::new((&raw const woke).cast(), &VT)) };
        let mut cx = Context::from_waker(&waker);

        let mut wf = core::pin::pin!(kbuf.push_slice(&[33]));
        assert!(matches!(wf.as_mut().poll(&mut cx), Poll::Pending));

        let mut peeked = [0u8; 2];
        assert_eq!(kbuf.try_peek_slice(&mut peeked), 2);
        assert_eq!(peeked, [11, 22]);
        assert!(!woke.load(Ordering::SeqCst));

        let mut peeked_async = [0u8; 2];
        {
            let mut pf = core::pin::pin!(kbuf.peek_slice(&mut peeked_async));
            assert!(matches!(pf.as_mut().poll(&mut cx), Poll::Ready(2)));
        }
        assert_eq!(peeked_async, [11, 22]);
        assert!(!woke.load(Ordering::SeqCst));

        let mut popped = [0u8; 2];
        assert_eq!(kbuf.try_pop_slice(&mut popped), 2);
        assert_eq!(popped, [11, 22]);
        assert!(woke.load(Ordering::SeqCst));

        // Verify empty -> non-empty wakes all waiting readers (not just one).
        let (w1, w2) = (AtomicBool::new(false), AtomicBool::new(false));
        let (wk1, wk2) = (
            // SAFETY: `VT` does not own or drop `w1`/`w2`.
            unsafe { Waker::from_raw(RawWaker::new((&raw const w1).cast(), &VT)) },
            // SAFETY: `VT` does not own or drop `w1`/`w2`.
            unsafe { Waker::from_raw(RawWaker::new((&raw const w2).cast(), &VT)) },
        );
        let (mut cx1, mut cx2) = (Context::from_waker(&wk1), Context::from_waker(&wk2));
        let mut rf1 = core::pin::pin!(kbuf.read_ready());
        let mut rf2 = core::pin::pin!(kbuf.read_ready());
        assert!(matches!(rf1.as_mut().poll(&mut cx1), Poll::Pending));
        assert!(matches!(rf2.as_mut().poll(&mut cx2), Poll::Pending));
        assert_eq!(kbuf.try_push_slice(&[7, 8]), 2);
        assert!(w1.load(Ordering::SeqCst));
        assert!(w2.load(Ordering::SeqCst));
    }
}
