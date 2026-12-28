//! A page-backed async-aware circular kernel buffer.

use crate::{
    arch::ArchImpl,
    memory::{
        page::ClaimedPage,
        uaccess::{copy_from_user_slice, copy_to_user_slice},
    },
};
use core::num::NonZeroUsize;
use core::{cmp::min, marker::PhantomData, ops::Deref};
use elysia_lib::{
    error::Result,
    memory::{PAGE_SIZE, address::UA, kbuf::KBufCore},
};
use ringbuf::storage::Storage;

pub struct PageBackedStorage<T>(ClaimedPage, PhantomData<T>);

const USER_COPY_CHUNK_SIZE: usize = 0x100;

unsafe impl<T> Storage for PageBackedStorage<T> {
    type Item = T;

    fn len(&self) -> usize {
        PAGE_SIZE / core::mem::size_of::<T>()
    }

    fn as_mut_ptr(&self) -> *mut core::mem::MaybeUninit<Self::Item> {
        self.0.as_ptr_mut() as *mut _
    }
}

#[derive(Clone)]
pub struct KBuf<T> {
    inner: KBufCore<T, PageBackedStorage<T>, ArchImpl>,
}

impl<T> KBuf<T> {
    pub fn new() -> Result<Self> {
        let pg = ClaimedPage::alloc_zeroed()?;

        Ok(Self {
            inner: KBufCore::new(PageBackedStorage(pg, PhantomData)),
        })
    }
}

// Implement Deref to forward all &self methods automatically
impl<T> Deref for KBuf<T> {
    type Target = KBufCore<T, PageBackedStorage<T>, ArchImpl>;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

pub type KPipe = KBuf<u8>;

impl KPipe {
    async fn copy_from_user_mode(&self, src: UA, count: usize, nonblock: bool) -> Result<usize> {
        let mut temp_buf = [0u8; USER_COPY_CHUNK_SIZE];
        let mut total = 0usize;
        while total < count {
            let chunk_len = min(count - total, USER_COPY_CHUNK_SIZE);
            let chunk = &mut temp_buf[..chunk_len];
            copy_from_user_slice(src.add_bytes(total), chunk).await?;
            let n = if total == 0 && !nonblock {
                self.inner.push_slice(chunk).await
            } else {
                self.inner.try_push_slice(chunk)
            };
            total += n;
            if n < chunk_len {
                break;
            }
        }
        Ok(total)
    }

    /// Copies up to `count` bytes to the KPipe from a user-space buffer.
    ///
    /// Blocks for the first byte if full; drains remaining chunks non-blocking
    /// so stream callers never see a premature `256`-byte short write while
    /// ring-buffer space remains.
    pub async fn copy_from_user(&self, src: UA, count: usize) -> Result<usize> {
        self.copy_from_user_mode(src, count, false).await
    }

    /// Non-blocking variant of [`Self::copy_from_user`]; returns `Ok(0)` when
    /// the ring buffer is currently full.
    pub async fn try_copy_from_user(&self, src: UA, count: usize) -> Result<usize> {
        self.copy_from_user_mode(src, count, true).await
    }

    pub async fn copy_to_user_mode(
        &self,
        dst: UA,
        count: usize,
        nonblock: bool,
        peek: bool,
    ) -> Result<usize> {
        let mut temp_buf = [0u8; USER_COPY_CHUNK_SIZE];
        let mut total = 0usize;
        while total < count {
            let chunk_len = min(count - total, USER_COPY_CHUNK_SIZE);
            let chunk = &mut temp_buf[..chunk_len];
            let n = match (peek, total == 0 && !nonblock) {
                (true, true) => self.inner.peek_slice(chunk).await,
                (true, false) => self.inner.try_peek_slice(chunk),
                (false, true) => self.inner.pop_slice(chunk).await,
                (false, false) => self.inner.try_pop_slice(chunk),
            };
            if n > 0 {
                copy_to_user_slice(&chunk[..n], dst.add_bytes(total)).await?;
                total += n;
            }
            if peek || n < chunk_len {
                break;
            }
        }
        Ok(total)
    }

    /// Copies `count` bytes from the KPipe to a user-space buffer.
    pub async fn copy_to_user(&self, dst: UA, count: usize) -> Result<usize> {
        self.copy_to_user_mode(dst, count, false, false).await
    }

    /// Non-blocking variant of [`Self::copy_to_user`]; returns `Ok(0)` when empty.
    pub async fn try_copy_to_user(&self, dst: UA, count: usize) -> Result<usize> {
        self.copy_to_user_mode(dst, count, true, false).await
    }

    /// Moves up to `count` bytes from `source` KBuf into `self`.
    ///
    /// It performs a direct memory copy between the kernel buffers without an
    /// intermediate stack buffer. It also handles async waiting and deadlock
    /// avoidance.
    pub async fn splice_from(&self, source: &KPipe, count: usize) -> usize {
        self.inner.splice_from(&source.inner, count).await
    }

    pub fn capacity(&self) -> NonZeroUsize {
        self.inner.capacity()
    }
}

#[cfg(test)]
mod tests {
    use crate::kernel::kpipe::KPipe;
    use elysia_macros::ktest;

    #[ktest]
    async fn kpipe_basic() {
        let pipe = KPipe::new().unwrap();
        pipe.push(1).await;
        pipe.push(2).await;
        pipe.push(3).await;
        let val1 = pipe.pop().await;
        let val2 = pipe.pop().await;
        let val3 = pipe.pop().await;
        assert_eq!(val1, 1);
        assert_eq!(val2, 2);
        assert_eq!(val3, 3);
    }
}
