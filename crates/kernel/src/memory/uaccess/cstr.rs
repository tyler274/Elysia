use core::ffi::{CStr, c_char};
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::TUA;

use crate::arch::{Arch, ArchImpl};

pub(crate) fn decode_user_cstr(buf: &[u8], len: usize) -> Result<&str> {
    if len >= buf.len() {
        return Err(KernelError::BufferFull);
    }
    let cstr = CStr::from_bytes_with_nul(&buf[..len + 1]).map_err(|_| KernelError::InvalidValue)?;
    cstr.to_str().map_err(|_| KernelError::InvalidValue)
}

pub struct UserCStr(TUA<c_char>);

impl UserCStr {
    pub fn from_ptr(ptr: TUA<c_char>) -> Self {
        Self(ptr)
    }

    pub async fn copy_from_user(self, buf: &mut [u8]) -> Result<&str> {
        let bytes = self.copy_bytes_from_user(buf).await?;
        decode_user_cstr(buf, bytes)
    }

    /// Copies the string without requiring UTF-8, returning its bytes
    /// excluding the terminating NUL.
    pub async fn copy_raw_from_user(self, buf: &mut [u8]) -> Result<&[u8]> {
        let len = self.copy_bytes_from_user(buf).await?;
        Ok(&buf[..len])
    }

    async fn copy_bytes_from_user(self, buf: &mut [u8]) -> Result<usize> {
        if buf.is_empty() {
            return Err(KernelError::BufferFull);
        }
        super::validate_user_buf(self.0.to_untyped(), 1)?;

        // Ensure null-filled buffer.
        buf.fill(0);

        let len = unsafe {
            ArchImpl::copy_strn_from_user(self.0.to_untyped(), buf.as_mut_ptr(), buf.len())
        }
        .await?;

        if len >= buf.len() {
            // We didn't find a NULL byte and filled up the buffer.
            return Err(KernelError::BufferFull);
        }

        Ok(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_os = "none", elysia_macros::ktest)]
    #[cfg_attr(not(target_os = "none"), test)]
    fn decode_user_cstr_fails_closed_without_panic() {
        assert_eq!(decode_user_cstr(b"ok\0xx", 2), Ok("ok"));
        assert_eq!(decode_user_cstr(b"abc", 3), Err(KernelError::BufferFull));
        assert_eq!(decode_user_cstr(b"abc", 4), Err(KernelError::BufferFull));
        assert_eq!(
            decode_user_cstr(b"a\0b\0", 3),
            Err(KernelError::InvalidValue)
        );
        assert_eq!(
            decode_user_cstr(&[0xFF, 0xFE, 0], 2),
            Err(KernelError::InvalidValue)
        );
    }
}
