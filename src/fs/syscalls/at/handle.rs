use elysia_lib::error::{KernelError, Result};

pub fn sys_name_to_handle_at() -> Result<usize> {
    Err(KernelError::OpNotSupported)
}
