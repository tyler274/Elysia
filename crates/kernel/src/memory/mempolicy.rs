#![forbid(unsafe_code)]

//! Thin kernel facade for Linux `get_mempolicy(2)`.

use elysia_lib::{
    error::KernelError,
    error::Result,
    memory::address::{TUA, UA, VA},
    memory::proc_vm::mempolicy::{encode_node0_mask, plan_get_mempolicy},
};

use crate::{
    memory::uaccess::{copy_to_user, copy_to_user_slice},
    sched::syscall_ctx::ProcessCtx,
};

#[cfg_attr(not(target_arch = "x86_64"), allow(dead_code))]
pub async fn sys_get_mempolicy(
    ctx: &ProcessCtx,
    mode: TUA<i32>,
    nodemask: UA,
    maxnode: usize,
    addr: UA,
    flags: u64,
) -> Result<usize> {
    let plan = plan_get_mempolicy(
        mode.is_null(),
        nodemask.is_null(),
        maxnode,
        addr.value(),
        flags,
    )?;

    if let Some(check_addr) = plan.check_addr {
        let mapped = ctx
            .shared()
            .vm
            .shared_vm()
            .lock_save_irq()
            .mm()
            .find_vma(VA::from_value(check_addr))
            .is_some();
        if !mapped {
            return Err(KernelError::Fault);
        }
    }

    if let Some(val) = plan.write_mode {
        copy_to_user(mode, val).await?;
    }
    if plan.nodemask_bytes > 0 {
        let mask = encode_node0_mask(plan.nodemask_bytes);
        copy_to_user_slice(&mask[..plan.nodemask_bytes], nodemask).await?;
    }

    Ok(0)
}
