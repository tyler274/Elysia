use crate::{memory::page::ClaimedPage, sched::syscall_ctx::ProcessCtx};
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::{TUA, VA};
use elysia_lib::memory::address_space::{AccessKind, UserAddressSpace};
use elysia_lib::memory::proc_vm::vmarea::VMAreaKind;

#[derive(PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy, Debug)]
pub enum FutexKey {
    Private { pid: u32, addr: usize },
    Shared { frame: usize, offset: usize },
}

impl FutexKey {
    pub fn new_private(ctx: &ProcessCtx, uaddr: TUA<u32>) -> Result<Self> {
        // Futex words must be 4-byte aligned, matching Linux `get_futex_key`.
        futex::check_key_alignment(uaddr.value()).map_err(|_| KernelError::InvalidValue)?;

        let pid = ctx.shared().process.tgid.value();

        Ok(Self::Private {
            pid,
            addr: uaddr.value(),
        })
    }

    pub fn new_shared(ctx: &ProcessCtx, uaddr: TUA<u32>) -> Result<Self> {
        futex::check_key_alignment(uaddr.value()).map_err(|_| KernelError::InvalidValue)?;
        let proc_vm = ctx.shared().vm.shared_vm();
        let mut vm = proc_vm.lock_save_irq();
        let va = VA::from_value(uaddr.value());

        // A different process may have faulted in this shared page while our
        // PTE is still absent. Resolve its canonical frame from the backing.
        // Private (`MAP_PRIVATE`) mappings are per-mm and may move to a new
        // physical frame on CoW after `fork()`, so key them as `Private`
        // (matching Linux `get_futex_key`).
        if let Some(vma) = vm.find_vma_for_fault(va, AccessKind::Read) {
            match vma.kind() {
                VMAreaKind::SharedAnon(mapping) => {
                    let offset = va.page_aligned().value() - vma.region.start_address().value();
                    let frame = mapping.claim_page(offset)?;
                    // SAFETY: claim_page transfers an owned reference, released on return.
                    let _page = unsafe { ClaimedPage::from_pfn(frame) };
                    return Ok(Self::Shared {
                        frame: frame.value(),
                        offset: uaddr.page_offset(),
                    });
                }
                VMAreaKind::Anon | VMAreaKind::File(_) => {
                    return Ok(Self::Private {
                        pid: ctx.shared().process.tgid.value(),
                        addr: uaddr.value(),
                    });
                }
            }
        }

        let pg_info = vm
            .mm_mut()
            .address_space_mut()
            .translate(va)
            .ok_or(KernelError::Fault)?;

        Ok(Self::Shared {
            frame: pg_info.pfn.value(),
            offset: uaddr.page_offset(),
        })
    }
}
