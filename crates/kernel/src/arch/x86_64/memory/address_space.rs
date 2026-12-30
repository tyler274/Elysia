//! x86_64 per-process `UserAddressSpace` implementation backed by `elysia_lib`'s
//! 4-level `PML4Table` paging engine.

use alloc::vec::Vec;
use elysia_lib::{
    arch::x86_64::memory::{
        UPPER_HALF_MIN,
        pg_descriptors::{MemoryType, PTE},
        pg_tables::{MapAttributes, PML4Table, map_range},
        pg_tear_down::tear_down_address_space_with_swap,
        pg_walk::{
            clear_swap_pte_at, get_pte, get_raw_pte, install_swap_pte_at, restore_swap_pte_at,
            walk_and_modify_region, walk_and_modify_region_raw,
        },
    },
    error::{KernelError, MapError, Result},
    memory::{
        PAGE_SIZE,
        address::{TPA, VA},
        address_space::{PageInfo, UserAddressSpace},
        page::PageFrame,
        paging::{
            PaMapper, PageAllocator, PageTableEntry, PageTableMapper, PagingContext, PgTable,
            PgTableArray,
            permissions::PtePermissions,
            tear_down::{EntryKind, TeardownAction},
            walk::WalkContext,
        },
        region::{PhysMemoryRegion, VirtMemoryRegion},
    },
};
use log::warn;

use crate::memory::PAGE_ALLOC;

use super::{
    mmu::{KERN_ADDR_SPC, PageOffsetPgTableMapper, PageTableAllocator},
    tlb::{LocalTlbInvalidator, read_cr3, shootdown_address_space, switch_cr3},
};

pub struct X86_64ProcessAddressSpace {
    pml4_table: TPA<PgTableArray<PML4Table>>,
}

// SAFETY: Physical PML4 ownership is exclusive to this `X86_64ProcessAddressSpace`
// (upper-half kernel entries 256..512 are read-only copies of the kernel PML4).
unsafe impl Send for X86_64ProcessAddressSpace {}
unsafe impl Sync for X86_64ProcessAddressSpace {}

impl UserAddressSpace for X86_64ProcessAddressSpace {
    fn new() -> Result<Self>
    where
        Self: Sized,
    {
        let mut allocator = PageTableAllocator::new();
        let pml4_table = allocator.allocate_page_table::<PML4Table>()?;

        // Mirror the kernel's upper-half PML4 entries (256..512) so interrupts,
        // syscalls, and kernel mappings remain mapped when CR3 is loaded.
        if let Some(kern) = KERN_ADDR_SPC.get() {
            let kern_pml4 = kern.lock_save_irq().pml4_pa();
            let mut mapper = PageOffsetPgTableMapper;
            unsafe {
                mapper.with_page_table(kern_pml4, |src_va| {
                    let src = PML4Table::from_ptr(src_va).to_raw_ptr();
                    let mut dst_mapper = PageOffsetPgTableMapper;
                    dst_mapper.with_page_table(pml4_table, |dst_va| {
                        let dst = PML4Table::from_ptr(dst_va).to_raw_ptr();
                        core::ptr::copy_nonoverlapping(src.add(256), dst.add(256), 256);
                    })
                })??;
            }
        }

        let mut space = Self { pml4_table };

        // Map the shared read-execute `rt_sigreturn` trampoline page at `SIGTRAMP_VA`.
        if let Some(sigtramp) = crate::arch::x86_64::proc::clone_sigtramp_page() {
            space.map_page(
                sigtramp,
                crate::arch::x86_64::proc::SIGTRAMP_VA,
                PtePermissions::rx(true),
            )?;
        }

        Ok(space)
    }

    fn activate(&self) {
        // SAFETY: `self.pml4_table` is a valid, page-aligned PML4 containing the
        // mirrored higher-half kernel mappings.
        unsafe { switch_cr3(self.pml4_table.value(), true) };
    }

    fn deactivate(&self) {
        // Switch back to the kernel's own PML4 when no user process is active.
        if let Some(kern) = KERN_ADDR_SPC.get() {
            let kern_pa = kern.lock_save_irq().pml4_pa().value();
            unsafe { switch_cr3(kern_pa, false) };
        }
    }

    fn map_page(&mut self, page: PageFrame, va: VA, perms: PtePermissions) -> Result<()> {
        let mut allocator = PageTableAllocator::new();
        let mut mapper = PageOffsetPgTableMapper;
        let invalidator = LocalTlbInvalidator::new();
        let mut ctx = PagingContext {
            allocator: &mut allocator,
            mapper: &mut mapper,
            invalidator: &invalidator,
        };

        map_range(
            self.pml4_table,
            MapAttributes {
                phys: page.as_phys_range(),
                virt: VirtMemoryRegion::new(va, PAGE_SIZE),
                mem_type: MemoryType::WB,
                perms,
            },
            &mut ctx,
        )
    }

    fn unmap(&mut self, va: VA) -> Result<PageFrame> {
        let mut unmapped = self.unmap_range(va.page_region())?;
        unmapped
            .pop()
            .ok_or(KernelError::MappingError(MapError::NotL3Mapped))
    }

    fn protect_range(&mut self, va_range: VirtMemoryRegion, perms: PtePermissions) -> Result<()> {
        let mut mapper = PageOffsetPgTableMapper;
        let invalidator = LocalTlbInvalidator::new();
        let mut walk_ctx = WalkContext {
            mapper: &mut mapper,
            invalidator: &invalidator,
        };

        walk_and_modify_region(self.pml4_table, va_range, &mut walk_ctx, |_, desc| {
            desc.set_permissions(perms)
        })?;

        shootdown_address_space(self.pml4_table.value());
        Ok(())
    }

    fn unmap_range(&mut self, va_range: VirtMemoryRegion) -> Result<Vec<PageFrame>> {
        let mut mapper = PageOffsetPgTableMapper;
        let invalidator = LocalTlbInvalidator::new();
        let mut walk_ctx = WalkContext {
            mapper: &mut mapper,
            invalidator: &invalidator,
        };
        let mut claimed_pages = Vec::new();

        walk_and_modify_region_raw(self.pml4_table, va_range, &mut walk_ctx, |_, desc| {
            if let Some(addr) = desc.mapped_address() {
                claimed_pages.push(addr.to_pfn());
            } else {
                crate::memory::swap::release_swap_pte(desc.as_raw());
            }
            PTE::invalid()
        })?;

        shootdown_address_space(self.pml4_table.value());
        Ok(claimed_pages)
    }

    fn remap(&mut self, va: VA, new_page: PageFrame, perms: PtePermissions) -> Result<PageFrame> {
        let mut mapper = PageOffsetPgTableMapper;
        let invalidator = LocalTlbInvalidator::new();
        let mut walk_ctx = WalkContext {
            mapper: &mut mapper,
            invalidator: &invalidator,
        };

        let mut old_pte = None;

        walk_and_modify_region(
            self.pml4_table,
            va.page_region(),
            &mut walk_ctx,
            |_, pte| {
                old_pte = Some(pte);
                PTE::new_map_pa(new_page.pa(), MemoryType::WB, perms)
            },
        )?;

        shootdown_address_space(self.pml4_table.value());

        old_pte
            .and_then(|pte| pte.mapped_address())
            .map(|a| a.to_pfn())
            .ok_or(KernelError::MappingError(MapError::NotL3Mapped))
    }

    fn translate(&self, va: VA) -> Option<PageInfo> {
        let mut mapper = PageOffsetPgTableMapper;
        let pte = get_pte(self.pml4_table, va.page_aligned(), &mut mapper).ok()??;

        Some(PageInfo {
            pfn: pte.mapped_address()?.to_pfn(),
            perms: PaMapper::permissions(pte)?,
        })
    }

    fn protect_and_clone_region(
        &mut self,
        region: VirtMemoryRegion,
        other: &mut Self,
        new_perms: PtePermissions,
    ) -> Result<()>
    where
        Self: Sized,
    {
        let invalidator = LocalTlbInvalidator::new();
        let mut mapper = PageOffsetPgTableMapper;
        let mut walk_ctx = WalkContext {
            mapper: &mut mapper,
            invalidator: &invalidator,
        };

        walk_and_modify_region(self.pml4_table, region, &mut walk_ctx, |va, pte| {
            if let Some(addr) = pte.mapped_address() {
                let page_region = PhysMemoryRegion::new(addr, PAGE_SIZE);

                // SAFETY: The page was allocated from `PAGE_ALLOC` on fault.
                let alloc1 = unsafe { PAGE_ALLOC.get().unwrap().alloc_from_region(page_region) };
                alloc1.clone().leak();
                alloc1.leak();

                let mut allocator = PageTableAllocator::new();
                let mut child_mapper = PageOffsetPgTableMapper;
                let mut ctx = PagingContext {
                    allocator: &mut allocator,
                    mapper: &mut child_mapper,
                    invalidator: &invalidator,
                };

                map_range(
                    other.pml4_table,
                    MapAttributes {
                        phys: PhysMemoryRegion::new(addr, PAGE_SIZE),
                        virt: VirtMemoryRegion::new(va, PAGE_SIZE),
                        mem_type: MemoryType::WB,
                        perms: new_perms,
                    },
                    &mut ctx,
                )
                .unwrap();

                pte.set_permissions(new_perms)
            } else {
                pte
            }
        })?;

        shootdown_address_space(self.pml4_table.value());
        Ok(())
    }

    fn read_pte_raw(&self, va: VA) -> Option<u64> {
        let mut m = PageOffsetPgTableMapper;
        get_raw_pte(self.pml4_table, va.page_aligned(), &mut m)
            .ok()?
            .map(PageTableEntry::as_raw)
    }
    fn install_swap_pte(&mut self, va: VA, raw_swap: u64) -> Result<PageFrame> {
        let (mut m, inv) = (PageOffsetPgTableMapper, LocalTlbInvalidator::new());
        let mut ctx = WalkContext {
            mapper: &mut m,
            invalidator: &inv,
        };
        let pa = install_swap_pte_at(self.pml4_table, va, raw_swap, &mut ctx)?;
        shootdown_address_space(self.pml4_table.value());
        pa.map(|p| p.to_pfn())
            .ok_or(KernelError::MappingError(MapError::NotL3Mapped))
    }
    fn clear_swap_pte(&mut self, va: VA) -> Result<Option<u64>> {
        let (mut m, inv) = (PageOffsetPgTableMapper, LocalTlbInvalidator::new());
        let mut ctx = WalkContext {
            mapper: &mut m,
            invalidator: &inv,
        };
        let cleared = clear_swap_pte_at(self.pml4_table, va, &mut ctx)?;
        if cleared.is_some() {
            shootdown_address_space(self.pml4_table.value());
        }
        Ok(cleared)
    }
    fn restore_swap_pte(&mut self, va: VA, raw_swap: u64) -> Result<bool> {
        let (mut m, inv) = (PageOffsetPgTableMapper, LocalTlbInvalidator::new());
        let mut ctx = WalkContext {
            mapper: &mut m,
            invalidator: &inv,
        };
        restore_swap_pte_at(self.pml4_table, va, raw_swap, &mut ctx)
    }
}

impl Drop for X86_64ProcessAddressSpace {
    fn drop(&mut self) {
        // Never tear down the PML4 that is currently loaded in `CR3` (e.g. when
        // `execve` replaces `current_task.vm` before activating the new address
        // space): clearing upper-half slots 256..512 in the active `CR3` would
        // unmap the kernel itself and trigger an immediate triple fault.
        if read_cr3() == self.pml4_table.value() {
            self.deactivate();
        }

        let mut mapper = PageOffsetPgTableMapper;
        let invalidator = LocalTlbInvalidator::new();

        // Clear shared upper-half kernel PML4 slots before tearing down so
        // `tear_down_address_space` never frees shared kernel page tables.
        let _ = unsafe {
            mapper.with_page_table(self.pml4_table, |pml4_va| {
                let raw = PML4Table::from_ptr(pml4_va).to_raw_ptr();
                core::ptr::write_bytes(raw.add(256), 0, 256);
            })
        };

        let mut walk_ctx = WalkContext {
            mapper: &mut mapper,
            invalidator: &invalidator,
        };

        if tear_down_address_space_with_swap(
            self.pml4_table,
            &mut walk_ctx,
            |entry| {
                if let EntryKind::Mapping(virt) = &entry.kind
                    && virt.start_address().value() >= UPPER_HALF_MIN
                {
                    return TeardownAction::Skip;
                }
                TeardownAction::Free
            },
            |region| unsafe {
                PAGE_ALLOC.get().unwrap().alloc_from_region(region);
            },
            &mut crate::memory::swap::release_swap_pte,
        )
        .is_err()
        {
            warn!("x86_64 address space tear down failed. Probable memory leakage!");
        }
    }
}
