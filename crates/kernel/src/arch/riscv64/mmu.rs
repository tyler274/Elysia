//! Thin Sv39/Sv48/Sv57 MMU facade backed by pure-safe `riscv64::sv_mmu`.

use crate::sync::{OnceLock, SpinLock};
use alloc::vec::Vec;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::{
    address::{PA, VA},
    address_space::{KernAddressSpace, PageInfo, UserAddressSpace, VirtualMemory},
    page::PageFrame,
    paging::permissions::PtePermissions,
    region::{PhysMemoryRegion, VirtMemoryRegion},
};
use riscv64::sv_mmu::{
    PTE_A, PTE_D, PTE_R, PTE_U, PTE_V, PTE_W, PTE_X, PageLevel, Pte64, Satp, SatpMode,
    is_canonical_va, validate_canonical_va,
};

use super::Riscv64;

/// Linear direct-map offset used by the `riscv64` S-mode kernel facade.
pub const PAGE_OFFSET: usize = 0xFFFF_FFC0_0000_0000;

/// Active paging mode (`Sv39` default for QEMU `virt` bring-up).
pub const DEFAULT_SATP_MODE: SatpMode = SatpMode::Sv39;

/// Validates a leaf `Pte64` at `level` via `riscv64::sv_mmu` (`W^X`, reserved bits, alignment).
#[inline]
pub fn build_validated_leaf_pte(
    pa: PA,
    perms: PtePermissions,
    user: bool,
    level: PageLevel,
) -> Result<Pte64> {
    let mut bits = PTE_V | PTE_A | ((pa.value() as u64 >> 12) << 10);
    if perms.is_read() {
        bits |= PTE_R;
    }
    if perms.is_write() {
        bits |= PTE_W | PTE_D;
    }
    if perms.is_execute() {
        bits |= PTE_X;
    }
    if user {
        bits |= PTE_U;
    }
    let pte = Pte64::from_raw(bits);
    pte.validate(level).map_err(|_| KernelError::InvalidValue)?;
    Ok(pte)
}

/// Top-level `Sv39`/`Sv48`/`Sv57` page-table placeholder entry.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Riscv64RootEntry(pub u64);

/// Kernel address space facade for `riscv64`.
pub struct Riscv64KernelAddressSpace {
    satp: Satp,
}

impl Default for Riscv64KernelAddressSpace {
    fn default() -> Self {
        Self {
            satp: Satp::from_raw(0),
        }
    }
}

impl Riscv64KernelAddressSpace {
    /// Returns the installed root `Satp`.
    #[inline]
    pub const fn satp(&self) -> Satp {
        self.satp
    }
}

impl KernAddressSpace for Riscv64KernelAddressSpace {
    fn map_mmio(&mut self, region: PhysMemoryRegion) -> Result<VA> {
        let va_raw = region
            .start_address()
            .value()
            .checked_add(PAGE_OFFSET)
            .ok_or(KernelError::InvalidValue)?;
        validate_canonical_va(DEFAULT_SATP_MODE, va_raw as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        Ok(VA::from_value(va_raw))
    }

    fn map_normal(
        &mut self,
        phys_range: PhysMemoryRegion,
        virt_range: VirtMemoryRegion,
        perms: PtePermissions,
    ) -> Result<()> {
        validate_canonical_va(DEFAULT_SATP_MODE, virt_range.start_address().value() as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        let _ =
            build_validated_leaf_pte(phys_range.start_address(), perms, false, PageLevel::L0_4K)?;
        Ok(())
    }
}

/// Per-process `riscv64` user address space facade.
pub struct Riscv64ProcessAddressSpace {
    satp: Satp,
}

impl Riscv64ProcessAddressSpace {
    /// Returns the `satp` value associated with this process address space.
    #[inline]
    pub const fn satp(&self) -> Satp {
        self.satp
    }
}

#[inline]
fn write_satp_and_sfence(raw: u64) {
    // SAFETY: Caller supplies a validated root mode/ASID/PPN `satp` value (or `0` for bare mode)
    // and synchronizes TLB state immediately with `sfence.vma`.
    unsafe {
        core::arch::asm!(
            "csrw satp, {0}",
            "sfence.vma zero, zero",
            in(reg) raw,
            options(nostack),
        );
    }
}

impl UserAddressSpace for Riscv64ProcessAddressSpace {
    fn new() -> Result<Self> {
        let satp = Satp::new(DEFAULT_SATP_MODE, 0, 0).map_err(|_| KernelError::InvalidValue)?;
        Ok(Self { satp })
    }

    fn activate(&self) {
        write_satp_and_sfence(self.satp.raw());
    }

    fn deactivate(&self) {
        write_satp_and_sfence(0);
    }

    fn map_page(&mut self, page: PageFrame, va: VA, perms: PtePermissions) -> Result<()> {
        validate_canonical_va(DEFAULT_SATP_MODE, va.value() as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        let _ = build_validated_leaf_pte(page.pa(), perms, true, PageLevel::L0_4K)?;
        Err(KernelError::NotSupported)
    }

    fn unmap(&mut self, va: VA) -> Result<PageFrame> {
        validate_canonical_va(DEFAULT_SATP_MODE, va.value() as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        Err(KernelError::NotSupported)
    }

    fn remap(&mut self, va: VA, new_page: PageFrame, perms: PtePermissions) -> Result<PageFrame> {
        validate_canonical_va(DEFAULT_SATP_MODE, va.value() as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        let _ = build_validated_leaf_pte(new_page.pa(), perms, true, PageLevel::L0_4K)?;
        Err(KernelError::NotSupported)
    }

    fn protect_range(&mut self, va_range: VirtMemoryRegion, perms: PtePermissions) -> Result<()> {
        validate_canonical_va(DEFAULT_SATP_MODE, va_range.start_address().value() as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        let _ = build_validated_leaf_pte(PA::from_value(0), perms, true, PageLevel::L0_4K)?;
        Err(KernelError::NotSupported)
    }

    fn unmap_range(&mut self, va_range: VirtMemoryRegion) -> Result<Vec<PageFrame>> {
        validate_canonical_va(DEFAULT_SATP_MODE, va_range.start_address().value() as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        Err(KernelError::NotSupported)
    }

    fn translate(&self, va: VA) -> Option<PageInfo> {
        is_canonical_va(DEFAULT_SATP_MODE, va.value() as u64).then_some(())?;
        None
    }

    fn protect_and_clone_region(
        &mut self,
        region: VirtMemoryRegion,
        _other: &mut Self,
        perms: PtePermissions,
    ) -> Result<()> {
        validate_canonical_va(DEFAULT_SATP_MODE, region.start_address().value() as u64)
            .map_err(|_| KernelError::InvalidValue)?;
        let _ = build_validated_leaf_pte(PA::from_value(0), perms, true, PageLevel::L0_4K)?;
        Err(KernelError::NotSupported)
    }
}

pub(super) static KERN_ADDR_SPC: OnceLock<SpinLock<Riscv64KernelAddressSpace>> = OnceLock::new();

impl VirtualMemory for Riscv64 {
    type PageTableRoot = Riscv64RootEntry;
    type ProcessAddressSpace = Riscv64ProcessAddressSpace;
    type KernelAddressSpace = Riscv64KernelAddressSpace;
    type KernelAddressSpaceGuard<'a>
        = elysia_lib::sync::spinlock::SpinLockIrqGuard<'a, Self::KernelAddressSpace, Self>
    where
        Self: 'a;

    fn kern_address_space() -> &'static SpinLock<Self::KernelAddressSpace> {
        KERN_ADDR_SPC.get_or_init(|| SpinLock::new(Riscv64KernelAddressSpace::default()))
    }

    fn lock_kern_address_space<'a>() -> Self::KernelAddressSpaceGuard<'a>
    where
        Self: 'a,
    {
        Self::kern_address_space().lock_save_irq()
    }
}
