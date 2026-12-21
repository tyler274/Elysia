use crate::arch::{Arch, ArchImpl};
use crate::memory::PageOffsetTranslator;
use core::ptr::NonNull;
use elysia_lib::memory::PAGE_SIZE;
use elysia_lib::memory::address::PA;
#[cfg(not(target_arch = "x86_64"))]
use elysia_lib::memory::address::TPA;
use elysia_lib::memory::region::PhysMemoryRegion;
use log::trace;
use virtio_drivers::{BufferDirection, Hal, PhysAddr};

pub(crate) struct VirtioHal;

impl VirtioHal {
    #[inline]
    fn pages_to_order(pages: usize) -> u8 {
        let pages = pages.max(1);
        let rounded = pages.next_power_of_two();
        rounded.ilog2() as u8
    }
}

unsafe impl Hal for VirtioHal {
    fn dma_alloc(pages: usize, _direction: BufferDirection) -> (PhysAddr, NonNull<u8>) {
        let order = Self::pages_to_order(pages);

        let region = crate::memory::PAGE_ALLOC
            .get()
            .expect("PAGE_ALLOC not initialized")
            .alloc_frames(order)
            .expect("virtio dma_alloc: out of memory")
            .leak();

        let region_start = region.start_address();
        let paddr = region_start.value() as PhysAddr;

        // Convert PA->VA using the kernel's direct mapping window.
        let vaddr = region_start.to_va::<PageOffsetTranslator>().as_ptr_mut() as *mut u8;
        let vaddr = NonNull::new(vaddr).expect("virtio dma_alloc: null vaddr");

        unsafe {
            core::ptr::write_bytes(vaddr.as_ptr(), 0, pages * PAGE_SIZE);
        }

        trace!("alloc DMA: paddr={paddr:#x}, pages={pages}, order={order}");
        (paddr, vaddr)
    }

    unsafe fn dma_dealloc(paddr: PhysAddr, _vaddr: NonNull<u8>, pages: usize) -> i32 {
        trace!("dealloc DMA: paddr={paddr:#x}, pages={pages}");

        let order = Self::pages_to_order(pages);
        let region = PhysMemoryRegion::new(
            PA::from_value(paddr as usize),
            (1usize << order) * PAGE_SIZE,
        );

        // SAFETY: `dma_alloc` leaked an allocation for exactly this region.
        let alloc = unsafe {
            crate::memory::PAGE_ALLOC
                .get()
                .expect("PAGE_ALLOC not initialized")
                .alloc_from_region(region)
        };

        drop(alloc);
        0
    }

    unsafe fn mmio_phys_to_virt(paddr: PhysAddr, size: usize) -> NonNull<u8> {
        #[cfg(target_arch = "x86_64")]
        {
            use elysia_lib::memory::address_space::{KernAddressSpace, VirtualMemory};

            let page_offset = (paddr as usize) & (PAGE_SIZE - 1);
            let phys_base = (paddr as usize) & !(PAGE_SIZE - 1);
            let map_size = (size + page_offset)
                .next_multiple_of(PAGE_SIZE)
                .max(PAGE_SIZE);
            let mapped = ArchImpl::kern_address_space()
                .lock_save_irq()
                .map_mmio(PhysMemoryRegion::new(PA::from_value(phys_base), map_size))
                .expect("virtio mmio_phys_to_virt: map_mmio failed");
            NonNull::new((mapped.value() + page_offset) as *mut u8).unwrap()
        }

        #[cfg(not(target_arch = "x86_64"))]
        {
            let _ = size;
            let vaddr = TPA::from_value(paddr as usize)
                .to_va::<PageOffsetTranslator>()
                .as_ptr_mut();
            NonNull::new(vaddr).unwrap()
        }
    }

    unsafe fn share(buffer: NonNull<[u8]>, _direction: BufferDirection) -> PhysAddr {
        // We're assuming that all RAM is DMA-coherent under QEMU/KVM/Firecracker.
        let vaddr = buffer.as_ptr() as *mut u8 as usize;

        // On x86_64, higher-half kernel image symbols and the BSP boot stack live at
        // `VMA = LMA + KERNEL_VMA_OFFSET` (`0xffff_ffff_8000_0000`), above `PAGE_OFFSET`.
        #[cfg(target_arch = "x86_64")]
        {
            const KERNEL_VMA_OFFSET: usize = 0xffff_ffff_8000_0000;
            if vaddr >= KERNEL_VMA_OFFSET {
                return (vaddr - KERNEL_VMA_OFFSET) as PhysAddr;
            }
        }

        // Heap allocations (ElyMalloc), buddy frames, and AP stacks reside in the
        // direct physical mapping window starting at `PAGE_OFFSET`.
        if vaddr < ArchImpl::PAGE_OFFSET {
            panic!("virtio share: buffer VA is not in direct map: {vaddr:#x}");
        }

        (vaddr - ArchImpl::PAGE_OFFSET) as PhysAddr
    }

    unsafe fn unshare(_paddr: PhysAddr, _buffer: NonNull<[u8]>, _direction: BufferDirection) {}
}
