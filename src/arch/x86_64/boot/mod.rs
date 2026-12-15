//! x86_64 Firecracker PVH / bare-metal bootstrap entry point.

use alloc::{string::ToString, sync::Arc, vec::Vec};
use core::arch::{asm, global_asm};

use libkernel::{
    driver::CharDevDescriptor,
    memory::allocators::{phys::FrameAllocator, slab::allocator::SlabAllocator},
    sync::per_cpu::setup_percpu,
};
use log::info;

use crate::{
    arch::Arch,
    console::{set_active_console, setup_console_logger},
    drivers::{ReservedMajors, init::run_initcalls},
    kmain,
    memory::{INITAL_ALLOCATOR, PAGE_ALLOC},
};

use super::{
    X86_64,
    exceptions::{X86_64ExceptionState, breakpoint_hits},
    gdt, idt,
    memory::heap::{KernelHeap, SLAB_ALLOC},
    serial::{self, Com1Console},
};

pub mod paging;
pub mod pvh;

global_asm!(include_str!("start.S"), options(att_syntax));

/// Rust entry point invoked from `_start64` in the higher half with the
/// physical address of Firecracker's `hvm_start_info` in `pvh_start_info_pa`.
#[unsafe(no_mangle)]
pub extern "C" fn x86_64_boot_main(pvh_start_info_pa: usize) -> ! {
    // 1. Initialize COM1 (16550 UART @ 0x3f8) immediately for early diagnostics.
    serial::init();
    serial::write_fmt(format_args!(
        "[moss-x86_64] Moss early boot ({}) entered higher-half _start64 (pvh_pa=0x{pvh_start_info_pa:x})\n",
        env!("MOSS_VERSION"),
    ));

    // 2. Load permanent 64-bit GDT + TSS (with IST1 double-fault stack) and IDT.
    unsafe {
        gdt::init();
        idt::init();
    }
    serial::write_fmt(format_args!(
        "[moss-x86_64] GDT + TSS (IST1 #DF stack) + 256-entry IDT loaded\n"
    ));

    // Exercise the IDT live with a software breakpoint (#BP, vector 3).
    unsafe {
        asm!("int3", options(nomem, nostack));
    }
    assert_eq!(
        breakpoint_hits(),
        1,
        "IDT #BP self-test did not invoke exception handler"
    );

    // 3. Parse Firecracker PVH hvm_start_info while early 1 GiB identity map is active.
    let pvh_info = unsafe { pvh::parse_and_store(pvh_start_info_pa) }
        .unwrap_or_else(|e| panic!("Failed to parse Firecracker PVH hvm_start_info: {e:?}"));
    serial::write_fmt(format_args!(
        "[moss-x86_64] PVH v{}: {} memmap entries, rsdp=0x{:x}, cmdline=\"{}\"\n",
        pvh_info.version,
        pvh_info.memmap_entries().len(),
        pvh_info.rsdp_paddr,
        pvh_info.cmdline_str()
    ));

    // 4. Populate `smalloc`, build W^X higher-half + PAGE_OFFSET 4-level PML4 via
    //    `libkernel::arch::x86_64::memory`, and switch CR3 (unmapping low identity pages).
    let mem_summary = unsafe { paging::setup_memory_and_paging(pvh_info) }
        .unwrap_or_else(|e| panic!("Failed to initialize x86_64 paging: {e:?}"));
    serial::write_fmt(format_args!(
        "[moss-x86_64] CR3 switched to libkernel PML4 @ PA 0x{:x} (low identity unmapped; {} RAM region(s), {} MiB)\n",
        mem_summary.kernel_pml4.value(),
        mem_summary.ram_regions,
        mem_summary.total_ram_bytes / (1024 * 1024),
    ));

    // 5. Transition from `smalloc` to the buddy `FrameAllocator` + `SlabAllocator` heap.
    let smalloc = INITAL_ALLOCATOR
        .lock_save_irq()
        .take()
        .expect("Smalloc should not have been taken yet");
    let (page_alloc, frame_list) = unsafe { FrameAllocator::init(smalloc) };
    if PAGE_ALLOC.set(page_alloc).is_err() {
        panic!("Cannot setup physical memory allocator");
    }
    if SLAB_ALLOC.set(SlabAllocator::new(frame_list)).is_err() {
        panic!("Cannot setup slab allocator");
    }
    KernelHeap::init_for_this_cpu();

    // 6. Verify heap allocations and wire COM1 into Moss's Console + `log` subsystem.
    let mut heap_check: Vec<u64> = Vec::with_capacity(16);
    for i in 0..16u64 {
        heap_check.push(i * i);
    }
    assert_eq!(heap_check.iter().sum::<u64>(), 1240);
    drop(heap_check);

    setup_console_logger();
    let _ = set_active_console(
        Arc::new(Com1Console),
        CharDevDescriptor {
            major: ReservedMajors::Uart as u64,
            minor: 0,
        },
    );

    info!(
        "x86_64 buddy + slab heap online (RAM={} MiB, PML4=0x{:x})",
        mem_summary.total_ram_bytes / (1024 * 1024),
        mem_summary.kernel_pml4.value(),
    );

    // 7. Initialize per-CPU storage and kernel driver initcalls.
    unsafe {
        setup_percpu(X86_64::cpu_count());
        run_initcalls();
    }

    // 8. Hand off to Moss's architecture-independent Rust `kmain`.
    let cmdline = X86_64::get_cmdline().unwrap_or_else(|| "".to_string());
    let mut boot_frame = X86_64ExceptionState::default();
    kmain(cmdline, &raw mut boot_frame);

    X86_64::power_off()
}
