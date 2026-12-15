//! x86_64 Interrupt Descriptor Table (IDT) setup.

use core::{arch::asm, cell::SyncUnsafeCell, mem::size_of};

use super::gdt::{DOUBLE_FAULT_IST_INDEX, KERNEL_CS};

const IDT_ENTRIES: usize = 256;

/// 64-bit Interrupt Gate (P=1, DPL=0, type=0xE).
const GATE_INTERRUPT: u8 = 0x8E;

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    fn interrupt_gate(handler_addr: usize, selector: u16, ist: u8) -> Self {
        let addr = handler_addr as u64;
        Self {
            offset_low: addr as u16,
            selector,
            ist: ist & 0x7,
            type_attr: GATE_INTERRUPT,
            offset_mid: (addr >> 16) as u16,
            offset_high: (addr >> 32) as u32,
            reserved: 0,
        }
    }
}

#[repr(C, align(16))]
struct Idt([IdtEntry; IDT_ENTRIES]);

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

const _: () = {
    assert!(size_of::<IdtEntry>() == 16);
    assert!(size_of::<Idt>() == IDT_ENTRIES * 16);
};

static IDT: SyncUnsafeCell<Idt> = SyncUnsafeCell::new(Idt([IdtEntry::missing(); IDT_ENTRIES]));

unsafe extern "C" {
    static __x86_64_exception_stub_table: [usize; 32];
}

/// Populates CPU exception gates 0..32 (with IST1 for `#DF`, vector 8) and
/// loads the IDT register via `lidt`.
///
/// # Safety
/// Must be called after `gdt::init()` during early single-core BSP boot.
pub unsafe fn init() {
    unsafe {
        let idt = &mut *IDT.get();
        let stubs_ptr = (&raw const __x86_64_exception_stub_table).cast::<usize>();

        for (vec, entry) in idt.0.iter_mut().enumerate().take(32) {
            let stub_addr = stubs_ptr.add(vec).read();
            let ist = if vec == 8 { DOUBLE_FAULT_IST_INDEX } else { 0 };
            *entry = IdtEntry::interrupt_gate(stub_addr, KERNEL_CS, ist);
        }

        let idtr = DescriptorTablePointer {
            limit: (size_of::<Idt>() - 1) as u16,
            base: IDT.get().addr() as u64,
        };

        asm!(
            "lidt [{0}]",
            in(reg) &raw const idtr,
            options(readonly, nostack, preserves_flags),
        );
    }
}
