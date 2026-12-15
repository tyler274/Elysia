//! Per-CPU x86_64 Global Descriptor Table (GDT) and Task State Segment (TSS)
//! with a dedicated Interrupt Stack Table (IST1) stack for Double Fault (`#DF`).

use core::{
    arch::asm,
    cell::SyncUnsafeCell,
    mem::{offset_of, size_of},
};

use super::percpu::MAX_CPUS;

/// Kernel 64-bit code segment selector (GDT index 1, RPL 0).
pub const KERNEL_CS: u16 = 0x08;
/// Kernel 64-bit data segment selector (GDT index 2, RPL 0).
pub const KERNEL_DS: u16 = 0x10;
/// User 64-bit data segment selector (GDT index 3, RPL 3).
pub const USER_DS: u16 = 0x18 | 3;
/// User 64-bit code segment selector (GDT index 4, RPL 3).
pub const USER_CS: u16 = 0x20 | 3;
/// 64-bit TSS segment selector (GDT index 5..6, 16-byte system descriptor).
pub const TSS_SEL: u16 = 0x28;

/// 1-based IST index assigned to `#DF` (Double Fault) in the IDT (`TSS.ist[0]`).
pub const DOUBLE_FAULT_IST_INDEX: u8 = 1;

const DOUBLE_FAULT_STACK_SIZE: usize = 8 * 1024;

#[repr(C, align(16))]
struct AlignedStack<const N: usize>([u8; N]);

static DF_IST_STACKS: [SyncUnsafeCell<AlignedStack<DOUBLE_FAULT_STACK_SIZE>>; MAX_CPUS] =
    [const { SyncUnsafeCell::new(AlignedStack([0; DOUBLE_FAULT_STACK_SIZE])) }; MAX_CPUS];

/// 64-bit x86_64 Task State Segment (104 bytes per Intel SDM Vol. 3A §8.7).
#[repr(C, packed)]
pub struct TaskStateSegment {
    reserved_1: u32,
    pub rsp: [u64; 3],
    reserved_2: u64,
    pub ist: [u64; 7],
    reserved_3: u64,
    reserved_4: u16,
    pub iomap_base: u16,
}

impl TaskStateSegment {
    const fn new() -> Self {
        Self {
            reserved_1: 0,
            rsp: [0; 3],
            reserved_2: 0,
            ist: [0; 7],
            reserved_3: 0,
            reserved_4: 0,
            iomap_base: size_of::<Self>() as u16,
        }
    }
}

const _: () = {
    assert!(size_of::<TaskStateSegment>() == 104);
    assert!(offset_of!(TaskStateSegment, rsp) == 4);
    assert!(offset_of!(TaskStateSegment, ist) == 36);
    assert!(offset_of!(TaskStateSegment, iomap_base) == 102);
};

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

#[repr(C, align(16))]
struct GdtTable([u64; 7]);

impl GdtTable {
    const fn template() -> Self {
        Self([
            0x0000_0000_0000_0000, // 0x00: null
            0x00af_9a00_0000_ffff, // 0x08: kernel CS (64-bit, L=1, P=1, DPL=0, RX)
            0x00cf_9200_0000_ffff, // 0x10: kernel DS (P=1, DPL=0, RW)
            0x00cf_f200_0000_ffff, // 0x18: user DS (P=1, DPL=3, RW)
            0x00af_fa00_0000_ffff, // 0x20: user CS (64-bit, L=1, P=1, DPL=3, RX)
            0x0000_0000_0000_0000, // 0x28: TSS low 64 bits (populated per CPU)
            0x0000_0000_0000_0000, // 0x30: TSS high 64 bits (populated per CPU)
        ])
    }
}

static TSSS: [SyncUnsafeCell<TaskStateSegment>; MAX_CPUS] =
    [const { SyncUnsafeCell::new(TaskStateSegment::new()) }; MAX_CPUS];

static GDTS: [SyncUnsafeCell<GdtTable>; MAX_CPUS] =
    [const { SyncUnsafeCell::new(GdtTable::template()) }; MAX_CPUS];

fn encode_tss_descriptor(tss_base: u64, tss_limit: u32) -> (u64, u64) {
    let limit_low = (tss_limit & 0xffff) as u64;
    let limit_high = ((tss_limit >> 16) & 0xf) as u64;
    let base_low = tss_base & 0x00ff_ffff;
    let base_mid_high = (tss_base >> 24) & 0xff;
    let base_upper = tss_base >> 32;

    // Type = 0x9 (available 64-bit TSS), S = 0 (system), DPL = 0, P = 1 -> 0x89.
    let low = limit_low
        | (base_low << 16)
        | (0x89_u64 << 40)
        | (limit_high << 48)
        | (base_mid_high << 56);
    let high = base_upper;
    (low, high)
}

/// Updates logical CPU `cpu_id`'s Ring-0 privilege stack (`TSS.rsp[0]`) and
/// `SYSCALL` kernel stack (`CpuLocal::kernel_rsp`).
///
/// # Safety
/// `stack_top` must be a valid 16-byte-aligned kernel stack top owned by `cpu_id`.
pub unsafe fn set_kernel_stack(cpu_id: usize, stack_top: u64) {
    assert!(cpu_id < MAX_CPUS, "cpu_id {cpu_id} exceeds MAX_CPUS");
    debug_assert!(stack_top.is_multiple_of(16));
    unsafe {
        (*TSSS[cpu_id].get()).rsp[0] = stack_top;
        super::percpu::set_kernel_rsp(cpu_id, stack_top);
    }
}

/// Initializes logical CPU `cpu_id`'s private GDT + TSS (with its own IST1
/// double-fault stack), reloads all segment registers, and executes `ltr`.
///
/// Note: reloading `gs` with `0` zeroes `IA32_GS_BASE`, so callers MUST invoke
/// `percpu::init_for_cpu(cpu_id, apic_id)` **after** this function.
///
/// # Safety
/// Must be called once per logical CPU (`cpu_id < MAX_CPUS`) before enabling
/// interrupts on that CPU.
pub unsafe fn init_for_cpu(cpu_id: usize) {
    assert!(cpu_id < MAX_CPUS, "cpu_id {cpu_id} exceeds MAX_CPUS");

    let df_stack_top = (DF_IST_STACKS[cpu_id].get().addr() + DOUBLE_FAULT_STACK_SIZE) as u64;
    debug_assert!(df_stack_top.is_multiple_of(16));

    // SAFETY: Each `cpu_id` exclusively owns `TSSS[cpu_id]` and `GDTS[cpu_id]`.
    unsafe {
        (*TSSS[cpu_id].get()).ist[(DOUBLE_FAULT_IST_INDEX - 1) as usize] = df_stack_top;
        let tss_addr = TSSS[cpu_id].get().addr() as u64;
        let tss_limit = (size_of::<TaskStateSegment>() - 1) as u32;
        let (tss_low, tss_high) = encode_tss_descriptor(tss_addr, tss_limit);

        let gdt = &mut *GDTS[cpu_id].get();
        gdt.0[5] = tss_low;
        gdt.0[6] = tss_high;

        let gdtr = DescriptorTablePointer {
            limit: (size_of::<GdtTable>() - 1) as u16,
            base: GDTS[cpu_id].get().addr() as u64,
        };

        asm!(
            "lgdt [{gdtr}]",
            // Reload CS via a far return onto the label immediately following.
            "push {kcs}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov ds, {kds:x}",
            "mov es, {kds:x}",
            "mov ss, {kds:x}",
            "xor {tmp:e}, {tmp:e}",
            "mov fs, {tmp:x}",
            "mov gs, {tmp:x}",
            "ltr {tss:x}",
            gdtr = in(reg) &raw const gdtr,
            kcs = const KERNEL_CS as u64,
            kds = in(reg) KERNEL_DS as u64,
            tss = in(reg) TSS_SEL as u64,
            tmp = lateout(reg) _,
            options(preserves_flags),
        );
    }
}
