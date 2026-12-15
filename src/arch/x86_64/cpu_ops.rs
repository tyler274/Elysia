//! Low-level x86_64 CPU interrupt, MSR, CPUID, TSC, and I/O port primitives.

use core::arch::asm;

/// RFLAGS bit 8: Trap Flag (TF).
pub const RFLAGS_TF: u64 = 1 << 8;
/// RFLAGS bit 9: Interrupt Flag (IF).
pub const RFLAGS_IF: u64 = 1 << 9;
/// RFLAGS bit 10: Direction Flag (DF).
pub const RFLAGS_DF: u64 = 1 << 10;

/// IA32_APIC_BASE MSR.
pub const IA32_APIC_BASE: u32 = 0x0000_001B;
/// IA32_EFER MSR (Extended Feature Enable Register).
pub const IA32_EFER: u32 = 0xC000_0080;
/// IA32_STAR MSR (SYSCALL/SYSRET segment selectors).
pub const IA32_STAR: u32 = 0xC000_0081;
/// IA32_LSTAR MSR (64-bit SYSCALL target RIP).
pub const IA32_LSTAR: u32 = 0xC000_0082;
/// IA32_FMASK MSR (SYSCALL RFLAGS mask).
pub const IA32_FMASK: u32 = 0xC000_0084;
/// IA32_FS_BASE MSR (user TLS FS base).
pub const IA32_FS_BASE: u32 = 0xC000_0100;
/// IA32_GS_BASE MSR (active kernel GS base).
pub const IA32_GS_BASE: u32 = 0xC000_0101;
/// IA32_KERNEL_GS_BASE MSR (swapped via `swapgs`).
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// IA32_EFER bit 0: System Call Extensions (SCE).
pub const EFER_SCE: u64 = 1 << 0;

/// Reads the current `RFLAGS` register and disables maskable interrupts (`cli`).
#[inline]
pub fn local_irq_save() -> u64 {
    let flags: u64;
    unsafe {
        asm!(
            "pushfq",
            "pop {0}",
            "cli",
            out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags
}

/// Restores the interrupt-enable state from a previous `RFLAGS` snapshot.
#[inline]
pub fn local_irq_restore(flags: u64) {
    if (flags & RFLAGS_IF) != 0 {
        enable_interrupts();
    }
}

/// Disables maskable interrupts (`cli`).
#[inline]
pub fn disable_interrupts() {
    unsafe {
        asm!("cli", options(nomem, nostack, preserves_flags));
    }
}

/// Enables maskable interrupts (`sti`).
#[inline]
pub fn enable_interrupts() {
    unsafe {
        asm!("sti", options(nomem, nostack, preserves_flags));
    }
}

/// Halts the CPU until the next interrupt (`hlt`).
#[inline]
pub fn halt_once() {
    unsafe {
        asm!("hlt", options(nomem, nostack, preserves_flags));
    }
}

/// Executes a spin-loop hint (`pause`).
#[inline]
pub fn pause() {
    core::hint::spin_loop();
}

/// Result of a `CPUID` query.
#[derive(Clone, Copy, Debug, Default)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Executes `cpuid` with the given `leaf` (`EAX`) and `subleaf` (`ECX`).
#[inline]
pub fn cpuid(leaf: u32, subleaf: u32) -> CpuidResult {
    let eax: u32;
    let ebx: u32;
    let ecx: u32;
    let edx: u32;
    unsafe {
        // Save/restore RBX because LLVM reserves RBX in some codegen modes.
        asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            ebx_out = out(reg) ebx,
            lateout("edx") edx,
            options(nomem, preserves_flags),
        );
    }
    CpuidResult { eax, ebx, ecx, edx }
}

/// Reads the initial 8-bit APIC ID from CPUID leaf 1 (`EBX[31:24]`), or the full
/// 32-bit x2APIC ID from leaf `0x0B` when supported.
#[inline]
pub fn initial_apic_id() -> u32 {
    let max_leaf = cpuid(0, 0).eax;
    if max_leaf >= 0x0B {
        let leaf_b = cpuid(0x0B, 0);
        if leaf_b.ebx != 0 {
            return leaf_b.edx;
        }
    }
    cpuid(1, 0).ebx >> 24
}

/// Attempts to read a 64-bit hardware random number via `RDRAND` (up to 10 retries).
///
/// Returns `None` if `CPUID.01H:ECX[30]` (`RDRAND`) is unsupported or all retries fail.
pub fn rdrand64() -> Option<u64> {
    if (cpuid(1, 0).ecx & (1 << 30)) == 0 {
        return None;
    }
    for _ in 0..10 {
        let val: u64;
        let ok: u8;
        unsafe {
            asm!(
                "rdrand {val}",
                "setc {ok}",
                val = out(reg) val,
                ok = out(reg_byte) ok,
                options(nomem, nostack),
            );
        }
        if ok != 0 {
            return Some(val);
        }
    }
    None
}

/// Reads a 64-bit Model-Specific Register (`rdmsr`).
///
/// # Safety
/// `msr` must be a valid readable MSR on the current CPU.
#[inline]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Writes a 64-bit Model-Specific Register (`wrmsr`).
///
/// # Safety
/// `msr` must be a valid writable MSR and `value` must not violate CPU invariants.
#[inline]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads the serialized Time-Stamp Counter (`lfence; rdtsc`).
#[inline]
pub fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Writes a byte to an x86 I/O port (`out dx, al`).
///
/// # Safety
/// Writing to hardware I/O ports can reconfigure or reset system devices.
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads the current `IA32_FS_BASE` MSR (user TLS pointer).
#[inline]
pub fn read_fs_base() -> u64 {
    unsafe { rdmsr(IA32_FS_BASE) }
}

/// Writes `IA32_FS_BASE` MSR (user TLS pointer).
#[inline]
pub fn write_fs_base(val: u64) {
    unsafe { wrmsr(IA32_FS_BASE, val) }
}

/// Enables x87 FPU and SSE/SSE2 instructions on the current CPU (`CR0.MP|NE`,
/// clears `CR0.EM|TS`, sets `CR4.OSFXSR|OSXMMEXCPT`, initializes x87 + MXCSR).
pub fn enable_sse() {
    const CR0_MP: u64 = 1 << 1;
    const CR0_EM: u64 = 1 << 2;
    const CR0_TS: u64 = 1 << 3;
    const CR0_NE: u64 = 1 << 5;
    const CR4_OSFXSR: u64 = 1 << 9;
    const CR4_OSXMMEXCPT: u64 = 1 << 10;
    let default_mxcsr: u32 = 0x1F80;

    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 = (cr0 & !(CR0_EM | CR0_TS)) | CR0_MP | CR0_NE;
        asm!("mov cr0, {}", in(reg) cr0, options(nomem, nostack, preserves_flags));

        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack, preserves_flags));
        cr4 |= CR4_OSFXSR | CR4_OSXMMEXCPT;
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack, preserves_flags));

        asm!(
            "fninit",
            "ldmxcsr [{}]",
            in(reg) &raw const default_mxcsr,
            options(nostack, preserves_flags),
        );
    }
}

/// Saves the current CPU's x87/MMX/SSE register state into a 16-byte-aligned 512-byte buffer.
///
/// # Safety
/// `buf` must point to a valid, 16-byte-aligned 512-byte writable memory region.
#[inline]
pub unsafe fn fxsave(buf: *mut u8) {
    debug_assert!(buf.addr().is_multiple_of(16));
    unsafe {
        asm!("fxsave64 [{}]", in(reg) buf, options(nostack, preserves_flags));
    }
}

/// Restores the current CPU's x87/MMX/SSE register state from a 16-byte-aligned 512-byte buffer.
///
/// # Safety
/// `buf` must point to a valid, 16-byte-aligned 512-byte FXSAVE image with legal MXCSR bits.
#[inline]
pub unsafe fn fxrstor(buf: *const u8) {
    debug_assert!(buf.addr().is_multiple_of(16));
    unsafe {
        asm!("fxrstor64 [{}]", in(reg) buf, options(nostack, preserves_flags));
    }
}

/// Writes a 16-bit word to an x86 I/O port (`out dx, ax`).
///
/// # Safety
/// Writing to hardware I/O ports can reconfigure or reset system devices.
#[inline]
pub unsafe fn outw(port: u16, value: u16) {
    unsafe {
        asm!(
            "out dx, ax",
            in("dx") port,
            in("ax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Writes a 32-bit dword to an x86 I/O port (`out dx, eax`).
///
/// # Safety
/// Writing to hardware I/O ports can reconfigure or reset system devices.
#[inline]
pub unsafe fn outl(port: u16, value: u32) {
    unsafe {
        asm!(
            "out dx, eax",
            in("dx") port,
            in("eax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Reads a 32-bit dword from an x86 I/O port (`in eax, dx`).
///
/// # Safety
/// Reading from hardware I/O ports can have device-specific side effects.
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    unsafe {
        asm!(
            "in eax, dx",
            in("dx") port,
            out("eax") value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}
