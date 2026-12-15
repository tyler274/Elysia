//! x86_64 exception and syscall saved register frame and CPU fault handlers.

use core::{
    arch::{asm, global_asm},
    fmt::Display,
    mem::{offset_of, size_of},
    sync::atomic::{AtomicUsize, Ordering},
};

use crate::arch::Arch;

use super::{X86_64, apic, serial};

global_asm!(include_str!("stubs.S"), options(att_syntax));

/// Saved CPU register state across x86_64 interrupts, exceptions, and syscalls.
///
/// Layout mirrors the Linux x86_64 `pt_regs` convention so signal frames and
/// ptrace regsets map directly onto it.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct X86_64ExceptionState {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub orig_rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
    pub fs_base: u64,
}

const _: () = {
    assert!(size_of::<X86_64ExceptionState>().is_multiple_of(16));
};

impl crate::arch::UserContextOps for X86_64ExceptionState {
    fn set_return_value(&mut self, val: usize) {
        self.rax = val as u64;
    }

    fn set_tls(&mut self, tls: usize) {
        self.fs_base = tls as u64;
    }

    fn set_stack_pointer(&mut self, sp: usize) {
        self.rsp = sp as u64;
    }
}

impl Display for X86_64ExceptionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        writeln!(f, "RAX: 0x{:016x}, RBX: 0x{:016x}", self.rax, self.rbx)?;
        writeln!(f, "RCX: 0x{:016x}, RDX: 0x{:016x}", self.rcx, self.rdx)?;
        writeln!(f, "RSI: 0x{:016x}, RDI: 0x{:016x}", self.rsi, self.rdi)?;
        writeln!(f, "RBP: 0x{:016x}, RSP: 0x{:016x}", self.rbp, self.rsp)?;
        writeln!(f, "R8:  0x{:016x}, R9:  0x{:016x}", self.r8, self.r9)?;
        writeln!(f, "R10: 0x{:016x}, R11: 0x{:016x}", self.r10, self.r11)?;
        writeln!(f, "R12: 0x{:016x}, R13: 0x{:016x}", self.r12, self.r13)?;
        writeln!(f, "R14: 0x{:016x}, R15: 0x{:016x}", self.r14, self.r15)?;
        writeln!(
            f,
            "RIP: 0x{:016x}, CS: 0x{:04x}, RFLAGS: 0x{:016x}, SS: 0x{:04x}",
            self.rip, self.cs, self.rflags, self.ss
        )
    }
}

/// Exact stack frame built by `stubs.S` before invoking `x86_64_exception_handler`.
#[repr(C)]
pub struct X86_64ExceptionFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = {
    assert!(size_of::<X86_64ExceptionFrame>() == 22 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, r15) == 0);
    assert!(offset_of!(X86_64ExceptionFrame, rdi) == 14 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, vector) == 15 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, error_code) == 16 * 8);
    assert!(offset_of!(X86_64ExceptionFrame, rip) == 17 * 8);
};

static BREAKPOINT_HITS: AtomicUsize = AtomicUsize::new(0);

/// Returns how many `#BP` (`int3`) traps have been handled by the IDT.
pub fn breakpoint_hits() -> usize {
    BREAKPOINT_HITS.load(Ordering::Acquire)
}

#[inline]
fn read_cr2() -> u64 {
    let cr2: u64;
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    cr2
}

#[inline]
fn read_cr3() -> u64 {
    let cr3: u64;
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3
}

fn exception_name(vector: u64) -> &'static str {
    match vector {
        0 => "#DE Divide Error",
        1 => "#DB Debug",
        2 => "NMI",
        3 => "#BP Breakpoint",
        4 => "#OF Overflow",
        5 => "#BR Bound Range Exceeded",
        6 => "#UD Invalid Opcode",
        7 => "#NM Device Not Available",
        8 => "#DF Double Fault",
        10 => "#TS Invalid TSS",
        11 => "#NP Segment Not Present",
        12 => "#SS Stack-Segment Fault",
        13 => "#GP General Protection Fault",
        14 => "#PF Page Fault",
        16 => "#MF x87 FPU Error",
        17 => "#AC Alignment Check",
        18 => "#MC Machine Check",
        19 => "#XM SIMD Floating-Point",
        _ => "CPU Exception",
    }
}

/// Rust CPU exception and hardware IRQ dispatcher invoked by `stubs.S`.
#[unsafe(no_mangle)]
extern "C" fn x86_64_exception_handler(frame: &mut X86_64ExceptionFrame) {
    // Hardware IRQ vectors (>= 32) route directly to the APIC/IOAPIC dispatcher.
    if frame.vector >= 32 {
        apic::dispatch_irq(frame.vector as u8);
        return;
    }

    // Vector 3 (#BP Breakpoint): log and resume cleanly via `iretq`.
    if frame.vector == 3 {
        BREAKPOINT_HITS.fetch_add(1, Ordering::AcqRel);
        serial::emergency_write_fmt(format_args!(
            "[moss-x86_64] IDT #BP handled at RIP=0x{:016x}, CS=0x{:04x}, RSP=0x{:016x}\n",
            frame.rip, frame.cs, frame.rsp
        ));
        return;
    }

    let cr2 = read_cr2();
    let cr3 = read_cr3();
    serial::emergency_write_fmt(format_args!(
        "\n=== FATAL x86_64 EXCEPTION: {} (vector={}, err=0x{:x}) ===\n",
        exception_name(frame.vector),
        frame.vector,
        frame.error_code
    ));
    serial::emergency_write_fmt(format_args!(
        "RIP: 0x{:016x}  CS:  0x{:04x}  RFLAGS: 0x{:016x}\n",
        frame.rip, frame.cs, frame.rflags
    ));
    serial::emergency_write_fmt(format_args!(
        "RSP: 0x{:016x}  SS:  0x{:04x}  CR2: 0x{:016x}  CR3: 0x{:016x}\n",
        frame.rsp, frame.ss, cr2, cr3
    ));
    serial::emergency_write_fmt(format_args!(
        "RAX: 0x{:016x}  RBX: 0x{:016x}  RCX: 0x{:016x}  RDX: 0x{:016x}\n",
        frame.rax, frame.rbx, frame.rcx, frame.rdx
    ));
    serial::emergency_write_fmt(format_args!(
        "RSI: 0x{:016x}  RDI: 0x{:016x}  RBP: 0x{:016x}  R8:  0x{:016x}\n",
        frame.rsi, frame.rdi, frame.rbp, frame.r8
    ));
    serial::emergency_write_fmt(format_args!(
        "R9:  0x{:016x}  R10: 0x{:016x}  R11: 0x{:016x}  R12: 0x{:016x}\n",
        frame.r9, frame.r10, frame.r11, frame.r12
    ));
    serial::emergency_write_fmt(format_args!(
        "R13: 0x{:016x}  R14: 0x{:016x}  R15: 0x{:016x}\n",
        frame.r13, frame.r14, frame.r15
    ));

    // Dump top 8 stack qwords when RSP is canonical and 8-byte aligned.
    if libkernel::arch::x86_64::memory::is_canonical_va(frame.rsp as usize)
        && frame.rsp != 0
        && (frame.rsp & 0x7) == 0
    {
        serial::emergency_write_fmt(format_args!("Stack dump (RSP=0x{:016x}):\n", frame.rsp));
        let sp = frame.rsp as *const u64;
        for i in 0..8usize {
            let val = unsafe { sp.add(i).read_volatile() };
            serial::emergency_write_fmt(format_args!("  [rsp+0x{:02x}] = 0x{:016x}\n", i * 8, val));
        }
    }

    serial::emergency_write_fmt(format_args!("CURIE_FC_EXIT=1\n"));
    X86_64::power_off();
}
