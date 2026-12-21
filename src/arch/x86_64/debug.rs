//! x86_64 in-kernel debugging infrastructure:
//! - Safe frame-pointer (`RBP`) stack unwinder emitting `addr2line`/`llvm-symbolizer`
//!   compatible `BACKTRACE:` lines
//! - Structured panic & fatal exception diagnostics with `ElyMalloc` heap health
//! - Runtime boot cmdline `--trace-syscalls` and `--debug-faults` toggles

use core::{
    arch::asm,
    fmt::{self, Write},
    sync::atomic::{AtomicBool, Ordering},
};

use elysia_lib::arch::x86_64::memory::{UPPER_HALF_MIN, is_canonical_va};

use crate::{arch::Arch, memory::heap};

use super::{X86_64, percpu, serial};

/// Maximum stack frames walked by [`dump_backtrace`].
const MAX_BACKTRACE_FRAMES: usize = 24;
/// Maximum allowed distance between adjacent kernel stack frames (1 MiB).
const MAX_FRAME_STEP: usize = 1024 * 1024;

static TRACE_SYSCALLS: AtomicBool = AtomicBool::new(false);
static DEBUG_FAULTS: AtomicBool = AtomicBool::new(false);

/// Enables or disables runtime x86_64 syscall tracing (`--trace-syscalls`).
pub fn set_trace_syscalls(enabled: bool) {
    TRACE_SYSCALLS.store(enabled, Ordering::Release);
}

/// Enables or disables runtime x86_64 Ring-3 page-fault/trap diagnostics (`--debug-faults`).
pub fn set_debug_faults(enabled: bool) {
    DEBUG_FAULTS.store(enabled, Ordering::Release);
}

/// Fast-path check for `--trace-syscalls` (single relaxed atomic load).
#[inline]
pub fn trace_syscalls_enabled() -> bool {
    TRACE_SYSCALLS.load(Ordering::Relaxed)
}

/// Fast-path check for `--debug-faults` (single relaxed atomic load).
#[inline]
pub fn debug_faults_enabled() -> bool {
    DEBUG_FAULTS.load(Ordering::Relaxed)
}

/// Reads the current `RBP` frame pointer for panic-time unwinding.
#[inline]
pub fn current_rbp() -> u64 {
    let rbp: u64;
    unsafe {
        asm!("mov {}, rbp", out(reg) rbp, options(nomem, nostack, preserves_flags));
    }
    rbp
}

/// Reads the current instruction pointer via `lea reg, [rip]` for panic-time unwinding.
#[inline]
pub fn current_rip() -> u64 {
    let rip: u64;
    unsafe {
        asm!("lea {}, [rip]", out(reg) rip, options(nomem, nostack, preserves_flags));
    }
    rip
}

#[inline]
fn is_valid_kernel_fp(rbp: usize) -> bool {
    rbp >= UPPER_HALF_MIN && is_canonical_va(rbp) && rbp.is_multiple_of(8)
}

/// Walks the x86_64 `RBP` frame-pointer chain (requires `-C force-frame-pointers=yes`)
/// and writes symbolizer-ready `BACKTRACE:` lines to `serial::emergency_write_fmt`.
///
/// Zero heap allocations, zero locks, and strict monotonicity/canonical bounds
/// checking so corrupted stacks never trigger recursive faults.
pub fn dump_backtrace(initial_rbp: u64, initial_rip: u64) {
    serial::emergency_write_fmt(format_args!("BACKTRACE:\n"));
    if initial_rip != 0 {
        serial::emergency_write_fmt(format_args!("  #0  0x{initial_rip:016x}\n"));
    }

    let mut rbp = initial_rbp as usize;
    let mut frame_idx = usize::from(initial_rip != 0);

    while frame_idx < MAX_BACKTRACE_FRAMES && is_valid_kernel_fp(rbp) {
        // SAFETY: `rbp` is 8-byte aligned and lies in canonical upper-half
        // kernel memory; reading `[rbp]` (saved rbp) and `[rbp + 8]` (saved rip)
        // follows the SysV x86_64 frame-pointer ABI.
        let (next_rbp, saved_rip) = unsafe {
            let fp = core::ptr::with_exposed_provenance::<usize>(rbp);
            (fp.read_volatile(), fp.add(1).read_volatile())
        };

        if saved_rip == 0 || !is_canonical_va(saved_rip) {
            break;
        }

        serial::emergency_write_fmt(format_args!("  #{frame_idx:<2} 0x{saved_rip:016x}\n"));
        frame_idx += 1;

        if next_rbp <= rbp || (next_rbp - rbp) > MAX_FRAME_STEP {
            break;
        }
        rbp = next_rbp;
    }
}

struct EmergencySerialWriter;

impl Write for EmergencySerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        serial::emergency_write_fmt(format_args!("{s}"));
        Ok(())
    }
}

/// Dumps live `ElyMalloc` + buddy heap telemetry to the emergency serial port
/// without acquiring allocator locks or allocating memory.
pub fn dump_heap_health_emergency() {
    let mut w = EmergencySerialWriter;
    let _ = heap::format_health_report(&mut w);
}

/// Dumps structured panic context (CPU, `CR2`, `CR3`, `RBP` backtrace, and
/// `ElyMalloc` heap health) directly over COM1 before powering off.
pub fn dump_panic_diagnostics() {
    let cpu = percpu::current_cpu_id();
    let cr3 = super::memory::tlb::read_cr3();
    let cr2: u64;
    unsafe {
        asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags));
    }
    serial::emergency_write_fmt(format_args!(
        "PANIC CONTEXT: cpu={cpu} cr2=0x{cr2:016x} cr3=0x{cr3:016x}\n"
    ));
    dump_backtrace(current_rbp(), current_rip());
    dump_heap_health_emergency();
    serial::emergency_write_fmt(format_args!("KMSG TAIL (last 1024B):\n"));
    crate::kernel::kmsg::dump_tail_emergency(1024, |chunk| {
        if let Ok(s) = core::str::from_utf8(chunk) {
            serial::emergency_write_fmt(format_args!("{s}"));
        }
    });
}

/// Formats x86_64 per-CPU telemetry and debug toggle status for `/proc/kdebug`.
pub fn format_debug_status(w: &mut impl Write) -> fmt::Result {
    writeln!(
        w,
        "debug_flags: trace_syscalls={} debug_faults={}",
        trace_syscalls_enabled(),
        debug_faults_enabled()
    )?;
    let cpus = X86_64::cpu_count();
    for cpu in 0..cpus {
        if let Some(local) = percpu::cpu_local(cpu) {
            writeln!(
                w,
                "cpu{}: apic={} timer_irqs={} ipi_irqs={} tlb_req={} tlb_ack={} in_kernel={}",
                cpu,
                local.apic_id,
                local.timer_irqs.load(Ordering::Relaxed),
                local.ipi_irqs.load(Ordering::Relaxed),
                local.tlb_req.load(Ordering::Relaxed),
                local.tlb_ack.load(Ordering::Relaxed),
                local.in_kernel.load(Ordering::Relaxed),
            )?;
        }
    }
    Ok(())
}
