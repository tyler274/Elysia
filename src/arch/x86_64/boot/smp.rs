//! x86_64 SMP Application Processor (AP) bring-up via INIT-SIPI-SIPI and
//! live multi-core timer + `cpu_messenger` IPI verification.

use core::{
    arch::global_asm,
    mem::{offset_of, size_of},
    ptr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence},
    task::{RawWaker, RawWakerVTable, Waker},
    time::Duration,
};

use libkernel::{CpuOps, memory::PAGE_SIZE};
use log::{info, warn};

use crate::{
    arch::{
        Arch,
        x86_64::{
            X86_64, acpi, apic, cpu_ops, gdt, idt,
            memory::{PAGE_OFFSET, heap::KernelHeap},
            percpu,
        },
    },
    drivers::timer::{self, kick_current_cpu, x86_64_apic},
    interrupts::{
        cpu_messenger::{Message, message_cpu},
        get_interrupt_root,
    },
    kernel::cpu_id::CpuId,
    memory::{PAGE_ALLOC, PageOffsetTranslator},
};

global_asm!(include_str!("ap_trampoline.S"), options(att_syntax));

/// Low physical page hosting the 16-bit SIPI trampoline (`0x8000`, vector `0x08`).
const AP_TRAMPOLINE_PA: usize = 0x8000;
const AP_TRAMPOLINE_VECTOR: u8 = (AP_TRAMPOLINE_PA / PAGE_SIZE) as u8;

/// Buddy allocation order for per-AP kernel stacks (order 3 = 8 pages = 32 KiB).
const AP_STACK_ORDER: u8 = 3;

unsafe extern "C" {
    static __boot_pml4: u8;
    static __ap_trampoline_start: u8;
    static __ap_trampoline_end: u8;
    static __ap_trampoline_params_offset: usize;
    fn __ap_entry64_high();
}

/// Shared parameter block patched inside the low-memory trampoline page before
/// each AP's SIPI. Must match the offsets read by `ap_trampoline.S`.
#[repr(C)]
struct ApBootParams {
    boot_pml4_pa: u64,
    kernel_pml4_pa: u64,
    stack_top: u64,
    entry_va: u64,
    cpu_id: u64,
    apic_id: u64,
}

const _: () = {
    assert!(size_of::<ApBootParams>() == 48);
    assert!(offset_of!(ApBootParams, boot_pml4_pa) == 0);
    assert!(offset_of!(ApBootParams, kernel_pml4_pa) == 8);
    assert!(offset_of!(ApBootParams, stack_top) == 16);
    assert!(offset_of!(ApBootParams, entry_va) == 24);
    assert!(offset_of!(ApBootParams, cpu_id) == 32);
    assert!(offset_of!(ApBootParams, apic_id) == 40);
};

static ONLINE_CPUS: AtomicUsize = AtomicUsize::new(1);
static AP_ONLINE_ACK: AtomicBool = AtomicBool::new(false);

/// Returns the number of CPUs currently online (BSP + booted APs).
#[inline]
pub fn online_cpus() -> usize {
    ONLINE_CPUS.load(Ordering::Acquire)
}

/// Rust entry point invoked on each secondary AP after `__ap_entry64_high`
/// switches `CR3` to the permanent kernel PML4 and loads the AP's kernel stack.
#[unsafe(no_mangle)]
extern "C" fn ap_rust_entry(cpu_id: usize, apic_id: u64) -> ! {
    let apic_id_u32 = apic_id as u32;

    // 1. Install this AP's private GDT + TSS (non-busy TSS descriptor + IST1 #DF stack),
    //    then program `IA32_GS_BASE` (must happen AFTER `gdt::init_for_cpu` reloads `gs`),
    //    then load the shared IDT.
    unsafe {
        gdt::init_for_cpu(cpu_id);
        percpu::init_for_cpu(cpu_id, apic_id_u32);
        idt::load();
    }

    // 2. Initialize this AP's private GSBASE-backed slab cache.
    KernelHeap::init_for_this_cpu();

    // 3. Enable this AP's Local APIC and arm its per-CPU preemption timer.
    if let Some(root) = get_interrupt_root() {
        root.enable_core(cpu_id);
    }
    kick_current_cpu();

    // 4. Enable maskable interrupts so this AP handles timer IRQs and `cpu_messenger` IPIs.
    X86_64::enable_interrupts();

    // 5. Signal BSP that this AP is fully online.
    ONLINE_CPUS.fetch_add(1, Ordering::AcqRel);
    AP_ONLINE_ACK.store(true, Ordering::Release);

    info!(
        "CPU {} (APIC {}) online (GSBASE id={}, mode={})",
        cpu_id,
        apic::current_apic_id(),
        X86_64::id(),
        if apic::is_x2apic() { "x2APIC" } else { "xAPIC" },
    );

    // Park in interruptible `hlt` idle loop to service timer IRQs and IPIs.
    loop {
        cpu_ops::halt_once();
    }
}

/// Brings up all secondary APs discovered by ACPI MADT / Intel MP tables via
/// INIT-SIPI-SIPI and returns the total number of online CPUs.
pub fn boot_secondaries(kernel_pml4_pa: usize) -> usize {
    let topo = acpi::topology();
    if topo.cpu_count <= 1 {
        return 1;
    }

    let tramp_start = (&raw const __ap_trampoline_start).addr();
    let tramp_end = (&raw const __ap_trampoline_end).addr();
    let tramp_len = tramp_end - tramp_start;
    assert!(
        tramp_len <= PAGE_SIZE,
        "AP trampoline ({tramp_len} bytes) exceeds 4 KiB page"
    );

    // Copy the relocatable trampoline into physical 0x8000 via `PAGE_OFFSET`.
    let tramp_dst_va = PAGE_OFFSET + AP_TRAMPOLINE_PA;
    unsafe {
        ptr::copy_nonoverlapping(
            (&raw const __ap_trampoline_start),
            ptr::with_exposed_provenance_mut::<u8>(tramp_dst_va),
            tramp_len,
        );
    }

    let params_offset = unsafe { (&raw const __ap_trampoline_params_offset).read() };
    let params_va = tramp_dst_va + params_offset;
    let boot_pml4_pa = (&raw const __boot_pml4).addr() as u64;
    let entry_va = (__ap_entry64_high as *const ()).addr() as u64;

    let page_alloc = PAGE_ALLOC
        .get()
        .expect("PAGE_ALLOC must be initialized before SMP bring-up");

    for (cpu_id, &apic_id) in topo.apic_ids().iter().enumerate().skip(1) {
        let stack_phys = page_alloc
            .alloc_frames(AP_STACK_ORDER)
            .expect("Failed to allocate secondary AP kernel stack")
            .leak();
        let stack_top = stack_phys
            .map_via::<PageOffsetTranslator>()
            .end_address()
            .value() as u64;
        debug_assert!(stack_top.is_multiple_of(16));

        AP_ONLINE_ACK.store(false, Ordering::Release);
        unsafe {
            ptr::with_exposed_provenance_mut::<ApBootParams>(params_va).write_volatile(
                ApBootParams {
                    boot_pml4_pa,
                    kernel_pml4_pa: kernel_pml4_pa as u64,
                    stack_top,
                    entry_va,
                    cpu_id: cpu_id as u64,
                    apic_id: apic_id as u64,
                },
            );
        }
        fence(Ordering::SeqCst);

        // Intel SDM INIT-SIPI-SIPI sequence.
        apic::send_init_ipi(apic_id);
        x86_64_apic::delay_us(2_000);

        apic::send_sipi(apic_id, AP_TRAMPOLINE_VECTOR);

        // Wait up to 2 ms before issuing the standard second SIPI retry.
        let mut booted = wait_for_ap_ack(2_000);
        if !booted {
            apic::send_sipi(apic_id, AP_TRAMPOLINE_VECTOR);
            booted = wait_for_ap_ack(100_000);
        }

        if !booted {
            warn!("Timed out waiting for AP cpu_id={cpu_id} (APIC {apic_id})");
        }
    }

    online_cpus()
}

fn wait_for_ap_ack(timeout_us: u64) -> bool {
    let freq = x86_64_apic::tsc_freq_hz();
    let deadline_ticks = ((freq as u128 * timeout_us as u128) / 1_000_000) as u64;
    let start = cpu_ops::rdtsc();
    while !AP_ONLINE_ACK.load(Ordering::Acquire) {
        if cpu_ops::rdtsc().wrapping_sub(start) >= deadline_ticks {
            return false;
        }
        cpu_ops::pause();
    }
    true
}

// ---------------------------------------------------------------------------
// Cross-CPU IPI + Timer live self-test
// ---------------------------------------------------------------------------

static IPI_PING_WOKEN: AtomicBool = AtomicBool::new(false);
static IPI_PING_CPU: AtomicUsize = AtomicUsize::new(usize::MAX);

fn make_ipi_ping_waker() -> Waker {
    unsafe fn clone_fn(data: *const ()) -> RawWaker {
        RawWaker::new(data, &VTABLE)
    }
    unsafe fn wake_fn(_data: *const ()) {
        IPI_PING_CPU.store(X86_64::id(), Ordering::Release);
        IPI_PING_WOKEN.store(true, Ordering::Release);
    }
    unsafe fn drop_fn(_data: *const ()) {}

    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone_fn, wake_fn, wake_fn, drop_fn);
    unsafe { Waker::from_raw(RawWaker::new(ptr::null(), &VTABLE)) }
}

/// Verifies live SMP bring-up, per-CPU Local APIC timer interrupts, and
/// cross-CPU `cpu_messenger` IPI round-trips across all online APs.
pub fn verify_smp_timer_and_ipis() {
    let expected = X86_64::cpu_count();
    let online = online_cpus();
    assert_eq!(
        online, expected,
        "Expected {expected} online CPUs, got {online}"
    );

    // 1. Wait until BSP and all online APs have serviced at least one APIC timer IRQ.
    let deadline_ticks = x86_64_apic::tsc_freq_hz() / 2; // 500 ms upper bound
    let start = cpu_ops::rdtsc();
    loop {
        let all_ticked = (0..online).all(|cpu| {
            percpu::cpu_local(cpu)
                .map(|c| c.timer_irqs.load(Ordering::Relaxed) > 0)
                .unwrap_or(false)
        });
        if all_ticked {
            break;
        }
        assert!(
            cpu_ops::rdtsc().wrapping_sub(start) < deadline_ticks,
            "Timed out waiting for Local APIC timer interrupts on all {online} CPUs"
        );
        cpu_ops::halt_once();
    }

    let uptime = timer::uptime();
    assert!(
        uptime > Duration::ZERO,
        "SysTimer uptime did not advance after timer ticks"
    );

    // 2. Verify cross-CPU `cpu_messenger` IPI round-trip to every secondary AP.
    let mut ipi_ok = 0usize;
    for target_cpu in 1..online {
        IPI_PING_WOKEN.store(false, Ordering::Release);
        IPI_PING_CPU.store(usize::MAX, Ordering::Release);

        message_cpu(
            CpuId::from_value(target_cpu),
            Message::WakeupTask(make_ipi_ping_waker()),
        )
        .expect("Failed to enqueue cpu_messenger IPI");

        let ping_start = cpu_ops::rdtsc();
        let ping_timeout = x86_64_apic::tsc_freq_hz() / 5; // 200 ms
        while !IPI_PING_WOKEN.load(Ordering::Acquire) {
            assert!(
                cpu_ops::rdtsc().wrapping_sub(ping_start) < ping_timeout,
                "Timed out waiting for cpu_messenger IPI round-trip from CPU {target_cpu}"
            );
            cpu_ops::pause();
        }

        let handler_cpu = IPI_PING_CPU.load(Ordering::Acquire);
        assert_eq!(
            handler_cpu, target_cpu,
            "IPI targeted CPU {target_cpu} but handler ran on CPU {handler_cpu}"
        );
        ipi_ok += 1;
    }

    let total_timer_irqs: u64 = (0..online)
        .filter_map(|cpu| percpu::cpu_local(cpu).map(|c| c.timer_irqs.load(Ordering::Relaxed)))
        .sum();
    let total_ipi_irqs: u64 = (0..online)
        .filter_map(|cpu| percpu::cpu_local(cpu).map(|c| c.ipi_irqs.load(Ordering::Relaxed)))
        .sum();

    info!(
        "x86_64 SMP + APIC verification PASSED: {online}/{expected} CPUs online, timer_irqs={total_timer_irqs} (uptime={}ms), cpu_messenger IPI round-trips={ipi_ok}/{} (ipi_irqs={total_ipi_irqs})",
        uptime.as_millis(),
        online.saturating_sub(1),
    );
}
