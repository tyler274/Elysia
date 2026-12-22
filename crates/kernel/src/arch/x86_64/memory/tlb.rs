//! x86_64 TLB invalidation (`invlpg`, `CR3` reload) and lock-free SMP TLB
//! shootdown IPIs implementing `elysia_lib::memory::paging::TLBInvalidator`.

#![deny(clippy::undocumented_unsafe_blocks)]

use core::{
    arch::asm,
    sync::atomic::{Ordering, fence},
};

use elysia_lib::memory::paging::{TLBInvalidator, TranslationChange};

use crate::arch::x86_64::{acpi, apic, cpu_ops, percpu};

/// Local-CPU x86_64 TLB invalidator.
///
/// Uses `invlpg` for leaf 4 KiB / 2 MiB / 1 GiB entries and falls back to a
/// full `CR3` reload when an entire upper-level page table subtree is cleared.
/// Cross-CPU user address space invalidation is coordinated via
/// [`shootdown_address_space`].
pub struct LocalTlbInvalidator;

impl LocalTlbInvalidator {
    pub const fn new() -> Self {
        Self
    }
}

impl TLBInvalidator for LocalTlbInvalidator {
    fn prepare(&self, _change: &TranslationChange) {
        // x86_64 TSO orders prior stores to child page tables ahead of the
        // link store; a compiler fence prevents instruction reordering.
        core::sync::atomic::compiler_fence(Ordering::Release);
    }

    fn invalidate(&self, change: &TranslationChange) {
        // Table-level changes (512 GiB PML4 entry) invalidate an entire subtree.
        if change.size >= (1usize << 39) {
            flush_all_local();
        } else {
            invlpg(change.va.value());
        }
    }

    fn publish(&self, _change: &TranslationChange) {
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// Invalidates the local TLB entry for the canonical virtual address `va`.
#[inline]
pub fn invlpg(va: usize) {
    // SAFETY: Ring-0 kernel context; `invlpg` safely invalidates the TLB entry
    // for `va` without dereferencing memory or altering architectural state.
    unsafe {
        asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
    }
}

/// Flushes all non-global TLB entries on the current CPU using `INVPCID`
/// type 1 for PCID 0 when supported, falling back to a `CR3` reload.
#[inline]
pub fn flush_all_local() {
    if cpu_ops::invpcid_single_context(0) {
        return;
    }
    // SAFETY: Reloading `CR3` with its current value preserves the active page
    // tables while flushing all non-global TLB entries in Ring 0.
    unsafe {
        asm!(
            "mov {tmp}, cr3",
            "mov cr3, {tmp}",
            tmp = out(reg) _,
            options(nostack, preserves_flags),
        );
    }
}

/// Reads the current physical PML4 root address from `CR3` (4 KiB page-aligned).
#[inline]
pub fn read_cr3() -> usize {
    let cr3: usize;
    // SAFETY: Reading `CR3` in Ring 0 has no side effects on memory, stack, or flags.
    unsafe {
        asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack, preserves_flags));
    }
    cr3 & !0xFFF
}

/// Loads `cr3_pa` as the active PML4 root on the current CPU.
///
/// # Safety
/// `cr3_pa` must be a valid 4 KiB-aligned physical address of a PML4 table
/// containing the active higher-half kernel mappings.
#[inline]
pub unsafe fn write_cr3(cr3_pa: usize) {
    // SAFETY: Caller guarantees `cr3_pa` points to a valid PML4 table with
    // active kernel mappings.
    unsafe {
        asm!("mov cr3, {}", in(reg) cr3_pa, options(nostack, preserves_flags));
    }
}

/// Switches `CR3` to `cr3_pa` while publishing the active user PML4 for SMP
/// TLB shootdown tracking and acknowledging any pending flush satisfied by the
/// hardware `CR3` reload.
///
/// # Safety
/// `cr3_pa` must be a valid page-aligned PML4 containing the higher-half kernel
/// mappings.
#[inline]
pub unsafe fn switch_cr3(cr3_pa: usize, is_user: bool) {
    if !percpu::is_initialized() {
        // SAFETY: Forwarded precondition from `switch_cr3`.
        unsafe { write_cr3(cr3_pa) };
        return;
    }

    let local = percpu::current();
    let target_pml4 = if is_user { cr3_pa as u64 } else { 0 };
    // Publish the new active PML4 before loading `CR3` so any concurrent
    // shootdown targeting `cr3_pa` from this point onward notifies us.
    local.active_pml4.store(target_pml4, Ordering::SeqCst);
    let req = local.tlb_req.load(Ordering::Acquire);
    // SAFETY: Forwarded precondition from `switch_cr3`.
    unsafe { write_cr3(cr3_pa) };
    // Reloading `CR3` flushed all non-global TLB entries as of `req`.
    local.tlb_ack.store(req, Ordering::Release);
}

/// Flushes the local TLB if another CPU has posted a pending shootdown request.
#[inline]
pub fn flush_if_pending() {
    if !percpu::is_initialized() {
        return;
    }
    let local = percpu::current();
    let target = local.tlb_req.load(Ordering::Acquire);
    if local.tlb_ack.load(Ordering::Relaxed) != target {
        flush_all_local();
        local.tlb_ack.store(target, Ordering::Release);
    }
}

/// Lock-free IDT handler for [`apic::APIC_TLB_SHOOTDOWN_VECTOR`] (`0xF1`).
///
/// Flushes all non-global TLB entries until every shootdown request posted to
/// this CPU has been acknowledged. Acquires no locks and allocates no memory.
#[inline]
pub fn handle_shootdown_ipi() {
    if !percpu::is_initialized() {
        flush_all_local();
        return;
    }
    let local = percpu::current();
    loop {
        let target = local.tlb_req.load(Ordering::Acquire);
        if local.tlb_ack.load(Ordering::Relaxed) == target {
            break;
        }
        flush_all_local();
        local.tlb_ack.store(target, Ordering::Release);
    }
}

/// Marks the current CPU as executing in Ring 0 (`IF=0`) and drains any
/// pending cross-CPU TLB flush before kernel code or `uaccess` runs.
#[inline]
pub fn enter_kernel() {
    if !percpu::is_initialized() {
        return;
    }
    let local = percpu::current();
    local.in_kernel.store(true, Ordering::SeqCst);
    flush_if_pending();
}

/// Dekker-synchronized Ring-0 -> Ring-3 transition barrier.
///
/// Guarantees that before the next Ring-3 instruction executes on this CPU:
/// - All TLB shootdowns requested while we were in Ring 0 have been flushed, and
/// - Any shootdown initiated concurrently with our return either causes us to
///   loop and flush here or observes `in_kernel == false` and latches an
///   `APIC_TLB_SHOOTDOWN_VECTOR` IPI that fires immediately upon `iretq`/`sysretq`.
#[inline]
pub fn prepare_return_to_userspace() {
    if !percpu::is_initialized() {
        return;
    }
    cpu_ops::disable_interrupts();
    let local = percpu::current();
    loop {
        flush_if_pending();
        local.in_kernel.store(false, Ordering::SeqCst);
        if local.tlb_req.load(Ordering::SeqCst) == local.tlb_ack.load(Ordering::Relaxed) {
            break;
        }
        local.in_kernel.store(true, Ordering::SeqCst);
    }
}

/// Broadcasts a deadlock-free SMP TLB shootdown to all other CPUs currently
/// executing with `CR3 == pml4_pa`.
///
/// Safe to call while holding IRQ-disabled spinlocks (such as `ProcVM`):
/// - Remote CPUs executing in Ring 3 (`in_kernel == false`, `IF=1`) receive a
///   lock-free `APIC_TLB_SHOOTDOWN_VECTOR` IPI and are awaited until they
///   acknowledge the flush, enter Ring 0, or switch `CR3`.
/// - Remote CPUs executing in Ring 0 (`in_kernel == true`, `IF=0`) have their
///   `tlb_req` counter incremented without spinning on them (preventing ABBA
///   deadlocks with `SpinLockIrq`); they drain the flush before any `uaccess`
///   and before returning to Ring 3 via [`prepare_return_to_userspace`].
pub fn shootdown_address_space(pml4_pa: usize) {
    let cpu_count = acpi::cpu_count();
    if cpu_count <= 1 || !percpu::is_initialized() {
        return;
    }

    // Ensure all prior PTE writes are globally visible before inspecting remote CPUs.
    fence(Ordering::SeqCst);

    let my_cpu = percpu::current_cpu_id();
    let target_pml4 = pml4_pa as u64;
    let mut targets = [(0usize, 0u64); percpu::MAX_CPUS];
    let mut num_targets = 0usize;

    for cpu_id in 0..cpu_count {
        if cpu_id == my_cpu {
            continue;
        }
        let Some(remote) = percpu::cpu_local(cpu_id) else {
            continue;
        };
        if remote.active_pml4.load(Ordering::SeqCst) != target_pml4 {
            continue;
        }

        let req = remote.tlb_req.fetch_add(1, Ordering::SeqCst) + 1;

        if !remote.in_kernel.load(Ordering::SeqCst)
            && let Some(apic_id) = acpi::topology().apic_id_for_cpu(cpu_id)
        {
            apic::send_fixed_ipi(apic_id, apic::APIC_TLB_SHOOTDOWN_VECTOR);
            targets[num_targets] = (cpu_id, req);
            num_targets += 1;
        }
    }

    for &(cpu_id, req) in &targets[..num_targets] {
        let Some(remote) = percpu::cpu_local(cpu_id) else {
            continue;
        };
        while remote.tlb_ack.load(Ordering::Acquire) < req
            && !remote.in_kernel.load(Ordering::Acquire)
            && remote.active_pml4.load(Ordering::Acquire) == target_pml4
        {
            cpu_ops::pause();
        }
    }
}
