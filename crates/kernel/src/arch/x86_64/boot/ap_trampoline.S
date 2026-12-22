/*
 * x86_64 SMP Application Processor (AP) 16-bit -> 32-bit -> 64-bit trampoline.
 *
 * Linked into `.rodata` as position-independent bytes (zero relocations) and
 * copied at runtime to physical address `AP_TRAMP_BASE = 0x8000` (SIPI vector 0x08).
 *
 * Transition sequence:
 *   1. Real mode (0x8000): load temporary flat GDT, enable CR0.PE, far-jump to 32-bit.
 *   2. 32-bit protected mode: load BSP's `__boot_pml4` (maps identity 0..1 GiB AND
 *      higher-half kernel image), enable PAE + LME + NXE + PG + WP, far-jump to 64-bit.
 *   3. 64-bit low mode: read `ApBootParams` into registers and jump to higher-half
 *      `__ap_entry64_high` (mapped identically by both `__boot_pml4` and `kernel_pml4`).
 *   4. `__ap_entry64_high`: switch `CR3` to permanent `kernel_pml4` (which maps
 *      `PAGE_OFFSET`), install per-AP stack pointer, and call `ap_rust_entry(cpu_id, apic_id)`.
 */

.set AP_TRAMP_BASE, 0x8000

.section .rodata, "a", @progbits
.p2align 4
.global __ap_trampoline_start
.global __ap_trampoline_end
.global __ap_trampoline_params_offset

__ap_trampoline_start:
.code16
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss

    /* Load 32/64-bit temporary GDT at linear 0x8000 + offset. */
    lgdtl (AP_TRAMP_BASE + (__ap_gdt_desc - __ap_trampoline_start))

    /* Enable Protected Mode (CR0.PE = bit 0). */
    movl %cr0, %eax
    orl  $1, %eax
    movl %eax, %cr0

    /* Far jump into 32-bit protected mode (selector 0x08). */
    ljmpl $0x08, $(AP_TRAMP_BASE + (__ap_entry32 - __ap_trampoline_start))

.code32
.p2align 4
__ap_entry32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs

    /* Load bootstrap PML4 physical address from ApBootParams[0]. */
    movl $(AP_TRAMP_BASE + (__ap_params - __ap_trampoline_start)), %ebx
    movl 0(%ebx), %eax
    movl %eax, %cr3

    /* Enable PAE (CR4.PAE = bit 5). */
    movl %cr4, %eax
    orl  $(1 << 5), %eax
    movl %eax, %cr4

    /* Enable Long Mode (IA32_EFER.LME = bit 8) and NXE (bit 11). */
    movl $0xc0000080, %ecx
    rdmsr
    orl  $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16). */
    movl %cr0, %eax
    orl  $((1 << 31) | (1 << 16)), %eax
    movl %eax, %cr0

    /* Far jump into 64-bit long mode (selector 0x18). */
    ljmpl $0x18, $(AP_TRAMP_BASE + (__ap_entry64 - __ap_trampoline_start))

.code64
.p2align 4
__ap_entry64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorw %ax, %ax
    movw %ax, %fs
    movw %ax, %gs

    movl $(AP_TRAMP_BASE + (__ap_params - __ap_trampoline_start)), %ebx
    movq  8(%rbx), %rdx   /* kernel_pml4_pa */
    movq 16(%rbx), %rcx   /* ap_stack_top (PAGE_OFFSET VA) */
    movq 24(%rbx), %rax   /* higher-half __ap_entry64_high VA */
    movq 32(%rbx), %rdi   /* logical cpu_id */
    movq 40(%rbx), %rsi   /* hardware apic_id */
    jmp  *%rax

.p2align 4
__ap_gdt:
    .quad 0x0000000000000000    /* 0x00: null */
    .quad 0x00cf9a000000ffff    /* 0x08: 32-bit flat code (D=1, L=0, P=1, RX) */
    .quad 0x00cf92000000ffff    /* 0x10: 32/64-bit flat data (P=1, RW) */
    .quad 0x00af9a000000ffff    /* 0x18: 64-bit code (L=1, P=1, RX) */
__ap_gdt_end:

__ap_gdt_desc:
    .word __ap_gdt_end - __ap_gdt - 1
    .long AP_TRAMP_BASE + (__ap_gdt - __ap_trampoline_start)

.p2align 4
__ap_params:
    .quad 0  /* +0:  boot_pml4_pa */
    .quad 0  /* +8:  kernel_pml4_pa */
    .quad 0  /* +16: stack_top */
    .quad 0  /* +24: entry_va (__ap_entry64_high) */
    .quad 0  /* +32: cpu_id */
    .quad 0  /* +40: apic_id */
__ap_trampoline_end:

.p2align 3
__ap_trampoline_params_offset:
    .quad (__ap_params - __ap_trampoline_start)

.section .text, "ax", @progbits
.code64
.p2align 4
.global __ap_entry64_high
__ap_entry64_high:
    /* Switch CR3 from __boot_pml4 to permanent libkernel PML4 (maps PAGE_OFFSET). */
    movq %rdx, %cr3
    /* Switch to the AP's allocated higher-half kernel stack (16-byte aligned),
       and pass stack_top as the 3rd SysV argument (%rdx) to ap_rust_entry. */
    movq %rcx, %rsp
    movq %rcx, %rdx
    xorq %rbp, %rbp
    call ap_rust_entry

1:
    cli
    hlt
    jmp 1b
