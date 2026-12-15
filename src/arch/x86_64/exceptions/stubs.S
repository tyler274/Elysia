/*
 * x86_64 CPU exception entry stubs (vectors 0..31).
 *
 * Stack layout passed to `x86_64_exception_handler(frame: &mut X86_64ExceptionFrame)`:
 *   [rsp + 0x00] r15 .. [rsp + 0x70] rdi  (15 GPRs, 120 bytes)
 *   [rsp + 0x78] vector                   (u64)
 *   [rsp + 0x80] error_code               (u64, 0 if CPU does not push one)
 *   [rsp + 0x88] rip                      (CPU-pushed iretq frame)
 *   [rsp + 0x90] cs
 *   [rsp + 0x98] rflags
 *   [rsp + 0xa0] rsp
 *   [rsp + 0xa8] ss
 *
 * Total frame size = 22 * 8 = 176 bytes (16-byte aligned; CPU pushes 5 or 6
 * qwords from a 16-byte aligned RSP, stub normalizes to 7 qwords = 56 bytes,
 * then 15 GPR pushes = 120 bytes -> 176 bytes total, keeping RSP 16-byte
 * aligned on `call x86_64_exception_handler`).
 */

.section .text, "ax", @progbits
.code64

.macro EXC_NO_ERR vec
.p2align 4
__exc_stub_\vec:
    pushq $0
    pushq $\vec
    jmp __x86_64_exception_common
.endm

.macro EXC_WITH_ERR vec
.p2align 4
__exc_stub_\vec:
    pushq $\vec
    jmp __x86_64_exception_common
.endm

EXC_NO_ERR   0   /* #DE Divide Error */
EXC_NO_ERR   1   /* #DB Debug */
EXC_NO_ERR   2   /* NMI */
EXC_NO_ERR   3   /* #BP Breakpoint */
EXC_NO_ERR   4   /* #OF Overflow */
EXC_NO_ERR   5   /* #BR Bound Range Exceeded */
EXC_NO_ERR   6   /* #UD Invalid Opcode */
EXC_NO_ERR   7   /* #NM Device Not Available */
EXC_WITH_ERR 8   /* #DF Double Fault (IST1) */
EXC_NO_ERR   9   /* Coprocessor Segment Overrun */
EXC_WITH_ERR 10  /* #TS Invalid TSS */
EXC_WITH_ERR 11  /* #NP Segment Not Present */
EXC_WITH_ERR 12  /* #SS Stack-Segment Fault */
EXC_WITH_ERR 13  /* #GP General Protection Fault */
EXC_WITH_ERR 14  /* #PF Page Fault */
EXC_NO_ERR   15  /* Reserved */
EXC_NO_ERR   16  /* #MF x87 FPU Error */
EXC_WITH_ERR 17  /* #AC Alignment Check */
EXC_NO_ERR   18  /* #MC Machine Check */
EXC_NO_ERR   19  /* #XM SIMD Floating-Point */
EXC_NO_ERR   20  /* #VE Virtualization */
EXC_WITH_ERR 21  /* #CP Control Protection */
EXC_NO_ERR   22
EXC_NO_ERR   23
EXC_NO_ERR   24
EXC_NO_ERR   25
EXC_NO_ERR   26
EXC_NO_ERR   27
EXC_NO_ERR   28  /* #HV Hypervisor Injection */
EXC_WITH_ERR 29  /* #VC VMM Communication */
EXC_WITH_ERR 30  /* #SX Security Exception */
EXC_NO_ERR   31

/* Hardware IRQ stubs: IOAPIC external IRQs (32..47), APIC timer (236), IPI (240), spurious (255). */
EXC_NO_ERR   32
EXC_NO_ERR   33
EXC_NO_ERR   34
EXC_NO_ERR   35
EXC_NO_ERR   36
EXC_NO_ERR   37
EXC_NO_ERR   38
EXC_NO_ERR   39
EXC_NO_ERR   40
EXC_NO_ERR   41
EXC_NO_ERR   42
EXC_NO_ERR   43
EXC_NO_ERR   44
EXC_NO_ERR   45
EXC_NO_ERR   46
EXC_NO_ERR   47
EXC_NO_ERR   236 /* APIC Timer (0xEC) */
EXC_NO_ERR   240 /* Kernel IPI (0xF0) */
EXC_NO_ERR   255 /* APIC Spurious (0xFF) */

.p2align 4
__x86_64_exception_common:
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rax
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    /* Pass pointer to X86_64ExceptionFrame as first SysV ABI argument (RDI). */
    movq %rsp, %rdi
    /* Ensure 16-byte stack alignment prior to call (save original RSP in RBX). */
    movq %rsp, %rbx
    andq $-16, %rsp
    cld
    call x86_64_exception_handler
    movq %rbx, %rsp

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rax
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi

    /* Drop vector and error_code, then return from interrupt. */
    addq $16, %rsp
    iretq

.section .rodata, "a", @progbits
.p2align 3
.global __x86_64_exception_stub_table
__x86_64_exception_stub_table:
    .quad __exc_stub_0
    .quad __exc_stub_1
    .quad __exc_stub_2
    .quad __exc_stub_3
    .quad __exc_stub_4
    .quad __exc_stub_5
    .quad __exc_stub_6
    .quad __exc_stub_7
    .quad __exc_stub_8
    .quad __exc_stub_9
    .quad __exc_stub_10
    .quad __exc_stub_11
    .quad __exc_stub_12
    .quad __exc_stub_13
    .quad __exc_stub_14
    .quad __exc_stub_15
    .quad __exc_stub_16
    .quad __exc_stub_17
    .quad __exc_stub_18
    .quad __exc_stub_19
    .quad __exc_stub_20
    .quad __exc_stub_21
    .quad __exc_stub_22
    .quad __exc_stub_23
    .quad __exc_stub_24
    .quad __exc_stub_25
    .quad __exc_stub_26
    .quad __exc_stub_27
    .quad __exc_stub_28
    .quad __exc_stub_29
    .quad __exc_stub_30
    .quad __exc_stub_31

.p2align 3
.global __x86_64_irq_stub_table
__x86_64_irq_stub_table:
    .quad __exc_stub_32
    .quad __exc_stub_33
    .quad __exc_stub_34
    .quad __exc_stub_35
    .quad __exc_stub_36
    .quad __exc_stub_37
    .quad __exc_stub_38
    .quad __exc_stub_39
    .quad __exc_stub_40
    .quad __exc_stub_41
    .quad __exc_stub_42
    .quad __exc_stub_43
    .quad __exc_stub_44
    .quad __exc_stub_45
    .quad __exc_stub_46
    .quad __exc_stub_47

.p2align 3
.global __x86_64_apic_stub_table
__x86_64_apic_stub_table:
    .quad __exc_stub_236
    .quad __exc_stub_240
    .quad __exc_stub_255
