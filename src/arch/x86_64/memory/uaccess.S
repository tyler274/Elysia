/*
 * x86_64 fault-catching user memory copy routines with `.exception_fixups`.
 *
 * Calling convention (matched by `src/arch/x86_64/memory/uaccess.rs`):
 *   Inputs:
 *     %rdi = src pointer
 *     %rsi = dst pointer
 *     %rdx = current bytes_copied offset
 *     %rcx = total length / max buffer size
 *   Outputs:
 *     %rax = status (0 = Ok, 1 = AbortDenied / EFAULT, 2 = AbortDeferred)
 *     %rdi = deferred future data pointer (when %rax == 2)
 *     %rsi = deferred future vtable pointer (when %rax == 2)
 *     %rdx = updated bytes_copied offset
 *   Clobbers: %r8, RFLAGS
 */

.section .text, "ax", @progbits
.code64

__x86_64_uaccess_begin:

.p2align 4
.global __x86_64_copy_from_user
.type __x86_64_copy_from_user, @function
__x86_64_copy_from_user:
    cmpq %rcx, %rdx
    je   1f
    movb (%rdi, %rdx, 1), %r8b
    movb %r8b, (%rsi, %rdx, 1)
    incq %rdx
    jmp  __x86_64_copy_from_user

.p2align 4
.global __x86_64_copy_from_user_halt_nul
.type __x86_64_copy_from_user_halt_nul, @function
__x86_64_copy_from_user_halt_nul:
    cmpq %rcx, %rdx
    je   1f
    movb (%rdi, %rdx, 1), %r8b
    movb %r8b, (%rsi, %rdx, 1)
    testb %r8b, %r8b
    je   1f
    incq %rdx
    jmp  __x86_64_copy_from_user_halt_nul

.p2align 4
.global __x86_64_copy_to_user
.type __x86_64_copy_to_user, @function
__x86_64_copy_to_user:
    cmpq %rcx, %rdx
    je   1f
    movb (%rdi, %rdx, 1), %r8b
    movb %r8b, (%rsi, %rdx, 1)
    incq %rdx
    jmp  __x86_64_copy_to_user

1:
    xorl %eax, %eax
__x86_64_uaccess_end:
__x86_64_uaccess_fixup:
    ret

.section .exception_fixups, "a", @progbits
.p2align 3
.global __X86_64_UACCESS_FIXUP
__X86_64_UACCESS_FIXUP:
    .quad __x86_64_uaccess_begin
    .quad __x86_64_uaccess_end
    .quad __x86_64_uaccess_fixup
