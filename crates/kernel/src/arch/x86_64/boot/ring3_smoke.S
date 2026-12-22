/*
 * Position-independent x86_64 Ring-3 ELF64 userspace smoke test (zero relocations).
 *
 * Linked into `.rodata` and wrapped into a valid ELF64 `ET_EXEC` `EM_X86_64`
 * binary (`e_entry = 0x401000`, RW data page at `0x402000`) executed by Elysia's
 * real `kernel_exec` -> `exec_elf` loader in Firecracker.
 *
 * Tests exercised live in Ring 3:
 *   1. `write(1, ...)` to stdout (`/dev/console` -> COM1 UART)
 *   2. `getpid()` == 1
 *   3. `arch_prctl(ARCH_SET_FS / ARCH_GET_FS)` + direct `%fs:0` TLS load
 *   4. `mmap` anonymous RW + `fork()` (migrated across SMP CPUs) + CoW `#PF` + `wait4()`
 *   5. Bad-pointer `EFAULT` on both unmapped lower-half VA and kernel higher-half VA
 *   6. `rt_sigaction(SIGUSR1)` + `kill(1, SIGUSR1)` + Ring-3 handler + `rt_sigreturn`
 *   7. `exit_group(0)` -> `CURIE_FC_EXIT=0`
 */

.set DATA_TLS_SLOT,   0x402100
.set DATA_FS_OUT,     0x402108
.set DATA_WAIT_STAT,  0x402200
.set DATA_SIGACT,     0x402300
.set DATA_SIG_NUM,    0x402400
.set DATA_SIG_SEEN,   0x402408

.set SYS_WRITE,        1
.set SYS_MMAP,         9
.set SYS_RT_SIGACTION, 13
.set SYS_RT_SIGRETURN, 15
.set SYS_GETPID,       39
.set SYS_FORK,         57
.set SYS_WAIT4,        61
.set SYS_KILL,         62
.set SYS_ARCH_PRCTL,   158
.set SYS_EXIT_GROUP,   231

.set ARCH_SET_FS,      0x1002
.set ARCH_GET_FS,      0x1003
.set SIGUSR1,          10
.set SA_RESTORER,      0x04000000
.set NEG_EFAULT,       -14

.section .rodata, "a", @progbits
.p2align 4
.global __ring3_smoke_start
.global __ring3_smoke_end

__ring3_smoke_start:
.code64
    /* 1. write(1, msg_start, len) */
    movl $SYS_WRITE, %eax
    movl $1, %edi
    leaq __r3_msg_start(%rip), %rsi
    movl $(__r3_msg_start_end - __r3_msg_start), %edx
    syscall
    cmpq $(__r3_msg_start_end - __r3_msg_start), %rax
    jne  __r3_fail_1

    /* 2. getpid() == 1 */
    movl $SYS_GETPID, %eax
    syscall
    cmpq $1, %rax
    jne  __r3_fail_2

    /* 3. arch_prctl(ARCH_SET_FS, DATA_TLS_SLOT) + %fs:0 load + ARCH_GET_FS */
    movabsq $0x1337c0debeefcafe, %rbx
    movl $DATA_TLS_SLOT, %eax
    movq %rbx, (%rax)

    movl $SYS_ARCH_PRCTL, %eax
    movl $ARCH_SET_FS, %edi
    movl $DATA_TLS_SLOT, %esi
    syscall
    testq %rax, %rax
    jnz  __r3_fail_3

    movq %fs:0, %rcx
    cmpq %rbx, %rcx
    jne  __r3_fail_3

    movl $SYS_ARCH_PRCTL, %eax
    movl $ARCH_GET_FS, %edi
    movl $DATA_FS_OUT, %esi
    syscall
    testq %rax, %rax
    jnz  __r3_fail_3
    movl $DATA_FS_OUT, %eax
    cmpq $DATA_TLS_SLOT, (%rax)
    jne  __r3_fail_3

    /* 4. mmap(NULL, 4096, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) */
    movl $SYS_MMAP, %eax
    xorl %edi, %edi
    movl $4096, %esi
    movl $3, %edx
    movl $0x22, %r10d
    movq $-1, %r8
    xorl %r9d, %r9d
    syscall
    cmpq $0, %rax
    jle  __r3_fail_4
    movq %rax, %r12                 /* r12 = shared/CoW page VA */

    movabsq $0x1122334455667788, %r14
    movq %r14, (%r12)               /* Demand-page fault allocates physical page */

    /* fork() */
    movl $SYS_FORK, %eax
    syscall
    cmpq $0, %rax
    jl   __r3_fail_4
    jnz  __r3_parent

    /* --- Forked child (runs in Ring 3, may migrate to secondary SMP AP!) --- */
    cmpq %r14, (%r12)
    jne  __r3_child_fail
    movabsq $0xcafebabedeadbeef, %r15
    movq %r15, (%r12)               /* Triggers real Copy-on-Write #PF! */
    cmpq %r15, (%r12)
    jne  __r3_child_fail
    movl $SYS_EXIT_GROUP, %eax
    movl $42, %edi
    syscall
__r3_child_fail:
    movl $SYS_EXIT_GROUP, %eax
    movl $99, %edi
    syscall

__r3_parent:
    movq %rax, %r13                 /* r13 = child PID */
    /* wait4(child_pid, &status, 0, NULL) */
    movl $SYS_WAIT4, %eax
    movq %r13, %rdi
    movl $DATA_WAIT_STAT, %esi
    xorl %edx, %edx
    xorl %r10d, %r10d
    syscall
    cmpq %r13, %rax
    jne  __r3_fail_5
    movl $DATA_WAIT_STAT, %eax
    movl (%rax), %ecx
    cmpl $(42 << 8), %ecx
    jne  __r3_fail_5
    /* Verify CoW preserved parent's original sentinel value. */
    cmpq %r14, (%r12)
    jne  __r3_fail_5

    /* 5. Bad-pointer EFAULT: unmapped lower-half VA AND kernel higher-half VA */
    movl $SYS_WRITE, %eax
    movl $1, %edi
    movabsq $0x00000000dead0000, %rsi
    movl $16, %edx
    syscall
    cmpq $NEG_EFAULT, %rax
    jne  __r3_fail_6

    movl $SYS_WRITE, %eax
    movl $1, %edi
    movabsq $0xffff888000000000, %rsi
    movl $16, %edx
    syscall
    cmpq $NEG_EFAULT, %rax
    jne  __r3_fail_6

    /* 6. rt_sigaction(SIGUSR1, &sa, NULL, 8) + kill(1, SIGUSR1) + rt_sigreturn */
    movl $DATA_SIGACT, %eax
    leaq __r3_sig_handler(%rip), %rcx
    movq %rcx, 0(%rax)              /* sa_sigaction */
    movq $SA_RESTORER, 8(%rax)      /* sa_flags */
    leaq __r3_sig_restorer(%rip), %rcx
    movq %rcx, 16(%rax)             /* sa_restorer */
    movq $0, 24(%rax)               /* sa_mask */

    movl $SYS_RT_SIGACTION, %eax
    movl $SIGUSR1, %edi
    movl $DATA_SIGACT, %esi
    xorl %edx, %edx
    movl $8, %r10d
    syscall
    testq %rax, %rax
    jnz  __r3_fail_7

    movl $SYS_KILL, %eax
    movl $1, %edi
    movl $SIGUSR1, %esi
    syscall
    testq %rax, %rax
    jnz  __r3_fail_7

    /* Verify signal handler ran and `rt_sigreturn` resumed cleanly right here! */
    movl $DATA_SIG_NUM, %eax
    cmpq $SIGUSR1, (%rax)
    jne  __r3_fail_7
    movl $DATA_SIG_SEEN, %eax
    cmpq $1, (%rax)
    jne  __r3_fail_7

    /* 7. Print final pass summary and exit_group(0) */
    movl $SYS_WRITE, %eax
    movl $1, %edi
    leaq __r3_msg_pass(%rip), %rsi
    movl $(__r3_msg_pass_end - __r3_msg_pass), %edx
    syscall

    movl $SYS_EXIT_GROUP, %eax
    xorl %edi, %edi
    syscall
    ud2

.p2align 4
__r3_sig_handler:
    /* RDI = signum (SIGUSR1 = 10) */
    movl $DATA_SIG_NUM, %eax
    movq %rdi, (%rax)
    movl $DATA_SIG_SEEN, %eax
    movq $1, (%rax)
    ret

.p2align 4
__r3_sig_restorer:
    movl $SYS_RT_SIGRETURN, %eax
    syscall
    ud2

__r3_fail_1:
    movl $11, %edi
    jmp  __r3_fail_common
__r3_fail_2:
    movl $12, %edi
    jmp  __r3_fail_common
__r3_fail_3:
    movl $13, %edi
    jmp  __r3_fail_common
__r3_fail_4:
    movl $14, %edi
    jmp  __r3_fail_common
__r3_fail_5:
    movl $15, %edi
    jmp  __r3_fail_common
__r3_fail_6:
    movl $16, %edi
    jmp  __r3_fail_common
__r3_fail_7:
    movl $17, %edi
__r3_fail_common:
    pushq %rdi
    movl $SYS_WRITE, %eax
    movl $1, %edi
    leaq __r3_msg_fail(%rip), %rsi
    movl $(__r3_msg_fail_end - __r3_msg_fail), %edx
    syscall
    popq %rdi
    movl $SYS_EXIT_GROUP, %eax
    syscall
    ud2

__r3_msg_start:
    .ascii "[ring3-smoke] Ring-3 x86_64 ELF64 init online (SYSCALL/SYSRET active)\n"
__r3_msg_start_end:

__r3_msg_pass:
    .ascii "[ring3-smoke] ALL TESTS PASSED: write, getpid, arch_prctl(FSBASE), mmap+CoW fork+wait4, EFAULT, SIGUSR1+rt_sigreturn\n"
__r3_msg_pass_end:

__r3_msg_fail:
    .ascii "[ring3-smoke] FAILED\n"
__r3_msg_fail_end:

__ring3_smoke_end:
