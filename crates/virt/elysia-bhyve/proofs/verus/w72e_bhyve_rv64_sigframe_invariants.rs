use vstd::prelude::*;

verus! {

/// Unbounded safety invariants for Wave 72 Track 72E (`DAB-114`, `DAB-1213`):
/// `elysia-bhyve` PIO/MMIO exit bounds & poison rejection, and
/// `elysia-riscv64-virt` Sv39/PLIC/`rt_sigframe` invariants.
pub mod w72e_bhyve_rv64_sigframe_invariants {
    use vstd::prelude::*;

    pub spec const MMIO_POISON_U32: nat = 0xFFFF_FFFF;
    pub spec const MMIO_POISON_U64: nat = 0xFFFF_FFFF_FFFF_FFFF;
    pub spec const MAX_PIO_COUNT: nat = 4096;
    pub spec const SV39_USER_VA_MAX: nat = 0x40_0000_0000;
    pub spec const FPSIMD_CTX_SIZE: nat = 528;
    pub spec const UCONTEXT_MIN_SIZE: nat = 128;
    pub spec const MAX_SIGFRAME_SIZE: nat = 16384;

    pub open spec fn valid_io_exit(size: nat, count: nat, offset: nat, run_size: nat) -> bool {
        (size == 1 || size == 2 || size == 4)
            && count >= 1
            && count <= MAX_PIO_COUNT
            && offset + size * count <= run_size
    }

    pub open spec fn valid_mmio_exit(
        phys_addr: nat,
        len: nat,
        win_start: nat,
        win_len: nat,
    ) -> bool {
        (len == 1 || len == 2 || len == 4 || len == 8)
            && win_len > 0
            && phys_addr >= win_start
            && phys_addr + len <= win_start + win_len
    }

    pub open spec fn valid_sigframe(
        frame_va: nat,
        frame_size: nat,
        saved_pc: nat,
        saved_sp: nat,
        user_limit: nat,
        has_fpsimd: bool,
        fp_off: nat,
        fp_size: nat,
    ) -> bool {
        frame_va > 0
            && frame_va % 16 == 0
            && frame_size >= UCONTEXT_MIN_SIZE
            && frame_size <= MAX_SIGFRAME_SIZE
            && frame_va + frame_size <= user_limit
            && user_limit <= SV39_USER_VA_MAX
            && saved_pc > 0
            && saved_pc % 2 == 0
            && saved_pc < user_limit
            && saved_sp > 0
            && saved_sp % 16 == 0
            && saved_sp < user_limit
            && (!has_fpsimd
                || (fp_off % 16 == 0
                    && fp_off >= UCONTEXT_MIN_SIZE
                    && fp_size == FPSIMD_CTX_SIZE
                    && fp_off + fp_size <= frame_size))
    }

    /// Proves that any accepted `KVM_EXIT_IO` spans strictly inside `run_size`.
    pub proof fn lemma_io_exit_in_bounds(size: nat, count: nat, offset: nat, run_size: nat)
        requires
            valid_io_exit(size, count, offset, run_size),
        ensures
            size * count >= 1,
            offset < offset + size * count,
            offset + size * count <= run_size,
    {
        assert(size * count >= 1) by (nonlinear_arith)
            requires
                size == 1 || size == 2 || size == 4,
                count >= 1;
    }

    /// Proves that any accepted `KVM_EXIT_MMIO` lies strictly inside the device window.
    pub proof fn lemma_mmio_exit_confined(
        phys_addr: nat,
        len: nat,
        win_start: nat,
        win_len: nat,
    )
        requires
            valid_mmio_exit(phys_addr, len, win_start, win_len),
        ensures
            win_start <= phys_addr,
            phys_addr + len <= win_start + win_len,
            phys_addr < phys_addr + len,
    {
    }

    /// Proves that poison sentinels are always distinct from accepted reads.
    pub proof fn lemma_poison_rejected(val: nat, is_u64: bool)
        requires
            is_u64 ==> val != MMIO_POISON_U64,
            !is_u64 ==> val != MMIO_POISON_U32,
        ensures
            is_u64 ==> val < MMIO_POISON_U64 || val > MMIO_POISON_U64,
            !is_u64 ==> val < MMIO_POISON_U32 || val > MMIO_POISON_U32,
    {
    }

    /// Proves that any accepted `rt_sigframe` keeps frame, PC, SP, and optional
    /// `fpsimd_context` strictly aligned and canonical inside user VA space.
    pub proof fn lemma_sigframe_canonical_and_aligned(
        frame_va: nat,
        frame_size: nat,
        saved_pc: nat,
        saved_sp: nat,
        user_limit: nat,
        has_fpsimd: bool,
        fp_off: nat,
        fp_size: nat,
    )
        requires
            valid_sigframe(frame_va, frame_size, saved_pc, saved_sp, user_limit, has_fpsimd, fp_off, fp_size),
        ensures
            frame_va % 16 == 0,
            saved_pc < SV39_USER_VA_MAX,
            saved_sp < SV39_USER_VA_MAX,
            saved_sp % 16 == 0,
            has_fpsimd ==> (fp_off % 16 == 0 && fp_off + FPSIMD_CTX_SIZE <= frame_size),
    {
    }
}

fn main() {}

} // verus!
