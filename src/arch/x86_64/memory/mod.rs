//! x86_64 higher-half virtual memory layout and paging integration.

use elysia_lib::{
    arch::x86_64::memory::{UPPER_HALF_MIN, is_canonical_va},
    memory::{PAGE_MASK, address::VA},
};

pub mod address_space;
pub mod fault;
pub mod mmu;
pub mod tlb;
pub mod uaccess;

/// Direct physical memory map (linear map) base in the canonical higher half.
/// Mirrors Linux's x86_64 `PAGE_OFFSET` (PML4 index 273).
pub const PAGE_OFFSET: usize = 0xffff_8880_0000_0000;

/// MMIO virtual window base in the canonical higher half (PML4 index 402).
pub const MMIO_BASE: VA = VA::from_value(0xffff_c900_0000_0000);

/// Randomized guard-page kernel virtual address arena base (PML4 index 416),
/// strictly clear of the 512 GiB `MMIO_BASE` slot and kernel `IMAGE_BASE`.
pub const KVA_ARENA_BASE: VA = VA::from_value(0xffff_d000_0000_0000);

/// Virtual address span managed by the boot-time randomized KVA arena (512 MiB).
pub const KVA_ARENA_SIZE: usize = 512 * 1024 * 1024;

/// Kernel text/data higher-half image base (`-C code-model=kernel`, top 2 GiB).
pub const IMAGE_BASE: VA = VA::from_value(0xffff_ffff_8000_0000);

const _: () = {
    assert!(is_canonical_va(PAGE_OFFSET));
    assert!(is_canonical_va(MMIO_BASE.value()));
    assert!(is_canonical_va(KVA_ARENA_BASE.value()));
    assert!(is_canonical_va(KVA_ARENA_BASE.value() + KVA_ARENA_SIZE - 1));
    assert!(is_canonical_va(IMAGE_BASE.value()));
    assert!(PAGE_OFFSET >= UPPER_HALF_MIN);
    assert!(MMIO_BASE.value() > PAGE_OFFSET);
    assert!(KVA_ARENA_BASE.value() >= MMIO_BASE.value() + (1usize << 39));
    assert!(IMAGE_BASE.value() > KVA_ARENA_BASE.value() + KVA_ARENA_SIZE);
    assert!(PAGE_OFFSET & PAGE_MASK == 0);
    assert!(MMIO_BASE.value() & PAGE_MASK == 0);
    assert!(KVA_ARENA_BASE.value() & PAGE_MASK == 0);
    assert!(KVA_ARENA_SIZE & PAGE_MASK == 0);
    assert!(IMAGE_BASE.value() & PAGE_MASK == 0);
};
