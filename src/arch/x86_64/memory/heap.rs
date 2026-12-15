//! x86_64 kernel global heap allocator wired to `libkernel`'s slab allocator
//! with per-CPU `GSBASE`-backed slab caches.

use core::{
    ops::{Deref, DerefMut},
    sync::atomic::Ordering,
};

use libkernel::memory::allocators::slab::{
    allocator::SlabAllocator,
    cache::SlabCache,
    heap::{KHeap, SlabCacheStorage, SlabGetter},
};

use crate::{
    arch::{
        ArchImpl,
        x86_64::percpu::{self, IrqDisabled},
    },
    memory::{PageOffsetTranslator, page::PgAllocGetter},
    sync::OnceLock,
};

type SlabAlloc = SlabAllocator<ArchImpl, PgAllocGetter, PageOffsetTranslator>;

pub static SLAB_ALLOC: OnceLock<SlabAlloc> = OnceLock::new();

pub struct StaticSlabGetter;

impl SlabGetter<ArchImpl, PgAllocGetter, PageOffsetTranslator> for StaticSlabGetter {
    fn global_slab_alloc() -> &'static SlabAlloc {
        SLAB_ALLOC.get().unwrap()
    }
}

/// Zero-sized storage tag for `KHeap` backed by `IA32_GS_BASE`.
pub struct PerCpuCache;

/// RAII guard borrowing the current CPU's `SlabCache` with local IRQs masked
/// via `IrqDisabled` (`!Send`, `!Sync`).
pub struct PerCpuCacheGuard {
    _irq_guard: IrqDisabled,
}

impl PerCpuCacheGuard {
    fn get_ptr() -> *mut SlabCache {
        let cache = percpu::current().slab_cache.load(Ordering::Acquire);
        if cache.is_null() {
            panic!("Attempted to use alloc/free before x86_64 CPU heap initialization!");
        }
        cache
    }
}

impl SlabCacheStorage for PerCpuCache {
    fn store(ptr: *mut SlabCache) {
        percpu::current().slab_cache.store(ptr, Ordering::Release);
    }

    fn get() -> impl DerefMut<Target = SlabCache> {
        PerCpuCacheGuard {
            _irq_guard: IrqDisabled::new(),
        }
    }
}

impl Deref for PerCpuCacheGuard {
    type Target = SlabCache;

    fn deref(&self) -> &Self::Target {
        // SAFETY: Interrupts are masked via `_irq_guard` and each CPU owns its own `SlabCache`.
        unsafe { &*Self::get_ptr() }
    }
}

impl DerefMut for PerCpuCacheGuard {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // SAFETY: Interrupts are masked via `_irq_guard` and each CPU owns its own `SlabCache`.
        unsafe { &mut *Self::get_ptr() }
    }
}

pub type KernelHeap =
    KHeap<ArchImpl, PerCpuCache, PgAllocGetter, PageOffsetTranslator, StaticSlabGetter>;

#[global_allocator]
static K_HEAP: KernelHeap = KernelHeap::new();
