//! Coherent DMA and scatter-gather buffers backed by Elysia's buddy
//! `FrameAllocator` and the `PAGE_OFFSET` direct linear mapping.
//!
//! The audited implementation lives in `elysia_ostd::dma`; this module binds it
//! to the kernel's global frame allocator and direct-map translator.

use crate::{
    arch::ArchImpl,
    memory::{PageOffsetTranslator, page::PgAllocGetter},
};

/// Physically contiguous, page-aligned, zeroed DMA buffer residing in the
/// kernel direct map (`PAGE_OFFSET`).
pub type DmaBuffer = elysia_ostd::dma::DmaBuffer<ArchImpl, PgAllocGetter, PageOffsetTranslator>;

/// Exclusively owned, zeroed, page-aligned single frame storing a `Pod` value
/// `V` in the kernel direct map (`PAGE_OFFSET`).
pub type TypedFrame<V> =
    elysia_ostd::typed_frame::TypedFrame<V, ArchImpl, PgAllocGetter, PageOffsetTranslator>;
