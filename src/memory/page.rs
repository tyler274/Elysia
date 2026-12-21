use super::{PAGE_ALLOC, PageOffsetTranslator};
use crate::arch::ArchImpl;
use elysia_lib::memory::allocators::phys::PageAllocGetter;

pub struct PgAllocGetter {}

impl PageAllocGetter<ArchImpl> for PgAllocGetter {
    fn global_page_alloc() -> &'static elysia_lib::memory::allocators::phys::FrameAllocator<ArchImpl>
    {
        PAGE_ALLOC.get().unwrap()
    }
}

pub type ClaimedPage =
    elysia_lib::memory::claimed_page::ClaimedPage<ArchImpl, PgAllocGetter, PageOffsetTranslator>;
