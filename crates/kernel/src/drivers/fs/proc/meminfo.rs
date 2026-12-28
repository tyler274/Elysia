use crate::memory::PAGE_ALLOC;
use alloc::vec::Vec;
use elysia_lib::memory::PAGE_SIZE;

pub fn read_meminfo() -> Vec<u8> {
    let pa = PAGE_ALLOC.get().expect("PAGE_ALLOC must be initialised");
    proc_fmt::format_meminfo(pa.total_pages(), pa.free_pages(), PAGE_SIZE)
}
