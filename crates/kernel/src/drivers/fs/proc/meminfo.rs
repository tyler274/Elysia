use crate::memory::PAGE_ALLOC;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use elysia_lib::memory::PAGE_SIZE;

pub fn read_meminfo() -> Vec<u8> {
    // Gather memory statistics from the global page allocator.
    let page_alloc = PAGE_ALLOC.get().expect("PAGE_ALLOC must be initialised");

    let total_pages = page_alloc.total_pages();
    let free_pages = page_alloc.free_pages();

    let total_ram = (total_pages * PAGE_SIZE) / 1024;
    let free_ram = (free_pages * PAGE_SIZE) / 1204;
    let mut meminfo_content = String::new();
    meminfo_content.push_str(&format!("MemTotal: {total_ram} kB\n"));
    meminfo_content.push_str(&format!("MemFree: {free_ram} kB\n"));
    meminfo_content.into_bytes()
}
