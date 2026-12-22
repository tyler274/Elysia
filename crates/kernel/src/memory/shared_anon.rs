use alloc::collections::{BTreeMap, btree_map::Entry};
use elysia_lib::{
    error::Result,
    memory::{PAGE_SIZE, page::PageFrame, proc_vm::vmarea::SharedAnonBacking},
};

use crate::sync::SpinLock;

use super::{PAGE_ALLOC, page::ClaimedPage};

/// Lazily allocated pages shared by all mappings of an anonymous or `memfd` backing.
///
/// The backing retains one canonical reference per page until its last mapping
/// is dropped. Each fault obtains an additional reference for its page table.
pub struct SharedAnon {
    pages: SpinLock<BTreeMap<usize, ClaimedPage>>,
}

impl SharedAnon {
    pub fn new() -> Self {
        Self {
            pages: SpinLock::new(BTreeMap::new()),
        }
    }

    /// Reads bytes starting at byte `offset` into `dst`; unallocated sparse
    /// pages read as zeroes.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) {
        let pages = self.pages.lock_save_irq();
        let mut cur = offset;
        let mut written = 0;
        while written < dst.len() {
            let page_off = cur & !(PAGE_SIZE - 1);
            let in_page = cur - page_off;
            let chunk = (PAGE_SIZE - in_page).min(dst.len() - written);
            if let Some(page) = pages.get(&page_off) {
                dst[written..written + chunk]
                    .copy_from_slice(&page.as_slice()[in_page..in_page + chunk]);
            } else {
                dst[written..written + chunk].fill(0);
            }
            cur += chunk;
            written += chunk;
        }
    }

    /// Writes `src` bytes starting at byte `offset`, allocating zeroed backing
    /// pages on demand.
    pub fn write_at(&self, offset: usize, src: &[u8]) -> Result<()> {
        let mut pages = self.pages.lock_save_irq();
        let mut cur = offset;
        let mut read = 0;
        while read < src.len() {
            let page_off = cur & !(PAGE_SIZE - 1);
            let in_page = cur - page_off;
            let chunk = (PAGE_SIZE - in_page).min(src.len() - read);
            let page = match pages.entry(page_off) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(ClaimedPage::alloc_zeroed()?),
            };
            page.as_slice_mut()[in_page..in_page + chunk].copy_from_slice(&src[read..read + chunk]);
            cur += chunk;
            read += chunk;
        }
        Ok(())
    }

    /// Truncates backing pages beyond `new_size` and zeroes the partial tail
    /// of the boundary page if `new_size` is not page-aligned.
    pub fn truncate(&self, new_size: usize) {
        let mut pages = self.pages.lock_save_irq();
        let keep_end = new_size.next_multiple_of(PAGE_SIZE);
        pages.retain(|&page_off, _| page_off < keep_end);
        let tail_in_page = new_size & (PAGE_SIZE - 1);
        if tail_in_page != 0 {
            let boundary_page = new_size & !(PAGE_SIZE - 1);
            if let Some(page) = pages.get_mut(&boundary_page) {
                page.as_slice_mut()[tail_in_page..].fill(0);
            }
        }
    }
}

impl Default for SharedAnon {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedAnonBacking for SharedAnon {
    fn claim_page(&self, offset: usize) -> Result<PageFrame> {
        // Faults hold the VM lock first: VM -> backing -> page allocator.
        let mut pages = self.pages.lock_save_irq();
        let page = match pages.entry(offset) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(ClaimedPage::alloc_zeroed()?),
        };

        // SAFETY: The canonical page is allocated and held alive under the
        // backing lock. This temporary allocation aliases its ownership, so it
        // must be leaked rather than dropped. Only clone() adds a reference;
        // that extra owned reference is transferred to the caller.
        let allocation = unsafe {
            PAGE_ALLOC
                .get()
                .unwrap()
                .alloc_from_region(page.pa().to_pfn().as_phys_range())
        };
        let claimed = allocation.clone().leak();
        allocation.leak();

        Ok(claimed.start_address().to_pfn())
    }
}
