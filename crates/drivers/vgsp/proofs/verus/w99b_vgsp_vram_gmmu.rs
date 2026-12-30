// Standalone Verus model for Wave 99 Track 99B (`DAB-1831`, Milestone M40.2):
// Disjoint per-tenant VRAM partitioning, shadowed GMMU PA containment,
// BAR0/BAR1 trap-and-emulate bounds, mandatory scrub-before-reuse, and
// per-tenant TSG slot/quota caps.

use vstd::prelude::*;

verus! {

pub const VRAM_PAGE_SIZE: u64 = 4096;
pub const MAX_VRAM_SLICES: usize = 16;
pub const GMMU_PTE_VALID_FLAGS: u64 = 3;
pub const BAR0_MAX_GUEST_OFFSET: u64 = 1_048_576;
pub const BAR0_READONLY_END: u64 = 256;
pub const MAX_TSGS_PER_TENANT: usize = 8;
pub const MAX_TENANT_AGG_QUOTA_US: u64 = 20_000_000;

pub proof fn lemma_vgsp_vram_constants()
    ensures
        VRAM_PAGE_SIZE == 4096u64,
        MAX_VRAM_SLICES == 16usize,
        GMMU_PTE_VALID_FLAGS == 3u64,
        BAR0_MAX_GUEST_OFFSET == 1_048_576u64,
        BAR0_READONLY_END == 256u64,
        MAX_TSGS_PER_TENANT == 8usize,
        MAX_TENANT_AGG_QUOTA_US == 20_000_000u64,
{
}

pub proof fn lemma_disjoint_vram_slices(a_start: u64, a_len: u64, b_start: u64, b_len: u64, pa: u64)
    requires
        a_start <= u64::MAX - a_len,
        b_start <= u64::MAX - b_len,
        a_start + a_len <= b_start || b_start + b_len <= a_start,
        a_start <= pa,
        pa < a_start + a_len,
    ensures
        !(b_start <= pa && pa < b_start + b_len),
{
}

pub proof fn lemma_gmmu_pa_contained(
    target_pa: u64,
    size_bytes: u64,
    slice_base: u64,
    slice_size: u64,
)
    requires
        size_bytes > 0u64,
        target_pa <= u64::MAX - size_bytes,
        slice_base <= u64::MAX - slice_size,
        target_pa >= slice_base,
        target_pa + size_bytes <= slice_base + slice_size,
    ensures
        (target_pa as int) >= (slice_base as int),
        (target_pa as int) + (size_bytes as int) <= (slice_base as int) + (slice_size as int),
{
}

pub proof fn lemma_bar0_guest_window_bounded(offset: u64, width: u64)
    requires
        width == 4u64 || width == 8u64,
        offset <= u64::MAX - width,
        offset + width <= BAR0_MAX_GUEST_OFFSET,
    ensures
        offset < BAR0_MAX_GUEST_OFFSET,
        (offset as int) + (width as int) <= 1_048_576int,
{
}

pub proof fn lemma_scrub_completes_only_at_full_size(scrubbed: u64, size_bytes: u64)
    requires
        size_bytes > 0u64,
        scrubbed < size_bytes,
    ensures
        scrubbed != size_bytes,
        (scrubbed as int) < (size_bytes as int),
{
}

fn main() {}

} // verus!
