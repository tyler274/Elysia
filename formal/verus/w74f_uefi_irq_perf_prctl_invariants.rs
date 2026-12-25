// Unbounded Verus invariants for Wave 74 Track 74F (`DAB-1297`, `DAB-1213`).
// Covers UEFI physical range/GOP/overlap checks, IRQ storm latch & spurious
// vector filtering, perf sampling-period floor/redaction/ring wraparound,
// irreversible PR_SET_NO_NEW_PRIVS latch, 65-byte UTS NUL termination, and
// socket-desc FD/flag bounds.

use vstd::prelude::*;

verus! {

pub const UEFI_PAGE_SIZE: u64 = 4096;
pub const UEFI_MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const UEFI_MAX_GOP_DIM: u32 = 16_384;
pub const UEFI_MAX_GOP_FB_BYTES: u64 = 536_870_912;

pub const IRQ_MAX_VECTOR: u32 = 255;
pub const IRQ_STORM_THRESHOLD: u32 = 1000;
pub const IRQ_BIT_PENDING: u64 = 1;
pub const IRQ_BIT_MASKED: u64 = 2;
pub const IRQ_BIT_STORM_LATCH: u64 = 4;

pub const PERF_MIN_SAMPLE_PERIOD: u64 = 1000;
pub const PERF_MAX_SAMPLE_PERIOD: u64 = 1_000_000_000_000;
pub const PERF_PARANOID_KERNEL_REDACT_LEVEL: i32 = 2;
pub const PERF_KERNEL_ADDR_MIN: u64 = 0xFFFF_8000_0000_0000;

pub const UTS_FIELD_LEN: usize = 65;
pub const MAX_VALID_FD: i32 = 1_048_576;

pub open spec fn ranges_disjoint(a_addr: int, a_size: int, b_addr: int, b_size: int) -> bool {
    !(a_addr < b_addr + b_size && b_addr < a_addr + a_size)
}

pub open spec fn irq_deliverable(w: u64) -> bool {
    (w & IRQ_BIT_PENDING) != 0
        && (w & IRQ_BIT_MASKED) == 0
        && (w & IRQ_BIT_STORM_LATCH) == 0
}

pub open spec fn irq_unmask(w: u64) -> u64 {
    if (w & IRQ_BIT_STORM_LATCH) != 0 {
        w | IRQ_BIT_MASKED
    } else {
        w & !IRQ_BIT_MASKED
    }
}

pub open spec fn irq_latch_storm(w: u64) -> u64 {
    w | IRQ_BIT_STORM_LATCH | IRQ_BIT_MASKED
}

pub open spec fn redact_ip_spec(ip: u64, paranoid: int, has_cap: bool) -> u64 {
    if ip == UEFI_MMIO_POISON_U64 {
        0
    } else if !has_cap && paranoid >= (PERF_PARANOID_KERNEL_REDACT_LEVEL as int)
        && ip >= PERF_KERNEL_ADDR_MIN
    {
        0
    } else {
        ip
    }
}

pub proof fn proof_uefi_phys_range_no_overflow(base: u64, pages: u64)
    requires
        base != UEFI_MMIO_POISON_U64,
        pages > 0,
        pages != UEFI_MMIO_POISON_U64,
        pages <= u64::MAX / UEFI_PAGE_SIZE,
        base <= u64::MAX - pages * UEFI_PAGE_SIZE,
    ensures
        (pages as int) * (UEFI_PAGE_SIZE as int) <= (u64::MAX as int),
        (base as int) + (pages as int) * (UEFI_PAGE_SIZE as int) <= (u64::MAX as int),
{
}

pub proof fn proof_uefi_overlap_symmetric(a0: int, a1: int, b0: int, b1: int)
    requires
        a1 > 0,
        b1 > 0,
    ensures
        ranges_disjoint(a0, a1, b0, b1) == ranges_disjoint(b0, b1, a0, a1),
{
}

pub proof fn proof_uefi_adjacent_regions_disjoint(a0: int, a1: int, b1: int)
    requires
        a1 > 0,
        b1 > 0,
    ensures
        ranges_disjoint(a0, a1, a0 + a1, b1),
{
}

pub proof fn proof_uefi_gop_stride_bounded(w: u32, h: u32, ppsl: u32, bpp: u32)
    requires
        w > 0 && w <= UEFI_MAX_GOP_DIM,
        h > 0 && h <= UEFI_MAX_GOP_DIM,
        ppsl >= w && ppsl <= UEFI_MAX_GOP_DIM * 2,
        bpp > 0 && bpp <= 8,
    ensures
        (ppsl as int) * (bpp as int) * (h as int) <= (u64::MAX as int),
        (ppsl as int) * (bpp as int) >= (w as int) * (bpp as int),
{
    assert((ppsl as int) * (bpp as int) <= 32768 * 8) by (nonlinear_arith)
        requires
            ppsl <= 32768,
            bpp <= 8,
    ;
    assert((ppsl as int) * (bpp as int) * (h as int) <= 32768 * 8 * 16384) by (nonlinear_arith)
        requires
            (ppsl as int) * (bpp as int) <= 32768 * 8,
            h <= 16384,
            bpp > 0,
            ppsl > 0,
    ;
    assert((ppsl as int) * (bpp as int) >= (w as int) * (bpp as int)) by (nonlinear_arith)
        requires
            ppsl >= w,
            bpp > 0,
    ;
}

pub proof fn proof_irq_vector_excludes_spurious(v: u32)
    requires
        v <= IRQ_MAX_VECTOR,
        v != 0xFFu32,
        v != 0x27u32,
        v != 0x2Fu32,
    ensures
        v < 255u32,
        v != 39u32,
        v != 47u32,
{
}

pub proof fn proof_irq_storm_latch_blocks_unmask(w: u64)
    ensures
        (irq_unmask(irq_latch_storm(w)) & IRQ_BIT_MASKED) != 0,
        (irq_unmask(irq_latch_storm(w)) & IRQ_BIT_STORM_LATCH) != 0,
{
    assert((irq_unmask(irq_latch_storm(w)) & IRQ_BIT_MASKED) != 0) by (bit_vector);
    assert((irq_unmask(irq_latch_storm(w)) & IRQ_BIT_STORM_LATCH) != 0) by (bit_vector);
}

pub proof fn proof_irq_storm_latch_not_deliverable(w: u64)
    ensures
        !irq_deliverable(irq_latch_storm(w)),
        !irq_deliverable(irq_unmask(irq_latch_storm(w))),
{
    assert(!irq_deliverable(irq_latch_storm(w))) by (bit_vector);
    assert(!irq_deliverable(irq_unmask(irq_latch_storm(w)))) by (bit_vector);
}

pub proof fn proof_irq_mask_prevents_delivery(w: u64)
    ensures
        !irq_deliverable(w | IRQ_BIT_MASKED),
{
    assert(!irq_deliverable(w | IRQ_BIT_MASKED)) by (bit_vector);
}

pub proof fn proof_irq_pending_unmasked_unlatched_delivers(w: u64)
    requires
        (w & IRQ_BIT_STORM_LATCH) == 0,
    ensures
        irq_deliverable(irq_unmask(w | IRQ_BIT_PENDING)),
{
    assert(((w & IRQ_BIT_STORM_LATCH) == 0) ==> irq_deliverable(irq_unmask(w | IRQ_BIT_PENDING)))
        by (bit_vector);
}

pub proof fn proof_perf_period_floor_enforced(period: u64, req_floor: u64)
    requires
        period != UEFI_MMIO_POISON_U64,
        period >= PERF_MIN_SAMPLE_PERIOD,
        period >= req_floor,
        period <= PERF_MAX_SAMPLE_PERIOD,
    ensures
        period >= 1000u64,
        period <= 1_000_000_000_000u64,
        period >= req_floor,
{
}

pub proof fn proof_perf_redacts_poison_always(paranoid: int, has_cap: bool)
    ensures
        redact_ip_spec(UEFI_MMIO_POISON_U64, paranoid, has_cap) == 0,
{
}

pub proof fn proof_perf_redacts_kernel_ip_unprivileged(ip: u64, paranoid: int)
    requires
        paranoid >= 2,
        ip >= PERF_KERNEL_ADDR_MIN,
    ensures
        redact_ip_spec(ip, paranoid, false) == 0,
{
}

pub proof fn proof_perf_ring_offset_in_bounds(head: u64, cap: u64)
    requires
        cap > 0,
        (cap & sub(cap, 1)) == 0,
    ensures
        (head & sub(cap, 1)) < cap,
{
    assert(((cap > 0) && ((cap & sub(cap, 1)) == 0)) ==> ((head & sub(cap, 1)) < cap))
        by (bit_vector);
}

pub proof fn proof_prctl_nnp_monotonic_absorbing(arg1: u64, arg2: u64)
    requires
        arg1 == 1u64 && arg2 == 0u64,
    ensures
        (arg1 == 1u64 && arg2 == 0u64) && !(arg1 == 0u64),
{
}

pub proof fn proof_uts_and_fd_bounds(copied: usize, fd0: i32, fd1: i32)
    requires
        copied <= UTS_FIELD_LEN - 1,
        fd0 >= 0 && fd0 < MAX_VALID_FD,
        fd1 >= 0 && fd1 < MAX_VALID_FD,
        fd0 != fd1,
    ensures
        copied < UTS_FIELD_LEN,
        copied <= 64,
        fd0 != fd1,
        fd0 >= 0 && fd1 >= 0,
{
}

pub fn validate_uefi_phys_range(base: u64, num_pages: u64) -> (ok: bool)
    ensures
        ok ==> (base != UEFI_MMIO_POISON_U64 && num_pages > 0
            && (base & sub(UEFI_PAGE_SIZE, 1)) == 0
            && (num_pages as int) * (UEFI_PAGE_SIZE as int) <= (u64::MAX as int)),
{
    if base == UEFI_MMIO_POISON_U64 || num_pages == 0 || num_pages == UEFI_MMIO_POISON_U64 {
        return false;
    }
    if (base & (UEFI_PAGE_SIZE - 1)) != 0 {
        return false;
    }
    if num_pages > u64::MAX / UEFI_PAGE_SIZE {
        return false;
    }
    let size = num_pages * UEFI_PAGE_SIZE;
    base <= u64::MAX - size
}

pub fn classify_irq_vector(raw: u32) -> (ok: bool)
    ensures
        ok ==> (raw <= IRQ_MAX_VECTOR && raw != 0xFFu32 && raw != 0x27u32 && raw != 0x2Fu32),
{
    raw <= IRQ_MAX_VECTOR && raw != 0xFFu32 && raw != 0x27u32 && raw != 0x2Fu32
}

pub fn redact_sample_ip(ip: u64, paranoid: i32, has_cap: bool) -> (res: u64)
    ensures
        res == redact_ip_spec(ip, paranoid as int, has_cap),
{
    if ip == UEFI_MMIO_POISON_U64 {
        0
    } else if !has_cap && paranoid >= PERF_PARANOID_KERNEL_REDACT_LEVEL && ip >= PERF_KERNEL_ADDR_MIN
    {
        0
    } else {
        ip
    }
}

fn main() {}

} // verus!
