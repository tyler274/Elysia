// Unbounded Verus invariants for `crates/drivers/dmabuf-nvme/src/hw_safeguards.rs` (`DAB-545`, `DAB-1213`).

use vstd::prelude::*;

verus! {

pub const MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
pub const MMIO_POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
pub const PCI_VENDOR_POISON_U16: u16 = 0xFFFF;
pub const MAX_SNAPSHOT_SG_ENTRIES: usize = 16;
pub const MAX_DMA_POLL_ITERS: u32 = 4096;

#[derive(PartialEq, Eq, Structural)]
pub enum DmaCompletionState {
    Pending,
    Completed,
    FaultLatched,
}

pub open spec fn spec_state_rank(s: DmaCompletionState) -> u8 {
    match s {
        DmaCompletionState::Pending => 0,
        DmaCompletionState::Completed => 1,
        DmaCompletionState::FaultLatched => 2,
    }
}

pub open spec fn spec_latch_transition(
    cur: DmaCompletionState,
    event_fault: bool,
) -> DmaCompletionState {
    if cur == DmaCompletionState::FaultLatched || event_fault {
        DmaCompletionState::FaultLatched
    } else {
        DmaCompletionState::Completed
    }
}

pub fn check_mmio_u32(val: u32) -> (ok: bool)
    ensures
        ok == (val != MMIO_POISON_U32),
{
    val != MMIO_POISON_U32
}

pub fn check_mmio_u64(val: u64) -> (ok: bool)
    ensures
        ok == (val != MMIO_POISON_U64),
{
    val != MMIO_POISON_U64
}

pub fn check_pci_vendor_u16(vendor_id: u16) -> (ok: bool)
    ensures
        ok == (vendor_id != 0 && vendor_id != PCI_VENDOR_POISON_U16),
{
    vendor_id != 0 && vendor_id != PCI_VENDOR_POISON_U16
}

pub fn validate_sg_entry_in_bar(
    dma_addr: u64,
    byte_len: u32,
    bar_base: u64,
    bar_len: u64,
) -> (ok: bool)
    ensures
        ok ==> (
            bar_base != MMIO_POISON_U64
            && bar_len > 0
            && bar_len != MMIO_POISON_U64
            && dma_addr != MMIO_POISON_U64
            && byte_len > 0
            && byte_len != MMIO_POISON_U32
            && (bar_base as int) + (bar_len as int) <= (u64::MAX as int)
            && (dma_addr as int) >= (bar_base as int)
            && (dma_addr as int) + (byte_len as int) <= (bar_base as int) + (bar_len as int)
        ),
{
    if bar_base == MMIO_POISON_U64 || bar_len == 0 || bar_len == MMIO_POISON_U64 {
        return false;
    }
    if dma_addr == MMIO_POISON_U64 || byte_len == 0 || byte_len == MMIO_POISON_U32 {
        return false;
    }
    if bar_len > u64::MAX - bar_base {
        return false;
    }
    let bar_end = bar_base + bar_len;
    let len_u64 = byte_len as u64;
    if len_u64 > u64::MAX - dma_addr {
        return false;
    }
    let end = dma_addr + len_u64;
    dma_addr >= bar_base && end <= bar_end
}

pub fn poll_cap(max_iters: u32) -> (cap: u32)
    ensures
        cap <= MAX_DMA_POLL_ITERS,
        cap <= max_iters,
{
    if max_iters > MAX_DMA_POLL_ITERS {
        MAX_DMA_POLL_ITERS
    } else {
        max_iters
    }
}

pub fn theorem_fault_latch_monotonic()
    ensures
        forall|cur: DmaCompletionState, ev: bool|
            spec_state_rank(spec_latch_transition(cur, ev)) >= spec_state_rank(cur),
        forall|ev: bool|
            spec_latch_transition(DmaCompletionState::FaultLatched, ev)
                == DmaCompletionState::FaultLatched,
        MAX_SNAPSHOT_SG_ENTRIES == 16,
        MAX_DMA_POLL_ITERS == 4096,
{
}

fn main() {}

} // verus!
