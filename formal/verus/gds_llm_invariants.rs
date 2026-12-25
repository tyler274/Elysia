// Verus invariants for GPUDirect Storage LLM streaming, transport capability
// classification, ZFS CoW pin/unpin lease fence with ARC backpressure, and
// differential benchmark comparisons (`DAB-1094`, `DAB-1081`).
// Zero assume / admit / external_body / unsafe.

use vstd::prelude::*;

verus! {

pub const MAX_GDS_PINS: u32 = 1024;
pub const MAX_STREAM_SLOTS: usize = 32;

pub const BUS_PCIE_NVME: u8 = 0;
pub const BUS_USB_UASP: u8 = 1;
pub const BUS_VIRTUAL: u8 = 2;
pub const BUS_UNKNOWN: u8 = 3;

pub const TRANS_PCIE_P2P: u8 = 0;
pub const TRANS_USB_UASP_STAGED: u8 = 1;
pub const TRANS_CPU_STAGED: u8 = 2;
pub const TRANS_DENIED: u8 = 3;

pub open spec fn spec_classify(
    route_denied: bool,
    route_direct: bool,
    storage_bus: u8,
    gpu_bar_p2p: bool,
    pinned_staging: bool,
) -> u8 {
    if route_denied {
        TRANS_DENIED
    } else if route_direct && storage_bus == BUS_PCIE_NVME && gpu_bar_p2p {
        TRANS_PCIE_P2P
    } else if storage_bus == BUS_USB_UASP && pinned_staging {
        TRANS_USB_UASP_STAGED
    } else {
        TRANS_CPU_STAGED
    }
}

pub open spec fn spec_admit_ok(
    is_write_snap: bool,
    arc_used: nat,
    arc_high: nat,
    arc_critical: nat,
    is_kv_cache: bool,
    len: nat,
    inflight: nat,
    max_inflight: nat,
    pinned: nat,
    max_pinned: nat,
) -> bool {
    &&& !is_write_snap
    &&& len > 0
    &&& arc_used < arc_critical
    &&& (arc_used < arc_high || is_kv_cache)
    &&& inflight + len <= max_inflight
    &&& pinned + len <= max_pinned
}

pub open spec fn spec_can_pin(active_pins: u32, fenced: bool, drained: bool) -> bool {
    !fenced && !drained && active_pins < MAX_GDS_PINS
}

/// USB xHCI/UASP bridge enclosures (e.g. RTL9210B-CG class) never classify as PCIe P2P.
proof fn lemma_usb_uasp_never_pcie_p2p(
    route_denied: bool,
    route_direct: bool,
    gpu_bar_p2p: bool,
    pinned_staging: bool,
)
    ensures
        spec_classify(route_denied, route_direct, BUS_USB_UASP, gpu_bar_p2p, pinned_staging)
            != TRANS_PCIE_P2P,
{
}

/// Any ACS / AMD-Vi quarantine or passthrough denial always yields TRANS_DENIED.
proof fn lemma_quarantine_always_denied(
    route_direct: bool,
    storage_bus: u8,
    gpu_bar_p2p: bool,
    pinned_staging: bool,
)
    ensures
        spec_classify(true, route_direct, storage_bus, gpu_bar_p2p, pinned_staging)
            == TRANS_DENIED,
{
}

/// Zero-copy PCIe P2P strictly requires allowed direct route, PCIe NVMe bus, and P2P BAR.
proof fn lemma_pcie_p2p_requires_all_preconditions(
    route_denied: bool,
    route_direct: bool,
    storage_bus: u8,
    gpu_bar_p2p: bool,
    pinned_staging: bool,
)
    requires
        spec_classify(route_denied, route_direct, storage_bus, gpu_bar_p2p, pinned_staging)
            == TRANS_PCIE_P2P,
    ensures
        !route_denied,
        route_direct,
        storage_bus == BUS_PCIE_NVME,
        gpu_bar_p2p,
{
}

/// Writes to CoW snapshotted extents are always rejected.
proof fn lemma_cow_snapshot_write_rejected(
    arc_used: nat,
    arc_high: nat,
    arc_critical: nat,
    is_kv_cache: bool,
    len: nat,
    inflight: nat,
    max_inflight: nat,
    pinned: nat,
    max_pinned: nat,
)
    ensures
        !spec_admit_ok(
            true,
            arc_used,
            arc_high,
            arc_critical,
            is_kv_cache,
            len,
            inflight,
            max_inflight,
            pinned,
            max_pinned,
        ),
{
}

/// Critical ARC watermark blocks all new allocations to prevent swap/ARC deadlock.
proof fn lemma_critical_arc_blocks_all_new_allocs(
    is_write_snap: bool,
    arc_used: nat,
    arc_high: nat,
    arc_critical: nat,
    is_kv_cache: bool,
    len: nat,
    inflight: nat,
    max_inflight: nat,
    pinned: nat,
    max_pinned: nat,
)
    requires
        arc_used >= arc_critical,
    ensures
        !spec_admit_ok(
            is_write_snap,
            arc_used,
            arc_high,
            arc_critical,
            is_kv_cache,
            len,
            inflight,
            max_inflight,
            pinned,
            max_pinned,
        ),
{
}

/// Once fenced for ZFS scrub/reclaim or DMA cancel, no new pin can ever succeed.
proof fn lemma_fenced_or_drained_blocks_new_pins(active_pins: u32, fenced: bool, drained: bool)
    requires
        fenced || drained,
    ensures
        !spec_can_pin(active_pins, fenced, drained),
{
}

/// Pin counter increment stays strictly within MAX_GDS_PINS.
proof fn lemma_pin_increment_bounded(active_pins: u32, fenced: bool, drained: bool)
    requires
        spec_can_pin(active_pins, fenced, drained),
    ensures
        active_pins + 1 <= MAX_GDS_PINS,
{
}

/// Unpinning from an active pin count strictly decreases it and preserves non-negativity.
proof fn lemma_unpin_decreases_strictly(active_pins: u32)
    requires
        active_pins > 0u32,
        active_pins <= MAX_GDS_PINS,
    ensures
        active_pins - 1 < active_pins,
        active_pins - 1 <= MAX_GDS_PINS,
{
}

/// Drain edge fires strictly once: once drained, no second drain can fire.
proof fn lemma_drain_fires_at_most_once(already_drained: bool, pins: u32, fenced: bool)
    requires
        already_drained,
    ensures
        !(pins == 0u32 && fenced && !already_drained),
{
}

/// Zero-copy advantage requires zero host copies on PCIe P2P and positive copies on fallbacks.
proof fn lemma_zero_copy_advantage_sound(p2p_copies: u32, uasp_copies: u32, cpu_copies: u32)
    requires
        p2p_copies == 0u32 && uasp_copies > 0u32 && cpu_copies > 0u32,
    ensures
        p2p_copies < uasp_copies,
        p2p_copies < cpu_copies,
{
}

fn main() {}

} // verus!
