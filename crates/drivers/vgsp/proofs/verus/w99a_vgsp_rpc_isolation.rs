//! Standalone Verus model for `elysia-vgsp` (`DAB-1830`, Milestone M40.1).
//!
//! Run with: `verus formal/verus/w99a_vgsp_rpc_isolation.rs`.

use vstd::prelude::*;

verus! {

pub const VGSP_RPC_MAGIC: u32 = 0x56475350;
pub const VGSP_RPC_VERSION: u16 = 1;
pub const RPC_HEADER_BYTES: usize = 24;
pub const MAX_RPC_PAYLOAD_BYTES: usize = 65536;
pub const MAX_RPC_FRAME_BYTES: usize = 65560;

pub const MAX_TENANTS: usize = 64;
pub const MAX_HANDLES_PER_TENANT: usize = 256;
pub const MAX_TOTAL_HANDLES: usize = 4096;

pub const MIN_TIMESLICE_US: u32 = 100;
pub const MAX_TIMESLICE_US: u32 = 20000;
pub const DEFAULT_TIMESLICE_US: u32 = 2000;
pub const MAX_TSGS: usize = 64;
pub const MAX_HANG_TIMEOUT_US: u64 = 100000;
pub const MAX_TENANT_QUOTA_US: u64 = 10000000;

pub const VGSP_FAULT_BIT: u64 = 0x8000000000000000;
pub const VGSP_EPOCH_SHIFT: u32 = 32;
pub const VGSP_EPOCH_MASK: u32 = 0x7FFFFFFF;
pub const VGSP_ACTIVE_MASK: u32 = 0xFFFFFFFF;

pub open spec fn rpc_cmd_allowed(function_id: u32) -> bool {
    function_id >= 0x0001 && function_id <= 0x000A
}

pub open spec fn is_privileged_cmd(function_id: u32) -> bool {
    function_id >= 0x1000 && function_id <= 0x5FFF
}

pub fn check_rpc_command_allowed(function_id: u32) -> (allowed: bool)
    ensures
        allowed == rpc_cmd_allowed(function_id),
        is_privileged_cmd(function_id) ==> !allowed,
        function_id > 0x000A ==> !allowed,
        function_id == 0 ==> !allowed,
{
    function_id >= 0x0001 && function_id <= 0x000A
}

pub fn check_rpc_frame_bounds(version: u16, payload_len: u32, buffer_len: usize) -> (ok: bool)
    ensures
        ok <==> (version == VGSP_RPC_VERSION
            && (payload_len as usize) <= MAX_RPC_PAYLOAD_BYTES
            && buffer_len == RPC_HEADER_BYTES + (payload_len as usize)),
        ok ==> buffer_len <= MAX_RPC_FRAME_BYTES,
{
    if version != VGSP_RPC_VERSION {
        return false;
    }
    if (payload_len as usize) > MAX_RPC_PAYLOAD_BYTES {
        return false;
    }
    let total = RPC_HEADER_BYTES + (payload_len as usize);
    buffer_len == total
}

pub fn check_handle_lookup_isolated(
    caller_tenant: u32,
    entry_tenant: u32,
    caller_virt: u32,
    entry_virt: u32,
) -> (allowed: bool)
    ensures
        allowed ==> (caller_tenant != 0 && entry_tenant != 0 && caller_virt != 0),
        allowed ==> caller_tenant == entry_tenant,
        allowed ==> caller_virt == entry_virt,
        caller_tenant != entry_tenant ==> !allowed,
{
    if caller_tenant == 0 || entry_tenant == 0 || caller_virt == 0 || entry_virt == 0 {
        return false;
    }
    caller_tenant == entry_tenant && caller_virt == entry_virt
}

pub fn check_phys_handle_disjoint(
    existing_phys: u64,
    new_phys: u64,
) -> (ok: bool)
    ensures
        ok <==> (existing_phys != 0 && new_phys != 0 && existing_phys != new_phys),
{
    existing_phys != 0 && new_phys != 0 && existing_phys != new_phys
}

pub fn check_tsg_fair_pick(consumed_a: u64, id_a: u32, consumed_b: u64, id_b: u32) -> (pick_a: bool)
    ensures
        consumed_a < consumed_b ==> pick_a,
        consumed_b < consumed_a ==> !pick_a,
        (consumed_a == consumed_b && id_a < id_b) ==> pick_a,
{
    if consumed_a < consumed_b {
        true
    } else if consumed_a == consumed_b {
        id_a < id_b
    } else {
        false
    }
}

pub fn check_tsg_slice_and_quota(timeslice_us: u32, quota_us: u64, consumed_us: u64) -> (granted: Option<u32>)
    ensures
        match granted {
            Some(g) =>
                timeslice_us >= MIN_TIMESLICE_US
                    && timeslice_us <= MAX_TIMESLICE_US
                    && quota_us > 0
                    && quota_us <= MAX_TENANT_QUOTA_US
                    && consumed_us < quota_us
                    && (g as u64) <= quota_us - consumed_us
                    && g <= timeslice_us
                    && (g as int) == (if (timeslice_us as int) < quota_us - consumed_us { timeslice_us as int } else { quota_us - consumed_us }),
            None =>
                timeslice_us < MIN_TIMESLICE_US
                    || timeslice_us > MAX_TIMESLICE_US
                    || quota_us == 0
                    || quota_us > MAX_TENANT_QUOTA_US
                    || consumed_us >= quota_us,
        },
{
    if timeslice_us < MIN_TIMESLICE_US || timeslice_us > MAX_TIMESLICE_US {
        return None;
    }
    if quota_us == 0 || quota_us > MAX_TENANT_QUOTA_US || consumed_us >= quota_us {
        return None;
    }
    let remaining = quota_us - consumed_us;
    if (timeslice_us as u64) < remaining {
        Some(timeslice_us)
    } else {
        Some(remaining as u32)
    }
}

pub fn pack_latch_model(epoch: u32, active: u32, faulted: bool) -> (raw: u64)
    ensures
        ((raw & VGSP_FAULT_BIT) != 0) == faulted,
        (((raw >> VGSP_EPOCH_SHIFT) as u32) & VGSP_EPOCH_MASK) == (epoch & VGSP_EPOCH_MASK),
        ((raw as u32) & VGSP_ACTIVE_MASK) == active,
{
    let fault: u64 = if faulted { VGSP_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & VGSP_EPOCH_MASK) as u64) << VGSP_EPOCH_SHIFT;
    let raw: u64 = fault | ep | (active as u64);
    assert(((raw & VGSP_FAULT_BIT) != 0) == faulted) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (active as u64));
    assert((((raw >> 32u32) as u32) & 0x7FFFFFFFu32) == (epoch & 0x7FFFFFFFu32)) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (active as u64));
    assert(((raw as u32) & 0xFFFFFFFFu32) == active) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (active as u64));
    raw
}

pub fn proof_vgsp_smoke() {
    let a1 = check_rpc_command_allowed(0x0001);
    assert(a1);
    let a2 = check_rpc_command_allowed(0x1000);
    assert(!a2);
    let a3 = check_rpc_command_allowed(0x5000);
    assert(!a3);
    let a4 = check_rpc_command_allowed(0xFFFF);
    assert(!a4);
    let f1 = check_rpc_frame_bounds(1, 16, 40);
    assert(f1);
    let h1 = check_handle_lookup_isolated(1, 2, 10, 10);
    assert(!h1);
    let p1 = check_phys_handle_disjoint(0xA001, 0xB001);
    assert(p1);
    let t1 = check_tsg_fair_pick(100, 2, 200, 1);
    assert(t1);
    let g = check_tsg_slice_and_quota(2000, 10000, 9500);
    assert(g == Some(500u32));
    let latched = pack_latch_model(3, 1, true);
    assert((latched & VGSP_FAULT_BIT) != 0);
}

} // verus!

fn main() {}
