// Standalone Verus specification and proof model for `elysia-fpga-accel`
// (Wave 84 Track 84B, Refs DAB-1435). Zero solver escapes.

use vstd::prelude::*;

verus! {

pub spec const DMA_ALIGN_BYTES: u64 = 64u64;
pub spec const MAX_OFFLOAD_BYTES: u32 = 67_108_864u32;
pub spec const MAX_KEY_SLOTS: u8 = 64u8;
pub spec const AES_GCM_TAG_BYTES: u32 = 16u32;
pub spec const BLAKE3_DIGEST_BYTES: u32 = 32u32;
pub spec const ISP_STAGE_VALID_MASK: u32 = 0x7Fu32;
pub spec const MAX_VLAN_ID: u16 = 4095u16;
pub spec const POISON_U32: u32 = 0xFFFF_FFFFu32;
pub spec const POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFFu64;

#[derive(PartialEq, Eq)]
pub enum AccelKind {
    VideoCodec,
    VisionIsp,
    AudioDsp,
    NetFirewall,
    ZfsCrypto,
}

#[derive(PartialEq, Eq)]
pub enum AccelBackend {
    Fpga,
    GpuFallback,
    CpuFallback,
}

#[derive(PartialEq, Eq)]
pub enum AccelHealth {
    Healthy,
    Degraded,
    Poisoned,
    Absent,
    Faulted,
}

pub open spec fn resolve_dispatch_backend(
    health: AccelHealth,
    kind: AccelKind,
    gpu_available: bool,
) -> AccelBackend {
    match health {
        AccelHealth::Healthy => AccelBackend::Fpga,
        _ => match kind {
            AccelKind::VideoCodec | AccelKind::VisionIsp => {
                if gpu_available {
                    AccelBackend::GpuFallback
                } else {
                    AccelBackend::CpuFallback
                }
            }
            _ => AccelBackend::CpuFallback,
        },
    }
}

pub open spec fn dma_span_valid(addr: u64, len: u32, max_len: u32) -> bool {
    addr != 0u64
        && len != 0u32
        && addr != POISON_U64
        && len != POISON_U32
        && len <= max_len
        && (addr % DMA_ALIGN_BYTES) == 0u64
        && (addr as int) + (len as int) <= (u64::MAX as int)
}

pub open spec fn gate_rank(h: AccelHealth) -> nat {
    match h {
        AccelHealth::Healthy => 0,
        AccelHealth::Degraded => 1,
        AccelHealth::Poisoned => 2,
        AccelHealth::Faulted => 2,
        AccelHealth::Absent => 3,
    }
}

pub open spec fn latch_transition(cur: AccelHealth, req: AccelHealth) -> AccelHealth {
    if gate_rank(cur) >= gate_rank(req) || gate_rank(cur) >= 2 {
        cur
    } else {
        req
    }
}

pub open spec fn zfs_encrypt_valid(key_slot: u8, src_len: u32, dst_len: u32) -> bool {
    key_slot < MAX_KEY_SLOTS
        && (src_len as int) + (AES_GCM_TAG_BYTES as int) <= (dst_len as int)
}

pub open spec fn zfs_decrypt_valid(key_slot: u8, src_len: u32, dst_len: u32) -> bool {
    key_slot < MAX_KEY_SLOTS
        && src_len >= AES_GCM_TAG_BYTES
        && (src_len as int) - (AES_GCM_TAG_BYTES as int) <= (dst_len as int)
}

pub open spec fn isp_stages_valid(stages: u32) -> bool {
    stages != 0u32 && (stages & !ISP_STAGE_VALID_MASK) == 0u32
}

pub open spec fn fw_rule_valid(
    src_prefix: u8,
    dst_prefix: u8,
    sp_min: u16,
    sp_max: u16,
    dp_min: u16,
    dp_max: u16,
    vlan_id: u16,
) -> bool {
    src_prefix <= 32u8
        && dst_prefix <= 32u8
        && sp_min <= sp_max
        && dp_min <= dp_max
        && vlan_id <= MAX_VLAN_ID
}

pub proof fn lemma_unhealthy_never_dispatches_to_fpga(
    health: AccelHealth,
    kind: AccelKind,
    gpu_available: bool,
)
    requires
        health != AccelHealth::Healthy,
    ensures
        resolve_dispatch_backend(health, kind, gpu_available) != AccelBackend::Fpga,
{
}

pub proof fn lemma_no_gpu_never_selects_gpu_fallback(
    health: AccelHealth,
    kind: AccelKind,
)
    ensures
        resolve_dispatch_backend(health, kind, false) != AccelBackend::GpuFallback,
{
}

pub proof fn lemma_healthy_dispatches_to_fpga(kind: AccelKind, gpu_available: bool)
    ensures
        resolve_dispatch_backend(AccelHealth::Healthy, kind, gpu_available) == AccelBackend::Fpga,
{
}

pub proof fn lemma_video_vision_fallback_prefers_gpu(health: AccelHealth)
    requires
        health != AccelHealth::Healthy,
    ensures
        resolve_dispatch_backend(health, AccelKind::VideoCodec, true) == AccelBackend::GpuFallback,
        resolve_dispatch_backend(health, AccelKind::VisionIsp, true) == AccelBackend::GpuFallback,
{
}

pub proof fn lemma_latch_is_monotonic(cur: AccelHealth, req: AccelHealth)
    ensures
        gate_rank(latch_transition(cur, req)) >= gate_rank(cur),
{
}

pub proof fn lemma_poison_and_absent_are_absorbing(req: AccelHealth)
    ensures
        latch_transition(AccelHealth::Poisoned, req) == AccelHealth::Poisoned,
        latch_transition(AccelHealth::Absent, req) == AccelHealth::Absent,
{
}

pub proof fn lemma_dma_span_rejects_poison_and_zero(addr: u64, len: u32, max_len: u32)
    requires
        dma_span_valid(addr, len, max_len),
    ensures
        addr != 0u64,
        len != 0u32,
        addr != POISON_U64,
        len != POISON_U32,
        len <= max_len,
{
}

pub proof fn lemma_dma_span_no_u64_overflow(addr: u64, len: u32, max_len: u32)
    requires
        dma_span_valid(addr, len, max_len),
    ensures
        (addr as int) + (len as int) <= (u64::MAX as int),
{
}

pub proof fn lemma_encrypt_decrypt_key_slot_bounded(
    key_slot: u8,
    src_len: u32,
    dst_len: u32,
)
    requires
        zfs_encrypt_valid(key_slot, src_len, dst_len)
            || zfs_decrypt_valid(key_slot, src_len, dst_len),
    ensures
        key_slot < MAX_KEY_SLOTS,
{
}

pub proof fn lemma_isp_valid_stages_bounded(stages: u32)
    requires
        isp_stages_valid(stages),
    ensures
        stages >= 1u32,
        stages <= 0x7Fu32,
{
    assert(((stages & !0x7Fu32) == 0u32) ==> (stages <= 0x7Fu32)) by (bit_vector);
}

pub proof fn lemma_fw_rule_bounds_sound(
    src_prefix: u8,
    dst_prefix: u8,
    sp_min: u16,
    sp_max: u16,
    dp_min: u16,
    dp_max: u16,
    vlan_id: u16,
)
    requires
        fw_rule_valid(src_prefix, dst_prefix, sp_min, sp_max, dp_min, dp_max, vlan_id),
    ensures
        src_prefix <= 32u8,
        dst_prefix <= 32u8,
        sp_min <= sp_max,
        dp_min <= dp_max,
        vlan_id <= 4095u16,
{
}

} // verus!

fn main() {}
