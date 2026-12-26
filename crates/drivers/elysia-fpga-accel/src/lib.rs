//! Pure-safe `#![no_std]` dynamic FPGA accelerator descriptors, bounded
//! submission rings, and fail-closed CPU/GPU fallback runtime (`DAB-1435`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod audio_dsp;
pub mod common;
pub mod net_fw;
pub mod pipeline;
pub mod video;
pub mod vision_isp;
pub mod zfs_crypto;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use audio_dsp::{
    AUDIO_DESC_MAGIC, AUDIO_DESC_VERSION, AudioDspDesc, AudioDspOp, AudioSampleRate,
    MAX_AUDIO_CHANNELS, MAX_AUDIO_FRAMES,
};
pub use common::{
    AccelBackend, AccelError, AccelHealth, AccelKind, AtomicAccelGate, DESCRIPTOR_BYTES,
    DMA_ALIGN_BYTES, MAX_OFFLOAD_BYTES, MAX_RING_DEPTH, OffloadRing, POISON_U32, POISON_U64,
    is_poison_u32, is_poison_u64, resolve_dispatch_backend, validate_dma_span,
};
pub use net_fw::{
    FW_DESC_MAGIC, FW_DESC_VERSION, FwPacketTuple, FwRuleDesc, MAX_VLAN_ID, NetAction, NetProto,
    classify_packet_sw,
};
pub use pipeline::{CompletionEvent, DispatchOutcome, FpgaAccelRuntime};
pub use video::{
    VIDEO_DESC_MAGIC, VIDEO_DESC_VERSION, VIDEO_MAX_DIM, VIDEO_MIN_DIM, VideoCodecKind,
    VideoDirection, VideoFrameDesc, VideoPixelFormat,
};
pub use vision_isp::{
    BayerPattern, ISP_DESC_MAGIC, ISP_DESC_VERSION, ISP_MAX_DIM, ISP_MIN_DIM, ISP_STAGE_AWB,
    ISP_STAGE_BLACK_LEVEL, ISP_STAGE_DEMOSAIC, ISP_STAGE_DENOISE, ISP_STAGE_RESIZE,
    ISP_STAGE_TENSOR_NORM, ISP_STAGE_TONEMAP, ISP_STAGE_VALID_MASK, IspFrameDesc,
};
pub use zfs_crypto::{
    AES_GCM_TAG_BYTES, BLAKE3_DIGEST_BYTES, CryptoOp, MAX_KEY_SLOTS, ZFS_CRYPTO_DESC_MAGIC,
    ZFS_CRYPTO_DESC_VERSION, ZfsCryptoDesc,
};
