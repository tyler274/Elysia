//! Clean-room `no_std` virtual GSP (`vGSP`) NVIDIA GPU sharing core
//! (`DAB-1830`, Milestone M40.1).
//!
//! Licensed `MIT OR Apache-2.0`. Zero GPL-2.0 code or vendor headers.
//!
//! - `rpc`: Bounds-checked GSP-RM RPC message framing and parser.
//! - `allowlist`: Strict default-deny RPC command allowlist.
//! - `handle_table`: Disjoint per-tenant virtual-to-physical RM handle table.
//! - `scheduler`: Fair TSG scheduler with bounded timeslices and hang reset.
//! - `latch`: Lock-free absorbing device fault and epoch latch.
//! - `vram`: Disjoint per-tenant VRAM partitioning (`4G`/`8G`/`12G`) and mandatory scrub.
//! - `gmmu`: Shadowed per-VM GMMU PTE validation and BAR0/BAR1 trap-and-emulate bounds.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod allowlist;
pub mod gmmu;
pub mod handle_table;
pub mod latch;
pub mod rpc;
pub mod scheduler;
pub mod vram;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use allowlist::{
    DeniedCategory, RpcClass, RpcDecision, authorize_rpc_frame, classify_rpc_command,
    is_rpc_command_allowed,
};
pub use gmmu::{
    BAR0_MAX_GUEST_OFFSET, BAR0_READONLY_END, GMMU_LARGE_PAGE_BYTES, GMMU_PAGE_BYTES,
    GMMU_PTE_PRESENT, GMMU_PTE_VALID_FLAGS, GMMU_PTE_WRITABLE, GmmuPte, translate_bar1_access,
    validate_bar0_access, validate_gmmu_pte,
};
pub use handle_table::{
    HandleEntry, MAX_HANDLES_PER_TENANT, MAX_TENANTS, MAX_TOTAL_HANDLES, PhysHandle, RmObjectKind,
    TenantHandleTable, TenantId, VirtHandle,
};
pub use latch::{
    AtomicVgspLatch, VGSP_ACTIVE_MASK, VGSP_EPOCH_MASK, VGSP_EPOCH_SHIFT, VGSP_FAULT_BIT,
    pack_vgsp_latch, unpack_vgsp_latch,
};
pub use rpc::{
    MAX_RPC_FRAME_BYTES, MAX_RPC_PAYLOAD_BYTES, RPC_FLAG_EVENT, RPC_FLAG_REQUEST,
    RPC_FLAG_RESPONSE, RPC_HEADER_BYTES, RPC_VALID_FLAGS_MASK, RpcFrame, RpcHeader, VGSP_RPC_MAGIC,
    VGSP_RPC_VERSION, encode_rpc_frame, parse_rpc_frame, validate_rpc_header,
};
pub use scheduler::{
    DEFAULT_TIMESLICE_US, MAX_HANG_TIMEOUT_US, MAX_TENANT_AGG_QUOTA_US, MAX_TENANT_QUOTA_US,
    MAX_TIMESLICE_US, MAX_TSGS, MAX_TSGS_PER_TENANT, MIN_TIMESLICE_US, ScheduleDecision, TsgEntry,
    TsgScheduler, TsgState,
};
pub use vram::{
    MAX_VRAM_SLICES, VRAM_PAGE_SIZE, VRAM_SCRUB_CHUNK_BYTES, VRAM_SLICE_4G_BYTES,
    VRAM_SLICE_8G_BYTES, VRAM_SLICE_12G_BYTES, VramAllocator, VramProfile, VramSlice,
    VramSliceState, intervals_disjoint,
};

/// Errors produced by `elysia-vgsp` parsing, authorization, isolation, and scheduling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VgspError {
    /// RPC frame magic did not match [`VGSP_RPC_MAGIC`].
    BadMagic,
    /// RPC frame version did not match [`VGSP_RPC_VERSION`].
    UnsupportedVersion,
    /// RPC header contained unknown reserved flag bits.
    InvalidFlags,
    /// RPC frame buffer was shorter than the header or declared payload length.
    TruncatedFrame,
    /// RPC payload exceeded [`MAX_RPC_PAYLOAD_BYTES`].
    OversizedPayload,
    /// RPC frame buffer length disagreed with header plus payload length.
    LengthMismatch,
    /// Request or response frame carried a zero sequence ID or non-zero request status.
    InvalidSequence,
    /// RPC command was blocked by the strict default-deny allowlist.
    CommandDenied(DeniedCategory),
    /// Tenant identifier was zero or invalid.
    InvalidTenant,
    /// Virtual or physical RM object handle was zero or invalid.
    InvalidHandle,
    /// Requested virtual handle is already bound for the tenant or physical handle is aliased.
    HandleCollision,
    /// Referenced handle does not exist.
    HandleNotFound,
    /// Caller attempted to access or free a handle owned by a different tenant.
    CrossTenantAccess,
    /// Per-tenant or global handle table capacity was reached.
    TableFull,
    /// Requested TSG timeslice or quota fell outside safe bounds.
    InvalidTimeslice,
    /// TSG ID was zero or already registered.
    InvalidTsgId,
    /// Scheduler TSG table reached [`MAX_TSGS`].
    TsgFull,
    /// Referenced TSG was not found.
    TsgNotFound,
    /// Tenant TSG quota was exhausted.
    QuotaExceeded,
    /// Device fault latch is set; operation rejected fail-closed.
    DeviceFaulted,
    /// Arithmetic overflow occurred while checking bounds.
    ArithmeticOverflow,
    /// VRAM pool base/size was zero, unaligned, or overflowed.
    VramPoolInvalid,
    /// VRAM pool has no space or reached [`MAX_VRAM_SLICES`].
    VramPoolFull,
    /// Referenced VRAM slice was not found.
    VramSliceNotFound,
    /// VRAM slice is not currently allocated and ready for mapping or BAR1 access.
    VramSliceNotReady,
    /// VRAM slice state transition is invalid for the current scrub lifecycle state.
    InvalidVramState,
    /// Scrub chunk length was zero or not page-aligned.
    InvalidScrubChunk,
    /// GMMU PTE had invalid size, alignment, or privileged/unknown flag bits.
    InvalidGmmuPte,
    /// GMMU PTE or BAR1 access targeted a physical address outside the tenant's VRAM slice.
    GmmuOutOfSlice,
    /// BAR0/BAR1 register trap access was out-of-window, unaligned, bad width, or read-only write.
    BarTrapDenied,
    /// Tenant reached [`MAX_TSGS_PER_TENANT`].
    TenantTsgLimitExceeded,
}
