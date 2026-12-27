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

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod allowlist;
pub mod handle_table;
pub mod latch;
pub mod rpc;
pub mod scheduler;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use allowlist::{
    DeniedCategory, RpcClass, RpcDecision, authorize_rpc_frame, classify_rpc_command,
    is_rpc_command_allowed,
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
    DEFAULT_TIMESLICE_US, MAX_HANG_TIMEOUT_US, MAX_TENANT_QUOTA_US, MAX_TIMESLICE_US, MAX_TSGS,
    MIN_TIMESLICE_US, ScheduleDecision, TsgEntry, TsgScheduler, TsgState,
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
}
