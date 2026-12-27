//! Strict default-deny RPC command allowlist for tenant-facing vGSP requests.
//!
//! Only explicitly enumerated tenant-scoped RM operations are allowed.
//! Privileged host-wide operations (VBIOS flash/read, I2C/display DDC tampering,
//! PMU/clock/voltage overrides, ECC/fuse registers, arbitrary physical
//! DMA/sysmem escape) and all unknown opcodes fail closed.

use crate::VgspError;
use crate::rpc::{RpcHeader, validate_rpc_header};

/// Explicitly permitted tenant-scoped clean-room vGSP RPC command classes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum RpcClass {
    /// Allocate a tenant-scoped RM object handle.
    RmAllocObject = 0x0001,
    /// Free a tenant-owned RM object handle.
    RmFreeObject = 0x0002,
    /// Allocate virtual GPU memory within tenant quota.
    RmAllocMemory = 0x0003,
    /// Map tenant GPU memory into the tenant's VA space.
    RmMapMemory = 0x0004,
    /// Unmap tenant GPU memory from the tenant's VA space.
    RmUnmapMemory = 0x0005,
    /// Bind a hardware channel to a tenant-owned TSG.
    RmChannelBind = 0x0006,
    /// Create a tenant-isolated context share (`ctxshare`).
    RmCtxShareCreate = 0x0007,
    /// Query safe read-only device capabilities.
    RmQueryCaps = 0x0008,
    /// Signal a tenant-scoped synchronization fence.
    RmFenceSignal = 0x0009,
    /// Read sanitized read-only adapter telemetry.
    RmGetInfoReadOnly = 0x000A,
}

/// Reason a command was rejected by the default-deny RPC allowlist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeniedCategory {
    /// VBIOS flash or raw ROM read commands (`0x1000..=0x1FFF`).
    VbiosAccess,
    /// Host I2C bus or display DDC tampering (`0x2000..=0x2FFF`).
    DisplayI2cDdc,
    /// PMU firmware, clock, power, or voltage overrides (`0x3000..=0x3FFF`).
    PmuClockVoltage,
    /// ECC configuration, scrub, or fuse register access (`0x4000..=0x4FFF`).
    EccFuseRegister,
    /// Arbitrary physical DMA or host sysmem escape (`0x5000..=0x5FFF`).
    HostPhysicalDma,
    /// Any unenumerated command identifier (default-deny).
    UnknownDefaultDeny,
}

/// Authorization outcome returned by [`classify_rpc_command`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcDecision {
    /// Command is explicitly allowlisted for tenant execution.
    Allow(RpcClass),
    /// Command is blocked with its denial category.
    Deny(DeniedCategory),
}

/// Classifies a clean-room RPC command ID under strict default-deny policy.
pub const fn classify_rpc_command(function_id: u32) -> RpcDecision {
    match function_id {
        0x0001 => RpcDecision::Allow(RpcClass::RmAllocObject),
        0x0002 => RpcDecision::Allow(RpcClass::RmFreeObject),
        0x0003 => RpcDecision::Allow(RpcClass::RmAllocMemory),
        0x0004 => RpcDecision::Allow(RpcClass::RmMapMemory),
        0x0005 => RpcDecision::Allow(RpcClass::RmUnmapMemory),
        0x0006 => RpcDecision::Allow(RpcClass::RmChannelBind),
        0x0007 => RpcDecision::Allow(RpcClass::RmCtxShareCreate),
        0x0008 => RpcDecision::Allow(RpcClass::RmQueryCaps),
        0x0009 => RpcDecision::Allow(RpcClass::RmFenceSignal),
        0x000A => RpcDecision::Allow(RpcClass::RmGetInfoReadOnly),
        0x1000..=0x1FFF => RpcDecision::Deny(DeniedCategory::VbiosAccess),
        0x2000..=0x2FFF => RpcDecision::Deny(DeniedCategory::DisplayI2cDdc),
        0x3000..=0x3FFF => RpcDecision::Deny(DeniedCategory::PmuClockVoltage),
        0x4000..=0x4FFF => RpcDecision::Deny(DeniedCategory::EccFuseRegister),
        0x5000..=0x5FFF => RpcDecision::Deny(DeniedCategory::HostPhysicalDma),
        _ => RpcDecision::Deny(DeniedCategory::UnknownDefaultDeny),
    }
}

/// Returns `true` if and only if `function_id` is explicitly allowlisted.
pub const fn is_rpc_command_allowed(function_id: u32) -> bool {
    matches!(classify_rpc_command(function_id), RpcDecision::Allow(_))
}

/// Validates an RPC header and authorizes its command under default-deny policy.
pub const fn authorize_rpc_frame(header: RpcHeader) -> Result<RpcClass, VgspError> {
    if let Err(err) = validate_rpc_header(header) {
        return Err(err);
    }
    match classify_rpc_command(header.function_id) {
        RpcDecision::Allow(class) => Ok(class),
        RpcDecision::Deny(reason) => Err(VgspError::CommandDenied(reason)),
    }
}
