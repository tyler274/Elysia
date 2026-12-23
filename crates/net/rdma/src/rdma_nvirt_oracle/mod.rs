// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe differential Linux-vs-Elysia RDMA (`uverbs`/RoCEv2/UET) and
//! multi-hypervisor nested-virt policy oracle.

#[cfg(kani)]
mod kani_proofs;
#[cfg(all(test, loom))]
mod loom_tests;
pub mod nvirt_oracle;
pub mod rdma_oracle;

pub use nvirt_oracle::{
    CVE_2026_89775, CVE_2026_99312, GuestMode, HypervisorKind, NvirtAuditReport, NvirtDiffResult,
    NvirtViolation, VmcbShadowPolicy, audit_vmcb_policy, compare_hypervisor_ux,
};
pub use rdma_oracle::{
    ACCESS_LOCAL_WRITE, ACCESS_REMOTE_ATOMIC, ACCESS_REMOTE_READ, ACCESS_REMOTE_WRITE, CqEntry,
    CqQpRing, DcqcnParams, DifferentialVerdict, MrError, MrSpec, QpState, QpTransitionGuard,
    RdmaFuzzSummary, UetError, UetPacketHeader, compare_qp_transition, compare_uet_packet,
    compare_uverbs_mr, dcqcn_step, qp_transition_allowed, run_differential_fuzz,
    validate_mr_region, validate_uet_packet,
};
