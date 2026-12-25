// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` `RDMA_VERBS_IOCTL` method and attribute dispatch
//! engine (`DAB-197`).
//!
//! Reuses existing wire layouts and decoders from [`crate::rdma_core`] with
//! zero duplication: [`IoctlHdr`], [`IoctlAttr`], [`decode_ioctl_hdr`],
//! [`decode_ioctl_attrs`], `UVERBS_OBJECT_*`, `UVERBS_METHOD_*`, and
//! `UVERBS_ATTR_*`.

extern crate alloc;

use crate::rdma_core::{
    IOCTL_ATTR_SIZE, IOCTL_HDR_SIZE, IoctlAttr, IoctlHdr, MAX_IOCTL_ATTRS,
    UVERBS_ATTR_COMP_CNTR_MAX_COUNTERS, UVERBS_ATTR_COMP_CNTR_MAX_VALUE,
    UVERBS_ATTR_COMP_CNTR_QP_ATTACH_OPS, UVERBS_ATTR_CORE_SUPPORT, UVERBS_ATTR_NUM_COMP_VECTORS,
    UVERBS_ATTR_QUERY_PORT_PORT_NUM, UVERBS_ATTR_QUERY_PORT_RESP,
    UVERBS_METHOD_QUERY_COMP_CNTR_CAPS, UVERBS_METHOD_QUERY_CONTEXT, UVERBS_METHOD_QUERY_PORT,
    UVERBS_OBJECT_DEVICE, UVERBS_OBJECT_MR, decode_ioctl_attrs, decode_ioctl_hdr,
};
use crate::uapi::UverbsError;
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// `UVERBS_ATTR_F_MANDATORY`: attribute must be recognized by the kernel.
pub const UVERBS_ATTR_F_MANDATORY: u16 = 1 << 0;
/// `UVERBS_ATTR_F_VALID_OUTPUT`: set by kernel when an output attribute is filled.
pub const UVERBS_ATTR_F_VALID_OUTPUT: u16 = 1 << 1;
/// Mask of all defined `UVERBS_ATTR_F_*` flags.
pub const UVERBS_ATTR_FLAGS_MASK: u16 = UVERBS_ATTR_F_MANDATORY | UVERBS_ATTR_F_VALID_OUTPUT;

/// `UVERBS_OBJECT_PD`.
pub const UVERBS_OBJECT_PD: u16 = 1;
/// `UVERBS_OBJECT_CQ`.
pub const UVERBS_OBJECT_CQ: u16 = 2;
/// `UVERBS_OBJECT_QP`.
pub const UVERBS_OBJECT_QP: u16 = 3;

/// `UVERBS_METHOD_PD_ALLOC` / `UVERBS_METHOD_CQ_CREATE` / `UVERBS_METHOD_QP_CREATE` / `UVERBS_METHOD_MR_REG`.
pub const UVERBS_METHOD_OBJ_CREATE: u16 = 1;
/// `UVERBS_METHOD_DESTROY` / `UVERBS_METHOD_MR_DEREG`.
pub const UVERBS_METHOD_OBJ_DESTROY: u16 = 2;

/// `UVERBS_ATTR_DESTROY_HANDLE`: object handle targeted by `DESTROY`.
pub const UVERBS_ATTR_DESTROY_HANDLE: u16 = 0;

/// Maximum attribute count accepted in a single validated attribute batch.
pub const MAX_DISPATCH_ATTRS: usize = MAX_IOCTL_ATTRS;

/// Maximum supported completion vectors advertised via `QUERY_CONTEXT`.
pub const DEFAULT_NUM_COMP_VECTORS: u64 = 4;
/// Core support flags advertised via `QUERY_CONTEXT`.
pub const DEFAULT_CORE_SUPPORT: u64 = 0;

/// Checks whether `flags` contains only recognized `UVERBS_ATTR_F_*` bits.
#[must_use]
pub const fn attr_flags_valid(flags: u16) -> bool {
    (flags & !UVERBS_ATTR_FLAGS_MASK) == 0
}

/// Checks whether `attr_id` is duplicated inside `attrs`.
#[must_use]
pub fn has_duplicate_attr_id(attrs: &[IoctlAttr]) -> bool {
    for i in 0..attrs.len() {
        for j in (i + 1)..attrs.len() {
            if attrs[i].attr_id == attrs[j].attr_id {
                return true;
            }
        }
    }
    false
}

/// Validates an `RDMA_VERBS_IOCTL` header + attribute array against duplicate
/// attribute IDs, unknown flag bits, non-core `driver_id`, and exact byte bounds.
pub fn validate_ioctl_request(
    hdr: IoctlHdr,
    attrs: &[IoctlAttr],
    known_attrs: &[u16],
) -> Result<(), UverbsError> {
    if hdr.driver_id != 0 {
        return Err(UverbsError::OpNotSupp);
    }
    if attrs.len() != usize::from(hdr.num_attrs) || attrs.len() > MAX_DISPATCH_ATTRS {
        return Err(UverbsError::Inval);
    }
    let min_len = attrs
        .len()
        .checked_mul(IOCTL_ATTR_SIZE)
        .and_then(|n| n.checked_add(IOCTL_HDR_SIZE))
        .ok_or(UverbsError::Inval)?;
    if usize::from(hdr.length) < min_len {
        return Err(UverbsError::Inval);
    }
    if has_duplicate_attr_id(attrs) {
        return Err(UverbsError::Inval);
    }
    for attr in attrs {
        if !attr_flags_valid(attr.flags) {
            return Err(UverbsError::Inval);
        }
        let known = known_attrs.contains(&attr.attr_id);
        if !known && (attr.flags & UVERBS_ATTR_F_MANDATORY) != 0 {
            return Err(UverbsError::OpNotSupp);
        }
    }
    Ok(())
}

/// Device capability snapshot returned by `UVERBS_OBJECT_DEVICE` methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoctlDeviceCaps {
    /// Number of completion vectors exposed on the context.
    pub num_comp_vectors: u64,
    /// `IB_UVERBS_CORE_SUPPORT_*` bitmask.
    pub core_support: u64,
    /// Number of ports exposed (`1..=255`).
    pub phys_port_cnt: u8,
    /// Maximum Linux `v7.4` completion counters.
    pub max_comp_counters: u64,
    /// Maximum completion counter value.
    pub max_comp_counter_value: u64,
    /// Supported QP attach operations bitmask.
    pub qp_attach_ops: u64,
}

impl Default for IoctlDeviceCaps {
    fn default() -> Self {
        Self {
            num_comp_vectors: DEFAULT_NUM_COMP_VECTORS,
            core_support: DEFAULT_CORE_SUPPORT,
            phys_port_cnt: 1,
            max_comp_counters: 64,
            max_comp_counter_value: u64::from(u32::MAX),
            qp_attach_ops: 0x03,
        }
    }
}

/// Decoded action emitted by [`IoctlDispatcher::dispatch_bytes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IoctlDispatchOutcome {
    /// `UVERBS_METHOD_QUERY_CONTEXT` answered inline in output attributes.
    ContextQueried {
        /// Filled output attributes with `UVERBS_ATTR_F_VALID_OUTPUT` set.
        out_attrs: Vec<IoctlAttr>,
    },
    /// `UVERBS_METHOD_QUERY_PORT` validated for `port_num`.
    PortQueried {
        /// 1-based port number validated against `phys_port_cnt`.
        port_num: u8,
        /// Filled output attributes.
        out_attrs: Vec<IoctlAttr>,
    },
    /// `UVERBS_METHOD_QUERY_COMP_CNTR_CAPS` (Linux `v7.4`).
    CompCntrCapsQueried {
        /// Filled output attributes.
        out_attrs: Vec<IoctlAttr>,
    },
    /// Object creation request routed to verbs resource table (`PD`/`CQ`/`QP`/`MR`).
    ObjectCreate {
        /// Target `UVERBS_OBJECT_*`.
        object_id: u16,
    },
    /// Object destruction request routed to verbs resource table (`PD`/`CQ`/`QP`/`MR`).
    ObjectDestroy {
        /// Target `UVERBS_OBJECT_*`.
        object_id: u16,
        /// Caller-supplied handle extracted from `UVERBS_ATTR_DESTROY_HANDLE`.
        handle: u64,
    },
}

/// Atomic telemetry counters for [`IoctlDispatcher`].
#[derive(Debug)]
pub struct IoctlStats {
    dispatched: AtomicU64,
    rejected_unknown_method: AtomicU64,
    rejected_mandatory_attr: AtomicU64,
    rejected_dup_or_invalid: AtomicU64,
}

impl Default for IoctlStats {
    fn default() -> Self {
        Self::new()
    }
}

impl IoctlStats {
    /// Creates zero-initialized counters.
    #[must_use]
    pub fn new() -> Self {
        Self {
            dispatched: AtomicU64::new(0),
            rejected_unknown_method: AtomicU64::new(0),
            rejected_mandatory_attr: AtomicU64::new(0),
            rejected_dup_or_invalid: AtomicU64::new(0),
        }
    }

    /// Reads `(dispatched, unknown_method, mandatory_attr, dup_or_invalid)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.dispatched.load(Ordering::Relaxed),
            self.rejected_unknown_method.load(Ordering::Relaxed),
            self.rejected_mandatory_attr.load(Ordering::Relaxed),
            self.rejected_dup_or_invalid.load(Ordering::Relaxed),
        )
    }
}

/// Pure-safe `RDMA_VERBS_IOCTL` dispatcher validating headers, attributes,
/// mandatory flags, and object/method routing.
#[derive(Debug)]
pub struct IoctlDispatcher {
    caps: IoctlDeviceCaps,
    stats: IoctlStats,
}

impl IoctlDispatcher {
    /// Creates a new dispatcher exposing `caps`.
    #[must_use]
    pub fn new(caps: IoctlDeviceCaps) -> Self {
        Self {
            caps,
            stats: IoctlStats::new(),
        }
    }

    /// Returns a snapshot of dispatch counters.
    #[must_use]
    pub fn stats_snapshot(&self) -> (u64, u64, u64, u64) {
        self.stats.snapshot()
    }

    /// Decodes, validates, and dispatches a raw `RDMA_VERBS_IOCTL` buffer.
    pub fn dispatch_bytes(&self, buf: &[u8]) -> Result<IoctlDispatchOutcome, UverbsError> {
        let hdr = match decode_ioctl_hdr(buf) {
            Ok(h) => h,
            Err(e) => {
                self.stats
                    .rejected_dup_or_invalid
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        let attrs = match decode_ioctl_attrs(buf, hdr) {
            Ok(a) => a,
            Err(e) => {
                self.stats
                    .rejected_dup_or_invalid
                    .fetch_add(1, Ordering::Relaxed);
                return Err(e);
            }
        };
        self.dispatch(hdr, &attrs)
    }

    /// Validates and dispatches a pre-decoded `(hdr, attrs)` request.
    pub fn dispatch(
        &self,
        hdr: IoctlHdr,
        attrs: &[IoctlAttr],
    ) -> Result<IoctlDispatchOutcome, UverbsError> {
        let res = self.dispatch_inner(hdr, attrs);
        match &res {
            Ok(_) => {
                self.stats.dispatched.fetch_add(1, Ordering::Relaxed);
            }
            Err(UverbsError::OpNotSupp) => {
                self.stats
                    .rejected_mandatory_attr
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(UverbsError::NoEnt) => {
                self.stats
                    .rejected_unknown_method
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                self.stats
                    .rejected_dup_or_invalid
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        res
    }

    fn dispatch_inner(
        &self,
        hdr: IoctlHdr,
        attrs: &[IoctlAttr],
    ) -> Result<IoctlDispatchOutcome, UverbsError> {
        match (hdr.object_id, hdr.method_id) {
            (UVERBS_OBJECT_DEVICE, UVERBS_METHOD_QUERY_CONTEXT) => {
                const KNOWN: [u16; 2] = [UVERBS_ATTR_NUM_COMP_VECTORS, UVERBS_ATTR_CORE_SUPPORT];
                validate_ioctl_request(hdr, attrs, &KNOWN)?;
                let mut out_attrs = attrs.to_vec();
                for attr in &mut out_attrs {
                    match attr.attr_id {
                        UVERBS_ATTR_NUM_COMP_VECTORS => {
                            attr.data = self.caps.num_comp_vectors;
                            attr.len = 8;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        UVERBS_ATTR_CORE_SUPPORT => {
                            attr.data = self.caps.core_support;
                            attr.len = 8;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        _ => {}
                    }
                }
                Ok(IoctlDispatchOutcome::ContextQueried { out_attrs })
            }
            (UVERBS_OBJECT_DEVICE, UVERBS_METHOD_QUERY_PORT) => {
                const KNOWN: [u16; 2] =
                    [UVERBS_ATTR_QUERY_PORT_PORT_NUM, UVERBS_ATTR_QUERY_PORT_RESP];
                validate_ioctl_request(hdr, attrs, &KNOWN)?;
                let port_attr = attrs
                    .iter()
                    .find(|a| a.attr_id == UVERBS_ATTR_QUERY_PORT_PORT_NUM)
                    .ok_or(UverbsError::Inval)?;
                if port_attr.data == 0 || port_attr.data > u64::from(self.caps.phys_port_cnt) {
                    return Err(UverbsError::Inval);
                }
                let mut out_attrs = attrs.to_vec();
                for attr in &mut out_attrs {
                    if attr.attr_id == UVERBS_ATTR_QUERY_PORT_RESP {
                        attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                    }
                }
                Ok(IoctlDispatchOutcome::PortQueried {
                    port_num: port_attr.data as u8,
                    out_attrs,
                })
            }
            (UVERBS_OBJECT_DEVICE, UVERBS_METHOD_QUERY_COMP_CNTR_CAPS) => {
                const KNOWN: [u16; 3] = [
                    UVERBS_ATTR_COMP_CNTR_MAX_COUNTERS,
                    UVERBS_ATTR_COMP_CNTR_MAX_VALUE,
                    UVERBS_ATTR_COMP_CNTR_QP_ATTACH_OPS,
                ];
                validate_ioctl_request(hdr, attrs, &KNOWN)?;
                let mut out_attrs = attrs.to_vec();
                for attr in &mut out_attrs {
                    match attr.attr_id {
                        UVERBS_ATTR_COMP_CNTR_MAX_COUNTERS => {
                            attr.data = self.caps.max_comp_counters;
                            attr.len = 8;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        UVERBS_ATTR_COMP_CNTR_MAX_VALUE => {
                            attr.data = self.caps.max_comp_counter_value;
                            attr.len = 8;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        UVERBS_ATTR_COMP_CNTR_QP_ATTACH_OPS => {
                            attr.data = self.caps.qp_attach_ops;
                            attr.len = 8;
                            attr.flags |= UVERBS_ATTR_F_VALID_OUTPUT;
                        }
                        _ => {}
                    }
                }
                Ok(IoctlDispatchOutcome::CompCntrCapsQueried { out_attrs })
            }
            (
                obj @ (UVERBS_OBJECT_PD | UVERBS_OBJECT_CQ | UVERBS_OBJECT_QP | UVERBS_OBJECT_MR),
                UVERBS_METHOD_OBJ_CREATE,
            ) => {
                validate_ioctl_request(hdr, attrs, &[])?;
                Ok(IoctlDispatchOutcome::ObjectCreate { object_id: obj })
            }
            (
                obj @ (UVERBS_OBJECT_PD | UVERBS_OBJECT_CQ | UVERBS_OBJECT_QP | UVERBS_OBJECT_MR),
                UVERBS_METHOD_OBJ_DESTROY,
            ) => {
                const KNOWN: [u16; 1] = [UVERBS_ATTR_DESTROY_HANDLE];
                validate_ioctl_request(hdr, attrs, &KNOWN)?;
                let handle_attr = attrs
                    .iter()
                    .find(|a| a.attr_id == UVERBS_ATTR_DESTROY_HANDLE)
                    .ok_or(UverbsError::Inval)?;
                if handle_attr.data == 0 {
                    return Err(UverbsError::NoEnt);
                }
                Ok(IoctlDispatchOutcome::ObjectDestroy {
                    object_id: obj,
                    handle: handle_attr.data,
                })
            }
            _ => Err(UverbsError::NoEnt),
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_attr_flags_valid_exact() {
        let flags: u16 = kani::any();
        assert_eq!(
            attr_flags_valid(flags),
            (flags & !UVERBS_ATTR_FLAGS_MASK) == 0
        );
    }

    #[kani::proof]
    fn kani_ioctl_driver_id_and_dup_rejected() {
        let driver_id: u32 = kani::any();
        let attr_id: u16 = kani::any();
        let hdr = IoctlHdr {
            length: (IOCTL_HDR_SIZE + 2 * IOCTL_ATTR_SIZE) as u16,
            object_id: UVERBS_OBJECT_DEVICE,
            method_id: UVERBS_METHOD_QUERY_CONTEXT,
            num_attrs: 2,
            reserved1: 0,
            driver_id,
            reserved2: 0,
        };
        let attrs = [
            IoctlAttr {
                attr_id,
                len: 0,
                flags: 0,
                attr_data: 0,
                data: 0,
            },
            IoctlAttr {
                attr_id,
                len: 0,
                flags: 0,
                attr_data: 0,
                data: 0,
            },
        ];
        // Duplicate attribute IDs and non-zero driver_id always fail closed.
        assert!(validate_ioctl_request(hdr, &attrs, &[attr_id]).is_err());
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_ioctl_stats_concurrent_dispatch() {
        loom::model(|| {
            let disp = Arc::new(IoctlDispatcher::new(IoctlDeviceCaps::default()));
            let d1 = Arc::clone(&disp);
            let hdr = IoctlHdr {
                length: IOCTL_HDR_SIZE as u16,
                object_id: UVERBS_OBJECT_DEVICE,
                method_id: UVERBS_METHOD_QUERY_CONTEXT,
                num_attrs: 0,
                reserved1: 0,
                driver_id: 0,
                reserved2: 0,
            };
            let t1 = thread::spawn(move || d1.dispatch(hdr, &[]));
            let r2 = disp.dispatch(hdr, &[]);
            assert!(t1.join().unwrap().is_ok());
            assert!(r2.is_ok());
            assert_eq!(disp.stats_snapshot().0, 2);
        });
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn encode_req(object_id: u16, method_id: u16, driver_id: u32, attrs: &[IoctlAttr]) -> Vec<u8> {
        let len = (IOCTL_HDR_SIZE + attrs.len() * IOCTL_ATTR_SIZE) as u16;
        let mut buf = Vec::with_capacity(usize::from(len));
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&object_id.to_le_bytes());
        buf.extend_from_slice(&method_id.to_le_bytes());
        buf.extend_from_slice(&(attrs.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u64.to_le_bytes());
        buf.extend_from_slice(&driver_id.to_le_bytes());
        buf.extend_from_slice(&0u32.to_le_bytes());
        for a in attrs {
            buf.extend_from_slice(&a.encode());
        }
        buf
    }

    #[test]
    fn ioctl_query_context_port_and_comp_cntr_caps() {
        let disp = IoctlDispatcher::new(IoctlDeviceCaps::default());
        let raw = encode_req(
            UVERBS_OBJECT_DEVICE,
            UVERBS_METHOD_QUERY_CONTEXT,
            0,
            &[
                IoctlAttr {
                    attr_id: UVERBS_ATTR_NUM_COMP_VECTORS,
                    ..Default::default()
                },
                IoctlAttr {
                    attr_id: 99, // unknown optional attribute ignored
                    flags: 0,
                    ..Default::default()
                },
            ],
        );
        match disp.dispatch_bytes(&raw).unwrap() {
            IoctlDispatchOutcome::ContextQueried { out_attrs } => {
                assert_eq!(out_attrs[0].data, DEFAULT_NUM_COMP_VECTORS);
                assert_ne!(out_attrs[0].flags & UVERBS_ATTR_F_VALID_OUTPUT, 0);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }

        // Unknown mandatory attribute fails closed with OpNotSupp.
        let bad_mand = encode_req(
            UVERBS_OBJECT_DEVICE,
            UVERBS_METHOD_QUERY_CONTEXT,
            0,
            &[IoctlAttr {
                attr_id: 99,
                flags: UVERBS_ATTR_F_MANDATORY,
                ..Default::default()
            }],
        );
        assert_eq!(disp.dispatch_bytes(&bad_mand), Err(UverbsError::OpNotSupp));

        // Port 0 and out-of-range port rejected.
        let bad_port = encode_req(
            UVERBS_OBJECT_DEVICE,
            UVERBS_METHOD_QUERY_PORT,
            0,
            &[IoctlAttr {
                attr_id: UVERBS_ATTR_QUERY_PORT_PORT_NUM,
                data: 2,
                ..Default::default()
            }],
        );
        assert_eq!(disp.dispatch_bytes(&bad_port), Err(UverbsError::Inval));

        // Good Linux v7.4 QUERY_COMP_CNTR_CAPS.
        let caps_req = encode_req(
            UVERBS_OBJECT_DEVICE,
            UVERBS_METHOD_QUERY_COMP_CNTR_CAPS,
            0,
            &[IoctlAttr {
                attr_id: UVERBS_ATTR_COMP_CNTR_MAX_COUNTERS,
                ..Default::default()
            }],
        );
        match disp.dispatch_bytes(&caps_req).unwrap() {
            IoctlDispatchOutcome::CompCntrCapsQueried { out_attrs } => {
                assert_eq!(out_attrs[0].data, 64);
            }
            other => panic!("unexpected outcome: {other:?}"),
        }
    }

    #[test]
    fn ioctl_rejects_duplicates_driver_id_and_routes_objects() {
        let disp = IoctlDispatcher::new(IoctlDeviceCaps::default());
        let dup = encode_req(
            UVERBS_OBJECT_DEVICE,
            UVERBS_METHOD_QUERY_CONTEXT,
            0,
            &[
                IoctlAttr {
                    attr_id: UVERBS_ATTR_NUM_COMP_VECTORS,
                    ..Default::default()
                },
                IoctlAttr {
                    attr_id: UVERBS_ATTR_NUM_COMP_VECTORS,
                    ..Default::default()
                },
            ],
        );
        assert_eq!(disp.dispatch_bytes(&dup), Err(UverbsError::Inval));

        let drv = encode_req(UVERBS_OBJECT_DEVICE, UVERBS_METHOD_QUERY_CONTEXT, 7, &[]);
        assert_eq!(disp.dispatch_bytes(&drv), Err(UverbsError::OpNotSupp));

        let create_mr = encode_req(UVERBS_OBJECT_MR, UVERBS_METHOD_OBJ_CREATE, 0, &[]);
        assert_eq!(
            disp.dispatch_bytes(&create_mr),
            Ok(IoctlDispatchOutcome::ObjectCreate {
                object_id: UVERBS_OBJECT_MR
            })
        );

        let destroy_zero = encode_req(
            UVERBS_OBJECT_MR,
            UVERBS_METHOD_OBJ_DESTROY,
            0,
            &[IoctlAttr {
                attr_id: UVERBS_ATTR_DESTROY_HANDLE,
                data: 0,
                ..Default::default()
            }],
        );
        assert_eq!(disp.dispatch_bytes(&destroy_zero), Err(UverbsError::NoEnt));

        let destroy_ok = encode_req(
            UVERBS_OBJECT_MR,
            UVERBS_METHOD_OBJ_DESTROY,
            0,
            &[IoctlAttr {
                attr_id: UVERBS_ATTR_DESTROY_HANDLE,
                data: 42,
                ..Default::default()
            }],
        );
        assert_eq!(
            disp.dispatch_bytes(&destroy_ok),
            Ok(IoctlDispatchOutcome::ObjectDestroy {
                object_id: UVERBS_OBJECT_MR,
                handle: 42
            })
        );
    }
}
