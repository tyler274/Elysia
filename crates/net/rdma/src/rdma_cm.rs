// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-safe `#![no_std]` `/dev/infiniband/rdma_cm` connection manager
//! (`DAB-187`).
//!
//! Reuses existing constants, codecs, and lifecycle types from
//! [`crate::rdma_core`] (`UcmCmdHdr`, `UcmCreateIdReq`, `UcmDestroyIdReq`,
//! `UcmaEvent`, `UcmaFile`, `UcmaState`, `RDMA_USER_CM_CMD_*`,
//! `RDMA_CM_EVENT_*`, `decode_ucm_hdr`, `decode_ucm_create_id`,
//! `decode_ucm_destroy_id`) with zero duplication.

extern crate alloc;

use crate::rdma_core::{
    RDMA_CM_EVENT_DISCONNECTED, RDMA_CM_EVENT_ESTABLISHED, RDMA_USER_CM_CMD_BIND_IP,
    RDMA_USER_CM_CMD_CONNECT, RDMA_USER_CM_CMD_CREATE_ID, RDMA_USER_CM_CMD_DESTROY_ID,
    RDMA_USER_CM_CMD_DISCONNECT, RDMA_USER_CM_CMD_GET_EVENT, RDMA_USER_CM_CMD_LISTEN,
    RDMA_USER_CM_CMD_RESOLVE_IP, RDMA_USER_CM_CMD_RESOLVE_ROUTE, UcmCreateIdReq, UcmaEvent,
    UcmaFile, UcmaState, decode_ucm_create_id, decode_ucm_destroy_id, decode_ucm_hdr,
};
use crate::uapi::UverbsError;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// `RDMA_USER_CM_CMD_ACCEPT`.
pub const RDMA_USER_CM_CMD_ACCEPT: u32 = 8;
/// `RDMA_USER_CM_CMD_REJECT`.
pub const RDMA_USER_CM_CMD_REJECT: u32 = 9;
/// `RDMA_USER_CM_CMD_JOIN_IP_MCAST`.
pub const RDMA_USER_CM_CMD_JOIN_IP_MCAST: u32 = 13;
/// `RDMA_USER_CM_CMD_LEAVE_MCAST`.
pub const RDMA_USER_CM_CMD_LEAVE_MCAST: u32 = 14;

/// `RDMA_CM_EVENT_CONNECT_REQUEST`.
pub const RDMA_CM_EVENT_CONNECT_REQUEST: u32 = 4;
/// `RDMA_CM_EVENT_REJECTED`.
pub const RDMA_CM_EVENT_REJECTED: u32 = 8;
/// `RDMA_CM_EVENT_TIMEWAIT_EXIT`.
pub const RDMA_CM_EVENT_TIMEWAIT_EXIT: u32 = 15;

/// Maximum private data bytes accepted in `UcmConnParam` (`RDMA_MAX_PRIVATE_DATA`).
pub const RDMA_CM_MAX_PRIVATE_DATA: usize = 56;
/// Maximum InfiniBand 3-bit retry / RNR retry count.
pub const RDMA_CM_MAX_RETRY: u8 = 7;
/// Maximum pending events queued per open `rdma_cm` file handle.
pub const MAX_CM_EVENTS: usize = 64;
/// Maximum multicast memberships per CM ID.
pub const MAX_CM_MCAST_PER_ID: usize = 16;

/// Encoded socket endpoint bound or targeted by a `rdma_cm` ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UcmEndpoint {
    /// IPv4 address (zero for IPv6) or IPv6 address bytes in network order.
    pub addr: [u8; 16],
    /// True if IPv6 (`AF_INET6`), false if IPv4 (`AF_INET` in first 4 bytes).
    pub is_ipv6: bool,
    /// Transport port number in host order.
    pub port: u16,
}

impl UcmEndpoint {
    /// Constructs an IPv4 endpoint.
    #[must_use]
    pub const fn ipv4(octets: [u8; 4], port: u16) -> Self {
        let mut addr = [0u8; 16];
        addr[0] = octets[0];
        addr[1] = octets[1];
        addr[2] = octets[2];
        addr[3] = octets[3];
        Self {
            addr,
            is_ipv6: false,
            port,
        }
    }
}

/// Validated connection parameters for `RDMA_USER_CM_CMD_CONNECT`/`ACCEPT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UcmConnParam {
    /// Bound QP number.
    pub qp_num: u32,
    /// Private data byte length (`<= RDMA_CM_MAX_PRIVATE_DATA`).
    pub private_data_len: u8,
    /// Responder resources (`RDMA READ`/`ATOMIC`).
    pub responder_resources: u8,
    /// Initiator depth (`RDMA READ`/`ATOMIC`).
    pub initiator_depth: u8,
    /// Flow control flag.
    pub flow_control: bool,
    /// Transport retry count (`<= RDMA_CM_MAX_RETRY`).
    pub retry_count: u8,
    /// Receiver-not-ready retry count (`<= RDMA_CM_MAX_RETRY`).
    pub rnr_retry_count: u8,
}

impl UcmConnParam {
    /// Validates retry and private-data bounds.
    pub const fn validate(self) -> Result<(), UverbsError> {
        if self.private_data_len as usize > RDMA_CM_MAX_PRIVATE_DATA {
            return Err(UverbsError::Inval);
        }
        if self.retry_count > RDMA_CM_MAX_RETRY || self.rnr_retry_count > RDMA_CM_MAX_RETRY {
            return Err(UverbsError::Inval);
        }
        Ok(())
    }
}

/// Encodes the fixed 24-byte response prefix for `struct rdma_ucm_event_resp`.
#[must_use]
pub const fn encode_ucm_event_resp(ev: UcmaEvent) -> [u8; 24] {
    let uid = ev.uid.to_le_bytes();
    let id = ev.id.to_le_bytes();
    let event = ev.event.to_le_bytes();
    let status = ev.status.to_le_bytes();
    [
        uid[0], uid[1], uid[2], uid[3], uid[4], uid[5], uid[6], uid[7], id[0], id[1], id[2], id[3],
        event[0], event[1], event[2], event[3], status[0], status[1], status[2], status[3], 0, 0,
        0, 0,
    ]
}

/// Atomic telemetry counters for [`RdmaCmManager`].
#[derive(Debug)]
pub struct CmStats {
    ids_created: AtomicU64,
    connections_established: AtomicU64,
    connections_rejected: AtomicU64,
    mcast_joins: AtomicU64,
}

impl Default for CmStats {
    fn default() -> Self {
        Self::new()
    }
}

impl CmStats {
    /// Creates zero-initialized counters.
    #[must_use]
    pub fn new() -> Self {
        Self {
            ids_created: AtomicU64::new(0),
            connections_established: AtomicU64::new(0),
            connections_rejected: AtomicU64::new(0),
            mcast_joins: AtomicU64::new(0),
        }
    }

    /// Reads `(ids_created, established, rejected, mcast_joins)`.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64, u64) {
        (
            self.ids_created.load(Ordering::Relaxed),
            self.connections_established.load(Ordering::Relaxed),
            self.connections_rejected.load(Ordering::Relaxed),
            self.mcast_joins.load(Ordering::Relaxed),
        )
    }
}

#[derive(Debug)]
struct CmFileCtx {
    file: UcmaFile,
    owners: BTreeMap<u32, u64>,
    bound: BTreeMap<u32, UcmEndpoint>,
    peers: BTreeMap<u32, (u64, u32)>,
    mcast: BTreeMap<u32, Vec<UcmEndpoint>>,
    extra_events: VecDeque<UcmaEvent>,
}

impl CmFileCtx {
    fn new() -> Self {
        Self {
            file: UcmaFile::new(),
            owners: BTreeMap::new(),
            bound: BTreeMap::new(),
            peers: BTreeMap::new(),
            mcast: BTreeMap::new(),
            extra_events: VecDeque::new(),
        }
    }

    fn push_event(&mut self, ev: UcmaEvent) -> Result<(), UverbsError> {
        if self.extra_events.len() >= MAX_CM_EVENTS {
            return Err(UverbsError::NoMem);
        }
        self.extra_events.push_back(ev);
        Ok(())
    }

    fn pop_event(&mut self) -> Option<UcmaEvent> {
        self.file
            .pop_event()
            .or_else(|| self.extra_events.pop_front())
    }
}

/// Result of dispatching a raw `/dev/infiniband/rdma_cm` write command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmDispatchResult {
    /// Newly created CM ID handle.
    CreatedId(u32),
    /// Destroyed CM ID reported event count.
    DestroyedId(u32),
    /// Transitioned to the specified [`UcmaState`].
    Transitioned(UcmaState),
    /// Popped next queued event (if any).
    Event(Option<UcmaEvent>),
}

/// Multi-file `/dev/infiniband/rdma_cm` connection manager enforcing per-file
/// handle isolation, bounded event queues, active/passive handshakes, and
/// multicast membership cleanup.
#[derive(Debug)]
pub struct RdmaCmManager {
    files: BTreeMap<u64, CmFileCtx>,
    listeners: BTreeMap<UcmEndpoint, (u64, u32)>,
    stats: CmStats,
}

impl Default for RdmaCmManager {
    fn default() -> Self {
        Self::new()
    }
}

impl RdmaCmManager {
    /// Creates an empty connection manager.
    #[must_use]
    pub fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            listeners: BTreeMap::new(),
            stats: CmStats::new(),
        }
    }

    /// Reads `(ids_created, established, rejected, mcast_joins)`.
    #[must_use]
    pub fn stats_snapshot(&self) -> (u64, u64, u64, u64) {
        self.stats.snapshot()
    }

    /// Opens a new isolated `/dev/infiniband/rdma_cm` file context.
    pub fn open_file(&mut self, file_id: u64) -> Result<(), UverbsError> {
        if self.files.contains_key(&file_id) {
            return Err(UverbsError::Inval);
        }
        self.files.insert(file_id, CmFileCtx::new());
        Ok(())
    }

    /// Closes `file_id`, removing all listeners, IDs, and multicast memberships.
    pub fn close_file(&mut self, file_id: u64) {
        if let Some(mut ctx) = self.files.remove(&file_id) {
            self.listeners.retain(|_, &mut (fid, _)| fid != file_id);
            ctx.file.teardown();
        }
    }

    /// Creates a new CM ID owned exclusively by `file_id`.
    pub fn create_id(&mut self, file_id: u64, req: &UcmCreateIdReq) -> Result<u32, UverbsError> {
        let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
        let id = ctx.file.create_id(req)?;
        ctx.owners.insert(id, req.uid);
        self.stats.ids_created.fetch_add(1, Ordering::Relaxed);
        Ok(id)
    }

    /// Destroys a CM ID owned by `file_id`.
    pub fn destroy_id(&mut self, file_id: u64, id: u32) -> Result<u32, UverbsError> {
        let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
        if !ctx.owners.contains_key(&id) {
            return Err(UverbsError::NoEnt);
        }
        let events = ctx.file.destroy_id(id)?;
        ctx.owners.remove(&id);
        ctx.bound.remove(&id);
        ctx.peers.remove(&id);
        ctx.mcast.remove(&id);
        ctx.extra_events.retain(|e| e.id != id);
        self.listeners
            .retain(|_, &mut (fid, lid)| !(fid == file_id && lid == id));
        Ok(events)
    }

    /// Binds `id` owned by `file_id` to `endpoint`.
    pub fn bind_ip(&mut self, file_id: u64, id: u32, ep: UcmEndpoint) -> Result<(), UverbsError> {
        let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
        if !ctx.owners.contains_key(&id) {
            return Err(UverbsError::NoEnt);
        }
        ctx.file.step(id, RDMA_USER_CM_CMD_BIND_IP)?;
        ctx.bound.insert(id, ep);
        Ok(())
    }

    /// Starts listening on a previously bound CM ID.
    pub fn listen(&mut self, file_id: u64, id: u32) -> Result<(), UverbsError> {
        let ep = {
            let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
            let ep = *ctx.bound.get(&id).ok_or(UverbsError::Inval)?;
            if ep.port == 0 {
                return Err(UverbsError::Inval);
            }
            if self.listeners.contains_key(&ep) {
                return Err(UverbsError::Busy);
            }
            ctx.file.step(id, RDMA_USER_CM_CMD_LISTEN)?;
            ep
        };
        self.listeners.insert(ep, (file_id, id));
        Ok(())
    }

    /// Resolves destination address and route on an active client CM ID.
    pub fn resolve_addr_and_route(&mut self, file_id: u64, id: u32) -> Result<(), UverbsError> {
        let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
        ctx.file.step(id, RDMA_USER_CM_CMD_RESOLVE_IP)?;
        ctx.file.step(id, RDMA_USER_CM_CMD_RESOLVE_ROUTE)?;
        Ok(())
    }

    /// Connects a route-resolved client CM ID to a listening `target` endpoint.
    pub fn connect(
        &mut self,
        client_file: u64,
        client_id: u32,
        target: UcmEndpoint,
        param: UcmConnParam,
    ) -> Result<(), UverbsError> {
        param.validate()?;
        if target.port == 0 {
            return Err(UverbsError::Inval);
        }
        let &(srv_file, srv_id) = self.listeners.get(&target).ok_or(UverbsError::NoEnt)?;
        let client_uid = {
            let ctx = self.files.get_mut(&client_file).ok_or(UverbsError::NoEnt)?;
            let uid = *ctx.owners.get(&client_id).ok_or(UverbsError::NoEnt)?;
            ctx.file.step(client_id, RDMA_USER_CM_CMD_CONNECT)?;
            ctx.peers.insert(client_id, (srv_file, srv_id));
            uid
        };
        let srv_ctx = self.files.get_mut(&srv_file).ok_or(UverbsError::NoEnt)?;
        let srv_uid = *srv_ctx.owners.get(&srv_id).ok_or(UverbsError::NoEnt)?;
        srv_ctx.peers.insert(srv_id, (client_file, client_id));
        srv_ctx.push_event(UcmaEvent {
            uid: srv_uid,
            id: srv_id,
            event: RDMA_CM_EVENT_CONNECT_REQUEST,
            status: 0,
        })?;
        // Ensure client also has its uid preserved for subsequent accept/reject.
        if let Some(cctx) = self.files.get_mut(&client_file) {
            cctx.owners.insert(client_id, client_uid);
        }
        self.stats
            .connections_established
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Server accepts a pending connection request, notifying both sides.
    pub fn accept(
        &mut self,
        srv_file: u64,
        srv_id: u32,
        param: UcmConnParam,
    ) -> Result<(), UverbsError> {
        param.validate()?;
        let (peer_file, peer_id, srv_uid) = {
            let ctx = self.files.get_mut(&srv_file).ok_or(UverbsError::NoEnt)?;
            let uid = *ctx.owners.get(&srv_id).ok_or(UverbsError::NoEnt)?;
            let &(pf, pid) = ctx.peers.get(&srv_id).ok_or(UverbsError::NoEnt)?;
            ctx.push_event(UcmaEvent {
                uid,
                id: srv_id,
                event: RDMA_CM_EVENT_ESTABLISHED,
                status: 0,
            })?;
            (pf, pid, uid)
        };
        let _ = srv_uid;
        if let Some(pctx) = self.files.get_mut(&peer_file)
            && let Some(&puid) = pctx.owners.get(&peer_id)
        {
            pctx.push_event(UcmaEvent {
                uid: puid,
                id: peer_id,
                event: RDMA_CM_EVENT_ESTABLISHED,
                status: 0,
            })?;
        }
        Ok(())
    }

    /// Server rejects a pending connection request, emitting `RDMA_CM_EVENT_REJECTED`.
    pub fn reject(&mut self, srv_file: u64, srv_id: u32) -> Result<(), UverbsError> {
        let (peer_file, peer_id) = {
            let ctx = self.files.get_mut(&srv_file).ok_or(UverbsError::NoEnt)?;
            if !ctx.owners.contains_key(&srv_id) {
                return Err(UverbsError::NoEnt);
            }
            ctx.peers.remove(&srv_id).ok_or(UverbsError::NoEnt)?
        };
        if let Some(pctx) = self.files.get_mut(&peer_file)
            && let Some(&puid) = pctx.owners.get(&peer_id)
        {
            pctx.peers.remove(&peer_id);
            pctx.push_event(UcmaEvent {
                uid: puid,
                id: peer_id,
                event: RDMA_CM_EVENT_REJECTED,
                status: -111,
            })?;
        }
        self.stats
            .connections_rejected
            .fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Joins a multicast group on `id` owned by `file_id`.
    pub fn join_multicast(
        &mut self,
        file_id: u64,
        id: u32,
        group: UcmEndpoint,
    ) -> Result<(), UverbsError> {
        let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
        if !ctx.owners.contains_key(&id) {
            return Err(UverbsError::NoEnt);
        }
        let list = ctx.mcast.entry(id).or_default();
        if list.contains(&group) {
            return Err(UverbsError::Busy);
        }
        if list.len() >= MAX_CM_MCAST_PER_ID {
            return Err(UverbsError::NoMem);
        }
        list.push(group);
        self.stats.mcast_joins.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Leaves a previously joined multicast group on `id`.
    pub fn leave_multicast(
        &mut self,
        file_id: u64,
        id: u32,
        group: UcmEndpoint,
    ) -> Result<(), UverbsError> {
        let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
        if !ctx.owners.contains_key(&id) {
            return Err(UverbsError::NoEnt);
        }
        let list = ctx.mcast.get_mut(&id).ok_or(UverbsError::NoEnt)?;
        let pos = list
            .iter()
            .position(|g| *g == group)
            .ok_or(UverbsError::NoEnt)?;
        list.remove(pos);
        Ok(())
    }

    /// Pops the next queued CM event for `file_id`.
    pub fn pop_event(&mut self, file_id: u64) -> Result<Option<UcmaEvent>, UverbsError> {
        let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
        Ok(ctx.pop_event())
    }

    /// Dispatches a raw `/dev/infiniband/rdma_cm` write command buffer for `file_id`.
    pub fn dispatch_write(
        &mut self,
        file_id: u64,
        buf: &[u8],
    ) -> Result<CmDispatchResult, UverbsError> {
        let (hdr, body) = decode_ucm_hdr(buf)?;
        match hdr.cmd {
            RDMA_USER_CM_CMD_CREATE_ID => {
                let req = decode_ucm_create_id(body)?;
                Ok(CmDispatchResult::CreatedId(self.create_id(file_id, &req)?))
            }
            RDMA_USER_CM_CMD_DESTROY_ID => {
                let req = decode_ucm_destroy_id(body)?;
                Ok(CmDispatchResult::DestroyedId(
                    self.destroy_id(file_id, req.id)?,
                ))
            }
            RDMA_USER_CM_CMD_GET_EVENT => Ok(CmDispatchResult::Event(self.pop_event(file_id)?)),
            RDMA_USER_CM_CMD_DISCONNECT => {
                if body.len() < 4 {
                    return Err(UverbsError::Inval);
                }
                let id = u32::from_le_bytes([body[0], body[1], body[2], body[3]]);
                let ctx = self.files.get_mut(&file_id).ok_or(UverbsError::NoEnt)?;
                let st = ctx.file.step(id, RDMA_USER_CM_CMD_DISCONNECT)?;
                let _ = RDMA_CM_EVENT_DISCONNECTED;
                Ok(CmDispatchResult::Transitioned(st))
            }
            _ => Err(UverbsError::OpNotSupp),
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_conn_param_validate_exact() {
        let param = UcmConnParam {
            qp_num: kani::any(),
            private_data_len: kani::any(),
            responder_resources: kani::any(),
            initiator_depth: kani::any(),
            flow_control: kani::any(),
            retry_count: kani::any(),
            rnr_retry_count: kani::any(),
        };
        let ok = param.private_data_len as usize <= RDMA_CM_MAX_PRIVATE_DATA
            && param.retry_count <= RDMA_CM_MAX_RETRY
            && param.rnr_retry_count <= RDMA_CM_MAX_RETRY;
        assert_eq!(param.validate().is_ok(), ok);
    }

    #[kani::proof]
    fn kani_ucm_event_resp_encodes_fields() {
        let ev = UcmaEvent {
            uid: kani::any(),
            id: kani::any(),
            event: kani::any(),
            status: kani::any(),
        };
        let wire = encode_ucm_event_resp(ev);
        assert_eq!(
            u64::from_le_bytes([
                wire[0], wire[1], wire[2], wire[3], wire[4], wire[5], wire[6], wire[7]
            ]),
            ev.uid
        );
        assert_eq!(
            u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]),
            ev.id
        );
        assert_eq!(
            u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]),
            ev.event
        );
        assert_eq!(
            i32::from_le_bytes([wire[16], wire[17], wire[18], wire[19]]),
            ev.status
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_cm_stats_concurrent_updates() {
        loom::model(|| {
            let stats = Arc::new(CmStats::new());
            let s1 = Arc::clone(&stats);
            let t1 = thread::spawn(move || {
                s1.ids_created.fetch_add(1, Ordering::Relaxed);
                s1.connections_established.fetch_add(1, Ordering::Relaxed);
            });
            stats.ids_created.fetch_add(1, Ordering::Relaxed);
            stats.mcast_joins.fetch_add(1, Ordering::Relaxed);
            t1.join().unwrap();
            assert_eq!(stats.snapshot(), (2, 1, 0, 1));
        });
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::loopback::IB_QPT_RC;
    use crate::rdma_core::RDMA_PS_TCP;

    #[test]
    fn rdma_cm_active_passive_handshake_and_cross_file_isolation() {
        let mut mgr = RdmaCmManager::new();
        mgr.open_file(1).unwrap();
        mgr.open_file(2).unwrap();

        let srv_req = UcmCreateIdReq {
            uid: 0x1111,
            response: 0,
            ps: RDMA_PS_TCP,
            qp_type: IB_QPT_RC,
            reserved: [0; 5],
        };
        let cli_req = UcmCreateIdReq {
            uid: 0x2222,
            ..srv_req
        };
        let srv_id = mgr.create_id(1, &srv_req).unwrap();
        let srv_id2 = mgr.create_id(1, &srv_req).unwrap();
        let cli_id = mgr.create_id(2, &cli_req).unwrap();

        // Cross-file destroy of file 1's second ID (not present in file 2) is denied,
        // and file 1's own ID namespace stays isolated from file 2.
        assert_eq!(mgr.destroy_id(2, srv_id2), Err(UverbsError::NoEnt));
        assert_eq!(mgr.destroy_id(1, srv_id2), Ok(0));

        let ep = UcmEndpoint::ipv4([127, 0, 0, 1], 4791);
        mgr.bind_ip(1, srv_id, ep).unwrap();
        mgr.listen(1, srv_id).unwrap();

        let param = UcmConnParam {
            qp_num: 1,
            private_data_len: 16,
            responder_resources: 4,
            initiator_depth: 4,
            flow_control: true,
            retry_count: 7,
            rnr_retry_count: 7,
        };
        mgr.resolve_addr_and_route(2, cli_id).unwrap();
        mgr.connect(2, cli_id, ep, param).unwrap();

        // Server sees CONNECT_REQUEST and accepts.
        let ev_srv = mgr.pop_event(1).unwrap().unwrap();
        assert_eq!(ev_srv.event, RDMA_CM_EVENT_CONNECT_REQUEST);
        assert_eq!(ev_srv.uid, 0x1111);
        mgr.accept(1, srv_id, param).unwrap();

        // Client sees ADDR_RESOLVED, ROUTE_RESOLVED, ESTABLISHED (from connect), ESTABLISHED (accept).
        let mut cli_events = Vec::new();
        while let Some(ev) = mgr.pop_event(2).unwrap() {
            cli_events.push(ev.event);
        }
        assert!(cli_events.contains(&RDMA_CM_EVENT_ESTABLISHED));
        let srv_est = mgr.pop_event(1).unwrap().unwrap();
        assert_eq!(srv_est.event, RDMA_CM_EVENT_ESTABLISHED);
        assert_eq!(mgr.stats_snapshot(), (3, 1, 0, 0));
    }

    #[test]
    fn rdma_cm_reject_multicast_and_write_dispatch() {
        let mut mgr = RdmaCmManager::new();
        mgr.open_file(1).unwrap();
        mgr.open_file(2).unwrap();

        // Wire CREATE_ID through dispatch_write.
        let mut raw = alloc::vec![0u8; 8 + 24];
        raw[0..4].copy_from_slice(&RDMA_USER_CM_CMD_CREATE_ID.to_le_bytes());
        raw[4..6].copy_from_slice(&24u16.to_le_bytes());
        raw[8..16].copy_from_slice(&0xABCDu64.to_le_bytes());
        raw[24..26].copy_from_slice(&RDMA_PS_TCP.to_le_bytes());
        raw[26] = IB_QPT_RC;
        let CmDispatchResult::CreatedId(id1) = mgr.dispatch_write(1, &raw).unwrap() else {
            panic!("expected CreatedId");
        };

        let grp = UcmEndpoint::ipv4([239, 1, 1, 1], 4791);
        mgr.join_multicast(1, id1, grp).unwrap();
        assert_eq!(mgr.join_multicast(1, id1, grp), Err(UverbsError::Busy));
        mgr.leave_multicast(1, id1, grp).unwrap();
        assert_eq!(mgr.leave_multicast(1, id1, grp), Err(UverbsError::NoEnt));

        // Bad retry count rejected fail-closed.
        let bad_param = UcmConnParam {
            qp_num: 1,
            private_data_len: 0,
            responder_resources: 0,
            initiator_depth: 0,
            flow_control: false,
            retry_count: RDMA_CM_MAX_RETRY + 1,
            rnr_retry_count: 0,
        };
        assert_eq!(bad_param.validate(), Err(UverbsError::Inval));

        // Reject flow emits RDMA_CM_EVENT_REJECTED on client.
        mgr.bind_ip(1, id1, UcmEndpoint::ipv4([127, 0, 0, 1], 5000))
            .unwrap();
        mgr.listen(1, id1).unwrap();
        let req2 = UcmCreateIdReq {
            uid: 0x9999,
            response: 0,
            ps: RDMA_PS_TCP,
            qp_type: IB_QPT_RC,
            reserved: [0; 5],
        };
        let id2 = mgr.create_id(2, &req2).unwrap();
        mgr.resolve_addr_and_route(2, id2).unwrap();
        let ok_param = UcmConnParam {
            retry_count: 3,
            ..bad_param
        };
        mgr.connect(2, id2, UcmEndpoint::ipv4([127, 0, 0, 1], 5000), ok_param)
            .unwrap();
        mgr.reject(1, id1).unwrap();
        let mut saw_rejected = false;
        while let Some(ev) = mgr.pop_event(2).unwrap() {
            if ev.event == RDMA_CM_EVENT_REJECTED {
                saw_rejected = true;
            }
        }
        assert!(saw_rejected);

        // Close cleans up listener so another file cannot connect to stale listener.
        mgr.close_file(1);
        let id3 = mgr.create_id(2, &req2).unwrap();
        mgr.resolve_addr_and_route(2, id3).unwrap();
        assert_eq!(
            mgr.connect(2, id3, UcmEndpoint::ipv4([127, 0, 0, 1], 5000), ok_param),
            Err(UverbsError::NoEnt)
        );
    }
}
