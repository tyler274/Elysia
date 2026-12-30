//! Pure-safe `#![no_std]` + `alloc` in-memory `AF_VSOCK` loopback broker.
//!
//! Combines [`VsockConnTable`] metadata with bounded per-endpoint RX byte queues,
//! listener accept queues, and peer-close propagation so kernel facades need only
//! a single lock plus async waker notification.

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use crate::{MAX_VSOCK_CONNS, MAX_VSOCK_PKT_BYTES, VsockAddr, VsockAddrError, VsockConnTable};

/// Accepted loopback connection descriptor popped from a listener's queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockAccepted {
    /// Server-side connected endpoint ID.
    pub server_id: u64,
    /// Client-side connected endpoint ID.
    pub client_id: u64,
    /// Client socket address returned by `accept`.
    pub client_addr: VsockAddr,
}

struct EndpointQueue {
    rx: VecDeque<u8>,
    peer_id: Option<u64>,
    peer_closed: bool,
    accept: VecDeque<VsockAccepted>,
}

impl EndpointQueue {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
            peer_id: None,
            peer_closed: false,
            accept: VecDeque::new(),
        }
    }
}

/// Single-lock loopback broker pairing [`VsockConnTable`] with bounded queues.
pub struct VsockLoopbackBroker<const N: usize = MAX_VSOCK_CONNS> {
    table: VsockConnTable<N>,
    queues: BTreeMap<u64, EndpointQueue>,
}

impl<const N: usize> VsockLoopbackBroker<N> {
    /// Creates an empty broker advertising `local_cid`.
    #[must_use]
    pub const fn new(local_cid: u32) -> Self {
        Self {
            table: VsockConnTable::new(local_cid),
            queues: BTreeMap::new(),
        }
    }

    /// Updates the advertised local guest CID.
    pub fn set_local_cid(&mut self, cid: u32) -> Result<(), VsockAddrError> {
        self.table.set_local_cid(cid)
    }

    /// Returns the currently advertised local guest CID.
    #[must_use]
    pub const fn local_cid(&self) -> u32 {
        self.table.local_cid()
    }

    /// Binds a new endpoint to `(cid, port)` and returns `(id, addr)`.
    pub fn bind(&mut self, cid: u32, port: u32) -> Result<(u64, VsockAddr), VsockAddrError> {
        let (id, eff_cid, eff_port) = self.table.bind(cid, port)?;
        self.queues.insert(id, EndpointQueue::new());
        Ok((id, VsockAddr::new(eff_cid, eff_port)))
    }

    /// Transitions bound endpoint `id` into listening state.
    pub fn listen(&mut self, id: u64) -> Result<(), VsockAddrError> {
        self.table.listen(id)
    }

    /// Connects a loopback client to a matching listener.
    ///
    /// Returns `(listener_id, accepted, server_addr, client_addr)`.
    pub fn connect(
        &mut self,
        existing_client_id: Option<u64>,
        dst_cid: u32,
        dst_port: u32,
    ) -> Result<(u64, VsockAccepted, VsockAddr), VsockAddrError> {
        let (lid, srv_id, cli_id, srv_addr, cli_addr) =
            self.table
                .connect_loopback(existing_client_id, dst_cid, dst_port)?;
        self.queues.entry(cli_id).or_insert_with(EndpointQueue::new);
        if let Some(cq) = self.queues.get_mut(&cli_id) {
            cq.peer_id = Some(srv_id);
        }
        let mut sq = EndpointQueue::new();
        sq.peer_id = Some(cli_id);
        self.queues.insert(srv_id, sq);
        let accepted = VsockAccepted {
            server_id: srv_id,
            client_id: cli_id,
            client_addr: cli_addr,
        };
        if let Some(lq) = self.queues.get_mut(&lid) {
            lq.accept.push_back(accepted);
            Ok((lid, accepted, srv_addr))
        } else {
            self.table.remove(srv_id);
            self.queues.remove(&srv_id);
            if existing_client_id.is_none() {
                self.table.remove(cli_id);
                self.queues.remove(&cli_id);
            }
            Err(VsockAddrError::NotFound)
        }
    }

    /// Pops one pending accepted connection from listener `listener_id`.
    pub fn pop_accept(&mut self, listener_id: u64) -> Option<VsockAccepted> {
        self.queues.get_mut(&listener_id)?.accept.pop_front()
    }

    /// Returns `true` when listener `listener_id` has a pending accepted peer.
    #[must_use]
    pub fn is_accept_ready(&self, listener_id: u64) -> bool {
        self.queues
            .get(&listener_id)
            .is_some_and(|q| !q.accept.is_empty())
    }

    /// Appends payload bytes into `peer_id`'s bounded receive queue.
    ///
    /// Returns `Ok(true)` when bytes fit and were queued, or `Ok(false)` when
    /// the peer's receive buffer would exceed [`MAX_VSOCK_PKT_BYTES`].
    pub fn send_to_peer(&mut self, peer_id: u64, data: &[u8]) -> Result<bool, VsockAddrError> {
        let q = self
            .queues
            .get_mut(&peer_id)
            .ok_or(VsockAddrError::NotFound)?;
        if q.rx.len().saturating_add(data.len()) > MAX_VSOCK_PKT_BYTES as usize {
            return Ok(false);
        }
        q.rx.extend(data);
        Ok(true)
    }

    /// Drains up to `max_len` bytes from `id`'s receive queue.
    ///
    /// Returns `Some(bytes)` when data or EOF (`peer_closed` with empty queue)
    /// is ready, or `None` when the caller should block.
    pub fn try_recv(&mut self, id: u64, max_len: usize) -> Option<Vec<u8>> {
        let q = self.queues.get_mut(&id)?;
        if !q.rx.is_empty() {
            let n = max_len.min(q.rx.len());
            return Some(q.rx.drain(..n).collect());
        }
        q.peer_closed.then(Vec::new)
    }

    /// Returns `true` when `id` has buffered RX data or peer EOF.
    #[must_use]
    pub fn is_recv_ready(&self, id: u64) -> bool {
        self.queues
            .get(&id)
            .is_some_and(|q| !q.rx.is_empty() || q.peer_closed)
    }

    /// Returns `true` when `id` is ready to accept (if listening) or read/EOF.
    #[must_use]
    pub fn is_read_ready(&self, id: u64) -> bool {
        if self
            .table
            .get(id)
            .is_some_and(|e| e.state == crate::VsockConnState::Listening)
        {
            self.is_accept_ready(id)
        } else {
            self.is_recv_ready(id)
        }
    }

    /// Removes `id` and marks its connected peer (if any) as closed (EOF).
    pub fn close(&mut self, id: u64) -> Option<u64> {
        self.table.remove(id);
        let pid = self.queues.remove(&id).and_then(|q| q.peer_id);
        if let Some(pid) = pid
            && let Some(pq) = self.queues.get_mut(&pid)
        {
            pq.peer_closed = true;
        }
        pid
    }

    /// Returns endpoint metadata snapshot `(local, peer, listening)` for `id`.
    #[must_use]
    pub fn endpoint_info(&self, id: u64) -> Option<(VsockAddr, Option<VsockAddr>, bool)> {
        let e = self.table.get(id)?;
        let local = VsockAddr::new(e.local_cid, e.local_port);
        let peer =
            (e.peer_port != 0 || e.peer_cid != 0).then(|| VsockAddr::new(e.peer_cid, e.peer_port));
        let listening = e.state == crate::VsockConnState::Listening;
        Some((local, peer, listening))
    }

    /// Returns the connected peer endpoint ID for `id`, if any.
    #[must_use]
    pub fn peer_id(&self, id: u64) -> Option<u64> {
        self.queues.get(&id)?.peer_id
    }

    /// Marks `id` shut down and notifies its connected peer of EOF.
    pub fn shutdown_ep(&mut self, id: u64) -> Option<u64> {
        let _ = self.table.shutdown(id);
        let pid = self.queues.get(&id)?.peer_id;
        if let Some(pid) = pid
            && let Some(pq) = self.queues.get_mut(&pid)
        {
            pq.peer_closed = true;
        }
        pid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::VMADDR_CID_LOCAL;

    #[test]
    fn loopback_broker_roundtrip_and_eof() {
        let mut broker: VsockLoopbackBroker<8> = VsockLoopbackBroker::new(VMADDR_CID_LOCAL as u32);
        let (lid, _) = broker.bind(VMADDR_CID_LOCAL as u32, 4242).unwrap();
        assert_eq!(broker.listen(lid), Ok(()));
        assert!(!broker.is_accept_ready(lid));

        let (found_lid, acc, srv_addr) =
            broker.connect(None, VMADDR_CID_LOCAL as u32, 4242).unwrap();
        assert_eq!(found_lid, lid);
        assert_eq!(srv_addr.svm_port, 4242);
        assert!(broker.is_accept_ready(lid));
        assert_eq!(broker.pop_accept(lid), Some(acc));

        assert_eq!(broker.send_to_peer(acc.server_id, b"ping"), Ok(true));
        assert!(broker.is_recv_ready(acc.server_id));
        assert_eq!(broker.try_recv(acc.server_id, 16), Some(b"ping".to_vec()));
        assert_eq!(broker.try_recv(acc.server_id, 16), None);

        assert_eq!(broker.close(acc.client_id), Some(acc.server_id));
        assert!(broker.is_recv_ready(acc.server_id));
        assert_eq!(broker.try_recv(acc.server_id, 16), Some(Vec::new()));
    }
}
