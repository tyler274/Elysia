//! Clean-room Linux `AF_VSOCK` (`<linux/vm_sockets.h>`) address codec,
//! fixed-capacity connection table, and loopback routing helpers (`DAB-3474`).

use crate::{VMADDR_CID_ANY, VMADDR_CID_LOCAL, VsockCreditState};

/// Linux `AF_VSOCK` address family constant.
pub const AF_VSOCK: u16 = 40;
/// `SOCK_STREAM` socket type value for `AF_VSOCK`.
pub const SOCK_STREAM_VSOCK: i32 = 1;
/// `SOCK_SEQPACKET` socket type value for `AF_VSOCK`.
pub const SOCK_SEQPACKET_VSOCK: i32 = 5;
/// Wildcard port number (`VMADDR_PORT_ANY`).
pub const VMADDR_PORT_ANY: u32 = u32::MAX;
/// `IOCTL_VM_SOCKETS_GET_LOCAL_CID` ioctl request code (`_IO(7, 0xb9)`).
pub const IOCTL_VM_SOCKETS_GET_LOCAL_CID: usize = 0x7b9;
/// Linux `struct sockaddr_vm` wire size in bytes.
pub const SOCKADDR_VM_LEN: usize = 16;
/// Default fixed capacity of [`VsockConnTable`].
pub const MAX_VSOCK_CONNS: usize = 64;
/// First ephemeral port assigned for `VMADDR_PORT_ANY` binds.
pub const VSOCK_EPHEMERAL_PORT_START: u32 = 1024;
/// Default receive window advertised on loopback `AF_VSOCK` connections.
pub const VSOCK_LOOPBACK_BUF_ALLOC: u32 = 65_536;

/// Error returned by `AF_VSOCK` address decoding and connection table operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockAddrError {
    /// Input buffer is shorter than [`SOCKADDR_VM_LEN`].
    InvalidLength,
    /// `svm_family` does not equal [`AF_VSOCK`].
    InvalidFamily,
    /// `svm_reserved1` is non-zero.
    NonZeroReserved,
    /// Requested CID is invalid for this operation.
    InvalidCid,
    /// Requested `(cid, port)` binding is already in use.
    AddrInUse,
    /// Connection table has reached capacity `N`.
    TableFull,
    /// Referenced connection ID or listening endpoint was not found.
    NotFound,
    /// Operation is invalid in the current connection state.
    InvalidState,
}

/// Clean-room 16-byte Linux `struct sockaddr_vm` representation.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockAddr {
    /// Address family (always [`AF_VSOCK`]).
    pub svm_family: u16,
    /// Reserved field; must be `0`.
    pub svm_reserved1: u16,
    /// 32-bit vsock port number.
    pub svm_port: u32,
    /// 32-bit context ID (CID).
    pub svm_cid: u32,
    /// Optional flags byte (`0` for standard loopback/stream).
    pub svm_flags: u8,
    /// Padding bytes; zero-initialized.
    pub svm_zero: [u8; 3],
}

const _: () = assert!(core::mem::size_of::<VsockAddr>() == SOCKADDR_VM_LEN);

impl VsockAddr {
    /// Builds a valid `AF_VSOCK` address for `(cid, port)`.
    #[must_use]
    pub const fn new(cid: u32, port: u32) -> Self {
        Self {
            svm_family: AF_VSOCK,
            svm_reserved1: 0,
            svm_port: port,
            svm_cid: cid,
            svm_flags: 0,
            svm_zero: [0; 3],
        }
    }

    /// Encodes this address into its 16-byte little-endian wire layout.
    #[must_use]
    pub fn encode(&self) -> [u8; SOCKADDR_VM_LEN] {
        let mut out = [0u8; SOCKADDR_VM_LEN];
        out[0..2].copy_from_slice(&self.svm_family.to_le_bytes());
        out[2..4].copy_from_slice(&self.svm_reserved1.to_le_bytes());
        out[4..8].copy_from_slice(&self.svm_port.to_le_bytes());
        out[8..12].copy_from_slice(&self.svm_cid.to_le_bytes());
        out[12] = self.svm_flags;
        out[13..16].copy_from_slice(&self.svm_zero);
        out
    }

    /// Decodes and validates a 16-byte little-endian `struct sockaddr_vm`.
    pub fn decode(raw: &[u8]) -> Result<Self, VsockAddrError> {
        if raw.len() < SOCKADDR_VM_LEN {
            return Err(VsockAddrError::InvalidLength);
        }
        let svm_family = u16::from_le_bytes([raw[0], raw[1]]);
        if svm_family != AF_VSOCK {
            return Err(VsockAddrError::InvalidFamily);
        }
        let svm_reserved1 = u16::from_le_bytes([raw[2], raw[3]]);
        if svm_reserved1 != 0 {
            return Err(VsockAddrError::NonZeroReserved);
        }
        let svm_port = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let svm_cid = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let svm_flags = raw[12];
        let svm_zero = [raw[13], raw[14], raw[15]];
        Ok(Self {
            svm_family,
            svm_reserved1,
            svm_port,
            svm_cid,
            svm_flags,
            svm_zero,
        })
    }
}

/// Returns `true` when `(sock_type, protocol)` is a supported `AF_VSOCK` tuple.
#[must_use]
pub const fn is_vsock_socket_type(sock_type: i32, protocol: i32) -> bool {
    (sock_type == SOCK_STREAM_VSOCK || sock_type == SOCK_SEQPACKET_VSOCK) && protocol == 0
}

/// Returns `true` when `cid` targets local loopback (`VMADDR_CID_LOCAL = 1`).
#[must_use]
pub const fn is_loopback_cid(cid: u32) -> bool {
    cid == VMADDR_CID_LOCAL as u32
}

/// Validates a `virtio-vsock` config-space `guest_cid` (VirtIO 1.2 §5.10.4).
///
/// Rejects reserved CIDs (`0`, `1`, `2`) and values `>= VMADDR_CID_ANY`.
pub const fn validate_guest_cid(raw: u64) -> Result<u32, VsockAddrError> {
    if raw < 3 || raw >= VMADDR_CID_ANY {
        return Err(VsockAddrError::InvalidCid);
    }
    Ok(raw as u32)
}

/// Lifecycle state of an `AF_VSOCK` connection table entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VsockConnState {
    /// Endpoint is bound to a local `(cid, port)`.
    Bound,
    /// Endpoint is accepting incoming connections.
    Listening,
    /// Endpoint is connected to a peer `(cid, port)`.
    Connected,
    /// Endpoint has been shut down for further traffic.
    Shutdown,
}

/// Metadata entry tracked inside [`VsockConnTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VsockConnEntry {
    /// Unique monotonically allocated connection identifier.
    pub id: u64,
    /// Bound local CID (or `VMADDR_CID_ANY` for wildcard listeners).
    pub local_cid: u32,
    /// Bound local port.
    pub local_port: u32,
    /// Remote peer CID when connected.
    pub peer_cid: u32,
    /// Remote peer port when connected.
    pub peer_port: u32,
    /// Current connection lifecycle state.
    pub state: VsockConnState,
    /// Credit flow-control state associated with this endpoint.
    pub credit: VsockCreditState,
}

/// Fixed-capacity, allocation-free `AF_VSOCK` connection and listener table.
pub struct VsockConnTable<const N: usize = MAX_VSOCK_CONNS> {
    entries: [Option<VsockConnEntry>; N],
    next_id: u64,
    next_ephemeral: u32,
    local_cid: u32,
}

impl<const N: usize> VsockConnTable<N> {
    /// Creates an empty connection table advertising `local_cid`.
    #[must_use]
    pub const fn new(local_cid: u32) -> Self {
        Self {
            entries: [None; N],
            next_id: 1,
            next_ephemeral: VSOCK_EPHEMERAL_PORT_START,
            local_cid,
        }
    }

    /// Returns the configured local CID.
    #[must_use]
    pub const fn local_cid(&self) -> u32 {
        self.local_cid
    }

    /// Updates the local guest CID (rejecting `0` and `VMADDR_CID_ANY`).
    pub fn set_local_cid(&mut self, cid: u32) -> Result<(), VsockAddrError> {
        if cid == 0 || cid == VMADDR_CID_ANY as u32 {
            return Err(VsockAddrError::InvalidCid);
        }
        self.local_cid = cid;
        Ok(())
    }

    /// Returns the number of active entries currently stored.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.entries.iter().filter(|e| e.is_some()).count()
    }

    fn alloc_id(&mut self) -> u64 {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        id
    }

    fn alloc_ephemeral_port(&mut self) -> Result<u32, VsockAddrError> {
        for _ in 0..=N {
            let candidate = self.next_ephemeral;
            self.next_ephemeral = if candidate >= VMADDR_PORT_ANY - 1 {
                VSOCK_EPHEMERAL_PORT_START
            } else {
                candidate + 1
            };
            if !self.port_in_use(self.local_cid, candidate) {
                return Ok(candidate);
            }
        }
        Err(VsockAddrError::AddrInUse)
    }

    fn port_in_use(&self, cid: u32, port: u32) -> bool {
        let any = VMADDR_CID_ANY as u32;
        self.entries.iter().flatten().any(|e| {
            e.local_port == port
                && (e.local_cid == cid || e.local_cid == any || cid == any)
                && matches!(e.state, VsockConnState::Bound | VsockConnState::Listening)
        })
    }

    fn find_free_slot(&self) -> Result<usize, VsockAddrError> {
        self.entries
            .iter()
            .position(Option::is_none)
            .ok_or(VsockAddrError::TableFull)
    }

    /// Binds a new endpoint to `(cid, port)` and returns `(id, eff_cid, eff_port)`.
    pub fn bind(&mut self, cid: u32, port: u32) -> Result<(u64, u32, u32), VsockAddrError> {
        let any = VMADDR_CID_ANY as u32;
        let loopback = VMADDR_CID_LOCAL as u32;
        if cid != any && cid != loopback && cid != self.local_cid {
            return Err(VsockAddrError::InvalidCid);
        }
        let eff_port = if port == VMADDR_PORT_ANY {
            self.alloc_ephemeral_port()?
        } else {
            port
        };
        if self.port_in_use(cid, eff_port) {
            return Err(VsockAddrError::AddrInUse);
        }
        let slot = self.find_free_slot()?;
        let id = self.alloc_id();
        self.entries[slot] = Some(VsockConnEntry {
            id,
            local_cid: cid,
            local_port: eff_port,
            peer_cid: 0,
            peer_port: 0,
            state: VsockConnState::Bound,
            credit: VsockCreditState::new(VSOCK_LOOPBACK_BUF_ALLOC),
        });
        Ok((id, cid, eff_port))
    }

    /// Transitions a bound endpoint into [`VsockConnState::Listening`].
    pub fn listen(&mut self, id: u64) -> Result<(), VsockAddrError> {
        let entry = self
            .entries
            .iter_mut()
            .flatten()
            .find(|e| e.id == id)
            .ok_or(VsockAddrError::NotFound)?;
        if entry.state != VsockConnState::Bound {
            return Err(VsockAddrError::InvalidState);
        }
        entry.state = VsockConnState::Listening;
        Ok(())
    }

    /// Looks up a listening endpoint matching `(dst_cid, dst_port)` or wildcard CID.
    #[must_use]
    pub fn find_listener(&self, dst_cid: u32, dst_port: u32) -> Option<u64> {
        let any = VMADDR_CID_ANY as u32;
        self.entries
            .iter()
            .flatten()
            .find(|e| {
                e.state == VsockConnState::Listening
                    && e.local_port == dst_port
                    && (e.local_cid == dst_cid || e.local_cid == any)
            })
            .map(|e| e.id)
    }

    /// Connects a loopback client to a matching listener, returning
    /// `(listener_id, accepted_server_id, client_id, server_local_addr, client_addr)`.
    pub fn connect_loopback(
        &mut self,
        existing_client_id: Option<u64>,
        dst_cid: u32,
        dst_port: u32,
    ) -> Result<(u64, u64, u64, VsockAddr, VsockAddr), VsockAddrError> {
        if dst_cid != VMADDR_CID_LOCAL as u32 && dst_cid != self.local_cid {
            return Err(VsockAddrError::InvalidCid);
        }
        let listener_id = self
            .find_listener(dst_cid, dst_port)
            .ok_or(VsockAddrError::NotFound)?;
        if existing_client_id.is_none() && self.entries.iter().filter(|e| e.is_none()).count() < 2 {
            return Err(VsockAddrError::TableFull);
        }
        let (client_id, client_cid, client_port) = match existing_client_id {
            Some(id) => {
                let entry = self.get(id).ok_or(VsockAddrError::NotFound)?;
                if entry.state != VsockConnState::Bound {
                    return Err(VsockAddrError::InvalidState);
                }
                (id, entry.local_cid, entry.local_port)
            }
            None => self.bind(dst_cid, VMADDR_PORT_ANY)?,
        };
        let server_slot = self.find_free_slot()?;
        let accepted_id = self.alloc_id();
        let mut server_credit = VsockCreditState::new(VSOCK_LOOPBACK_BUF_ALLOC);
        server_credit.apply_peer_credit(VSOCK_LOOPBACK_BUF_ALLOC, 0);
        self.entries[server_slot] = Some(VsockConnEntry {
            id: accepted_id,
            local_cid: dst_cid,
            local_port: dst_port,
            peer_cid: client_cid,
            peer_port: client_port,
            state: VsockConnState::Connected,
            credit: server_credit,
        });
        if let Some(client) = self
            .entries
            .iter_mut()
            .flatten()
            .find(|e| e.id == client_id)
        {
            client.peer_cid = dst_cid;
            client.peer_port = dst_port;
            client.state = VsockConnState::Connected;
            client.credit.apply_peer_credit(VSOCK_LOOPBACK_BUF_ALLOC, 0);
        }
        Ok((
            listener_id,
            accepted_id,
            client_id,
            VsockAddr::new(dst_cid, dst_port),
            VsockAddr::new(client_cid, client_port),
        ))
    }

    /// Returns a snapshot of the entry with `id`.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<VsockConnEntry> {
        self.entries.iter().flatten().find(|e| e.id == id).copied()
    }

    /// Transitions entry `id` into [`VsockConnState::Shutdown`].
    pub fn shutdown(&mut self, id: u64) -> Result<(), VsockAddrError> {
        let entry = self
            .entries
            .iter_mut()
            .flatten()
            .find(|e| e.id == id)
            .ok_or(VsockAddrError::NotFound)?;
        entry.state = VsockConnState::Shutdown;
        Ok(())
    }

    /// Removes and returns entry `id`.
    pub fn remove(&mut self, id: u64) -> Option<VsockConnEntry> {
        let idx = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|e| e.id == id))?;
        self.entries[idx].take()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_vm_encode_decode_and_rejects_bad_fields() {
        let addr = VsockAddr::new(VMADDR_CID_LOCAL as u32, 5050);
        let enc = addr.encode();
        assert_eq!(VsockAddr::decode(&enc), Ok(addr));
        assert_eq!(
            VsockAddr::decode(&enc[..15]),
            Err(VsockAddrError::InvalidLength)
        );

        let mut bad_fam = enc;
        bad_fam[0] = 2; // AF_INET
        assert_eq!(
            VsockAddr::decode(&bad_fam),
            Err(VsockAddrError::InvalidFamily)
        );

        let mut bad_res = enc;
        bad_res[2] = 1;
        assert_eq!(
            VsockAddr::decode(&bad_res),
            Err(VsockAddrError::NonZeroReserved)
        );

        assert!(is_vsock_socket_type(SOCK_STREAM_VSOCK, 0));
        assert!(is_vsock_socket_type(SOCK_SEQPACKET_VSOCK, 0));
        assert!(!is_vsock_socket_type(2, 0));
        assert!(!is_vsock_socket_type(SOCK_STREAM_VSOCK, 1));
    }

    #[test]
    fn conn_table_bind_listen_loopback_connect_and_remove() {
        let mut tbl: VsockConnTable<4> = VsockConnTable::new(VMADDR_CID_LOCAL as u32);
        let (lid, lcid, lport) = tbl.bind(VMADDR_CID_ANY as u32, 9000).unwrap();
        assert_eq!(lcid, VMADDR_CID_ANY as u32);
        assert_eq!(lport, 9000);
        assert_eq!(tbl.listen(lid), Ok(()));
        assert_eq!(tbl.find_listener(VMADDR_CID_LOCAL as u32, 9000), Some(lid));

        let (found_lid, srv_id, cli_id, srv_addr, cli_addr) = tbl
            .connect_loopback(None, VMADDR_CID_LOCAL as u32, 9000)
            .unwrap();
        assert_eq!(found_lid, lid);
        assert_eq!(srv_addr.svm_port, 9000);
        assert!(cli_addr.svm_port >= VSOCK_EPHEMERAL_PORT_START);
        assert_eq!(tbl.get(srv_id).unwrap().state, VsockConnState::Connected);
        assert_eq!(tbl.get(cli_id).unwrap().state, VsockConnState::Connected);
        assert_eq!(tbl.active_count(), 3);

        assert_eq!(tbl.shutdown(cli_id), Ok(()));
        assert_eq!(tbl.get(cli_id).unwrap().state, VsockConnState::Shutdown);
        assert!(tbl.remove(cli_id).is_some());
        assert!(tbl.remove(srv_id).is_some());
        assert!(tbl.remove(lid).is_some());
        assert_eq!(tbl.active_count(), 0);
    }

    #[test]
    fn conn_table_rejects_duplicate_bind_and_non_local_cid() {
        let mut tbl: VsockConnTable<4> = VsockConnTable::new(3);
        assert_eq!(tbl.set_local_cid(0), Err(VsockAddrError::InvalidCid));
        assert_eq!(
            tbl.set_local_cid(VMADDR_CID_ANY as u32),
            Err(VsockAddrError::InvalidCid)
        );
        assert!(tbl.bind(42, 7000).is_err());
        let (id, _, _) = tbl.bind(3, 7000).unwrap();
        assert_eq!(tbl.bind(3, 7000), Err(VsockAddrError::AddrInUse));
        assert_eq!(
            tbl.bind(VMADDR_CID_ANY as u32, 7000),
            Err(VsockAddrError::AddrInUse)
        );
        assert_eq!(tbl.listen(id), Ok(()));
        assert_eq!(
            tbl.connect_loopback(None, 2, 7000),
            Err(VsockAddrError::InvalidCid)
        );
    }

    #[test]
    fn validate_guest_cid_rejects_reserved_and_high_bits() {
        assert_eq!(validate_guest_cid(0), Err(VsockAddrError::InvalidCid));
        assert_eq!(validate_guest_cid(1), Err(VsockAddrError::InvalidCid));
        assert_eq!(validate_guest_cid(2), Err(VsockAddrError::InvalidCid));
        assert_eq!(validate_guest_cid(3), Ok(3));
        assert_eq!(validate_guest_cid(VMADDR_CID_ANY - 1), Ok(u32::MAX - 1));
        assert_eq!(
            validate_guest_cid(VMADDR_CID_ANY),
            Err(VsockAddrError::InvalidCid)
        );
        assert_eq!(
            validate_guest_cid(1u64 << 32 | 3),
            Err(VsockAddrError::InvalidCid)
        );
    }

    #[test]
    fn connect_loopback_with_single_free_slot_does_not_leak() {
        let mut tbl: VsockConnTable<2> = VsockConnTable::new(VMADDR_CID_LOCAL as u32);
        let (lid, _, _) = tbl.bind(VMADDR_CID_LOCAL as u32, 8080).unwrap();
        assert_eq!(tbl.listen(lid), Ok(()));
        assert_eq!(tbl.active_count(), 1);
        assert_eq!(
            tbl.connect_loopback(None, VMADDR_CID_LOCAL as u32, 8080),
            Err(VsockAddrError::TableFull)
        );
        assert_eq!(tbl.active_count(), 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_validate_guest_cid_bounds() {
        let raw: u64 = kani::any();
        match validate_guest_cid(raw) {
            Ok(cid) => {
                assert!(cid >= 3);
                assert!(u64::from(cid) == raw);
                assert!(u64::from(cid) < VMADDR_CID_ANY);
            }
            Err(VsockAddrError::InvalidCid) => {
                assert!(raw < 3 || raw >= VMADDR_CID_ANY);
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    #[kani::solver(cadical)]
    fn kani_sockaddr_vm_roundtrip_and_conn_table_uniqueness() {
        let cid: u32 = kani::any();
        let port: u32 = kani::any();
        let addr = VsockAddr::new(cid, port);
        let enc = addr.encode();
        assert_eq!(VsockAddr::decode(&enc), Ok(addr));

        let mut tbl: VsockConnTable<2> = VsockConnTable::new(VMADDR_CID_LOCAL as u32);
        let p1: u32 = kani::any();
        let p2: u32 = kani::any();
        if let Ok((_, c1, bp1)) = tbl.bind(VMADDR_CID_LOCAL as u32, p1) {
            if let Ok((_, c2, bp2)) = tbl.bind(VMADDR_CID_LOCAL as u32, p2) {
                assert!(c1 != c2 || bp1 != bp2);
            }
            assert!(tbl.active_count() <= 2);
        }
    }
}
