//! Pure-safe `#![no_std]` Linux network namespace loopback and port-binding
//! isolation table (`DAB-3469`, `M53.x`).
//!
//! Tracks per-namespace loopback (`lo`) interface state, ephemeral port
//! allocation, IPv4 destination scoping, and bound TCP/UDP port ownership
//! without heap allocation, `unsafe`, or atomics.

/// Maximum concurrent bound TCP/UDP endpoints tracked per non-initial netns.
pub const MAX_NET_NS_BINDINGS: usize = 32;

/// First port returned by [`NetNamespace::alloc_ephemeral_port`].
pub const EPHEMERAL_PORT_START: u16 = 49_152;

/// Span of the ephemeral port range (`[49152, 65152)`).
pub const EPHEMERAL_PORT_SPAN: u16 = 16_000;

/// Loopback interface index reported inside every isolated network namespace.
pub const LO_IFINDEX: u32 = 1;

/// Loopback IPv4 address (`127.0.0.1`).
pub const LO_IPV4_ADDR: [u8; 4] = [127, 0, 0, 1];

/// Loopback IPv4 prefix length (`/8`).
pub const LO_IPV4_PREFIX_LEN: u8 = 8;

/// Loopback interface MTU.
pub const LO_MTU: u32 = 65_536;

/// Default loopback IPv4 netmask (`255.0.0.0`).
pub const LO_IPV4_NETMASK: [u8; 4] = [255, 0, 0, 0];

/// Transport protocol tracked in a network namespace port table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetProto {
    /// TCP (`IPPROTO_TCP`).
    Tcp,
    /// UDP (`IPPROTO_UDP`).
    Udp,
}

/// Errors returned by [`NetNamespace`] socket binding operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetNsError {
    /// Requested `(proto, addr, port)` conflicts with an existing binding.
    AddrInUse,
    /// Binding table reached [`MAX_NET_NS_BINDINGS`].
    Full,
    /// Destination or bind address is unreachable from an isolated netns.
    NetworkUnreachable,
    /// No free ephemeral port was available inside this namespace.
    Exhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PortBinding {
    proto: NetProto,
    addr: [u8; 4],
    port: u16,
    reuseaddr: bool,
    owner_id: u64,
    occupied: bool,
}

const EMPTY_BINDING: PortBinding = PortBinding {
    proto: NetProto::Tcp,
    addr: [0; 4],
    port: 0,
    reuseaddr: false,
    owner_id: 0,
    occupied: false,
};

/// Returns `true` if `addr` lies in the IPv4 loopback range (`127.0.0.0/8`).
#[must_use]
pub const fn is_loopback_ipv4(addr: [u8; 4]) -> bool {
    addr[0] == 127
}

/// Returns `true` if `addr` is the IPv4 unspecified wildcard (`0.0.0.0`).
#[must_use]
pub const fn is_unspecified_ipv4(addr: [u8; 4]) -> bool {
    addr[0] == 0 && addr[1] == 0 && addr[2] == 0 && addr[3] == 0
}

/// Returns `true` if an isolated network namespace with only `lo` may bind or
/// target `addr`.
#[must_use]
pub const fn allows_loopback_only_ipv4(addr: [u8; 4]) -> bool {
    is_loopback_ipv4(addr) || is_unspecified_ipv4(addr)
}

/// Fixed-capacity network namespace state for non-initial `CLONE_NEWNET` tasks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetNamespace {
    lo_flags: u16,
    lo_ipv4: [u8; 4],
    lo_netmask: [u8; 4],
    lo_mtu: u32,
    ephemeral_cursor: u16,
    bindings: [PortBinding; MAX_NET_NS_BINDINGS],
    len: usize,
}

impl Default for NetNamespace {
    fn default() -> Self {
        Self::new()
    }
}

impl NetNamespace {
    /// Creates an isolated network namespace containing only loopback (`lo`)
    /// initially down (`IFF_LOOPBACK` only), matching Linux `network_namespaces(7)`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lo_flags: crate::ifreq::LO_ISOLATED_FLAGS,
            lo_ipv4: LO_IPV4_ADDR,
            lo_netmask: LO_IPV4_NETMASK,
            lo_mtu: LO_MTU,
            ephemeral_cursor: 0,
            bindings: [EMPTY_BINDING; MAX_NET_NS_BINDINGS],
            len: 0,
        }
    }

    /// Creates the initial root network namespace with loopback (`lo`) up
    /// (`IFF_UP | IFF_LOOPBACK | IFF_RUNNING`).
    #[must_use]
    pub const fn new_root() -> Self {
        Self {
            lo_flags: crate::ifreq::LO_ROOT_FLAGS,
            lo_ipv4: LO_IPV4_ADDR,
            lo_netmask: LO_IPV4_NETMASK,
            lo_mtu: LO_MTU,
            ephemeral_cursor: 0,
            bindings: [EMPTY_BINDING; MAX_NET_NS_BINDINGS],
            len: 0,
        }
    }

    /// Returns whether the namespace's loopback interface (`lo`) is up.
    #[must_use]
    pub const fn is_lo_up(&self) -> bool {
        (self.lo_flags & crate::ifreq::IFF_UP) != 0
    }

    /// Returns the current Linux `IFF_*` flag bitmask of loopback (`lo`).
    #[must_use]
    pub const fn lo_flags(&self) -> u16 {
        self.lo_flags
    }

    /// Applies requested `SIOCSIFFLAGS` bits to loopback (`lo`), always
    /// preserving `IFF_LOOPBACK` and keeping `IFF_RUNNING` synced with `IFF_UP`.
    pub fn apply_lo_flags(&mut self, requested: u16) {
        self.set_lo_up((requested & crate::ifreq::IFF_UP) != 0);
    }

    /// Updates the administrative state of the namespace's loopback interface.
    pub fn set_lo_up(&mut self, up: bool) {
        self.lo_flags = if up {
            crate::ifreq::LO_ROOT_FLAGS
        } else {
            crate::ifreq::LO_ISOLATED_FLAGS
        };
    }

    /// Returns the configured IPv4 address of loopback (`lo`).
    #[must_use]
    pub const fn lo_ipv4(&self) -> [u8; 4] {
        self.lo_ipv4
    }

    /// Sets the IPv4 address of loopback (`lo`).
    pub fn set_lo_ipv4(&mut self, addr: [u8; 4]) {
        self.lo_ipv4 = addr;
    }

    /// Returns the configured IPv4 netmask of loopback (`lo`).
    #[must_use]
    pub const fn lo_netmask(&self) -> [u8; 4] {
        self.lo_netmask
    }

    /// Sets the IPv4 netmask of loopback (`lo`).
    pub fn set_lo_netmask(&mut self, mask: [u8; 4]) {
        self.lo_netmask = mask;
    }

    /// Returns the CIDR prefix length corresponding to [`Self::lo_netmask`].
    #[must_use]
    pub const fn lo_prefix_len(&self) -> u8 {
        u32::from_be_bytes(self.lo_netmask).leading_ones() as u8
    }

    /// Returns the configured MTU of loopback (`lo`).
    #[must_use]
    pub const fn lo_mtu(&self) -> u32 {
        self.lo_mtu
    }

    /// Sets the MTU of loopback (`lo`).
    pub fn set_lo_mtu(&mut self, mtu: u32) {
        self.lo_mtu = mtu;
    }

    /// Returns the number of active port bindings in this namespace.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no TCP or UDP ports are bound in this namespace.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns `true` if `addr` is reachable over this namespace's loopback-only
    /// topology.
    #[must_use]
    pub const fn allows_ipv4_dest(&self, addr: [u8; 4]) -> bool {
        self.is_lo_up() && allows_loopback_only_ipv4(addr)
    }

    /// Allocates the next ephemeral port cursor inside this namespace.
    pub fn alloc_ephemeral_port(&mut self) -> u16 {
        let offset = self.ephemeral_cursor % EPHEMERAL_PORT_SPAN;
        self.ephemeral_cursor = (offset + 1) % EPHEMERAL_PORT_SPAN;
        EPHEMERAL_PORT_START + offset
    }

    fn has_conflict(
        &self,
        proto: NetProto,
        addr: [u8; 4],
        port: u16,
        reuseaddr: bool,
        owner_id: u64,
    ) -> bool {
        let mut i = 0;
        while i < MAX_NET_NS_BINDINGS {
            let e = self.bindings[i];
            if e.occupied && e.proto == proto && e.port == port && e.owner_id != owner_id {
                let addr_overlaps =
                    e.addr == addr || is_unspecified_ipv4(e.addr) || is_unspecified_ipv4(addr);
                if addr_overlaps && !(e.reuseaddr && reuseaddr) {
                    return true;
                }
            }
            i += 1;
        }
        false
    }

    /// Binds `(proto, addr, port)` for `owner_id` inside this namespace.
    ///
    /// Passing `port == 0` allocates a free ephemeral port within the namespace.
    /// Non-loopback, non-unspecified IPv4 addresses fail closed with
    /// [`NetNsError::NetworkUnreachable`].
    pub fn bind(
        &mut self,
        proto: NetProto,
        addr: [u8; 4],
        port: u16,
        reuseaddr: bool,
        owner_id: u64,
    ) -> Result<u16, NetNsError> {
        if !allows_loopback_only_ipv4(addr) {
            return Err(NetNsError::NetworkUnreachable);
        }

        let chosen_port = if port != 0 {
            if self.has_conflict(proto, addr, port, reuseaddr, owner_id) {
                return Err(NetNsError::AddrInUse);
            }
            port
        } else {
            let mut found = None;
            let mut attempts = 0u16;
            while attempts < EPHEMERAL_PORT_SPAN {
                let candidate = self.alloc_ephemeral_port();
                if !self.has_conflict(proto, addr, candidate, reuseaddr, owner_id) {
                    found = Some(candidate);
                    break;
                }
                attempts += 1;
            }
            found.ok_or(NetNsError::Exhausted)?
        };

        let mut free_idx: Option<usize> = None;
        let mut i = 0;
        while i < MAX_NET_NS_BINDINGS {
            let e = self.bindings[i];
            if e.occupied {
                if e.proto == proto && e.owner_id == owner_id {
                    self.bindings[i].addr = addr;
                    self.bindings[i].port = chosen_port;
                    self.bindings[i].reuseaddr = reuseaddr;
                    return Ok(chosen_port);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }

        let Some(slot) = free_idx else {
            return Err(NetNsError::Full);
        };
        self.bindings[slot] = PortBinding {
            proto,
            addr,
            port: chosen_port,
            reuseaddr,
            owner_id,
            occupied: true,
        };
        self.len += 1;
        Ok(chosen_port)
    }

    /// Removes any binding owned by `owner_id` for `proto`. Returns `true` if a
    /// slot was released.
    pub fn unbind(&mut self, proto: NetProto, owner_id: u64) -> bool {
        let mut removed = false;
        let mut i = 0;
        while i < MAX_NET_NS_BINDINGS {
            let e = self.bindings[i];
            if e.occupied && e.proto == proto && e.owner_id == owner_id {
                self.bindings[i] = EMPTY_BINDING;
                self.len -= 1;
                removed = true;
            }
            i += 1;
        }
        removed
    }

    /// Returns `true` if `(proto, addr, port)` matches a live binding inside
    /// this namespace (including wildcard `0.0.0.0` listeners).
    #[must_use]
    pub fn is_bound(&self, proto: NetProto, addr: [u8; 4], port: u16) -> bool {
        let mut i = 0;
        while i < MAX_NET_NS_BINDINGS {
            let e = self.bindings[i];
            if e.occupied
                && e.proto == proto
                && e.port == port
                && (e.addr == addr || is_unspecified_ipv4(e.addr))
            {
                return true;
            }
            i += 1;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_ns_port_tables_are_isolated() {
        let mut ns_a = NetNamespace::new();
        let mut ns_b = NetNamespace::new();

        // Both isolated namespaces can bind 127.0.0.1:8080 independently.
        assert_eq!(
            ns_a.bind(NetProto::Tcp, [127, 0, 0, 1], 8080, false, 1),
            Ok(8080)
        );
        assert_eq!(
            ns_b.bind(NetProto::Tcp, [127, 0, 0, 1], 8080, false, 2),
            Ok(8080)
        );
        // Same-namespace conflict fails closed.
        assert_eq!(
            ns_a.bind(NetProto::Tcp, [0, 0, 0, 0], 8080, false, 3),
            Err(NetNsError::AddrInUse)
        );
        // Different protocol on same port is distinct.
        assert_eq!(
            ns_a.bind(NetProto::Udp, [127, 0, 0, 1], 8080, false, 3),
            Ok(8080)
        );
        // Non-loopback bind and destination fail closed.
        assert_eq!(
            ns_a.bind(NetProto::Tcp, [10, 0, 2, 15], 8081, false, 4),
            Err(NetNsError::NetworkUnreachable)
        );
        assert!(!ns_a.allows_ipv4_dest([10, 0, 2, 2]));
        assert!(!ns_a.allows_ipv4_dest([127, 0, 0, 1]));
        ns_a.set_lo_up(true);
        assert!(ns_a.allows_ipv4_dest([127, 0, 0, 1]));

        // Unbinding releases slot.
        assert!(ns_a.unbind(NetProto::Tcp, 1));
        assert!(!ns_a.is_bound(NetProto::Tcp, [127, 0, 0, 1], 8080));
        assert!(ns_b.is_bound(NetProto::Tcp, [127, 0, 0, 1], 8080));
        assert_eq!(
            ns_a.bind(NetProto::Tcp, [0, 0, 0, 0], 8080, false, 5),
            Ok(8080)
        );
        assert!(ns_a.is_bound(NetProto::Tcp, [127, 0, 0, 1], 8080));
    }

    #[test]
    fn net_ns_full_and_lo_down_fail_closed() {
        let mut ns = NetNamespace::new();
        for i in 0..MAX_NET_NS_BINDINGS {
            let port = 10_000 + i as u16;
            assert_eq!(
                ns.bind(NetProto::Tcp, [127, 0, 0, 1], port, false, i as u64 + 1),
                Ok(port)
            );
        }
        assert_eq!(
            ns.bind(NetProto::Tcp, [127, 0, 0, 1], 19_999, false, 999),
            Err(NetNsError::Full)
        );
        ns.set_lo_up(false);
        assert!(!ns.allows_ipv4_dest([127, 0, 0, 1]));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_net_ns_isolates_namespaces_and_blocks_non_loopback() {
        let mut ns_a = NetNamespace::new();
        let mut ns_b = NetNamespace::new();
        let port: u16 = kani::any();
        let addr: [u8; 4] = kani::any();

        if !allows_loopback_only_ipv4(addr) {
            assert_eq!(
                ns_a.bind(NetProto::Tcp, addr, port, false, 1),
                Err(NetNsError::NetworkUnreachable)
            );
            assert!(!ns_a.allows_ipv4_dest(addr));
        } else if port != 0 {
            let ra = ns_a.bind(NetProto::Tcp, addr, port, false, 1);
            let rb = ns_b.bind(NetProto::Tcp, addr, port, false, 2);
            assert_eq!(ra, Ok(port));
            assert_eq!(rb, Ok(port));
            assert!(ns_a.is_bound(NetProto::Tcp, addr, port));
            assert_eq!(
                ns_a.bind(NetProto::Tcp, addr, port, false, 3),
                Err(NetNsError::AddrInUse)
            );
            assert!(ns_a.unbind(NetProto::Tcp, 1));
            assert!(!ns_a.is_bound(NetProto::Tcp, addr, port));
            assert!(ns_b.is_bound(NetProto::Tcp, addr, port));
        }
    }
}
