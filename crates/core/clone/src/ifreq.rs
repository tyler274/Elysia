//! Pure-safe `#![no_std]` 64-bit Linux `struct ifreq` wire parser, encoder,
//! and loopback (`lo`) socket ioctl handler (`DAB-3469`, `M53.x`).
//!
//! Covers the `SIOCGIF*` / `SIOCSIF*` ioctls used by Nix `sandbox = true` and
//! standard Linux networking tools to inspect and bring up the loopback
//! interface inside a network namespace, with zero heap allocation, zero
//! `unsafe`, and zero atomics.

use crate::net_ns::{LO_IFINDEX, LO_MTU, NetNamespace};

/// Size of Linux `IFNAMSIZ` (interface name buffer including NUL byte).
pub const IFNAMSIZ: usize = 16;

/// Size of 64-bit Linux `struct ifreq` (`ifr_name[16]` + union `[24]`).
pub const IFREQ_SIZE: usize = 40;

/// Linux `AF_INET` address family (`sockaddr_in.sin_family`).
pub const AF_INET: u16 = 2;

/// Linux `ARPHRD_ETHER` hardware address family.
pub const ARPHRD_ETHER: u16 = 1;

/// Linux `ARPHRD_LOOPBACK` hardware address family.
pub const ARPHRD_LOOPBACK: u16 = 772;

/// Linux `IFF_UP` interface flag.
pub const IFF_UP: u16 = 0x0001;

/// Linux `IFF_BROADCAST` interface flag.
pub const IFF_BROADCAST: u16 = 0x0002;

/// Linux `IFF_LOOPBACK` interface flag.
pub const IFF_LOOPBACK: u16 = 0x0008;

/// Linux `IFF_RUNNING` interface flag.
pub const IFF_RUNNING: u16 = 0x0040;

/// Linux `IFF_MULTICAST` interface flag.
pub const IFF_MULTICAST: u16 = 0x1000;

/// Default primary Ethernet interface index matching `rtnetlink` (`eth0`).
pub const PRIMARY_ETH_IFINDEX: u32 = 2;

/// Default primary Ethernet MTU (`eth0`).
pub const PRIMARY_ETH_MTU: u32 = 1500;

/// Default primary Ethernet flags representable in `ifreq.ifr_flags` (`u16`).
pub const PRIMARY_ETH_FLAGS: u16 = IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST;

/// Read-only IPv4/MAC metadata for the root namespace's primary `eth0` device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrimaryEthInfo {
    /// Interface index (matches `rtnetlink` `ifi_index`, normally `2`).
    pub ifindex: u32,
    /// IPv4 address octets.
    pub ipv4: [u8; 4],
    /// IPv4 prefix length (`0..=32`).
    pub prefix_len: u8,
    /// Ethernet MAC address bytes.
    pub mac: [u8; 6],
    /// Interface MTU in bytes.
    pub mtu: u32,
}

impl PrimaryEthInfo {
    /// Builds default primary `eth0` metadata from `(ipv4, prefix_len, mac)`.
    #[must_use]
    pub const fn from_ipv4(cfg: ([u8; 4], u8, [u8; 6])) -> Self {
        Self {
            ifindex: PRIMARY_ETH_IFINDEX,
            ipv4: cfg.0,
            prefix_len: cfg.1,
            mac: cfg.2,
            mtu: PRIMARY_ETH_MTU,
        }
    }
}

/// Default loopback flags in the initial root network namespace (`0x0049`).
pub const LO_ROOT_FLAGS: u16 = IFF_UP | IFF_LOOPBACK | IFF_RUNNING;

/// Initial loopback flags in a newly cloned isolated network namespace (`0x0008`).
pub const LO_ISOLATED_FLAGS: u16 = IFF_LOOPBACK;

/// Linux `SIOCGIFNAME` socket ioctl (`0x8910`).
pub const SIOCGIFNAME: usize = 0x8910;
/// Linux `SIOCGIFFLAGS` socket ioctl (`0x8913`).
pub const SIOCGIFFLAGS: usize = 0x8913;
/// Linux `SIOCSIFFLAGS` socket ioctl (`0x8914`).
pub const SIOCSIFFLAGS: usize = 0x8914;
/// Linux `SIOCGIFADDR` socket ioctl (`0x8915`).
pub const SIOCGIFADDR: usize = 0x8915;
/// Linux `SIOCSIFADDR` socket ioctl (`0x8916`).
pub const SIOCSIFADDR: usize = 0x8916;
/// Linux `SIOCGIFDSTADDR` socket ioctl (`0x8917`).
pub const SIOCGIFDSTADDR: usize = 0x8917;
/// Linux `SIOCGIFBRDADDR` socket ioctl (`0x8919`).
pub const SIOCGIFBRDADDR: usize = 0x8919;
/// Linux `SIOCGIFNETMASK` socket ioctl (`0x891b`).
pub const SIOCGIFNETMASK: usize = 0x891b;
/// Linux `SIOCSIFNETMASK` socket ioctl (`0x891c`).
pub const SIOCSIFNETMASK: usize = 0x891c;
/// Linux `SIOCGIFMTU` socket ioctl (`0x8921`).
pub const SIOCGIFMTU: usize = 0x8921;
/// Linux `SIOCSIFMTU` socket ioctl (`0x8922`).
pub const SIOCSIFMTU: usize = 0x8922;
/// Linux `SIOCGIFHWADDR` socket ioctl (`0x8927`).
pub const SIOCGIFHWADDR: usize = 0x8927;
/// Linux `SIOCGIFINDEX` socket ioctl (`0x8933`).
pub const SIOCGIFINDEX: usize = 0x8933;

/// Classified loopback/netdev `ifreq` socket ioctl command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfreqCmd {
    /// `SIOCGIFNAME` (`0x8910`).
    GetName,
    /// `SIOCGIFFLAGS` (`0x8913`).
    GetFlags,
    /// `SIOCSIFFLAGS` (`0x8914`).
    SetFlags,
    /// `SIOCGIFADDR` (`0x8915`).
    GetAddr,
    /// `SIOCSIFADDR` (`0x8916`).
    SetAddr,
    /// `SIOCGIFDSTADDR` (`0x8917`).
    GetDstAddr,
    /// `SIOCGIFBRDADDR` (`0x8919`).
    GetBrdAddr,
    /// `SIOCGIFNETMASK` (`0x891b`).
    GetNetmask,
    /// `SIOCSIFNETMASK` (`0x891c`).
    SetNetmask,
    /// `SIOCGIFMTU` (`0x8921`).
    GetMtu,
    /// `SIOCSIFMTU` (`0x8922`).
    SetMtu,
    /// `SIOCGIFHWADDR` (`0x8927`).
    GetHwAddr,
    /// `SIOCGIFINDEX` (`0x8933`).
    GetIndex,
}

impl IfreqCmd {
    /// Classifies a raw Linux socket `ioctl(2)` request number.
    #[must_use]
    pub const fn from_request(request: usize) -> Option<Self> {
        match request {
            SIOCGIFNAME => Some(Self::GetName),
            SIOCGIFFLAGS => Some(Self::GetFlags),
            SIOCSIFFLAGS => Some(Self::SetFlags),
            SIOCGIFADDR => Some(Self::GetAddr),
            SIOCSIFADDR => Some(Self::SetAddr),
            SIOCGIFDSTADDR => Some(Self::GetDstAddr),
            SIOCGIFBRDADDR => Some(Self::GetBrdAddr),
            SIOCGIFNETMASK => Some(Self::GetNetmask),
            SIOCSIFNETMASK => Some(Self::SetNetmask),
            SIOCGIFMTU => Some(Self::GetMtu),
            SIOCSIFMTU => Some(Self::SetMtu),
            SIOCGIFHWADDR => Some(Self::GetHwAddr),
            SIOCGIFINDEX => Some(Self::GetIndex),
            _ => None,
        }
    }

    /// Returns `true` if this command mutates interface state and requires
    /// network-admin privileges (`CAP_NET_ADMIN` / root / userns owner).
    #[must_use]
    pub const fn is_mutating(self) -> bool {
        matches!(
            self,
            Self::SetFlags | Self::SetAddr | Self::SetNetmask | Self::SetMtu
        )
    }
}

/// Returns `true` if `request` is a supported netdev `ifreq` socket ioctl.
#[must_use]
pub const fn is_netdev_ifreq_ioctl(request: usize) -> bool {
    IfreqCmd::from_request(request).is_some()
}

/// Pure-safe errors returned by [`handle_ifreq`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IfreqError {
    /// Unknown interface name or index (`ENODEV`).
    NotFound,
    /// Caller lacks privilege for a `SIOCSIF*` mutation (`EPERM`).
    PermissionDenied,
    /// Invalid address family or MTU value (`EINVAL`).
    InvalidValue,
    /// Request number is not a supported `ifreq` ioctl (`ENOTTY`).
    Unsupported,
}

/// Extracts the NUL-terminated interface name slice from `raw[0..IFNAMSIZ]`.
#[must_use]
pub fn extract_ifr_name(raw: &[u8; IFREQ_SIZE]) -> &[u8] {
    let mut end = 0;
    while end < IFNAMSIZ && raw[end] != 0 {
        end += 1;
    }
    &raw[..end]
}

fn encode_sockaddr_in(raw: &mut [u8; IFREQ_SIZE], addr: [u8; 4]) {
    raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
    raw[16..18].copy_from_slice(&AF_INET.to_le_bytes());
    raw[20..24].copy_from_slice(&addr);
}

fn decode_sockaddr_in(raw: &[u8; IFREQ_SIZE]) -> Result<[u8; 4], IfreqError> {
    let family = u16::from_le_bytes([raw[16], raw[17]]);
    if family != AF_INET {
        return Err(IfreqError::InvalidValue);
    }
    Ok([raw[20], raw[21], raw[22], raw[23]])
}

const fn prefix_len_to_mask(prefix_len: u8) -> [u8; 4] {
    if prefix_len == 0 {
        [0, 0, 0, 0]
    } else if prefix_len >= 32 {
        [255, 255, 255, 255]
    } else {
        (!0u32 << (32 - prefix_len)).to_be_bytes()
    }
}

fn handle_primary_eth_ifreq(
    cmd: IfreqCmd,
    eth: PrimaryEthInfo,
    raw: &mut [u8; IFREQ_SIZE],
) -> Result<bool, IfreqError> {
    let mask = prefix_len_to_mask(eth.prefix_len);
    match cmd {
        IfreqCmd::GetName => {
            raw[..IFNAMSIZ].fill(0);
            raw[..4].copy_from_slice(b"eth0");
            Ok(true)
        }
        IfreqCmd::GetFlags => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..18].copy_from_slice(&PRIMARY_ETH_FLAGS.to_le_bytes());
            Ok(true)
        }
        IfreqCmd::GetAddr | IfreqCmd::GetDstAddr => {
            encode_sockaddr_in(raw, eth.ipv4);
            Ok(true)
        }
        IfreqCmd::GetBrdAddr => {
            let brd = [
                eth.ipv4[0] | !mask[0],
                eth.ipv4[1] | !mask[1],
                eth.ipv4[2] | !mask[2],
                eth.ipv4[3] | !mask[3],
            ];
            encode_sockaddr_in(raw, brd);
            Ok(true)
        }
        IfreqCmd::GetNetmask => {
            encode_sockaddr_in(raw, mask);
            Ok(true)
        }
        IfreqCmd::GetMtu => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..20].copy_from_slice(&(eth.mtu as i32).to_le_bytes());
            Ok(true)
        }
        IfreqCmd::GetHwAddr => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..18].copy_from_slice(&ARPHRD_ETHER.to_le_bytes());
            raw[18..24].copy_from_slice(&eth.mac);
            Ok(true)
        }
        IfreqCmd::GetIndex => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..20].copy_from_slice(&(eth.ifindex as i32).to_le_bytes());
            Ok(true)
        }
        IfreqCmd::SetFlags | IfreqCmd::SetAddr | IfreqCmd::SetNetmask | IfreqCmd::SetMtu => {
            Err(IfreqError::Unsupported)
        }
    }
}

/// Executes a single `ifreq` socket ioctl against `ns`'s loopback (`lo`) device.
///
/// Returns `Ok(true)` when `raw` was populated with output bytes to copy back to
/// user space (`SIOCGIF*`), or `Ok(false)` for mutating `SIOCSIF*` commands.
pub fn handle_ifreq(
    ns: &mut NetNamespace,
    request: usize,
    raw: &mut [u8; IFREQ_SIZE],
    is_net_admin: bool,
) -> Result<bool, IfreqError> {
    handle_ifreq_with_primary(ns, request, raw, is_net_admin, None)
}

/// Executes a single `ifreq` socket ioctl against `ns`'s loopback (`lo`) device
/// and, when `primary_eth` is `Some` (root network namespace only), answers
/// read-only `SIOCGIF*` queries for `eth0` so `if_nametoindex("eth0")` and
/// `if_indextoname(ifindex)` match `rtnetlink`.
pub fn handle_ifreq_with_primary(
    ns: &mut NetNamespace,
    request: usize,
    raw: &mut [u8; IFREQ_SIZE],
    is_net_admin: bool,
    primary_eth: Option<PrimaryEthInfo>,
) -> Result<bool, IfreqError> {
    let cmd = IfreqCmd::from_request(request).ok_or(IfreqError::Unsupported)?;
    if cmd.is_mutating() && !is_net_admin {
        return Err(IfreqError::PermissionDenied);
    }

    if matches!(cmd, IfreqCmd::GetName) {
        let ifindex = i32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
        if ifindex == LO_IFINDEX as i32 {
            raw[..IFNAMSIZ].fill(0);
            raw[0] = b'l';
            raw[1] = b'o';
            return Ok(true);
        }
        if let Some(eth) = primary_eth
            && ifindex == eth.ifindex as i32
        {
            return handle_primary_eth_ifreq(cmd, eth, raw);
        }
        return Err(IfreqError::NotFound);
    }

    let name = extract_ifr_name(raw);
    if name == b"eth0"
        && let Some(eth) = primary_eth
    {
        return handle_primary_eth_ifreq(cmd, eth, raw);
    }

    if name != b"lo" {
        return Err(IfreqError::NotFound);
    }

    match cmd {
        IfreqCmd::GetName => unreachable!(),
        IfreqCmd::GetFlags => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..18].copy_from_slice(&ns.lo_flags().to_le_bytes());
            Ok(true)
        }
        IfreqCmd::SetFlags => {
            let requested = u16::from_le_bytes([raw[16], raw[17]]);
            ns.apply_lo_flags(requested);
            Ok(false)
        }
        IfreqCmd::GetAddr | IfreqCmd::GetDstAddr => {
            encode_sockaddr_in(raw, ns.lo_ipv4());
            Ok(true)
        }
        IfreqCmd::GetBrdAddr => {
            encode_sockaddr_in(raw, [0, 0, 0, 0]);
            Ok(true)
        }
        IfreqCmd::GetNetmask => {
            encode_sockaddr_in(raw, ns.lo_netmask());
            Ok(true)
        }
        IfreqCmd::SetAddr => {
            let addr = decode_sockaddr_in(raw)?;
            ns.set_lo_ipv4(addr);
            Ok(false)
        }
        IfreqCmd::SetNetmask => {
            let mask = decode_sockaddr_in(raw)?;
            ns.set_lo_netmask(mask);
            Ok(false)
        }
        IfreqCmd::GetMtu => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..20].copy_from_slice(&(ns.lo_mtu() as i32).to_le_bytes());
            Ok(true)
        }
        IfreqCmd::SetMtu => {
            let mtu = i32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
            if mtu <= 0 || mtu > LO_MTU as i32 {
                return Err(IfreqError::InvalidValue);
            }
            ns.set_lo_mtu(mtu as u32);
            Ok(false)
        }
        IfreqCmd::GetHwAddr => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..18].copy_from_slice(&ARPHRD_LOOPBACK.to_le_bytes());
            Ok(true)
        }
        IfreqCmd::GetIndex => {
            raw[IFNAMSIZ..IFREQ_SIZE].fill(0);
            raw[16..20].copy_from_slice(&(LO_IFINDEX as i32).to_le_bytes());
            Ok(true)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ifreq(name: &[u8]) -> [u8; IFREQ_SIZE] {
        let mut raw = [0u8; IFREQ_SIZE];
        let n = name.len().min(IFNAMSIZ - 1);
        raw[..n].copy_from_slice(&name[..n]);
        raw
    }

    #[test]
    fn ifreq_layout_flags_and_isolation() {
        let mut root = NetNamespace::new_root();
        let mut iso = NetNamespace::new();

        // Root starts up with IFF_UP | IFF_LOOPBACK | IFF_RUNNING (0x0049).
        let mut req = make_ifreq(b"lo");
        assert_eq!(
            handle_ifreq(&mut root, SIOCGIFFLAGS, &mut req, false),
            Ok(true)
        );
        assert_eq!(u16::from_le_bytes([req[16], req[17]]), LO_ROOT_FLAGS);

        // Isolated netns starts with IFF_LOOPBACK only (0x0008).
        let mut req = make_ifreq(b"lo");
        assert_eq!(
            handle_ifreq(&mut iso, SIOCGIFFLAGS, &mut req, false),
            Ok(true)
        );
        assert_eq!(u16::from_le_bytes([req[16], req[17]]), LO_ISOLATED_FLAGS);
        assert!(!iso.allows_ipv4_dest([127, 0, 0, 1]));

        // Bringing lo up without privilege fails with PermissionDenied.
        req[16..18].copy_from_slice(&IFF_UP.to_le_bytes());
        assert_eq!(
            handle_ifreq(&mut iso, SIOCSIFFLAGS, &mut req, false),
            Err(IfreqError::PermissionDenied)
        );

        // Admin brings lo up: IFF_LOOPBACK preserved, IFF_RUNNING set.
        assert_eq!(
            handle_ifreq(&mut iso, SIOCSIFFLAGS, &mut req, true),
            Ok(false)
        );
        assert_eq!(iso.lo_flags(), LO_ROOT_FLAGS);
        assert!(iso.allows_ipv4_dest([127, 0, 0, 1]));

        // Bringing lo down clears IFF_UP and IFF_RUNNING but preserves IFF_LOOPBACK.
        req[16..18].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(
            handle_ifreq(&mut iso, SIOCSIFFLAGS, &mut req, true),
            Ok(false)
        );
        assert_eq!(iso.lo_flags(), LO_ISOLATED_FLAGS);
        assert_eq!(root.lo_flags(), LO_ROOT_FLAGS);
    }

    #[test]
    fn ifreq_getters_setters_and_errors() {
        let mut ns = NetNamespace::new();

        // Unknown interface name/index -> ENODEV.
        let mut bad_name = make_ifreq(b"eth9");
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFFLAGS, &mut bad_name, true),
            Err(IfreqError::NotFound)
        );
        let mut bad_idx = [0u8; IFREQ_SIZE];
        bad_idx[16..20].copy_from_slice(&2i32.to_le_bytes());
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFNAME, &mut bad_idx, false),
            Err(IfreqError::NotFound)
        );

        // SIOCGIFNAME(1) -> "lo", SIOCGIFINDEX("lo") -> 1.
        let mut name_req = [0u8; IFREQ_SIZE];
        name_req[16..20].copy_from_slice(&1i32.to_le_bytes());
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFNAME, &mut name_req, false),
            Ok(true)
        );
        assert_eq!(extract_ifr_name(&name_req), b"lo");

        let mut idx_req = make_ifreq(b"lo");
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFINDEX, &mut idx_req, false),
            Ok(true)
        );
        assert_eq!(
            i32::from_le_bytes([idx_req[16], idx_req[17], idx_req[18], idx_req[19]]),
            1
        );

        // SIOCGIFHWADDR -> ARPHRD_LOOPBACK (772).
        let mut hw_req = make_ifreq(b"lo");
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFHWADDR, &mut hw_req, false),
            Ok(true)
        );
        assert_eq!(
            u16::from_le_bytes([hw_req[16], hw_req[17]]),
            ARPHRD_LOOPBACK
        );

        // Address, dstaddr, brdaddr, netmask, and family validation.
        let mut addr_req = make_ifreq(b"lo");
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFADDR, &mut addr_req, false),
            Ok(true)
        );
        assert_eq!(u16::from_le_bytes([addr_req[16], addr_req[17]]), AF_INET);
        assert_eq!(&addr_req[20..24], &[127, 0, 0, 1]);

        let mut brd_req = make_ifreq(b"lo");
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFBRDADDR, &mut brd_req, false),
            Ok(true)
        );
        assert_eq!(&brd_req[20..24], &[0, 0, 0, 0]);

        let mut bad_fam = make_ifreq(b"lo");
        bad_fam[16..18].copy_from_slice(&10u16.to_le_bytes());
        assert_eq!(
            handle_ifreq(&mut ns, SIOCSIFADDR, &mut bad_fam, true),
            Err(IfreqError::InvalidValue)
        );
        assert_eq!(
            handle_ifreq(&mut ns, SIOCSIFNETMASK, &mut bad_fam, true),
            Err(IfreqError::InvalidValue)
        );

        let mut set_addr = make_ifreq(b"lo");
        set_addr[16..18].copy_from_slice(&AF_INET.to_le_bytes());
        set_addr[20..24].copy_from_slice(&[127, 0, 0, 2]);
        assert_eq!(
            handle_ifreq(&mut ns, SIOCSIFADDR, &mut set_addr, true),
            Ok(false)
        );
        assert_eq!(ns.lo_ipv4(), [127, 0, 0, 2]);

        let mut set_mask = make_ifreq(b"lo");
        set_mask[16..18].copy_from_slice(&AF_INET.to_le_bytes());
        set_mask[20..24].copy_from_slice(&[255, 255, 0, 0]);
        assert_eq!(
            handle_ifreq(&mut ns, SIOCSIFNETMASK, &mut set_mask, true),
            Ok(false)
        );
        assert_eq!(ns.lo_prefix_len(), 16);

        // MTU bounds and update.
        let mut mtu_req = make_ifreq(b"lo");
        for bad_mtu in [0i32, -1, 65_537] {
            mtu_req[16..20].copy_from_slice(&bad_mtu.to_le_bytes());
            assert_eq!(
                handle_ifreq(&mut ns, SIOCSIFMTU, &mut mtu_req, true),
                Err(IfreqError::InvalidValue)
            );
        }
        mtu_req[16..20].copy_from_slice(&1500i32.to_le_bytes());
        assert_eq!(
            handle_ifreq(&mut ns, SIOCSIFMTU, &mut mtu_req, true),
            Ok(false)
        );
        let mut get_mtu = make_ifreq(b"lo");
        assert_eq!(
            handle_ifreq(&mut ns, SIOCGIFMTU, &mut get_mtu, false),
            Ok(true)
        );
        assert_eq!(
            i32::from_le_bytes([get_mtu[16], get_mtu[17], get_mtu[18], get_mtu[19]]),
            1500
        );

        // Unsupported request -> ENOTTY.
        assert!(!is_netdev_ifreq_ioctl(0x5401));
        assert_eq!(
            handle_ifreq(&mut ns, 0x5401, &mut get_mtu, true),
            Err(IfreqError::Unsupported)
        );
    }

    #[test]
    fn ifreq_root_primary_eth0_lookup_and_isolation() {
        let mut root = NetNamespace::new_root();
        let mut iso = NetNamespace::new();
        let eth0 = PrimaryEthInfo {
            ifindex: PRIMARY_ETH_IFINDEX,
            ipv4: [10, 0, 2, 15],
            prefix_len: 24,
            mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            mtu: PRIMARY_ETH_MTU,
        };

        // SIOCGIFINDEX("eth0") -> 2.
        let mut idx_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFINDEX, &mut idx_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(
            i32::from_le_bytes([idx_req[16], idx_req[17], idx_req[18], idx_req[19]]),
            2
        );

        // SIOCGIFNAME(2) -> "eth0".
        let mut name_req = [0u8; IFREQ_SIZE];
        name_req[16..20].copy_from_slice(&2i32.to_le_bytes());
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFNAME, &mut name_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(extract_ifr_name(&name_req), b"eth0");

        // Flags, MTU, MAC, IPv4 address, netmask, and broadcast match eth0.
        let mut flags_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFFLAGS, &mut flags_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(
            u16::from_le_bytes([flags_req[16], flags_req[17]]),
            PRIMARY_ETH_FLAGS
        );

        let mut mtu_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFMTU, &mut mtu_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(
            i32::from_le_bytes([mtu_req[16], mtu_req[17], mtu_req[18], mtu_req[19]]),
            1500
        );

        let mut hw_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFHWADDR, &mut hw_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(u16::from_le_bytes([hw_req[16], hw_req[17]]), ARPHRD_ETHER);
        assert_eq!(&hw_req[18..24], &[0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

        let mut addr_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFADDR, &mut addr_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(&addr_req[20..24], &[10, 0, 2, 15]);

        let mut mask_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFNETMASK, &mut mask_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(&mask_req[20..24], &[255, 255, 255, 0]);

        let mut brd_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCGIFBRDADDR, &mut brd_req, false, Some(eth0)),
            Ok(true)
        );
        assert_eq!(&brd_req[20..24], &[10, 0, 2, 255]);

        // Isolated netns (primary_eth = None) must not expose eth0.
        let mut iso_req = make_ifreq(b"eth0");
        assert_eq!(
            handle_ifreq_with_primary(&mut iso, SIOCGIFINDEX, &mut iso_req, false, None),
            Err(IfreqError::NotFound)
        );
        let mut iso_name = [0u8; IFREQ_SIZE];
        iso_name[16..20].copy_from_slice(&2i32.to_le_bytes());
        assert_eq!(
            handle_ifreq_with_primary(&mut iso, SIOCGIFNAME, &mut iso_name, false, None),
            Err(IfreqError::NotFound)
        );

        // Mutations on read-only primary eth0 fail closed.
        let mut set_mtu = make_ifreq(b"eth0");
        set_mtu[16..20].copy_from_slice(&1400i32.to_le_bytes());
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCSIFMTU, &mut set_mtu, false, Some(eth0)),
            Err(IfreqError::PermissionDenied)
        );
        assert_eq!(
            handle_ifreq_with_primary(&mut root, SIOCSIFMTU, &mut set_mtu, true, Some(eth0)),
            Err(IfreqError::Unsupported)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_ifreq_flags_isolation_and_bounds() {
        let mut ns_a = NetNamespace::new();
        let mut ns_b = NetNamespace::new();
        let req_flags: u16 = kani::any();
        let mtu: i32 = kani::any();
        let family: u16 = kani::any();

        let mut raw = [0u8; IFREQ_SIZE];
        raw[0] = b'l';
        raw[1] = b'o';
        raw[16..18].copy_from_slice(&req_flags.to_le_bytes());

        // Non-admin mutation always fails with EPERM.
        assert_eq!(
            handle_ifreq(&mut ns_a, SIOCSIFFLAGS, &mut raw, false),
            Err(IfreqError::PermissionDenied)
        );
        // Admin mutation preserves IFF_LOOPBACK, keeps IFF_RUNNING synced to IFF_UP,
        // and never alters ns_b.
        assert_eq!(
            handle_ifreq(&mut ns_a, SIOCSIFFLAGS, &mut raw, true),
            Ok(false)
        );
        assert_eq!(ns_a.lo_flags() & IFF_LOOPBACK, IFF_LOOPBACK);
        assert_eq!(ns_a.is_lo_up(), (req_flags & IFF_UP) != 0);
        assert_eq!((ns_a.lo_flags() & IFF_RUNNING) != 0, ns_a.is_lo_up());
        assert_eq!(ns_b.lo_flags(), LO_ISOLATED_FLAGS);

        // MTU validation bounds.
        raw[16..20].copy_from_slice(&mtu.to_le_bytes());
        let mtu_res = handle_ifreq(&mut ns_a, SIOCSIFMTU, &mut raw, true);
        if mtu <= 0 || mtu > LO_MTU as i32 {
            assert_eq!(mtu_res, Err(IfreqError::InvalidValue));
        } else {
            assert_eq!(mtu_res, Ok(false));
            assert_eq!(ns_a.lo_mtu(), mtu as u32);
        }

        // Address family validation.
        raw[16..18].copy_from_slice(&family.to_le_bytes());
        let addr_res = handle_ifreq(&mut ns_a, SIOCSIFADDR, &mut raw, true);
        if family != AF_INET {
            assert_eq!(addr_res, Err(IfreqError::InvalidValue));
        } else {
            assert_eq!(addr_res, Ok(false));
        }
    }
}
