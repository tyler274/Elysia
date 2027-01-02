//! Pure-safe Linux `NETLINK_ROUTE` (`RTM_NEWLINK` / `RTM_DELLINK` /
//! `RTM_NEWADDR` / `RTM_NEWROUTE`) framing and TLV attribute parsing helpers.

use alloc::vec;
use alloc::vec::Vec;

/// Netlink routing protocol (`NETLINK_ROUTE = 0`).
pub const NETLINK_ROUTE: i32 = 0;

/// Netlink header length (`struct nlmsghdr`).
pub const NLMSG_HDR_LEN: usize = 16;
/// `struct ifinfomsg` length.
pub const IFINFO_MSG_LEN: usize = 16;
/// `struct ifaddrmsg` length.
pub const IFADDR_MSG_LEN: usize = 8;
/// Netlink `NLMSG_ERROR` response type.
pub const NLMSG_ERROR: u16 = 2;
/// Netlink `NLMSG_DONE` multipart dump terminator.
pub const NLMSG_DONE: u16 = 3;
/// Netlink `RTM_NEWLINK` message type.
pub const RTM_NEWLINK: u16 = 16;
/// Netlink `RTM_DELLINK` message type.
pub const RTM_DELLINK: u16 = 17;
/// Netlink `RTM_GETLINK` message type.
pub const RTM_GETLINK: u16 = 18;
/// Netlink `RTM_SETLINK` message type.
pub const RTM_SETLINK: u16 = 19;
/// Netlink `RTM_NEWADDR` message type.
pub const RTM_NEWADDR: u16 = 20;
/// Netlink `RTM_GETADDR` message type.
pub const RTM_GETADDR: u16 = 22;
/// Netlink `RTM_NEWROUTE` message type.
pub const RTM_NEWROUTE: u16 = 24;
/// Netlink `RTM_GETROUTE` message type.
pub const RTM_GETROUTE: u16 = 26;
/// Netlink `IFLA_ADDRESS` attribute type (link-layer address).
pub const IFLA_ADDRESS: u16 = 1;
/// Netlink `IFLA_BROADCAST` attribute type (link-layer broadcast address).
pub const IFLA_BROADCAST: u16 = 2;
/// Netlink `IFLA_IFNAME` attribute type.
pub const IFLA_IFNAME: u16 = 3;
/// Netlink `IFLA_MTU` attribute type.
pub const IFLA_MTU: u16 = 4;
/// Netlink `IFLA_MASTER` attribute type.
pub const IFLA_MASTER: u16 = 10;
/// Netlink `IFLA_OPERSTATE` attribute type.
pub const IFLA_OPERSTATE: u16 = 16;
/// Netlink `IFLA_LINKINFO` attribute type.
pub const IFLA_LINKINFO: u16 = 18;
/// Netlink `IFLA_INFO_KIND` nested attribute type.
pub const IFLA_INFO_KIND: u16 = 1;
/// Netlink `IFLA_INFO_DATA` nested attribute type.
pub const IFLA_INFO_DATA: u16 = 2;
/// Netlink `VETH_INFO_PEER` nested attribute type.
pub const VETH_INFO_PEER: u16 = 1;
/// Netlink `NLM_F_MULTI` flag indicating a multipart reply frame.
pub const NLM_F_MULTI: u16 = 0x0002;
/// Netlink `NLM_F_ACK` flag.
pub const NLM_F_ACK: u16 = 0x0004;
/// Netlink `NLM_F_EXCL` flag (fail with `EEXIST` if entry already exists).
pub const NLM_F_EXCL: u16 = 0x0200;
/// Netlink `NLM_F_CREATE` flag.
pub const NLM_F_CREATE: u16 = 0x0400;
/// Netlink `NLM_F_DUMP` flag combination (`NLM_F_ROOT | NLM_F_MATCH`).
pub const NLM_F_DUMP: u16 = 0x0300;
/// `struct rtmsg` byte length.
pub const RTMSG_LEN: usize = 12;
/// Linux `AF_INET` address family byte for `rtmsg.rtm_family` / `ifaddrmsg.ifa_family`.
pub const AF_INET_NL: u8 = 2;
/// Linux `AF_INET6` address family byte for `ifaddrmsg.ifa_family`.
pub const AF_INET6_NL: u8 = 10;
/// Main routing table identifier (`RT_TABLE_MAIN`).
pub const RT_TABLE_MAIN: u8 = 254;
/// Route installed by the kernel (`RTPROT_KERNEL`).
pub const RTPROT_KERNEL: u8 = 2;
/// ARP hardware type for Ethernet (`ARPHRD_ETHER`).
pub const ARPHRD_ETHER: u16 = 1;
/// ARP hardware type for loopback (`ARPHRD_LOOPBACK`).
pub const ARPHRD_LOOPBACK: u16 = 772;
/// ARP hardware type for Layer-3 devices with no L2 header (`ARPHRD_NONE`).
pub const ARPHRD_NONE: u16 = 65534;
/// Interface flag `IFF_UP`.
pub const IFF_UP: u32 = 1 << 0;
/// Interface flag `IFF_BROADCAST`.
pub const IFF_BROADCAST: u32 = 1 << 1;
/// Interface flag `IFF_LOOPBACK`.
pub const IFF_LOOPBACK: u32 = 1 << 3;
/// Interface flag `IFF_RUNNING`.
pub const IFF_RUNNING: u32 = 1 << 6;
/// Interface flag `IFF_MULTICAST`.
pub const IFF_MULTICAST: u32 = 1 << 12;
/// Interface flag `IFF_LOWER_UP`.
pub const IFF_LOWER_UP: u32 = 1 << 16;
/// RFC 2863 operational state `IF_OPER_UNKNOWN`.
pub const IF_OPER_UNKNOWN: u8 = 0;
/// RFC 2863 operational state `IF_OPER_DOWN`.
pub const IF_OPER_DOWN: u8 = 2;
/// RFC 2863 operational state `IF_OPER_LOWERLAYERDOWN`.
pub const IF_OPER_LOWERLAYERDOWN: u8 = 5;
/// RFC 2863 operational state `IF_OPER_UP`.
pub const IF_OPER_UP: u8 = 6;
/// Address attribute `IFA_ADDRESS`.
pub const IFA_ADDRESS: u16 = 1;
/// Address attribute `IFA_LOCAL`.
pub const IFA_LOCAL: u16 = 2;
/// Address attribute `IFA_LABEL`.
pub const IFA_LABEL: u16 = 3;
/// Address attribute `IFA_BROADCAST`.
pub const IFA_BROADCAST: u16 = 4;
/// Permanent address flag `IFA_F_PERMANENT`.
pub const IFA_F_PERMANENT: u8 = 0x80;
/// Global route scope (`RT_SCOPE_UNIVERSE`).
pub const RT_SCOPE_UNIVERSE: u8 = 0;
/// Directly connected link scope (`RT_SCOPE_LINK`).
pub const RT_SCOPE_LINK: u8 = 253;
/// Host-local scope (`RT_SCOPE_HOST`).
pub const RT_SCOPE_HOST: u8 = 254;
/// Unicast route type (`RTN_UNICAST`).
pub const RTN_UNICAST: u8 = 1;
/// Routing netlink destination attribute (`RTA_DST`).
pub const RTA_DST: u16 = 1;
/// Routing netlink output interface index attribute (`RTA_OIF`).
pub const RTA_OIF: u16 = 4;
/// Routing netlink gateway address attribute (`RTA_GATEWAY`).
pub const RTA_GATEWAY: u16 = 5;
/// Routing netlink metric/priority attribute (`RTA_PRIORITY`).
pub const RTA_PRIORITY: u16 = 6;
/// Routing netlink table ID attribute (`RTA_TABLE`).
pub const RTA_TABLE: u16 = 15;

/// Interface link descriptor encoded into an `RTM_NEWLINK` netlink dump frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkSpec<'a> {
    /// Non-zero interface index (`ifinfomsg.ifi_index`).
    pub ifindex: u32,
    /// ARP hardware type (`ARPHRD_ETHER`, `ARPHRD_LOOPBACK`, or `ARPHRD_NONE`).
    pub ifi_type: u16,
    /// Interface `IFF_*` flags (`ifinfomsg.ifi_flags`).
    pub flags: u32,
    /// Interface name encoded as NUL-terminated `IFLA_IFNAME`.
    pub name: &'a str,
    /// Interface MTU (`IFLA_MTU`).
    pub mtu: u32,
    /// RFC 2863 operational state (`IFLA_OPERSTATE`).
    pub operstate: u8,
    /// Optional 6-byte MAC address (`IFLA_ADDRESS`).
    pub address: Option<[u8; 6]>,
    /// Optional 6-byte broadcast MAC address (`IFLA_BROADCAST`).
    pub broadcast: Option<[u8; 6]>,
}

/// IPv4 interface address descriptor encoded into an `RTM_NEWADDR` dump frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4AddrSpec<'a> {
    /// Interface index owning the address (`ifaddrmsg.ifa_index`).
    pub ifindex: u32,
    /// IPv4 address in network byte order (`IFA_ADDRESS` and `IFA_LOCAL`).
    pub addr: [u8; 4],
    /// Prefix length in bits (`0..=32`).
    pub prefix_len: u8,
    /// Address scope (`RT_SCOPE_UNIVERSE`, `RT_SCOPE_HOST`, etc.).
    pub scope: u8,
    /// Address flags (`IFA_F_PERMANENT`, etc.).
    pub flags: u8,
    /// Interface label encoded as NUL-terminated `IFA_LABEL`.
    pub label: &'a str,
    /// Optional IPv4 broadcast address (`IFA_BROADCAST`).
    pub broadcast: Option<[u8; 4]>,
}

/// IPv4 route descriptor encoded into an `RTM_NEWROUTE` netlink dump frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4RouteSpec {
    /// Destination prefix address in network byte order (`[0; 4]` for default route).
    pub dst: [u8; 4],
    /// Destination prefix length in bits (`0..=32`).
    pub prefix_len: u8,
    /// Optional next-hop IPv4 gateway (`Some` for default/routed entries).
    pub gateway: Option<[u8; 4]>,
    /// Output interface index (`RTA_OIF`).
    pub oif: u32,
    /// Route metric / priority (`RTA_PRIORITY`).
    pub priority: u32,
}

/// Decoded `struct nlmsghdr` header fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NlMsgHdr {
    /// Total message length in bytes (including header).
    pub len: usize,
    /// Message type (e.g. [`RTM_NEWLINK`], [`RTM_DELLINK`]).
    pub msg_type: u16,
    /// Message flags (e.g. [`NLM_F_ACK`]).
    pub flags: u16,
    /// Sequence number.
    pub seq: u32,
    /// Port ID.
    pub pid: u32,
}

/// Parsed `RTM_NEWLINK` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewLinkOp<'a> {
    /// Attach interface `ifindex` to bridge `master_index`.
    AttachMaster {
        /// Bridge interface index (`IFLA_MASTER`).
        master_index: u32,
        /// Port interface index (`ifinfomsg.ifi_index`).
        ifindex: u32,
    },
    /// Create a software bridge interface.
    CreateBridge {
        /// Bridge interface name (`IFLA_IFNAME`).
        name: &'a [u8],
    },
    /// Create a `veth` interface pair.
    CreateVeth {
        /// Primary interface name (`IFLA_IFNAME`).
        name: &'a [u8],
        /// Peer interface name (`VETH_INFO_PEER -> IFLA_IFNAME`).
        peer_name: &'a [u8],
    },
    /// Update interface flags when neither `IFLA_LINKINFO` nor `IFLA_MASTER` is present.
    SetFlags {
        /// Target interface index (`ifinfomsg.ifi_index`).
        ifi_index: u32,
        /// Requested interface flags (`ifinfomsg.ifi_flags`).
        ifi_flags: u32,
        /// Flag change bitmask (`ifinfomsg.ifi_change`).
        ifi_change: u32,
    },
    /// Unsupported link kind (`IFLA_INFO_KIND`).
    UnsupportedKind,
}

/// IPv4 or IPv6 address extracted from an `RTM_NEWADDR` payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParsedIpAddr {
    /// IPv4 address bytes in network order.
    V4([u8; 4]),
    /// IPv6 address bytes in network order.
    V6([u8; 16]),
}

/// Parsed `RTM_NEWADDR` request (`struct ifaddrmsg` + `IFA_LOCAL`/`IFA_ADDRESS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NewAddrReq {
    /// Address family (`AF_INET_NL` or `AF_INET6_NL`).
    pub family: u8,
    /// Prefix length in bits (`0..=32` for IPv4, `0..=128` for IPv6).
    pub prefix_len: u8,
    /// Interface address flags (`ifaddrmsg.ifa_flags`).
    pub flags: u8,
    /// Interface address scope (`ifaddrmsg.ifa_scope`).
    pub scope: u8,
    /// Target interface index (`ifaddrmsg.ifa_index`).
    pub ifindex: u32,
    /// Parsed address value (`IFA_LOCAL` preferred over `IFA_ADDRESS`).
    pub addr: ParsedIpAddr,
}

/// Parsed `RTM_DELLINK` target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DelLinkTarget<'a> {
    /// Delete by interface index (`ifinfomsg.ifi_index != 0`).
    ByIndex(u32),
    /// Delete by interface name (`IFLA_IFNAME`).
    ByName(&'a [u8]),
}

/// Aligns a netlink message/attribute length up to a 4-byte boundary.
#[must_use]
pub const fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Decodes and bounds-checks a `struct nlmsghdr` against `raw.len()`.
#[must_use]
pub fn decode_nlmsg_hdr(raw: &[u8]) -> Option<NlMsgHdr> {
    if raw.len() < NLMSG_HDR_LEN {
        return None;
    }
    let len = u32::from_ne_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if len < NLMSG_HDR_LEN || len > raw.len() {
        return None;
    }
    Some(NlMsgHdr {
        len,
        msg_type: u16::from_ne_bytes([raw[4], raw[5]]),
        flags: u16::from_ne_bytes([raw[6], raw[7]]),
        seq: u32::from_ne_bytes([raw[8], raw[9], raw[10], raw[11]]),
        pid: u32::from_ne_bytes([raw[12], raw[13], raw[14], raw[15]]),
    })
}

/// Iterates TLV netlink attributes (`struct nlattr`) safely inside `buf`.
#[must_use]
pub fn find_nlattr(buf: &[u8], target_type: u16) -> Option<&[u8]> {
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let len = u16::from_ne_bytes([buf[off], buf[off + 1]]) as usize;
        let ty = u16::from_ne_bytes([buf[off + 2], buf[off + 3]]) & 0x3FFF;
        if len < 4 || off.checked_add(len)? > buf.len() {
            return None;
        }
        if ty == target_type {
            return Some(&buf[off + 4..off + len]);
        }
        let step = nl_align(len);
        off = off.checked_add(step)?;
    }
    None
}

/// Strips a trailing NUL byte and everything following it.
#[must_use]
pub fn trim_nul(bytes: &[u8]) -> &[u8] {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    &bytes[..end]
}

/// Total wire length in bytes of a standard `NLMSG_ERROR` frame
/// (`sizeof(struct nlmsghdr) + sizeof(struct nlmsgerr) == 16 + 4 + 16`).
pub const NLMSG_ERROR_LEN: usize = 36;
const _: () = assert!(NLMSG_ERROR_LEN == NLMSG_HDR_LEN + 4 + NLMSG_HDR_LEN);

/// Encodes a 36-byte `NLMSG_ERROR` response frame containing `struct nlmsghdr`
/// followed by `struct nlmsgerr` (`i32 error` + 16-byte echoed request header).
#[must_use]
pub fn encode_nlmsg_error(seq: u32, pid: u32, err_code: i32) -> Vec<u8> {
    let mut msg = vec![0u8; NLMSG_ERROR_LEN];
    msg[0..4].copy_from_slice(&(NLMSG_ERROR_LEN as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&pid.to_ne_bytes());
    msg[16..20].copy_from_slice(&err_code.to_ne_bytes());
    msg[28..32].copy_from_slice(&seq.to_ne_bytes());
    msg[32..36].copy_from_slice(&pid.to_ne_bytes());
    msg
}

/// Encodes a 36-byte `NLMSG_ERROR` response frame echoing the caller's full
/// 16-byte request `struct nlmsghdr` inside `struct nlmsgerr.msg`.
#[must_use]
pub fn encode_nlmsg_error_for_req(
    req_hdr: &[u8; NLMSG_HDR_LEN],
    seq: u32,
    pid: u32,
    err_code: i32,
) -> Vec<u8> {
    let mut msg = encode_nlmsg_error(seq, pid, err_code);
    msg[20..36].copy_from_slice(req_hdr);
    msg
}

/// Encodes a 20-byte `NLMSG_DONE` multipart dump terminator frame.
#[must_use]
pub fn encode_nlmsg_done(seq: u32, pid: u32) -> Vec<u8> {
    let total = 20usize;
    let mut msg = vec![0u8; total];
    msg[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
    msg[6..8].copy_from_slice(&NLM_F_MULTI.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&pid.to_ne_bytes());
    msg
}

fn push_nlattr(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = 4 + data.len();
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&ty.to_ne_bytes());
    out.extend_from_slice(data);
    let pad = nl_align(len) - len;
    out.resize(out.len() + pad, 0);
}

/// Computes the IPv4 directed broadcast address for `(addr, prefix_len)` when `prefix_len < 31`.
#[must_use]
pub const fn ipv4_broadcast(addr: [u8; 4], prefix_len: u8) -> Option<[u8; 4]> {
    if prefix_len >= 31 {
        return None;
    }
    let ip = u32::from_be_bytes(addr);
    let mask = if prefix_len == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix_len)
    };
    Some((ip | !mask).to_be_bytes())
}

fn push_nlattr_cstr(out: &mut Vec<u8>, ty: u16, s: &str) {
    let bytes = s.as_bytes();
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    let len = 4 + end + 1;
    out.extend_from_slice(&(len as u16).to_ne_bytes());
    out.extend_from_slice(&ty.to_ne_bytes());
    out.extend_from_slice(&bytes[..end]);
    out.push(0);
    let pad = nl_align(len) - len;
    out.resize(out.len() + pad, 0);
}

/// Encodes an `RTM_NEWLINK` (`NLM_F_MULTI`) frame for one network interface.
#[must_use]
pub fn encode_rtm_newlink(seq: u32, pid: u32, link: LinkSpec<'_>) -> Vec<u8> {
    let mut msg = vec![0u8; NLMSG_HDR_LEN + IFINFO_MSG_LEN];
    msg[4..6].copy_from_slice(&RTM_NEWLINK.to_ne_bytes());
    msg[6..8].copy_from_slice(&NLM_F_MULTI.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&pid.to_ne_bytes());
    // struct ifinfomsg: family=AF_UNSPEC(0), pad=0, type, index, flags, change=0.
    msg[18..20].copy_from_slice(&link.ifi_type.to_ne_bytes());
    msg[20..24].copy_from_slice(&link.ifindex.to_ne_bytes());
    msg[24..28].copy_from_slice(&link.flags.to_ne_bytes());
    push_nlattr_cstr(&mut msg, IFLA_IFNAME, link.name);
    push_nlattr(&mut msg, IFLA_MTU, &link.mtu.to_ne_bytes());
    push_nlattr(&mut msg, IFLA_OPERSTATE, &[link.operstate]);
    if let Some(mac) = link.address {
        push_nlattr(&mut msg, IFLA_ADDRESS, &mac);
    }
    if let Some(brd) = link.broadcast {
        push_nlattr(&mut msg, IFLA_BROADCAST, &brd);
    }
    let total = msg.len() as u32;
    msg[0..4].copy_from_slice(&total.to_ne_bytes());
    msg
}

/// Encodes an `RTM_NEWADDR` (`NLM_F_MULTI`) frame for one IPv4 interface address.
#[must_use]
pub fn encode_rtm_newaddr_v4(seq: u32, pid: u32, entry: Ipv4AddrSpec<'_>) -> Vec<u8> {
    let prefix_len = entry.prefix_len.min(32);
    let mut msg = vec![0u8; NLMSG_HDR_LEN + IFADDR_MSG_LEN];
    msg[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
    msg[6..8].copy_from_slice(&NLM_F_MULTI.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&pid.to_ne_bytes());
    // struct ifaddrmsg: family, prefixlen, flags, scope, index.
    msg[16] = AF_INET_NL;
    msg[17] = prefix_len;
    msg[18] = entry.flags;
    msg[19] = entry.scope;
    msg[20..24].copy_from_slice(&entry.ifindex.to_ne_bytes());
    push_nlattr(&mut msg, IFA_ADDRESS, &entry.addr);
    push_nlattr(&mut msg, IFA_LOCAL, &entry.addr);
    if let Some(brd) = entry.broadcast {
        push_nlattr(&mut msg, IFA_BROADCAST, &brd);
    }
    push_nlattr_cstr(&mut msg, IFA_LABEL, entry.label);
    let total = msg.len() as u32;
    msg[0..4].copy_from_slice(&total.to_ne_bytes());
    msg
}

/// Encodes an `RTM_NEWROUTE` (`NLM_F_MULTI`) frame for one IPv4 route entry.
#[must_use]
pub fn encode_rtm_newroute_v4(seq: u32, pid: u32, route: Ipv4RouteSpec) -> Vec<u8> {
    let prefix_len = route.prefix_len.min(32);
    let scope = if route.gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    let mut msg = vec![0u8; NLMSG_HDR_LEN + RTMSG_LEN];
    msg[4..6].copy_from_slice(&RTM_NEWROUTE.to_ne_bytes());
    msg[6..8].copy_from_slice(&NLM_F_MULTI.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&pid.to_ne_bytes());
    msg[16] = AF_INET_NL;
    msg[17] = prefix_len;
    msg[20] = RT_TABLE_MAIN;
    msg[21] = RTPROT_KERNEL;
    msg[22] = scope;
    msg[23] = RTN_UNICAST;
    push_nlattr(&mut msg, RTA_TABLE, &(RT_TABLE_MAIN as u32).to_ne_bytes());
    if prefix_len > 0 {
        push_nlattr(&mut msg, RTA_DST, &route.dst);
    }
    if let Some(gw) = route.gateway {
        push_nlattr(&mut msg, RTA_GATEWAY, &gw);
    }
    push_nlattr(&mut msg, RTA_OIF, &route.oif.to_ne_bytes());
    push_nlattr(&mut msg, RTA_PRIORITY, &route.priority.to_ne_bytes());
    let total = msg.len() as u32;
    msg[0..4].copy_from_slice(&total.to_ne_bytes());
    msg
}

/// Parses an `RTM_NEWLINK` payload into a [`NewLinkOp`].
#[must_use]
pub fn parse_rtm_newlink(payload: &[u8]) -> Option<NewLinkOp<'_>> {
    if payload.len() < IFINFO_MSG_LEN {
        return None;
    }
    let ifi_index = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ifi_flags = u32::from_ne_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let ifi_change = u32::from_ne_bytes([payload[12], payload[13], payload[14], payload[15]]);
    let attrs = &payload[IFINFO_MSG_LEN..];

    if let Some(master_bytes) = find_nlattr(attrs, IFLA_MASTER) {
        if master_bytes.len() < 4 {
            return None;
        }
        let master_index = u32::from_ne_bytes([
            master_bytes[0],
            master_bytes[1],
            master_bytes[2],
            master_bytes[3],
        ]);
        if ifi_index != 0 && master_index != 0 {
            return Some(NewLinkOp::AttachMaster {
                master_index,
                ifindex: ifi_index,
            });
        }
    }

    let Some(linkinfo) = find_nlattr(attrs, IFLA_LINKINFO) else {
        if ifi_index == 0 {
            return None;
        }
        return Some(NewLinkOp::SetFlags {
            ifi_index,
            ifi_flags,
            ifi_change,
        });
    };
    let name = find_nlattr(attrs, IFLA_IFNAME).map(trim_nul)?;
    let kind = find_nlattr(linkinfo, IFLA_INFO_KIND).map(trim_nul)?;

    match kind {
        b"bridge" => Some(NewLinkOp::CreateBridge { name }),
        b"veth" => {
            let info_data = find_nlattr(linkinfo, IFLA_INFO_DATA)?;
            let peer_payload = find_nlattr(info_data, VETH_INFO_PEER)?;
            if peer_payload.len() < IFINFO_MSG_LEN {
                return None;
            }
            let peer_name =
                find_nlattr(&peer_payload[IFINFO_MSG_LEN..], IFLA_IFNAME).map(trim_nul)?;
            Some(NewLinkOp::CreateVeth { name, peer_name })
        }
        _ => Some(NewLinkOp::UnsupportedKind),
    }
}

/// Parses an `RTM_NEWADDR` payload (`struct ifaddrmsg` + `IFA_LOCAL`/`IFA_ADDRESS`).
#[must_use]
pub fn parse_rtm_newaddr(payload: &[u8]) -> Option<NewAddrReq> {
    if payload.len() < IFADDR_MSG_LEN {
        return None;
    }
    let family = payload[0];
    let prefix_len = payload[1];
    let flags = payload[2];
    let scope = payload[3];
    let ifindex = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    if ifindex == 0 {
        return None;
    }
    let attrs = &payload[IFADDR_MSG_LEN..];
    let raw_addr = find_nlattr(attrs, IFA_LOCAL).or_else(|| find_nlattr(attrs, IFA_ADDRESS))?;
    let addr = match family {
        AF_INET_NL if prefix_len <= 32 && raw_addr.len() == 4 => {
            ParsedIpAddr::V4([raw_addr[0], raw_addr[1], raw_addr[2], raw_addr[3]])
        }
        AF_INET6_NL if prefix_len <= 128 && raw_addr.len() == 16 => {
            let mut v6 = [0u8; 16];
            v6.copy_from_slice(raw_addr);
            ParsedIpAddr::V6(v6)
        }
        _ => return None,
    };
    Some(NewAddrReq {
        family,
        prefix_len,
        flags,
        scope,
        ifindex,
        addr,
    })
}

/// Checks whether `(addr, prefix_len)` matches the loopback interface's configured
/// IPv4 address/prefix or IPv6 `::1/128`.
#[must_use]
pub const fn is_lo_addr_match(
    addr: ParsedIpAddr,
    prefix_len: u8,
    lo_v4: [u8; 4],
    lo_prefix_v4: u8,
) -> bool {
    match addr {
        ParsedIpAddr::V4(v4) => {
            prefix_len == lo_prefix_v4
                && v4[0] == lo_v4[0]
                && v4[1] == lo_v4[1]
                && v4[2] == lo_v4[2]
                && v4[3] == lo_v4[3]
        }
        ParsedIpAddr::V6(v6) => {
            prefix_len == 128
                && v6[0] == 0
                && v6[1] == 0
                && v6[2] == 0
                && v6[3] == 0
                && v6[4] == 0
                && v6[5] == 0
                && v6[6] == 0
                && v6[7] == 0
                && v6[8] == 0
                && v6[9] == 0
                && v6[10] == 0
                && v6[11] == 0
                && v6[12] == 0
                && v6[13] == 0
                && v6[14] == 0
                && v6[15] == 1
        }
    }
}

/// Parses an `RTM_DELLINK` payload into a [`DelLinkTarget`].
#[must_use]
pub fn parse_rtm_dellink(payload: &[u8]) -> Option<DelLinkTarget<'_>> {
    if payload.len() < IFINFO_MSG_LEN {
        return None;
    }
    let ifi_index = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    if ifi_index != 0 {
        return Some(DelLinkTarget::ByIndex(ifi_index));
    }
    let name = find_nlattr(&payload[IFINFO_MSG_LEN..], IFLA_IFNAME).map(trim_nul)?;
    Some(DelLinkTarget::ByName(name))
}

/// Parses a unicast (non-dump) `RTM_GETLINK` payload into a [`DelLinkTarget`].
///
/// Prefers a non-zero `ifinfomsg.ifi_index`; otherwise falls back to
/// NUL-trimmed `IFLA_IFNAME`. Rejects empty names and truncated headers.
#[must_use]
pub fn parse_rtm_getlink(payload: &[u8]) -> Option<DelLinkTarget<'_>> {
    match parse_rtm_dellink(payload)? {
        DelLinkTarget::ByName(b"") => None,
        other => Some(other),
    }
}

/// Returns `true` when `target` matches interface `(ifindex, name)`.
#[must_use]
pub fn link_target_matches(target: DelLinkTarget<'_>, ifindex: u32, name: &str) -> bool {
    match target {
        DelLinkTarget::ByIndex(idx) => idx == ifindex,
        DelLinkTarget::ByName(raw) => raw == name.as_bytes(),
    }
}

/// Parses a unicast (non-dump) `RTM_GETADDR` payload, returning the target
/// interface index (`ifaddrmsg.ifa_index != 0`) for `AF_UNSPEC`, `AF_INET`,
/// or `AF_INET6`.
#[must_use]
pub fn parse_rtm_getaddr(payload: &[u8]) -> Option<u32> {
    if payload.len() < IFADDR_MSG_LEN {
        return None;
    }
    let family = payload[0];
    if family != 0 && family != AF_INET_NL && family != AF_INET6_NL {
        return None;
    }
    let ifindex = u32::from_ne_bytes([payload[4], payload[5], payload[6], payload[7]]);
    (ifindex != 0).then_some(ifindex)
}

/// Clears [`NLM_F_MULTI`] in an encoded netlink message header for unicast replies.
pub fn clear_nlm_multi_flag(frame: &mut [u8]) {
    if frame.len() >= NLMSG_HDR_LEN {
        let flags = u16::from_ne_bytes([frame[6], frame[7]]) & !NLM_F_MULTI;
        frame[6..8].copy_from_slice(&flags.to_ne_bytes());
    }
}

/// Encodes an `RTM_NEWLINK` frame when `link` matches `filter`.
///
/// Dump requests (`filter == None`) retain [`NLM_F_MULTI`]; unicast requests
/// (`filter == Some(_)`) clear [`NLM_F_MULTI`].
#[must_use]
pub fn encode_rtm_newlink_for(
    seq: u32,
    pid: u32,
    link: LinkSpec<'_>,
    filter: Option<DelLinkTarget<'_>>,
) -> Option<Vec<u8>> {
    if filter.is_some_and(|t| !link_target_matches(t, link.ifindex, link.name)) {
        return None;
    }
    let mut msg = encode_rtm_newlink(seq, pid, link);
    if filter.is_some() {
        clear_nlm_multi_flag(&mut msg);
    }
    Some(msg)
}

/// Encodes an IPv4 `RTM_NEWADDR` frame when `entry.ifindex` matches `filter`.
///
/// Dump requests (`filter == None`) retain [`NLM_F_MULTI`]; unicast requests
/// (`filter == Some(_)`) clear [`NLM_F_MULTI`].
#[must_use]
pub fn encode_rtm_newaddr_v4_for(
    seq: u32,
    pid: u32,
    entry: Ipv4AddrSpec<'_>,
    filter: Option<u32>,
) -> Option<Vec<u8>> {
    if filter.is_some_and(|idx| idx != entry.ifindex) {
        return None;
    }
    let mut msg = encode_rtm_newaddr_v4(seq, pid, entry);
    if filter.is_some() {
        clear_nlm_multi_flag(&mut msg);
    }
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_rtm_newlink_lo_and_eth0() {
        let lo = encode_rtm_newlink(
            1,
            100,
            LinkSpec {
                ifindex: 1,
                ifi_type: ARPHRD_LOOPBACK,
                flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING,
                name: "lo",
                mtu: 65536,
                operstate: IF_OPER_UNKNOWN,
                address: Some([0; 6]),
                broadcast: Some([0; 6]),
            },
        );
        let hdr = decode_nlmsg_hdr(&lo).unwrap();
        assert_eq!(hdr.len, lo.len());
        assert_eq!(hdr.msg_type, RTM_NEWLINK);
        assert_eq!(hdr.flags, NLM_F_MULTI);
        assert_eq!(hdr.seq, 1);
        assert_eq!(hdr.pid, 100);
        assert_eq!(&lo[18..20], &ARPHRD_LOOPBACK.to_ne_bytes());
        assert_eq!(&lo[20..24], &1u32.to_ne_bytes());
        let lo_attrs = &lo[NLMSG_HDR_LEN + IFINFO_MSG_LEN..];
        assert_eq!(find_nlattr(lo_attrs, IFLA_IFNAME), Some(&b"lo\0"[..]));
        assert_eq!(
            find_nlattr(lo_attrs, IFLA_MTU),
            Some(&65536u32.to_ne_bytes()[..])
        );
        assert_eq!(
            find_nlattr(lo_attrs, IFLA_OPERSTATE),
            Some(&[IF_OPER_UNKNOWN][..])
        );
        assert_eq!(find_nlattr(lo_attrs, IFLA_ADDRESS), Some(&[0u8; 6][..]));

        let mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let eth = encode_rtm_newlink(
            2,
            100,
            LinkSpec {
                ifindex: 2,
                ifi_type: ARPHRD_ETHER,
                flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP,
                name: "eth0",
                mtu: 1500,
                operstate: IF_OPER_UP,
                address: Some(mac),
                broadcast: Some([0xff; 6]),
            },
        );
        let ehdr = decode_nlmsg_hdr(&eth).unwrap();
        assert_eq!(ehdr.len, eth.len());
        assert_eq!(&eth[18..20], &ARPHRD_ETHER.to_ne_bytes());
        assert_eq!(&eth[20..24], &2u32.to_ne_bytes());
        let eattrs = &eth[NLMSG_HDR_LEN + IFINFO_MSG_LEN..];
        assert_eq!(find_nlattr(eattrs, IFLA_IFNAME), Some(&b"eth0\0"[..]));
        assert_eq!(
            find_nlattr(eattrs, IFLA_MTU),
            Some(&1500u32.to_ne_bytes()[..])
        );
        assert_eq!(find_nlattr(eattrs, IFLA_OPERSTATE), Some(&[IF_OPER_UP][..]));
        assert_eq!(find_nlattr(eattrs, IFLA_ADDRESS), Some(&mac[..]));
        assert_eq!(find_nlattr(eattrs, IFLA_BROADCAST), Some(&[0xffu8; 6][..]));
    }

    #[test]
    fn encodes_rtm_newaddr_v4_lo_and_eth0_with_clamping() {
        let lo = encode_rtm_newaddr_v4(
            3,
            200,
            Ipv4AddrSpec {
                ifindex: 1,
                addr: [127, 0, 0, 1],
                prefix_len: 8,
                scope: RT_SCOPE_HOST,
                flags: IFA_F_PERMANENT,
                label: "lo",
                broadcast: None,
            },
        );
        let hdr = decode_nlmsg_hdr(&lo).unwrap();
        assert_eq!(hdr.len, lo.len());
        assert_eq!(hdr.msg_type, RTM_NEWADDR);
        assert_eq!(hdr.flags, NLM_F_MULTI);
        assert_eq!(lo[16], AF_INET_NL);
        assert_eq!(lo[17], 8);
        assert_eq!(lo[18], IFA_F_PERMANENT);
        assert_eq!(lo[19], RT_SCOPE_HOST);
        assert_eq!(&lo[20..24], &1u32.to_ne_bytes());
        let la = &lo[NLMSG_HDR_LEN + IFADDR_MSG_LEN..];
        assert_eq!(find_nlattr(la, IFA_ADDRESS), Some(&[127, 0, 0, 1][..]));
        assert_eq!(find_nlattr(la, IFA_LOCAL), Some(&[127, 0, 0, 1][..]));
        assert_eq!(find_nlattr(la, IFA_BROADCAST), None);
        assert_eq!(find_nlattr(la, IFA_LABEL), Some(&b"lo\0"[..]));

        let brd = ipv4_broadcast([10, 0, 2, 15], 24);
        assert_eq!(brd, Some([10, 0, 2, 255]));
        assert_eq!(ipv4_broadcast([10, 0, 2, 15], 31), None);
        assert_eq!(ipv4_broadcast([10, 0, 2, 15], 32), None);
        assert_eq!(
            ipv4_broadcast([10, 0, 2, 15], 0),
            Some([255, 255, 255, 255])
        );

        let eth = encode_rtm_newaddr_v4(
            4,
            200,
            Ipv4AddrSpec {
                ifindex: 2,
                addr: [10, 0, 2, 15],
                prefix_len: 99,
                scope: RT_SCOPE_UNIVERSE,
                flags: IFA_F_PERMANENT,
                label: "eth0",
                broadcast: brd,
            },
        );
        assert_eq!(eth[17], 32);
        let ea = &eth[NLMSG_HDR_LEN + IFADDR_MSG_LEN..];
        assert_eq!(find_nlattr(ea, IFA_ADDRESS), Some(&[10, 0, 2, 15][..]));
        assert_eq!(find_nlattr(ea, IFA_LOCAL), Some(&[10, 0, 2, 15][..]));
        assert_eq!(find_nlattr(ea, IFA_BROADCAST), Some(&[10, 0, 2, 255][..]));
        assert_eq!(find_nlattr(ea, IFA_LABEL), Some(&b"eth0\0"[..]));
    }

    #[test]
    fn encodes_rtm_newroute_v4_default_and_subnet() {
        let def = encode_rtm_newroute_v4(
            9,
            42,
            Ipv4RouteSpec {
                dst: [0, 0, 0, 0],
                prefix_len: 0,
                gateway: Some([10, 0, 2, 2]),
                oif: 2,
                priority: 100,
            },
        );
        let hdr = decode_nlmsg_hdr(&def).unwrap();
        assert_eq!(hdr.len, def.len());
        assert_eq!(hdr.msg_type, RTM_NEWROUTE);
        assert_eq!(hdr.flags, NLM_F_MULTI);
        assert_eq!(hdr.seq, 9);
        assert_eq!(hdr.pid, 42);
        assert_eq!(def[16], AF_INET_NL);
        assert_eq!(def[17], 0);
        assert_eq!(def[20], RT_TABLE_MAIN);
        assert_eq!(def[22], RT_SCOPE_UNIVERSE);
        let attrs = &def[NLMSG_HDR_LEN + RTMSG_LEN..];
        assert_eq!(find_nlattr(attrs, RTA_DST), None);
        assert_eq!(find_nlattr(attrs, RTA_GATEWAY), Some(&[10, 0, 2, 2][..]));
        assert_eq!(find_nlattr(attrs, RTA_OIF), Some(&2u32.to_ne_bytes()[..]));
        assert_eq!(
            find_nlattr(attrs, RTA_PRIORITY),
            Some(&100u32.to_ne_bytes()[..])
        );

        let sub = encode_rtm_newroute_v4(
            10,
            42,
            Ipv4RouteSpec {
                dst: [10, 0, 2, 0],
                prefix_len: 24,
                gateway: None,
                oif: 2,
                priority: 10,
            },
        );
        let sattrs = &sub[NLMSG_HDR_LEN + RTMSG_LEN..];
        assert_eq!(sub[17], 24);
        assert_eq!(sub[22], RT_SCOPE_LINK);
        assert_eq!(find_nlattr(sattrs, RTA_DST), Some(&[10, 0, 2, 0][..]));
        assert_eq!(find_nlattr(sattrs, RTA_GATEWAY), None);
    }

    #[test]
    fn parses_bridge_attach_and_dellink() {
        let mut payload = vec![0u8; IFINFO_MSG_LEN];
        payload[4..8].copy_from_slice(&7u32.to_ne_bytes());
        push_nlattr(&mut payload, IFLA_MASTER, &3u32.to_ne_bytes());
        assert_eq!(
            parse_rtm_newlink(&payload),
            Some(NewLinkOp::AttachMaster {
                master_index: 3,
                ifindex: 7
            })
        );
        assert_eq!(parse_rtm_dellink(&payload), Some(DelLinkTarget::ByIndex(7)));

        let mut by_name = vec![0u8; IFINFO_MSG_LEN];
        push_nlattr(&mut by_name, IFLA_IFNAME, b"br0\0");
        assert_eq!(
            parse_rtm_dellink(&by_name),
            Some(DelLinkTarget::ByName(b"br0"))
        );
    }

    #[test]
    fn parses_veth_pair_and_rejects_short_header() {
        let mut peer = vec![0u8; IFINFO_MSG_LEN];
        push_nlattr(&mut peer, IFLA_IFNAME, b"veth1\0");
        let mut info_data = Vec::new();
        push_nlattr(&mut info_data, VETH_INFO_PEER, &peer);
        let mut linkinfo = Vec::new();
        push_nlattr(&mut linkinfo, IFLA_INFO_KIND, b"veth\0");
        push_nlattr(&mut linkinfo, IFLA_INFO_DATA, &info_data);

        let mut payload = vec![0u8; IFINFO_MSG_LEN];
        push_nlattr(&mut payload, IFLA_IFNAME, b"veth0\0");
        push_nlattr(&mut payload, IFLA_LINKINFO, &linkinfo);
        assert_eq!(
            parse_rtm_newlink(&payload),
            Some(NewLinkOp::CreateVeth {
                name: b"veth0",
                peer_name: b"veth1"
            })
        );
        assert_eq!(decode_nlmsg_hdr(&[0u8; 8]), None);
    }

    #[test]
    fn encodes_36_byte_nlmsg_error_with_echoed_header() {
        let mut req = [0u8; NLMSG_HDR_LEN];
        req[0..4].copy_from_slice(&40u32.to_ne_bytes());
        req[4..6].copy_from_slice(&RTM_NEWADDR.to_ne_bytes());
        req[6..8].copy_from_slice(&0x0005u16.to_ne_bytes());
        req[8..12].copy_from_slice(&77u32.to_ne_bytes());
        req[12..16].copy_from_slice(&123u32.to_ne_bytes());
        let frame = encode_nlmsg_error_for_req(&req, 77, 123, -95);
        assert_eq!(frame.len(), NLMSG_ERROR_LEN);
        assert_eq!(decode_nlmsg_hdr(&frame).unwrap().len, 36);
        assert_eq!(decode_nlmsg_hdr(&frame).unwrap().msg_type, NLMSG_ERROR);
        assert_eq!(&frame[16..20], &(-95i32).to_ne_bytes());
        assert_eq!(&frame[20..36], &req);
    }

    #[test]
    fn parses_rtm_newlink_set_flags_and_rejects_zero_index() {
        let mut payload = vec![0u8; IFINFO_MSG_LEN];
        payload[4..8].copy_from_slice(&1u32.to_ne_bytes());
        payload[8..12].copy_from_slice(&IFF_UP.to_ne_bytes());
        payload[12..16].copy_from_slice(&IFF_UP.to_ne_bytes());
        assert_eq!(
            parse_rtm_newlink(&payload),
            Some(NewLinkOp::SetFlags {
                ifi_index: 1,
                ifi_flags: IFF_UP,
                ifi_change: IFF_UP,
            })
        );
        payload[4..8].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(parse_rtm_newlink(&payload), None);
    }

    #[test]
    fn parses_rtm_newaddr_v4_v6_and_matches_loopback() {
        let mut v4 = vec![0u8; IFADDR_MSG_LEN];
        v4[0] = AF_INET_NL;
        v4[1] = 8;
        v4[4..8].copy_from_slice(&1u32.to_ne_bytes());
        push_nlattr(&mut v4, IFA_LOCAL, &[127, 0, 0, 1]);
        let req4 = parse_rtm_newaddr(&v4).unwrap();
        assert_eq!(req4.addr, ParsedIpAddr::V4([127, 0, 0, 1]));
        assert!(is_lo_addr_match(
            req4.addr,
            req4.prefix_len,
            [127, 0, 0, 1],
            8
        ));
        assert!(!is_lo_addr_match(req4.addr, 24, [127, 0, 0, 1], 8));

        let mut v6 = vec![0u8; IFADDR_MSG_LEN];
        v6[0] = AF_INET6_NL;
        v6[1] = 128;
        v6[4..8].copy_from_slice(&1u32.to_ne_bytes());
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        push_nlattr(&mut v6, IFA_ADDRESS, &lo6);
        let req6 = parse_rtm_newaddr(&v6).unwrap();
        assert_eq!(req6.addr, ParsedIpAddr::V6(lo6));
        assert!(is_lo_addr_match(
            req6.addr,
            req6.prefix_len,
            [127, 0, 0, 1],
            8
        ));
        assert!(!is_lo_addr_match(req6.addr, 64, [127, 0, 0, 1], 8));

        // Reject invalid prefix length, zero ifindex, and wrong attribute length.
        v4[1] = 33;
        assert_eq!(parse_rtm_newaddr(&v4), None);
        v4[1] = 8;
        v4[4..8].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(parse_rtm_newaddr(&v4), None);
        assert_eq!(parse_rtm_newaddr(&[0u8; 4]), None);
    }

    #[test]
    fn parses_rtm_getlink_and_rtm_getaddr_unicast() {
        let mut by_name = vec![0u8; IFINFO_MSG_LEN];
        push_nlattr(&mut by_name, IFLA_IFNAME, b"lo\0");
        let target = parse_rtm_getlink(&by_name).unwrap();
        assert_eq!(target, DelLinkTarget::ByName(b"lo"));
        assert!(link_target_matches(target, 1, "lo"));
        assert!(!link_target_matches(target, 2, "eth0"));

        let mut by_idx = vec![0u8; IFINFO_MSG_LEN];
        by_idx[4..8].copy_from_slice(&1u32.to_ne_bytes());
        let idx_target = parse_rtm_getlink(&by_idx).unwrap();
        assert_eq!(idx_target, DelLinkTarget::ByIndex(1));
        assert!(link_target_matches(idx_target, 1, "lo"));
        assert!(!link_target_matches(idx_target, 2, "eth0"));

        let mut empty_name = vec![0u8; IFINFO_MSG_LEN];
        push_nlattr(&mut empty_name, IFLA_IFNAME, b"\0");
        assert_eq!(parse_rtm_getlink(&empty_name), None);
        assert_eq!(parse_rtm_getlink(&[0u8; 4]), None);

        let mut getaddr = vec![0u8; IFADDR_MSG_LEN];
        getaddr[0] = AF_INET_NL;
        getaddr[4..8].copy_from_slice(&1u32.to_ne_bytes());
        assert_eq!(parse_rtm_getaddr(&getaddr), Some(1));
        getaddr[0] = AF_INET6_NL;
        assert_eq!(parse_rtm_getaddr(&getaddr), Some(1));
        getaddr[0] = 0;
        assert_eq!(parse_rtm_getaddr(&getaddr), Some(1));
        getaddr[0] = 99;
        assert_eq!(parse_rtm_getaddr(&getaddr), None);
        getaddr[0] = AF_INET_NL;
        getaddr[4..8].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(parse_rtm_getaddr(&getaddr), None);
        assert_eq!(parse_rtm_getaddr(&[0u8; 4]), None);

        let mut link_msg = encode_rtm_newlink(
            5,
            9,
            LinkSpec {
                ifindex: 1,
                ifi_type: ARPHRD_LOOPBACK,
                flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING,
                name: "lo",
                mtu: 65536,
                operstate: IF_OPER_UNKNOWN,
                address: Some([0; 6]),
                broadcast: Some([0; 6]),
            },
        );
        assert_ne!(decode_nlmsg_hdr(&link_msg).unwrap().flags & NLM_F_MULTI, 0);
        clear_nlm_multi_flag(&mut link_msg);
        assert_eq!(decode_nlmsg_hdr(&link_msg).unwrap().flags & NLM_F_MULTI, 0);

        let lo_spec = LinkSpec {
            ifindex: 1,
            ifi_type: ARPHRD_LOOPBACK,
            flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING,
            name: "lo",
            mtu: 65536,
            operstate: IF_OPER_UNKNOWN,
            address: Some([0; 6]),
            broadcast: Some([0; 6]),
        };
        let dump_link = encode_rtm_newlink_for(5, 9, lo_spec, None).unwrap();
        assert_ne!(decode_nlmsg_hdr(&dump_link).unwrap().flags & NLM_F_MULTI, 0);
        let uni_link = encode_rtm_newlink_for(5, 9, lo_spec, Some(target)).unwrap();
        assert_eq!(decode_nlmsg_hdr(&uni_link).unwrap().flags & NLM_F_MULTI, 0);
        assert_eq!(
            encode_rtm_newlink_for(5, 9, lo_spec, Some(DelLinkTarget::ByIndex(2))),
            None
        );

        let lo_addr = Ipv4AddrSpec {
            ifindex: 1,
            addr: [127, 0, 0, 1],
            prefix_len: 8,
            scope: RT_SCOPE_HOST,
            flags: IFA_F_PERMANENT,
            label: "lo",
            broadcast: None,
        };
        let dump_addr = encode_rtm_newaddr_v4_for(6, 9, lo_addr, None).unwrap();
        assert_ne!(decode_nlmsg_hdr(&dump_addr).unwrap().flags & NLM_F_MULTI, 0);
        let uni_addr = encode_rtm_newaddr_v4_for(6, 9, lo_addr, Some(1)).unwrap();
        assert_eq!(decode_nlmsg_hdr(&uni_addr).unwrap().flags & NLM_F_MULTI, 0);
        assert_eq!(encode_rtm_newaddr_v4_for(6, 9, lo_addr, Some(2)), None);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_parse_rtm_newaddr_v4_bounds() {
        let family: u8 = kani::any();
        let prefix_len: u8 = kani::any();
        let ifindex: u32 = kani::any();
        let a0: u8 = kani::any();
        let a1: u8 = kani::any();
        let a2: u8 = kani::any();
        let a3: u8 = kani::any();
        let mut buf = [0u8; IFADDR_MSG_LEN + 8];
        buf[0] = family;
        buf[1] = prefix_len;
        buf[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        buf[8..10].copy_from_slice(&8u16.to_ne_bytes());
        buf[10..12].copy_from_slice(&IFA_LOCAL.to_ne_bytes());
        buf[12..16].copy_from_slice(&[a0, a1, a2, a3]);
        if let Some(req) = parse_rtm_newaddr(&buf) {
            assert!(req.ifindex != 0);
            assert_eq!(req.family, AF_INET_NL);
            assert!(req.prefix_len <= 32);
            assert_eq!(req.addr, ParsedIpAddr::V4([a0, a1, a2, a3]));
        }
    }

    #[kani::proof]
    fn kani_parse_rtm_newlink_set_flags_requires_nonzero_index() {
        let ifi_index: u32 = kani::any();
        let ifi_flags: u32 = kani::any();
        let ifi_change: u32 = kani::any();
        let mut buf = [0u8; IFINFO_MSG_LEN];
        buf[4..8].copy_from_slice(&ifi_index.to_ne_bytes());
        buf[8..12].copy_from_slice(&ifi_flags.to_ne_bytes());
        buf[12..16].copy_from_slice(&ifi_change.to_ne_bytes());
        match parse_rtm_newlink(&buf) {
            Some(NewLinkOp::SetFlags {
                ifi_index: idx,
                ifi_flags: fl,
                ifi_change: ch,
            }) => {
                assert!(idx != 0);
                assert_eq!(fl, ifi_flags);
                assert_eq!(ch, ifi_change);
            }
            None => assert_eq!(ifi_index, 0),
            Some(_) => panic!("unexpected variant without TLVs"),
        }
    }

    #[kani::proof]
    fn kani_parse_rtm_getaddr_requires_nonzero_index() {
        let mut buf = [0u8; IFADDR_MSG_LEN];
        let family: u8 = kani::any();
        let ifindex: u32 = kani::any();
        buf[0] = family;
        buf[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        match parse_rtm_getaddr(&buf) {
            Some(idx) => {
                assert!(idx != 0);
                assert_eq!(idx, ifindex);
                assert!(family == 0 || family == AF_INET_NL || family == AF_INET6_NL);
            }
            None => {
                assert!(
                    ifindex == 0 || (family != 0 && family != AF_INET_NL && family != AF_INET6_NL)
                );
            }
        }
    }

    #[kani::proof]
    fn kani_clear_nlm_multi_flag_clears_only_multi() {
        let mut hdr = [0u8; NLMSG_HDR_LEN];
        let flags: u16 = kani::any();
        hdr[6..8].copy_from_slice(&flags.to_ne_bytes());
        clear_nlm_multi_flag(&mut hdr);
        let after = u16::from_ne_bytes([hdr[6], hdr[7]]);
        assert_eq!(after, flags & !NLM_F_MULTI);
    }
}
