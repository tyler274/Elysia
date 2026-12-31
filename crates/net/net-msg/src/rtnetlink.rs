//! Pure-safe Linux `NETLINK_ROUTE` (`RTM_NEWLINK` / `RTM_DELLINK`) framing
//! and TLV attribute parsing helpers.

use alloc::vec;
use alloc::vec::Vec;

/// Netlink routing protocol (`NETLINK_ROUTE = 0`).
pub const NETLINK_ROUTE: i32 = 0;

/// Netlink header length (`struct nlmsghdr`).
pub const NLMSG_HDR_LEN: usize = 16;
/// `struct ifinfomsg` length.
pub const IFINFO_MSG_LEN: usize = 16;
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
/// Netlink `RTM_NEWADDR` message type.
pub const RTM_NEWADDR: u16 = 20;
/// Netlink `RTM_GETADDR` message type.
pub const RTM_GETADDR: u16 = 22;
/// Netlink `RTM_NEWROUTE` message type.
pub const RTM_NEWROUTE: u16 = 24;
/// Netlink `RTM_GETROUTE` message type.
pub const RTM_GETROUTE: u16 = 26;
/// Netlink `IFLA_IFNAME` attribute type.
pub const IFLA_IFNAME: u16 = 3;
/// Netlink `IFLA_MASTER` attribute type.
pub const IFLA_MASTER: u16 = 10;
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
/// Netlink `NLM_F_DUMP` flag combination (`NLM_F_ROOT | NLM_F_MATCH`).
pub const NLM_F_DUMP: u16 = 0x0300;
/// `struct rtmsg` byte length.
pub const RTMSG_LEN: usize = 12;
/// Linux `AF_INET` address family byte for `rtmsg.rtm_family`.
pub const AF_INET_NL: u8 = 2;
/// Main routing table identifier (`RT_TABLE_MAIN`).
pub const RT_TABLE_MAIN: u8 = 254;
/// Route installed by the kernel (`RTPROT_KERNEL`).
pub const RTPROT_KERNEL: u8 = 2;
/// Global route scope (`RT_SCOPE_UNIVERSE`).
pub const RT_SCOPE_UNIVERSE: u8 = 0;
/// Directly connected link scope (`RT_SCOPE_LINK`).
pub const RT_SCOPE_LINK: u8 = 253;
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
    /// Unsupported link kind (`IFLA_INFO_KIND`).
    UnsupportedKind,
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

    let name = find_nlattr(attrs, IFLA_IFNAME).map(trim_nul)?;
    let linkinfo = find_nlattr(attrs, IFLA_LINKINFO)?;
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
