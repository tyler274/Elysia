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
/// Netlink `RTM_NEWLINK` message type.
pub const RTM_NEWLINK: u16 = 16;
/// Netlink `RTM_DELLINK` message type.
pub const RTM_DELLINK: u16 = 17;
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
/// Netlink `NLM_F_ACK` flag.
pub const NLM_F_ACK: u16 = 0x0004;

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

/// Encodes a 20-byte `NLMSG_ERROR` response frame.
#[must_use]
pub fn encode_nlmsg_error(seq: u32, pid: u32, err_code: i32) -> Vec<u8> {
    let total = 20usize;
    let mut msg = vec![0u8; total];
    msg[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
    msg[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
    msg[8..12].copy_from_slice(&seq.to_ne_bytes());
    msg[12..16].copy_from_slice(&pid.to_ne_bytes());
    msg[16..20].copy_from_slice(&err_code.to_ne_bytes());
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

    fn push_nlattr(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
        let len = 4 + data.len();
        out.extend_from_slice(&(len as u16).to_ne_bytes());
        out.extend_from_slice(&ty.to_ne_bytes());
        out.extend_from_slice(data);
        let pad = nl_align(len) - len;
        out.resize(out.len() + pad, 0);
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
}
