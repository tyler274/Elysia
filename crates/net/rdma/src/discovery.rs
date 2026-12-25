// SPDX-License-Identifier: MIT
//! Pure-safe `#![no_std]` `/sys/class/infiniband` discovery tree builder,
//! `NETLINK_RDMA` (`RDMA_NL_NLDEV`) attribute decoder and extended reply
//! encoders, and lock-free `rdma-core` device discovery epoch tracking
//! (`DAB-210`, `DAB-393`).
//!
//! Complements [`crate::rdma_core`] without altering existing transport or
//! legacy `RDMA_NLDEV_CMD_*` constants.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::rdma_core::{
    NLM_F_MULTI, RDMA_NL_NLDEV, RDMA_NLDEV_ATTR_DEV_INDEX, RDMA_NLDEV_ATTR_DEV_NAME,
    RDMA_NLDEV_ATTR_PORT_INDEX, RDMA_NLDEV_ATTR_PORT_PHYS_STATE, RDMA_NLDEV_ATTR_PORT_STATE,
    format_guid_colon, format_link_layer, format_phys_state, format_port_state, rdma_nl_type,
};
use crate::uapi::UverbsError;

/// `RDMA_NLDEV_CMD_SYS_GET` (`include/uapi/rdma/rdma_netlink.h`).
pub const RDMA_NLDEV_CMD_SYS_GET: u16 = 6;
/// `RDMA_NLDEV_CMD_RES_GET` (`include/uapi/rdma/rdma_netlink.h`).
pub const RDMA_NLDEV_CMD_RES_GET: u16 = 9;
/// `RDMA_NLDEV_CMD_GET_CHARDEV` (`include/uapi/rdma/rdma_netlink.h`).
pub const RDMA_NLDEV_CMD_GET_CHARDEV: u16 = 15;

/// `RDMA_NLDEV_ATTR_CAP_FLAGS` (`u64`).
pub const RDMA_NLDEV_ATTR_CAP_FLAGS: u16 = 4;
/// `RDMA_NLDEV_ATTR_SUBNET_PREFIX` (`u64`).
pub const RDMA_NLDEV_ATTR_SUBNET_PREFIX: u16 = 8;
/// `RDMA_NLDEV_ATTR_LID` (`u32`).
pub const RDMA_NLDEV_ATTR_LID: u16 = 9;
/// `RDMA_NLDEV_ATTR_SM_LID` (`u32`).
pub const RDMA_NLDEV_ATTR_SM_LID: u16 = 10;
/// `RDMA_NLDEV_ATTR_LMC` (`u8`).
pub const RDMA_NLDEV_ATTR_LMC: u16 = 11;

/// Netlink attribute header size (`nla_len: u16` + `nla_type: u16`).
pub const NLA_HDR_LEN: usize = 4;
/// Netlink attribute type mask stripping `NLA_F_NESTED` / `NLA_F_NET_BYTEORDER`.
pub const NLA_TYPE_MASK: u16 = 0x3fff;
/// Maximum validated RDMA device or uverbs node name length.
pub const MAX_RDMA_NAME_LEN: usize = 64;
/// Maximum registered RDMA devices in [`RdmaDiscoveryRegistry`].
pub const MAX_RDMA_DEVICES: usize = 16;

/// Rounds `len` up to the 4-byte netlink attribute boundary (checked).
#[must_use]
pub const fn nla_align(len: usize) -> Option<usize> {
    match len.checked_add(3) {
        Some(v) => Some(v & !3),
        None => None,
    }
}

/// Validates raw RDMA device or `uverbs` node name bytes against empty,
/// oversized, non-ASCII, control, and path-traversal values.
pub const fn validate_rdma_name_bytes(bytes: &[u8]) -> Result<(), UverbsError> {
    if bytes.is_empty() || bytes.len() > MAX_RDMA_NAME_LEN {
        return Err(UverbsError::Inval);
    }
    if bytes.len() == 1 && bytes[0] == b'.' {
        return Err(UverbsError::Inval);
    }
    let mut i = 0usize;
    let mut prev = 0u8;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x21 || b > 0x7e || b == b'/' || b == b'\\' || (prev == b'.' && b == b'.') {
            return Err(UverbsError::Inval);
        }
        prev = b;
        i += 1;
    }
    Ok(())
}

/// Validates an RDMA device or `uverbs` node name against empty, oversized,
/// non-ASCII, control, and path-traversal values.
pub fn validate_rdma_name(name: &str) -> Result<(), UverbsError> {
    validate_rdma_name_bytes(name.as_bytes())
}

/// Decodes zero-copy netlink attributes `(attr_type, payload)` with strict
/// length, alignment, and overflow checks.
pub fn parse_nl_attrs(payload: &[u8]) -> Result<Vec<(u16, &[u8])>, UverbsError> {
    let mut attrs = Vec::new();
    let mut offset = 0usize;
    while offset < payload.len() {
        let rem = payload.len() - offset;
        if rem < NLA_HDR_LEN {
            return Err(UverbsError::Inval);
        }
        let nla_len = usize::from(u16::from_le_bytes([payload[offset], payload[offset + 1]]));
        let raw_type = u16::from_le_bytes([payload[offset + 2], payload[offset + 3]]);
        if nla_len < NLA_HDR_LEN || nla_len > rem {
            return Err(UverbsError::Inval);
        }
        let step = nla_align(nla_len).ok_or(UverbsError::Inval)?;
        if step > rem && offset + nla_len != payload.len() {
            return Err(UverbsError::Inval);
        }
        attrs.push((
            raw_type & NLA_TYPE_MASK,
            &payload[offset + NLA_HDR_LEN..offset + nla_len],
        ));
        if step > rem {
            break;
        }
        offset += step;
    }
    Ok(attrs)
}

fn push_attr(out: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let nla_len = (NLA_HDR_LEN + payload.len()) as u16;
    out.extend_from_slice(&nla_len.to_le_bytes());
    out.extend_from_slice(&attr_type.to_le_bytes());
    out.extend_from_slice(payload);
    let pad = (4 - (payload.len() & 3)) & 3;
    out.resize(out.len() + pad, 0);
}

fn finish_msg(msg_type: u16, flags: u16, seq: u32, pid: u32, attrs: &[u8]) -> Vec<u8> {
    let total = (16 + attrs.len()) as u32;
    let mut out = Vec::with_capacity(total as usize);
    out.extend_from_slice(&total.to_le_bytes());
    out.extend_from_slice(&msg_type.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(attrs);
    out
}

/// Extended port metadata carried by `RDMA_NLDEV_CMD_PORT_GET` replies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NldevPortDetail {
    /// Device index (`1`-based).
    pub dev_index: u32,
    /// Port index (`1`-based).
    pub port_num: u32,
    /// Port capability flags (`CapabilityMask | (CapabilityMask2 << 32)`).
    pub cap_flags: u64,
    /// 64-bit GID subnet prefix.
    pub subnet_prefix: u64,
    /// Local identifier (`LID`).
    pub lid: u32,
    /// Subnet manager LID.
    pub sm_lid: u32,
    /// LID mask control (`LMC`).
    pub lmc: u8,
    /// `ib_port_state` value (`4` = `ACTIVE`).
    pub state: u8,
    /// Physical port state (`5` = `LinkUp`).
    pub phys_state: u8,
}

/// Encodes an extended `RDMA_NLDEV_CMD_PORT_GET` netlink reply.
#[must_use]
pub fn encode_nldev_port_detail_reply(seq: u32, pid: u32, detail: NldevPortDetail) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_DEV_INDEX,
        &detail.dev_index.to_le_bytes(),
    );
    push_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_PORT_INDEX,
        &detail.port_num.to_le_bytes(),
    );
    push_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_CAP_FLAGS,
        &detail.cap_flags.to_le_bytes(),
    );
    push_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_SUBNET_PREFIX,
        &detail.subnet_prefix.to_le_bytes(),
    );
    push_attr(&mut attrs, RDMA_NLDEV_ATTR_LID, &detail.lid.to_le_bytes());
    push_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_SM_LID,
        &detail.sm_lid.to_le_bytes(),
    );
    push_attr(&mut attrs, RDMA_NLDEV_ATTR_LMC, &[detail.lmc]);
    push_attr(&mut attrs, RDMA_NLDEV_ATTR_PORT_STATE, &[detail.state]);
    push_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_PORT_PHYS_STATE,
        &[detail.phys_state],
    );
    finish_msg(
        rdma_nl_type(RDMA_NL_NLDEV, 5), // Linux RDMA_NLDEV_CMD_PORT_GET = 5
        NLM_F_MULTI,
        seq,
        pid,
        &attrs,
    )
}

/// Encodes an `RDMA_NLDEV_CMD_GET_CHARDEV` reply mapping an `ibdev` to `uverbs*`.
pub fn encode_nldev_chardev_reply(
    seq: u32,
    pid: u32,
    dev_index: u32,
    uverbs_name: &str,
) -> Result<Vec<u8>, UverbsError> {
    validate_rdma_name(uverbs_name)?;
    let mut attrs = Vec::new();
    push_attr(
        &mut attrs,
        RDMA_NLDEV_ATTR_DEV_INDEX,
        &dev_index.to_le_bytes(),
    );
    let mut name_nul = Vec::from(uverbs_name.as_bytes());
    name_nul.push(0);
    push_attr(&mut attrs, RDMA_NLDEV_ATTR_DEV_NAME, &name_nul);
    push_attr(&mut attrs, RDMA_NLDEV_ATTR_PORT_INDEX, &0u32.to_le_bytes());
    Ok(finish_msg(
        rdma_nl_type(RDMA_NL_NLDEV, RDMA_NLDEV_CMD_GET_CHARDEV),
        0,
        seq,
        pid,
        &attrs,
    ))
}

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

fn push_u16_hex(out: &mut [u8], pos: usize, val: u16) {
    out[pos] = HEX_LOWER[((val >> 12) & 0xf) as usize];
    out[pos + 1] = HEX_LOWER[((val >> 8) & 0xf) as usize];
    out[pos + 2] = HEX_LOWER[((val >> 4) & 0xf) as usize];
    out[pos + 3] = HEX_LOWER[(val & 0xf) as usize];
}

/// Formats a 16-byte GID into a fixed 40-byte ASCII buffer (`xxxx:...:xxxx\n`).
#[must_use]
pub fn format_gid_hex_bytes(gid: [u8; 16]) -> [u8; 40] {
    let mut buf = [0u8; 40];
    for group in 0..8usize {
        let base = group * 5;
        let val = u16::from_be_bytes([gid[group * 2], gid[group * 2 + 1]]);
        push_u16_hex(&mut buf, base, val);
        buf[base + 4] = if group < 7 { b':' } else { b'\n' };
    }
    buf
}

/// Formats a 16-byte GID as Linux `ports/<n>/gids/<idx>` (`xxxx:...:xxxx\n`, 40 bytes).
#[must_use]
pub fn format_gid_hex(gid: [u8; 16]) -> String {
    let buf = format_gid_hex_bytes(gid);
    String::from_utf8(buf.to_vec()).unwrap_or_default()
}

/// Formats a GID type attribute for `ports/<n>/gid_attrs/types/<idx>`.
#[must_use]
pub const fn format_gid_type(is_roce_v2: bool) -> &'static str {
    if is_roce_v2 {
        "RoCE v2\n"
    } else {
        "IB/RoCE v1\n"
    }
}

/// Formats a 16-bit LID into a fixed 7-byte ASCII buffer (`0xXXXX\n`).
#[must_use]
pub fn format_lid_bytes(lid: u16) -> [u8; 7] {
    let mut buf = [b'0', b'x', 0, 0, 0, 0, b'\n'];
    push_u16_hex(&mut buf, 2, lid);
    buf
}

/// Formats a 16-bit LID or SM LID as `0xXXXX\n` (7 bytes).
#[must_use]
pub fn format_lid(lid: u16) -> String {
    let buf = format_lid_bytes(lid);
    String::from_utf8(buf.to_vec()).unwrap_or_default()
}

/// Formats a 16-bit partition key as `0xXXXX\n` (7 bytes).
#[must_use]
pub fn format_pkey(pkey: u16) -> String {
    let mut s = String::with_capacity(8);
    let _ = writeln!(s, "0x{pkey:04x}");
    s
}

/// Formats a 32-bit capability mask as `0xXXXXXXXX\n` (11 bytes).
#[must_use]
pub fn format_cap_mask(mask: u32) -> String {
    let mut s = String::with_capacity(12);
    let _ = writeln!(s, "0x{mask:08x}");
    s
}

/// Formats InfiniBand / RoCE port rate for `ports/<n>/rate`.
#[must_use]
pub const fn format_port_rate(active_speed: u8, active_width: u8) -> &'static str {
    match (active_speed, active_width) {
        (32, 2) => "100 Gb/sec (4X EDR)\n",
        (64, 2) => "200 Gb/sec (4X HDR)\n",
        (128, 2) => "400 Gb/sec (4X NDR)\n",
        _ => "25 Gb/sec (1X EDR)\n",
    }
}

/// One materialized `/sys/class/...` attribute path and text value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdmaSysfsAttr {
    /// Path components relative to `/sys/class` (e.g. `["infiniband", "elysia0", "fw_ver"]`).
    pub path: Vec<String>,
    /// UTF-8 attribute text ending with `\n`.
    pub value: String,
}

/// Complete RDMA device + port 1 descriptor used by `rdma-core` discovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RdmaDeviceDesc<'a> {
    /// `1`-based RDMA device index.
    pub dev_index: u32,
    /// InfiniBand device name (e.g. `"elysia0"`).
    pub dev_name: &'a str,
    /// Character device node name (e.g. `"uverbs0"`).
    pub uverbs_name: &'a str,
    /// `uverbs` ABI version (`6`).
    pub abi_version: u32,
    /// Character device major number.
    pub major: u64,
    /// Character device minor number.
    pub minor: u64,
    /// Firmware version string.
    pub fw_ver: &'a str,
    /// Human-readable node description.
    pub node_desc: &'a str,
    /// HCA type string.
    pub hca_type: &'a str,
    /// Board identifier string.
    pub board_id: &'a str,
    /// 64-bit node GUID.
    pub node_guid: u64,
    /// 64-bit system image GUID.
    pub sys_image_guid: u64,
    /// Port 1 logical state (`4` = ACTIVE).
    pub port_state: u8,
    /// Port 1 physical state (`5` = LinkUp).
    pub phys_state: u8,
    /// Port 1 link layer (`2` = Ethernet/RoCE).
    pub link_layer: u8,
    /// Port 1 LID.
    pub lid: u16,
    /// Port 1 SM LID.
    pub sm_lid: u16,
    /// Port 1 capability mask.
    pub cap_mask: u32,
    /// Port 1 GID index `0`.
    pub gid: [u8; 16],
    /// Whether GID 0 uses RoCE v2 framing.
    pub is_roce_v2: bool,
    /// Port 1 partition key index `0`.
    pub pkey: u16,
    /// Port 1 `active_speed` code.
    pub active_speed: u8,
    /// Port 1 `active_width` code.
    pub active_width: u8,
}

fn push_attr_entry(out: &mut Vec<RdmaSysfsAttr>, path: &[&str], value: String) {
    out.push(RdmaSysfsAttr {
        path: path.iter().map(|s| (*s).to_string()).collect(),
        value,
    });
}

fn with_newline(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 1);
    out.push_str(s);
    out.push('\n');
    out
}

/// Builds the complete `/sys/class/infiniband_verbs/<uverbs>/*` and
/// `/sys/class/infiniband/<dev>/*` attribute tree expected by `rdma-core`
/// (`ibv_devices`, `ibv_devinfo`).
pub fn build_infiniband_sysfs_tree(
    desc: &RdmaDeviceDesc<'_>,
) -> Result<Vec<RdmaSysfsAttr>, UverbsError> {
    validate_rdma_name(desc.dev_name)?;
    validate_rdma_name(desc.uverbs_name)?;

    let mut entries = Vec::with_capacity(20);
    let mut abi_str = String::new();
    let _ = writeln!(abi_str, "{}", desc.abi_version);
    let mut dev_str = String::new();
    let _ = writeln!(dev_str, "{}:{}", desc.major, desc.minor);

    let uv = desc.uverbs_name;
    let ib = desc.dev_name;

    push_attr_entry(
        &mut entries,
        &["infiniband_verbs", uv, "abi_version"],
        abi_str,
    );
    push_attr_entry(
        &mut entries,
        &["infiniband_verbs", uv, "ibdev"],
        with_newline(ib),
    );
    push_attr_entry(&mut entries, &["infiniband_verbs", uv, "dev"], dev_str);

    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "fw_ver"],
        with_newline(desc.fw_ver),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "node_type"],
        String::from("1: CA\n"),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "node_guid"],
        format_guid_colon(desc.node_guid),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "sys_image_guid"],
        format_guid_colon(desc.sys_image_guid),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "node_desc"],
        with_newline(desc.node_desc),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "hca_type"],
        with_newline(desc.hca_type),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "board_id"],
        with_newline(desc.board_id),
    );

    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "state"],
        String::from(format_port_state(desc.port_state)),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "phys_state"],
        String::from(format_phys_state(desc.phys_state)),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "link_layer"],
        String::from(format_link_layer(desc.link_layer)),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "lid"],
        format_lid(desc.lid),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "sm_lid"],
        format_lid(desc.sm_lid),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "cap_mask"],
        format_cap_mask(desc.cap_mask),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "rate"],
        String::from(format_port_rate(desc.active_speed, desc.active_width)),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "gids", "0"],
        format_gid_hex(desc.gid),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "gid_attrs", "types", "0"],
        String::from(format_gid_type(desc.is_roce_v2)),
    );
    push_attr_entry(
        &mut entries,
        &["infiniband", ib, "ports", "1", "pkeys", "0"],
        format_pkey(desc.pkey),
    );

    Ok(entries)
}

/// Summary record returned by `rdma-core` device discovery (`ibv_devices`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdmaDeviceSummary {
    /// `1`-based device index.
    pub dev_index: u32,
    /// `uverbs` character-device minor number.
    pub uverbs_minor: u64,
    /// InfiniBand device name (e.g. `"elysia0"`).
    pub dev_name: String,
    /// `uverbs` node name (e.g. `"uverbs0"`).
    pub uverbs_name: String,
    /// Number of physical ports.
    pub port_count: u8,
    /// 64-bit node GUID.
    pub node_guid: u64,
    /// Link layer (`2` = Ethernet/RoCE).
    pub link_layer: u8,
    /// Port 1 logical state (`4` = ACTIVE).
    pub port_state: u8,
}

/// Lock-free monotonic epoch counter invalidated on RDMA device hotplug or removal.
#[derive(Debug)]
pub struct RdmaDiscoveryEpoch {
    epoch: AtomicU64,
}

impl Default for RdmaDiscoveryEpoch {
    fn default() -> Self {
        Self::new()
    }
}

impl RdmaDiscoveryEpoch {
    /// Creates an epoch counter starting at `0`.
    #[cfg(not(loom))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
        }
    }

    /// Creates an epoch counter starting at `0` (loom build).
    #[cfg(loom)]
    #[must_use]
    pub fn new() -> Self {
        Self {
            epoch: AtomicU64::new(0),
        }
    }

    /// Reads the current discovery generation (`Acquire`).
    #[must_use]
    pub fn load(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    /// Atomically advances the generation counter and returns the new epoch.
    pub fn bump(&self) -> u64 {
        self.epoch.fetch_add(1, Ordering::AcqRel).wrapping_add(1)
    }
}

/// Validated, deterministic registry powering `ibv_devices` / `ibv_devinfo`.
#[derive(Clone, Debug, Default)]
pub struct RdmaDiscoveryRegistry {
    devices: Vec<RdmaDeviceSummary>,
}

impl RdmaDiscoveryRegistry {
    /// Creates an empty discovery registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            devices: Vec::new(),
        }
    }

    /// Registers one RDMA device, rejecting duplicate indices, minors, or names.
    pub fn register(&mut self, summary: RdmaDeviceSummary) -> Result<(), UverbsError> {
        if self.devices.len() >= MAX_RDMA_DEVICES {
            return Err(UverbsError::NoMem);
        }
        validate_rdma_name(&summary.dev_name)?;
        validate_rdma_name(&summary.uverbs_name)?;
        if summary.dev_index == 0 || summary.port_count == 0 {
            return Err(UverbsError::Inval);
        }
        if self.devices.iter().any(|d| {
            d.dev_index == summary.dev_index
                || d.uverbs_minor == summary.uverbs_minor
                || d.dev_name == summary.dev_name
                || d.uverbs_name == summary.uverbs_name
        }) {
            return Err(UverbsError::Inval);
        }
        self.devices.push(summary);
        self.devices.sort_by_key(|d| d.dev_index);
        Ok(())
    }

    /// Removes a device by `dev_index`, returning `true` if removed.
    pub fn unregister(&mut self, dev_index: u32) -> bool {
        if let Some(pos) = self.devices.iter().position(|d| d.dev_index == dev_index) {
            self.devices.remove(pos);
            true
        } else {
            false
        }
    }

    /// Returns a deterministic snapshot sorted by `dev_index` for `ibv_devices`.
    #[must_use]
    pub fn discover_uverbs_devices(&self) -> Vec<RdmaDeviceSummary> {
        self.devices.clone()
    }

    /// Looks up a registered device by `uverbs` node name (e.g. `"uverbs0"`).
    #[must_use]
    pub fn find_by_uverbs(&self, uverbs_name: &str) -> Option<&RdmaDeviceSummary> {
        self.devices.iter().find(|d| d.uverbs_name == uverbs_name)
    }

    /// Returns the number of registered devices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.devices.len()
    }

    /// Returns `true` when no devices are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.devices.is_empty()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::rdma_core::{parse_nlmsg_header, rdma_nl_client, rdma_nl_op};

    #[test]
    fn nl_attrs_decode_and_reject_truncation() {
        let detail = NldevPortDetail {
            dev_index: 1,
            port_num: 1,
            cap_flags: 0x0001_0002_0003_0004,
            subnet_prefix: 0xfe80_0000_0000_0000,
            lid: 0x0012,
            sm_lid: 0x0001,
            lmc: 0,
            state: 4,
            phys_state: 5,
        };
        let msg = encode_nldev_port_detail_reply(9, 123, detail);
        let (len, ty, flags, seq, pid) = parse_nlmsg_header(&msg).unwrap();
        assert_eq!(len as usize, msg.len());
        assert_eq!(rdma_nl_client(ty), RDMA_NL_NLDEV);
        assert_eq!(rdma_nl_op(ty), 5);
        assert_eq!((flags, seq, pid), (NLM_F_MULTI, 9, 123));

        let attrs = parse_nl_attrs(&msg[16..]).unwrap();
        assert_eq!(attrs.len(), 9);
        assert_eq!(attrs[0].0, RDMA_NLDEV_ATTR_DEV_INDEX);
        assert_eq!(attrs[2].0, RDMA_NLDEV_ATTR_CAP_FLAGS);
        assert_eq!(attrs[3].0, RDMA_NLDEV_ATTR_SUBNET_PREFIX);
        assert_eq!(attrs[4].0, RDMA_NLDEV_ATTR_LID);
        // Truncated header rejected.
        assert_eq!(parse_nl_attrs(&[1, 2, 3]), Err(UverbsError::Inval));
        // Attribute claiming length > remaining rejected.
        assert_eq!(
            parse_nl_attrs(&[12, 0, 1, 0, 0, 0]),
            Err(UverbsError::Inval)
        );
    }

    #[test]
    fn chardev_reply_and_name_validation() {
        let msg = encode_nldev_chardev_reply(5, 88, 1, "uverbs0").unwrap();
        let (_len, ty, _flags, seq, pid) = parse_nlmsg_header(&msg).unwrap();
        assert_eq!(rdma_nl_op(ty), RDMA_NLDEV_CMD_GET_CHARDEV);
        assert_eq!((seq, pid), (5, 88));
        let attrs = parse_nl_attrs(&msg[16..]).unwrap();
        assert_eq!(
            attrs[1],
            (RDMA_NLDEV_ATTR_DEV_NAME, b"uverbs0\0".as_slice())
        );

        assert_eq!(validate_rdma_name(""), Err(UverbsError::Inval));
        assert_eq!(validate_rdma_name("../evil"), Err(UverbsError::Inval));
        assert_eq!(validate_rdma_name("a/b"), Err(UverbsError::Inval));
        assert!(validate_rdma_name("uverbs0").is_ok());
    }

    #[test]
    fn sysfs_tree_and_registry_expose_uverbs0() {
        let desc = RdmaDeviceDesc {
            dev_index: 1,
            dev_name: "elysia0",
            uverbs_name: "uverbs0",
            abi_version: 6,
            major: 231,
            minor: 0,
            fw_ver: "0.2.2",
            node_desc: "Elysia Software RoCEv2",
            hca_type: "ElysiaSoftRoCE",
            board_id: "ELYSIA0001",
            node_guid: 0x0011_22ff_fe33_4455,
            sys_image_guid: 0x0011_22ff_fe33_4455,
            port_state: 4,
            phys_state: 5,
            link_layer: 2,
            lid: 0,
            sm_lid: 0,
            cap_mask: 0x0251_0868,
            gid: [
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x02, 0x11, 0x22, 0xff, 0xfe, 0x33, 0x44, 0x55,
            ],
            is_roce_v2: true,
            pkey: 0xffff,
            active_speed: 32,
            active_width: 2,
        };
        let tree = build_infiniband_sysfs_tree(&desc).unwrap();
        assert_eq!(tree.len(), 20);
        assert!(tree.iter().any(|e| {
            e.path == vec!["infiniband_verbs", "uverbs0", "ibdev"] && e.value == "elysia0\n"
        }));
        assert!(tree.iter().any(|e| {
            e.path
                == vec![
                    "infiniband",
                    "elysia0",
                    "ports",
                    "1",
                    "gid_attrs",
                    "types",
                    "0",
                ]
                && e.value == "RoCE v2\n"
        }));
        assert!(tree.iter().any(|e| {
            e.path == vec!["infiniband", "elysia0", "ports", "1", "gids", "0"]
                && e.value.len() == 40
        }));

        let mut reg = RdmaDiscoveryRegistry::new();
        let summary = RdmaDeviceSummary {
            dev_index: 1,
            uverbs_minor: 0,
            dev_name: String::from("elysia0"),
            uverbs_name: String::from("uverbs0"),
            port_count: 1,
            node_guid: desc.node_guid,
            link_layer: 2,
            port_state: 4,
        };
        reg.register(summary.clone()).unwrap();
        assert_eq!(reg.register(summary), Err(UverbsError::Inval));
        assert_eq!(reg.discover_uverbs_devices().len(), 1);
        assert_eq!(reg.find_by_uverbs("uverbs0").unwrap().dev_name, "elysia0");
        assert!(reg.unregister(1));
        assert!(reg.is_empty());

        let epoch = RdmaDiscoveryEpoch::new();
        assert_eq!(epoch.load(), 0);
        assert_eq!(epoch.bump(), 1);
        assert_eq!(epoch.load(), 1);
    }
}
