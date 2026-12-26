//! Wire-rate networking and 5-tuple firewall offload descriptors with exact
//! software fallback matching.

use crate::common::{AccelError, DESCRIPTOR_BYTES, get_u16_le, get_u32_le, put_u16_le, put_u32_le};

/// Wire magic identifying a firewall rule descriptor (`"NFW1"`).
pub const FW_DESC_MAGIC: u32 = 0x4E46_5731;
/// Descriptor format version.
pub const FW_DESC_VERSION: u8 = 1;
/// Maximum IEEE 802.1Q VLAN identifier.
pub const MAX_VLAN_ID: u16 = 4095;

/// L4 protocol selector for firewall rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetProto {
    /// Wildcard (match any protocol).
    Any = 0,
    /// TCP (6).
    Tcp = 6,
    /// UDP (17).
    Udp = 17,
    /// ICMP (1).
    Icmp = 1,
    /// IPsec ESP (50).
    Esp = 50,
}

/// Hardware/software packet disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NetAction {
    /// Permit packet forwarding.
    Pass = 1,
    /// Silently drop packet.
    Drop = 2,
    /// Redirect to target queue/port.
    Redirect = 3,
    /// Mirror packet while forwarding.
    Mirror = 4,
    /// Punt packet to host CPU slow path.
    PuntToCpu = 5,
}

/// Validated 64-byte LE wire-rate IPv4 5-tuple firewall rule descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwRuleDesc {
    /// Unique rule identifier.
    pub rule_id: u32,
    /// Priority (lower value = higher priority).
    pub priority: u16,
    /// IEEE 802.1Q VLAN tag (`0` = any, `1..=4095`).
    pub vlan_id: u16,
    /// Source IPv4 prefix address.
    pub src_ipv4: u32,
    /// Source prefix length (`0..=32`).
    pub src_prefix: u8,
    /// Destination IPv4 prefix address.
    pub dst_ipv4: u32,
    /// Destination prefix length (`0..=32`).
    pub dst_prefix: u8,
    /// Inclusive source port minimum.
    pub src_port_min: u16,
    /// Inclusive source port maximum.
    pub src_port_max: u16,
    /// Inclusive destination port minimum.
    pub dst_port_min: u16,
    /// Inclusive destination port maximum.
    pub dst_port_max: u16,
    /// Protocol match.
    pub proto: NetProto,
    /// Disposition action on match.
    pub action: NetAction,
}

/// Packet metadata tuple evaluated by the software fallback classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwPacketTuple {
    /// Packet VLAN ID (`0` if untagged).
    pub vlan_id: u16,
    /// Source IPv4 address.
    pub src_ipv4: u32,
    /// Destination IPv4 address.
    pub dst_ipv4: u32,
    /// Source L4 port.
    pub src_port: u16,
    /// Destination L4 port.
    pub dst_port: u16,
    /// IPv4 protocol number.
    pub proto: u8,
}

#[inline]
const fn ipv4_prefix_matches(addr: u32, prefix_addr: u32, prefix_len: u8) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len >= 32 {
        return addr == prefix_addr;
    }
    let mask = u32::MAX << (32 - prefix_len);
    (addr & mask) == (prefix_addr & mask)
}

impl FwRuleDesc {
    /// Validates prefix lengths, port ranges, and VLAN bounds.
    pub const fn validate(&self) -> Result<(), AccelError> {
        if self.src_prefix > 32 || self.dst_prefix > 32 {
            return Err(AccelError::InvalidRegion);
        }
        if self.src_port_min > self.src_port_max || self.dst_port_min > self.dst_port_max {
            return Err(AccelError::InvalidRegion);
        }
        if self.vlan_id > MAX_VLAN_ID {
            return Err(AccelError::InvalidRegion);
        }
        Ok(())
    }

    /// Evaluates whether `pkt` matches this rule (software fallback parity).
    #[inline]
    pub const fn matches_packet(&self, pkt: &FwPacketTuple) -> bool {
        if self.vlan_id != 0 && pkt.vlan_id != self.vlan_id {
            return false;
        }
        if !matches!(self.proto, NetProto::Any) && pkt.proto != self.proto as u8 {
            return false;
        }
        if !ipv4_prefix_matches(pkt.src_ipv4, self.src_ipv4, self.src_prefix) {
            return false;
        }
        if !ipv4_prefix_matches(pkt.dst_ipv4, self.dst_ipv4, self.dst_prefix) {
            return false;
        }
        pkt.src_port >= self.src_port_min
            && pkt.src_port <= self.src_port_max
            && pkt.dst_port >= self.dst_port_min
            && pkt.dst_port <= self.dst_port_max
    }

    /// Encodes a validated rule into 64-byte LE format.
    pub fn encode_le(&self) -> Result<[u8; DESCRIPTOR_BYTES], AccelError> {
        self.validate()?;
        let mut out = [0u8; DESCRIPTOR_BYTES];
        put_u32_le(&mut out, 0, FW_DESC_MAGIC);
        out[4] = FW_DESC_VERSION;
        out[5] = self.proto as u8;
        out[6] = self.action as u8;
        out[7] = self.src_prefix;
        put_u32_le(&mut out, 8, self.rule_id);
        put_u16_le(&mut out, 12, self.priority);
        put_u16_le(&mut out, 14, self.vlan_id);
        put_u32_le(&mut out, 16, self.src_ipv4);
        put_u32_le(&mut out, 20, self.dst_ipv4);
        out[24] = self.dst_prefix;
        put_u16_le(&mut out, 26, self.src_port_min);
        put_u16_le(&mut out, 28, self.src_port_max);
        put_u16_le(&mut out, 30, self.dst_port_min);
        put_u16_le(&mut out, 32, self.dst_port_max);
        Ok(out)
    }

    /// Decodes and validates a 64-byte LE firewall rule descriptor.
    pub fn decode_le(raw: &[u8; DESCRIPTOR_BYTES]) -> Result<Self, AccelError> {
        if get_u32_le(raw, 0) != FW_DESC_MAGIC || raw[4] != FW_DESC_VERSION {
            return Err(AccelError::InvalidDescriptor);
        }
        if raw[25] != 0 || raw[34..64].iter().any(|&b| b != 0) {
            return Err(AccelError::InvalidDescriptor);
        }
        let proto = match raw[5] {
            0 => NetProto::Any,
            1 => NetProto::Icmp,
            6 => NetProto::Tcp,
            17 => NetProto::Udp,
            50 => NetProto::Esp,
            _ => return Err(AccelError::UnsupportedAction),
        };
        let action = match raw[6] {
            1 => NetAction::Pass,
            2 => NetAction::Drop,
            3 => NetAction::Redirect,
            4 => NetAction::Mirror,
            5 => NetAction::PuntToCpu,
            _ => return Err(AccelError::UnsupportedAction),
        };
        let rule = Self {
            rule_id: get_u32_le(raw, 8),
            priority: get_u16_le(raw, 12),
            vlan_id: get_u16_le(raw, 14),
            src_ipv4: get_u32_le(raw, 16),
            src_prefix: raw[7],
            dst_ipv4: get_u32_le(raw, 20),
            dst_prefix: raw[24],
            src_port_min: get_u16_le(raw, 26),
            src_port_max: get_u16_le(raw, 28),
            dst_port_min: get_u16_le(raw, 30),
            dst_port_max: get_u16_le(raw, 32),
            proto,
            action,
        };
        rule.validate()?;
        Ok(rule)
    }
}

/// Evaluates `pkt` against `rules` by lowest priority value (default-deny `Drop` on miss).
pub fn classify_packet_sw(rules: &[FwRuleDesc], pkt: &FwPacketTuple) -> NetAction {
    let mut best: Option<(u16, NetAction)> = None;
    for rule in rules {
        if rule.matches_packet(pkt) {
            match best {
                Some((prio, _)) if prio <= rule.priority => {}
                _ => best = Some((rule.priority, rule.action)),
            }
        }
    }
    best.map(|(_, action)| action).unwrap_or(NetAction::Drop)
}
