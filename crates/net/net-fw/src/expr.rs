//! Pure-safe, allocation-free `NFTA_RULE_EXPRESSIONS` parser and compiler for
//! `NFNL_SUBSYS_NFTABLES` rule messages (`M45.36`, `DAB-3433`).
//!
//! Supports the core `nf_tables` expression set emitted by `nft` and
//! `xtables-nft-multi` (`meta`, `payload`, `bitwise`, `cmp`, `ct`, `counter`,
//! `fib`, `immediate`, `reject`, and bounded `match`/`target` compat
//! expressions). Unknown expression names, unknown compat match/target names,
//! malformed nested attributes, and oversized expression lists fail closed.

use crate::conntrack::CtStateMask;
use crate::netlink::{NFPROTO_IPV4, NFPROTO_IPV6, NetlinkError, NlAttrIter};
use crate::packet::{IpAddr, IpPrefix, L4Proto};
use crate::rules::{MAX_CHAIN_NAME, Match, PortRange, RejectReason, Rule, Verdict};

/// Maximum number of `NFTA_LIST_ELEM` expressions accepted per rule.
pub const MAX_RULE_EXPRS: usize = 32;
/// Maximum number of compiled match predicates stored in a [`CompiledRule`].
pub const MAX_COMPILED_MATCHES: usize = 8;
/// Maximum byte length of an `xtables-nft-multi` compat `NFTA_MATCH_INFO` / `NFTA_TARGET_INFO`.
pub const MAX_XT_INFO_LEN: usize = 256;
/// Maximum byte length of a register value or bitwise mask tracked by the compiler.
pub const MAX_REG_BYTES: usize = 16;

/// `NFTA_LIST_ELEM` list container attribute type.
pub const NFTA_LIST_ELEM: u16 = 1;
/// `NFTA_EXPR_NAME` attribute type.
pub const NFTA_EXPR_NAME: u16 = 1;
/// `NFTA_EXPR_DATA` nested attribute type.
pub const NFTA_EXPR_DATA: u16 = 2;

/// `NFTA_DATA_VALUE` attribute type.
pub const NFTA_DATA_VALUE: u16 = 1;
/// `NFTA_DATA_VERDICT` nested attribute type.
pub const NFTA_DATA_VERDICT: u16 = 2;

/// `NFTA_VERDICT_CODE` attribute type.
pub const NFTA_VERDICT_CODE: u16 = 1;
/// `NFTA_VERDICT_CHAIN` attribute type.
pub const NFTA_VERDICT_CHAIN: u16 = 2;

/// `NFTA_IMMEDIATE_DREG` attribute type.
pub const NFTA_IMMEDIATE_DREG: u16 = 1;
/// `NFTA_IMMEDIATE_DATA` nested attribute type.
pub const NFTA_IMMEDIATE_DATA: u16 = 2;

/// `NFTA_META_DREG` attribute type.
pub const NFTA_META_DREG: u16 = 1;
/// `NFTA_META_KEY` attribute type.
pub const NFTA_META_KEY: u16 = 2;

/// `NFTA_PAYLOAD_DREG` attribute type.
pub const NFTA_PAYLOAD_DREG: u16 = 1;
/// `NFTA_PAYLOAD_BASE` attribute type.
pub const NFTA_PAYLOAD_BASE: u16 = 2;
/// `NFTA_PAYLOAD_OFFSET` attribute type.
pub const NFTA_PAYLOAD_OFFSET: u16 = 3;
/// `NFTA_PAYLOAD_LEN` attribute type.
pub const NFTA_PAYLOAD_LEN: u16 = 4;

/// `NFTA_CMP_SREG` attribute type.
pub const NFTA_CMP_SREG: u16 = 1;
/// `NFTA_CMP_OP` attribute type.
pub const NFTA_CMP_OP: u16 = 2;
/// `NFTA_CMP_DATA` nested attribute type.
pub const NFTA_CMP_DATA: u16 = 3;

/// `NFTA_BITWISE_SREG` attribute type.
pub const NFTA_BITWISE_SREG: u16 = 1;
/// `NFTA_BITWISE_DREG` attribute type.
pub const NFTA_BITWISE_DREG: u16 = 2;
/// `NFTA_BITWISE_LEN` attribute type.
pub const NFTA_BITWISE_LEN: u16 = 3;
/// `NFTA_BITWISE_MASK` nested attribute type.
pub const NFTA_BITWISE_MASK: u16 = 4;
/// `NFTA_BITWISE_XOR` nested attribute type.
pub const NFTA_BITWISE_XOR: u16 = 5;

/// `NFTA_CT_DREG` attribute type.
pub const NFTA_CT_DREG: u16 = 1;
/// `NFTA_CT_KEY` attribute type.
pub const NFTA_CT_KEY: u16 = 2;

/// `NFTA_MATCH_NAME` attribute type (`xtables-nft-multi`).
pub const NFTA_MATCH_NAME: u16 = 1;
/// `NFTA_MATCH_REV` attribute type.
pub const NFTA_MATCH_REV: u16 = 2;
/// `NFTA_MATCH_INFO` attribute type.
pub const NFTA_MATCH_INFO: u16 = 3;

/// `NFTA_TARGET_NAME` attribute type (`xtables-nft-multi`).
pub const NFTA_TARGET_NAME: u16 = 1;
/// `NFTA_TARGET_REV` attribute type.
pub const NFTA_TARGET_REV: u16 = 2;
/// `NFTA_TARGET_INFO` attribute type.
pub const NFTA_TARGET_INFO: u16 = 3;

/// `NFTA_FIB_DREG` attribute type.
pub const NFTA_FIB_DREG: u16 = 1;
/// `NFTA_FIB_RESULT` attribute type.
pub const NFTA_FIB_RESULT: u16 = 2;
/// `NFTA_FIB_FLAGS` attribute type.
pub const NFTA_FIB_FLAGS: u16 = 3;

/// `NFT_REG_VERDICT` register index (`0`).
pub const NFT_REG_VERDICT: u32 = 0;
/// Maximum valid register index (`NFT_REG32_15 = 23`).
pub const NFT_MAX_REG: u32 = 23;

/// Netfilter verdict `NF_DROP` (`0`).
pub const NF_DROP: i32 = 0;
/// Netfilter verdict `NF_ACCEPT` (`1`).
pub const NF_ACCEPT: i32 = 1;
/// `nftables` verdict `NFT_CONTINUE` (`-1`).
pub const NFT_CONTINUE: i32 = -1;
/// `nftables` verdict `NFT_BREAK` (`-2`).
pub const NFT_BREAK: i32 = -2;
/// `nftables` verdict `NFT_JUMP` (`-3`).
pub const NFT_JUMP: i32 = -3;
/// `nftables` verdict `NFT_GOTO` (`-4`).
pub const NFT_GOTO: i32 = -4;
/// `nftables` verdict `NFT_RETURN` (`-5`).
pub const NFT_RETURN: i32 = -5;

/// `NFT_META_PROTOCOL` (`3`).
pub const NFT_META_PROTOCOL: u32 = 3;
/// `NFT_META_IIF` (`4`).
pub const NFT_META_IIF: u32 = 4;
/// `NFT_META_OIF` (`5`).
pub const NFT_META_OIF: u32 = 5;
/// `NFT_META_IIFNAME` (`6`).
pub const NFT_META_IIFNAME: u32 = 6;
/// `NFT_META_OIFNAME` (`7`).
pub const NFT_META_OIFNAME: u32 = 7;
/// `NFT_META_MARK` (`8`).
pub const NFT_META_MARK: u32 = 8;
/// `NFT_META_PKTTYPE` (`13`).
pub const NFT_META_PKTTYPE: u32 = 13;
/// `NFT_META_NFPROTO` (`15`).
pub const NFT_META_NFPROTO: u32 = 15;
/// `NFT_META_L4PROTO` (`16`).
pub const NFT_META_L4PROTO: u32 = 16;

/// `NFT_PAYLOAD_LL_HEADER` (`0`).
pub const NFT_PAYLOAD_LL_HEADER: u32 = 0;
/// `NFT_PAYLOAD_NETWORK_HEADER` (`1`).
pub const NFT_PAYLOAD_NETWORK_HEADER: u32 = 1;
/// `NFT_PAYLOAD_TRANSPORT_HEADER` (`2`).
pub const NFT_PAYLOAD_TRANSPORT_HEADER: u32 = 2;
/// `NFT_PAYLOAD_INNER_HEADER` (`3`).
pub const NFT_PAYLOAD_INNER_HEADER: u32 = 3;

/// `NFT_CMP_EQ` (`0`).
pub const NFT_CMP_EQ: u32 = 0;
/// `NFT_CMP_NEQ` (`1`).
pub const NFT_CMP_NEQ: u32 = 1;
/// `NFT_CMP_LT` (`2`).
pub const NFT_CMP_LT: u32 = 2;
/// `NFT_CMP_LTE` (`3`).
pub const NFT_CMP_LTE: u32 = 3;
/// `NFT_CMP_GT` (`4`).
pub const NFT_CMP_GT: u32 = 4;
/// `NFT_CMP_GTE` (`5`).
pub const NFT_CMP_GTE: u32 = 5;

/// `NFT_CT_STATE` (`0`).
pub const NFT_CT_STATE: u32 = 0;

/// Errors returned while parsing or compiling `NFTA_RULE_EXPRESSIONS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExprError {
    /// Netlink attribute framing error.
    Netlink(NetlinkError),
    /// Unknown expression, compat match, compat target, or verdict code.
    Unsupported,
    /// Invalid register index, offset, length, or missing required attribute.
    InvalidArg,
    /// Expression count or predicate count exceeds bounded compiler limits.
    LimitExceeded,
}

impl From<NetlinkError> for ExprError {
    fn from(err: NetlinkError) -> Self {
        Self::Netlink(err)
    }
}

/// Symbolic verdict produced by compiling `NFTA_RULE_EXPRESSIONS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledVerdict {
    /// Accept packet (`NF_ACCEPT`).
    Accept,
    /// Drop packet (`NF_DROP`).
    Drop,
    /// Reject packet with reason (`reject` expr or `REJECT` target).
    Reject(RejectReason),
    /// Return from current chain (`NFT_RETURN`).
    Return,
    /// Continue rule evaluation (`NFT_CONTINUE` or no terminal verdict).
    Continue,
    /// Jump to named chain (`NFT_JUMP`).
    Jump {
        /// Chain name bytes (valid slice is `&name[..len]`).
        name: [u8; MAX_CHAIN_NAME],
        /// Valid byte length inside `name`.
        len: usize,
    },
    /// Goto named chain (`NFT_GOTO`).
    Goto {
        /// Chain name bytes (valid slice is `&name[..len]`).
        name: [u8; MAX_CHAIN_NAME],
        /// Valid byte length inside `name`.
        len: usize,
    },
}

/// Typed predicate extracted from `meta`/`payload`/`bitwise`/`cmp`/`ct`/`match`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompiledMatch {
    /// Match mapped directly into [`Match`].
    RuleMatch(Match),
    /// ICMP/ICMPv6 message type equality.
    IcmpType(u8),
    /// Packet type (`pkttype` match, e.g. unicast/broadcast/multicast).
    PktType {
        /// Expected packet type value.
        pkt_type: u8,
        /// Whether the match is negated (`! --pkt-type`).
        invert: bool,
    },
    /// Reverse-path filter match (`rpfilter` / `fib`).
    RpFilter,
    /// Generic validated expression predicate (for compat/meta keys outside `Match`).
    ValidatedOp,
}

/// Output of compiling a rule's `NFTA_RULE_EXPRESSIONS` attribute list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompiledRule {
    /// Parsed predicates (AND'd together).
    pub matches: [Option<CompiledMatch>; MAX_COMPILED_MATCHES],
    /// Number of populated predicates in `matches`.
    pub match_count: usize,
    /// Compiled terminal or chain-transfer verdict.
    pub verdict: CompiledVerdict,
    /// Whether the rule contained a `counter` expression.
    pub has_counter: bool,
    /// Total number of `NFTA_LIST_ELEM` expressions processed.
    pub expr_count: usize,
}

impl CompiledRule {
    /// Creates an empty compiled rule defaulting to [`CompiledVerdict::Continue`].
    pub const fn new() -> Self {
        Self {
            matches: [None; MAX_COMPILED_MATCHES],
            match_count: 0,
            verdict: CompiledVerdict::Continue,
            has_counter: false,
            expr_count: 0,
        }
    }

    fn push_match(&mut self, pred: CompiledMatch) -> Result<(), ExprError> {
        if self.match_count >= MAX_COMPILED_MATCHES {
            return Err(ExprError::LimitExceeded);
        }
        self.matches[self.match_count] = Some(pred);
        self.match_count += 1;
        Ok(())
    }

    /// Converts this compiled rule into a fixed `Rule<4>` when predicates and
    /// jump targets fit the `CyreneTable` representation.
    pub fn to_rule4<F>(&self, resolve_chain: F) -> Result<Rule<4>, ExprError>
    where
        F: Fn(&[u8]) -> Option<usize>,
    {
        let action = match self.verdict {
            CompiledVerdict::Accept => Verdict::Accept,
            CompiledVerdict::Drop => Verdict::Drop,
            CompiledVerdict::Reject(r) => Verdict::Reject(r),
            CompiledVerdict::Return => Verdict::Return,
            CompiledVerdict::Continue => Verdict::Continue,
            CompiledVerdict::Jump { name, len } => {
                let idx = resolve_chain(&name[..len]).ok_or(ExprError::InvalidArg)?;
                Verdict::Jump(idx)
            }
            CompiledVerdict::Goto { name, len } => {
                let idx = resolve_chain(&name[..len]).ok_or(ExprError::InvalidArg)?;
                Verdict::Goto(idx)
            }
        };
        let mut rule = Rule::new(action);
        let mut i = 0;
        while i < self.match_count {
            match self.matches[i] {
                Some(CompiledMatch::RuleMatch(m)) => {
                    if !rule.add_match(m) {
                        return Err(ExprError::LimitExceeded);
                    }
                }
                None => {}
                Some(_) => return Err(ExprError::Unsupported),
            }
            i += 1;
        }
        Ok(rule)
    }
}

impl Default for CompiledRule {
    fn default() -> Self {
        Self::new()
    }
}

/// Validates that a register index is within `0..=NFT_MAX_REG`.
#[inline]
pub const fn is_valid_reg(reg: u32) -> bool {
    reg <= NFT_MAX_REG
}

/// Validates that a comparison operator is a valid `NFT_CMP_*` code (`0..=5`).
#[inline]
pub const fn is_valid_cmp_op(op: u32) -> bool {
    op <= NFT_CMP_GTE
}

/// Returns `true` when `name` is an allowlisted `xtables-nft-multi` compat match.
#[must_use]
pub fn is_supported_xt_match(name: &[u8]) -> bool {
    matches!(
        name,
        b"pkttype"
            | b"rpfilter"
            | b"conntrack"
            | b"state"
            | b"tcp"
            | b"udp"
            | b"icmp"
            | b"icmp6"
            | b"comment"
    )
}

/// Returns `true` when `name` is an allowlisted `xtables-nft-multi` compat target.
#[must_use]
pub fn is_supported_xt_target(name: &[u8]) -> bool {
    matches!(
        name,
        b"ACCEPT" | b"DROP" | b"RETURN" | b"REJECT" | b"LOG" | b"STANDARD"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RegSource {
    None,
    Meta(u32),
    Payload {
        base: u32,
        offset: u32,
        len: u32,
    },
    Ct(u32),
    Fib,
    Masked {
        inner_kind: MaskedKind,
        mask: [u8; MAX_REG_BYTES],
        len: usize,
    },
    Imm,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MaskedKind {
    Ipv4Src,
    Ipv4Dst,
    Ipv6Src,
    Ipv6Dst,
    CtState,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct RegFile {
    slots: [RegSource; 24],
}

impl RegFile {
    const fn new() -> Self {
        Self {
            slots: [RegSource::None; 24],
        }
    }

    fn set(&mut self, reg: u32, src: RegSource) -> Result<(), ExprError> {
        if !is_valid_reg(reg) {
            return Err(ExprError::InvalidArg);
        }
        self.slots[reg as usize] = src;
        Ok(())
    }

    fn get(&self, reg: u32) -> Result<RegSource, ExprError> {
        if !is_valid_reg(reg) {
            return Err(ExprError::InvalidArg);
        }
        Ok(self.slots[reg as usize])
    }
}

fn copy_chain_name_checked(bytes: &[u8]) -> Result<([u8; MAX_CHAIN_NAME], usize), ExprError> {
    if bytes.is_empty() || bytes.len() > MAX_CHAIN_NAME {
        return Err(ExprError::InvalidArg);
    }
    let mut out = [0u8; MAX_CHAIN_NAME];
    out[..bytes.len()].copy_from_slice(bytes);
    Ok((out, bytes.len()))
}

fn parse_data_value(nested: &[u8]) -> Result<&[u8], ExprError> {
    for attr_res in NlAttrIter::new(nested) {
        let attr = attr_res?;
        if attr.attr_type() == NFTA_DATA_VALUE {
            return Ok(attr.payload);
        }
    }
    Err(ExprError::InvalidArg)
}

fn mask_prefix_len(mask: &[u8]) -> u8 {
    let mut bits = 0u8;
    for &b in mask {
        let ones = b.leading_ones() as u8;
        bits = bits.saturating_add(ones);
        if ones < 8 {
            break;
        }
    }
    bits
}

fn compile_meta(data: &[u8], regs: &mut RegFile) -> Result<(), ExprError> {
    let mut dreg: Option<u32> = None;
    let mut key: Option<u32> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_META_DREG => dreg = Some(attr.as_be_u32()?),
            NFTA_META_KEY => key = Some(attr.as_be_u32()?),
            _ => {}
        }
    }
    let dreg = dreg.ok_or(ExprError::InvalidArg)?;
    let key = key.ok_or(ExprError::InvalidArg)?;
    if !matches!(
        key,
        NFT_META_PROTOCOL
            | NFT_META_IIF
            | NFT_META_OIF
            | NFT_META_IIFNAME
            | NFT_META_OIFNAME
            | NFT_META_MARK
            | NFT_META_PKTTYPE
            | NFT_META_NFPROTO
            | NFT_META_L4PROTO
    ) {
        return Err(ExprError::Unsupported);
    }
    regs.set(dreg, RegSource::Meta(key))
}

fn compile_payload(data: &[u8], regs: &mut RegFile) -> Result<(), ExprError> {
    let mut dreg: Option<u32> = None;
    let mut base: Option<u32> = None;
    let mut offset: Option<u32> = None;
    let mut len: Option<u32> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_PAYLOAD_DREG => dreg = Some(attr.as_be_u32()?),
            NFTA_PAYLOAD_BASE => base = Some(attr.as_be_u32()?),
            NFTA_PAYLOAD_OFFSET => offset = Some(attr.as_be_u32()?),
            NFTA_PAYLOAD_LEN => len = Some(attr.as_be_u32()?),
            _ => {}
        }
    }
    let dreg = dreg.ok_or(ExprError::InvalidArg)?;
    let base = base.ok_or(ExprError::InvalidArg)?;
    let offset = offset.ok_or(ExprError::InvalidArg)?;
    let len = len.ok_or(ExprError::InvalidArg)?;
    if base > NFT_PAYLOAD_INNER_HEADER || len == 0 || (len as usize) > MAX_REG_BYTES {
        return Err(ExprError::InvalidArg);
    }
    regs.set(dreg, RegSource::Payload { base, offset, len })
}

fn compile_bitwise(data: &[u8], family: u8, regs: &mut RegFile) -> Result<(), ExprError> {
    let mut sreg: Option<u32> = None;
    let mut dreg: Option<u32> = None;
    let mut len: Option<u32> = None;
    let mut mask_bytes: Option<&[u8]> = None;
    let mut xor_bytes: Option<&[u8]> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_BITWISE_SREG => sreg = Some(attr.as_be_u32()?),
            NFTA_BITWISE_DREG => dreg = Some(attr.as_be_u32()?),
            NFTA_BITWISE_LEN => len = Some(attr.as_be_u32()?),
            NFTA_BITWISE_MASK => mask_bytes = Some(parse_data_value(attr.payload)?),
            NFTA_BITWISE_XOR => xor_bytes = Some(parse_data_value(attr.payload)?),
            _ => {}
        }
    }
    let sreg = sreg.ok_or(ExprError::InvalidArg)?;
    let dreg = dreg.ok_or(ExprError::InvalidArg)?;
    let len = len.ok_or(ExprError::InvalidArg)? as usize;
    let mask_raw = mask_bytes.ok_or(ExprError::InvalidArg)?;
    if len == 0 || len > MAX_REG_BYTES || mask_raw.len() < len {
        return Err(ExprError::InvalidArg);
    }
    let src = regs.get(sreg)?;
    let inner_kind = match (src, family) {
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 12,
                len: 4,
            },
            NFPROTO_IPV4,
        ) => MaskedKind::Ipv4Src,
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 16,
                len: 4,
            },
            NFPROTO_IPV4,
        ) => MaskedKind::Ipv4Dst,
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 8,
                len: 16,
            },
            NFPROTO_IPV6,
        ) => MaskedKind::Ipv6Src,
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 24,
                len: 16,
            },
            NFPROTO_IPV6,
        ) => MaskedKind::Ipv6Dst,
        (RegSource::Ct(NFT_CT_STATE), _) => MaskedKind::CtState,
        _ => MaskedKind::Other,
    };
    if inner_kind != MaskedKind::Other
        && let Some(xor_raw) = xor_bytes
        && xor_raw.iter().any(|&b| b != 0)
    {
        return Err(ExprError::Unsupported);
    }
    let mut mask = [0u8; MAX_REG_BYTES];
    mask[..len].copy_from_slice(&mask_raw[..len]);
    regs.set(
        dreg,
        RegSource::Masked {
            inner_kind,
            mask,
            len,
        },
    )
}

fn compile_ct(data: &[u8], regs: &mut RegFile) -> Result<(), ExprError> {
    let mut dreg: Option<u32> = None;
    let mut key: Option<u32> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_CT_DREG => dreg = Some(attr.as_be_u32()?),
            NFTA_CT_KEY => key = Some(attr.as_be_u32()?),
            _ => {}
        }
    }
    let dreg = dreg.ok_or(ExprError::InvalidArg)?;
    let key = key.ok_or(ExprError::InvalidArg)?;
    regs.set(dreg, RegSource::Ct(key))
}

fn compile_fib(data: &[u8], regs: &mut RegFile, out: &mut CompiledRule) -> Result<(), ExprError> {
    let mut dreg: Option<u32> = None;
    let mut result: Option<u32> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_FIB_DREG => dreg = Some(attr.as_be_u32()?),
            NFTA_FIB_RESULT => result = Some(attr.as_be_u32()?),
            NFTA_FIB_FLAGS => {
                let _ = attr.as_be_u32()?;
            }
            _ => {}
        }
    }
    let dreg = dreg.ok_or(ExprError::InvalidArg)?;
    let _ = result.ok_or(ExprError::InvalidArg)?;
    regs.set(dreg, RegSource::Fib)?;
    out.push_match(CompiledMatch::RpFilter)
}

fn compile_cmp(
    data: &[u8],
    family: u8,
    regs: &RegFile,
    out: &mut CompiledRule,
) -> Result<(), ExprError> {
    let mut sreg: Option<u32> = None;
    let mut op: Option<u32> = None;
    let mut val: Option<&[u8]> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_CMP_SREG => sreg = Some(attr.as_be_u32()?),
            NFTA_CMP_OP => op = Some(attr.as_be_u32()?),
            NFTA_CMP_DATA => val = Some(parse_data_value(attr.payload)?),
            _ => {}
        }
    }
    let sreg = sreg.ok_or(ExprError::InvalidArg)?;
    let op = op.ok_or(ExprError::InvalidArg)?;
    let val = val.ok_or(ExprError::InvalidArg)?;
    if !is_valid_cmp_op(op) {
        return Err(ExprError::InvalidArg);
    }
    let src = regs.get(sreg)?;
    let pred = match (src, op) {
        (RegSource::Meta(NFT_META_L4PROTO), NFT_CMP_EQ) if !val.is_empty() => {
            CompiledMatch::RuleMatch(Match::Proto(L4Proto::from_u8(val[0])))
        }
        (RegSource::Meta(NFT_META_IIFNAME), NFT_CMP_EQ) => {
            let trimmed = val.split(|&b| b == 0).next().unwrap_or(val);
            if let Ok(s) = core::str::from_utf8(trimmed)
                && let Some(pat) = crate::rules::IfPattern::from_str(s)
            {
                CompiledMatch::RuleMatch(Match::InIf(pat))
            } else {
                CompiledMatch::ValidatedOp
            }
        }
        (RegSource::Meta(NFT_META_OIFNAME), NFT_CMP_EQ | NFT_CMP_NEQ) => {
            let trimmed = val.split(|&b| b == 0).next().unwrap_or(val);
            if let Ok(s) = core::str::from_utf8(trimmed)
                && let Some(pat) = crate::rules::IfPattern::from_str(s)
            {
                let m = if op == NFT_CMP_NEQ {
                    Match::OutIfNot(pat)
                } else {
                    Match::OutIf(pat)
                };
                CompiledMatch::RuleMatch(m)
            } else {
                CompiledMatch::ValidatedOp
            }
        }
        (RegSource::Meta(NFT_META_PKTTYPE), NFT_CMP_EQ | NFT_CMP_NEQ) if !val.is_empty() => {
            CompiledMatch::PktType {
                pkt_type: val[0],
                invert: op == NFT_CMP_NEQ,
            }
        }
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 9,
                len: 1,
            },
            NFT_CMP_EQ,
        )
        | (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 6,
                len: 1,
            },
            NFT_CMP_EQ,
        ) if !val.is_empty() => CompiledMatch::RuleMatch(Match::Proto(L4Proto::from_u8(val[0]))),
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 12,
                len: 4,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 4 && family != NFPROTO_IPV6 => {
            let ip = IpAddr::V4([val[0], val[1], val[2], val[3]]);
            CompiledMatch::RuleMatch(Match::SrcCidr(IpPrefix {
                addr: ip,
                prefix_len: 32,
            }))
        }
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_NETWORK_HEADER,
                offset: 16,
                len: 4,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 4 && family != NFPROTO_IPV6 => {
            let ip = IpAddr::V4([val[0], val[1], val[2], val[3]]);
            CompiledMatch::RuleMatch(Match::DstCidr(IpPrefix {
                addr: ip,
                prefix_len: 32,
            }))
        }
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_TRANSPORT_HEADER,
                offset: 0,
                len: 2,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 2 => {
            let port = u16::from_be_bytes([val[0], val[1]]);
            CompiledMatch::RuleMatch(Match::SrcPort(PortRange::exact(port)))
        }
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_TRANSPORT_HEADER,
                offset: 2,
                len: 2,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 2 => {
            let port = u16::from_be_bytes([val[0], val[1]]);
            CompiledMatch::RuleMatch(Match::DstPort(PortRange::exact(port)))
        }
        (
            RegSource::Payload {
                base: NFT_PAYLOAD_TRANSPORT_HEADER,
                offset: 0,
                len: 1,
            },
            NFT_CMP_EQ,
        ) if !val.is_empty() => CompiledMatch::IcmpType(val[0]),
        (
            RegSource::Masked {
                inner_kind: MaskedKind::Ipv4Src,
                mask,
                len: 4,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 4 => CompiledMatch::RuleMatch(Match::SrcCidr(IpPrefix {
            addr: IpAddr::V4([val[0], val[1], val[2], val[3]]),
            prefix_len: mask_prefix_len(&mask[..4]),
        })),
        (
            RegSource::Masked {
                inner_kind: MaskedKind::Ipv4Dst,
                mask,
                len: 4,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 4 => CompiledMatch::RuleMatch(Match::DstCidr(IpPrefix {
            addr: IpAddr::V4([val[0], val[1], val[2], val[3]]),
            prefix_len: mask_prefix_len(&mask[..4]),
        })),
        (
            RegSource::Masked {
                inner_kind: MaskedKind::Ipv6Src,
                mask,
                len: 16,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 16 => {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&val[..16]);
            CompiledMatch::RuleMatch(Match::SrcCidr(IpPrefix {
                addr: IpAddr::V6(addr),
                prefix_len: mask_prefix_len(&mask[..16]),
            }))
        }
        (
            RegSource::Masked {
                inner_kind: MaskedKind::Ipv6Dst,
                mask,
                len: 16,
            },
            NFT_CMP_EQ,
        ) if val.len() >= 16 => {
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&val[..16]);
            CompiledMatch::RuleMatch(Match::DstCidr(IpPrefix {
                addr: IpAddr::V6(addr),
                prefix_len: mask_prefix_len(&mask[..16]),
            }))
        }
        (
            RegSource::Masked {
                inner_kind: MaskedKind::CtState,
                mask,
                len: 4,
            },
            NFT_CMP_NEQ,
        ) => {
            if val.len() < 4 || val.iter().any(|&b| b != 0) {
                return Err(ExprError::Unsupported);
            }
            let raw = u32::from_ne_bytes([mask[0], mask[1], mask[2], mask[3]]);
            if raw > u8::MAX as u32 {
                return Err(ExprError::Unsupported);
            }
            CompiledMatch::RuleMatch(Match::CtState(CtStateMask(raw as u8)))
        }
        _ => CompiledMatch::ValidatedOp,
    };
    out.push_match(pred)
}

fn compile_immediate(
    data: &[u8],
    regs: &mut RegFile,
    out: &mut CompiledRule,
) -> Result<(), ExprError> {
    let mut dreg: Option<u32> = None;
    let mut nested_data: Option<&[u8]> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_IMMEDIATE_DREG => dreg = Some(attr.as_be_u32()?),
            NFTA_IMMEDIATE_DATA => nested_data = Some(attr.payload),
            _ => {}
        }
    }
    let dreg = dreg.ok_or(ExprError::InvalidArg)?;
    let nested_data = nested_data.ok_or(ExprError::InvalidArg)?;
    if !is_valid_reg(dreg) {
        return Err(ExprError::InvalidArg);
    }
    if dreg != NFT_REG_VERDICT {
        let _ = parse_data_value(nested_data)?;
        return regs.set(dreg, RegSource::Imm);
    }

    let mut verdict_attrs: Option<&[u8]> = None;
    for attr_res in NlAttrIter::new(nested_data) {
        let attr = attr_res?;
        if attr.attr_type() == NFTA_DATA_VERDICT {
            verdict_attrs = Some(attr.payload);
            break;
        }
    }
    let verdict_attrs = verdict_attrs.ok_or(ExprError::InvalidArg)?;
    let mut code: Option<i32> = None;
    let mut chain: Option<&[u8]> = None;
    for attr_res in NlAttrIter::new(verdict_attrs) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_VERDICT_CODE => code = Some(attr.as_be_u32()? as i32),
            NFTA_VERDICT_CHAIN => chain = Some(attr.as_cstr_bytes()),
            _ => {}
        }
    }
    let code = code.ok_or(ExprError::InvalidArg)?;
    out.verdict = match code {
        NF_ACCEPT => CompiledVerdict::Accept,
        NF_DROP => CompiledVerdict::Drop,
        NFT_RETURN => CompiledVerdict::Return,
        NFT_CONTINUE | NFT_BREAK => CompiledVerdict::Continue,
        NFT_JUMP => {
            let (name, len) = copy_chain_name_checked(chain.ok_or(ExprError::InvalidArg)?)?;
            CompiledVerdict::Jump { name, len }
        }
        NFT_GOTO => {
            let (name, len) = copy_chain_name_checked(chain.ok_or(ExprError::InvalidArg)?)?;
            CompiledVerdict::Goto { name, len }
        }
        _ => return Err(ExprError::Unsupported),
    };
    Ok(())
}

fn compile_match(data: &[u8], out: &mut CompiledRule) -> Result<(), ExprError> {
    let mut name: Option<&[u8]> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_MATCH_NAME => name = Some(attr.as_cstr_bytes()),
            NFTA_MATCH_REV => {
                let _ = attr.as_be_u32()?;
            }
            NFTA_MATCH_INFO if attr.payload.len() > MAX_XT_INFO_LEN => {
                return Err(ExprError::LimitExceeded);
            }
            _ => {}
        }
    }
    let name = name.ok_or(ExprError::InvalidArg)?;
    if !is_supported_xt_match(name) {
        return Err(ExprError::Unsupported);
    }
    let pred = match name {
        b"rpfilter" => CompiledMatch::RpFilter,
        b"pkttype" => CompiledMatch::PktType {
            pkt_type: 0,
            invert: false,
        },
        _ => CompiledMatch::ValidatedOp,
    };
    out.push_match(pred)
}

fn compile_target(data: &[u8], out: &mut CompiledRule) -> Result<(), ExprError> {
    let mut name: Option<&[u8]> = None;
    for attr_res in NlAttrIter::new(data) {
        let attr = attr_res?;
        match attr.attr_type() {
            NFTA_TARGET_NAME => name = Some(attr.as_cstr_bytes()),
            NFTA_TARGET_REV => {
                let _ = attr.as_be_u32()?;
            }
            NFTA_TARGET_INFO if attr.payload.len() > MAX_XT_INFO_LEN => {
                return Err(ExprError::LimitExceeded);
            }
            _ => {}
        }
    }
    let name = name.ok_or(ExprError::InvalidArg)?;
    if !is_supported_xt_target(name) {
        return Err(ExprError::Unsupported);
    }
    match name {
        b"ACCEPT" => out.verdict = CompiledVerdict::Accept,
        b"DROP" => out.verdict = CompiledVerdict::Drop,
        b"RETURN" => out.verdict = CompiledVerdict::Return,
        b"REJECT" => out.verdict = CompiledVerdict::Reject(RejectReason::PortUnreachable),
        _ => {}
    }
    Ok(())
}

/// Parses and validates an `NFTA_RULE_EXPRESSIONS` nested attribute payload.
///
/// Fails closed on unknown expression names, unknown `xtables-nft-multi`
/// match/target names, malformed nested attributes, invalid register indices,
/// and lists exceeding [`MAX_RULE_EXPRS`].
pub fn compile_nft_expressions(
    exprs_payload: &[u8],
    family: u8,
) -> Result<CompiledRule, ExprError> {
    let mut out = CompiledRule::new();
    let mut regs = RegFile::new();

    for elem_res in NlAttrIter::new(exprs_payload) {
        let elem = elem_res?;
        if elem.attr_type() != NFTA_LIST_ELEM {
            return Err(ExprError::InvalidArg);
        }
        if out.expr_count >= MAX_RULE_EXPRS {
            return Err(ExprError::LimitExceeded);
        }
        out.expr_count += 1;

        let mut name: Option<&[u8]> = None;
        let mut data: &[u8] = &[];
        for field_res in NlAttrIter::new(elem.payload) {
            let field = field_res?;
            match field.attr_type() {
                NFTA_EXPR_NAME => name = Some(field.as_cstr_bytes()),
                NFTA_EXPR_DATA => data = field.payload,
                _ => {}
            }
        }
        let name = name.ok_or(ExprError::InvalidArg)?;
        match name {
            b"meta" => compile_meta(data, &mut regs)?,
            b"payload" => compile_payload(data, &mut regs)?,
            b"bitwise" => compile_bitwise(data, family, &mut regs)?,
            b"cmp" => compile_cmp(data, family, &regs, &mut out)?,
            b"ct" => compile_ct(data, &mut regs)?,
            b"counter" => out.has_counter = true,
            b"fib" => compile_fib(data, &mut regs, &mut out)?,
            b"immediate" => compile_immediate(data, &mut regs, &mut out)?,
            b"match" => compile_match(data, &mut out)?,
            b"target" => compile_target(data, &mut out)?,
            b"reject" => out.verdict = CompiledVerdict::Reject(RejectReason::PortUnreachable),
            _ => return Err(ExprError::Unsupported),
        }
    }
    Ok(out)
}
