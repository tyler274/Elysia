//! Pure-safe, allocation-free `NETLINK_NETFILTER` (`NFNL_SUBSYS_NFTABLES`)
//! transaction controller with atomic batch commit/rollback.

use crate::conntrack::CtQuota;
use crate::expr::{CompiledRule, ExprError, compile_nft_expressions};
use crate::firewall::FirewallEngine;
use crate::netlink::{
    NFGENMSG_LEN, NFNL_MSG_BATCH_BEGIN, NFNL_MSG_BATCH_END, NFNL_MSG_COMPAT_GET,
    NFNL_SUBSYS_NFT_COMPAT, NFNL_SUBSYS_NFTABLES, NFNL_SUBSYS_NONE, NFPROTO_IPV4, NFPROTO_IPV6,
    NFPROTO_UNSPEC, NFTA_CHAIN_HOOK, NFTA_CHAIN_NAME, NFTA_CHAIN_POLICY, NFTA_CHAIN_TABLE,
    NFTA_COMPAT_NAME, NFTA_COMPAT_REV, NFTA_COMPAT_TYPE, NFTA_GEN_ID, NFTA_HOOK_HOOKNUM,
    NFTA_HOOK_PRIORITY, NFTA_RULE_EXPRESSIONS, NFTA_TABLE_NAME, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
    NLMSG_HDRLEN, NetlinkError, NfGenMsg, NftMsgBuilder, NftMsgType, NlAttrIter, NlMsgHdr,
    parse_nft_message,
};
use crate::rpfilter::RpFilterMode;
use crate::rules::{Hook, IpSet, Policy, Rule, Table, Verdict, init_cyrene_table_in_place};

/// Netlink error message type (`NLMSG_ERROR = 2`).
pub const NLMSG_ERROR: u16 = 2;
/// Netlink multipart dump terminator (`NLMSG_DONE = 3`).
pub const NLMSG_DONE: u16 = 3;
/// Encoded byte length of an `NLMSG_ERROR` ACK/errno frame (`16 + 4 + 16`).
pub const NLMSG_ERROR_LEN: usize = 36;
/// Netlink request flag (`NLM_F_REQUEST = 0x1`).
pub const NLM_F_REQUEST: u16 = 0x0001;
/// Netlink multipart reply flag (`NLM_F_MULTI = 0x2`).
pub const NLM_F_MULTI: u16 = 0x0002;
/// Netlink acknowledgement request flag (`NLM_F_ACK = 0x4`).
pub const NLM_F_ACK: u16 = 0x0004;
/// Netlink dump request flags (`NLM_F_ROOT | NLM_F_MATCH = 0x300`).
pub const NLM_F_DUMP: u16 = 0x0300;
/// Netlink exclusive create flag (`NLM_F_EXCL = 0x200`).
pub const NLM_F_EXCL: u16 = 0x0200;
/// Netlink create flag (`NLM_F_CREATE = 0x400`).
pub const NLM_F_CREATE: u16 = 0x0400;

/// Maximum netlink payload length accepted per `send`/`sendto` call.
pub const MAX_NLMSG_BYTES: usize = 4096;
/// Maximum queued `NLMSG_ERROR` replies per open `NETLINK_NETFILTER` socket.
pub const MAX_PENDING_REPLIES: usize = 64;

/// Maximum length of a table or set name stored by [`NftControlPlane`].
pub const MAX_OBJ_NAME: usize = 32;
/// Maximum number of tracked tables (fits IPv4 + IPv6 filter/mangle/nat + defaults).
pub const MAX_TABLES: usize = 8;
/// Maximum number of tracked sets.
pub const MAX_SETS_REGISTRY: usize = 4;
/// Maximum number of tracked rule handles for `DELRULE`.
pub const MAX_RULE_HANDLES: usize = 32;
/// Maximum number of per-family (`NFPROTO_IPV4`/`NFPROTO_IPV6`) compat chains.
pub const MAX_COMPAT_CHAINS: usize = 24;
/// Maximum number of per-family compiled `NFTA_RULE_EXPRESSIONS` compat rules.
pub const MAX_COMPAT_RULES: usize = 64;

/// Concrete Cyrene firewall engine sizing used by the control plane.
pub type CyreneEngine = FirewallEngine<8, 16, 4, 4, 8, 256, 16, 8>;
/// Concrete Cyrene `nftables` rule table sizing.
pub type CyreneTable = Table<8, 16, 4, 4, 8>;

/// POSIX errno constants encoded into `NLMSG_ERROR` replies.
pub mod errno {
    /// No such file or directory (`ENOENT = 2`).
    pub const ENOENT: i32 = 2;
    /// Device or resource busy (`EBUSY = 16`).
    pub const EBUSY: i32 = 16;
    /// File exists (`EEXIST = 17`).
    pub const EEXIST: i32 = 17;
    /// Invalid argument (`EINVAL = 22`).
    pub const EINVAL: i32 = 22;
    /// No space left on device (`ENOSPC = 28`).
    pub const ENOSPC: i32 = 28;
    /// Operation not supported (`EOPNOTSUPP = 95`).
    pub const EOPNOTSUPP: i32 = 95;
}

/// Errors produced when processing `NETLINK_NETFILTER` messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlError {
    /// Wire-format parse or bounds error.
    Netlink(NetlinkError),
    /// Referenced table/chain/set/rule was not found.
    NotFound,
    /// Object already exists (`NLM_F_EXCL` or duplicate chain/set).
    AlreadyExists,
    /// Operation conflicts with active state (batch already open, chain still referenced).
    Busy,
    /// Fixed table/chain/rule/set capacity exhausted.
    NoSpace,
    /// Invalid hook, policy, name, or batch sequencing.
    InvalidArg,
    /// Raw rule carries unparsed `NFTA_RULE_EXPRESSIONS` bytecode (fail closed).
    UnsupportedExpression,
}

impl ControlError {
    /// Maps this error to a positive POSIX errno value.
    #[inline]
    pub const fn to_errno(self) -> i32 {
        match self {
            Self::Netlink(_) | Self::InvalidArg => errno::EINVAL,
            Self::NotFound => errno::ENOENT,
            Self::AlreadyExists => errno::EEXIST,
            Self::Busy => errno::EBUSY,
            Self::NoSpace => errno::ENOSPC,
            Self::UnsupportedExpression => errno::EOPNOTSUPP,
        }
    }
}

impl From<NetlinkError> for ControlError {
    fn from(err: NetlinkError) -> Self {
        Self::Netlink(err)
    }
}

impl From<ExprError> for ControlError {
    fn from(err: ExprError) -> Self {
        match err {
            ExprError::Netlink(e) => Self::Netlink(e),
            ExprError::Unsupported => Self::UnsupportedExpression,
            ExprError::InvalidArg => Self::InvalidArg,
            ExprError::LimitExceeded => Self::NoSpace,
        }
    }
}

/// Authorizes a mutating or privileged `NETLINK_NETFILTER` operation.
///
/// Requires `CAP_NET_ADMIN` strictly (no `euid == 0` bypass).
#[inline]
pub const fn authorize_netfilter_op(has_cap_net_admin: bool) -> bool {
    has_cap_net_admin
}

/// Fixed-size object name (`table` / `set`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ObjName {
    buf: [u8; MAX_OBJ_NAME],
    len: usize,
}

impl ObjName {
    const EMPTY: Self = Self {
        buf: [0; MAX_OBJ_NAME],
        len: 0,
    };

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.is_empty() || bytes.len() > MAX_OBJ_NAME {
            return None;
        }
        let mut buf = [0u8; MAX_OBJ_NAME];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            buf,
            len: bytes.len(),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct TableRecord {
    name: ObjName,
    family: u8,
}

#[derive(Debug, Clone, Copy)]
struct SetRecord {
    table: ObjName,
    name: ObjName,
    table_set_idx: usize,
}

#[derive(Debug, Clone, Copy)]
struct RuleHandleRecord {
    table: ObjName,
    chain_idx: usize,
    rule_idx: usize,
    handle: u64,
}

#[derive(Debug, Clone, Copy)]
struct CompatChainRecord {
    family: u8,
    table: ObjName,
    name: ObjName,
    hook: Option<Hook>,
    priority: i32,
    policy: Policy,
}

#[derive(Debug, Clone, Copy)]
struct CompatRuleRecord {
    family: u8,
    table: ObjName,
    chain: ObjName,
    handle: u64,
    compiled: CompiledRule,
}

/// Staged metadata snapshot swapped atomically on `NFNL_MSG_BATCH_END`.
#[derive(Debug, Clone)]
struct StagedState {
    table: CyreneTable,
    tables: [Option<TableRecord>; MAX_TABLES],
    sets: [Option<SetRecord>; MAX_SETS_REGISTRY],
    handles: [Option<RuleHandleRecord>; MAX_RULE_HANDLES],
    compat_chains: [Option<CompatChainRecord>; MAX_COMPAT_CHAINS],
    compat_rules: [Option<CompatRuleRecord>; MAX_COMPAT_RULES],
    next_handle: u64,
}

impl StagedState {
    const fn new_empty() -> Self {
        Self {
            table: Table::new(),
            tables: [None; MAX_TABLES],
            sets: [None; MAX_SETS_REGISTRY],
            handles: [None; MAX_RULE_HANDLES],
            compat_chains: [None; MAX_COMPAT_CHAINS],
            compat_rules: [None; MAX_COMPAT_RULES],
            next_handle: 1,
        }
    }
}

/// Operational statistics reported by [`NftControlPlane`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ControlStats {
    /// Total netlink messages processed.
    pub netlink_cmds: u64,
    /// Total atomic batches committed.
    pub batches_committed: u64,
    /// Total batches aborted/rolled back.
    pub batches_aborted: u64,
    /// Total netlink commands rejected with errors.
    pub netlink_errors: u64,
    /// Whether a batch transaction is currently active.
    pub batch_active: bool,
}

/// Stateful firewall engine coupled with atomic `NFNL_SUBSYS_NFTABLES` batch control.
#[derive(Debug, Clone)]
pub struct NftControlPlane {
    /// Live packet-filtering engine (conntrack persists across rule-table reloads).
    pub engine: CyreneEngine,
    tables: [Option<TableRecord>; MAX_TABLES],
    sets: [Option<SetRecord>; MAX_SETS_REGISTRY],
    handles: [Option<RuleHandleRecord>; MAX_RULE_HANDLES],
    compat_chains: [Option<CompatChainRecord>; MAX_COMPAT_CHAINS],
    compat_rules: [Option<CompatRuleRecord>; MAX_COMPAT_RULES],
    next_handle: u64,
    // Stored inline rather than behind `Option` so beginning/committing a batch
    // copies and swaps in place without placing a ~18+ KiB table on small kernel stacks.
    staged: StagedState,
    batch_active: bool,
    stats: ControlStats,
}

impl Default for NftControlPlane {
    fn default() -> Self {
        Self::new_cyrene()
    }
}

impl NftControlPlane {
    /// Creates a new control plane initialized with the default Cyrene policy
    /// (`tailscale0` TCP `6768`, sandbox `veth*` isolation, `RpFilterMode::Strict`).
    pub fn new_cyrene() -> Self {
        let mut ctrl = Self::new_empty();
        ctrl.init_cyrene_in_place();
        ctrl
    }

    /// Initializes an existing control plane in place with the default Cyrene policy
    /// (`tailscale0` TCP `6768`, sandbox `veth*` isolation, `RpFilterMode::Strict`).
    ///
    /// Keeps stack usage minimal so callers storing the control plane in `.bss` can
    /// initialize it safely on constrained kernel task stacks (e.g. `arm64` 32 KiB).
    pub fn init_cyrene_in_place(&mut self) {
        init_cyrene_table_in_place(&mut self.engine.table);
        self.engine.rpfilter_mode = RpFilterMode::Strict;
        let mut i = 0;
        while i < MAX_TABLES {
            self.tables[i] = None;
            i += 1;
        }
        if let Some(name) = ObjName::from_bytes(b"cyrene") {
            self.tables[0] = Some(TableRecord {
                name,
                family: crate::netlink::NFPROTO_INET,
            });
        }
        let mut si = 0;
        while si < MAX_SETS_REGISTRY {
            self.sets[si] = None;
            si += 1;
        }
        let mut hi = 0;
        while hi < MAX_RULE_HANDLES {
            self.handles[hi] = None;
            hi += 1;
        }
        let mut ci = 0;
        while ci < MAX_COMPAT_CHAINS {
            self.compat_chains[ci] = None;
            ci += 1;
        }
        let mut ri = 0;
        while ri < MAX_COMPAT_RULES {
            self.compat_rules[ri] = None;
            ri += 1;
        }
        self.next_handle = 1;
        self.batch_active = false;
        self.stats = ControlStats {
            netlink_cmds: 0,
            batches_committed: 0,
            batches_aborted: 0,
            netlink_errors: 0,
            batch_active: false,
        };
    }

    /// Creates a minimal empty control plane (used for compact Kani harnesses and tests).
    pub const fn new_empty() -> Self {
        Self {
            engine: FirewallEngine::new(
                Table::new(),
                CtQuota {
                    max_entries: 256,
                    max_per_src_ip: 128,
                    max_tcp_syn: 64,
                    evict_unassured_first: true,
                    tcp_syn_timeout_ms: 30_000,
                    tcp_established_timeout_ms: 1_800_000,
                    tcp_closing_timeout_ms: 120_000,
                    udp_new_timeout_ms: 30_000,
                    udp_assured_timeout_ms: 120_000,
                    icmp_timeout_ms: 30_000,
                },
                RpFilterMode::Strict,
            ),
            tables: [None; MAX_TABLES],
            sets: [None; MAX_SETS_REGISTRY],
            handles: [None; MAX_RULE_HANDLES],
            compat_chains: [None; MAX_COMPAT_CHAINS],
            compat_rules: [None; MAX_COMPAT_RULES],
            next_handle: 1,
            staged: StagedState::new_empty(),
            batch_active: false,
            stats: ControlStats {
                netlink_cmds: 0,
                batches_committed: 0,
                batches_aborted: 0,
                netlink_errors: 0,
                batch_active: false,
            },
        }
    }

    /// Returns a snapshot of control-plane statistics.
    #[inline]
    pub const fn stats(&self) -> ControlStats {
        let mut s = self.stats;
        s.batch_active = self.batch_active;
        s
    }

    /// Returns `true` if a `NFNL_MSG_BATCH_BEGIN` transaction is currently active.
    #[inline]
    pub const fn is_batch_active(&self) -> bool {
        self.batch_active
    }

    /// Rolls back any in-progress batch transaction without modifying live rules or conntrack.
    pub fn abort_batch(&mut self) {
        if self.batch_active {
            self.batch_active = false;
            self.stats.batches_aborted = self.stats.batches_aborted.saturating_add(1);
        }
    }

    /// Processes a single `NETLINK_NETFILTER` message (`BATCH_BEGIN`, `BATCH_END`, or
    /// `NFNL_SUBSYS_NFTABLES` command) and writes an `NLMSG_ERROR` ACK/errno frame into `reply`.
    ///
    /// Never partially mutates the live rule table when a batch is open or on error.
    pub fn handle_netlink_msg(
        &mut self,
        msg: &[u8],
        reply: &mut [u8; NLMSG_ERROR_LEN],
    ) -> Result<usize, ControlError> {
        self.stats.netlink_cmds = self.stats.netlink_cmds.saturating_add(1);
        let hdr = match NlMsgHdr::parse(msg) {
            Ok(h) => h,
            Err(e) => {
                self.stats.netlink_errors = self.stats.netlink_errors.saturating_add(1);
                let fallback = NlMsgHdr {
                    len: 0,
                    msg_type: 0,
                    flags: 0,
                    seq: 0,
                    pid: 0,
                };
                let _ = encode_nlmsg_error(fallback, -ControlError::Netlink(e).to_errno(), reply);
                return Err(ControlError::Netlink(e));
            }
        };

        let res = self.dispatch_inner(hdr, msg);
        match res {
            Ok(()) => {
                if hdr.subsystem() == NFNL_SUBSYS_NFTABLES
                    && hdr.cmd() == (NftMsgType::GetGen as u8)
                {
                    let gen_id = self.stats.batches_committed.min(u32::MAX as u64) as u32;
                    if let Ok(mut b) =
                        NftMsgBuilder::start(reply, NftMsgType::NewGen, 0, 0, hdr.seq, hdr.pid)
                        && b.put_attr(NFTA_GEN_ID, &gen_id.to_be_bytes()).is_ok()
                    {
                        return Ok(b.finish());
                    }
                }
                if (hdr.flags & NLM_F_DUMP) == NLM_F_DUMP && hdr.subsystem() == NFNL_SUBSYS_NFTABLES
                {
                    return Ok(encode_nlmsg_done(hdr, reply));
                }
                let n = encode_nlmsg_error(hdr, 0, reply);
                let _ = n;
                Ok(NLMSG_ERROR_LEN)
            }
            Err(err) => {
                self.stats.netlink_errors = self.stats.netlink_errors.saturating_add(1);
                let _ = encode_nlmsg_error(hdr, -err.to_errno(), reply);
                Err(err)
            }
        }
    }

    fn dispatch_inner(&mut self, hdr: NlMsgHdr, msg: &[u8]) -> Result<(), ControlError> {
        if hdr.subsystem() == NFNL_SUBSYS_NONE {
            let cmd = u16::from(hdr.cmd());
            return match cmd {
                NFNL_MSG_BATCH_BEGIN => self.begin_batch(),
                NFNL_MSG_BATCH_END => self.commit_batch(),
                _ => Err(ControlError::Netlink(NetlinkError::WrongSubsystem)),
            };
        }

        if hdr.subsystem() != NFNL_SUBSYS_NFTABLES {
            return Err(ControlError::Netlink(NetlinkError::WrongSubsystem));
        }

        let parsed = parse_nft_message(msg)?;
        match parsed.msg_type {
            NftMsgType::NewTable => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let excl = (hdr.flags & NLM_F_EXCL) != 0;
                self.apply_new_table(tname, parsed.nfgen.family, excl)
            }
            NftMsgType::DelTable => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                self.apply_del_table(tname, parsed.nfgen.family)
            }
            NftMsgType::NewChain => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let cname = parsed.chain_name.ok_or(ControlError::InvalidArg)?;
                if cname.is_empty() || cname.len() > crate::rules::MAX_CHAIN_NAME {
                    return Err(ControlError::InvalidArg);
                }
                let hook = match parsed.hook_num {
                    Some(h) => Some(Hook::from_u32(h).ok_or(ControlError::InvalidArg)?),
                    None => None,
                };
                let policy = match parsed.chain_policy {
                    None | Some(0) => Policy::Drop,
                    Some(1) => Policy::Accept,
                    Some(_) => return Err(ControlError::InvalidArg),
                };
                if matches!(parsed.nfgen.family, NFPROTO_IPV4 | NFPROTO_IPV6) {
                    self.apply_compat_new_chain(
                        parsed.nfgen.family,
                        tname,
                        cname,
                        hook,
                        parsed.hook_priority.unwrap_or(0),
                        policy,
                    )
                } else {
                    self.apply_new_chain(
                        tname,
                        cname,
                        hook,
                        parsed.hook_priority.unwrap_or(0),
                        policy,
                    )
                }
            }
            NftMsgType::DelChain => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let cname = parsed.chain_name.ok_or(ControlError::InvalidArg)?;
                if matches!(parsed.nfgen.family, NFPROTO_IPV4 | NFPROTO_IPV6) {
                    self.apply_compat_del_chain(parsed.nfgen.family, tname, cname)
                } else {
                    self.apply_del_chain(tname, cname)
                }
            }
            NftMsgType::NewRule => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let cname = parsed.chain_name.ok_or(ControlError::InvalidArg)?;
                let mut compiled = CompiledRule::new();
                for attr_res in NlAttrIter::new(parsed.attrs) {
                    let attr = attr_res?;
                    if attr.attr_type() == NFTA_RULE_EXPRESSIONS && !attr.payload.is_empty() {
                        compiled = compile_nft_expressions(attr.payload, parsed.nfgen.family)?;
                    }
                }
                if matches!(parsed.nfgen.family, NFPROTO_IPV4 | NFPROTO_IPV6) {
                    self.apply_compat_new_rule(
                        parsed.nfgen.family,
                        tname,
                        cname,
                        parsed.rule_handle,
                        compiled,
                    )
                } else {
                    let rule = if compiled.expr_count == 0 {
                        Rule::new(Verdict::Continue)
                    } else {
                        let table = if self.batch_active {
                            &self.staged.table
                        } else {
                            &self.engine.table
                        };
                        compiled.to_rule4(|name| table.find_chain_by_name(name))?
                    };
                    self.apply_new_rule(tname, cname, parsed.rule_handle, rule)
                }
            }
            NftMsgType::DelRule => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                if matches!(parsed.nfgen.family, NFPROTO_IPV4 | NFPROTO_IPV6) {
                    self.apply_compat_del_rule(
                        parsed.nfgen.family,
                        tname,
                        parsed.chain_name,
                        parsed.rule_handle,
                    )
                } else {
                    let handle = parsed.rule_handle.ok_or(ControlError::InvalidArg)?;
                    self.apply_del_rule(tname, handle)
                }
            }
            NftMsgType::NewSet => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let sname = parsed
                    .set_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                self.apply_new_set(tname, sname)
            }
            NftMsgType::DelSet => {
                let tname = parsed
                    .table_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                let sname = parsed
                    .set_name
                    .and_then(ObjName::from_bytes)
                    .ok_or(ControlError::InvalidArg)?;
                self.apply_del_set(tname, sname)
            }
            NftMsgType::GetTable
            | NftMsgType::GetChain
            | NftMsgType::GetRule
            | NftMsgType::GetSet
            | NftMsgType::GetSetElem
            | NftMsgType::GetGen => Ok(()),
            NftMsgType::NewSetElem | NftMsgType::DelSetElem | NftMsgType::NewGen => {
                Err(ControlError::UnsupportedExpression)
            }
        }
    }

    /// Inserts a validated [`Rule`] into a named chain (active or staged batch).
    pub fn insert_typed_rule(
        &mut self,
        table_name: &[u8],
        chain_name: &[u8],
        handle: Option<u64>,
        rule: Rule<4>,
    ) -> Result<u64, ControlError> {
        let tname = ObjName::from_bytes(table_name).ok_or(ControlError::InvalidArg)?;
        let assigned = self.alloc_handle(handle)?;
        self.apply_new_rule(tname, chain_name, Some(assigned), rule)?;
        Ok(assigned)
    }

    fn alloc_handle(&mut self, requested: Option<u64>) -> Result<u64, ControlError> {
        if let Some(h) = requested {
            if h == 0 {
                return Err(ControlError::InvalidArg);
            }
            return Ok(h);
        }
        let next_ref = if self.batch_active {
            &mut self.staged.next_handle
        } else {
            &mut self.next_handle
        };
        let assigned = *next_ref;
        *next_ref = assigned.saturating_add(1);
        Ok(assigned)
    }

    fn begin_batch(&mut self) -> Result<(), ControlError> {
        if self.batch_active {
            return Err(ControlError::Busy);
        }
        self.staged.table.copy_from_in_place(&self.engine.table);
        let mut ti = 0;
        while ti < MAX_TABLES {
            self.staged.tables[ti] = self.tables[ti];
            ti += 1;
        }
        let mut si = 0;
        while si < MAX_SETS_REGISTRY {
            self.staged.sets[si] = self.sets[si];
            si += 1;
        }
        let mut hi = 0;
        while hi < MAX_RULE_HANDLES {
            self.staged.handles[hi] = self.handles[hi];
            hi += 1;
        }
        let mut ci = 0;
        while ci < MAX_COMPAT_CHAINS {
            self.staged.compat_chains[ci] = self.compat_chains[ci];
            ci += 1;
        }
        let mut ri = 0;
        while ri < MAX_COMPAT_RULES {
            self.staged.compat_rules[ri] = self.compat_rules[ri];
            ri += 1;
        }
        self.staged.next_handle = self.next_handle;
        self.batch_active = true;
        Ok(())
    }

    fn commit_batch(&mut self) -> Result<(), ControlError> {
        if !self.batch_active {
            return Err(ControlError::InvalidArg);
        }
        self.engine.table.swap_in_place(&mut self.staged.table);
        let mut ti = 0;
        while ti < MAX_TABLES {
            core::mem::swap(&mut self.tables[ti], &mut self.staged.tables[ti]);
            ti += 1;
        }
        let mut si = 0;
        while si < MAX_SETS_REGISTRY {
            core::mem::swap(&mut self.sets[si], &mut self.staged.sets[si]);
            si += 1;
        }
        let mut hi = 0;
        while hi < MAX_RULE_HANDLES {
            core::mem::swap(&mut self.handles[hi], &mut self.staged.handles[hi]);
            hi += 1;
        }
        let mut ci = 0;
        while ci < MAX_COMPAT_CHAINS {
            core::mem::swap(
                &mut self.compat_chains[ci],
                &mut self.staged.compat_chains[ci],
            );
            ci += 1;
        }
        let mut ri = 0;
        while ri < MAX_COMPAT_RULES {
            core::mem::swap(
                &mut self.compat_rules[ri],
                &mut self.staged.compat_rules[ri],
            );
            ri += 1;
        }
        core::mem::swap(&mut self.next_handle, &mut self.staged.next_handle);
        self.batch_active = false;
        self.stats.batches_committed = self.stats.batches_committed.saturating_add(1);
        Ok(())
    }

    fn apply_new_table(
        &mut self,
        name: ObjName,
        family: u8,
        excl: bool,
    ) -> Result<(), ControlError> {
        let tables = if self.batch_active {
            &mut self.staged.tables
        } else {
            &mut self.tables
        };
        for slot in tables.iter() {
            if let Some(rec) = slot
                && rec.name == name
                && rec.family == family
            {
                return if excl {
                    Err(ControlError::AlreadyExists)
                } else {
                    Ok(())
                };
            }
        }
        for slot in tables.iter_mut() {
            if slot.is_none() {
                *slot = Some(TableRecord { name, family });
                return Ok(());
            }
        }
        Err(ControlError::NoSpace)
    }

    fn apply_del_table(&mut self, name: ObjName, family: u8) -> Result<(), ControlError> {
        let (table, tables, sets, handles, compat_chains, compat_rules) = if self.batch_active {
            (
                &mut self.staged.table,
                &mut self.staged.tables,
                &mut self.staged.sets,
                &mut self.staged.handles,
                &mut self.staged.compat_chains,
                &mut self.staged.compat_rules,
            )
        } else {
            (
                &mut self.engine.table,
                &mut self.tables,
                &mut self.sets,
                &mut self.handles,
                &mut self.compat_chains,
                &mut self.compat_rules,
            )
        };
        let mut found = false;
        let mut is_primary = false;
        for (idx, slot) in tables.iter_mut().enumerate() {
            if let Some(rec) = slot
                && rec.name == name
                && rec.family == family
            {
                *slot = None;
                found = true;
                is_primary = idx == 0;
                break;
            }
        }
        if !found {
            return Err(ControlError::NotFound);
        }
        let still_has_name = tables
            .iter()
            .any(|slot| slot.is_some_and(|r| r.name == name));
        if !still_has_name {
            for slot in sets.iter_mut() {
                if let Some(rec) = slot
                    && rec.table == name
                {
                    *slot = None;
                }
            }
            for slot in handles.iter_mut() {
                if let Some(rec) = slot
                    && rec.table == name
                {
                    *slot = None;
                }
            }
        }
        for slot in compat_chains.iter_mut() {
            if slot.is_some_and(|c| c.family == family && c.table == name) {
                *slot = None;
            }
        }
        for slot in compat_rules.iter_mut() {
            if slot.is_some_and(|r| r.family == family && r.table == name) {
                *slot = None;
            }
        }
        if is_primary {
            table.clear_in_place();
        }
        Ok(())
    }

    fn table_exists(tables: &[Option<TableRecord>; MAX_TABLES], name: ObjName) -> bool {
        tables
            .iter()
            .any(|slot| slot.is_some_and(|r| r.name == name))
    }

    fn apply_new_chain(
        &mut self,
        table_name: ObjName,
        chain_name: &[u8],
        hook: Option<Hook>,
        priority: i32,
        policy: Policy,
    ) -> Result<(), ControlError> {
        let (table, tables) = if self.batch_active {
            (&mut self.staged.table, &self.staged.tables)
        } else {
            (&mut self.engine.table, &self.tables)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        if table.find_chain_by_name(chain_name).is_some() {
            return Err(ControlError::AlreadyExists);
        }
        let name_str = core::str::from_utf8(chain_name).map_err(|_| ControlError::InvalidArg)?;
        table
            .add_chain_in_place(name_str, hook, priority, policy)
            .ok_or(ControlError::NoSpace)?;
        Ok(())
    }

    fn apply_del_chain(
        &mut self,
        table_name: ObjName,
        chain_name: &[u8],
    ) -> Result<(), ControlError> {
        let (table, tables, handles) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.handles,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.handles)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        let cidx = table
            .find_chain_by_name(chain_name)
            .ok_or(ControlError::NotFound)?;
        if table.is_chain_referenced(cidx) {
            return Err(ControlError::Busy);
        }
        if !table.remove_chain(cidx) {
            return Err(ControlError::NotFound);
        }
        for slot in handles.iter_mut() {
            if let Some(rec) = slot
                && rec.table == table_name
                && rec.chain_idx == cidx
            {
                *slot = None;
            }
        }
        Ok(())
    }

    fn apply_new_rule(
        &mut self,
        table_name: ObjName,
        chain_name: &[u8],
        handle: Option<u64>,
        rule: Rule<4>,
    ) -> Result<(), ControlError> {
        let assigned = match handle {
            Some(h) => {
                if h == 0 {
                    return Err(ControlError::InvalidArg);
                }
                h
            }
            None => {
                let next_ref = if self.batch_active {
                    &mut self.staged.next_handle
                } else {
                    &mut self.next_handle
                };
                let h = *next_ref;
                *next_ref = h.saturating_add(1);
                h
            }
        };

        let (table, tables, handles) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.handles,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.handles)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        let cidx = table
            .find_chain_by_name(chain_name)
            .ok_or(ControlError::NotFound)?;
        let free_slot = handles
            .iter()
            .position(|s| s.is_none())
            .ok_or(ControlError::NoSpace)?;
        let ridx = table
            .chain_mut(cidx)
            .and_then(|c| c.add_rule(rule))
            .ok_or(ControlError::NoSpace)?;
        handles[free_slot] = Some(RuleHandleRecord {
            table: table_name,
            chain_idx: cidx,
            rule_idx: ridx,
            handle: assigned,
        });
        Ok(())
    }

    fn apply_del_rule(&mut self, table_name: ObjName, handle: u64) -> Result<(), ControlError> {
        let (table, tables, handles) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.handles,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.handles)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        for slot in handles.iter_mut() {
            if let Some(rec) = *slot
                && rec.table == table_name
                && rec.handle == handle
            {
                if let Some(ch) = table.chain_mut(rec.chain_idx) {
                    let _ = ch.remove_rule(rec.rule_idx);
                }
                *slot = None;
                return Ok(());
            }
        }
        Err(ControlError::NotFound)
    }

    /// Returns the number of tracked per-family (`IPv4`/`IPv6`) compat chains.
    pub fn compat_chain_count(&self) -> usize {
        self.compat_chains.iter().filter(|s| s.is_some()).count()
    }

    /// Returns the compiled rule stored for `(family, table_name, handle)`, if present.
    pub fn compat_rule(&self, family: u8, table_name: &[u8], handle: u64) -> Option<CompiledRule> {
        let tname = ObjName::from_bytes(table_name)?;
        self.compat_rules.iter().find_map(|s| {
            let r = (*s)?;
            (r.family == family && r.table == tname && r.handle == handle).then_some(r.compiled)
        })
    }

    /// Returns `(hook, priority, policy)` for a tracked per-family compat chain.
    pub fn compat_chain_meta(
        &self,
        family: u8,
        table_name: &[u8],
        chain_name: &[u8],
    ) -> Option<(Option<Hook>, i32, Policy)> {
        let tname = ObjName::from_bytes(table_name)?;
        let cname = ObjName::from_bytes(chain_name)?;
        self.compat_chains.iter().find_map(|s| {
            let c = (*s)?;
            (c.family == family && c.table == tname && c.name == cname)
                .then_some((c.hook, c.priority, c.policy))
        })
    }

    fn apply_compat_new_chain(
        &mut self,
        family: u8,
        table_name: ObjName,
        chain_name: &[u8],
        hook: Option<Hook>,
        priority: i32,
        policy: Policy,
    ) -> Result<(), ControlError> {
        let cname = ObjName::from_bytes(chain_name).ok_or(ControlError::InvalidArg)?;
        let (tables, chains) = if self.batch_active {
            (&self.staged.tables, &mut self.staged.compat_chains)
        } else {
            (&self.tables, &mut self.compat_chains)
        };
        if !tables
            .iter()
            .any(|s| s.is_some_and(|r| r.name == table_name && r.family == family))
        {
            return Err(ControlError::NotFound);
        }
        if chains.iter().any(|s| {
            s.is_some_and(|c| c.family == family && c.table == table_name && c.name == cname)
        }) {
            return Err(ControlError::AlreadyExists);
        }
        for slot in chains.iter_mut() {
            if slot.is_none() {
                *slot = Some(CompatChainRecord {
                    family,
                    table: table_name,
                    name: cname,
                    hook,
                    priority,
                    policy,
                });
                return Ok(());
            }
        }
        Err(ControlError::NoSpace)
    }

    fn apply_compat_del_chain(
        &mut self,
        family: u8,
        table_name: ObjName,
        chain_name: &[u8],
    ) -> Result<(), ControlError> {
        let cname = ObjName::from_bytes(chain_name).ok_or(ControlError::InvalidArg)?;
        let (chains, rules) = if self.batch_active {
            (
                &mut self.staged.compat_chains,
                &mut self.staged.compat_rules,
            )
        } else {
            (&mut self.compat_chains, &mut self.compat_rules)
        };
        let mut found = false;
        for slot in chains.iter_mut() {
            if slot.is_some_and(|c| c.family == family && c.table == table_name && c.name == cname)
            {
                *slot = None;
                found = true;
                break;
            }
        }
        if !found {
            return Err(ControlError::NotFound);
        }
        for slot in rules.iter_mut() {
            if slot.is_some_and(|r| r.family == family && r.table == table_name && r.chain == cname)
            {
                *slot = None;
            }
        }
        Ok(())
    }

    fn apply_compat_new_rule(
        &mut self,
        family: u8,
        table_name: ObjName,
        chain_name: &[u8],
        handle: Option<u64>,
        compiled: CompiledRule,
    ) -> Result<(), ControlError> {
        let cname = ObjName::from_bytes(chain_name).ok_or(ControlError::InvalidArg)?;
        let assigned = self.alloc_handle(handle)?;
        let (chains, rules) = if self.batch_active {
            (&self.staged.compat_chains, &mut self.staged.compat_rules)
        } else {
            (&self.compat_chains, &mut self.compat_rules)
        };
        if !chains.iter().any(|s| {
            s.is_some_and(|c| c.family == family && c.table == table_name && c.name == cname)
        }) {
            return Err(ControlError::NotFound);
        }
        for slot in rules.iter_mut() {
            if slot.is_none() {
                *slot = Some(CompatRuleRecord {
                    family,
                    table: table_name,
                    chain: cname,
                    handle: assigned,
                    compiled,
                });
                return Ok(());
            }
        }
        Err(ControlError::NoSpace)
    }

    fn apply_compat_del_rule(
        &mut self,
        family: u8,
        table_name: ObjName,
        chain_name: Option<&[u8]>,
        handle: Option<u64>,
    ) -> Result<(), ControlError> {
        let rules = if self.batch_active {
            &mut self.staged.compat_rules
        } else {
            &mut self.compat_rules
        };
        if let Some(h) = handle {
            for slot in rules.iter_mut() {
                if slot
                    .is_some_and(|r| r.family == family && r.table == table_name && r.handle == h)
                {
                    *slot = None;
                    return Ok(());
                }
            }
            return Err(ControlError::NotFound);
        }
        let cname = chain_name
            .and_then(ObjName::from_bytes)
            .ok_or(ControlError::InvalidArg)?;
        for slot in rules.iter_mut() {
            if slot.is_some_and(|r| r.family == family && r.table == table_name && r.chain == cname)
            {
                *slot = None;
            }
        }
        Ok(())
    }

    fn apply_new_set(
        &mut self,
        table_name: ObjName,
        set_name: ObjName,
    ) -> Result<(), ControlError> {
        let (table, tables, sets) = if self.batch_active {
            (
                &mut self.staged.table,
                &self.staged.tables,
                &mut self.staged.sets,
            )
        } else {
            (&mut self.engine.table, &self.tables, &mut self.sets)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        for slot in sets.iter() {
            if let Some(rec) = slot
                && rec.table == table_name
                && rec.name == set_name
            {
                return Err(ControlError::AlreadyExists);
            }
        }
        let free_slot = sets
            .iter()
            .position(|s| s.is_none())
            .ok_or(ControlError::NoSpace)?;
        let table_set_idx = table.add_set(IpSet::new()).ok_or(ControlError::NoSpace)?;
        sets[free_slot] = Some(SetRecord {
            table: table_name,
            name: set_name,
            table_set_idx,
        });
        Ok(())
    }

    fn apply_del_set(
        &mut self,
        table_name: ObjName,
        set_name: ObjName,
    ) -> Result<(), ControlError> {
        let (tables, sets) = if self.batch_active {
            (&self.staged.tables, &mut self.staged.sets)
        } else {
            (&self.tables, &mut self.sets)
        };
        if !Self::table_exists(tables, table_name) {
            return Err(ControlError::NotFound);
        }
        for slot in sets.iter_mut() {
            if let Some(rec) = slot
                && rec.table == table_name
                && rec.name == set_name
            {
                let _ = rec.table_set_idx;
                *slot = None;
                return Ok(());
            }
        }
        Err(ControlError::NotFound)
    }

    /// Handles `NFT_MSG_GETTABLE` / `NFT_MSG_GETCHAIN` queries emitting real
    /// `NEWTABLE` / `NEWCHAIN` records (or `-ENOENT` on non-dump miss).
    fn try_handle_query(
        &mut self,
        msg: &[u8],
        max_replies: usize,
        emit: &mut impl FnMut(&[u8]),
    ) -> Option<usize> {
        let hdr = NlMsgHdr::parse(msg).ok()?;
        if hdr.subsystem() == NFNL_SUBSYS_NFT_COMPAT && hdr.cmd() == NFNL_MSG_COMPAT_GET {
            return Some(self.handle_compat_get(hdr, msg, max_replies, emit));
        }
        if hdr.subsystem() != NFNL_SUBSYS_NFTABLES {
            return None;
        }
        let parsed = parse_nft_message(msg).ok()?;
        let is_dump = (hdr.flags & NLM_F_DUMP) == NLM_F_DUMP;
        let fam = parsed.nfgen.family;
        let mut emitted = 0usize;
        let mut out = [0u8; 160];
        let mut err_buf = [0u8; NLMSG_ERROR_LEN];
        match parsed.msg_type {
            NftMsgType::GetTable => {
                let mut found = false;
                for slot in self.tables.iter().flatten() {
                    if emitted >= max_replies {
                        break;
                    }
                    if fam != NFPROTO_UNSPEC && slot.family != fam {
                        continue;
                    }
                    if !is_dump
                        && parsed
                            .table_name
                            .is_some_and(|want| &slot.name.buf[..slot.name.len] != want)
                    {
                        continue;
                    }
                    let flags = if is_dump { NLM_F_MULTI } else { 0 };
                    let mut z = [0u8; MAX_OBJ_NAME + 1];
                    z[..slot.name.len].copy_from_slice(&slot.name.buf[..slot.name.len]);
                    if let Ok(mut b) = NftMsgBuilder::start(
                        &mut out,
                        NftMsgType::NewTable,
                        slot.family,
                        flags,
                        hdr.seq,
                        hdr.pid,
                    ) && b.put_attr(NFTA_TABLE_NAME, &z[..slot.name.len + 1]).is_ok()
                    {
                        let n = b.finish();
                        emit(&out[..n]);
                        emitted += 1;
                        found = true;
                    }
                    if !is_dump && found {
                        break;
                    }
                }
                if is_dump && emitted < max_replies {
                    let n = encode_nlmsg_done(hdr, &mut err_buf);
                    emit(&err_buf[..n]);
                    emitted += 1;
                } else if !is_dump && !found && emitted < max_replies {
                    let n = encode_nlmsg_error(hdr, -errno::ENOENT, &mut err_buf);
                    emit(&err_buf[..n]);
                    emitted += 1;
                }
                Some(emitted)
            }
            NftMsgType::GetChain => {
                let mut found = false;
                for slot in self.compat_chains.iter().flatten() {
                    if emitted >= max_replies {
                        break;
                    }
                    if fam != NFPROTO_UNSPEC && slot.family != fam {
                        continue;
                    }
                    if parsed
                        .table_name
                        .is_some_and(|want| &slot.table.buf[..slot.table.len] != want)
                    {
                        continue;
                    }
                    if !is_dump
                        && parsed
                            .chain_name
                            .is_some_and(|want| &slot.name.buf[..slot.name.len] != want)
                    {
                        continue;
                    }
                    let mut tz = [0u8; MAX_OBJ_NAME + 1];
                    tz[..slot.table.len].copy_from_slice(&slot.table.buf[..slot.table.len]);
                    let mut cz = [0u8; MAX_OBJ_NAME + 1];
                    cz[..slot.name.len].copy_from_slice(&slot.name.buf[..slot.name.len]);
                    let flags = if is_dump { NLM_F_MULTI } else { 0 };
                    if let Ok(mut b) = NftMsgBuilder::start(
                        &mut out,
                        NftMsgType::NewChain,
                        slot.family,
                        flags,
                        hdr.seq,
                        hdr.pid,
                    ) && b
                        .put_attr(NFTA_CHAIN_TABLE, &tz[..slot.table.len + 1])
                        .is_ok()
                        && b.put_attr(NFTA_CHAIN_NAME, &cz[..slot.name.len + 1])
                            .is_ok()
                    {
                        let mut hook_ok = true;
                        if let Some(h) = slot.hook {
                            let mut hbuf = [0u8; 16];
                            let hnum = (h as u32).to_be_bytes();
                            let hpri = slot.priority.to_be_bytes();
                            hbuf[0..2].copy_from_slice(&8u16.to_ne_bytes());
                            hbuf[2..4].copy_from_slice(&NFTA_HOOK_HOOKNUM.to_ne_bytes());
                            hbuf[4..8].copy_from_slice(&hnum);
                            hbuf[8..10].copy_from_slice(&8u16.to_ne_bytes());
                            hbuf[10..12].copy_from_slice(&NFTA_HOOK_PRIORITY.to_ne_bytes());
                            hbuf[12..16].copy_from_slice(&hpri);
                            let pval = match slot.policy {
                                Policy::Drop => 0u32,
                                Policy::Accept => 1u32,
                            };
                            hook_ok = b.put_attr(NFTA_CHAIN_HOOK | NLA_F_NESTED, &hbuf).is_ok()
                                && b.put_attr(NFTA_CHAIN_POLICY, &pval.to_be_bytes()).is_ok();
                        }
                        if hook_ok {
                            let n = b.finish();
                            emit(&out[..n]);
                            emitted += 1;
                            found = true;
                        }
                    }
                    if !is_dump && found {
                        break;
                    }
                }
                if is_dump && emitted < max_replies {
                    let n = encode_nlmsg_done(hdr, &mut err_buf);
                    emit(&err_buf[..n]);
                    emitted += 1;
                } else if !is_dump && !found && emitted < max_replies {
                    let n = encode_nlmsg_error(hdr, -errno::ENOENT, &mut err_buf);
                    emit(&err_buf[..n]);
                    emitted += 1;
                }
                Some(emitted)
            }
            _ => None,
        }
    }

    /// Handles `NFNL_SUBSYS_NFT_COMPAT | NFNL_MSG_COMPAT_GET` queries from
    /// `xtables-nft-multi`, replying with the queried revision only for
    /// allowlisted matches/targets and failing closed with `-ENOENT`/`-EINVAL`.
    fn handle_compat_get(
        &self,
        hdr: NlMsgHdr,
        msg: &[u8],
        max_replies: usize,
        emit: &mut impl FnMut(&[u8]),
    ) -> usize {
        if max_replies == 0 {
            return 0;
        }
        let mut err_buf = [0u8; NLMSG_ERROR_LEN];
        let body = &msg[NLMSG_HDRLEN..];
        let Ok(nfgen) = NfGenMsg::parse(body) else {
            let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
            emit(&err_buf[..n]);
            return 1;
        };
        let mut name: Option<&[u8]> = None;
        let mut rev: Option<u32> = None;
        let mut compat_type: Option<u32> = None;
        for attr_res in NlAttrIter::new(&body[NFGENMSG_LEN..]) {
            let Ok(attr) = attr_res else {
                let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
                emit(&err_buf[..n]);
                return 1;
            };
            match attr.attr_type() {
                NFTA_COMPAT_NAME => name = Some(attr.as_cstr_bytes()),
                NFTA_COMPAT_REV => {
                    let Ok(v) = attr.as_be_u32() else {
                        let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
                        emit(&err_buf[..n]);
                        return 1;
                    };
                    rev = Some(v);
                }
                NFTA_COMPAT_TYPE => {
                    let Ok(v) = attr.as_be_u32() else {
                        let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
                        emit(&err_buf[..n]);
                        return 1;
                    };
                    compat_type = Some(v);
                }
                _ => {}
            }
        }
        let (Some(name), Some(rev), Some(compat_type)) = (name, rev, compat_type) else {
            let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
            emit(&err_buf[..n]);
            return 1;
        };
        if name.is_empty() || name.len() > MAX_OBJ_NAME || compat_type > 1 {
            let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
            emit(&err_buf[..n]);
            return 1;
        }
        let supported = if compat_type == 0 {
            crate::expr::is_supported_xt_match(name)
        } else {
            crate::expr::is_supported_xt_target(name)
        };
        // Bounded revision check matching xtables-nft-multi match/target revisions.
        if !supported || rev > 5 {
            let n = encode_nlmsg_error(hdr, -errno::ENOENT, &mut err_buf);
            emit(&err_buf[..n]);
            return 1;
        }
        let mut out = [0u8; 128];
        let mut pos = NLMSG_HDRLEN + NFGENMSG_LEN;
        let name_len = 4 + name.len() + 1;
        let Ok(name_aligned) = crate::netlink::nla_align4(name_len) else {
            let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
            emit(&err_buf[..n]);
            return 1;
        };
        if pos + name_aligned + 16 > out.len() {
            let n = encode_nlmsg_error(hdr, -errno::EINVAL, &mut err_buf);
            emit(&err_buf[..n]);
            return 1;
        }
        out[pos..pos + 2].copy_from_slice(&(name_len as u16).to_ne_bytes());
        out[pos + 2..pos + 4].copy_from_slice(&NFTA_COMPAT_NAME.to_ne_bytes());
        out[pos + 4..pos + 4 + name.len()].copy_from_slice(name);
        out[pos + 4 + name.len()] = 0;
        pos += name_aligned;

        out[pos..pos + 2].copy_from_slice(&8u16.to_ne_bytes());
        out[pos + 2..pos + 4]
            .copy_from_slice(&(NFTA_COMPAT_REV | NLA_F_NET_BYTEORDER).to_ne_bytes());
        out[pos + 4..pos + 8].copy_from_slice(&rev.to_be_bytes());
        pos += 8;

        out[pos..pos + 2].copy_from_slice(&8u16.to_ne_bytes());
        out[pos + 2..pos + 4]
            .copy_from_slice(&(NFTA_COMPAT_TYPE | NLA_F_NET_BYTEORDER).to_ne_bytes());
        out[pos + 4..pos + 8].copy_from_slice(&compat_type.to_be_bytes());
        pos += 8;

        let rhdr = NlMsgHdr {
            len: pos as u32,
            msg_type: ((NFNL_SUBSYS_NFT_COMPAT as u16) << 8) | (NFNL_MSG_COMPAT_GET as u16),
            flags: 0,
            seq: hdr.seq,
            pid: hdr.pid,
        };
        let _ = rhdr.encode(&mut out);
        let _ = nfgen.encode(&mut out[NLMSG_HDRLEN..]);
        emit(&out[..pos]);
        1
    }

    /// Returns the number of registered tables (active or staged).
    pub fn table_count(&self) -> usize {
        let tables = if self.batch_active {
            &self.staged.tables
        } else {
            &self.tables
        };
        tables.iter().filter(|s| s.is_some()).count()
    }
}

/// Encodes a standard `NLMSG_ERROR` ACK (`errno == 0`) or error reply frame.
pub fn encode_nlmsg_error(req: NlMsgHdr, errno: i32, out: &mut [u8; NLMSG_ERROR_LEN]) -> usize {
    let hdr = NlMsgHdr {
        len: NLMSG_ERROR_LEN as u32,
        msg_type: NLMSG_ERROR,
        flags: 0,
        seq: req.seq,
        pid: req.pid,
    };
    let _ = hdr.encode(out);
    out[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].copy_from_slice(&errno.to_ne_bytes());
    let _ = req.encode(&mut out[NLMSG_HDRLEN + 4..]);
    NLMSG_ERROR_LEN
}

/// Encodes an `NLMSG_DONE` multipart dump terminator (`20` bytes).
pub fn encode_nlmsg_done(req: NlMsgHdr, out: &mut [u8; NLMSG_ERROR_LEN]) -> usize {
    let hdr = NlMsgHdr {
        len: (NLMSG_HDRLEN + 4) as u32,
        msg_type: NLMSG_DONE,
        flags: NLM_F_MULTI,
        seq: req.seq,
        pid: req.pid,
    };
    let _ = hdr.encode(out);
    out[NLMSG_HDRLEN..NLMSG_HDRLEN + 4].copy_from_slice(&0i32.to_ne_bytes());
    NLMSG_HDRLEN + 4
}

/// Encodes an `NFNL_MSG_BATCH_BEGIN` or `NFNL_MSG_BATCH_END` framing message.
pub fn encode_batch_msg(
    batch_cmd: u16,
    seq: u32,
    pid: u32,
    out: &mut [u8],
) -> Result<usize, NetlinkError> {
    if out.len() < NLMSG_HDRLEN + NFGENMSG_LEN {
        return Err(NetlinkError::BufferTooSmall);
    }
    let hdr = NlMsgHdr {
        len: (NLMSG_HDRLEN + NFGENMSG_LEN) as u32,
        msg_type: ((NFNL_SUBSYS_NONE as u16) << 8) | (batch_cmd & 0xFF),
        flags: NLM_F_REQUEST | NLM_F_ACK,
        seq,
        pid,
    };
    hdr.encode(out)?;
    let nfgen = NfGenMsg {
        family: 0,
        version: 0,
        res_id: NFNL_SUBSYS_NFTABLES as u16,
    };
    nfgen.encode(&mut out[NLMSG_HDRLEN..])?;
    Ok(NLMSG_HDRLEN + NFGENMSG_LEN)
}

/// Returns `true` if `len` is within the bounded netlink datagram limit.
#[inline]
pub const fn validate_nlmsg_len(len: usize) -> bool {
    len <= MAX_NLMSG_BYTES
}

/// Returns `true` if `hdr` represents an `NFNL_MSG_BATCH_BEGIN` framing message.
#[inline]
pub const fn is_batch_begin(hdr: NlMsgHdr) -> bool {
    hdr.subsystem() == NFNL_SUBSYS_NONE && (hdr.cmd() as u16) == NFNL_MSG_BATCH_BEGIN
}

/// Live packet-filtering counters accumulated by firewall hooks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FirewallStats {
    /// Accepted ingress packets.
    pub rx_accepted: u64,
    /// Dropped ingress packets (policy, `rpfilter`, conntrack quota, or malformed).
    pub rx_dropped: u64,
    /// Ingress packets dropped because header parsing failed.
    pub rx_malformed: u64,
    /// Accepted forwarded packets.
    pub fwd_accepted: u64,
    /// Dropped forwarded packets.
    pub fwd_dropped: u64,
    /// Accepted egress/postrouting packets.
    pub tx_accepted: u64,
    /// Dropped egress/postrouting packets.
    pub tx_dropped: u64,
    /// Control-plane `NETLINK_NETFILTER` statistics.
    pub control: ControlStats,
    /// Connection tracking statistics.
    pub conntrack: crate::conntrack::CtStats,
}

/// Fail-closed drop decision for unparseable or invalid interface names.
pub const fn fail_closed_drop(
    parse_error: Option<crate::packet::PacketError>,
) -> crate::firewall::FirewallDecision {
    crate::firewall::FirewallDecision {
        verdict: crate::rules::EvalVerdict::Drop,
        ct_state: crate::conntrack::CtState::Invalid,
        nat: None,
        dir: crate::nat::CtDir::Original,
        malformed: parse_error.is_some(),
        parse_error,
        rpfilter: crate::rpfilter::RpFilterResult::Pass,
        ct_error: None,
        nat_error: None,
        loop_or_depth_exceeded: false,
    }
}

/// Stateful firewall engine bundled with live packet counters and lazy init flag.
pub struct LiveFirewall {
    /// Underlying `nftables` control plane and packet engine.
    pub ctrl: NftControlPlane,
    initialized: bool,
    rx_accepted: u64,
    rx_dropped: u64,
    rx_malformed: u64,
    fwd_accepted: u64,
    fwd_dropped: u64,
    tx_accepted: u64,
    tx_dropped: u64,
}

impl LiveFirewall {
    /// Creates an uninitialized firewall suitable for static `.bss` storage.
    pub const fn new_const() -> Self {
        Self {
            ctrl: NftControlPlane::new_empty(),
            initialized: false,
            rx_accepted: 0,
            rx_dropped: 0,
            rx_malformed: 0,
            fwd_accepted: 0,
            fwd_dropped: 0,
            tx_accepted: 0,
            tx_dropped: 0,
        }
    }

    /// Lazily installs the default Cyrene policy table.
    pub fn ensure_init(&mut self) {
        if !self.initialized {
            self.ctrl.init_cyrene_in_place();
            self.initialized = true;
        }
    }

    /// Evaluates an ingress packet and updates RX counters.
    pub fn filter_ingress(
        &mut self,
        in_if: &str,
        pkt: &[u8],
        now_ms: u64,
    ) -> crate::firewall::FirewallDecision {
        let Some(if_name) = crate::packet::IfName::from_name(in_if) else {
            self.rx_dropped = self.rx_dropped.saturating_add(1);
            self.rx_malformed = self.rx_malformed.saturating_add(1);
            return fail_closed_drop(Some(crate::packet::PacketError::Truncated));
        };
        let d = self.ctrl.engine.process_packet_bytes(
            Hook::Input,
            if_name,
            crate::packet::IfName::EMPTY,
            pkt,
            now_ms,
        );
        if d.malformed {
            self.rx_malformed = self.rx_malformed.saturating_add(1);
        }
        if d.verdict == crate::rules::EvalVerdict::Accept {
            self.rx_accepted = self.rx_accepted.saturating_add(1);
        } else {
            self.rx_dropped = self.rx_dropped.saturating_add(1);
        }
        d
    }

    /// Evaluates a forwarded packet and updates forward counters.
    pub fn filter_forward(
        &mut self,
        in_if: &str,
        out_if: &str,
        pkt: &[u8],
        now_ms: u64,
    ) -> crate::firewall::FirewallDecision {
        let (Some(i), Some(o)) = (
            crate::packet::IfName::from_name(in_if),
            crate::packet::IfName::from_name(out_if),
        ) else {
            self.fwd_dropped = self.fwd_dropped.saturating_add(1);
            return fail_closed_drop(Some(crate::packet::PacketError::Truncated));
        };
        let d = self
            .ctrl
            .engine
            .process_packet_bytes(Hook::Forward, i, o, pkt, now_ms);
        if d.verdict == crate::rules::EvalVerdict::Accept {
            self.fwd_accepted = self.fwd_accepted.saturating_add(1);
        } else {
            self.fwd_dropped = self.fwd_dropped.saturating_add(1);
        }
        d
    }

    /// Evaluates an egress packet and updates TX counters.
    pub fn filter_egress(
        &mut self,
        out_if: &str,
        pkt: &[u8],
        now_ms: u64,
    ) -> crate::firewall::FirewallDecision {
        let Some(o) = crate::packet::IfName::from_name(out_if) else {
            self.tx_dropped = self.tx_dropped.saturating_add(1);
            return fail_closed_drop(Some(crate::packet::PacketError::Truncated));
        };
        let d = self.ctrl.engine.process_packet_bytes(
            Hook::Output,
            crate::packet::IfName::EMPTY,
            o,
            pkt,
            now_ms,
        );
        if d.verdict == crate::rules::EvalVerdict::Accept {
            self.tx_accepted = self.tx_accepted.saturating_add(1);
        } else {
            self.tx_dropped = self.tx_dropped.saturating_add(1);
        }
        d
    }

    /// Evaluates a postrouting packet with in-place NAT rewrite and updates TX counters.
    pub fn filter_postrouting(
        &mut self,
        in_if: &str,
        out_if: &str,
        pkt: &mut [u8],
        now_ms: u64,
    ) -> crate::firewall::FirewallDecision {
        let (Some(i), Some(o)) = (
            crate::packet::IfName::from_name(in_if),
            crate::packet::IfName::from_name(out_if),
        ) else {
            self.tx_dropped = self.tx_dropped.saturating_add(1);
            return fail_closed_drop(Some(crate::packet::PacketError::Truncated));
        };
        let d = self
            .ctrl
            .engine
            .process_and_rewrite(Hook::Postrouting, i, o, pkt, now_ms);
        if d.verdict == crate::rules::EvalVerdict::Accept {
            self.tx_accepted = self.tx_accepted.saturating_add(1);
        } else {
            self.tx_dropped = self.tx_dropped.saturating_add(1);
        }
        d
    }

    /// Appends an `Accept` rule for inbound TCP traffic on `in_if:dst_port`.
    pub fn allow_input_tcp_port(&mut self, in_if: &str, dst_port: u16) -> bool {
        let Some(pat) = crate::rules::IfPattern::from_str(in_if) else {
            return false;
        };
        let Some(idx) = self.ctrl.engine.table.find_chain_by_name(b"input") else {
            return false;
        };
        let Some(input) = self.ctrl.engine.table.chain_mut(idx) else {
            return false;
        };
        input
            .add_rule(Rule::new(Verdict::Accept).with_matches(&[
                crate::rules::Match::InIf(pat),
                crate::rules::Match::Proto(crate::packet::L4Proto::Tcp),
                crate::rules::Match::DstPort(crate::rules::PortRange::exact(dst_port)),
            ]))
            .is_some()
    }

    /// Copies up to `out.len()` active route entries for `RTM_GETROUTE` dumps.
    pub fn snapshot_routes(&self, out: &mut [Option<crate::rpfilter::RouteEntry>]) -> usize {
        self.ctrl.engine.routes.copy_routes(out)
    }

    /// Returns a consistent snapshot of packet, control, and conntrack statistics.
    pub fn stats(&self) -> FirewallStats {
        FirewallStats {
            rx_accepted: self.rx_accepted,
            rx_dropped: self.rx_dropped,
            rx_malformed: self.rx_malformed,
            fwd_accepted: self.fwd_accepted,
            fwd_dropped: self.fwd_dropped,
            tx_accepted: self.tx_accepted,
            tx_dropped: self.tx_dropped,
            control: self.ctrl.stats(),
            conntrack: self.ctrl.engine.conntrack.stats(),
        }
    }

    /// Handles a netlink message, updates per-socket `batch_owner` state, and returns encoded reply length.
    pub fn handle_socket_msg(
        &mut self,
        msg: &[u8],
        reply: &mut [u8; NLMSG_ERROR_LEN],
        batch_owner: &mut bool,
    ) -> usize {
        let res = self.ctrl.handle_netlink_msg(msg, reply);
        if let Ok(hdr) = NlMsgHdr::parse(msg) {
            if is_batch_begin(hdr) && res.is_ok() {
                *batch_owner = true;
            } else if is_batch_end(hdr) && res.is_ok() {
                *batch_owner = false;
            }
        }
        res.unwrap_or(NLMSG_ERROR_LEN)
    }

    /// Processes one or more 4-byte-aligned concatenated netlink messages in a
    /// single send buffer, pushing each encoded reply slice via `emit`.
    pub fn handle_socket_batch(
        &mut self,
        buf: &[u8],
        max_replies: usize,
        batch_owner: &mut bool,
        mut emit: impl FnMut(&[u8]),
    ) {
        let mut off = 0usize;
        let mut emitted = 0usize;
        while off < buf.len() && emitted < max_replies {
            let rem = &buf[off..];
            let mut reply = [0u8; NLMSG_ERROR_LEN];
            let Ok(hdr) = NlMsgHdr::parse(rem) else {
                let n = self.handle_socket_msg(rem, &mut reply, batch_owner);
                emit(&reply[..n]);
                break;
            };
            let msg_len = hdr.len as usize;
            if msg_len < NLMSG_HDRLEN || msg_len > rem.len() {
                let n = self.handle_socket_msg(rem, &mut reply, batch_owner);
                emit(&reply[..n]);
                break;
            }
            if let Some(cnt) = self.ctrl.try_handle_query(
                &rem[..msg_len],
                max_replies.saturating_sub(emitted),
                &mut emit,
            ) {
                emitted = emitted.saturating_add(cnt);
            } else {
                let n = self.handle_socket_msg(&rem[..msg_len], &mut reply, batch_owner);
                emit(&reply[..n]);
                emitted = emitted.saturating_add(1);
            }
            let Ok(aligned) = crate::netlink::nla_align4(msg_len) else {
                break;
            };
            if aligned == 0 || aligned > rem.len() {
                break;
            }
            off = off.saturating_add(aligned);
        }
    }
}

/// Returns `true` if `hdr` represents an `NFNL_MSG_BATCH_END` framing message.
#[inline]
pub const fn is_batch_end(hdr: NlMsgHdr) -> bool {
    hdr.subsystem() == NFNL_SUBSYS_NONE && (hdr.cmd() as u16) == NFNL_MSG_BATCH_END
}

// Keep unused-constant check clean when building lib without tests.
const _: () = {
    let _ = ObjName::EMPTY;
    let _ = NLM_F_CREATE;
    let _ = MAX_PENDING_REPLIES;
};
