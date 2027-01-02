//! Thin kernel wrapper around [`net_fw::vnet::VnetTable`] providing
//! virtual network device (`tun`/`tap`/`veth`/`bridge`) state and ABI hooks for
//! Tailscale, Firecracker, and container sandboxes (`DAB-245`).

#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::fs::open_file::FileCtx;
use crate::net::sops::{RecvFlags, SendFlags, SocketOps};
use crate::net::{AF_NETLINK, SOCK_RAW, SockAddr, SockAddrNl};
use crate::sync::SpinLock;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::{future::Future, pin::Pin};
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::memory::address::UA;
use net_fw::packet::IfName;
use net_fw::vnet::{CarrierState, VnetError, VnetIf, VnetKind, VnetTable};
pub use net_msg::netlink::{
    DEFAULT_NL_RX_CAP, NetlinkErrKind, NetlinkRxQueue, NlAddr, netlink_errno,
};

pub(crate) async fn recv_nl_queue(
    q: &KernelNlRxQueue,
    buf: UA,
    count: usize,
    flags: RecvFlags,
    peer: Option<SockAddr>,
) -> Result<(usize, Option<SockAddr>)> {
    let (msg, copy_len, ret_len) = q
        .recv_front(
            count,
            flags.contains(RecvFlags::MSG_PEEK),
            flags.contains(RecvFlags::MSG_TRUNC),
        )
        .ok_or(KernelError::TryAgain)?;
    if copy_len > 0 {
        crate::memory::uaccess::copy_to_user_slice(&msg[..copy_len], buf).await?;
    }
    Ok((ret_len, peer))
}

/// Kernel-instantiated bounded wakeable netlink RX queue.
pub(crate) type KernelNlRxQueue = NetlinkRxQueue<crate::arch::ArchImpl>;

/// Maximum virtual interfaces tracked in the kernel registry.
pub const MAX_VNET_IFS: usize = 16;
/// Maximum bridge port attachments tracked in the kernel registry.
pub const MAX_BRIDGE_PORTS: usize = 8;
/// Maximum Layer-2 bridge FDB entries tracked in the kernel registry.
pub const MAX_BRIDGE_FDB: usize = 32;

// Stored directly in `.bss` to avoid staging large structs on constrained kernel stacks.
static VNET_TABLE: SpinLock<VnetTable<MAX_VNET_IFS, MAX_BRIDGE_PORTS, MAX_BRIDGE_FDB>> =
    SpinLock::new(VnetTable::new());

const fn map_vnet_err(err: VnetError) -> KernelError {
    match err {
        VnetError::InvalidArg => KernelError::InvalidValue,
        VnetError::PermissionDenied => KernelError::NotPermitted,
        VnetError::NotFound => KernelError::Fs(FsError::NotFound),
        VnetError::AlreadyExists => KernelError::Fs(FsError::AlreadyExists),
        VnetError::Busy => KernelError::Fs(FsError::Busy),
        VnetError::NoSpace => KernelError::NoSpace,
    }
}

/// Opens or creates a `TUN`/`TAP` virtual interface (`TUNSETIFF`).
pub fn open_tun_tap(name: &[u8], flags: u16, uid: u32, gid: u32, cap: bool) -> Result<u32> {
    VNET_TABLE
        .lock_save_irq()
        .open_tun_tap(name, flags, uid, gid, cap)
        .map_err(map_vnet_err)
}

/// Creates a paired `veth` interface tuple `(a_ifindex, b_ifindex)`.
pub fn create_veth_pair(a: &[u8], b: &[u8], cap: bool) -> Result<(u32, u32)> {
    VNET_TABLE
        .lock_save_irq()
        .create_veth_pair(a, b, cap)
        .map_err(map_vnet_err)
}

/// Creates a software Layer-2 bridge interface.
pub fn create_bridge(name: &[u8], cap: bool) -> Result<u32> {
    VNET_TABLE
        .lock_save_irq()
        .create_bridge(name, cap)
        .map_err(map_vnet_err)
}

/// Attaches a `Tap` or `Veth` interface as a port on a bridge.
pub fn bridge_add_port(bridge: u32, port: u32, cap: bool) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .bridge_add_port(bridge, port, cap)
        .map_err(map_vnet_err)
}

/// Updates an interface's administrative `IFF_UP` state (updating `veth` peer carrier).
pub fn set_admin_up(ifindex: u32, up: bool, cap: bool) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .set_admin_up(ifindex, up, cap)
        .map_err(map_vnet_err)
}

/// Looks up a virtual interface by name.
pub fn get_by_name(name: &str) -> Option<VnetIf> {
    VNET_TABLE
        .lock_save_irq()
        .get_by_name(IfName::from_name(name)?)
}

/// Deletes a virtual interface (and any paired `veth` peer / bridge attachments).
pub fn delete_if(ifindex: u32, cap: bool) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .delete_if(ifindex, cap)
        .map_err(map_vnet_err)
}

use net_msg::rtnetlink::{
    ARPHRD_ETHER, ARPHRD_LOOPBACK, ARPHRD_NONE, DelLinkTarget, IF_OPER_DOWN,
    IF_OPER_LOWERLAYERDOWN, IF_OPER_UNKNOWN, IF_OPER_UP, IFA_F_PERMANENT, IFF_BROADCAST,
    IFF_LOWER_UP, IFF_MULTICAST, IFF_RUNNING, IFF_UP, Ipv4AddrSpec, Ipv4RouteSpec, LinkSpec,
    NLM_F_ACK, NLM_F_DUMP, NLM_F_EXCL, NLMSG_HDR_LEN, NewLinkOp, RT_SCOPE_HOST, RT_SCOPE_UNIVERSE,
    RTM_DELLINK, RTM_GETADDR, RTM_GETLINK, RTM_GETROUTE, RTM_NEWADDR, RTM_NEWLINK, RTM_SETLINK,
    decode_nlmsg_hdr, encode_nlmsg_done, encode_nlmsg_error_for_req, encode_rtm_newaddr_v4_for,
    encode_rtm_newlink_for, encode_rtm_newroute_v4, ipv4_broadcast, is_lo_addr_match,
    parse_rtm_dellink, parse_rtm_getaddr, parse_rtm_getlink, parse_rtm_newaddr, parse_rtm_newlink,
};

fn kernel_err_to_nlerrno(err: KernelError) -> i32 {
    let kind = match err {
        KernelError::InvalidValue => NetlinkErrKind::InvalidValue,
        KernelError::NotPermitted => NetlinkErrKind::PermissionDenied,
        KernelError::NoSpace => NetlinkErrKind::NoSpace,
        KernelError::NotSupported => NetlinkErrKind::NotSupported,
        KernelError::Fs(FsError::NotFound) => NetlinkErrKind::NotFound,
        KernelError::Fs(FsError::AlreadyExists) => NetlinkErrKind::AlreadyExists,
        KernelError::Fs(FsError::Busy) => NetlinkErrKind::Busy,
        _ => NetlinkErrKind::Io,
    };
    netlink_errno(kind)
}

fn caller_has_net_admin() -> bool {
    let work = crate::sched::current_work();
    let has_cap = work
        .creds
        .lock_save_irq()
        .caps()
        .check_capable(elysia_lib::proc::caps::CapabilitiesFlags::CAP_NET_ADMIN)
        .is_ok();
    if !has_cap {
        return false;
    }
    crate::process::landlock::check_capability(
        &work,
        elysia_lib::proc::caps::CapabilitiesFlags::CAP_NET_ADMIN
            .bits()
            .trailing_zeros(),
    )
    .is_ok()
}

pub(crate) const fn nl_addr(pid: u32) -> SockAddr {
    let a = NlAddr::new(pid, 0);
    SockAddr::Nl(SockAddrNl {
        family: a.family,
        pad: a.pad,
        pid: a.pid,
        groups: a.groups,
    })
}

/// Pure-safe `NETLINK_ROUTE` socket supporting `RTM_NEWLINK` (`veth` pairs,
/// software `bridge` creation, and `IFLA_MASTER` port attachment),
/// `RTM_DELLINK`, and dump/unicast `RTM_GET{LINK,ADDR}` plus `RTM_GETROUTE` dump.
pub struct RtNetlinkSocket {
    bound_pid: SpinLock<u32>,
    net_ns: Option<Arc<crate::net::NetNsState>>,
    rx_queue: KernelNlRxQueue,
    filter: SpinLock<Option<net_sockopt::cbpf::ValidatedCbpf>>,
}

impl RtNetlinkSocket {
    /// Creates an unbound `NETLINK_ROUTE` socket.
    pub fn new() -> Self {
        Self {
            bound_pid: SpinLock::new(0),
            net_ns: crate::net::current_net_ns(),
            rx_queue: KernelNlRxQueue::new(),
            filter: SpinLock::new(None),
        }
    }

    fn enqueue_rx(&self, mut msg: alloc::vec::Vec<u8>) {
        let keep = match self.filter.lock_save_irq().as_ref() {
            Some(prog) => prog.filter_packet(&msg),
            None => Some(msg.len()),
        };
        if let Some(len) = keep {
            msg.truncate(len);
            let _ = self.rx_queue.try_push(msg, DEFAULT_NL_RX_CAP);
        }
    }

    fn with_lo_ns<R>(&self, f: impl FnOnce(&mut clone::net_ns::NetNamespace) -> R) -> R {
        let lock = match self.net_ns.as_deref() {
            Some(ns) => &ns.state,
            None => crate::net::root_net_ns(),
        };
        f(&mut lock.lock_save_irq())
    }

    fn handle_rtm_newlink(&self, payload: &[u8]) -> Result<()> {
        let op = parse_rtm_newlink(payload).ok_or(KernelError::InvalidValue)?;
        let cap = caller_has_net_admin();
        if let NewLinkOp::SetFlags {
            ifi_index,
            ifi_flags,
            ifi_change,
        } = op
        {
            if !cap {
                return Err(KernelError::NotPermitted);
            }
            if ifi_index == clone::net_ns::LO_IFINDEX {
                if (ifi_change & IFF_UP) != 0 {
                    self.with_lo_ns(|st| st.set_lo_up((ifi_flags & IFF_UP) != 0));
                }
                return Ok(());
            }
            if self.net_ns.is_some() {
                return Err(KernelError::NotSupported);
            }
            if ifi_index == 2 && crate::net::primary_ipv4_config().is_some() {
                return Ok(());
            }
            if (ifi_change & IFF_UP) != 0 {
                return set_admin_up(ifi_index, (ifi_flags & IFF_UP) != 0, cap);
            }
            return VNET_TABLE
                .lock_save_irq()
                .get(ifi_index)
                .map(|_| ())
                .ok_or(KernelError::Fs(FsError::NotFound));
        }
        if self.net_ns.is_some() {
            return Err(KernelError::NotSupported);
        }
        match op {
            NewLinkOp::AttachMaster {
                master_index,
                ifindex,
            } => bridge_add_port(master_index, ifindex, cap),
            NewLinkOp::CreateBridge { name } => create_bridge(name, cap).map(|_| ()),
            NewLinkOp::CreateVeth { name, peer_name } => {
                create_veth_pair(name, peer_name, cap).map(|_| ())
            }
            NewLinkOp::SetFlags { .. } | NewLinkOp::UnsupportedKind => {
                Err(KernelError::NotSupported)
            }
        }
    }

    fn handle_rtm_newaddr(&self, payload: &[u8], hdr_flags: u16) -> Result<()> {
        if !caller_has_net_admin() {
            return Err(KernelError::NotPermitted);
        }
        let req = parse_rtm_newaddr(payload).ok_or(KernelError::InvalidValue)?;
        if req.ifindex != clone::net_ns::LO_IFINDEX {
            return Err(KernelError::NotSupported);
        }
        let (lo_v4, lo_p) = self.with_lo_ns(|st| (st.lo_ipv4(), st.lo_prefix_len()));
        if !is_lo_addr_match(req.addr, req.prefix_len, lo_v4, lo_p) {
            return Err(KernelError::NotSupported);
        }
        if (hdr_flags & NLM_F_EXCL) != 0 {
            return Err(KernelError::Fs(FsError::AlreadyExists));
        }
        Ok(())
    }

    fn handle_rtm_dellink(&self, payload: &[u8]) -> Result<()> {
        if self.net_ns.is_some() {
            return Err(KernelError::NotSupported);
        }
        let target = parse_rtm_dellink(payload).ok_or(KernelError::InvalidValue)?;
        let has_net_admin = caller_has_net_admin();
        match target {
            DelLinkTarget::ByIndex(ifi_index) => delete_if(ifi_index, has_net_admin),
            DelLinkTarget::ByName(name_bytes) => {
                let name_str =
                    core::str::from_utf8(name_bytes).map_err(|_| KernelError::InvalidValue)?;
                let iface = get_by_name(name_str).ok_or(KernelError::Fs(FsError::NotFound))?;
                delete_if(iface.ifindex, has_net_admin)
            }
        }
    }

    fn emit_links(&self, seq: u32, reply_pid: u32, filter: Option<DelLinkTarget<'_>>) -> bool {
        let mut matched = false;
        let mut push = |spec: LinkSpec<'_>| {
            if let Some(msg) = encode_rtm_newlink_for(seq, reply_pid, spec, filter) {
                self.enqueue_rx(msg);
                matched = true;
            }
        };
        let (lo_flags, lo_mtu) = self.with_lo_ns(|st| (st.lo_flags() as u32, st.lo_mtu()));
        push(LinkSpec {
            ifindex: clone::net_ns::LO_IFINDEX,
            ifi_type: ARPHRD_LOOPBACK,
            flags: lo_flags,
            name: "lo",
            mtu: lo_mtu,
            operstate: IF_OPER_UNKNOWN,
            address: Some([0; 6]),
            broadcast: Some([0; 6]),
        });
        if self.net_ns.is_some() {
            return matched;
        }
        if let Some((_, _, mac)) = crate::net::primary_ipv4_config() {
            push(LinkSpec {
                ifindex: 2,
                ifi_type: ARPHRD_ETHER,
                flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP,
                name: "eth0",
                mtu: 1500,
                operstate: IF_OPER_UP,
                address: Some(mac),
                broadcast: Some([0xff; 6]),
            });
        }
        let mut vifs = [None; MAX_VNET_IFS];
        let n = VNET_TABLE.lock_save_irq().snapshot(&mut vifs);
        for iface in vifs.into_iter().take(n).flatten() {
            if iface.ifindex <= 2 {
                continue;
            }
            let Ok(name) = core::str::from_utf8(iface.name.as_bytes()) else {
                continue;
            };
            if name == "lo" || name == "eth0" {
                continue;
            }
            let ifi_type = match iface.kind {
                VnetKind::Tun => ARPHRD_NONE,
                VnetKind::Tap | VnetKind::Veth | VnetKind::Bridge => ARPHRD_ETHER,
            };
            let operstate = match iface.carrier {
                CarrierState::Up => IF_OPER_UP,
                CarrierState::LowerLayerDown => IF_OPER_LOWERLAYERDOWN,
                CarrierState::AdminDown => IF_OPER_DOWN,
            };
            push(LinkSpec {
                ifindex: iface.ifindex,
                ifi_type,
                flags: iface.flags,
                name,
                mtu: iface.mtu,
                operstate,
                address: None,
                broadcast: None,
            });
        }
        matched
    }

    fn emit_addrs(&self, seq: u32, reply_pid: u32, filter: Option<u32>) -> bool {
        let mut matched = false;
        let mut push = |spec: Ipv4AddrSpec<'_>| {
            if let Some(msg) = encode_rtm_newaddr_v4_for(seq, reply_pid, spec, filter) {
                self.enqueue_rx(msg);
                matched = true;
            }
        };
        let (lo_addr, lo_prefix) = self.with_lo_ns(|st| (st.lo_ipv4(), st.lo_prefix_len()));
        push(Ipv4AddrSpec {
            ifindex: clone::net_ns::LO_IFINDEX,
            addr: lo_addr,
            prefix_len: lo_prefix,
            scope: RT_SCOPE_HOST,
            flags: IFA_F_PERMANENT,
            label: "lo",
            broadcast: None,
        });
        if self.net_ns.is_some() {
            return matched;
        }
        if let Some((addr, prefix_len, _)) = crate::net::primary_ipv4_config()
            && addr != [0, 0, 0, 0]
            && !(addr[0] == 169 && addr[1] == 254)
        {
            push(Ipv4AddrSpec {
                ifindex: 2,
                addr,
                prefix_len,
                scope: RT_SCOPE_UNIVERSE,
                flags: IFA_F_PERMANENT,
                label: "eth0",
                broadcast: ipv4_broadcast(addr, prefix_len),
            });
        }
        matched
    }

    fn dump_routes(&self, seq: u32, reply_pid: u32) {
        if self.net_ns.is_some() {
            return;
        }
        let mut routes = [None; 16];
        let n = crate::net::firewall::snapshot_routes(&mut routes);
        let default_gw = crate::net::default_ipv4_gateway();
        for entry in routes.into_iter().take(n).flatten() {
            let net_fw::packet::IpAddr::V4(dst) = entry.prefix.addr else {
                continue;
            };
            let Ok(ifname) = core::str::from_utf8(entry.out_if.as_bytes()) else {
                continue;
            };
            let oif = match ifname {
                "lo" => 1,
                "eth0" => 2,
                other => get_by_name(other).map_or(0, |iface| iface.ifindex),
            };
            if oif == 0 {
                continue;
            }
            let gateway = if entry.prefix.prefix_len == 0 && ifname == "eth0" {
                default_gw
            } else {
                None
            };
            let msg = encode_rtm_newroute_v4(
                seq,
                reply_pid,
                Ipv4RouteSpec {
                    dst,
                    prefix_len: entry.prefix.prefix_len,
                    gateway,
                    oif,
                    priority: entry.metric,
                },
            );
            self.enqueue_rx(msg);
        }
    }

    async fn process_send(&self, buf: UA, count: usize) -> Result<usize> {
        if !(NLMSG_HDR_LEN..=4096).contains(&count) {
            return Err(KernelError::InvalidValue);
        }
        let mut raw = alloc::vec![0u8; count];
        crate::memory::uaccess::copy_from_user_slice(buf, &mut raw).await?;
        let hdr = decode_nlmsg_hdr(&raw).ok_or(KernelError::InvalidValue)?;
        let payload = &raw[NLMSG_HDR_LEN..hdr.len];
        let reply_pid = if hdr.pid != 0 {
            hdr.pid
        } else {
            *self.bound_pid.lock_save_irq()
        };
        if matches!(hdr.msg_type, RTM_GETLINK | RTM_GETADDR | RTM_GETROUTE)
            && (hdr.flags & NLM_F_DUMP) == NLM_F_DUMP
        {
            match hdr.msg_type {
                RTM_GETLINK => _ = self.emit_links(hdr.seq, reply_pid, None),
                RTM_GETADDR => _ = self.emit_addrs(hdr.seq, reply_pid, None),
                RTM_GETROUTE => self.dump_routes(hdr.seq, reply_pid),
                _ => {}
            }
            self.enqueue_rx(encode_nlmsg_done(hdr.seq, reply_pid));
            return Ok(count);
        }
        let res = match hdr.msg_type {
            RTM_NEWLINK | RTM_SETLINK => self.handle_rtm_newlink(payload),
            RTM_NEWADDR => self.handle_rtm_newaddr(payload, hdr.flags),
            RTM_DELLINK => self.handle_rtm_dellink(payload),
            RTM_GETLINK => match parse_rtm_getlink(payload) {
                Some(t) if self.emit_links(hdr.seq, reply_pid, Some(t)) => return Ok(count),
                Some(_) => Err(KernelError::Fs(FsError::NotFound)),
                None => Err(KernelError::InvalidValue),
            },
            RTM_GETADDR => match parse_rtm_getaddr(payload) {
                Some(idx) if self.emit_addrs(hdr.seq, reply_pid, Some(idx)) => return Ok(count),
                Some(_) => Err(KernelError::Fs(FsError::NotFound)),
                None => Err(KernelError::InvalidValue),
            },
            _ => Err(KernelError::NotSupported),
        };
        let req_hdr: [u8; NLMSG_HDR_LEN] = raw[..NLMSG_HDR_LEN].try_into().unwrap();
        match res {
            Ok(()) if (hdr.flags & NLM_F_ACK) != 0 => {
                self.enqueue_rx(encode_nlmsg_error_for_req(&req_hdr, hdr.seq, reply_pid, 0));
            }
            Ok(()) => {}
            Err(err) => {
                self.enqueue_rx(encode_nlmsg_error_for_req(
                    &req_hdr,
                    hdr.seq,
                    reply_pid,
                    kernel_err_to_nlerrno(err),
                ));
            }
        }
        Ok(count)
    }

    async fn process_recv(
        &self,
        buf: UA,
        count: usize,
        flags: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        recv_nl_queue(&self.rx_queue, buf, count, flags, Some(nl_addr(0))).await
    }
}

impl Default for RtNetlinkSocket {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl SocketOps for RtNetlinkSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        match addr {
            SockAddr::Nl(nl) => {
                *self.bound_pid.lock_save_irq() = nl.pid;
                Ok(())
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    async fn recv(
        &mut self,
        _c: &mut FileCtx,
        b: UA,
        n: usize,
        f: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(b, n, f).await
    }

    async fn recvfrom(
        &mut self,
        _c: &mut FileCtx,
        b: UA,
        n: usize,
        f: RecvFlags,
        _a: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(b, n, f).await
    }

    async fn send(&mut self, _c: &mut FileCtx, b: UA, n: usize, _f: SendFlags) -> Result<usize> {
        self.process_send(b, n).await
    }

    async fn sendto(
        &mut self,
        _c: &mut FileCtx,
        b: UA,
        n: usize,
        _f: SendFlags,
        a: SockAddr,
    ) -> Result<usize> {
        if !matches!(a, SockAddr::Nl(_)) {
            return Err(KernelError::InvalidValue);
        }
        self.process_send(b, n).await
    }

    fn socket_domain(&self) -> i32 {
        AF_NETLINK
    }

    fn socket_type(&self) -> i32 {
        SOCK_RAW
    }

    fn local_addr(&self) -> Option<SockAddr> {
        Some(nl_addr(*self.bound_pid.lock_save_irq()))
    }

    fn attach_filter(&mut self, filter: net_sockopt::cbpf::ValidatedCbpf) -> Result<()> {
        *self.filter.lock_save_irq() = Some(filter);
        Ok(())
    }

    fn detach_filter(&mut self) -> Result<()> {
        *self.filter.lock_save_irq() = None;
        Ok(())
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        self.rx_queue.poll_read_ready()
    }

    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        self.rx_queue.poll_write_ready()
    }

    fn as_file(self: Box<Self>) -> Box<dyn crate::fs::fops::FileOps> {
        self
    }
}
