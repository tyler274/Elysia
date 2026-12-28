//! Thin kernel wrapper around [`net_fw::vnet::VnetTable`] providing
//! virtual network device (`tun`/`tap`/`veth`/`bridge`) state and ABI hooks for
//! Tailscale, Firecracker, and container sandboxes (`DAB-245`).

#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::fs::open_file::FileCtx;
use crate::net::sops::{RecvFlags, SendFlags, SocketOps};
use crate::net::{AF_NETLINK, SOCK_RAW, SockAddr, SockAddrNl};
use crate::sync::SpinLock;
use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::memory::address::UA;
use net_fw::packet::IfName;
use net_fw::vnet::{VnetError, VnetIf, VnetTable};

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

pub use net_msg::rtnetlink::NETLINK_ROUTE;
use net_msg::rtnetlink::{
    DelLinkTarget, NLM_F_ACK, NLMSG_HDR_LEN, NewLinkOp, RTM_DELLINK, RTM_NEWLINK, decode_nlmsg_hdr,
    encode_nlmsg_error, parse_rtm_dellink, parse_rtm_newlink,
};

fn kernel_err_to_nlerrno(err: KernelError) -> i32 {
    match err {
        KernelError::InvalidValue => -22,
        KernelError::NotPermitted => -1,
        KernelError::NoSpace => -28,
        KernelError::Fs(FsError::NotFound) => -2,
        KernelError::Fs(FsError::AlreadyExists) => -17,
        KernelError::Fs(FsError::Busy) => -16,
        _ => -5,
    }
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

use core::{future::Future, pin::Pin, task::Poll};
use elysia_lib::sync::waker_set::{OVERFLOW_TOKEN, WakerSet};

type RxInner = SpinLock<(VecDeque<Vec<u8>>, WakerSet)>;

pub(crate) const fn nl_addr(pid: u32) -> SockAddr {
    SockAddr::Nl(SockAddrNl {
        family: AF_NETLINK as u16,
        pad: 0,
        pid,
        groups: 0,
    })
}

/// Shared bounded netlink reply queue with `WakerSet` readiness notification.
pub(crate) struct NetlinkRxQueue {
    inner: Arc<RxInner>,
}

impl NetlinkRxQueue {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(SpinLock::new((VecDeque::new(), WakerSet::new()))),
        }
    }
    pub(crate) fn try_push(&self, msg: Vec<u8>, cap: usize) -> Result<()> {
        let waiters = {
            let mut g = self.inner.lock_save_irq();
            if g.0.len() >= cap {
                return Err(KernelError::BufferFull);
            }
            g.0.push_back(msg);
            g.1.take_all()
        };
        for (_, (w, _)) in waiters {
            w.wake();
        }
        Ok(())
    }
    pub(crate) fn pop(&self) -> Option<Vec<u8>> {
        self.inner.lock_save_irq().0.pop_front()
    }
    pub(crate) fn len(&self) -> usize {
        self.inner.lock_save_irq().0.len()
    }
    pub(crate) fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let inner = Arc::clone(&self.inner);
        let mut token = OVERFLOW_TOKEN;
        Box::pin(core::future::poll_fn(move |cx| {
            let mut g = inner.lock_save_irq();
            if !g.0.is_empty() {
                g.1.remove(token);
                return Poll::Ready(Ok(()));
            }
            match g.1.refresh_or_register(token, cx.waker()) {
                Some(t) => {
                    token = t;
                    Poll::Pending
                }
                None => {
                    drop(g);
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        }))
    }
}

/// Pure-safe `NETLINK_ROUTE` socket supporting `RTM_NEWLINK` (`veth` pairs,
/// software `bridge` creation, and `IFLA_MASTER` port attachment) and
/// `RTM_DELLINK`.
pub struct RtNetlinkSocket {
    bound_pid: crate::sync::SpinLock<u32>,
    rx_queue: NetlinkRxQueue,
}

impl RtNetlinkSocket {
    /// Creates an unbound `NETLINK_ROUTE` socket.
    pub fn new() -> Self {
        Self {
            bound_pid: crate::sync::SpinLock::new(0),
            rx_queue: NetlinkRxQueue::new(),
        }
    }

    fn handle_rtm_newlink(&self, payload: &[u8]) -> Result<()> {
        let op = parse_rtm_newlink(payload).ok_or(KernelError::InvalidValue)?;
        let has_net_admin = caller_has_net_admin();
        match op {
            NewLinkOp::AttachMaster {
                master_index,
                ifindex,
            } => bridge_add_port(master_index, ifindex, has_net_admin),
            NewLinkOp::CreateBridge { name } => create_bridge(name, has_net_admin).map(|_| ()),
            NewLinkOp::CreateVeth { name, peer_name } => {
                create_veth_pair(name, peer_name, has_net_admin).map(|_| ())
            }
            NewLinkOp::UnsupportedKind => Err(KernelError::NotSupported),
        }
    }

    fn handle_rtm_dellink(&self, payload: &[u8]) -> Result<()> {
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

    async fn process_send(&self, buf: UA, count: usize) -> Result<usize> {
        if !(NLMSG_HDR_LEN..=4096).contains(&count) {
            return Err(KernelError::InvalidValue);
        }
        let mut raw = alloc::vec![0u8; count];
        crate::memory::uaccess::copy_from_user_slice(buf, &mut raw).await?;
        let hdr = decode_nlmsg_hdr(&raw).ok_or(KernelError::InvalidValue)?;
        let payload = &raw[NLMSG_HDR_LEN..hdr.len];
        let res = match hdr.msg_type {
            RTM_NEWLINK => self.handle_rtm_newlink(payload),
            RTM_DELLINK => self.handle_rtm_dellink(payload),
            _ => Err(KernelError::NotSupported),
        };

        let reply_pid = if hdr.pid != 0 {
            hdr.pid
        } else {
            *self.bound_pid.lock_save_irq()
        };
        match res {
            Ok(()) if (hdr.flags & NLM_F_ACK) != 0 => {
                let _ = self
                    .rx_queue
                    .try_push(encode_nlmsg_error(hdr.seq, reply_pid, 0), 64);
            }
            Ok(()) => {}
            Err(err) => {
                let _ = self.rx_queue.try_push(
                    encode_nlmsg_error(hdr.seq, reply_pid, kernel_err_to_nlerrno(err)),
                    64,
                );
            }
        }
        Ok(count)
    }

    async fn process_recv(&self, buf: UA, count: usize) -> Result<(usize, Option<SockAddr>)> {
        let Some(msg) = self.rx_queue.pop() else {
            return Err(KernelError::TryAgain);
        };
        let to_copy = msg.len().min(count);
        crate::memory::uaccess::copy_to_user_slice(&msg[..to_copy], buf).await?;
        Ok((to_copy, Some(nl_addr(0))))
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
        _f: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(b, n).await
    }

    async fn recvfrom(
        &mut self,
        _c: &mut FileCtx,
        b: UA,
        n: usize,
        _f: RecvFlags,
        _a: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(b, n).await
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

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        self.rx_queue.poll_read_ready()
    }

    fn as_file(self: Box<Self>) -> Box<dyn crate::fs::fops::FileOps> {
        self
    }
}
