#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Live stateful firewall adapter wiring [`net_fw`] into Elysia.

pub use net_fw::*;

use alloc::{boxed::Box, vec};
use async_trait::async_trait;
use core::pin::Pin;
use elysia_lib::{error::*, fs::OpenFlags, memory::address::UA, proc::caps::CapabilitiesFlags};

use crate::{
    fs::fops::FileOps,
    fs::open_file::FileCtx,
    memory::uaccess::*,
    net::{SockAddr, sops::*},
    sched::current_work,
    sync::SpinLock,
};

/// Address family for netlink sockets (`AF_NETLINK = 16`).
pub const AF_NETLINK: i32 = 16;
/// Netfilter netlink protocol (`NETLINK_NETFILTER = 12`).
pub const NETLINK_NETFILTER: i32 = 12;

static FIREWALL: SpinLock<LiveFirewall> = SpinLock::new(LiveFirewall::new_const());

fn lock_fw()
-> elysia_lib::sync::spinlock::SpinLockIrqGuard<'static, LiveFirewall, crate::arch::ArchImpl> {
    let mut guard = FIREWALL.lock_save_irq();
    guard.ensure_init();
    guard
}

pub fn abort_netlink_batch() {
    lock_fw().ctrl.abort_batch();
}

pub fn configure_route(prefix: IpPrefix, out_if: &str, metric: u32) -> bool {
    IfName::from_name(out_if).is_some_and(|out_if| {
        lock_fw().ctrl.engine.routes.add_route(RouteEntry {
            prefix,
            out_if,
            metric,
        })
    })
}

pub fn allow_input_tcp_port(in_if: &str, dst_port: u16) -> bool {
    lock_fw().allow_input_tcp_port(in_if, dst_port)
}

pub fn gc_conntrack(now_ms: u64) -> usize {
    lock_fw().ctrl.engine.conntrack.gc(now_ms)
}

pub fn smoltcp_rx_decision(in_if: &str, pkt: &[u8], now_ms: u64) -> FirewallDecision {
    lock_fw().filter_ingress(in_if, pkt, now_ms)
}

pub fn smoltcp_tx_decision(out_if: &str, pkt: &[u8], now_ms: u64) -> FirewallDecision {
    lock_fw().filter_egress(out_if, pkt, now_ms)
}

pub fn smoltcp_rx_hook<'a>(in_if: &str, pkt: &'a [u8], now_ms: u64) -> Option<&'a [u8]> {
    (smoltcp_rx_decision(in_if, pkt, now_ms).verdict == EvalVerdict::Accept).then_some(pkt)
}

pub fn smoltcp_tx_hook<'a>(out_if: &str, pkt: &'a [u8], now_ms: u64) -> Option<&'a [u8]> {
    (smoltcp_tx_decision(out_if, pkt, now_ms).verdict == EvalVerdict::Accept).then_some(pkt)
}

pub fn snapshot_routes(out: &mut [Option<RouteEntry>]) -> usize {
    lock_fw().snapshot_routes(out)
}

/// Live `AF_NETLINK` (`NETLINK_NETFILTER`) socket wired to [`NftControlPlane`].
pub struct NetfilterNetlinkSocket {
    bound_pid: SpinLock<u32>,
    bound_groups: SpinLock<u32>,
    batch_owner: bool,
    replies: crate::net::vnet::KernelNlRxQueue,
}

impl NetfilterNetlinkSocket {
    pub fn new() -> Self {
        Self {
            bound_pid: SpinLock::new(0),
            bound_groups: SpinLock::new(0),
            batch_owner: false,
            replies: crate::net::vnet::KernelNlRxQueue::new(),
        }
    }

    async fn process_send(&mut self, buf: UA, count: usize) -> Result<usize> {
        {
            let caller = current_work();
            let creds = caller.creds.lock_save_irq();
            if !authorize_netfilter_op(creds.caps().is_capable(CapabilitiesFlags::CAP_NET_ADMIN)) {
                return Err(KernelError::NotPermitted);
            }
        }
        if !validate_nlmsg_len(count) {
            return Err(KernelError::TooLarge);
        }
        let cur_len = self.replies.len();
        if cur_len >= MAX_PENDING_REPLIES {
            return Err(KernelError::TryAgain);
        }
        let mut msg = vec![0u8; count];
        if count > 0 {
            copy_from_user_slice(buf, &mut msg).await?;
        }
        let avail = MAX_PENDING_REPLIES.saturating_sub(cur_len);
        lock_fw().handle_socket_batch(&msg, avail, &mut self.batch_owner, |r| {
            let _ = self.replies.try_push(r.to_vec(), MAX_PENDING_REPLIES);
        });
        Ok(count)
    }
}

impl Default for NetfilterNetlinkSocket {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for NetfilterNetlinkSocket {
    fn drop(&mut self) {
        if self.batch_owner {
            abort_netlink_batch();
            self.batch_owner = false;
        }
    }
}

#[async_trait]
impl SocketOps for NetfilterNetlinkSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        let SockAddr::Nl(nl) = addr else {
            return Err(KernelError::InvalidValue);
        };
        *self.bound_pid.lock_save_irq() = nl.pid;
        *self.bound_groups.lock_save_irq() = nl.groups;
        Ok(())
    }
    async fn recv(
        &mut self,
        c: &mut FileCtx,
        b: UA,
        n: usize,
        f: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        let _ = c.flags.contains(OpenFlags::O_NONBLOCK);
        crate::net::vnet::recv_nl_queue(&self.replies, b, n, f, Some(crate::net::vnet::nl_addr(0)))
            .await
    }
    async fn recvfrom(
        &mut self,
        c: &mut FileCtx,
        b: UA,
        n: usize,
        f: RecvFlags,
        _a: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.recv(c, b, n, f).await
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
        crate::net::SOCK_RAW
    }
    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<()>> + 'static + Send>> {
        self.replies.poll_read_ready()
    }
    fn poll_write_ready(
        &self,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<()>> + 'static + Send>> {
        self.replies.poll_write_ready()
    }
    fn as_file(self: Box<Self>) -> Box<dyn FileOps> {
        self
    }
}
