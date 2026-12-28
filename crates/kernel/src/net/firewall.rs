#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Live stateful firewall adapter wiring [`net_fw`] into Elysia.

pub use net_fw::*;

use alloc::{boxed::Box, collections::VecDeque, vec, vec::Vec};
use async_trait::async_trait;
use core::pin::Pin;
use elysia_lib::{error::*, fs::OpenFlags, memory::address::UA, proc::caps::CapabilitiesFlags};

use crate::{
    fs::fops::FileOps,
    fs::open_file::FileCtx,
    memory::uaccess::*,
    net::{SockAddr, SockAddrNl, sops::*},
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

pub fn smoltcp_rx_hook<'a>(in_if: &str, pkt: &'a [u8], now_ms: u64) -> Option<&'a [u8]> {
    (lock_fw().filter_ingress(in_if, pkt, now_ms).verdict == EvalVerdict::Accept).then_some(pkt)
}

pub fn smoltcp_tx_hook<'a>(out_if: &str, pkt: &'a [u8], now_ms: u64) -> Option<&'a [u8]> {
    (lock_fw().filter_egress(out_if, pkt, now_ms).verdict == EvalVerdict::Accept).then_some(pkt)
}

/// Live `AF_NETLINK` (`NETLINK_NETFILTER`) socket wired to [`NftControlPlane`].
pub struct NetfilterNetlinkSocket {
    bound_pid: SpinLock<u32>,
    bound_groups: SpinLock<u32>,
    batch_owner: bool,
    replies: VecDeque<Vec<u8>>,
}

impl NetfilterNetlinkSocket {
    pub fn new() -> Self {
        Self {
            bound_pid: SpinLock::new(0),
            bound_groups: SpinLock::new(0),
            batch_owner: false,
            replies: VecDeque::new(),
        }
    }

    async fn process_send(&mut self, buf: UA, count: usize) -> Result<usize> {
        {
            let caller = current_work();
            let creds = caller.creds.lock_save_irq();
            if !authorize_netfilter_op(
                creds.euid().into(),
                creds.caps().is_capable(CapabilitiesFlags::CAP_NET_ADMIN),
            ) {
                return Err(KernelError::NotPermitted);
            }
        }
        if !validate_nlmsg_len(count) {
            return Err(KernelError::TooLarge);
        }
        if self.replies.len() >= MAX_PENDING_REPLIES {
            return Err(KernelError::TryAgain);
        }
        let mut msg = vec![0u8; count];
        if count > 0 {
            copy_from_user_slice(buf, &mut msg).await?;
        }
        let mut reply = [0u8; NLMSG_ERROR_LEN];
        lock_fw().handle_socket_msg(&msg, &mut reply, &mut self.batch_owner);
        self.replies.push_back(reply.to_vec());
        Ok(count)
    }

    async fn process_recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
    ) -> Result<(usize, Option<SockAddr>)> {
        let Some(reply) = self.replies.pop_front() else {
            let _ = ctx.flags.contains(OpenFlags::O_NONBLOCK);
            return Err(KernelError::TryAgain);
        };
        let to_copy = reply.len().min(count);
        if to_copy > 0 {
            copy_to_user_slice(&reply[..to_copy], buf).await?;
        }
        let nl = SockAddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        Ok((to_copy, Some(SockAddr::Nl(nl))))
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
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _f: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(ctx, buf, count).await
    }
    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _f: RecvFlags,
        _a: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.process_recv(ctx, buf, count).await
    }
    async fn send(
        &mut self,
        _c: &mut FileCtx,
        buf: UA,
        count: usize,
        _f: SendFlags,
    ) -> Result<usize> {
        self.process_send(buf, count).await
    }
    async fn sendto(
        &mut self,
        _c: &mut FileCtx,
        buf: UA,
        count: usize,
        _f: SendFlags,
        addr: SockAddr,
    ) -> Result<usize> {
        if !matches!(addr, SockAddr::Nl(_)) {
            return Err(KernelError::InvalidValue);
        }
        self.process_send(buf, count).await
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
        let ready = !self.replies.is_empty();
        Box::pin(async move {
            if ready {
                Ok(())
            } else {
                Err(KernelError::TryAgain)
            }
        })
    }
    fn as_file(self: Box<Self>) -> Box<dyn FileOps> {
        self
    }
}
