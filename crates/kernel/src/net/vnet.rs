//! Thin kernel wrapper around [`net_fw::vnet::VnetTable`] providing
//! virtual network device (`tun`/`tap`/`veth`/`bridge`) state and ABI hooks for
//! Tailscale, Firecracker, and container sandboxes (`DAB-245`).

#![forbid(unsafe_code)]
#![allow(dead_code)]

use crate::sync::SpinLock;
use alloc::boxed::Box;
use elysia_lib::error::{FsError, KernelError, Result};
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
pub fn open_tun_tap(
    name: &[u8],
    flags: u16,
    caller_uid: u32,
    caller_gid: u32,
    has_cap_net_admin: bool,
) -> Result<u32> {
    VNET_TABLE
        .lock_save_irq()
        .open_tun_tap(name, flags, caller_uid, caller_gid, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Creates a paired `veth` interface tuple `(a_ifindex, b_ifindex)`.
pub fn create_veth_pair(
    name_a: &[u8],
    name_b: &[u8],
    has_cap_net_admin: bool,
) -> Result<(u32, u32)> {
    VNET_TABLE
        .lock_save_irq()
        .create_veth_pair(name_a, name_b, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Creates a software Layer-2 bridge interface.
pub fn create_bridge(name: &[u8], has_cap_net_admin: bool) -> Result<u32> {
    VNET_TABLE
        .lock_save_irq()
        .create_bridge(name, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Attaches a `Tap` or `Veth` interface as a port on a bridge.
pub fn bridge_add_port(
    bridge_ifindex: u32,
    port_ifindex: u32,
    has_cap_net_admin: bool,
) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .bridge_add_port(bridge_ifindex, port_ifindex, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Updates an interface's administrative `IFF_UP` state (updating `veth` peer carrier).
pub fn set_admin_up(ifindex: u32, up: bool, has_cap_net_admin: bool) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .set_admin_up(ifindex, up, has_cap_net_admin)
        .map_err(map_vnet_err)
}

/// Looks up a virtual interface by name.
pub fn get_by_name(name: &str) -> Option<VnetIf> {
    let if_name = IfName::from_name(name)?;
    VNET_TABLE.lock_save_irq().get_by_name(if_name)
}

/// Deletes a virtual interface (and any paired `veth` peer / bridge attachments).
pub fn delete_if(ifindex: u32, has_cap_net_admin: bool) -> Result<()> {
    VNET_TABLE
        .lock_save_irq()
        .delete_if(ifindex, has_cap_net_admin)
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

/// Pure-safe `NETLINK_ROUTE` socket supporting `RTM_NEWLINK` (`veth` pairs,
/// software `bridge` creation, and `IFLA_MASTER` port attachment) and
/// `RTM_DELLINK`.
pub struct RtNetlinkSocket {
    bound_pid: crate::sync::SpinLock<u32>,
    rx_queue: crate::sync::SpinLock<alloc::collections::VecDeque<alloc::vec::Vec<u8>>>,
}

impl RtNetlinkSocket {
    /// Creates an unbound `NETLINK_ROUTE` socket.
    pub fn new() -> Self {
        Self {
            bound_pid: crate::sync::SpinLock::new(0),
            rx_queue: crate::sync::SpinLock::new(alloc::collections::VecDeque::new()),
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

    async fn process_send(
        &self,
        buf: elysia_lib::memory::address::UA,
        count: usize,
    ) -> Result<usize> {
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
                self.rx_queue
                    .lock_save_irq()
                    .push_back(encode_nlmsg_error(hdr.seq, reply_pid, 0));
            }
            Ok(()) => {}
            Err(err) => {
                self.rx_queue.lock_save_irq().push_back(encode_nlmsg_error(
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
        buf: elysia_lib::memory::address::UA,
        count: usize,
    ) -> Result<(usize, Option<crate::net::SockAddr>)> {
        let Some(msg) = self.rx_queue.lock_save_irq().pop_front() else {
            return Err(KernelError::TryAgain);
        };
        let to_copy = msg.len().min(count);
        crate::memory::uaccess::copy_to_user_slice(&msg[..to_copy], buf).await?;
        let peer = crate::net::SockAddr::Nl(crate::net::SockAddrNl {
            family: crate::net::AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
        });
        Ok((to_copy, Some(peer)))
    }
}

impl Default for RtNetlinkSocket {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait::async_trait]
impl crate::net::sops::SocketOps for RtNetlinkSocket {
    async fn bind(&self, addr: crate::net::SockAddr) -> Result<()> {
        match addr {
            crate::net::SockAddr::Nl(nl) => {
                *self.bound_pid.lock_save_irq() = nl.pid;
                Ok(())
            }
            _ => Err(KernelError::InvalidValue),
        }
    }

    async fn recv(
        &mut self,
        _ctx: &mut crate::fs::open_file::FileCtx,
        buf: elysia_lib::memory::address::UA,
        count: usize,
        _flags: crate::net::sops::RecvFlags,
    ) -> Result<(usize, Option<crate::net::SockAddr>)> {
        self.process_recv(buf, count).await
    }

    async fn recvfrom(
        &mut self,
        _ctx: &mut crate::fs::open_file::FileCtx,
        buf: elysia_lib::memory::address::UA,
        count: usize,
        _flags: crate::net::sops::RecvFlags,
        _addr: Option<crate::net::SockAddr>,
    ) -> Result<(usize, Option<crate::net::SockAddr>)> {
        self.process_recv(buf, count).await
    }

    async fn send(
        &mut self,
        _ctx: &mut crate::fs::open_file::FileCtx,
        buf: elysia_lib::memory::address::UA,
        count: usize,
        _flags: crate::net::sops::SendFlags,
    ) -> Result<usize> {
        self.process_send(buf, count).await
    }

    async fn sendto(
        &mut self,
        _ctx: &mut crate::fs::open_file::FileCtx,
        buf: elysia_lib::memory::address::UA,
        count: usize,
        _flags: crate::net::sops::SendFlags,
        addr: crate::net::SockAddr,
    ) -> Result<usize> {
        if !matches!(addr, crate::net::SockAddr::Nl(_)) {
            return Err(KernelError::InvalidValue);
        }
        self.process_send(buf, count).await
    }

    fn socket_domain(&self) -> i32 {
        crate::net::AF_NETLINK
    }

    fn socket_type(&self) -> i32 {
        crate::net::SOCK_RAW
    }

    fn local_addr(&self) -> Option<crate::net::SockAddr> {
        Some(crate::net::SockAddr::Nl(crate::net::SockAddrNl {
            family: crate::net::AF_NETLINK as u16,
            pad: 0,
            pid: *self.bound_pid.lock_save_irq(),
            groups: 0,
        }))
    }

    fn as_file(self: Box<Self>) -> Box<dyn crate::fs::fops::FileOps> {
        self
    }
}
