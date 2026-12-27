pub mod firewall;
pub mod rtl8126;
mod sops;
pub mod syscalls;
mod tcp;
mod unix;
pub mod vnet;
pub mod wireguard;

use crate::drivers::timer::now;
#[cfg(target_arch = "x86_64")]
use crate::drivers::virtio::net::VirtioNetDevice;
use crate::memory::uaccess::{copy_from_user, copy_from_user_slice};
use crate::sync::OnceLock;
use crate::sync::SpinLock;
#[cfg(target_arch = "x86_64")]
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::net::Ipv4Addr;
#[cfg(target_arch = "x86_64")]
use core::sync::atomic::{AtomicBool, Ordering};
use elysia_lib::error::KernelError;
use elysia_lib::memory::address::UA;
use elysia_lib::pod::{Pod, as_bytes};
use elysia_lib::sync::waker_set::WakerSet;
#[cfg(target_arch = "x86_64")]
use smoltcp::iface::Config;
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
#[cfg(target_arch = "x86_64")]
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
#[cfg(target_arch = "x86_64")]
use smoltcp::time::Instant as SmolInstant;
#[cfg(target_arch = "x86_64")]
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr, Ipv4Address};
use smoltcp::wire::{IpAddress, IpEndpoint};
pub use sops::SocketOps;

#[cfg(target_arch = "x86_64")]
const DEFAULT_IPV4_ADDR: (u8, u8, u8, u8) = (10, 0, 2, 15);
#[cfg(target_arch = "x86_64")]
const DEFAULT_IPV4_PREFIX: u8 = 24;
#[cfg(target_arch = "x86_64")]
const DEFAULT_IPV4_GATEWAY: Ipv4Address = Ipv4Address::new(10, 0, 2, 2);
#[cfg(target_arch = "x86_64")]
const ETH_HDR_LEN: usize = 14;
#[cfg(target_arch = "x86_64")]
const ETH_TYPE_IPV4: u16 = 0x0800;
#[cfg(target_arch = "x86_64")]
const ETH_TYPE_IPV6: u16 = 0x86DD;
#[cfg(target_arch = "x86_64")]
const MAX_RX_FRAMES_PER_POLL: usize = 64;
#[cfg(target_arch = "x86_64")]
const MAX_POLL_ROUNDS: usize = 4;

static SOCKETS: OnceLock<SpinLock<SocketSet>> = OnceLock::new();

fn sockets() -> &'static SpinLock<SocketSet<'static>> {
    SOCKETS.get_or_init(|| SpinLock::new(SocketSet::new(vec![])))
}

#[cfg(target_arch = "x86_64")]
static VIRTIO_NET: OnceLock<SpinLock<Option<Arc<VirtioNetDevice>>>> = OnceLock::new();

#[cfg(target_arch = "x86_64")]
fn virtio_net_slot() -> &'static SpinLock<Option<Arc<VirtioNetDevice>>> {
    VIRTIO_NET.get_or_init(|| SpinLock::new(None))
}

static NET_IFACE: OnceLock<SpinLock<Option<Interface>>> = OnceLock::new();

fn net_iface() -> &'static SpinLock<Option<Interface>> {
    NET_IFACE.get_or_init(|| SpinLock::new(None))
}

type ZombieSocket = (
    SocketHandle,
    Arc<net_sockopt::tcp_liveness::TcpHandleLiveness>,
);

static ZOMBIE_SOCKETS: OnceLock<SpinLock<Vec<ZombieSocket>>> = OnceLock::new();

fn zombie_sockets() -> &'static SpinLock<Vec<ZombieSocket>> {
    ZOMBIE_SOCKETS.get_or_init(|| SpinLock::new(Vec::new()))
}

#[cfg(target_arch = "x86_64")]
static NET_POLL_ACTIVE: AtomicBool = AtomicBool::new(false);

#[cfg(target_arch = "x86_64")]
struct PollActiveGuard;

#[cfg(target_arch = "x86_64")]
impl Drop for PollActiveGuard {
    fn drop(&mut self) {
        NET_POLL_ACTIVE.store(false, Ordering::Release);
    }
}

static SOCKET_WAIT_QUEUE: OnceLock<SpinLock<WakerSet>> = OnceLock::new();

pub(crate) fn socket_wait_queue() -> &'static SpinLock<WakerSet> {
    SOCKET_WAIT_QUEUE.get_or_init(|| SpinLock::new(WakerSet::new()))
}

#[cfg(target_arch = "x86_64")]
fn smoltcp_now() -> SmolInstant {
    let us = crate::drivers::timer::uptime().as_micros();
    SmolInstant::from_micros(us.min(i64::MAX as u128) as i64)
}

/// Checks an Ethernet frame against the L3 firewall hooks.
/// Non-IP L2 frames (for example ARP) pass directly to `smoltcp`.
#[cfg(target_arch = "x86_64")]
fn allow_eth_frame(frame: &[u8], is_rx: bool) -> bool {
    if frame.len() < ETH_HDR_LEN {
        return false;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype == ETH_TYPE_IPV4 || ethertype == ETH_TYPE_IPV6 {
        let payload = &frame[ETH_HDR_LEN..];
        let allowed = if is_rx {
            filter_rx_packet("eth0", payload).is_some()
        } else {
            filter_tx_packet("eth0", payload).is_some()
        };
        if !allowed {
            log::debug!(
                "net: firewall dropped {} frame (ethertype=0x{:04x}, len={})",
                if is_rx { "rx" } else { "tx" },
                ethertype,
                frame.len()
            );
        }
        allowed
    } else {
        true
    }
}

#[cfg(target_arch = "x86_64")]
struct VirtioNetPhy {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: Vec<Vec<u8>>,
}

#[cfg(target_arch = "x86_64")]
impl VirtioNetPhy {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::new(),
            tx_queue: Vec::new(),
        }
    }
}

#[cfg(target_arch = "x86_64")]
struct VirtioRxToken(Vec<u8>);

#[cfg(target_arch = "x86_64")]
impl RxToken for VirtioRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

#[cfg(target_arch = "x86_64")]
struct VirtioTxToken<'a>(&'a mut Vec<Vec<u8>>);

#[cfg(target_arch = "x86_64")]
impl TxToken for VirtioTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        if allow_eth_frame(&buf, false) {
            self.0.push(buf);
        }
        result
    }
}

#[cfg(target_arch = "x86_64")]
impl Device for VirtioNetPhy {
    type RxToken<'a>
        = VirtioRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = VirtioTxToken<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let frame = self.rx_queue.pop_front()?;
        Some((VirtioRxToken(frame), VirtioTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VirtioTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = 1514;
        caps.max_burst_size = Some(16);
        caps
    }
}

/// Registers the primary `virtio-net` device and initializes the `smoltcp`
/// Ethernet interface with the QEMU SLIRP IPv4 configuration.
#[cfg(target_arch = "x86_64")]
pub fn register_virtio_net(dev: Arc<VirtioNetDevice>) {
    let mac = dev.mac_address();
    let mut cfg = Config::new(HardwareAddress::Ethernet(EthernetAddress(mac)));
    let seed = (crate::drivers::timer::uptime().as_nanos() as u64)
        ^ u64::from_le_bytes([mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], 0x5a, 0xa5]);
    cfg.random_seed = if seed == 0 { 1 } else { seed };

    let mut phy = VirtioNetPhy::new();
    let mut iface = Interface::new(cfg, &mut phy, smoltcp_now());
    iface.update_ip_addrs(|ip_addrs| {
        let _ = ip_addrs.push(IpCidr::new(
            IpAddress::v4(
                DEFAULT_IPV4_ADDR.0,
                DEFAULT_IPV4_ADDR.1,
                DEFAULT_IPV4_ADDR.2,
                DEFAULT_IPV4_ADDR.3,
            ),
            DEFAULT_IPV4_PREFIX,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(DEFAULT_IPV4_GATEWAY);

    *virtio_net_slot().lock_save_irq() = Some(dev);
    *net_iface().lock_save_irq() = Some(iface);
    if let Some(prefix) = firewall::IpPrefix::v4(
        DEFAULT_IPV4_ADDR.0,
        DEFAULT_IPV4_ADDR.1,
        DEFAULT_IPV4_ADDR.2,
        0,
        DEFAULT_IPV4_PREFIX,
    ) {
        let _ = firewall::configure_route(prefix, "eth0", 10);
    }
    let _ = firewall::allow_input_tcp_port("eth0", net_sockopt::tcp_liveness::SSH_TCP_PORT);
    log::info!(
        "smoltcp interface online: eth0 {}.{}.{}.{}/{} gw {} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        DEFAULT_IPV4_ADDR.0,
        DEFAULT_IPV4_ADDR.1,
        DEFAULT_IPV4_ADDR.2,
        DEFAULT_IPV4_ADDR.3,
        DEFAULT_IPV4_PREFIX,
        DEFAULT_IPV4_GATEWAY,
        mac[0],
        mac[1],
        mac[2],
        mac[3],
        mac[4],
        mac[5],
    );
}

/// Defers removal of a closed TCP socket handle until `smoltcp` drains any
/// pending FIN/data frames and transitions to `State::Closed`.
pub(crate) fn defer_remove_socket(
    handle: SocketHandle,
    liveness: Arc<net_sockopt::tcp_liveness::TcpHandleLiveness>,
) {
    zombie_sockets().lock_save_irq().push((handle, liveness));
}

/// Initiates an active TCP connection under the canonical `NET_IFACE` -> `SOCKETS`
/// lock order.
pub(crate) fn tcp_connect(
    handle: SocketHandle,
    remote: IpEndpoint,
    local_port: u16,
) -> Result<(), KernelError> {
    let mut iface_guard = net_iface().lock_save_irq();
    let iface = iface_guard
        .as_mut()
        .ok_or(KernelError::Fs(elysia_lib::error::FsError::NoDevice))?;
    let mut sock_guard = sockets().lock_save_irq();
    let sock = sock_guard.get_mut::<smoltcp::socket::tcp::Socket>(handle);
    sock.connect(iface.context(), remote, local_port)
        .map_err(|_| KernelError::InvalidValue)
}

fn reap_closed_sockets() {
    let mut zombies = zombie_sockets().lock_save_irq();
    if zombies.is_empty() {
        return;
    }
    let mut sock_guard = sockets().lock_save_irq();
    zombies.retain(|(handle, liveness)| {
        let sock = sock_guard.get_mut::<smoltcp::socket::tcp::Socket>(*handle);
        if sock.state() == smoltcp::socket::tcp::State::Closed {
            if liveness.try_mark_reaped() {
                sock_guard.remove(*handle);
            }
            false
        } else {
            true
        }
    });
}

pub const AF_UNIX: i32 = 1;
pub const AF_INET: i32 = 2;
pub const AF_NETLINK: i32 = 16;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_SEQPACKET: i32 = 5;
#[expect(dead_code)]
pub const IPPROTO_UDP: i32 = 17;
pub const NETLINK_NETFILTER: i32 = 12;

// POSIX socklen_t is 32-bit unsigned on both x86_64 and aarch64 Linux ABIs.
pub type SocketLen = u32;
const _: () = assert!(size_of::<SocketLen>() == 4);

#[repr(i32)]
pub enum ShutdownHow {
    Read = 0,
    Write = 1,
    ReadWrite = 2,
}

impl TryFrom<i32> for ShutdownHow {
    type Error = KernelError;
    fn try_from(value: i32) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(ShutdownHow::Read),
            1 => Ok(ShutdownHow::Write),
            2 => Ok(ShutdownHow::ReadWrite),
            _ => Err(KernelError::InvalidValue),
        }
    }
}

#[non_exhaustive]
#[derive(Debug, Clone)]
pub enum SockAddr {
    In(SockAddrIn),
    Un(SockAddrUn),
    Nl(SockAddrNl),
}

impl SockAddr {
    pub fn len(&self) -> SocketLen {
        match self {
            SockAddr::In(_) => size_of::<SockAddrIn>() as SocketLen,
            SockAddr::Un(_) => size_of::<SockAddrUn>() as SocketLen,
            SockAddr::Nl(_) => size_of::<SockAddrNl>() as SocketLen,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            SockAddr::In(sain) => as_bytes(sain).to_vec(),
            SockAddr::Un(saun) => as_bytes(saun).to_vec(),
            SockAddr::Nl(sanl) => as_bytes(sanl).to_vec(),
        }
    }
}

#[derive(Copy, Clone, Debug, Pod)]
#[pod(crate = elysia_lib)]
#[repr(C)]
pub struct SockAddrNl {
    pub family: u16,
    pub pad: u16,
    pub pid: u32,
    pub groups: u32,
}

#[derive(Copy, Clone, Debug, Pod)]
#[pod(crate = elysia_lib)]
#[repr(C, packed)]
pub struct SockAddrIn {
    family: u16,
    port: [u8; 2],
    addr: [u8; 4],
    zero: [u8; 8],
}

#[derive(Copy, Clone, Debug, Pod)]
#[pod(crate = elysia_lib)]
#[repr(C, packed)]
pub struct SockAddrUn {
    family: u16,
    path: [u8; 108],
}

crate::impl_user_copyable_pod!(SockAddrIn, SockAddrUn, SockAddrNl);

impl TryFrom<SockAddr> for IpEndpoint {
    type Error = KernelError;
    fn try_from(sockaddr: SockAddr) -> Result<IpEndpoint, KernelError> {
        match sockaddr {
            SockAddr::In(SockAddrIn { port, addr, .. }) => Ok(IpEndpoint {
                port: u16::from_be_bytes(port),
                addr: IpAddress::Ipv4(Ipv4Addr::from(addr)),
            }),
            _ => Err(KernelError::InvalidValue),
        }
    }
}

impl From<IpEndpoint> for SockAddr {
    fn from(endpoint: IpEndpoint) -> SockAddr {
        SockAddr::In(SockAddrIn {
            family: AF_INET as u16,
            port: endpoint.port.to_be_bytes(),
            addr: match endpoint.addr {
                IpAddress::Ipv4(addr) => addr.octets(),
                _ => unimplemented!(),
            },
            zero: [0; 8],
        })
    }
}

#[cfg(target_arch = "x86_64")]
pub fn process_packets() {
    let _guard = if NET_POLL_ACTIVE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        Some(PollActiveGuard)
    } else {
        None
    };

    let dev = virtio_net_slot().lock_save_irq().clone();
    let mut woke = false;

    if let Some(dev) = dev {
        let mut phy = VirtioNetPhy::new();
        for _ in 0..MAX_POLL_ROUNDS {
            let mut rx_count = 0usize;
            while rx_count < MAX_RX_FRAMES_PER_POLL {
                let mut frame = Vec::new();
                if !dev.try_receive_packet(&mut frame) {
                    break;
                }
                rx_count += 1;
                if allow_eth_frame(&frame, true) {
                    phy.rx_queue.push_back(frame);
                }
            }

            let had_rx = !phy.rx_queue.is_empty();
            let poll_res = {
                let mut iface_guard = net_iface().lock_save_irq();
                if let Some(iface) = iface_guard.as_mut() {
                    let mut sock_guard = sockets().lock_save_irq();
                    let ts = smoltcp_now();
                    Some(iface.poll(ts, &mut phy, &mut sock_guard))
                } else {
                    None
                }
            };

            let tx_frames = core::mem::take(&mut phy.tx_queue);
            let had_tx = !tx_frames.is_empty();
            for frame in tx_frames {
                if let Err(e) = dev.transmit_packet(&frame) {
                    log::debug!("virtio-net TX dropped: {e}");
                    break;
                }
            }

            if had_rx
                || matches!(
                    poll_res,
                    Some(smoltcp::iface::PollResult::SocketStateChanged)
                )
            {
                woke = true;
            }
            if rx_count < MAX_RX_FRAMES_PER_POLL && !had_tx {
                break;
            }
        }
    }

    reap_closed_sockets();
    let _ = now();
    let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
    let _ = firewall::gc_conntrack(uptime_ms);
    if woke || dev_is_none() {
        socket_wait_queue().lock_save_irq().wake_all();
    }
}

#[cfg(target_arch = "x86_64")]
fn dev_is_none() -> bool {
    virtio_net_slot().lock_save_irq().is_none()
}

#[cfg(not(target_arch = "x86_64"))]
pub fn process_packets() {
    reap_closed_sockets();
    let _ = now();
    let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
    let _ = firewall::gc_conntrack(uptime_ms);
    socket_wait_queue().lock_save_irq().wake_all();
}

/// Non-blocking timer-tick poll hook: skips if another CPU is already pumping
/// packets so periodic ticks cannot pile up on SMP.
#[cfg(target_arch = "x86_64")]
pub fn poll_from_timer() {
    if NET_POLL_ACTIVE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let _guard = PollActiveGuard;
    if virtio_net_slot().lock_save_irq().is_none() {
        return;
    }
    // Re-enter the pump loop without acquiring NET_POLL_ACTIVE a second time.
    let dev = virtio_net_slot().lock_save_irq().clone();
    let Some(dev) = dev else { return };
    let mut phy = VirtioNetPhy::new();
    let mut rx_count = 0usize;
    while rx_count < MAX_RX_FRAMES_PER_POLL {
        let mut frame = Vec::new();
        if !dev.try_receive_packet(&mut frame) {
            break;
        }
        rx_count += 1;
        if allow_eth_frame(&frame, true) {
            phy.rx_queue.push_back(frame);
        }
    }
    let had_rx = !phy.rx_queue.is_empty();
    let poll_res = {
        let mut iface_guard = net_iface().lock_save_irq();
        if let Some(iface) = iface_guard.as_mut() {
            let mut sock_guard = sockets().lock_save_irq();
            Some(iface.poll(smoltcp_now(), &mut phy, &mut sock_guard))
        } else {
            None
        }
    };
    for frame in phy.tx_queue {
        if dev.transmit_packet(&frame).is_err() {
            break;
        }
    }
    reap_closed_sockets();
    if had_rx
        || matches!(
            poll_res,
            Some(smoltcp::iface::PollResult::SocketStateChanged)
        )
    {
        socket_wait_queue().lock_save_irq().wake_all();
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn poll_from_timer() {}

/// Filters an inbound IP packet through the live firewall before handing it to `smoltcp`.
#[allow(dead_code)]
pub fn filter_rx_packet<'a>(in_if: &str, pkt: &'a [u8]) -> Option<&'a [u8]> {
    let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
    firewall::smoltcp_rx_hook(in_if, pkt, uptime_ms)
}

/// Filters an outbound IP packet through the live firewall before transmitting from `smoltcp`.
#[allow(dead_code)]
pub fn filter_tx_packet<'a>(out_if: &str, pkt: &'a [u8]) -> Option<&'a [u8]> {
    let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
    firewall::smoltcp_tx_hook(out_if, pkt, uptime_ms)
}

pub async fn parse_sockaddr(uaddr: UA, len: SocketLen) -> Result<SockAddr, KernelError> {
    use crate::memory::uaccess::try_copy_from_user;
    use elysia_lib::memory::address::TUA;

    let len = len as usize;
    // Need at least a family field
    if len < size_of::<u16>() {
        return Err(KernelError::InvalidValue);
    }

    let family: u16 = copy_from_user(TUA::from_value(uaddr.value())).await?;

    match family as i32 {
        AF_INET => {
            if len < size_of::<SockAddrIn>() {
                return Err(KernelError::InvalidValue);
            }
            let sain: SockAddrIn = try_copy_from_user(uaddr.cast())?;
            Ok(SockAddr::In(sain))
        }
        AF_UNIX => {
            if len < size_of::<u16>() * 2 {
                return Err(KernelError::InvalidValue);
            }
            let path_len = len - size_of::<u16>() * 2;
            if path_len > 108 {
                return Err(KernelError::InvalidValue);
            }
            let mut path = [0u8; 108];
            copy_from_user_slice(uaddr.add_bytes(size_of::<u16>()), &mut path[..path_len]).await?;
            // print str of path
            let saun: SockAddrUn = SockAddrUn { family, path };
            Ok(SockAddr::Un(saun))
        }
        AF_NETLINK => {
            if len < size_of::<SockAddrNl>() {
                return Err(KernelError::InvalidValue);
            }
            let sanl: SockAddrNl = try_copy_from_user(uaddr.cast())?;
            Ok(SockAddr::Nl(sanl))
        }
        _ => Err(KernelError::AddressFamilyNotSupported),
    }
}
