pub mod firewall;
pub mod rtl8126;
mod sops;
pub mod syscalls;
mod tcp;
pub(crate) mod unix;
pub mod vnet;
pub mod vsock;
pub mod wireguard;

use crate::drivers::timer::now;
#[cfg(target_arch = "x86_64")]
use crate::drivers::virtio::net::VirtioNetDevice;
use crate::memory::uaccess::{copy_from_user, copy_from_user_slice, copy_to_user_slice};
use crate::sync::OnceLock;
use crate::sync::SpinLock;
use alloc::boxed::Box;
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
const MAX_RX_FRAMES_PER_POLL: usize = net_sockopt::frame_pool::MAX_RX_FRAMES_PER_POLL;
#[cfg(target_arch = "x86_64")]
const MAX_ETH_FRAME_LEN: usize = net_sockopt::frame_pool::MAX_ETH_FRAME_LEN;
#[cfg(target_arch = "x86_64")]
const MAX_POLL_ROUNDS: usize = 4;

/// Per-network-namespace runtime state for non-initial `CLONE_NEWNET` tasks.
pub struct NetNsState {
    pub(crate) state: SpinLock<clone::net_ns::NetNamespace>,
    pub(crate) unix_endpoints: SpinLock<unix::EndpointRegistry>,
}

impl NetNsState {
    /// Creates an isolated network namespace with loopback (`lo`) and a private
    /// abstract `AF_UNIX` endpoint registry.
    pub fn new() -> Self {
        Self {
            state: SpinLock::new(clone::net_ns::NetNamespace::new()),
            unix_endpoints: SpinLock::new(unix::new_endpoint_registry()),
        }
    }
}

impl Default for NetNsState {
    fn default() -> Self {
        Self::new()
    }
}

/// Returns the calling task's isolated network namespace, or `None` for the
/// initial root network namespace.
pub(crate) fn current_net_ns() -> Option<Arc<NetNsState>> {
    crate::sched::current_work().net_ns.lock_save_irq().clone()
}

pub(crate) fn ipv4_octets(addr: IpAddress) -> Result<[u8; 4], KernelError> {
    match addr {
        IpAddress::Ipv4(v4) => Ok(v4.octets()),
        _ => Err(KernelError::AddressFamilyNotSupported),
    }
}

static ROOT_NET_NS: OnceLock<SpinLock<clone::net_ns::NetNamespace>> = OnceLock::new();

pub(crate) fn root_net_ns() -> &'static SpinLock<clone::net_ns::NetNamespace> {
    ROOT_NET_NS.get_or_init(|| SpinLock::new(clone::net_ns::NetNamespace::new_root()))
}

const fn map_ifreq_err(err: clone::ifreq::IfreqError) -> KernelError {
    match err {
        clone::ifreq::IfreqError::NotFound => KernelError::Fs(elysia_lib::error::FsError::NoDevice),
        clone::ifreq::IfreqError::PermissionDenied => KernelError::NotPermitted,
        clone::ifreq::IfreqError::InvalidValue => KernelError::InvalidValue,
        clone::ifreq::IfreqError::Unsupported => KernelError::NotATty,
    }
}

fn caller_has_ifreq_net_admin(task: &crate::process::Task, is_isolated_net_ns: bool) -> bool {
    let cap = elysia_lib::proc::caps::CapabilitiesFlags::CAP_NET_ADMIN;
    if crate::process::landlock::check_capability(task, cap.bits().trailing_zeros()).is_err() {
        return false;
    }
    let creds_ok = {
        let creds = task.creds.lock_save_irq();
        let euid: u32 = creds.euid().into();
        euid == 0 || creds.caps().check_capable(cap).is_ok()
    };
    creds_ok || (is_isolated_net_ns && task.in_user_ns.load(core::sync::atomic::Ordering::Acquire))
}

/// Handles Linux loopback `ifreq` socket ioctls (`SIOCGIF*` / `SIOCSIF*`)
/// scoped to the caller's network namespace.
pub(crate) async fn handle_ifreq_ioctl(request: usize, argp: usize) -> Result<usize, KernelError> {
    if argp == 0 {
        return Err(KernelError::Fault);
    }
    let uaddr = UA::from_value(argp);
    let mut raw = [0u8; clone::ifreq::IFREQ_SIZE];
    copy_from_user_slice(uaddr, &mut raw).await?;

    let task = crate::sched::current_work();
    let net_ns = task.net_ns.lock_save_irq().clone();
    let is_net_admin = caller_has_ifreq_net_admin(&task, net_ns.is_some());
    let copy_back = match net_ns {
        Some(ns) => clone::ifreq::handle_ifreq(
            &mut ns.state.lock_save_irq(),
            request,
            &mut raw,
            is_net_admin,
        ),
        None => {
            let primary_eth =
                primary_ipv4_config().map(|(ipv4, prefix_len, mac)| clone::ifreq::PrimaryEthInfo {
                    ifindex: clone::ifreq::PRIMARY_ETH_IFINDEX,
                    ipv4,
                    prefix_len,
                    mac,
                    mtu: clone::ifreq::PRIMARY_ETH_MTU,
                });
            clone::ifreq::handle_ifreq_with_primary(
                &mut root_net_ns().lock_save_irq(),
                request,
                &mut raw,
                is_net_admin,
                primary_eth,
            )
        }
    }
    .map_err(map_ifreq_err)?;

    if copy_back {
        copy_to_user_slice(&raw, uaddr).await?;
    }
    Ok(0)
}

pub(crate) const fn map_net_ns_err(err: clone::net_ns::NetNsError) -> KernelError {
    match err {
        clone::net_ns::NetNsError::AddrInUse => KernelError::InUse,
        clone::net_ns::NetNsError::Full | clone::net_ns::NetNsError::Exhausted => {
            KernelError::TryAgain
        }
        clone::net_ns::NetNsError::NetworkUnreachable => KernelError::Other("network unreachable"),
    }
}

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
static NET_POLL_GATE: OnceLock<net_sockopt::tcp_liveness::PollWakerGate> = OnceLock::new();
#[cfg(target_arch = "x86_64")]
static NET_PHY: OnceLock<SpinLock<VirtioNetPhy>> = OnceLock::new();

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

/// Returns the configured IPv4 default gateway once `virtio-net` is online.
pub(crate) fn default_ipv4_gateway() -> Option<[u8; 4]> {
    #[cfg(target_arch = "x86_64")]
    {
        virtio_net_slot()
            .lock_save_irq()
            .as_ref()
            .map(|_| DEFAULT_IPV4_GATEWAY.octets())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
}

/// Returns the primary `eth0` IPv4 `(addr, prefix_len, mac)` once `virtio-net` is online.
pub(crate) fn primary_ipv4_config() -> Option<([u8; 4], u8, [u8; 6])> {
    #[cfg(target_arch = "x86_64")]
    {
        let mac = virtio_net_slot().lock_save_irq().as_ref()?.mac_address();
        let cidr = net_iface()
            .lock_save_irq()
            .as_ref()
            .and_then(|iface| {
                iface.ip_addrs().iter().find_map(|c| match c.address() {
                    IpAddress::Ipv4(v4) => Some((v4.octets(), c.prefix_len())),
                    _ => None,
                })
            })
            .unwrap_or((
                [
                    DEFAULT_IPV4_ADDR.0,
                    DEFAULT_IPV4_ADDR.1,
                    DEFAULT_IPV4_ADDR.2,
                    DEFAULT_IPV4_ADDR.3,
                ],
                DEFAULT_IPV4_PREFIX,
            ));
        Some((cidr.0, cidr.1, mac))
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        None
    }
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
        let uptime_ms = crate::drivers::timer::uptime().as_millis() as u64;
        let dec = if is_rx {
            firewall::smoltcp_rx_decision("eth0", payload, uptime_ms)
        } else {
            firewall::smoltcp_tx_decision("eth0", payload, uptime_ms)
        };
        let allowed = dec.verdict == firewall::EvalVerdict::Accept;
        if !allowed {
            let (proto, tcp_flags) = if ethertype == ETH_TYPE_IPV4 && payload.len() >= 20 {
                let ihl_bytes = ((payload[0] & 0x0F) as usize) * 4;
                let proto = payload[9];
                let flags = if proto == 6 && ihl_bytes >= 20 && payload.len() > ihl_bytes + 13 {
                    payload[ihl_bytes + 13]
                } else {
                    0
                };
                (proto, flags)
            } else {
                (0, 0)
            };
            log::debug!(
                "net: firewall dropped {} frame (ethertype=0x{:04x}, len={}, proto={}, flags=0x{:02x}, ct={:?}, parse_err={:?}, ct_err={:?}, rpf={:?})",
                if is_rx { "rx" } else { "tx" },
                ethertype,
                frame.len(),
                proto,
                tcp_flags,
                dec.ct_state,
                dec.parse_error,
                dec.ct_error,
                dec.rpfilter
            );
        }
        allowed
    } else {
        true
    }
}

#[cfg(target_arch = "x86_64")]
struct VirtioNetPhy(net_sockopt::frame_pool::NetFramePool);

#[cfg(target_arch = "x86_64")]
impl VirtioNetPhy {
    fn new() -> Self {
        Self(net_sockopt::frame_pool::NetFramePool::default())
    }
}

#[cfg(target_arch = "x86_64")]
struct VirtioRxToken<'a>(&'a [u8]);
#[cfg(target_arch = "x86_64")]
impl RxToken for VirtioRxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

#[cfg(target_arch = "x86_64")]
struct VirtioTxToken<'a>(&'a mut Vec<u8>);
#[cfg(target_arch = "x86_64")]
impl TxToken for VirtioTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        self.0.resize(len, 0);
        let result = f(self.0);
        if !allow_eth_frame(self.0, false) {
            self.0.clear();
        }
        result
    }
}

#[cfg(target_arch = "x86_64")]
impl Device for VirtioNetPhy {
    type RxToken<'a>
        = VirtioRxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = VirtioTxToken<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.0
            .next_rx_and_tx()
            .map(|(rx, tx)| (VirtioRxToken(rx), VirtioTxToken(tx)))
    }
    fn transmit(&mut self, _: SmolInstant) -> Option<Self::TxToken<'_>> {
        self.0.next_tx().map(VirtioTxToken)
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MAX_ETH_FRAME_LEN;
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
    let _ = NET_POLL_GATE.set(net_sockopt::tcp_liveness::PollWakerGate::new());
    let _ = NET_PHY.set(SpinLock::new(VirtioNetPhy::new()));
    if let Some(prefix) = firewall::IpPrefix::v4(
        DEFAULT_IPV4_ADDR.0,
        DEFAULT_IPV4_ADDR.1,
        DEFAULT_IPV4_ADDR.2,
        0,
        DEFAULT_IPV4_PREFIX,
    ) {
        let _ = firewall::configure_route(prefix, "eth0", 10);
    }
    // Default route so strict rpfilter accepts replies from routed IPv4 peers.
    if let Some(default_v4) = firewall::IpPrefix::v4(0, 0, 0, 0, 0) {
        let _ = firewall::configure_route(default_v4, "eth0", 100);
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
pub const AF_VSOCK: i32 = 40;
pub const SOCK_STREAM: i32 = 1;
pub const SOCK_DGRAM: i32 = 2;
pub const SOCK_RAW: i32 = 3;
pub const SOCK_SEQPACKET: i32 = 5;
#[expect(dead_code)]
pub const IPPROTO_UDP: i32 = 17;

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
    Vm(SockAddrVm),
}

impl SockAddr {
    pub fn len(&self) -> SocketLen {
        match self {
            SockAddr::In(_) => size_of::<SockAddrIn>() as SocketLen,
            SockAddr::Un(_) => size_of::<SockAddrUn>() as SocketLen,
            SockAddr::Nl(_) => size_of::<SockAddrNl>() as SocketLen,
            SockAddr::Vm(_) => size_of::<SockAddrVm>() as SocketLen,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            SockAddr::In(sain) => as_bytes(sain).to_vec(),
            SockAddr::Un(saun) => as_bytes(saun).to_vec(),
            SockAddr::Nl(sanl) => as_bytes(sanl).to_vec(),
            SockAddr::Vm(savm) => as_bytes(savm).to_vec(),
        }
    }
}

#[derive(Copy, Clone, Debug, Pod)]
#[pod(crate = elysia_lib)]
#[repr(C)]
pub struct SockAddrVm {
    pub svm_family: u16,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
    pub svm_flags: u8,
    pub svm_zero: [u8; 3],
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

crate::impl_user_copyable_pod!(SockAddrIn, SockAddrUn, SockAddrNl, SockAddrVm);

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
fn pump_rx_round(dev: &Arc<VirtioNetDevice>) -> (usize, bool) {
    let mut phy = NET_PHY
        .get_or_init(|| SpinLock::new(VirtioNetPhy::new()))
        .lock_save_irq();
    phy.0.reset_round();
    let mut rx_count = 0usize;
    while let Some(slot) = phy.0.next_rx_fill_slot() {
        if !dev.try_receive_packet(slot) {
            break;
        }
        rx_count += 1;
        if allow_eth_frame(slot, true) {
            phy.0.commit_rx();
        }
    }
    let had_rx = phy.0.has_rx();
    let poll_res = net_iface().lock_save_irq().as_mut().map(|iface| {
        let mut sock_guard = sockets().lock_save_irq();
        iface.poll(smoltcp_now(), &mut *phy, &mut sock_guard)
    });
    let mut had_tx = false;
    for frame in phy.0.tx_frames() {
        had_tx = true;
        if let Err(e) = dev.transmit_packet(frame) {
            log::debug!("virtio-net TX dropped: {e}");
            break;
        }
    }
    let active = had_rx
        || matches!(
            poll_res,
            Some(smoltcp::iface::PollResult::SocketStateChanged)
        );
    (rx_count, active || had_tx)
}

/// Marks network RX/TX polling pending without allocating or taking locks (IRQ-safe).
pub fn request_poll() {
    #[cfg(target_arch = "x86_64")]
    if let Some(gate) = NET_POLL_GATE.get() {
        let _ = gate.publish_and_should_wake();
    }
}

/// Drains deferred network polling outside hard-IRQ context.
pub fn poll_if_pending() {
    #[cfg(target_arch = "x86_64")]
    if NET_POLL_GATE.get().is_some_and(|g| g.take_event()) {
        process_packets();
    }
}

#[cfg(target_arch = "x86_64")]
pub fn process_packets() {
    if NET_POLL_ACTIVE
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        request_poll();
        return;
    }
    let _guard = PollActiveGuard;
    let dev = virtio_net_slot().lock_save_irq().clone();
    let mut woke = false;
    if let Some(dev) = dev {
        for _ in 0..MAX_POLL_ROUNDS {
            let (rx_count, active) = pump_rx_round(&dev);
            woke |= active;
            if rx_count < MAX_RX_FRAMES_PER_POLL && !active {
                break;
            }
        }
    }
    reap_closed_sockets();
    let _ = now();
    let _ = firewall::gc_conntrack(crate::drivers::timer::uptime().as_millis() as u64);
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
    let _ = firewall::gc_conntrack(crate::drivers::timer::uptime().as_millis() as u64);
    socket_wait_queue().lock_save_irq().wake_all();
}

/// IRQ-safe timer tick hook: defers `smoltcp` polling to `poll_if_pending()`.
pub fn poll_from_timer() {
    request_poll();
}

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
            let sain: SockAddrIn = copy_from_user(uaddr.cast()).await?;
            Ok(SockAddr::In(sain))
        }
        AF_UNIX => {
            let path_len = net_unix::unix_path_len(len).map_err(|_| KernelError::InvalidValue)?;
            let mut path = [0u8; 108];
            copy_from_user_slice(uaddr.add_bytes(size_of::<u16>()), &mut path[..path_len]).await?;
            Ok(SockAddr::Un(SockAddrUn { family, path }))
        }
        AF_NETLINK => {
            if len < size_of::<SockAddrNl>() {
                return Err(KernelError::InvalidValue);
            }
            let sanl: SockAddrNl = copy_from_user(uaddr.cast()).await?;
            Ok(SockAddr::Nl(sanl))
        }
        AF_VSOCK => {
            if len < virtio_vsock::SOCKADDR_VM_LEN {
                return Err(KernelError::InvalidValue);
            }
            let mut raw = [0u8; virtio_vsock::SOCKADDR_VM_LEN];
            copy_from_user_slice(uaddr, &mut raw).await?;
            let decoded =
                virtio_vsock::VsockAddr::decode(&raw).map_err(|_| KernelError::InvalidValue)?;
            Ok(SockAddr::Vm(SockAddrVm {
                svm_family: decoded.svm_family,
                svm_reserved1: decoded.svm_reserved1,
                svm_port: decoded.svm_port,
                svm_cid: decoded.svm_cid,
                svm_flags: decoded.svm_flags,
                svm_zero: decoded.svm_zero,
            }))
        }
        _ => Err(KernelError::AddressFamilyNotSupported),
    }
}

/// IPv4 datagram (`UDP`) socket backed by `smoltcp::socket::udp::Socket`.
pub struct UdpSocket {
    handle: SocketHandle,
    peer: SpinLock<Option<IpEndpoint>>,
    local_port: SpinLock<Option<u16>>,
    net_ns: Option<Arc<NetNsState>>,
    owner_token: Arc<u8>,
}

impl UdpSocket {
    pub fn new() -> Self {
        use smoltcp::socket::udp::{PacketBuffer, PacketMetadata, Socket};
        let rx = PacketBuffer::new(vec![PacketMetadata::EMPTY; 32], vec![0u8; 16_384]);
        let tx = PacketBuffer::new(vec![PacketMetadata::EMPTY; 32], vec![0u8; 16_384]);
        let handle = sockets().lock_save_irq().add(Socket::new(rx, tx));
        Self {
            handle,
            peer: SpinLock::new(None),
            local_port: SpinLock::new(None),
            net_ns: current_net_ns(),
            owner_token: Arc::new(0u8),
        }
    }
    fn owner_id(&self) -> u64 {
        Arc::as_ptr(&self.owner_token) as usize as u64
    }
    fn with_udp<R>(&self, f: impl FnOnce(&mut smoltcp::socket::udp::Socket) -> R) -> R {
        f(sockets().lock_save_irq().get_mut(self.handle))
    }
    fn bind_endpoint(&self, addr: [u8; 4], port: u16) -> Result<(), KernelError> {
        if let Some(ref ns) = self.net_ns {
            let chosen = ns
                .state
                .lock_save_irq()
                .bind(
                    clone::net_ns::NetProto::Udp,
                    addr,
                    port,
                    false,
                    self.owner_id(),
                )
                .map_err(map_net_ns_err)?;
            *self.local_port.lock_save_irq() = Some(chosen);
            return Ok(());
        }
        let port = if port == 0 {
            tcp::alloc_ephemeral_port()
        } else {
            port
        };
        self.with_udp(|s| s.bind(port))
            .map_err(|_| KernelError::InUse)?;
        *self.local_port.lock_save_irq() = Some(port);
        Ok(())
    }
    fn alloc_udp_buf(len: usize) -> Result<Vec<u8>, KernelError> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(len)
            .map_err(|_| KernelError::NoMemory)?;
        buf.resize(len, 0);
        Ok(buf)
    }
    fn ensure_bound(&self) -> Result<(), KernelError> {
        if self.local_port.lock_save_irq().is_some() {
            return Ok(());
        }
        self.bind_endpoint([0, 0, 0, 0], 0)
    }
    fn try_recv(&self, out: &mut [u8]) -> Result<Option<(usize, SockAddr)>, KernelError> {
        self.with_udp(|s| {
            if !s.can_recv() {
                return Ok(None);
            }
            let (data, meta) = s.recv().map_err(|_| KernelError::TryAgain)?;
            let n = data.len().min(out.len());
            out[..n].copy_from_slice(&data[..n]);
            Ok(Some((n, SockAddr::from(meta.endpoint))))
        })
    }
}

impl Drop for UdpSocket {
    fn drop(&mut self) {
        if let Some(ref ns) = self.net_ns {
            ns.state
                .lock_save_irq()
                .unbind(clone::net_ns::NetProto::Udp, self.owner_id());
        }
        sockets().lock_save_irq().remove(self.handle);
    }
}

#[async_trait::async_trait]
impl SocketOps for UdpSocket {
    async fn bind(&self, addr: SockAddr) -> Result<(), KernelError> {
        let ep: IpEndpoint = addr.try_into()?;
        self.bind_endpoint(ipv4_octets(ep.addr)?, ep.port)
    }
    async fn connect(&self, addr: SockAddr) -> Result<(), KernelError> {
        let ep: IpEndpoint = addr.try_into()?;
        if let Some(ref ns) = self.net_ns {
            let dst = ipv4_octets(ep.addr)?;
            if !ns.state.lock_save_irq().allows_ipv4_dest(dst) {
                return Err(KernelError::Other("network unreachable"));
            }
        }
        *self.peer.lock_save_irq() = Some(ep);
        self.ensure_bound()
    }
    async fn send(
        &mut self,
        c: &mut crate::fs::open_file::FileCtx,
        b: UA,
        n: usize,
        f: sops::SendFlags,
    ) -> Result<usize, KernelError> {
        let target = (*self.peer.lock_save_irq()).ok_or(KernelError::InvalidValue)?;
        self.sendto(c, b, n, f, SockAddr::from(target)).await
    }
    async fn sendto(
        &mut self,
        _c: &mut crate::fs::open_file::FileCtx,
        buf: UA,
        count: usize,
        _f: sops::SendFlags,
        addr: SockAddr,
    ) -> Result<usize, KernelError> {
        if count > 65_507 {
            return Err(KernelError::TooLarge);
        }
        let ep: IpEndpoint = addr.try_into()?;
        if let Some(ref ns) = self.net_ns {
            let dst = ipv4_octets(ep.addr)?;
            if !ns.state.lock_save_irq().allows_ipv4_dest(dst) {
                return Err(KernelError::Other("network unreachable"));
            }
            self.ensure_bound()?;
            // Isolated netns has no uplink; do not leak datagrams onto eth0.
            return Err(KernelError::Other("network unreachable"));
        }
        self.ensure_bound()?;
        let mut kbuf = Self::alloc_udp_buf(count)?;
        if count > 0 {
            copy_from_user_slice(buf, &mut kbuf).await?;
        }
        self.with_udp(|s| s.send_slice(&kbuf, ep))
            .map_err(|_| KernelError::TryAgain)?;
        process_packets();
        Ok(count)
    }
    async fn recv(
        &mut self,
        c: &mut crate::fs::open_file::FileCtx,
        b: UA,
        n: usize,
        f: sops::RecvFlags,
    ) -> Result<(usize, Option<SockAddr>), KernelError> {
        self.recvfrom(c, b, n, f, None).await
    }
    async fn recvfrom(
        &mut self,
        ctx: &mut crate::fs::open_file::FileCtx,
        buf: UA,
        count: usize,
        flags: sops::RecvFlags,
        _a: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>), KernelError> {
        use crate::process::thread_group::signal::{InterruptResult, Interruptable};
        self.ensure_bound()?;
        let nonblock = ctx.flags.contains(elysia_lib::fs::OpenFlags::O_NONBLOCK)
            || flags.contains(sops::RecvFlags::MSG_DONTWAIT);
        let mut kbuf = Self::alloc_udp_buf(count.min(65_507))?;
        loop {
            process_packets();
            if let Some((n, from)) = self.try_recv(&mut kbuf)? {
                if n > 0 {
                    crate::memory::uaccess::copy_to_user_slice(&kbuf[..n], buf).await?;
                }
                return Ok((n, Some(from)));
            }
            if nonblock {
                return Err(KernelError::TryAgain);
            }
            if matches!(
                tcp::wait_socket_event(|| self.with_udp(|s| s.can_recv()))
                    .interruptable()
                    .await,
                InterruptResult::Interrupted
            ) {
                return Err(KernelError::Interrupted);
            }
        }
    }
    fn socket_domain(&self) -> i32 {
        AF_INET
    }
    fn socket_type(&self) -> i32 {
        SOCK_DGRAM
    }
    fn poll_read_ready(
        &self,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<(), KernelError>> + 'static + Send>,
    > {
        let h = self.handle;
        Box::pin(async move {
            tcp::wait_socket_event(|| {
                sockets()
                    .lock_save_irq()
                    .get_mut::<smoltcp::socket::udp::Socket>(h)
                    .can_recv()
            })
            .await;
            Ok(())
        })
    }
    fn poll_write_ready(
        &self,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<(), KernelError>> + 'static + Send>,
    > {
        Box::pin(async { Ok(()) })
    }
    fn as_file(self: Box<Self>) -> Box<dyn crate::fs::fops::FileOps> {
        self
    }
}
