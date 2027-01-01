use crate::fs::fops::FileOps;
use crate::fs::open_file::FileCtx;
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::net::sops::{DEFAULT_SOCKBUF, RecvFlags, SendFlags, SocketOps};
use crate::net::{
    AF_INET, NetNsState, SOCK_STREAM, ShutdownHow, SockAddr, current_net_ns, defer_remove_socket,
    ipv4_octets, map_net_ns_err, process_packets, socket_wait_queue, sockets, tcp_connect,
};
use crate::process::thread_group::signal::{InterruptResult, Interruptable};
use crate::sync::SpinLock;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::future::{Future, poll_fn};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use core::task::Poll;
use elysia_lib::error::KernelError;
use elysia_lib::fs::OpenFlags;
use elysia_lib::memory::address::UA;
use net_sockopt::tcp_liveness::{TcpHandleLiveness, clamp_backlog};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp::{SocketBuffer, State};
use smoltcp::time::Duration as SmolDuration;
use smoltcp::wire::{IpEndpoint, IpListenEndpoint};

const TCP_BUF_SIZE: usize = 65_536;
const TCP_CHUNK_CAP: usize = 65_536;
const EPHEMERAL_START: u16 = 49_152;
const EPHEMERAL_SPAN: u16 = 16_000;
const KEEPALIVE_INTERVAL_SECS: u64 = 60;

static NEXT_EPHEMERAL_PORT: AtomicU16 = AtomicU16::new(0);

pub(crate) fn alloc_ephemeral_port() -> u16 {
    let offset = NEXT_EPHEMERAL_PORT.fetch_add(1, Ordering::Relaxed) % EPHEMERAL_SPAN;
    EPHEMERAL_START + offset
}

fn to_listen_endpoint(ep: IpEndpoint) -> IpListenEndpoint {
    let addr = if ep.addr.is_unspecified() {
        None
    } else {
        Some(ep.addr)
    };
    IpListenEndpoint {
        addr,
        port: ep.port,
    }
}

fn socket_is_established_for_accept(state: State) -> bool {
    matches!(
        state,
        State::Established | State::CloseWait | State::FinWait1 | State::FinWait2 | State::Closing
    )
}

pub(crate) async fn wait_socket_event<F>(mut is_ready: F)
where
    F: FnMut() -> bool,
{
    let mut registered_token: Option<u64> = None;
    poll_fn(|cx| {
        process_packets();
        if is_ready() {
            if let Some(tok) = registered_token.take() {
                socket_wait_queue().lock_save_irq().remove(tok);
            }
            return Poll::Ready(());
        }
        let mut wq = socket_wait_queue().lock_save_irq();
        if let Some(tok) = registered_token {
            wq.remove(tok);
        }
        let tok = wq.register(cx.waker());
        registered_token = Some(tok);
        drop(wq);

        // Re-check after registering to avoid missing a concurrent wakeup.
        if is_ready() {
            socket_wait_queue().lock_save_irq().remove(tok);
            registered_token = None;
            return Poll::Ready(());
        }
        Poll::Pending
    })
    .await;
}

async fn wait_socket_event_interruptible<F>(is_ready: F) -> Result<(), KernelError>
where
    F: FnMut() -> bool,
{
    match wait_socket_event(is_ready).interruptable().await {
        InterruptResult::Interrupted => Err(KernelError::Interrupted),
        InterruptResult::Uninterrupted(()) => Ok(()),
    }
}

pub struct TcpSocket {
    handle: SocketHandle,
    alive: Arc<TcpHandleLiveness>,
    net_ns: Option<Arc<NetNsState>>,
    local_endpoint: SpinLock<Option<IpEndpoint>>,
    backlogs: SpinLock<Vec<TcpSocket>>,
    num_backlogs: AtomicUsize,
    sndbuf: AtomicUsize,
    rcvbuf: AtomicUsize,
    keepalive: AtomicBool,
    nodelay: AtomicBool,
    reuseaddr: AtomicBool,
}

impl TcpSocket {
    pub fn new() -> Self {
        Self::new_in_net_ns(current_net_ns())
    }

    fn new_in_net_ns(net_ns: Option<Arc<NetNsState>>) -> Self {
        let rx_buffer = SocketBuffer::new(vec![0; TCP_BUF_SIZE]);
        let tx_buffer = SocketBuffer::new(vec![0; TCP_BUF_SIZE]);
        let mut inner = smoltcp::socket::tcp::Socket::new(rx_buffer, tx_buffer);
        inner.set_nagle_enabled(true);
        let handle = sockets().lock_save_irq().add(inner);
        TcpSocket {
            handle,
            alive: Arc::new(TcpHandleLiveness::new()),
            net_ns,
            local_endpoint: SpinLock::new(None),
            backlogs: SpinLock::new(Vec::new()),
            num_backlogs: AtomicUsize::new(0),
            sndbuf: AtomicUsize::new(DEFAULT_SOCKBUF),
            rcvbuf: AtomicUsize::new(DEFAULT_SOCKBUF),
            keepalive: AtomicBool::new(false),
            nodelay: AtomicBool::new(false),
            reuseaddr: AtomicBool::new(false),
        }
    }

    fn owner_id(&self) -> u64 {
        Arc::as_ptr(&self.alive) as usize as u64
    }

    fn apply_opts(&self, sock: &mut smoltcp::socket::tcp::Socket<'_>) {
        let nodelay = self.nodelay.load(Ordering::Relaxed);
        sock.set_nagle_enabled(!nodelay);
        if self.keepalive.load(Ordering::Relaxed) {
            sock.set_keep_alive(Some(SmolDuration::from_secs(KEEPALIVE_INTERVAL_SECS)));
        } else {
            sock.set_keep_alive(None);
        }
    }

    fn refill_backlog_sockets(&self, backlogs: &mut Vec<TcpSocket>) -> Result<(), KernelError> {
        let mut local_endpoint = match *self.local_endpoint.lock_save_irq() {
            Some(ep) => ep,
            None => return Err(KernelError::InvalidValue),
        };
        if local_endpoint.port == 0 {
            local_endpoint.port = alloc_ephemeral_port();
            *self.local_endpoint.lock_save_irq() = Some(local_endpoint);
        }
        let listen_ep = to_listen_endpoint(local_endpoint);
        let target = self.num_backlogs.load(Ordering::Relaxed);

        while backlogs.len() < target {
            let socket = TcpSocket::new_in_net_ns(self.net_ns.clone());
            socket
                .nodelay
                .store(self.nodelay.load(Ordering::Relaxed), Ordering::Relaxed);
            socket
                .keepalive
                .store(self.keepalive.load(Ordering::Relaxed), Ordering::Relaxed);
            socket
                .reuseaddr
                .store(self.reuseaddr.load(Ordering::Relaxed), Ordering::Relaxed);
            *socket.local_endpoint.lock_save_irq() = Some(local_endpoint);
            let res = {
                let mut guard = sockets().lock_save_irq();
                let smol = guard.get_mut::<smoltcp::socket::tcp::Socket>(socket.handle);
                socket.apply_opts(smol);
                smol.listen(listen_ep)
            };
            if res.is_err() {
                return Err(KernelError::InvalidValue);
            }
            backlogs.push(socket);
        }
        Ok(())
    }

    fn try_pop_accepted(&self) -> Option<(TcpSocket, SockAddr)> {
        let mut backlogs = self.backlogs.lock_save_irq();
        let mut idx = 0;
        let mut accepted: Option<(TcpSocket, SockAddr)> = None;
        {
            let guard = sockets().lock_save_irq();
            while idx < backlogs.len() {
                let sock = guard.get::<smoltcp::socket::tcp::Socket>(backlogs[idx].handle);
                let state = sock.state();
                if state == State::Closed {
                    drop(guard);
                    let _ = backlogs.swap_remove(idx);
                    let _ = self.refill_backlog_sockets(&mut backlogs);
                    return None;
                }
                if socket_is_established_for_accept(state) {
                    let peer = sock
                        .remote_endpoint()
                        .unwrap_or(IpEndpoint::new(smoltcp::wire::IpAddress::v4(0, 0, 0, 0), 0));
                    let local = sock.local_endpoint();
                    drop(guard);
                    let child = backlogs.swap_remove(idx);
                    if let Some(l) = local {
                        *child.local_endpoint.lock_save_irq() = Some(l);
                    }
                    accepted = Some((child, peer.into()));
                    break;
                }
                idx += 1;
            }
        }
        if accepted.is_some() {
            let _ = self.refill_backlog_sockets(&mut backlogs);
        }
        accepted
    }

    fn has_acceptable(&self) -> bool {
        let backlogs = self.backlogs.lock_save_irq();
        let guard = sockets().lock_save_irq();
        backlogs.iter().any(|b| {
            let state = guard.get::<smoltcp::socket::tcp::Socket>(b.handle).state();
            socket_is_established_for_accept(state)
        })
    }

    fn read_ready_handle(handle: SocketHandle, alive: &TcpHandleLiveness) -> bool {
        if !alive.is_alive() {
            return true;
        }
        let guard = sockets().lock_save_irq();
        let Some((_, smoltcp::socket::Socket::Tcp(sock))) =
            guard.iter().find(|(cur, _)| *cur == handle)
        else {
            return true;
        };
        sock.can_recv() || !sock.may_recv()
    }

    fn write_ready_handle(handle: SocketHandle, alive: &TcpHandleLiveness) -> bool {
        if !alive.is_alive() {
            return true;
        }
        let guard = sockets().lock_save_irq();
        let Some((_, smoltcp::socket::Socket::Tcp(sock))) =
            guard.iter().find(|(cur, _)| *cur == handle)
        else {
            return true;
        };
        sock.can_send() || !sock.may_send()
    }
}

impl Drop for TcpSocket {
    fn drop(&mut self) {
        if let Some(ref ns) = self.net_ns {
            ns.state
                .lock_save_irq()
                .unbind(clone::net_ns::NetProto::Tcp, self.owner_id());
        }
        self.alive.mark_dead();
        let should_defer = {
            let mut guard = sockets().lock_save_irq();
            let sock = guard.get_mut::<smoltcp::socket::tcp::Socket>(self.handle);
            let state = sock.state();
            if state == State::Closed {
                if self.alive.try_mark_reaped() {
                    guard.remove(self.handle);
                }
                false
            } else {
                sock.close();
                true
            }
        };
        if should_defer {
            process_packets();
            defer_remove_socket(self.handle, Arc::clone(&self.alive));
        }
    }
}

#[async_trait]
impl SocketOps for TcpSocket {
    async fn bind(&self, addr: SockAddr) -> elysia_lib::error::Result<()> {
        let mut ep: IpEndpoint = addr.try_into()?;
        if let Some(ref ns) = self.net_ns {
            let ip = ipv4_octets(ep.addr)?;
            let chosen = ns
                .state
                .lock_save_irq()
                .bind(
                    clone::net_ns::NetProto::Tcp,
                    ip,
                    ep.port,
                    self.reuseaddr(),
                    self.owner_id(),
                )
                .map_err(map_net_ns_err)?;
            ep.port = chosen;
        }
        log::info!("tcp: bind {ep}");
        *self.local_endpoint.lock_save_irq() = Some(ep);
        Ok(())
    }

    async fn connect(&self, addr: SockAddr) -> elysia_lib::error::Result<()> {
        let remote: IpEndpoint = addr.try_into()?;
        if let Some(ref ns) = self.net_ns {
            let dst = ipv4_octets(remote.addr)?;
            let guard = ns.state.lock_save_irq();
            if !guard.allows_ipv4_dest(dst) {
                return Err(KernelError::Other("network unreachable"));
            }
            if !guard.is_bound(clone::net_ns::NetProto::Tcp, dst, remote.port) {
                return Err(KernelError::Other("connection refused"));
            }
            // Isolated netns has no loopback smoltcp interface yet; block eth0 escape.
            return Err(KernelError::Other("connection refused"));
        }
        let local_port = self
            .local_endpoint
            .lock_save_irq()
            .map(|ep| ep.port)
            .filter(|&p| p != 0)
            .unwrap_or_else(alloc_ephemeral_port);

        {
            let mut guard = sockets().lock_save_irq();
            let sock = guard.get_mut::<smoltcp::socket::tcp::Socket>(self.handle);
            self.apply_opts(sock);
        }

        tcp_connect(self.handle, remote, local_port)?;
        process_packets();

        let handle = self.handle;
        wait_socket_event_interruptible(|| {
            let guard = sockets().lock_save_irq();
            let state = guard.get::<smoltcp::socket::tcp::Socket>(handle).state();
            state == State::Established || state == State::Closed || state == State::CloseWait
        })
        .await?;

        let (state, local) = {
            let guard = sockets().lock_save_irq();
            let sock = guard.get::<smoltcp::socket::tcp::Socket>(handle);
            (sock.state(), sock.local_endpoint())
        };
        if state == State::Closed {
            return Err(KernelError::Other("connection refused"));
        }
        if let Some(l) = local {
            *self.local_endpoint.lock_save_irq() = Some(l);
        }
        Ok(())
    }

    async fn listen(&self, backlog: i32) -> Result<(), KernelError> {
        let mut backlogs = self.backlogs.lock_save_irq();
        let new_num_backlogs = clamp_backlog(backlog);
        backlogs.truncate(new_num_backlogs);
        self.num_backlogs.store(new_num_backlogs, Ordering::SeqCst);
        let res = self.refill_backlog_sockets(&mut backlogs);
        if res.is_ok()
            && let Some(ep) = *self.local_endpoint.lock_save_irq()
        {
            log::info!("tcp: listen {ep} (backlog={new_num_backlogs})");
        }
        res
    }

    async fn accept(&self) -> elysia_lib::error::Result<(Box<dyn SocketOps>, SockAddr)> {
        self.accept_with_flags(false).await
    }

    async fn accept_with_flags(
        &self,
        nonblock: bool,
    ) -> elysia_lib::error::Result<(Box<dyn SocketOps>, SockAddr)> {
        if self.num_backlogs.load(Ordering::Relaxed) == 0 {
            return Err(KernelError::InvalidValue);
        }
        loop {
            process_packets();
            if let Some((child, peer)) = self.try_pop_accepted() {
                if let Some(ep) = child.local_endpoint.lock_save_irq().as_ref() {
                    log::info!("tcp: accepted connection on {ep}");
                }
                return Ok((Box::new(child), peer));
            }
            if nonblock {
                return Err(KernelError::TryAgain);
            }
            wait_socket_event_interruptible(|| self.has_acceptable()).await?;
        }
    }

    async fn recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: RecvFlags,
    ) -> elysia_lib::error::Result<(usize, Option<SockAddr>)> {
        if count == 0 {
            return Ok((0, self.peer_addr()));
        }
        let nonblock = ctx.flags.contains(OpenFlags::O_NONBLOCK);
        let max_len = count.min(TCP_CHUNK_CAP);
        let mut tmp = vec![0u8; max_len];
        let handle = self.handle;

        loop {
            process_packets();
            let outcome = {
                let mut guard = sockets().lock_save_irq();
                let sock = guard.get_mut::<smoltcp::socket::tcp::Socket>(handle);
                let peer = sock.remote_endpoint().map(SockAddr::from);
                if sock.can_recv() {
                    match sock.recv_slice(&mut tmp) {
                        Ok(n) => Ok((n, peer)),
                        Err(_) => Err(KernelError::InvalidValue),
                    }
                } else if !sock.may_recv() {
                    Ok((0, peer))
                } else {
                    Err(KernelError::TryAgain)
                }
            };

            match outcome {
                Ok((n, peer)) => {
                    if n > 0 {
                        copy_to_user_slice(&tmp[..n], buf).await?;
                        process_packets();
                    }
                    return Ok((n, peer));
                }
                Err(KernelError::TryAgain) if nonblock => {
                    return Err(KernelError::TryAgain);
                }
                Err(KernelError::TryAgain) => {
                    wait_socket_event_interruptible(|| {
                        Self::read_ready_handle(handle, &self.alive)
                    })
                    .await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
        _addr: Option<SockAddr>,
    ) -> elysia_lib::error::Result<(usize, Option<SockAddr>)> {
        self.recv(ctx, buf, count, flags).await
    }

    async fn send(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
    ) -> elysia_lib::error::Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        let nonblock = ctx.flags.contains(OpenFlags::O_NONBLOCK);
        let send_len = count.min(TCP_CHUNK_CAP);
        let mut data = vec![0u8; send_len];
        copy_from_user_slice(buf, &mut data).await?;
        let handle = self.handle;

        loop {
            let outcome = {
                let mut guard = sockets().lock_save_irq();
                let sock = guard.get_mut::<smoltcp::socket::tcp::Socket>(handle);
                if sock.can_send() {
                    match sock.send_slice(&data) {
                        Ok(n) if n > 0 => Ok(n),
                        Ok(_) => Err(KernelError::TryAgain),
                        Err(_) => Err(KernelError::BrokenPipe),
                    }
                } else if !sock.may_send() {
                    Err(KernelError::BrokenPipe)
                } else {
                    Err(KernelError::TryAgain)
                }
            };

            match outcome {
                Ok(n) => {
                    process_packets();
                    return Ok(n);
                }
                Err(KernelError::TryAgain) if nonblock => {
                    return Err(KernelError::TryAgain);
                }
                Err(KernelError::TryAgain) => {
                    wait_socket_event_interruptible(|| {
                        Self::write_ready_handle(handle, &self.alive)
                    })
                    .await?;
                }
                Err(e) => return Err(e),
            }
        }
    }

    async fn sendto(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
        _addr: SockAddr,
    ) -> elysia_lib::error::Result<usize> {
        self.send(ctx, buf, count, flags).await
    }

    async fn shutdown(&self, _how: ShutdownHow) -> elysia_lib::error::Result<()> {
        let mut backlogs = self.backlogs.lock_save_irq();
        {
            let mut guard = sockets().lock_save_irq();
            for b in backlogs.iter() {
                guard
                    .get_mut::<smoltcp::socket::tcp::Socket>(b.handle)
                    .close();
            }
            guard
                .get_mut::<smoltcp::socket::tcp::Socket>(self.handle)
                .close();
        }
        backlogs.clear();
        drop(backlogs);
        process_packets();
        Ok(())
    }

    fn socket_domain(&self) -> i32 {
        AF_INET
    }

    fn socket_type(&self) -> i32 {
        SOCK_STREAM
    }

    fn local_addr(&self) -> Option<SockAddr> {
        let guard = sockets().lock_save_irq();
        guard
            .get::<smoltcp::socket::tcp::Socket>(self.handle)
            .local_endpoint()
            .or_else(|| *self.local_endpoint.lock_save_irq())
            .map(SockAddr::from)
    }

    fn peer_addr(&self) -> Option<SockAddr> {
        let guard = sockets().lock_save_irq();
        guard
            .get::<smoltcp::socket::tcp::Socket>(self.handle)
            .remote_endpoint()
            .map(SockAddr::from)
    }

    fn is_listening(&self) -> bool {
        self.num_backlogs.load(Ordering::Relaxed) > 0
    }

    fn sndbuf(&self) -> usize {
        self.sndbuf.load(Ordering::Relaxed)
    }

    fn set_sndbuf(&mut self, size: usize) {
        self.sndbuf.store(size, Ordering::Relaxed);
    }

    fn rcvbuf(&self) -> usize {
        self.rcvbuf.load(Ordering::Relaxed)
    }

    fn set_rcvbuf(&mut self, size: usize) {
        self.rcvbuf.store(size, Ordering::Relaxed);
    }

    fn keepalive(&self) -> bool {
        self.keepalive.load(Ordering::Relaxed)
    }

    fn set_keepalive(&mut self, enabled: bool) {
        self.keepalive.store(enabled, Ordering::Relaxed);
        let mut guard = sockets().lock_save_irq();
        let sock = guard.get_mut::<smoltcp::socket::tcp::Socket>(self.handle);
        self.apply_opts(sock);
    }

    fn nodelay(&self) -> bool {
        self.nodelay.load(Ordering::Relaxed)
    }

    fn set_nodelay(&mut self, enabled: bool) {
        self.nodelay.store(enabled, Ordering::Relaxed);
        let mut guard = sockets().lock_save_irq();
        let sock = guard.get_mut::<smoltcp::socket::tcp::Socket>(self.handle);
        self.apply_opts(sock);
    }

    fn reuseaddr(&self) -> bool {
        self.reuseaddr.load(Ordering::Relaxed)
    }

    fn set_reuseaddr(&mut self, enabled: bool) {
        self.reuseaddr.store(enabled, Ordering::Relaxed);
    }

    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = elysia_lib::error::Result<()>> + 'static + Send>> {
        let handle = self.handle;
        let alive = Arc::clone(&self.alive);
        let backlog_entries: Vec<(SocketHandle, Arc<TcpHandleLiveness>)> = self
            .backlogs
            .lock_save_irq()
            .iter()
            .map(|b| (b.handle, Arc::clone(&b.alive)))
            .collect();
        let is_listener = self.is_listening();

        Box::pin(async move {
            wait_socket_event(|| {
                if !alive.is_alive() {
                    return true;
                }
                let guard = sockets().lock_save_irq();
                if is_listener {
                    backlog_entries.iter().any(|(h, entry_alive)| {
                        if !entry_alive.is_alive() {
                            return true;
                        }
                        let Some((_, smoltcp::socket::Socket::Tcp(sock))) =
                            guard.iter().find(|(cur, _)| cur == h)
                        else {
                            return true;
                        };
                        socket_is_established_for_accept(sock.state())
                    })
                } else {
                    let Some((_, smoltcp::socket::Socket::Tcp(sock))) =
                        guard.iter().find(|(cur, _)| *cur == handle)
                    else {
                        return true;
                    };
                    sock.can_recv() || !sock.may_recv()
                }
            })
            .await;
            Ok(())
        })
    }

    fn poll_write_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = elysia_lib::error::Result<()>> + 'static + Send>> {
        let handle = self.handle;
        let alive = Arc::clone(&self.alive);
        Box::pin(async move {
            wait_socket_event(|| Self::write_ready_handle(handle, &alive)).await;
            Ok(())
        })
    }

    fn as_file(self: Box<Self>) -> Box<dyn FileOps> {
        self
    }
}
