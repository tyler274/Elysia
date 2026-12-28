//! `AF_UNIX` socket kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`net_unix`].

use crate::fs::open_file::FileCtx;
use crate::kernel::kpipe::KPipe;
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::net::sops::{RecvFlags, SendFlags};
use crate::net::{SockAddr, SockAddrUn, SocketOps};
use crate::process::fd_table::PassedFd;
use crate::process::thread_group::signal::{InterruptResult, Interruptable};
use crate::sync::{CondVar, OnceLock, SpinLock};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::future::poll_fn;
use core::pin::{Pin, pin};
use core::task::{Poll, Waker};
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::fs::OpenFlags;
use elysia_lib::memory::address::UA;
use elysia_lib::sync::condvar::WakeupType;
use elysia_lib::sync::waker_set::WakerSet;
use futures::FutureExt;
use net_unix::{
    DEFAULT_UNIX_BUF_SIZE, UnixCred, UnixDgramQueue, UnixEndpointTable, UnixError,
    UnixShutdownState, UnixSocketType, extract_unix_path, validate_scm_rights_count,
};

fn finish_wait<T, R>(guard: T, overflow: bool, waker: &Waker) -> Poll<R> {
    drop(guard);
    if overflow {
        waker.wake_by_ref();
    }
    Poll::Pending
}

fn map_err(err: UnixError) -> KernelError {
    match err {
        UnixError::InvalidValue => KernelError::InvalidValue,
        UnixError::NotFound => KernelError::Fs(FsError::NotFound),
        UnixError::TryAgain => KernelError::TryAgain,
        UnixError::NotSupported => KernelError::NotSupported,
    }
}

struct UnixPipeChannel {
    pipe: KPipe,
    peer_closed: CondVar<bool>,
    rights: SpinLock<VecDeque<Vec<PassedFd>>>,
}

impl UnixPipeChannel {
    fn new() -> Self {
        Self {
            pipe: KPipe::new().expect("KPipe creation failed"),
            peer_closed: CondVar::new(false),
            rights: SpinLock::new(VecDeque::new()),
        }
    }

    fn is_peer_closed(&self) -> bool {
        let mut closed = false;
        self.peer_closed.update(|c| {
            closed = *c;
            WakeupType::None
        });
        closed
    }

    fn mark_peer_closed(&self) {
        self.peer_closed.update(|c| {
            *c = true;
            WakeupType::All
        });
    }
}

struct UnixDgramChannel {
    queue: SpinLock<UnixDgramQueue<SockAddrUn>>,
    wakers: SpinLock<WakerSet>,
    peer_closed: CondVar<bool>,
    rights: SpinLock<VecDeque<Vec<PassedFd>>>,
}

impl UnixDgramChannel {
    fn new() -> Self {
        Self {
            queue: SpinLock::new(UnixDgramQueue::new()),
            wakers: SpinLock::new(WakerSet::new()),
            peer_closed: CondVar::new(false),
            rights: SpinLock::new(VecDeque::new()),
        }
    }

    fn mark_peer_closed(&self) {
        self.queue.lock_save_irq().mark_peer_closed();
        self.peer_closed.update(|c| {
            *c = true;
            WakeupType::All
        });
        self.wakers.lock_save_irq().wake_all();
    }
}

#[derive(Clone)]
enum Inbox {
    Pipe(Arc<UnixPipeChannel>),
    Datagram(Arc<UnixDgramChannel>),
}

impl Inbox {
    fn new(socket_type: UnixSocketType) -> Self {
        match socket_type {
            UnixSocketType::Stream | UnixSocketType::SeqPacket => {
                Inbox::Pipe(Arc::new(UnixPipeChannel::new()))
            }
            UnixSocketType::Datagram => Inbox::Datagram(Arc::new(UnixDgramChannel::new())),
        }
    }

    fn mark_peer_closed(&self) {
        match self {
            Inbox::Pipe(ch) => ch.mark_peer_closed(),
            Inbox::Datagram(ch) => ch.mark_peer_closed(),
        }
    }

    fn push_rights(&self, fds: Vec<PassedFd>) {
        if fds.is_empty() {
            return;
        }
        match self {
            Inbox::Pipe(ch) => ch.rights.lock_save_irq().push_back(fds),
            Inbox::Datagram(ch) => ch.rights.lock_save_irq().push_back(fds),
        }
    }

    fn pop_rights(&self) -> Vec<PassedFd> {
        match self {
            Inbox::Pipe(ch) => ch.rights.lock_save_irq().pop_front().unwrap_or_default(),
            Inbox::Datagram(ch) => ch.rights.lock_save_irq().pop_front().unwrap_or_default(),
        }
    }

    async fn send(
        &self,
        origin: SockAddrUn,
        buf: UA,
        count: usize,
        cred: Option<UnixCred>,
    ) -> Result<usize> {
        match self {
            Inbox::Pipe(ch) => ch.pipe.copy_from_user(buf, count).await,
            Inbox::Datagram(ch) => {
                let mut data = vec![0u8; count];
                copy_from_user_slice(buf, &mut data).await?;
                ch.queue.lock_save_irq().push_with_cred(origin, data, cred);
                ch.wakers.lock_save_irq().wake_all();
                Ok(count)
            }
        }
    }

    async fn recv(
        &self,
        buf: UA,
        count: usize,
        nonblock: bool,
    ) -> Result<(usize, Option<SockAddrUn>, Option<UnixCred>)> {
        match self {
            Inbox::Pipe(ch) => {
                if nonblock {
                    let n = ch.pipe.try_copy_to_user(buf, count).await?;
                    if n > 0 {
                        return Ok((n, None, None));
                    }
                    return if ch.is_peer_closed() {
                        Ok((0, None, None))
                    } else {
                        Err(KernelError::TryAgain)
                    };
                }
                let mut read_fut = pin!(ch.pipe.copy_to_user(buf, count));
                let mut closed_fut = pin!(ch.peer_closed.wait_until(|c| (*c).then_some(())));
                match poll_fn(|cx| {
                    if let Poll::Ready(r) = read_fut.as_mut().poll(cx) {
                        Poll::Ready(r)
                    } else if closed_fut.as_mut().poll(cx).is_ready() {
                        Poll::Ready(Ok(0))
                    } else {
                        Poll::Pending
                    }
                })
                .interruptable()
                .await
                {
                    InterruptResult::Interrupted => Err(KernelError::Interrupted),
                    InterruptResult::Uninterrupted(r) => Ok((r?, None, None)),
                }
            }
            Inbox::Datagram(ch) => {
                let msg = ch.queue.lock_save_irq().pop();
                if let Some(msg) = msg {
                    let n = msg.data.len().min(count);
                    copy_to_user_slice(&msg.data[..n], buf).await?;
                    Ok((n, Some(msg.sender), msg.cred))
                } else if nonblock {
                    Err(KernelError::TryAgain)
                } else {
                    Ok((0, None, None))
                }
            }
        }
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        match self {
            Inbox::Pipe(ch) => {
                let ch = ch.clone();
                Box::pin(async move {
                    let mut read_fut = Box::pin(ch.pipe.read_ready().fuse());
                    let mut closed_fut =
                        Box::pin(ch.peer_closed.wait_until(|c| (*c).then_some(())).fuse());
                    futures::select_biased! {
                        _ = read_fut => Ok(()),
                        _ = closed_fut => Ok(()),
                    }
                })
            }
            Inbox::Datagram(ch) => {
                let ch = ch.clone();
                Box::pin(poll_fn(move |cx| {
                    let q = ch.queue.lock_save_irq();
                    if !q.is_empty() || q.is_peer_closed() {
                        return Poll::Ready(Ok(()));
                    }
                    drop(q);
                    ch.wakers.lock_save_irq().register(cx.waker());
                    Poll::Pending
                }))
            }
        }
    }
}

type EndpointRegistry = UnixEndpointTable<Inbox, UnixSocket, Waker>;
static UNIX_ENDPOINTS: OnceLock<SpinLock<EndpointRegistry>> = OnceLock::new();

fn endpoints() -> &'static SpinLock<EndpointRegistry> {
    UNIX_ENDPOINTS.get_or_init(|| SpinLock::new(UnixEndpointTable::new()))
}

pub struct UnixSocket {
    socket_type: UnixSocketType,
    inbox: Inbox,
    peer_inbox: SpinLock<Option<Inbox>>,
    local_addr: SpinLock<Option<SockAddrUn>>,
    connected: SpinLock<bool>,
    listening: SpinLock<bool>,
    backlog: SpinLock<usize>,
    shutdown: SpinLock<UnixShutdownState>,
    passcred: bool,
    pending_cred: Option<UnixCred>,
    last_recv_cred: Option<UnixCred>,
    sndbuf: usize,
    rcvbuf: usize,
}

impl Drop for UnixSocket {
    fn drop(&mut self) {
        if let Some(peer) = self.peer_inbox.lock_save_irq().as_ref() {
            peer.mark_peer_closed();
        }
    }
}

impl UnixSocket {
    fn new(socket_type: UnixSocketType) -> Self {
        Self {
            socket_type,
            inbox: Inbox::new(socket_type),
            peer_inbox: SpinLock::new(None),
            local_addr: SpinLock::new(None),
            connected: SpinLock::new(false),
            listening: SpinLock::new(false),
            backlog: SpinLock::new(0),
            shutdown: SpinLock::new(UnixShutdownState::default()),
            passcred: false,
            pending_cred: None,
            last_recv_cred: None,
            sndbuf: DEFAULT_UNIX_BUF_SIZE,
            rcvbuf: DEFAULT_UNIX_BUF_SIZE,
        }
    }

    pub fn new_stream() -> Self {
        Self::new(UnixSocketType::Stream)
    }
    pub fn new_datagram() -> Self {
        Self::new(UnixSocketType::Datagram)
    }
    pub fn new_seqpacket() -> Self {
        Self::new(UnixSocketType::SeqPacket)
    }

    fn new_pair_with_type(socket_type: UnixSocketType) -> (Self, Self) {
        let a = Self::new(socket_type);
        let b = Self::new(socket_type);
        *a.peer_inbox.lock_save_irq() = Some(b.inbox.clone());
        *b.peer_inbox.lock_save_irq() = Some(a.inbox.clone());
        *a.connected.lock_save_irq() = true;
        *b.connected.lock_save_irq() = true;
        (a, b)
    }

    pub fn new_stream_pair() -> (Self, Self) {
        Self::new_pair_with_type(UnixSocketType::Stream)
    }
    pub fn new_datagram_pair() -> (Self, Self) {
        Self::new_pair_with_type(UnixSocketType::Datagram)
    }
    pub fn new_seqpacket_pair() -> (Self, Self) {
        Self::new_pair_with_type(UnixSocketType::SeqPacket)
    }

    fn path_bytes(saun: &SockAddrUn) -> Option<Vec<u8>> {
        extract_unix_path(&saun.path)
    }

    fn resolve_endpoint_inbox(saun: &SockAddrUn) -> Result<Inbox> {
        let path = Self::path_bytes(saun).ok_or(KernelError::InvalidValue)?;
        endpoints()
            .lock_save_irq()
            .get(&path)
            .ok_or(KernelError::Fs(FsError::NotFound))
            .map(|ep| ep.inbox.clone())
    }

    fn local_un(&self) -> SockAddrUn {
        self.local_addr.lock_save_irq().unwrap_or(SockAddrUn {
            family: crate::net::AF_UNIX as u16,
            path: [0; 108],
        })
    }
}

#[async_trait]
impl SocketOps for UnixSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        let SockAddr::Un(saun) = addr else {
            return Err(KernelError::InvalidValue);
        };
        let path = Self::path_bytes(&saun).ok_or(KernelError::InvalidValue)?;
        endpoints()
            .lock_save_irq()
            .bind(path, self.inbox.clone())
            .map_err(map_err)?;
        *self.local_addr.lock_save_irq() = Some(saun);
        Ok(())
    }

    async fn connect(&self, addr: SockAddr) -> Result<()> {
        let SockAddr::Un(saun) = addr else {
            return Err(KernelError::InvalidValue);
        };
        let path = Self::path_bytes(&saun).ok_or(KernelError::InvalidValue)?;
        let mut reg = endpoints().lock_save_irq();
        let ep = reg.get(&path).ok_or(KernelError::Fs(FsError::NotFound))?;
        if ep.listening {
            let server_sock = UnixSocket::new(UnixSocketType::Stream);
            *server_sock.local_addr.lock_save_irq() = Some(saun);
            *server_sock.peer_inbox.lock_save_irq() = Some(self.inbox.clone());
            *server_sock.connected.lock_save_irq() = true;
            let server_inbox = server_sock.inbox.clone();

            let waiters = reg.enqueue_pending(&path, server_sock).map_err(map_err)?;
            *self.peer_inbox.lock_save_irq() = Some(server_inbox);
            *self.connected.lock_save_irq() = true;
            for w in waiters {
                w.wake();
            }
            Ok(())
        } else {
            *self.peer_inbox.lock_save_irq() = Some(ep.inbox.clone());
            *self.connected.lock_save_irq() = true;
            Ok(())
        }
    }

    async fn listen(&self, backlog: i32) -> Result<()> {
        if !self.socket_type.supports_listen() {
            return Err(KernelError::NotSupported);
        }
        let path = self
            .local_addr
            .lock_save_irq()
            .as_ref()
            .and_then(Self::path_bytes)
            .ok_or(KernelError::InvalidValue)?;
        let cap = endpoints()
            .lock_save_irq()
            .listen(&path, backlog)
            .map_err(map_err)?;
        *self.listening.lock_save_irq() = true;
        *self.backlog.lock_save_irq() = cap;
        Ok(())
    }

    async fn accept(&self) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        if !*self.listening.lock_save_irq() {
            return Err(KernelError::InvalidValue);
        }
        let path = self
            .local_addr
            .lock_save_irq()
            .as_ref()
            .and_then(Self::path_bytes)
            .ok_or(KernelError::InvalidValue)?;

        let sock = poll_fn(|cx| {
            let mut reg = endpoints().lock_save_irq();
            match reg.dequeue_pending(&path) {
                Ok(Some(sock)) => Poll::Ready(Ok(sock)),
                Ok(None) => {
                    match reg.push_waiter_dedup(&path, cx.waker().clone(), Waker::will_wake) {
                        Ok(ov) => finish_wait(reg, ov, cx.waker()),
                        Err(e) => Poll::Ready(Err(map_err(e))),
                    }
                }
                Err(e) => Poll::Ready(Err(map_err(e))),
            }
        })
        .await?;

        let peer_addr = sock
            .local_addr
            .lock_save_irq()
            .map(SockAddr::Un)
            .ok_or(KernelError::InvalidValue)?;
        Ok((Box::new(sock), peer_addr))
    }

    async fn recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        if count == 0 || self.shutdown.lock_save_irq().read {
            return Ok((0, None));
        }
        let nonblock =
            ctx.flags.contains(OpenFlags::O_NONBLOCK) || flags.contains(RecvFlags::MSG_DONTWAIT);
        let (n, peer, cred) = self.inbox.recv(buf, count, nonblock).await?;
        self.last_recv_cred = cred;
        Ok((n, peer.map(SockAddr::Un)))
    }

    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
        _addr: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)> {
        self.recv(ctx, buf, count, flags).await
    }

    async fn send(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
    ) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        if self.shutdown.lock_save_irq().write {
            return Err(KernelError::BrokenPipe);
        }
        if self.socket_type.requires_connect_on_send() && !*self.connected.lock_save_irq() {
            return Err(KernelError::InvalidValue);
        }
        let peer = self
            .peer_inbox
            .lock_save_irq()
            .clone()
            .ok_or(KernelError::InvalidValue)?;
        let cred = self.pending_cred.take();
        peer.send(self.local_un(), buf, count, cred).await
    }

    async fn sendto(
        &mut self,
        _ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        _flags: SendFlags,
        addr: SockAddr,
    ) -> Result<usize> {
        let SockAddr::Un(saun) = addr else {
            return Err(KernelError::InvalidValue);
        };
        let peer_inbox = Self::resolve_endpoint_inbox(&saun)?;
        peer_inbox
            .send(self.local_un(), buf, count, self.pending_cred.take())
            .await
    }

    async fn shutdown(&self, how: crate::net::ShutdownHow) -> Result<()> {
        let mut notify_peer = false;
        {
            let mut sd = self.shutdown.lock_save_irq();
            match how {
                crate::net::ShutdownHow::Read => sd.shutdown_read(),
                crate::net::ShutdownHow::Write => {
                    sd.shutdown_write();
                    notify_peer = true;
                }
                crate::net::ShutdownHow::ReadWrite => {
                    sd.shutdown_both();
                    notify_peer = true;
                }
            }
        }
        if notify_peer && let Some(peer) = self.peer_inbox.lock_save_irq().as_ref() {
            peer.mark_peer_closed();
        }
        Ok(())
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        if *self.listening.lock_save_irq()
            && let Some(path) = self
                .local_addr
                .lock_save_irq()
                .as_ref()
                .and_then(Self::path_bytes)
        {
            return Box::pin(poll_fn(move |cx| {
                let mut reg = endpoints().lock_save_irq();
                let Some(ep) = reg.get_mut(&path) else {
                    return Poll::Ready(Ok(()));
                };
                if !ep.pending.is_empty() {
                    Poll::Ready(Ok(()))
                } else {
                    let ov = ep.push_waiter_dedup(cx.waker().clone(), Waker::will_wake);
                    finish_wait(reg, ov, cx.waker())
                }
            }));
        }
        self.inbox.poll_read_ready()
    }

    fn send_rights(&mut self, rights: Vec<PassedFd>) -> Result<()> {
        self.send_rights_to(rights, None)
    }

    fn send_rights_to(&mut self, rights: Vec<PassedFd>, addr: Option<&SockAddr>) -> Result<()> {
        if self.shutdown.lock_save_irq().write {
            return Err(KernelError::BrokenPipe);
        }
        validate_scm_rights_count(rights.len()).map_err(map_err)?;
        let peer = match addr {
            Some(SockAddr::Un(saun)) => Self::resolve_endpoint_inbox(saun)?,
            Some(_) => return Err(KernelError::InvalidValue),
            None => self
                .peer_inbox
                .lock_save_irq()
                .clone()
                .ok_or(KernelError::InvalidValue)?,
        };
        peer.push_rights(rights);
        Ok(())
    }

    fn recv_rights(&mut self) -> Vec<PassedFd> {
        self.inbox.pop_rights()
    }

    fn set_pending_sender_cred(&mut self, cred: Option<net_msg::UserCred>) {
        self.pending_cred = cred.map(|c| UnixCred {
            pid: c.pid,
            uid: c.uid,
            gid: c.gid,
        });
    }

    fn take_last_recv_cred(&mut self) -> Option<net_msg::UserCred> {
        self.last_recv_cred.take().map(|c| net_msg::UserCred {
            pid: c.pid,
            uid: c.uid,
            gid: c.gid,
        })
    }

    fn socket_domain(&self) -> i32 {
        crate::net::AF_UNIX
    }

    fn socket_type(&self) -> i32 {
        match self.socket_type {
            UnixSocketType::Stream => crate::net::SOCK_STREAM,
            UnixSocketType::Datagram => crate::net::SOCK_DGRAM,
            UnixSocketType::SeqPacket => crate::net::SOCK_SEQPACKET,
        }
    }

    fn is_listening(&self) -> bool {
        *self.listening.lock_save_irq()
    }
    fn passcred(&self) -> bool {
        self.passcred
    }
    fn set_passcred(&mut self, enabled: bool) {
        self.passcred = enabled;
    }
    fn sndbuf(&self) -> usize {
        self.sndbuf
    }
    fn set_sndbuf(&mut self, size: usize) {
        self.sndbuf = size;
    }
    fn rcvbuf(&self) -> usize {
        self.rcvbuf
    }
    fn set_rcvbuf(&mut self, size: usize) {
        self.rcvbuf = size;
    }
    fn as_file(self: Box<Self>) -> Box<dyn crate::fs::fops::FileOps> {
        self
    }
}
