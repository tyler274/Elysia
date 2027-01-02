//! `AF_UNIX` socket kernel facade backed by the pure-safe
//! `#![forbid(unsafe_code)]` crate [`net_unix`].

use crate::{
    fs::open_file::FileCtx,
    kernel::kpipe::KPipe,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    net::{
        SockAddr, SockAddrUn, SocketOps,
        sops::{RecvFlags, SendFlags},
    },
    process::fd_table::{PassedFd, select::PollFlags},
    process::thread_group::signal::{InterruptResult, Interruptable},
    sync::{CondVar, OnceLock, SpinLock},
};
use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::{
    future::poll_fn,
    pin::{Pin, pin},
    task::{Poll, Waker},
};
use elysia_lib::{
    error::{FsError, KernelError, Result},
    fs::OpenFlags,
    memory::address::{TUA, UA},
    sync::{condvar::WakeupType, waker_set::WakerSet},
};
use net_unix::{
    DEFAULT_UNIX_BUF_SIZE, UnixCred, UnixDgramQueue, UnixEndpointTable, UnixError, UnixIoctlCmd,
    UnixPipeSendOutcome, UnixShutdownState, UnixSocketType, UnixZeroRecvAction,
    classify_unix_ioctl, classify_unix_pipe_send, extract_unix_addr_key, unix_rights_send_gate,
    unix_zero_recv_action, validate_scm_rights_count,
};

fn to_ucred(c: UnixCred) -> net_msg::UserCred {
    net_msg::UserCred {
        pid: c.pid,
        uid: c.uid,
        gid: c.gid,
    }
}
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
const PEER_WRITE_CLOSED: u8 = 1;
const PEER_READ_CLOSED: u8 = 2;
pub(crate) struct UnixPipeChannel {
    pipe: KPipe,
    /// Bitmask: `PEER_WRITE_CLOSED` (recv EOF), `PEER_READ_CLOSED` (send EPIPE).
    peer_closed: CondVar<u8>,
    rights: SpinLock<VecDeque<Vec<PassedFd>>>,
}
impl UnixPipeChannel {
    fn new() -> Self {
        Self {
            pipe: KPipe::new().expect("KPipe creation failed"),
            peer_closed: CondVar::new(0),
            rights: SpinLock::new(VecDeque::new()),
        }
    }
    fn is_closed(&self, bit: u8) -> bool {
        let mut set = false;
        self.peer_closed.update(|m| {
            set = (*m & bit) != 0;
            WakeupType::None
        });
        set
    }
    fn mark_closed(&self, bits: u8) {
        self.peer_closed.update(|m| {
            *m |= bits;
            WakeupType::All
        });
    }
    fn wait_closed(&self, bit: u8) -> impl Future<Output = ()> + '_ {
        self.peer_closed
            .wait_until(move |m| ((*m & bit) != 0).then_some(()))
    }
}
pub(crate) struct UnixDgramChannel {
    queue: SpinLock<UnixDgramQueue<SockAddrUn>>,
    wakers: SpinLock<WakerSet>,
    rights: SpinLock<VecDeque<Vec<PassedFd>>>,
}
impl UnixDgramChannel {
    fn new() -> Self {
        Self {
            queue: SpinLock::new(UnixDgramQueue::new()),
            wakers: SpinLock::new(WakerSet::new()),
            rights: SpinLock::new(VecDeque::new()),
        }
    }
}
#[derive(Clone)]
pub(crate) enum Inbox {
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
    fn is_peer_read_closed(&self) -> bool {
        matches!(self, Inbox::Pipe(ch) if ch.is_closed(PEER_READ_CLOSED))
    }
    fn is_peer_write_closed(&self) -> bool {
        matches!(self, Inbox::Pipe(ch) if ch.is_closed(PEER_WRITE_CLOSED))
    }
    fn rights(&self) -> &SpinLock<VecDeque<Vec<PassedFd>>> {
        match self {
            Inbox::Pipe(ch) => &ch.rights,
            Inbox::Datagram(ch) => &ch.rights,
        }
    }
    fn has_data(&self) -> bool {
        match self {
            Inbox::Pipe(ch) => !ch.pipe.is_empty(),
            Inbox::Datagram(ch) => !ch.queue.lock_save_irq().is_empty(),
        }
    }
    fn mark_peer_closed(&self, read_closed: bool, write_closed: bool) {
        if let Inbox::Pipe(ch) = self {
            let bits =
                (read_closed as u8 * PEER_READ_CLOSED) | (write_closed as u8 * PEER_WRITE_CLOSED);
            if bits != 0 {
                ch.mark_closed(bits);
            }
        }
    }
    fn push_rights(&self, fds: Vec<PassedFd>) {
        if !fds.is_empty() {
            self.rights().lock_save_irq().push_back(fds);
        }
    }
    fn pop_rights(&self) -> Vec<PassedFd> {
        self.rights()
            .lock_save_irq()
            .pop_front()
            .unwrap_or_default()
    }
    fn peek_rights(&self) -> Vec<PassedFd> {
        self.rights()
            .lock_save_irq()
            .front()
            .cloned()
            .unwrap_or_default()
    }
    fn push_dgram(&self, origin: SockAddrUn, data: Vec<u8>, cred: Option<UnixCred>) -> Result<()> {
        match self {
            Inbox::Datagram(ch) => {
                ch.queue.lock_save_irq().push_with_cred(origin, data, cred);
                ch.wakers.lock_save_irq().wake_all();
                Ok(())
            }
            Inbox::Pipe(_) => Err(KernelError::NotSupported),
        }
    }
    async fn recv_dgram(
        &self,
        nonblock: bool,
        peek: bool,
    ) -> Result<Option<net_unix::UnixDatagram<SockAddrUn>>> {
        let Inbox::Datagram(ch) = self else {
            return Err(KernelError::NotSupported);
        };
        let take = |q: &mut UnixDgramQueue<SockAddrUn>| {
            if peek { q.front().cloned() } else { q.pop() }
        };
        let fut = poll_fn(|cx| {
            if let Some(m) = take(&mut ch.queue.lock_save_irq()) {
                return Poll::Ready(Ok(Some(m)));
            }
            if nonblock {
                return Poll::Ready(Err(KernelError::TryAgain));
            }
            ch.wakers.lock_save_irq().register(cx.waker());
            match take(&mut ch.queue.lock_save_irq()) {
                Some(m) => Poll::Ready(Ok(Some(m))),
                None => Poll::Pending,
            }
        });
        match fut.interruptable().await {
            InterruptResult::Interrupted => Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(r) => r,
        }
    }
    async fn send(
        &self,
        origin: SockAddrUn,
        buf: UA,
        count: usize,
        cred: Option<UnixCred>,
        nonblock: bool,
        sender_inbox: &Inbox,
    ) -> Result<usize> {
        match self {
            Inbox::Pipe(ch) => {
                if classify_unix_pipe_send(sender_inbox.is_peer_read_closed(), nonblock, 1)
                    == UnixPipeSendOutcome::BrokenPipe
                {
                    return Err(KernelError::BrokenPipe);
                }
                if nonblock {
                    let n = ch.pipe.try_copy_from_user(buf, count).await?;
                    return match classify_unix_pipe_send(false, true, n) {
                        UnixPipeSendOutcome::TryAgain => Err(KernelError::TryAgain),
                        _ => Ok(n),
                    };
                }
                let mut write_fut = pin!(ch.pipe.copy_from_user(buf, count));
                let Inbox::Pipe(sender_ch) = sender_inbox else {
                    return write_fut.await;
                };
                let mut closed_fut = pin!(sender_ch.wait_closed(PEER_READ_CLOSED));
                match poll_fn(|cx| {
                    if let Poll::Ready(r) = write_fut.as_mut().poll(cx) {
                        Poll::Ready(r)
                    } else if closed_fut.as_mut().poll(cx).is_ready() {
                        Poll::Ready(Err(KernelError::BrokenPipe))
                    } else {
                        Poll::Pending
                    }
                })
                .interruptable()
                .await
                {
                    InterruptResult::Interrupted => Err(KernelError::Interrupted),
                    InterruptResult::Uninterrupted(r) => r,
                }
            }
            Inbox::Datagram(_) => {
                if count > DEFAULT_UNIX_BUF_SIZE {
                    return Err(KernelError::TooLarge);
                }
                let mut data = vec![0u8; count];
                copy_from_user_slice(buf, &mut data).await?;
                self.push_dgram(origin, data, cred)?;
                Ok(count)
            }
        }
    }
    async fn recv(
        &self,
        buf: UA,
        count: usize,
        nonblock: bool,
        peek: bool,
    ) -> Result<(usize, Option<SockAddrUn>, Option<UnixCred>)> {
        match self {
            Inbox::Pipe(ch) => {
                if nonblock {
                    let n = ch.pipe.copy_to_user_mode(buf, count, true, peek).await?;
                    if n > 0 {
                        return Ok((n, None, None));
                    }
                    return if ch.is_closed(PEER_WRITE_CLOSED) {
                        Ok((0, None, None))
                    } else {
                        Err(KernelError::TryAgain)
                    };
                }
                let n = pipe::read_pipe_blocking(
                    || ch.pipe.copy_to_user_mode(buf, count, true, peek),
                    || async {
                        let rf = ch.pipe.read_ready();
                        let cf = ch.wait_closed(PEER_WRITE_CLOSED);
                        match pipe::wait_read_or_eof_with(rf, cf).interruptable().await {
                            InterruptResult::Interrupted => Err(KernelError::Interrupted),
                            InterruptResult::Uninterrupted(g) => Ok(g),
                        }
                    },
                )
                .await?;
                Ok((n, None, None))
            }
            Inbox::Datagram(_) => match self.recv_dgram(nonblock, peek).await? {
                Some(msg) => {
                    let n = msg.data.len().min(count);
                    copy_to_user_slice(&msg.data[..n], buf).await?;
                    Ok((n, Some(msg.sender), msg.cred))
                }
                None => Ok((0, None, None)),
            },
        }
    }
    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        match self {
            Inbox::Pipe(ch) => {
                let ch = ch.clone();
                Box::pin(async move {
                    let _ = pipe::wait_read_or_eof_with(
                        ch.pipe.read_ready(),
                        ch.wait_closed(PEER_WRITE_CLOSED),
                    )
                    .await;
                    Ok(())
                })
            }
            Inbox::Datagram(ch) => {
                let ch = ch.clone();
                Box::pin(poll_fn(move |cx| {
                    ch.wakers.lock_save_irq().register(cx.waker());
                    if !ch.queue.lock_save_irq().is_empty() {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    }
                }))
            }
        }
    }
}
fn current_cred() -> UnixCred {
    let task = crate::sched::current_work();
    let creds = task.creds.lock_save_irq();
    UnixCred {
        pid: task.process.tgid.value() as i32,
        uid: creds.euid().into(),
        gid: creds.egid().into(),
    }
}
pub(crate) type EndpointRegistry = UnixEndpointTable<(Inbox, UnixCred), UnixSocket, Waker>;
pub(crate) fn new_endpoint_registry() -> EndpointRegistry {
    UnixEndpointTable::new()
}
static UNIX_ENDPOINTS: OnceLock<SpinLock<EndpointRegistry>> = OnceLock::new();
fn endpoints() -> &'static SpinLock<EndpointRegistry> {
    UNIX_ENDPOINTS.get_or_init(|| SpinLock::new(UnixEndpointTable::new()))
}
fn is_abstract_key(key: &[u8]) -> bool {
    key.first() == Some(&0)
}
fn endpoints_for<'a>(
    net_ns: &'a Option<Arc<crate::net::NetNsState>>,
    key: &[u8],
) -> &'a SpinLock<EndpointRegistry> {
    // Abstract AF_UNIX names are scoped per network namespace; pathname sockets
    // stay in the global VFS-keyed table.
    if is_abstract_key(key)
        && let Some(ns) = net_ns.as_ref()
    {
        &ns.unix_endpoints
    } else {
        endpoints()
    }
}
pub(crate) fn bind_inode(id: elysia_lib::fs::InodeId, path: &str) {
    endpoints()
        .lock_save_irq()
        .bind_inode((id.fs_id(), id.inode_id()), path.as_bytes().to_vec());
}
pub(crate) fn unbind_inode(id: elysia_lib::fs::InodeId) {
    if let Some(ep) = endpoints()
        .lock_save_irq()
        .unbind_inode((id.fs_id(), id.inode_id()))
    {
        for w in ep.waiters {
            w.wake();
        }
    }
}
pub struct UnixSocket {
    socket_type: UnixSocketType,
    net_ns: Option<Arc<crate::net::NetNsState>>,
    inbox: Inbox,
    peer_inbox: SpinLock<Option<Inbox>>,
    local_addr: SpinLock<Option<SockAddrUn>>,
    peer_addr: SpinLock<Option<SockAddrUn>>,
    peer_cred: SpinLock<Option<UnixCred>>,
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
            peer.mark_peer_closed(true, true);
        }
    }
}
impl UnixSocket {
    fn new_in_net_ns(
        socket_type: UnixSocketType,
        net_ns: Option<Arc<crate::net::NetNsState>>,
    ) -> Self {
        Self {
            socket_type,
            net_ns,
            inbox: Inbox::new(socket_type),
            peer_inbox: SpinLock::new(None),
            local_addr: SpinLock::new(None),
            peer_addr: SpinLock::new(None),
            peer_cred: SpinLock::new(None),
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
    fn new(socket_type: UnixSocketType) -> Self {
        Self::new_in_net_ns(socket_type, crate::net::current_net_ns())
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
    fn set_peer(&self, inbox: Inbox, addr: SockAddrUn, cred: UnixCred) {
        *self.peer_inbox.lock_save_irq() = Some(inbox);
        *self.peer_addr.lock_save_irq() = Some(addr);
        *self.peer_cred.lock_save_irq() = Some(cred);
        *self.connected.lock_save_irq() = true;
    }
    fn new_pair_with_type(socket_type: UnixSocketType) -> (Self, Self) {
        let (a, b, c) = (
            Self::new(socket_type),
            Self::new(socket_type),
            current_cred(),
        );
        let unnamed = a.local_un();
        a.set_peer(b.inbox.clone(), unnamed, c);
        b.set_peer(a.inbox.clone(), unnamed, c);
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
        extract_unix_addr_key(&saun.path)
    }
    fn resolve_endpoint_inbox(&self, saun: &SockAddrUn) -> Result<Inbox> {
        let path = Self::path_bytes(saun).ok_or(KernelError::InvalidValue)?;
        endpoints_for(&self.net_ns, &path)
            .lock_save_irq()
            .get(&path)
            .ok_or(KernelError::Fs(FsError::NotFound))
            .map(|ep| ep.inbox.0.clone())
    }
    fn local_un(&self) -> SockAddrUn {
        self.local_addr.lock_save_irq().unwrap_or(SockAddrUn {
            family: crate::net::AF_UNIX as u16,
            path: [0; 108],
        })
    }
    fn resolve_tx_peer(&self, addr: Option<&SockAddr>, check_connect: bool) -> Result<Inbox> {
        if self.shutdown.lock_save_irq().write {
            return Err(KernelError::BrokenPipe);
        }
        match addr {
            Some(SockAddr::Un(saun)) => self.resolve_endpoint_inbox(saun),
            Some(_) => Err(KernelError::InvalidValue),
            None => {
                if check_connect
                    && self.socket_type.requires_connect_on_send()
                    && !*self.connected.lock_save_irq()
                {
                    return Err(KernelError::InvalidValue);
                }
                self.peer_inbox
                    .lock_save_irq()
                    .clone()
                    .ok_or(KernelError::InvalidValue)
            }
        }
    }
    fn take_tx_cred(&mut self) -> Option<UnixCred> {
        self.pending_cred.take().or_else(|| Some(current_cred()))
    }
    async fn send_inner(
        &mut self,
        ctx: &FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
        addr: Option<&SockAddr>,
    ) -> Result<usize> {
        let nonblock =
            ctx.flags.contains(OpenFlags::O_NONBLOCK) || flags.contains(SendFlags::MSG_DONT_WAIT);
        let peer = self.resolve_tx_peer(addr, addr.is_none())?;
        let cred = self.take_tx_cred();
        peer.send(self.local_un(), buf, count, cred, nonblock, &self.inbox)
            .await
    }
}
#[async_trait]
impl SocketOps for UnixSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        let SockAddr::Un(saun) = addr else {
            return Err(KernelError::InvalidValue);
        };
        let path = Self::path_bytes(&saun).ok_or(KernelError::InvalidValue)?;
        endpoints_for(&self.net_ns, &path)
            .lock_save_irq()
            .bind(path, (self.inbox.clone(), current_cred()))
            .map_err(map_err)?;
        *self.local_addr.lock_save_irq() = Some(saun);
        Ok(())
    }
    async fn connect(&self, addr: SockAddr) -> Result<()> {
        let SockAddr::Un(saun) = addr else {
            return Err(KernelError::InvalidValue);
        };
        let path = Self::path_bytes(&saun).ok_or(KernelError::InvalidValue)?;
        let caller = current_cred();
        let (peer_inbox, peer_cred, waiters) = {
            let mut reg = endpoints_for(&self.net_ns, &path).lock_save_irq();
            let ep = reg.get(&path).ok_or(KernelError::Fs(FsError::NotFound))?;
            if ep.listening {
                let server_sock = UnixSocket::new_in_net_ns(self.socket_type, self.net_ns.clone());
                *server_sock.local_addr.lock_save_irq() = Some(saun);
                server_sock.set_peer(self.inbox.clone(), self.local_un(), caller);
                let (server_inbox, server_cred) = (server_sock.inbox.clone(), ep.inbox.1);
                let waiters = reg.enqueue_pending(&path, server_sock).map_err(map_err)?;
                (server_inbox, server_cred, waiters)
            } else {
                (ep.inbox.0.clone(), ep.inbox.1, Vec::new())
            }
        };
        self.set_peer(peer_inbox, saun, peer_cred);
        for w in waiters {
            w.wake();
        }
        Ok(())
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
        let cap = endpoints_for(&self.net_ns, &path)
            .lock_save_irq()
            .listen(&path, backlog)
            .map_err(map_err)?;
        *self.listening.lock_save_irq() = true;
        *self.backlog.lock_save_irq() = cap;
        Ok(())
    }
    async fn accept(&self) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        self.accept_with_flags(false).await
    }
    async fn accept_with_flags(&self, nonblock: bool) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        if !*self.listening.lock_save_irq() {
            return Err(KernelError::InvalidValue);
        }
        let path = self
            .local_addr
            .lock_save_irq()
            .as_ref()
            .and_then(Self::path_bytes)
            .ok_or(KernelError::InvalidValue)?;
        let sock = match poll_fn(|cx| {
            let mut reg = endpoints_for(&self.net_ns, &path).lock_save_irq();
            match reg.dequeue_pending(&path) {
                Ok(Some(sock)) => Poll::Ready(Ok(sock)),
                Ok(None) if nonblock => Poll::Ready(Err(KernelError::TryAgain)),
                Ok(None) => {
                    match reg.push_waiter_dedup(&path, cx.waker().clone(), Waker::will_wake) {
                        Ok(ov) => finish_wait(reg, ov, cx.waker()),
                        Err(e) => Poll::Ready(Err(map_err(e))),
                    }
                }
                Err(e) => Poll::Ready(Err(map_err(e))),
            }
        })
        .interruptable()
        .await
        {
            InterruptResult::Interrupted => return Err(KernelError::Interrupted),
            InterruptResult::Uninterrupted(r) => r?,
        };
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
        if self.shutdown.lock_save_irq().read {
            return Ok((0, None));
        }
        let nonblock =
            ctx.flags.contains(OpenFlags::O_NONBLOCK) || flags.contains(RecvFlags::MSG_DONTWAIT);
        let peek = flags.contains(RecvFlags::MSG_PEEK);
        if count == 0 {
            let is_probe = flags.intersects(RecvFlags::MSG_PEEK | RecvFlags::MSG_TRUNC);
            return match unix_zero_recv_action(
                is_probe,
                !self.inbox.rights().lock_save_irq().is_empty(),
                self.inbox.has_data(),
                self.inbox.is_peer_write_closed(),
                nonblock,
            ) {
                UnixZeroRecvAction::ReturnZero => Ok((0, None)),
                UnixZeroRecvAction::TryAgain => Err(KernelError::TryAgain),
            };
        }
        let (n, peer, cred) = self.inbox.recv(buf, count, nonblock, peek).await?;
        self.last_recv_cred = cred;
        Ok((n, peer.map(SockAddr::Un)))
    }
    async fn recv_bytes(
        &mut self,
        ctx: &mut FileCtx,
        flags: RecvFlags,
    ) -> Result<(Vec<u8>, Option<SockAddr>)> {
        if self.shutdown.lock_save_irq().read {
            return Ok((Vec::new(), None));
        }
        let nonblock =
            ctx.flags.contains(OpenFlags::O_NONBLOCK) || flags.contains(RecvFlags::MSG_DONTWAIT);
        let peek = flags.contains(RecvFlags::MSG_PEEK);
        match self.inbox.recv_dgram(nonblock, peek).await? {
            Some(msg) => {
                self.last_recv_cred = msg.cred;
                Ok((msg.data, Some(SockAddr::Un(msg.sender))))
            }
            None => Ok((Vec::new(), None)),
        }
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
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
    ) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        self.send_inner(ctx, buf, count, flags, None).await
    }
    async fn sendto(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
        addr: SockAddr,
    ) -> Result<usize> {
        self.send_inner(ctx, buf, count, flags, Some(&addr)).await
    }
    async fn send_bytes_to(
        &mut self,
        _ctx: &mut FileCtx,
        data: Vec<u8>,
        _flags: SendFlags,
        addr: Option<SockAddr>,
    ) -> Result<usize> {
        let peer = self.resolve_tx_peer(addr.as_ref(), true)?;
        let len = data.len();
        peer.push_dgram(self.local_un(), data, self.take_tx_cred())?;
        Ok(len)
    }
    async fn shutdown(&self, how: crate::net::ShutdownHow) -> Result<()> {
        let (close_peer_read, close_peer_write) =
            self.shutdown.lock_save_irq().apply_how(how as u8);
        if let Some(peer) = self.peer_inbox.lock_save_irq().as_ref() {
            peer.mark_peer_closed(close_peer_read, close_peer_write);
        }
        Ok(())
    }
    fn poll_edge_gens(&self) -> Option<(u64, u64)> {
        let Inbox::Pipe(ch) = &self.inbox else {
            return None;
        };
        let out_gen = self
            .peer_inbox
            .lock_save_irq()
            .as_ref()
            .and_then(|p| match p {
                Inbox::Pipe(pc) => Some(pc.pipe.write_edge_gen()),
                _ => None,
            })
            .unwrap_or(0);
        Some((ch.pipe.read_edge_gen(), out_gen))
    }
    fn poll_override(&self, events: PollFlags) -> Option<crate::fs::fops::PollFlagsFut> {
        if *self.listening.lock_save_irq() {
            return None;
        }
        let (Inbox::Pipe(ch), req) = (self.inbox.clone(), events.bits()) else {
            return None;
        };
        let pp = self
            .peer_inbox
            .lock_save_irq()
            .as_ref()
            .and_then(|p| match p {
                Inbox::Pipe(pc) => Some(pc.pipe.clone()),
                _ => None,
            });
        Some(Box::pin(async move {
            let snap = || {
                (
                    !ch.pipe.is_empty(),
                    pp.as_ref().is_some_and(|p| !p.is_full()),
                    ch.is_closed(PEER_WRITE_CLOSED),
                    ch.is_closed(PEER_READ_CLOSED),
                )
            };
            let rev = pipe::poll_pipe_channel(
                || ch.pipe.read_ready(),
                || async {
                    match &pp {
                        Some(p) => p.write_ready().await,
                        None => core::future::pending().await,
                    }
                },
                || ch.wait_closed(PEER_WRITE_CLOSED),
                || ch.wait_closed(PEER_READ_CLOSED),
                snap,
                true,
                true,
                req,
            )
            .await;
            Ok(PollFlags::from_bits_retain(rev))
        }))
    }
    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        if *self.listening.lock_save_irq()
            && let Some(path) = self
                .local_addr
                .lock_save_irq()
                .as_ref()
                .and_then(Self::path_bytes)
        {
            let net_ns = self.net_ns.clone();
            return Box::pin(poll_fn(move |cx| {
                let mut reg = endpoints_for(&net_ns, &path).lock_save_irq();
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
    fn poll_write_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>> {
        let peer = self.peer_inbox.lock_save_irq().clone();
        let self_inbox = self.inbox.clone();
        if let (Some(Inbox::Pipe(peer_ch)), Inbox::Pipe(self_ch)) = (peer, self_inbox) {
            Box::pin(async move {
                let _ = pipe::wait_read_or_eof_with(
                    peer_ch.pipe.write_ready(),
                    self_ch.wait_closed(PEER_READ_CLOSED),
                )
                .await;
                Ok(())
            })
        } else {
            Box::pin(async { Ok(()) })
        }
    }
    fn send_rights(&mut self, rights: Vec<PassedFd>) -> Result<()> {
        self.send_rights_to(rights, None, false)
    }
    fn send_rights_to(
        &mut self,
        rights: Vec<PassedFd>,
        addr: Option<&SockAddr>,
        nonblock: bool,
    ) -> Result<()> {
        let peer = self.resolve_tx_peer(addr, false)?;
        let full = matches!(&peer, Inbox::Pipe(ch) if ch.pipe.is_full());
        match unix_rights_send_gate(self.inbox.is_peer_read_closed(), nonblock, full) {
            UnixPipeSendOutcome::BrokenPipe => return Err(KernelError::BrokenPipe),
            UnixPipeSendOutcome::TryAgain => return Err(KernelError::TryAgain),
            UnixPipeSendOutcome::WriteOk => {}
        }
        validate_scm_rights_count(rights.len()).map_err(map_err)?;
        peer.push_rights(rights);
        Ok(())
    }
    fn recv_rights(&mut self) -> Vec<PassedFd> {
        self.inbox.pop_rights()
    }
    fn peek_rights(&mut self) -> Vec<PassedFd> {
        self.inbox.peek_rights()
    }
    fn set_pending_sender_cred(&mut self, cred: Option<net_msg::UserCred>) {
        self.pending_cred = cred.map(|c| UnixCred {
            pid: c.pid,
            uid: c.uid,
            gid: c.gid,
        });
    }
    fn take_last_recv_cred(&mut self) -> Option<net_msg::UserCred> {
        self.last_recv_cred.take().map(to_ucred)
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
    fn local_addr(&self) -> Option<SockAddr> {
        self.local_addr.lock_save_irq().map(SockAddr::Un)
    }
    fn peer_addr(&self) -> Option<SockAddr> {
        self.peer_addr.lock_save_irq().map(SockAddr::Un)
    }
    fn peer_cred(&self) -> Option<net_msg::UserCred> {
        self.peer_cred.lock_save_irq().map(to_ucred)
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
    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        let len = match classify_unix_ioctl(request).ok_or(KernelError::NotATty)? {
            UnixIoctlCmd::OutQueue => match self.peer_inbox.lock_save_irq().as_ref() {
                Some(Inbox::Pipe(ch)) => ch.pipe.occupied_len(),
                _ => 0,
            },
            UnixIoctlCmd::InQueue => match &self.inbox {
                Inbox::Pipe(ch) => ch.pipe.occupied_len(),
                Inbox::Datagram(ch) => ch.queue.lock_save_irq().front().map_or(0, |m| m.data.len()),
            },
        };
        crate::memory::uaccess::copy_to_user(TUA::<i32>::from_value(argp), len as i32).await?;
        Ok(0)
    }
    fn as_file(self: Box<Self>) -> Box<dyn crate::fs::fops::FileOps> {
        self
    }
}
