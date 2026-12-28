use crate::fs::fops::FileOps;
use crate::fs::open_file::FileCtx;
use crate::net::{ShutdownHow, SockAddr};
use crate::process::fd_table::PassedFd;
use alloc::{boxed::Box, vec::Vec};
use async_trait::async_trait;
use core::pin::Pin;
use elysia_lib::error::KernelError;
use elysia_lib::memory::address::UA;
pub use net_sockopt::{DEFAULT_SOCKBUF, RecvFlags, SendFlags};

#[async_trait]
pub trait SocketOps: Send + Sync {
    async fn bind(&self, _addr: SockAddr) -> elysia_lib::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    async fn connect(&self, _addr: SockAddr) -> elysia_lib::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    async fn listen(&self, _backlog: i32) -> elysia_lib::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    async fn accept(&self) -> elysia_lib::error::Result<(Box<dyn SocketOps>, SockAddr)> {
        Err(KernelError::NotSupported)
    }

    async fn accept_with_flags(
        &self,
        _nonblock: bool,
    ) -> elysia_lib::error::Result<(Box<dyn SocketOps>, SockAddr)> {
        self.accept().await
    }

    async fn recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
    ) -> elysia_lib::error::Result<(usize, Option<SockAddr>)>;
    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
        addr: Option<SockAddr>,
    ) -> elysia_lib::error::Result<(usize, Option<SockAddr>)>;
    async fn send(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
    ) -> elysia_lib::error::Result<usize>;
    async fn sendto(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
        addr: SockAddr,
    ) -> elysia_lib::error::Result<usize>;

    async fn shutdown(&self, _how: ShutdownHow) -> elysia_lib::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    fn socket_domain(&self) -> i32 {
        crate::net::AF_INET
    }

    fn socket_type(&self) -> i32 {
        crate::net::SOCK_STREAM
    }

    fn local_addr(&self) -> Option<SockAddr> {
        None
    }

    fn peer_addr(&self) -> Option<SockAddr> {
        None
    }

    fn is_listening(&self) -> bool {
        false
    }

    fn passcred(&self) -> bool {
        false
    }

    fn set_passcred(&mut self, _enabled: bool) {}

    fn sndbuf(&self) -> usize {
        DEFAULT_SOCKBUF
    }

    fn set_sndbuf(&mut self, _size: usize) {}

    fn rcvbuf(&self) -> usize {
        DEFAULT_SOCKBUF
    }

    fn set_rcvbuf(&mut self, _size: usize) {}

    fn keepalive(&self) -> bool {
        false
    }

    fn set_keepalive(&mut self, _enabled: bool) {}

    fn nodelay(&self) -> bool {
        false
    }

    fn set_nodelay(&mut self, _enabled: bool) {}

    fn reuseaddr(&self) -> bool {
        false
    }

    fn set_reuseaddr(&mut self, _enabled: bool) {}

    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = elysia_lib::error::Result<()>> + 'static + Send>> {
        Box::pin(async { Err(KernelError::NotSupported) })
    }

    fn poll_write_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = elysia_lib::error::Result<()>> + 'static + Send>> {
        Box::pin(async { Ok(()) })
    }

    fn send_rights(&mut self, _rights: Vec<PassedFd>) -> elysia_lib::error::Result<()> {
        Err(KernelError::NotSupported)
    }

    fn send_rights_to(
        &mut self,
        rights: Vec<PassedFd>,
        _addr: Option<&SockAddr>,
    ) -> elysia_lib::error::Result<()> {
        self.send_rights(rights)
    }

    fn recv_rights(&mut self) -> Vec<PassedFd> {
        Vec::new()
    }

    fn set_pending_sender_cred(&mut self, _cred: Option<net_msg::UserCred>) {}

    fn take_last_recv_cred(&mut self) -> Option<net_msg::UserCred> {
        None
    }

    fn as_file(self: Box<Self>) -> Box<dyn FileOps>;
}

#[async_trait]
impl<T> FileOps for T
where
    T: SocketOps,
{
    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = elysia_lib::error::Result<()>> + 'static + Send>> {
        SocketOps::poll_read_ready(self)
    }

    fn poll_write_ready(
        &self,
    ) -> Pin<Box<dyn Future<Output = elysia_lib::error::Result<()>> + 'static + Send>> {
        SocketOps::poll_write_ready(self)
    }
    async fn read(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
    ) -> elysia_lib::error::Result<usize> {
        self.recv(ctx, buf, count, RecvFlags::empty())
            .await
            .map(|(len, _)| len)
    }

    async fn readat(
        &mut self,
        _buf: UA,
        _count: usize,
        _offset: u64,
    ) -> elysia_lib::error::Result<usize> {
        Err(KernelError::NotSupported)
    }

    async fn write(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
    ) -> elysia_lib::error::Result<usize> {
        self.send(ctx, buf, count, SendFlags::empty()).await
    }

    async fn writeat(
        &mut self,
        _buf: UA,
        _count: usize,
        _offset: u64,
    ) -> elysia_lib::error::Result<usize> {
        Err(KernelError::NotSupported)
    }

    fn as_socket(&mut self) -> Option<&mut dyn SocketOps> {
        Some(self)
    }
}
