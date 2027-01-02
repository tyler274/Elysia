use crate::fs::fops::FileOps;
use crate::fs::open_file::FileCtx;
use crate::fs::syscalls::iov::IoVec;
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::net::{ShutdownHow, SockAddr};
use crate::process::fd_table::PassedFd;
use alloc::{boxed::Box, vec::Vec};
use async_trait::async_trait;
use core::pin::Pin;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::UA;
pub use net_sockopt::{DEFAULT_SOCKBUF, RecvFlags, SendFlags};

type ReadyFut = Pin<Box<dyn Future<Output = Result<()>> + 'static + Send>>;

#[async_trait]
pub trait SocketOps: Send + Sync {
    async fn bind(&self, _addr: SockAddr) -> Result<()> {
        Err(KernelError::NotSupported)
    }
    async fn connect(&self, _addr: SockAddr) -> Result<()> {
        Err(KernelError::NotSupported)
    }
    async fn listen(&self, _backlog: i32) -> Result<()> {
        Err(KernelError::NotSupported)
    }
    async fn accept(&self) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        Err(KernelError::NotSupported)
    }
    async fn accept_with_flags(&self, _nonblock: bool) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        self.accept().await
    }
    async fn recv(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)>;
    async fn recvfrom(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: RecvFlags,
        addr: Option<SockAddr>,
    ) -> Result<(usize, Option<SockAddr>)>;
    async fn send(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
    ) -> Result<usize>;
    async fn sendto(
        &mut self,
        ctx: &mut FileCtx,
        buf: UA,
        count: usize,
        flags: SendFlags,
        addr: SockAddr,
    ) -> Result<usize>;
    async fn send_bytes_to(
        &mut self,
        _ctx: &mut FileCtx,
        _data: Vec<u8>,
        _flags: SendFlags,
        _addr: Option<SockAddr>,
    ) -> Result<usize> {
        Err(KernelError::NotSupported)
    }
    async fn recv_bytes(
        &mut self,
        _ctx: &mut FileCtx,
        _flags: RecvFlags,
    ) -> Result<(Vec<u8>, Option<SockAddr>)> {
        Err(KernelError::NotSupported)
    }
    async fn shutdown(&self, _how: ShutdownHow) -> Result<()> {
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
    fn peer_cred(&self) -> Option<net_msg::UserCred> {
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
    fn poll_override(
        &self,
        _events: crate::process::fd_table::select::PollFlags,
    ) -> Option<crate::fs::fops::PollFlagsFut> {
        None
    }
    fn poll_edge_gens(&self) -> Option<(u64, u64)> {
        None
    }
    fn poll_read_ready(&self) -> ReadyFut {
        Box::pin(async { Err(KernelError::NotSupported) })
    }
    fn poll_write_ready(&self) -> ReadyFut {
        Box::pin(async { Ok(()) })
    }
    fn send_rights(&mut self, _rights: Vec<PassedFd>) -> Result<()> {
        Err(KernelError::NotSupported)
    }
    fn send_rights_to(
        &mut self,
        rights: Vec<PassedFd>,
        _addr: Option<&SockAddr>,
        _nonblock: bool,
    ) -> Result<()> {
        self.send_rights(rights)
    }
    fn recv_rights(&mut self) -> Vec<PassedFd> {
        Vec::new()
    }
    fn peek_rights(&mut self) -> Vec<PassedFd> {
        Vec::new()
    }
    fn set_pending_sender_cred(&mut self, _cred: Option<net_msg::UserCred>) {}
    fn take_last_recv_cred(&mut self) -> Option<net_msg::UserCred> {
        None
    }
    fn attach_filter(&mut self, _filter: net_sockopt::cbpf::ValidatedCbpf) -> Result<()> {
        Err(KernelError::OpNotSupported)
    }
    fn detach_filter(&mut self) -> Result<()> {
        Ok(())
    }
    async fn ioctl(&mut self, _ctx: &mut FileCtx, _request: usize, _argp: usize) -> Result<usize> {
        Err(KernelError::NotATty)
    }
    fn as_file(self: Box<Self>) -> Box<dyn FileOps>;
}

#[async_trait]
impl<T: SocketOps> FileOps for T {
    fn poll_override(
        &self,
        events: crate::process::fd_table::select::PollFlags,
    ) -> Option<crate::fs::fops::PollFlagsFut> {
        SocketOps::poll_override(self, events)
    }
    fn poll_edge_gens(&self) -> Option<(u64, u64)> {
        SocketOps::poll_edge_gens(self)
    }
    fn poll_read_ready(&self) -> ReadyFut {
        SocketOps::poll_read_ready(self)
    }
    fn poll_write_ready(&self) -> ReadyFut {
        SocketOps::poll_write_ready(self)
    }
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        let rcvtimeo = ctx.rcvtimeo;
        crate::net::syscalls::run_with_timeout(
            rcvtimeo,
            self.recv(ctx, buf, count, RecvFlags::empty()),
        )
        .await
        .map(|(len, _)| len)
    }
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::NotSupported)
    }
    async fn write(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        let sndtimeo = ctx.sndtimeo;
        crate::net::syscalls::run_with_timeout(
            sndtimeo,
            self.send(ctx, buf, count, SendFlags::empty()),
        )
        .await
    }
    async fn readv(&mut self, ctx: &mut FileCtx, iovecs: &[IoVec]) -> Result<usize> {
        if has_multi_dgram_iov(self, iovecs) {
            let rcvtimeo = ctx.rcvtimeo;
            let (data, _) = crate::net::syscalls::run_with_timeout(
                rcvtimeo,
                self.recv_bytes(ctx, RecvFlags::empty()),
            )
            .await?;
            return scatter_dgram_iovs(&data, iovecs).await.map(|(n, _)| n);
        }
        let mut total = 0usize;
        for v in iovecs.iter().filter(|v| v.iov_len > 0) {
            match self.read(ctx, v.iov_base, v.iov_len).await {
                Ok(n) => {
                    total += n;
                    if n < v.iov_len {
                        break;
                    }
                }
                Err(KernelError::TryAgain) if total > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
    async fn writev(&mut self, ctx: &mut FileCtx, iovecs: &[IoVec]) -> Result<usize> {
        if has_multi_dgram_iov(self, iovecs) {
            let data = coalesce_dgram_iovs(iovecs).await?;
            let sndtimeo = ctx.sndtimeo;
            return crate::net::syscalls::run_with_timeout(
                sndtimeo,
                self.send_bytes_to(ctx, data, SendFlags::empty(), None),
            )
            .await;
        }
        let mut total = 0usize;
        for v in iovecs.iter().filter(|v| v.iov_len > 0) {
            match self.write(ctx, v.iov_base, v.iov_len).await {
                Ok(n) => {
                    total += n;
                    if n < v.iov_len {
                        break;
                    }
                }
                Err(KernelError::TryAgain) if total > 0 => break,
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::NotSupported)
    }
    async fn ioctl(&mut self, ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match SocketOps::ioctl(self, ctx, request, argp).await {
            Err(KernelError::NotATty) if clone::ifreq::is_netdev_ifreq_ioctl(request) => {
                crate::net::handle_ifreq_ioctl(request, argp).await
            }
            other => other,
        }
    }
    fn as_socket(&mut self) -> Option<&mut dyn SocketOps> {
        Some(self)
    }
}

pub(crate) fn has_multi_dgram_iov<T: SocketOps + ?Sized>(sock: &T, iovs: &[IoVec]) -> bool {
    sock.socket_type() == crate::net::SOCK_DGRAM
        && iovs.iter().filter(|v| v.iov_len > 0).count() > 1
}

pub(crate) async fn coalesce_dgram_iovs(iovs: &[IoVec]) -> Result<Vec<u8>> {
    let total = net_unix::checked_dgram_total_len(iovs.iter().map(|v| v.iov_len))
        .map_err(|_| KernelError::TooLarge)?;
    let mut out = Vec::with_capacity(total);
    for v in iovs.iter().filter(|v| v.iov_len > 0) {
        let start = out.len();
        out.resize(start + v.iov_len, 0u8);
        copy_from_user_slice(v.iov_base, &mut out[start..]).await?;
    }
    Ok(out)
}

pub(crate) async fn scatter_dgram_iovs(data: &[u8], iovs: &[IoVec]) -> Result<(usize, usize)> {
    let (mut off, mut cap) = (0usize, 0usize);
    for v in iovs {
        cap = cap.saturating_add(v.iov_len);
        let n = v.iov_len.min(data.len().saturating_sub(off));
        if n > 0 {
            copy_to_user_slice(&data[off..off + n], v.iov_base).await?;
            off += n;
        }
    }
    Ok((off, cap))
}
