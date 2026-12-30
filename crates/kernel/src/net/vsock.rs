#![forbid(unsafe_code)]
//! Thin `AF_VSOCK` (`40`) socket facade backed by `elysia-virtio-vsock`.

use crate::fs::{fops::FileOps, open_file::FileCtx};
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::net::{AF_VSOCK, ShutdownHow, SockAddr, SockAddrVm, socket_wait_queue, sops::*};
use crate::sync::{OnceLock, SpinLock};
use alloc::{boxed::Box, vec};
use async_trait::async_trait;
use core::{future::poll_fn, pin::Pin, task::Poll};
use elysia_lib::{error::*, fs::OpenFlags, memory::address::UA};
use virtio_vsock::*;

static BROKER: OnceLock<SpinLock<VsockLoopbackBroker<MAX_VSOCK_CONNS>>> = OnceLock::new();
fn broker() -> &'static SpinLock<VsockLoopbackBroker<MAX_VSOCK_CONNS>> {
    BROKER.get_or_init(|| SpinLock::new(VsockLoopbackBroker::new(VMADDR_CID_LOCAL as u32)))
}
fn map_err(e: VsockAddrError) -> KernelError {
    match e {
        VsockAddrError::AddrInUse => KernelError::InUse,
        VsockAddrError::TableFull => KernelError::NoSpace,
        VsockAddrError::NotFound => KernelError::BrokenPipe,
        _ => KernelError::InvalidValue,
    }
}
fn vm(a: VsockAddr) -> SockAddr {
    SockAddr::Vm(SockAddrVm {
        svm_family: a.svm_family,
        svm_reserved1: a.svm_reserved1,
        svm_port: a.svm_port,
        svm_cid: a.svm_cid,
        svm_flags: a.svm_flags,
        svm_zero: a.svm_zero,
    })
}
fn wake() {
    socket_wait_queue().lock_save_irq().wake_all();
}
fn info(id: Option<u64>) -> Option<(VsockAddr, Option<VsockAddr>, bool)> {
    broker().lock_save_irq().endpoint_info(id?)
}
#[allow(dead_code)]
pub fn set_local_cid(cid: u32) {
    let _ = broker().lock_save_irq().set_local_cid(cid);
}
pub struct VsockSocket(i32, SpinLock<Option<u64>>);
impl VsockSocket {
    pub fn new(sock_type: i32) -> Self {
        Self(sock_type, SpinLock::new(None))
    }
}
impl Drop for VsockSocket {
    fn drop(&mut self) {
        let notify = self
            .1
            .lock_save_irq()
            .take()
            .is_some_and(|id| broker().lock_save_irq().close(id).is_some());
        if notify {
            wake();
        }
    }
}

#[async_trait]
impl SocketOps for VsockSocket {
    async fn bind(&self, addr: SockAddr) -> Result<()> {
        let SockAddr::Vm(vm) = addr else {
            return Err(KernelError::InvalidValue);
        };
        let mut slot = self.1.lock_save_irq();
        if slot.is_some() {
            return Err(KernelError::InvalidValue);
        }
        *slot = Some(
            broker()
                .lock_save_irq()
                .bind(vm.svm_cid, vm.svm_port)
                .map_err(map_err)?
                .0,
        );
        Ok(())
    }
    async fn listen(&self, _backlog: i32) -> Result<()> {
        let id = self.1.lock_save_irq().ok_or(KernelError::InvalidValue)?;
        broker().lock_save_irq().listen(id).map_err(map_err)
    }
    async fn connect(&self, addr: SockAddr) -> Result<()> {
        let SockAddr::Vm(vm) = addr else {
            return Err(KernelError::InvalidValue);
        };
        let mut slot = self.1.lock_save_irq();
        let (_, acc, _) = broker()
            .lock_save_irq()
            .connect(*slot, vm.svm_cid, vm.svm_port)
            .map_err(map_err)?;
        *slot = Some(acc.client_id);
        wake();
        Ok(())
    }
    async fn accept(&self) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        self.accept_with_flags(false).await
    }
    async fn accept_with_flags(&self, nonblock: bool) -> Result<(Box<dyn SocketOps>, SockAddr)> {
        let lid = self.1.lock_save_irq().ok_or(KernelError::InvalidValue)?;
        if !info(Some(lid)).is_some_and(|i| i.2) {
            return Err(KernelError::InvalidValue);
        }
        let acc = poll_fn(|cx| {
            let tok = (!nonblock).then(|| socket_wait_queue().lock_save_irq().register(cx.waker()));
            if let Some(a) = broker().lock_save_irq().pop_accept(lid) {
                if let Some(t) = tok {
                    socket_wait_queue().lock_save_irq().remove(t);
                }
                return Poll::Ready(Ok(a));
            }
            if nonblock {
                return Poll::Ready(Err(KernelError::TryAgain));
            }
            Poll::Pending
        })
        .await?;
        let sock = Box::new(Self(self.0, SpinLock::new(Some(acc.server_id))));
        Ok((sock, vm(acc.client_addr)))
    }
    async fn recv(
        &mut self,
        c: &mut FileCtx,
        b: UA,
        n: usize,
        _f: RecvFlags,
    ) -> Result<(usize, Option<SockAddr>)> {
        let nb = c.flags.contains(OpenFlags::O_NONBLOCK);
        let id = self.1.lock_save_irq().ok_or(KernelError::BrokenPipe)?;
        let peer = info(Some(id)).and_then(|i| i.1).map(vm);
        let data = poll_fn(|cx| {
            let tok = (!nb).then(|| socket_wait_queue().lock_save_irq().register(cx.waker()));
            if let Some(d) = broker().lock_save_irq().try_recv(id, n) {
                if let Some(t) = tok {
                    socket_wait_queue().lock_save_irq().remove(t);
                }
                return Poll::Ready(Ok(d));
            }
            if nb {
                return Poll::Ready(Err(KernelError::TryAgain));
            }
            Poll::Pending
        })
        .await?;
        if !data.is_empty() {
            copy_to_user_slice(&data, b).await?;
        }
        Ok((data.len(), peer))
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
    async fn send(
        &mut self,
        _c: &mut FileCtx,
        buf: UA,
        count: usize,
        _f: SendFlags,
    ) -> Result<usize> {
        if count > MAX_VSOCK_PKT_BYTES as usize {
            return Err(KernelError::TooLarge);
        }
        let id = self.1.lock_save_irq().ok_or(KernelError::BrokenPipe)?;
        let pid = broker()
            .lock_save_irq()
            .peer_id(id)
            .ok_or(KernelError::BrokenPipe)?;
        let mut data = vec![0u8; count];
        if count > 0 {
            copy_from_user_slice(buf, &mut data).await?;
        }
        if !broker()
            .lock_save_irq()
            .send_to_peer(pid, &data)
            .map_err(map_err)?
        {
            return Err(KernelError::TryAgain);
        }
        wake();
        Ok(count)
    }
    async fn sendto(
        &mut self,
        c: &mut FileCtx,
        b: UA,
        n: usize,
        f: SendFlags,
        _a: SockAddr,
    ) -> Result<usize> {
        self.send(c, b, n, f).await
    }
    async fn shutdown(&self, _how: ShutdownHow) -> Result<()> {
        let notify = (*self.1.lock_save_irq())
            .is_some_and(|id| broker().lock_save_irq().shutdown_ep(id).is_some());
        if notify {
            wake();
        }
        Ok(())
    }
    fn socket_domain(&self) -> i32 {
        AF_VSOCK
    }
    fn socket_type(&self) -> i32 {
        self.0
    }
    fn local_addr(&self) -> Option<SockAddr> {
        info(*self.1.lock_save_irq()).map(|i| vm(i.0))
    }
    fn peer_addr(&self) -> Option<SockAddr> {
        info(*self.1.lock_save_irq())?.1.map(vm)
    }
    fn is_listening(&self) -> bool {
        info(*self.1.lock_save_irq()).is_some_and(|i| i.2)
    }
    fn poll_read_ready(
        &self,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<()>> + 'static + Send>> {
        let ok =
            (*self.1.lock_save_irq()).is_some_and(|id| broker().lock_save_irq().is_read_ready(id));
        Box::pin(async move {
            if ok {
                Ok(())
            } else {
                Err(KernelError::TryAgain)
            }
        })
    }
    fn poll_write_ready(
        &self,
    ) -> Pin<Box<dyn core::future::Future<Output = Result<()>> + 'static + Send>> {
        Box::pin(async { Ok(()) })
    }
    async fn ioctl(&mut self, _c: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        if request == IOCTL_VM_SOCKETS_GET_LOCAL_CID {
            let cid = crate::drivers::virtio::vsock::local_cid().to_le_bytes();
            copy_to_user_slice(&cid, UA::from_value(argp)).await?;
            return Ok(0);
        }
        Err(KernelError::NotATty)
    }
    fn as_file(self: Box<Self>) -> Box<dyn FileOps> {
        self
    }
}
