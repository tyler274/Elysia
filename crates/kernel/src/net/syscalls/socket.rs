use super::sock_flags;
use crate::fs::fops::FileOps;
use crate::fs::open_file::OpenFile;
use crate::memory::uaccess::copy_to_user_slice;
use crate::net::tcp::TcpSocket;
use crate::net::unix::UnixSocket;
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::boxed::Box;
use alloc::sync::Arc;
use elysia_lib::error::KernelError;
use elysia_lib::memory::address::UA;
use net_sockopt::dispatch::{NetlinkKind, classify_netlink_socket};
use socket_desc::{
    SocketKind, SocketPlanError, UnixPairKind, decode_socket_request, decode_socketpair_request,
    encode_socketpair_fds,
};

fn map_sock_err(err: SocketPlanError) -> KernelError {
    match err {
        SocketPlanError::AddressFamilyNotSupported => KernelError::AddressFamilyNotSupported,
        SocketPlanError::InvalidValue => KernelError::InvalidValue,
        SocketPlanError::Fault => KernelError::Fault,
    }
}

pub async fn sys_socket(
    ctx: &ProcessCtx,
    domain: i32,
    type_: i32,
    protocol: i32,
) -> elysia_lib::error::Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let (new_socket, cloexec, nonblock): (Box<dyn FileOps>, bool, bool) =
        match decode_socket_request(domain, type_, protocol) {
            Ok(plan) => {
                let sock: Box<dyn FileOps> = match plan.kind {
                    SocketKind::InetStream => Box::new(TcpSocket::new()),
                    SocketKind::InetDgram => Box::new(crate::net::UdpSocket::new()),
                    SocketKind::UnixStream => Box::new(UnixSocket::new_stream()),
                    SocketKind::UnixDgram => Box::new(UnixSocket::new_datagram()),
                    SocketKind::UnixSeqpacket => Box::new(UnixSocket::new_seqpacket()),
                };
                (sock, plan.cloexec, plan.nonblock)
            }
            Err(SocketPlanError::AddressFamilyNotSupported) => {
                let cloexec = (type_ & socket_desc::CLOSE_ON_EXEC) != 0;
                let nonblock = (type_ & socket_desc::NONBLOCK) != 0;
                let sock_type = type_ & !(socket_desc::CLOSE_ON_EXEC | socket_desc::NONBLOCK);
                if domain == crate::net::AF_VSOCK {
                    if !virtio_vsock::is_vsock_socket_type(sock_type, protocol) {
                        return Err(KernelError::InvalidValue);
                    }
                    let sock: Box<dyn FileOps> =
                        Box::new(crate::net::vsock::VsockSocket::new(sock_type));
                    (sock, cloexec, nonblock)
                } else {
                    let kind = classify_netlink_socket(domain, sock_type, protocol)
                        .ok_or(KernelError::AddressFamilyNotSupported)?;
                    let sock: Box<dyn FileOps> = match kind {
                        NetlinkKind::Generic => {
                            Box::new(crate::net::wireguard::GenlWgSocket::new())
                        }
                        NetlinkKind::Rdma => {
                            Box::new(crate::drivers::chrdev::uverbs::RdmaNetlinkSocket::new())
                        }
                        NetlinkKind::Netfilter => {
                            Box::new(crate::net::firewall::NetfilterNetlinkSocket::new())
                        }
                        NetlinkKind::Route => Box::new(crate::net::vnet::RtNetlinkSocket::new()),
                    };
                    (sock, cloexec, nonblock)
                }
            }
            Err(err) => return Err(map_sock_err(err)),
        };
    let (open_flags, fd_flags) = sock_flags(cloexec, nonblock);
    let fd = ctx
        .shared()
        .alloc_fd(Arc::new(OpenFile::new(new_socket, open_flags)), fd_flags)?;
    Ok(fd.as_raw() as usize)
}

pub async fn sys_socketpair(
    ctx: &ProcessCtx,
    domain: i32,
    type_: i32,
    protocol: i32,
    sv: UA,
) -> elysia_lib::error::Result<usize> {
    let plan =
        decode_socketpair_request(sv.is_null(), domain, type_, protocol).map_err(map_sock_err)?;

    let (sock_a, sock_b): (Box<dyn FileOps>, Box<dyn FileOps>) = match plan.kind {
        UnixPairKind::Stream => {
            let (a, b) = UnixSocket::new_stream_pair();
            (Box::new(a), Box::new(b))
        }
        UnixPairKind::Dgram => {
            let (a, b) = UnixSocket::new_datagram_pair();
            (Box::new(a), Box::new(b))
        }
        UnixPairKind::Seqpacket => {
            let (a, b) = UnixSocket::new_seqpacket_pair();
            (Box::new(a), Box::new(b))
        }
    };
    let (open_flags, fd_flags) = sock_flags(plan.cloexec, plan.nonblock);

    let (fd0, fd1) = {
        let nofile = ctx.shared().nofile_limit();
        let _table_arc = ctx.shared().fd_table.shared();
        let mut table = _table_arc.lock_save_irq();
        table.set_nofile_limit(nofile);
        let fd0 = table.insert_with_flags(Arc::new(OpenFile::new(sock_a, open_flags)), fd_flags)?;
        match table.insert_with_flags(Arc::new(OpenFile::new(sock_b, open_flags)), fd_flags) {
            Ok(fd1) => (fd0, fd1),
            Err(e) => {
                let _ = table.remove(fd0);
                return Err(e);
            }
        }
    };

    let out = encode_socketpair_fds(fd0.as_raw(), fd1.as_raw());
    if let Err(e) = copy_to_user_slice(&out, sv).await {
        let _table_arc = ctx.shared().fd_table.shared();
        let mut table = _table_arc.lock_save_irq();
        let _ = table.remove(fd0);
        let _ = table.remove(fd1);
        return Err(e);
    }

    Ok(0)
}
