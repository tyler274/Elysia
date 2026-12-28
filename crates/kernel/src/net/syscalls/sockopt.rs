//! Linux `setsockopt(2)` and `getsockopt(2)` syscall implementations.

use core::mem::size_of;

use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::{TUA, UA};

use crate::memory::uaccess::{copy_from_user, copy_to_user, copy_to_user_slice};
use crate::net::SocketLen;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;

use net_sockopt::{
    IPPROTO_TCP, NETLINK_LIST_MEMBERSHIPS, SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE,
    SO_PASSCRED, SO_PASSRIGHTS, SO_PASSSEC, SO_PEERCRED, SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE,
    SO_RCVTIMEO_OLD, SO_REUSEADDR, SO_SNDBUF, SO_SNDBUFFORCE, SO_SNDTIMEO_OLD, SO_TIMESTAMP,
    SO_TIMESTAMPNS, SO_TYPE, SOL_NETLINK, SOL_SOCKET, SockTimeval, TCP_NODELAY, TIMEVAL_SIZE,
    clamp_sockbuf, decode_sock_timeval, encode_sock_timeval, encode_ucred_bytes, opt_copy_len,
    validate_i32_opt, validate_netlink_memberships_probe,
};

async fn read_socklen(ptr: TUA<SocketLen>) -> Result<usize> {
    let raw = copy_from_user(ptr).await?;
    net_sockopt::tcp_liveness::validate_socklen_u32(raw).map_err(|_| KernelError::InvalidValue)
}

async fn read_i32_opt(optval: UA, optlen: SocketLen) -> Result<i32> {
    validate_i32_opt(optlen as usize, optval.is_null()).map_err(|_| KernelError::InvalidValue)?;
    copy_from_user(TUA::from_value(optval.value())).await
}

fn sock_file(ctx: &ProcessCtx, fd: Fd) -> Result<alloc::sync::Arc<crate::fs::open_file::OpenFile>> {
    ctx.shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)
}

pub async fn sys_setsockopt(
    ctx: &ProcessCtx,
    fd: Fd,
    level: i32,
    optname: i32,
    optval: UA,
    optlen: SocketLen,
) -> Result<usize> {
    let file = sock_file(ctx, fd)?;

    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;

    if level == IPPROTO_TCP {
        if optname == TCP_NODELAY {
            sock.set_nodelay(read_i32_opt(optval, optlen).await? != 0);
        }
        return Ok(0);
    }

    if level != SOL_SOCKET {
        return Ok(0);
    }

    match optname {
        SO_REUSEADDR => {
            if !optval.is_null() && optlen as usize >= size_of::<i32>() {
                sock.set_reuseaddr(
                    copy_from_user::<i32>(TUA::from_value(optval.value())).await? != 0,
                );
            }
            Ok(0)
        }
        SO_KEEPALIVE => {
            sock.set_keepalive(read_i32_opt(optval, optlen).await? != 0);
            Ok(0)
        }
        SO_PASSCRED => {
            sock.set_passcred(read_i32_opt(optval, optlen).await? != 0);
            Ok(0)
        }
        SO_SNDBUF | SO_SNDBUFFORCE => {
            if let Some(clamped) = clamp_sockbuf(read_i32_opt(optval, optlen).await?) {
                sock.set_sndbuf(clamped);
            }
            Ok(0)
        }
        SO_RCVBUF | SO_RCVBUFFORCE => {
            if let Some(clamped) = clamp_sockbuf(read_i32_opt(optval, optlen).await?) {
                sock.set_rcvbuf(clamped);
            }
            Ok(0)
        }
        SO_RCVTIMEO_OLD | SO_SNDTIMEO_OLD => {
            if optval.is_null() || (optlen as usize) < TIMEVAL_SIZE {
                return Err(KernelError::InvalidValue);
            }
            let mut raw = [0u8; TIMEVAL_SIZE];
            crate::memory::uaccess::copy_from_user_slice(optval, &mut raw).await?;
            let _ = decode_sock_timeval(&raw).map_err(|_| KernelError::InvalidValue)?;
            Ok(0)
        }
        SO_PASSSEC | SO_TIMESTAMP | SO_TIMESTAMPNS | SO_PASSRIGHTS | 76 => Ok(0),
        _ => {
            log::debug!("Ignoring unsupported setsockopt(SOL_SOCKET, {optname})");
            Ok(0)
        }
    }
}

async fn reply_opt(
    bytes: &[u8],
    req_len: usize,
    dst: UA,
    len_ptr: TUA<SocketLen>,
    out_len: usize,
) -> Result<usize> {
    let copy_len = opt_copy_len(req_len, bytes.len());
    copy_to_user_slice(&bytes[..copy_len], dst).await?;
    copy_to_user(len_ptr, out_len as SocketLen).await?;
    Ok(0)
}

pub async fn sys_getsockopt(
    ctx: &ProcessCtx,
    fd: Fd,
    level: i32,
    optname: i32,
    optval: UA,
    optlen_ptr: TUA<SocketLen>,
) -> Result<usize> {
    if optlen_ptr.is_null() {
        return Err(KernelError::Fault);
    }
    let file = sock_file(ctx, fd)?;
    let req_len = read_socklen(optlen_ptr).await?;
    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
    if level == SOL_NETLINK {
        if sock.socket_domain() != crate::net::AF_NETLINK || optname != NETLINK_LIST_MEMBERSHIPS {
            return Err(KernelError::OpNotSupported);
        }
        let olen = validate_netlink_memberships_probe(req_len, optval.is_null())
            .map_err(|_| KernelError::Fault)?;
        copy_to_user(optlen_ptr, olen as SocketLen).await?;
        return Ok(0);
    }
    if optval.is_null() {
        return Err(KernelError::Fault);
    }

    if level == IPPROTO_TCP {
        let val: i32 = match optname {
            TCP_NODELAY => i32::from(sock.nodelay()),
            _ => return Err(KernelError::OpNotSupported),
        };
        let bytes = val.to_ne_bytes();
        let copy_len = opt_copy_len(req_len, bytes.len());
        return reply_opt(&bytes, req_len, optval, optlen_ptr, copy_len).await;
    }

    if level != SOL_SOCKET {
        return Err(KernelError::OpNotSupported);
    }

    match optname {
        SO_PEERCRED => {
            let raw = if let Some(c) = sock.peer_cred() {
                encode_ucred_bytes(c.pid, c.uid, c.gid)
            } else {
                let task = ctx.shared();
                let creds = task.creds.lock_save_irq();
                encode_ucred_bytes(
                    task.process.tgid.value() as i32,
                    creds.euid().into(),
                    creds.egid().into(),
                )
            };
            let copy_len = opt_copy_len(req_len, raw.len());
            reply_opt(&raw, req_len, optval, optlen_ptr, copy_len).await
        }
        SO_RCVTIMEO_OLD | SO_SNDTIMEO_OLD => {
            let raw = encode_sock_timeval(SockTimeval::ZERO);
            let copy_len = opt_copy_len(req_len, raw.len());
            reply_opt(&raw, req_len, optval, optlen_ptr, copy_len).await
        }
        _ => {
            let val: i32 = match optname {
                SO_REUSEADDR => i32::from(sock.reuseaddr()),
                SO_TYPE => sock.socket_type(),
                SO_ERROR => 0,
                SO_SNDBUF => sock.sndbuf() as i32,
                SO_RCVBUF => sock.rcvbuf() as i32,
                SO_KEEPALIVE => i32::from(sock.keepalive()),
                SO_PASSCRED => i32::from(sock.passcred()),
                SO_ACCEPTCONN => i32::from(sock.is_listening()),
                SO_PROTOCOL => 0,
                SO_DOMAIN => sock.socket_domain(),
                _ => return Err(KernelError::OpNotSupported),
            };
            let bytes = val.to_ne_bytes();
            let copy_len = opt_copy_len(req_len, bytes.len());
            reply_opt(&bytes, req_len, optval, optlen_ptr, copy_len).await
        }
    }
}

/// Linux `getsockname(2)` (x86_64 nr=51).
pub async fn sys_getsockname(
    ctx: &ProcessCtx,
    fd: Fd,
    addr: UA,
    addrlen_ptr: TUA<SocketLen>,
) -> Result<usize> {
    if addr.is_null() || addrlen_ptr.is_null() {
        return Err(KernelError::Fault);
    }
    let file = sock_file(ctx, fd)?;
    let req_len = read_socklen(addrlen_ptr).await?;
    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
    let sock_addr = sock
        .local_addr()
        .unwrap_or_else(|| match sock.socket_domain() {
            crate::net::AF_NETLINK => crate::net::SockAddr::Nl(crate::net::SockAddrNl {
                family: crate::net::AF_NETLINK as u16,
                pad: 0,
                pid: 0,
                groups: 0,
            }),
            crate::net::AF_UNIX => crate::net::SockAddr::Un(crate::net::SockAddrUn {
                family: crate::net::AF_UNIX as u16,
                path: [0u8; 108],
            }),
            _ => crate::net::SockAddr::In(crate::net::SockAddrIn {
                family: crate::net::AF_INET as u16,
                port: [0u8; 2],
                addr: [0u8; 4],
                zero: [0u8; 8],
            }),
        });
    let bytes = sock_addr.to_bytes();
    reply_opt(&bytes, req_len, addr, addrlen_ptr, bytes.len()).await
}

/// Linux `getpeername(2)` (x86_64 nr=52).
pub async fn sys_getpeername(
    ctx: &ProcessCtx,
    fd: Fd,
    addr: UA,
    addrlen_ptr: TUA<SocketLen>,
) -> Result<usize> {
    if addr.is_null() || addrlen_ptr.is_null() {
        return Err(KernelError::Fault);
    }
    let file = sock_file(ctx, fd)?;
    let req_len = read_socklen(addrlen_ptr).await?;
    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
    let peer = sock.peer_addr().ok_or(KernelError::InvalidValue)?;
    let bytes = peer.to_bytes();
    reply_opt(&bytes, req_len, addr, addrlen_ptr, bytes.len()).await
}
