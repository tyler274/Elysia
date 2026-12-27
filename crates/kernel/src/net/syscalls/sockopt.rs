//! Linux `setsockopt(2)` and `getsockopt(2)` syscall implementations.

use core::mem::size_of;

use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::{TUA, UA};

use crate::memory::uaccess::{copy_from_user, copy_to_user, copy_to_user_slice};
use crate::net::SocketLen;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;

use net_sockopt::{
    IPPROTO_TCP, SO_ACCEPTCONN, SO_DOMAIN, SO_ERROR, SO_KEEPALIVE, SO_PASSCRED, SO_PASSRIGHTS,
    SO_PASSSEC, SO_PEERCRED, SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE, SO_REUSEADDR, SO_SNDBUF,
    SO_SNDBUFFORCE, SO_TIMESTAMP, SO_TIMESTAMPNS, SO_TYPE, SOL_SOCKET, TCP_NODELAY, clamp_sockbuf,
    encode_ucred_bytes, opt_copy_len, validate_i32_opt,
};

async fn read_socklen(ptr: TUA<SocketLen>) -> Result<usize> {
    let raw = copy_from_user(ptr).await?;
    if (raw as i32) < 0 {
        return Err(KernelError::InvalidValue);
    }
    Ok(raw as usize)
}

pub async fn sys_setsockopt(
    ctx: &ProcessCtx,
    fd: Fd,
    level: i32,
    optname: i32,
    optval: UA,
    optlen: SocketLen,
) -> Result<usize> {
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;

    if level == IPPROTO_TCP {
        if optname == TCP_NODELAY {
            validate_i32_opt(optlen as usize, optval.is_null())
                .map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            sock.set_nodelay(val != 0);
        }
        return Ok(0);
    }

    if level != SOL_SOCKET {
        return Ok(0);
    }

    match optname {
        SO_REUSEADDR => {
            if !optval.is_null() && optlen as usize >= size_of::<i32>() {
                let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
                sock.set_reuseaddr(val != 0);
            }
            Ok(0)
        }
        SO_KEEPALIVE => {
            validate_i32_opt(optlen as usize, optval.is_null())
                .map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            sock.set_keepalive(val != 0);
            Ok(0)
        }
        SO_PASSCRED => {
            validate_i32_opt(optlen as usize, optval.is_null())
                .map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            sock.set_passcred(val != 0);
            Ok(0)
        }
        SO_SNDBUF | SO_SNDBUFFORCE => {
            validate_i32_opt(optlen as usize, optval.is_null())
                .map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            if let Some(clamped) = clamp_sockbuf(val) {
                sock.set_sndbuf(clamped);
            }
            Ok(0)
        }
        SO_RCVBUF | SO_RCVBUFFORCE => {
            validate_i32_opt(optlen as usize, optval.is_null())
                .map_err(|_| KernelError::InvalidValue)?;
            let val: i32 = copy_from_user(TUA::from_value(optval.value())).await?;
            if let Some(clamped) = clamp_sockbuf(val) {
                sock.set_rcvbuf(clamped);
            }
            Ok(0)
        }
        SO_PASSSEC | SO_TIMESTAMP | SO_TIMESTAMPNS | SO_PASSRIGHTS | 76 => Ok(0),
        _ => {
            log::debug!("Ignoring unsupported setsockopt(SOL_SOCKET, {optname})");
            Ok(0)
        }
    }
}

pub async fn sys_getsockopt(
    ctx: &ProcessCtx,
    fd: Fd,
    level: i32,
    optname: i32,
    optval: UA,
    optlen_ptr: TUA<SocketLen>,
) -> Result<usize> {
    if optval.is_null() || optlen_ptr.is_null() {
        return Err(KernelError::Fault);
    }

    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;

    let req_len = read_socklen(optlen_ptr).await?;

    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;

    if level == IPPROTO_TCP {
        let val: i32 = match optname {
            TCP_NODELAY => i32::from(sock.nodelay()),
            _ => return Err(KernelError::OpNotSupported),
        };
        let copy_len = opt_copy_len(req_len, size_of::<i32>());
        let bytes = val.to_ne_bytes();
        copy_to_user_slice(&bytes[..copy_len], optval).await?;
        copy_to_user(optlen_ptr, copy_len as SocketLen).await?;
        return Ok(0);
    }

    if level != SOL_SOCKET {
        return Err(KernelError::OpNotSupported);
    }

    match optname {
        SO_PEERCRED => {
            let task = ctx.shared();
            let raw = {
                let creds = task.creds.lock_save_irq();
                encode_ucred_bytes(
                    task.process.tgid.value() as i32,
                    creds.euid().into(),
                    creds.egid().into(),
                )
            };
            let copy_len = opt_copy_len(req_len, raw.len());
            copy_to_user_slice(&raw[..copy_len], optval).await?;
            copy_to_user(optlen_ptr, copy_len as SocketLen).await?;
            Ok(0)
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
            let copy_len = opt_copy_len(req_len, size_of::<i32>());
            let bytes = val.to_ne_bytes();
            copy_to_user_slice(&bytes[..copy_len], optval).await?;
            copy_to_user(optlen_ptr, copy_len as SocketLen).await?;
            Ok(0)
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
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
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
    let copy_len = opt_copy_len(req_len, bytes.len());
    copy_to_user_slice(&bytes[..copy_len], addr).await?;
    copy_to_user(addrlen_ptr, bytes.len() as SocketLen).await?;
    Ok(0)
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
    let file = ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .get(fd)
        .ok_or(KernelError::BadFd)?;
    let req_len = read_socklen(addrlen_ptr).await?;
    let (ops, _ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
    let peer = sock.peer_addr().ok_or(KernelError::InvalidValue)?;
    let bytes = peer.to_bytes();
    let copy_len = opt_copy_len(req_len, bytes.len());
    copy_to_user_slice(&bytes[..copy_len], addr).await?;
    copy_to_user(addrlen_ptr, bytes.len() as SocketLen).await?;
    Ok(0)
}
