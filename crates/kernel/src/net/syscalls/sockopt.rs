//! Linux `setsockopt(2)`, `getsockopt(2)`, `getsockname(2)`, and `getpeername(2)` facades.

use core::mem::size_of;

use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::{TUA, UA};

use super::{read_socklen, reply_opt, sock_file};
use crate::memory::uaccess::{copy_from_user, copy_to_user};
use crate::net::SocketLen;
use crate::process::fd_table::Fd;
use crate::sched::syscall_ctx::ProcessCtx;

use net_sockopt::dispatch::{
    SetSockOptAction, SockOptSnapshot, UnboundSockAddr, classify_setsockopt,
    resolve_getsockopt_bytes,
};
use net_sockopt::{
    NETLINK_LIST_MEMBERSHIPS, SOL_NETLINK, TIMEVAL_SIZE, clamp_sockbuf, decode_sock_timeval,
    opt_copy_len, validate_i32_opt, validate_netlink_memberships_probe,
};

async fn read_i32_opt(optval: UA, optlen: SocketLen) -> Result<i32> {
    validate_i32_opt(optlen as usize, optval.is_null()).map_err(|_| KernelError::InvalidValue)?;
    copy_from_user(TUA::from_value(optval.value())).await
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
    let (ops, fctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
    match classify_setsockopt(level, optname) {
        SetSockOptAction::TcpNoDelay => sock.set_nodelay(read_i32_opt(optval, optlen).await? != 0),
        SetSockOptAction::ReuseAddrOptional => {
            if !optval.is_null() && optlen as usize >= size_of::<i32>() {
                sock.set_reuseaddr(read_i32_opt(optval, optlen).await? != 0);
            }
        }
        SetSockOptAction::KeepAlive => sock.set_keepalive(read_i32_opt(optval, optlen).await? != 0),
        SetSockOptAction::PassCred => sock.set_passcred(read_i32_opt(optval, optlen).await? != 0),
        SetSockOptAction::SndBuf => {
            if let Some(c) = clamp_sockbuf(read_i32_opt(optval, optlen).await?) {
                sock.set_sndbuf(c);
            }
        }
        SetSockOptAction::RcvBuf => {
            if let Some(c) = clamp_sockbuf(read_i32_opt(optval, optlen).await?) {
                sock.set_rcvbuf(c);
            }
        }
        SetSockOptAction::ValidateTimeval => {
            if optval.is_null() || (optlen as usize) < TIMEVAL_SIZE {
                return Err(KernelError::InvalidValue);
            }
            let mut raw = [0u8; TIMEVAL_SIZE];
            crate::memory::uaccess::copy_from_user_slice(optval, &mut raw).await?;
            let tv = decode_sock_timeval(&raw).map_err(|_| KernelError::InvalidValue)?;
            if optname == net_sockopt::SO_RCVTIMEO_OLD {
                fctx.rcvtimeo = tv;
            } else {
                fctx.sndtimeo = tv;
            }
        }
        SetSockOptAction::AttachFilter => {
            use net_sockopt::cbpf::{
                SOCK_FILTER_SIZE, SOCK_FPROG_SIZE, ValidatedCbpf, decode_sock_filter,
                decode_sock_fprog,
            };
            if optval.is_null() || (optlen as usize) < SOCK_FPROG_SIZE {
                return Err(KernelError::InvalidValue);
            }
            let mut raw = [0u8; SOCK_FPROG_SIZE];
            crate::memory::uaccess::copy_from_user_slice(optval, &mut raw).await?;
            let fprog = decode_sock_fprog(&raw).map_err(|_| KernelError::InvalidValue)?;
            let byte_len = (fprog.len as usize)
                .checked_mul(SOCK_FILTER_SIZE)
                .ok_or(KernelError::InvalidValue)?;
            let mut raw_insns = alloc::vec![0u8; byte_len];
            crate::memory::uaccess::copy_from_user_slice(
                UA::from_value(fprog.filter_ptr as usize),
                &mut raw_insns,
            )
            .await?;
            let mut insns = alloc::vec::Vec::with_capacity(fprog.len as usize);
            for chunk in raw_insns.as_chunks::<SOCK_FILTER_SIZE>().0 {
                insns.push(decode_sock_filter(chunk).map_err(|_| KernelError::InvalidValue)?);
            }
            let prog = ValidatedCbpf::compile(insns).map_err(|_| KernelError::InvalidValue)?;
            sock.attach_filter(prog)?;
        }
        SetSockOptAction::DetachFilter => {
            sock.detach_filter()?;
        }
        SetSockOptAction::Ignore => {}
        SetSockOptAction::NotSupported => return Err(KernelError::OpNotSupported),
        SetSockOptAction::Unsupported => {
            log::debug!("Ignoring unsupported setsockopt({level}, {optname})");
        }
    }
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
    let (ops, fctx) = &mut *file.lock().await;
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
    let snap = SockOptSnapshot {
        domain: sock.socket_domain(),
        sock_type: sock.socket_type(),
        sndbuf: sock.sndbuf(),
        rcvbuf: sock.rcvbuf(),
        reuseaddr: sock.reuseaddr(),
        keepalive: sock.keepalive(),
        passcred: sock.passcred(),
        nodelay: sock.nodelay(),
        listening: sock.is_listening(),
        rcvtimeo: fctx.rcvtimeo,
        sndtimeo: fctx.sndtimeo,
    };
    let cred = sock.peer_cred().map_or_else(
        || {
            let task = ctx.shared();
            let c = task.creds.lock_save_irq();
            (
                task.process.tgid.value() as i32,
                c.euid().into(),
                c.egid().into(),
            )
        },
        |c| (c.pid, c.uid, c.gid),
    );
    let out = resolve_getsockopt_bytes(level, optname, snap, cred).map_err(|e| match e {
        net_sockopt::SockOptError::NoProtoOpt => KernelError::NoProtoOpt,
        _ => KernelError::OpNotSupported,
    })?;
    let copy_len = opt_copy_len(req_len, out.as_slice().len());
    reply_opt(out.as_slice(), req_len, optval, optlen_ptr, copy_len).await
}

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
    if let Some(local) = sock.local_addr() {
        let bytes = local.to_bytes();
        reply_opt(&bytes, req_len, addr, addrlen_ptr, bytes.len()).await
    } else {
        let unbound = UnboundSockAddr::for_domain(sock.socket_domain());
        let bytes = unbound.as_slice();
        reply_opt(bytes, req_len, addr, addrlen_ptr, bytes.len()).await
    }
}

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
