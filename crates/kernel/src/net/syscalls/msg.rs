//! Linux `sendmsg(2)` / `recvmsg(2)` with `AF_UNIX` `SCM_RIGHTS` FD passing,
//! `SO_PASSCRED` / `SCM_CREDENTIALS` verified credential delivery, and
//! `msg_name` datagram addressing (`sd_notify`).

use alloc::vec;
use alloc::vec::Vec;
use elysia_lib::{
    error::{KernelError, Result},
    memory::address::{TUA, UA},
};

use crate::{
    fs::syscalls::iov::IoVec,
    memory::uaccess::{copy_from_user_slice, copy_obj_array_from_user, copy_to_user_slice},
    net::{parse_sockaddr, sops::RecvFlags},
    process::fd_table::{Fd, FdFlags, PassedFd},
    sched::syscall_ctx::ProcessCtx,
};
use elysia_lib::proc::caps::CapabilitiesFlags;

use net_msg::{
    CmsgError, MSG_CMSG_CLOEXEC, MSG_CTRUNC, UserCred, encode_ancillary_cmsgs,
    msghdr::{MSGHDR_SIZE, UserMsgHdr, decode_user_msghdr, encode_user_msghdr},
    parse_scm_credentials, parse_scm_rights_fds, scm_rights_capacity_after_cred,
    validate_recvmsg_iovlen, validate_sendmsg_lens, verify_sender_ucred,
};

fn map_cmsg_err(err: CmsgError) -> KernelError {
    match err {
        CmsgError::InvalidValue => KernelError::InvalidValue,
        CmsgError::PermissionDenied => KernelError::NotPermitted,
    }
}
async fn read_msghdr(ptr: UA) -> Result<UserMsgHdr> {
    if ptr.is_null() {
        return Err(KernelError::Fault);
    }
    let mut raw = [0u8; MSGHDR_SIZE];
    copy_from_user_slice(ptr, &mut raw).await?;
    Ok(decode_user_msghdr(&raw))
}
fn parse_scm_rights(ctx: &ProcessCtx, control: &[u8]) -> Result<Vec<PassedFd>> {
    let raw_fds = parse_scm_rights_fds(control).map_err(|_| KernelError::InvalidValue)?;
    if raw_fds.is_empty() {
        return Ok(Vec::new());
    }
    let _fd_table_arc = ctx.shared().fd_table.shared();
    let fd_table = _fd_table_arc.lock_save_irq();
    raw_fds
        .into_iter()
        .map(|f| fd_table.get_passed(Fd(f)))
        .collect()
}
use super::sock_file as get_sock_file;
async fn read_iovs(msg_iov: usize, msg_iovlen: usize) -> Result<Vec<IoVec>> {
    if msg_iovlen == 0 {
        return Ok(Vec::new());
    }
    let ptr = TUA::<IoVec>::from_value(msg_iov);
    if ptr.is_null() {
        return Err(KernelError::Fault);
    }
    copy_obj_array_from_user(ptr, msg_iovlen).await
}
pub async fn sys_sendmsg(ctx: &ProcessCtx, sockfd: Fd, msg_ptr: UA, flags: u32) -> Result<usize> {
    sendmsg_inner(ctx, sockfd, msg_ptr, flags)
        .await
        .map(|(sent, _)| sent)
}
async fn sendmsg_inner(
    ctx: &ProcessCtx,
    sockfd: Fd,
    msg_ptr: UA,
    flags: u32,
) -> Result<(usize, usize)> {
    let msg = read_msghdr(msg_ptr).await?;
    validate_sendmsg_lens(msg.msg_iovlen, msg.msg_controllen).map_err(map_cmsg_err)?;
    let iovs = read_iovs(msg.msg_iov, msg.msg_iovlen).await?;
    let requested = net_msg::msghdr::saturating_iov_total(iovs.iter().map(|v| v.iov_len));
    let name_ptr = UA::from_value(msg.msg_name);
    let dest = if !name_ptr.is_null() && msg.msg_namelen > 0 {
        Some(parse_sockaddr(name_ptr, msg.msg_namelen).await?)
    } else {
        None
    };
    let (rights, requested_cred) = if msg.msg_controllen > 0 {
        let msg_control = UA::from_value(msg.msg_control);
        if msg_control.is_null() {
            return Err(KernelError::Fault);
        }
        let mut ctrl = vec![0u8; msg.msg_controllen];
        copy_from_user_slice(msg_control, &mut ctrl).await?;
        (
            parse_scm_rights(ctx, &ctrl)?,
            parse_scm_credentials(&ctrl).map_err(map_cmsg_err)?,
        )
    } else {
        (Vec::new(), None)
    };
    let verified_cred = {
        let task = ctx.shared();
        let creds = task.creds.lock_save_irq();
        let actual = UserCred {
            pid: task.process.tgid.value() as i32,
            uid: creds.euid().into(),
            gid: creds.egid().into(),
        };
        let cap = creds.caps().is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
        verify_sender_ucred(actual, requested_cred, cap).map_err(map_cmsg_err)?
    };
    let file = get_sock_file(ctx, sockfd)?;
    let (ops, file_ctx) = &mut *file.lock().await;
    let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
    let (send_flags, _) = net_sockopt::decode_send_flags(flags as i32);
    if !rights.is_empty() {
        let nb = file_ctx
            .flags
            .contains(elysia_lib::fs::OpenFlags::O_NONBLOCK)
            || send_flags.contains(crate::net::sops::SendFlags::MSG_DONT_WAIT);
        sock.send_rights_to(rights, dest.as_ref(), nb)?;
    }
    let mut total = 0usize;
    let mut sent_any = false;
    let mut send_res = Ok(());
    let sndtimeo = file_ctx.sndtimeo;
    if crate::net::sops::has_multi_dgram_iov(sock, &iovs) {
        let coalesced = crate::net::sops::coalesce_dgram_iovs(&iovs).await?;
        sock.set_pending_sender_cred(Some(verified_cred));
        sent_any = true;
        match super::run_with_timeout(
            sndtimeo,
            sock.send_bytes_to(file_ctx, coalesced, send_flags, dest.clone()),
        )
        .await
        {
            Ok(n) => total = n,
            Err(e) => send_res = Err(e),
        }
    } else {
        for iov in &iovs {
            if iov.iov_len == 0 {
                continue;
            }
            sock.set_pending_sender_cred(Some(verified_cred));
            let res = match dest.as_ref() {
                Some(addr) => {
                    super::run_with_timeout(
                        sndtimeo,
                        sock.sendto(
                            file_ctx,
                            iov.iov_base,
                            iov.iov_len,
                            send_flags,
                            addr.clone(),
                        ),
                    )
                    .await
                }
                None => {
                    super::run_with_timeout(
                        sndtimeo,
                        sock.send(file_ctx, iov.iov_base, iov.iov_len, send_flags),
                    )
                    .await
                }
            };
            sent_any = true;
            match res {
                Ok(n) => {
                    total = total.saturating_add(n);
                    if n < iov.iov_len {
                        break;
                    }
                }
                Err(e) => {
                    if total == 0 {
                        send_res = Err(e);
                    }
                    break;
                }
            }
        }
    }
    if send_res.is_ok()
        && !sent_any
        && let Some(ref addr) = dest
    {
        sock.set_pending_sender_cred(Some(verified_cred));
        send_res = super::run_with_timeout(
            sndtimeo,
            sock.sendto(file_ctx, UA::from_value(0), 0, send_flags, addr.clone()),
        )
        .await
        .map(|_| ());
    }
    // Always clear pending sender credentials, including on early I/O errors.
    sock.set_pending_sender_cred(None);
    send_res?;
    Ok((total, requested))
}
pub async fn sys_sendmmsg(
    ctx: &ProcessCtx,
    sockfd: Fd,
    msgvec: UA,
    vlen: u32,
    flags: u32,
) -> Result<usize> {
    let count = net_msg::msghdr::clamp_sendmmsg_vlen(vlen) as usize;
    let mut sent = 0usize;
    for i in 0..count {
        let (entry_addr, len_addr) = net_msg::msghdr::checked_mmsghdr_entry_addr(msgvec.value(), i)
            .ok_or(KernelError::Fault)?;
        match sendmsg_inner(ctx, sockfd, UA::from_value(entry_addr), flags).await {
            Ok((n, req)) => {
                let len_ptr = UA::from_value(len_addr);
                copy_to_user_slice(&(n as u32).to_ne_bytes(), len_ptr).await?;
                sent += 1;
                // On a short write, stop immediately so message i+1 is never
                // spliced into the middle of a partially written stream message.
                if n < req {
                    break;
                }
            }
            Err(_) if sent > 0 => return Ok(sent),
            Err(e) => return Err(e),
        }
    }
    Ok(sent)
}
pub async fn sys_recvmsg(ctx: &ProcessCtx, sockfd: Fd, msg_ptr: UA, flags: u32) -> Result<usize> {
    let mut msg = read_msghdr(msg_ptr).await?;
    validate_recvmsg_iovlen(msg.msg_iovlen).map_err(map_cmsg_err)?;
    let iovs = read_iovs(msg.msg_iov, msg.msg_iovlen).await?;
    let file = get_sock_file(ctx, sockfd)?;
    let (recv_flags, _) = net_sockopt::decode_recv_flags(flags as i32);
    let (total, peer_addr, rights, cred, trunc_flag) = {
        let (ops, file_ctx) = &mut *file.lock().await;
        let sock = ops.as_socket().ok_or(KernelError::NotASocket)?;
        let (mut total, mut peer_addr, mut provided_len) = (0usize, None, 0usize);
        let rcvtimeo = file_ctx.rcvtimeo;
        if crate::net::sops::has_multi_dgram_iov(sock, &iovs) {
            let (data, peer) =
                super::run_with_timeout(rcvtimeo, sock.recv_bytes(file_ctx, recv_flags)).await?;
            let (off, cap) = crate::net::sops::scatter_dgram_iovs(&data, &iovs).await?;
            provided_len = cap;
            total = if recv_flags.contains(RecvFlags::MSG_TRUNC) {
                data.len()
            } else {
                off
            };
            peer_addr = peer;
        } else if iovs.iter().any(|v| v.iov_len > 0) {
            let mut first = true;
            for iov in &iovs {
                if iov.iov_len == 0 {
                    continue;
                }
                provided_len = provided_len.saturating_add(iov.iov_len);
                let res = if first {
                    super::run_with_timeout(
                        rcvtimeo,
                        sock.recv(file_ctx, iov.iov_base, iov.iov_len, recv_flags),
                    )
                    .await
                } else {
                    sock.recv(
                        file_ctx,
                        iov.iov_base,
                        iov.iov_len,
                        recv_flags | RecvFlags::MSG_DONTWAIT,
                    )
                    .await
                };
                match res {
                    Ok((n, peer)) => {
                        if first {
                            peer_addr = peer;
                        }
                        total = total.saturating_add(n);
                        first = false;
                        if n < iov.iov_len {
                            break;
                        }
                    }
                    Err(KernelError::TryAgain) if !first => break,
                    Err(_) if !first => break,
                    Err(e) => return Err(e),
                }
            }
        } else if recv_flags.intersects(RecvFlags::MSG_PEEK | RecvFlags::MSG_TRUNC)
            || (iovs.is_empty() && sock.socket_domain() == crate::net::AF_UNIX)
        {
            let probe_flags = if iovs.is_empty() && sock.socket_domain() == crate::net::AF_UNIX {
                recv_flags | RecvFlags::MSG_PEEK
            } else {
                recv_flags
            };
            let (n, peer) = super::run_with_timeout(
                rcvtimeo,
                sock.recv(file_ctx, UA::from_value(0), 0, probe_flags),
            )
            .await?;
            total = n;
            peer_addr = peer;
        }
        let rights = if total > 0 || iovs.is_empty() {
            if recv_flags.contains(RecvFlags::MSG_PEEK) {
                sock.peek_rights()
            } else {
                sock.recv_rights()
            }
        } else {
            Vec::new()
        };
        let last_cred = sock.take_last_recv_cred();
        let trunc_flag = if total > provided_len {
            RecvFlags::MSG_TRUNC.bits() as i32
        } else {
            0
        };
        (
            total,
            peer_addr,
            rights,
            if sock.passcred() { last_cred } else { None },
            trunc_flag,
        )
    };
    if let Some(peer) = peer_addr {
        let name_ptr = UA::from_value(msg.msg_name);
        if !name_ptr.is_null() && msg.msg_namelen > 0 {
            let bytes = peer.to_bytes();
            copy_to_user_slice(
                &bytes[..bytes.len().min(msg.msg_namelen as usize)],
                name_ptr,
            )
            .await?;
            msg.msg_namelen = bytes.len() as u32;
        }
    }
    let (mut out_flags, mut out_controllen) = (trunc_flag, 0usize);
    if cred.is_some() || !rights.is_empty() {
        let msg_control = UA::from_value(msg.msg_control);
        if msg_control.is_null() {
            out_flags |= MSG_CTRUNC;
        } else {
            let fd_flags = if (flags & MSG_CMSG_CLOEXEC) != 0 {
                FdFlags::CLOEXEC
            } else {
                FdFlags::empty()
            };
            let max_fds = scm_rights_capacity_after_cred(cred.is_some(), msg.msg_controllen);
            let fit_count = rights.len().min(max_fds);
            if fit_count < rights.len() {
                out_flags |= MSG_CTRUNC;
            }
            let mut installed_fds = Vec::with_capacity(fit_count);
            if fit_count > 0 {
                let nofile = ctx.shared().nofile_limit();
                let _fd_table_arc = ctx.shared().fd_table.shared();
                let mut fd_table = _fd_table_arc.lock_save_irq();
                fd_table.set_nofile_limit(nofile);
                for f in rights.into_iter().take(fit_count) {
                    match fd_table.insert_passed(f, fd_flags) {
                        Ok(new_fd) => installed_fds.push(new_fd.as_raw()),
                        Err(_) => {
                            out_flags |= MSG_CTRUNC;
                            break;
                        }
                    }
                }
            }
            let (out_ctrl, truncated) =
                encode_ancillary_cmsgs(cred, &installed_fds, msg.msg_controllen);
            if truncated {
                out_flags |= MSG_CTRUNC;
            }
            if !out_ctrl.is_empty() {
                if let Err(e) = copy_to_user_slice(&out_ctrl, msg_control).await {
                    let _tbl_arc = ctx.shared().fd_table.shared();
                    let mut tbl = _tbl_arc.lock_save_irq();
                    let rm: Vec<_> = installed_fds
                        .into_iter()
                        .filter_map(|fd| tbl.remove(Fd(fd)))
                        .collect();
                    drop(tbl);
                    drop(rm);
                    return Err(e);
                }
                out_controllen = out_ctrl.len();
            }
        }
    }
    msg.msg_controllen = out_controllen;
    msg.msg_flags = out_flags;
    copy_to_user_slice(&encode_user_msghdr(msg), msg_ptr).await?;
    Ok(total)
}
