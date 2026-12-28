//! Pure-safe Linux `sendmsg(2)` / `recvmsg(2)` `SCM_RIGHTS` and
//! `SCM_CREDENTIALS` ancillary control-message bounds checking, parsing,
//! sender credential verification, alignment, and encoding.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod msghdr;
pub mod netlink;
pub mod rtnetlink;

use alloc::vec;
use alloc::vec::Vec;
use core::mem::size_of;

/// Socket-level control message level (`SOL_SOCKET`).
pub const SOL_SOCKET: i32 = 1;
/// File descriptor passing control message type (`SCM_RIGHTS`).
pub const SCM_RIGHTS: i32 = 1;
/// Process credential passing control message type (`SCM_CREDENTIALS`).
pub const SCM_CREDENTIALS: i32 = 2;
/// Size in bytes of Linux `struct ucred` (`pid`, `uid`, `gid`).
pub const UCRED_SIZE: usize = 12;
/// Control data truncated flag (`MSG_CTRUNC`).
pub const MSG_CTRUNC: i32 = 0x08;
/// Mark received FDs close-on-exec (`MSG_CMSG_CLOEXEC`).
pub const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
/// Maximum FDs passed in a single `SCM_RIGHTS` message on Linux.
pub const MAX_SCM_RIGHTS: usize = 253;
/// Maximum `iovec` elements accepted per `sendmsg`/`recvmsg`.
pub const MAX_IOV: usize = 1024;
/// Maximum control buffer length accepted by `sendmsg`.
pub const MAX_CONTROL_LEN: usize = 4096;

/// Size of Linux 64-bit `struct cmsghdr`.
pub const CMSGHDR_SIZE: usize = 16;

/// Control-message validation error mapped to `EINVAL` or `EPERM`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmsgError {
    /// Invalid `cmsg_len`, count, or buffer length (`EINVAL`).
    InvalidValue,
    /// Unprivileged caller attempted to spoof `SCM_CREDENTIALS` (`EPERM`).
    PermissionDenied,
}

/// Verified sender credentials carried by `SO_PASSCRED` / `SCM_CREDENTIALS`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserCred {
    /// Sender process ID (TGID).
    pub pid: i32,
    /// Sender effective UID.
    pub uid: u32,
    /// Sender effective GID.
    pub gid: u32,
}

/// Overflow-checked alignment of a control-message length up to `usize`
/// alignment (`CMSG_ALIGN`). Returns `None` if rounding up overflows `usize`
/// (`CWE-190`).
#[inline]
#[must_use]
pub const fn checked_cmsg_align(len: usize) -> Option<usize> {
    let align = size_of::<usize>();
    match len.checked_add(align - 1) {
        Some(v) => Some(v & !(align - 1)),
        None => None,
    }
}

/// Aligns a control-message length up to `usize` alignment (`CMSG_ALIGN`).
#[inline]
#[must_use]
pub const fn cmsg_align(len: usize) -> usize {
    match checked_cmsg_align(len) {
        Some(v) => v,
        None => len,
    }
}

/// Validates `sendmsg(2)` `msg_iovlen` and `msg_controllen` bounds.
pub const fn validate_sendmsg_lens(
    msg_iovlen: usize,
    msg_controllen: usize,
) -> Result<(), CmsgError> {
    if msg_iovlen > MAX_IOV || msg_controllen > MAX_CONTROL_LEN {
        return Err(CmsgError::InvalidValue);
    }
    Ok(())
}

/// Validates `recvmsg(2)` `msg_iovlen` bound.
pub const fn validate_recvmsg_iovlen(msg_iovlen: usize) -> Result<(), CmsgError> {
    if msg_iovlen > MAX_IOV {
        return Err(CmsgError::InvalidValue);
    }
    Ok(())
}

/// Parses raw file descriptor integers from `SCM_RIGHTS` entries in a
/// `struct cmsghdr` stream.
pub fn parse_scm_rights_fds(control: &[u8]) -> Result<Vec<i32>, CmsgError> {
    let mut fds = Vec::new();
    let mut offset = 0usize;
    let hdr_len = cmsg_align(CMSGHDR_SIZE);

    while offset.saturating_add(CMSGHDR_SIZE) <= control.len() {
        let len_bytes: [u8; 8] = control[offset..offset + 8]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;
        let level_bytes: [u8; 4] = control[offset + 8..offset + 12]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;
        let type_bytes: [u8; 4] = control[offset + 12..offset + 16]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;

        let cmsg_len = usize::from_ne_bytes(len_bytes);
        let cmsg_level = i32::from_ne_bytes(level_bytes);
        let cmsg_type = i32::from_ne_bytes(type_bytes);

        let Some(end) = offset.checked_add(cmsg_len) else {
            return Err(CmsgError::InvalidValue);
        };
        if cmsg_len < CMSGHDR_SIZE || end > control.len() {
            return Err(CmsgError::InvalidValue);
        }

        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            let Some(data_start) = offset.checked_add(hdr_len) else {
                return Err(CmsgError::InvalidValue);
            };
            if data_start > end {
                return Err(CmsgError::InvalidValue);
            }
            let data = &control[data_start..end];
            let fd_count = data.len() / size_of::<i32>();
            if fds.len().saturating_add(fd_count) > MAX_SCM_RIGHTS {
                return Err(CmsgError::InvalidValue);
            }
            for &chunk in data.as_chunks::<{ size_of::<i32>() }>().0 {
                fds.push(i32::from_ne_bytes(chunk));
            }
        }

        let Some(step) = checked_cmsg_align(cmsg_len) else {
            return Err(CmsgError::InvalidValue);
        };
        if step == 0 {
            return Err(CmsgError::InvalidValue);
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => return Err(CmsgError::InvalidValue),
        };
    }

    Ok(fds)
}

/// Parses an optional `SOL_SOCKET`/`SCM_CREDENTIALS` `struct ucred` entry from
/// a `struct cmsghdr` stream. Rejects truncated, malformed, or duplicate entries.
pub fn parse_scm_credentials(control: &[u8]) -> Result<Option<UserCred>, CmsgError> {
    let mut found = None;
    let mut offset = 0usize;
    let hdr_len = cmsg_align(CMSGHDR_SIZE);

    while offset.saturating_add(CMSGHDR_SIZE) <= control.len() {
        let len_bytes: [u8; 8] = control[offset..offset + 8]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;
        let level_bytes: [u8; 4] = control[offset + 8..offset + 12]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;
        let type_bytes: [u8; 4] = control[offset + 12..offset + 16]
            .try_into()
            .map_err(|_| CmsgError::InvalidValue)?;

        let cmsg_len = usize::from_ne_bytes(len_bytes);
        let cmsg_level = i32::from_ne_bytes(level_bytes);
        let cmsg_type = i32::from_ne_bytes(type_bytes);

        let Some(end) = offset.checked_add(cmsg_len) else {
            return Err(CmsgError::InvalidValue);
        };
        if cmsg_len < CMSGHDR_SIZE || end > control.len() {
            return Err(CmsgError::InvalidValue);
        }

        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_CREDENTIALS {
            if found.is_some() {
                return Err(CmsgError::InvalidValue);
            }
            let Some(data_start) = offset.checked_add(hdr_len) else {
                return Err(CmsgError::InvalidValue);
            };
            let Some(cred_end) = data_start.checked_add(UCRED_SIZE) else {
                return Err(CmsgError::InvalidValue);
            };
            if cred_end > end {
                return Err(CmsgError::InvalidValue);
            }
            let pid_b: [u8; 4] = control[data_start..data_start + 4]
                .try_into()
                .map_err(|_| CmsgError::InvalidValue)?;
            let uid_b: [u8; 4] = control[data_start + 4..data_start + 8]
                .try_into()
                .map_err(|_| CmsgError::InvalidValue)?;
            let gid_b: [u8; 4] = control[data_start + 8..data_start + 12]
                .try_into()
                .map_err(|_| CmsgError::InvalidValue)?;
            found = Some(UserCred {
                pid: i32::from_ne_bytes(pid_b),
                uid: u32::from_ne_bytes(uid_b),
                gid: u32::from_ne_bytes(gid_b),
            });
        }

        let Some(step) = checked_cmsg_align(cmsg_len) else {
            return Err(CmsgError::InvalidValue);
        };
        if step == 0 {
            return Err(CmsgError::InvalidValue);
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => return Err(CmsgError::InvalidValue),
        };
    }

    Ok(found)
}

/// Verifies optional caller-supplied `SCM_CREDENTIALS` against kernel-verified
/// `actual` sender credentials.
///
/// Unprivileged callers cannot spoof `pid`, `uid`, or `gid` (`EPERM`). Only
/// callers holding effective `CAP_SYS_ADMIN` may pass differing credentials.
pub const fn verify_sender_ucred(
    actual: UserCred,
    requested: Option<UserCred>,
    has_cap_sys_admin: bool,
) -> Result<UserCred, CmsgError> {
    match requested {
        None => Ok(actual),
        Some(req) => {
            if req.pid == actual.pid && req.uid == actual.uid && req.gid == actual.gid {
                Ok(actual)
            } else if has_cap_sys_admin {
                Ok(req)
            } else {
                Err(CmsgError::PermissionDenied)
            }
        }
    }
}

/// Encodes `cred` into a `SOL_SOCKET`/`SCM_CREDENTIALS` control buffer bounded
/// by `msg_controllen`. Returns an empty vector if it does not fit.
#[must_use]
pub fn encode_scm_credentials_cmsg(cred: UserCred, msg_controllen: usize) -> Vec<u8> {
    let hdr_len = cmsg_align(CMSGHDR_SIZE);
    let cmsg_len = hdr_len + UCRED_SIZE;
    let total_len = checked_cmsg_align(cmsg_len).unwrap_or(usize::MAX);
    if msg_controllen < cmsg_len {
        return Vec::new();
    }
    let out_len = total_len.min(msg_controllen);
    let mut out = vec![0u8; out_len];
    out[0..8].copy_from_slice(&cmsg_len.to_ne_bytes());
    out[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
    out[12..16].copy_from_slice(&SCM_CREDENTIALS.to_ne_bytes());
    out[hdr_len..hdr_len + 4].copy_from_slice(&cred.pid.to_ne_bytes());
    out[hdr_len + 4..hdr_len + 8].copy_from_slice(&cred.uid.to_ne_bytes());
    out[hdr_len + 8..hdr_len + 12].copy_from_slice(&cred.gid.to_ne_bytes());
    out
}

/// Returns the maximum number of `SCM_RIGHTS` descriptors that fit into a
/// receive control buffer of `msg_controllen` bytes after accounting for an
/// optional preceding `SCM_CREDENTIALS` header.
#[must_use]
pub const fn scm_rights_capacity_after_cred(has_cred: bool, msg_controllen: usize) -> usize {
    let remaining = if has_cred {
        let cred_len = cmsg_align(CMSGHDR_SIZE) + UCRED_SIZE;
        let cred_aligned = match checked_cmsg_align(cred_len) {
            Some(v) => v,
            None => return 0,
        };
        if msg_controllen < cred_len {
            return 0;
        }
        let used = if cred_aligned < msg_controllen {
            cred_aligned
        } else {
            msg_controllen
        };
        msg_controllen - used
    } else {
        msg_controllen
    };
    match scm_rights_fd_capacity(remaining) {
        Some(n) => n,
        None => 0,
    }
}

/// Encodes optional `SCM_CREDENTIALS` followed by optional `SCM_RIGHTS` into a
/// single receive control buffer bounded by `msg_controllen`.
///
/// Returns `(encoded_bytes, truncated)`.
#[must_use]
pub fn encode_ancillary_cmsgs(
    cred: Option<UserCred>,
    installed_fds: &[i32],
    msg_controllen: usize,
) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut truncated = false;
    let mut remaining = msg_controllen;

    if let Some(c) = cred {
        let chunk = encode_scm_credentials_cmsg(c, remaining);
        if chunk.is_empty() {
            truncated = true;
        } else {
            remaining = remaining.saturating_sub(chunk.len());
            out.extend_from_slice(&chunk);
        }
    }

    if !installed_fds.is_empty() {
        let max_fds = scm_rights_fd_capacity(remaining).unwrap_or(0);
        if max_fds < installed_fds.len() {
            truncated = true;
        }
        if max_fds > 0 {
            let chunk = encode_scm_rights_cmsg(installed_fds, remaining);
            out.extend_from_slice(&chunk);
        }
    }

    (out, truncated)
}

/// Computes how many `i32` descriptors fit into a receive control buffer of
/// length `msg_controllen`. Returns `None` if not even one descriptor fits.
#[must_use]
pub const fn scm_rights_fd_capacity(msg_controllen: usize) -> Option<usize> {
    let hdr_len = cmsg_align(CMSGHDR_SIZE);
    let min_len = hdr_len + size_of::<i32>();
    if msg_controllen < min_len {
        return None;
    }
    Some((msg_controllen - hdr_len) / size_of::<i32>())
}

/// Encodes `installed_fds` into a `SOL_SOCKET`/`SCM_RIGHTS` control buffer
/// bounded by `msg_controllen`.
///
/// Returns an empty vector when `msg_controllen` cannot hold the header, and
/// truncates the encoded FD list safely if `msg_controllen` is smaller than
/// required for all descriptors (`CWE-120`).
#[must_use]
pub fn encode_scm_rights_cmsg(installed_fds: &[i32], msg_controllen: usize) -> Vec<u8> {
    let hdr_len = cmsg_align(CMSGHDR_SIZE);
    if msg_controllen < hdr_len {
        return Vec::new();
    }
    let max_fds = (msg_controllen - hdr_len) / size_of::<i32>();
    let count = installed_fds.len().min(max_fds);
    let data_bytes = count * size_of::<i32>();
    let cmsg_len = hdr_len + data_bytes;
    let total_len = checked_cmsg_align(cmsg_len)
        .unwrap_or(msg_controllen)
        .min(msg_controllen);
    let mut out_ctrl = vec![0u8; total_len];
    out_ctrl[0..8].copy_from_slice(&cmsg_len.to_ne_bytes());
    out_ctrl[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
    out_ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
    for (i, raw_fd) in installed_fds.iter().take(count).enumerate() {
        let pos = hdr_len + i * size_of::<i32>();
        out_ctrl[pos..pos + 4].copy_from_slice(&raw_fd.to_ne_bytes());
    }
    out_ctrl
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_scm_rights_encode_and_parse() {
        assert_eq!(scm_rights_fd_capacity(19), None);
        assert_eq!(scm_rights_fd_capacity(20), Some(1));
        assert_eq!(scm_rights_fd_capacity(28), Some(3));

        let encoded = encode_scm_rights_cmsg(&[3, 7, 11], 64);
        assert_eq!(encoded.len(), cmsg_align(CMSGHDR_SIZE + 12));
        let parsed = parse_scm_rights_fds(&encoded).unwrap();
        assert_eq!(parsed, vec![3, 7, 11]);
    }

    #[test]
    fn rejects_malformed_or_oversized_cmsg() {
        assert_eq!(
            validate_sendmsg_lens(MAX_IOV + 1, 0),
            Err(CmsgError::InvalidValue)
        );
        assert_eq!(
            validate_sendmsg_lens(0, MAX_CONTROL_LEN + 1),
            Err(CmsgError::InvalidValue)
        );
        assert_eq!(
            validate_recvmsg_iovlen(MAX_IOV + 1),
            Err(CmsgError::InvalidValue)
        );

        let mut short_len = vec![0u8; CMSGHDR_SIZE];
        short_len[0..8].copy_from_slice(&4usize.to_ne_bytes());
        assert_eq!(
            parse_scm_rights_fds(&short_len),
            Err(CmsgError::InvalidValue)
        );

        let mut overlong = vec![0u8; CMSGHDR_SIZE];
        overlong[0..8].copy_from_slice(&64usize.to_ne_bytes());
        assert_eq!(
            parse_scm_rights_fds(&overlong),
            Err(CmsgError::InvalidValue)
        );

        let too_many: Vec<i32> = (0..(MAX_SCM_RIGHTS as i32 + 1)).collect();
        let buf = encode_scm_rights_cmsg(&too_many, usize::MAX);
        assert_eq!(parse_scm_rights_fds(&buf), Err(CmsgError::InvalidValue));
    }

    #[test]
    fn ignores_non_scm_rights_headers() {
        let mut buf = encode_scm_rights_cmsg(&[5], 64);
        let mut other = vec![0u8; cmsg_align(CMSGHDR_SIZE + 4)];
        let other_len = CMSGHDR_SIZE + 4;
        other[0..8].copy_from_slice(&other_len.to_ne_bytes());
        other[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
        other[12..16].copy_from_slice(&2i32.to_ne_bytes());
        other.extend_from_slice(&buf);
        buf = other;
        assert_eq!(parse_scm_rights_fds(&buf).unwrap(), vec![5]);
    }

    #[test]
    fn round_trip_scm_credentials_and_spoof_rejection() {
        let actual = UserCred {
            pid: 42,
            uid: 1000,
            gid: 1000,
        };
        let spoof = UserCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        assert_eq!(verify_sender_ucred(actual, None, false), Ok(actual));
        assert_eq!(verify_sender_ucred(actual, Some(actual), false), Ok(actual));
        assert_eq!(
            verify_sender_ucred(actual, Some(spoof), false),
            Err(CmsgError::PermissionDenied)
        );
        assert_eq!(verify_sender_ucred(actual, Some(spoof), true), Ok(spoof));

        let (combined, trunc) = encode_ancillary_cmsgs(Some(actual), &[3, 7], 128);
        assert!(!trunc);
        assert_eq!(parse_scm_credentials(&combined), Ok(Some(actual)));
        assert_eq!(parse_scm_rights_fds(&combined), Ok(vec![3, 7]));

        let (short, short_trunc) = encode_ancillary_cmsgs(Some(actual), &[3, 7], 8);
        assert!(short.is_empty());
        assert!(short_trunc);

        let (cred_only, cred_trunc) =
            encode_ancillary_cmsgs(Some(actual), &[3, 7], cmsg_align(CMSGHDR_SIZE + UCRED_SIZE));
        assert_eq!(parse_scm_credentials(&cred_only), Ok(Some(actual)));
        assert!(cred_trunc);
        assert_eq!(
            scm_rights_capacity_after_cred(true, cmsg_align(CMSGHDR_SIZE + UCRED_SIZE)),
            0
        );
        assert_eq!(
            scm_rights_capacity_after_cred(true, cmsg_align(CMSGHDR_SIZE + UCRED_SIZE) + 20),
            1
        );
        assert_eq!(scm_rights_capacity_after_cred(false, 20), 1);
    }

    #[test]
    fn short_msg_controllen_and_align_overflow_never_panic() {
        assert_eq!(checked_cmsg_align(usize::MAX), None);
        assert_eq!(checked_cmsg_align(usize::MAX - 6), None);
        assert_eq!(checked_cmsg_align(17), Some(24));

        // Buffer smaller than cmsghdr must return empty Vec instead of panicking (CWE-120).
        assert!(encode_scm_rights_cmsg(&[3, 4], 0).is_empty());
        assert!(encode_scm_rights_cmsg(&[3, 4], 7).is_empty());
        assert!(encode_scm_rights_cmsg(&[3, 4], 15).is_empty());

        // Buffer fitting only 1 of 3 FDs must truncate cleanly and parse back [3].
        let trunc = encode_scm_rights_cmsg(&[3, 4, 5], CMSGHDR_SIZE + 4);
        assert_eq!(parse_scm_rights_fds(&trunc).unwrap(), vec![3]);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_checked_cmsg_align_never_overflows() {
        let len: usize = kani::any();
        let align = size_of::<usize>();
        if let Some(a) = checked_cmsg_align(len) {
            assert!(a >= len);
            assert_eq!(a % align, 0);
            assert!(a - len < align);
        } else {
            assert!(len > usize::MAX - (align - 1));
        }
    }

    #[kani::proof]
    fn kani_unprivileged_cannot_spoof_ucred() {
        let actual = UserCred {
            pid: kani::any(),
            uid: kani::any(),
            gid: kani::any(),
        };
        let req = UserCred {
            pid: kani::any(),
            uid: kani::any(),
            gid: kani::any(),
        };
        assert_eq!(verify_sender_ucred(actual, None, false), Ok(actual));
        assert_eq!(verify_sender_ucred(actual, Some(actual), false), Ok(actual));
        if req != actual {
            assert_eq!(
                verify_sender_ucred(actual, Some(req), false),
                Err(CmsgError::PermissionDenied)
            );
            assert_eq!(verify_sender_ucred(actual, Some(req), true), Ok(req));
        }
    }

    #[kani::proof]
    fn kani_scm_credentials_encoding_respects_budget() {
        let cred = UserCred {
            pid: kani::any(),
            uid: kani::any(),
            gid: kani::any(),
        };
        let cap: usize = kani::any::<u8>() as usize;
        let out = encode_scm_credentials_cmsg(cred, cap);
        assert!(out.len() <= cap);
        if cap < cmsg_align(CMSGHDR_SIZE) + UCRED_SIZE {
            assert!(out.is_empty());
        } else {
            assert!(out.len() >= cmsg_align(CMSGHDR_SIZE) + UCRED_SIZE);
        }
    }
}
