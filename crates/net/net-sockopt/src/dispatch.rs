//! Pure-safe `setsockopt(2)` / `getsockopt(2)` dispatch tables and unbound
//! `getsockname(2)` sockaddr wire encodings.

use crate::{
    IPPROTO_TCP, SO_ACCEPTCONN, SO_ATTACH_FILTER, SO_DETACH_FILTER, SO_DOMAIN, SO_ERROR,
    SO_KEEPALIVE, SO_PASSCRED, SO_PASSRIGHTS, SO_PASSSEC, SO_PEERCRED, SO_PEERGROUPS, SO_PEERPIDFD,
    SO_PEERSEC, SO_PROTOCOL, SO_RCVBUF, SO_RCVBUFFORCE, SO_RCVTIMEO_OLD, SO_REUSEADDR, SO_SNDBUF,
    SO_SNDBUFFORCE, SO_SNDTIMEO_OLD, SO_TIMESTAMP, SO_TIMESTAMPNS, SO_TYPE, SOL_SOCKET,
    SockOptError, SockTimeval, TCP_NODELAY, TIMEVAL_SIZE, UCRED_SIZE, encode_sock_timeval,
    encode_ucred_bytes,
};

/// Linux `AF_UNIX` address family constant.
pub const AF_UNIX_FAMILY: i32 = 1;
/// Linux `AF_INET` address family constant.
pub const AF_INET_FAMILY: i32 = 2;
/// Linux `AF_NETLINK` address family constant.
pub const AF_NETLINK_FAMILY: i32 = 16;

/// Decoded action for `setsockopt(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetSockOptAction {
    /// Update `TCP_NODELAY`.
    TcpNoDelay,
    /// Update `SO_REUSEADDR` (tolerates short/null legacy buffers).
    ReuseAddrOptional,
    /// Update `SO_KEEPALIVE`.
    KeepAlive,
    /// Update `SO_PASSCRED`.
    PassCred,
    /// Update clamped `SO_SNDBUF` / `SO_SNDBUFFORCE`.
    SndBuf,
    /// Update clamped `SO_RCVBUF` / `SO_RCVBUFFORCE`.
    RcvBuf,
    /// Validate a `struct timeval` buffer (`SO_RCVTIMEO_OLD` / `SO_SNDTIMEO_OLD`).
    ValidateTimeval,
    /// Validate and attach a classic BPF socket filter (`SO_ATTACH_FILTER`).
    AttachFilter,
    /// Detach any attached classic BPF socket filter (`SO_DETACH_FILTER`).
    DetachFilter,
    /// Accepted no-op option.
    Ignore,
    /// Explicitly rejected with `EOPNOTSUPP` (fail-closed for security-sensitive options).
    NotSupported,
    /// Unrecognized `SOL_SOCKET` option (ignored by kernel facade).
    Unsupported,
}

/// Classifies a `setsockopt(level, optname)` call.
#[must_use]
pub const fn classify_setsockopt(level: i32, optname: i32) -> SetSockOptAction {
    if level == IPPROTO_TCP {
        return if optname == TCP_NODELAY {
            SetSockOptAction::TcpNoDelay
        } else {
            SetSockOptAction::Ignore
        };
    }
    if level != SOL_SOCKET {
        return SetSockOptAction::Ignore;
    }
    match optname {
        SO_REUSEADDR => SetSockOptAction::ReuseAddrOptional,
        SO_KEEPALIVE => SetSockOptAction::KeepAlive,
        SO_PASSCRED => SetSockOptAction::PassCred,
        SO_SNDBUF | SO_SNDBUFFORCE => SetSockOptAction::SndBuf,
        SO_RCVBUF | SO_RCVBUFFORCE => SetSockOptAction::RcvBuf,
        SO_RCVTIMEO_OLD | SO_SNDTIMEO_OLD => SetSockOptAction::ValidateTimeval,
        SO_ATTACH_FILTER => SetSockOptAction::AttachFilter,
        SO_DETACH_FILTER => SetSockOptAction::DetachFilter,
        SO_PASSSEC | SO_TIMESTAMP | SO_TIMESTAMPNS | SO_PASSRIGHTS | 76 => SetSockOptAction::Ignore,
        _ => SetSockOptAction::Unsupported,
    }
}

/// Snapshot of socket state queried by `getsockopt(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockOptSnapshot {
    /// Socket address family (`AF_*`).
    pub domain: i32,
    /// Socket type (`SOCK_*`).
    pub sock_type: i32,
    /// Configured send buffer size.
    pub sndbuf: usize,
    /// Configured receive buffer size.
    pub rcvbuf: usize,
    /// Whether `SO_REUSEADDR` is enabled.
    pub reuseaddr: bool,
    /// Whether `SO_KEEPALIVE` is enabled.
    pub keepalive: bool,
    /// Whether `SO_PASSCRED` is enabled.
    pub passcred: bool,
    /// Whether `TCP_NODELAY` is enabled.
    pub nodelay: bool,
    /// Whether the socket is currently listening.
    pub listening: bool,
    /// Configured receive timeout (`SO_RCVTIMEO_OLD`).
    pub rcvtimeo: SockTimeval,
    /// Configured send timeout (`SO_SNDTIMEO_OLD`).
    pub sndtimeo: SockTimeval,
}

/// Encoded value returned by [`resolve_getsockopt_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetSockOptBytes {
    /// 4-byte native-endian integer option.
    Int([u8; 4]),
    /// 12-byte native-endian `struct ucred`.
    Cred([u8; UCRED_SIZE]),
    /// 16-byte native-endian `struct timeval`.
    Timeval([u8; TIMEVAL_SIZE]),
}

impl GetSockOptBytes {
    /// Returns the raw option bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Int(b) => b,
            Self::Cred(b) => b,
            Self::Timeval(b) => b,
        }
    }
}

/// Resolves `getsockopt(level, optname)` wire bytes from a socket state snapshot.
pub fn resolve_getsockopt_bytes(
    level: i32,
    optname: i32,
    snap: SockOptSnapshot,
    cred: (i32, u32, u32),
) -> Result<GetSockOptBytes, SockOptError> {
    if level == IPPROTO_TCP {
        return match optname {
            TCP_NODELAY => Ok(GetSockOptBytes::Int(i32::from(snap.nodelay).to_ne_bytes())),
            _ => Err(SockOptError::OpNotSupported),
        };
    }
    if level != SOL_SOCKET {
        return Err(SockOptError::OpNotSupported);
    }
    match optname {
        SO_PEERCRED => Ok(GetSockOptBytes::Cred(encode_ucred_bytes(
            cred.0, cred.1, cred.2,
        ))),
        SO_RCVTIMEO_OLD => Ok(GetSockOptBytes::Timeval(encode_sock_timeval(snap.rcvtimeo))),
        SO_SNDTIMEO_OLD => Ok(GetSockOptBytes::Timeval(encode_sock_timeval(snap.sndtimeo))),
        SO_REUSEADDR => Ok(GetSockOptBytes::Int(
            i32::from(snap.reuseaddr).to_ne_bytes(),
        )),
        SO_TYPE => Ok(GetSockOptBytes::Int(snap.sock_type.to_ne_bytes())),
        SO_ERROR | SO_PROTOCOL => Ok(GetSockOptBytes::Int(0i32.to_ne_bytes())),
        SO_SNDBUF => Ok(GetSockOptBytes::Int((snap.sndbuf as i32).to_ne_bytes())),
        SO_RCVBUF => Ok(GetSockOptBytes::Int((snap.rcvbuf as i32).to_ne_bytes())),
        SO_KEEPALIVE => Ok(GetSockOptBytes::Int(
            i32::from(snap.keepalive).to_ne_bytes(),
        )),
        SO_PASSCRED => Ok(GetSockOptBytes::Int(i32::from(snap.passcred).to_ne_bytes())),
        SO_ACCEPTCONN => Ok(GetSockOptBytes::Int(
            i32::from(snap.listening).to_ne_bytes(),
        )),
        SO_DOMAIN => Ok(GetSockOptBytes::Int(snap.domain.to_ne_bytes())),
        SO_PEERSEC | SO_PEERGROUPS | SO_PEERPIDFD => Err(SockOptError::NoProtoOpt),
        _ => Err(SockOptError::OpNotSupported),
    }
}

/// Recognized `AF_NETLINK` socket protocol families.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetlinkKind {
    /// `NETLINK_ROUTE` (0) or `NETLINK_KOBJECT_UEVENT` (15).
    Route,
    /// `NETLINK_NETFILTER` (12).
    Netfilter,
    /// `NETLINK_GENERIC` (16) for WireGuard.
    Generic,
    /// `NETLINK_RDMA` (20).
    Rdma,
}

/// Classifies an `AF_NETLINK` `socket(domain, sock_type, protocol)` request.
#[must_use]
pub const fn classify_netlink_socket(
    domain: i32,
    sock_type: i32,
    protocol: i32,
) -> Option<NetlinkKind> {
    if domain != AF_NETLINK_FAMILY || (sock_type != 2 && sock_type != 3) {
        return None;
    }
    match protocol {
        0 | 15 => Some(NetlinkKind::Route),
        12 => Some(NetlinkKind::Netfilter),
        16 => Some(NetlinkKind::Generic),
        20 => Some(NetlinkKind::Rdma),
        _ => None,
    }
}

/// Zero-initialized wire bytes for an unbound socket returned by `getsockname(2)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnboundSockAddr {
    /// `struct sockaddr_nl` (12 bytes).
    Netlink([u8; 12]),
    /// `struct sockaddr_un` (110 bytes).
    Unix([u8; 110]),
    /// `struct sockaddr_in` (16 bytes).
    Inet([u8; 16]),
}

impl UnboundSockAddr {
    /// Constructs a zeroed unbound address matching `domain`.
    #[must_use]
    pub const fn for_domain(domain: i32) -> Self {
        match domain {
            AF_NETLINK_FAMILY => {
                let fam = (AF_NETLINK_FAMILY as u16).to_ne_bytes();
                let mut b = [0u8; 12];
                b[0] = fam[0];
                b[1] = fam[1];
                Self::Netlink(b)
            }
            AF_UNIX_FAMILY => {
                let fam = (AF_UNIX_FAMILY as u16).to_ne_bytes();
                let mut b = [0u8; 110];
                b[0] = fam[0];
                b[1] = fam[1];
                Self::Unix(b)
            }
            _ => {
                let fam = (AF_INET_FAMILY as u16).to_ne_bytes();
                let mut b = [0u8; 16];
                b[0] = fam[0];
                b[1] = fam[1];
                Self::Inet(b)
            }
        }
    }

    /// Returns the raw sockaddr bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Netlink(b) => b,
            Self::Unix(b) => b,
            Self::Inet(b) => b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_and_resolve_sockopt_dispatch() {
        assert_eq!(
            classify_setsockopt(IPPROTO_TCP, TCP_NODELAY),
            SetSockOptAction::TcpNoDelay
        );
        assert_eq!(
            classify_setsockopt(SOL_SOCKET, SO_SNDBUF),
            SetSockOptAction::SndBuf
        );
        assert_eq!(
            classify_setsockopt(SOL_SOCKET, SO_RCVTIMEO_OLD),
            SetSockOptAction::ValidateTimeval
        );
        assert_eq!(
            classify_setsockopt(SOL_SOCKET, SO_ATTACH_FILTER),
            SetSockOptAction::AttachFilter
        );
        assert_eq!(
            classify_setsockopt(SOL_SOCKET, SO_DETACH_FILTER),
            SetSockOptAction::DetachFilter
        );
        assert_eq!(
            classify_setsockopt(SOL_SOCKET, 9999),
            SetSockOptAction::Unsupported
        );

        let rcvtimeo = SockTimeval {
            sec: 2,
            usec: 500_000,
        };
        let sndtimeo = SockTimeval {
            sec: 0,
            usec: 125_000,
        };
        let snap = SockOptSnapshot {
            domain: AF_UNIX_FAMILY,
            sock_type: 1,
            sndbuf: 65536,
            rcvbuf: 32768,
            reuseaddr: true,
            keepalive: false,
            passcred: true,
            nodelay: true,
            listening: false,
            rcvtimeo,
            sndtimeo,
        };
        assert_eq!(
            resolve_getsockopt_bytes(SOL_SOCKET, SO_RCVTIMEO_OLD, snap, (1, 2, 3)),
            Ok(GetSockOptBytes::Timeval(encode_sock_timeval(rcvtimeo)))
        );
        assert_eq!(
            resolve_getsockopt_bytes(SOL_SOCKET, SO_SNDTIMEO_OLD, snap, (1, 2, 3)),
            Ok(GetSockOptBytes::Timeval(encode_sock_timeval(sndtimeo)))
        );
        assert_eq!(
            resolve_getsockopt_bytes(IPPROTO_TCP, TCP_NODELAY, snap, (1, 2, 3)),
            Ok(GetSockOptBytes::Int(1i32.to_ne_bytes()))
        );
        assert_eq!(
            resolve_getsockopt_bytes(SOL_SOCKET, SO_DOMAIN, snap, (1, 2, 3)),
            Ok(GetSockOptBytes::Int(AF_UNIX_FAMILY.to_ne_bytes()))
        );
        assert_eq!(
            resolve_getsockopt_bytes(SOL_SOCKET, SO_PEERCRED, snap, (42, 1000, 1001)),
            Ok(GetSockOptBytes::Cred(encode_ucred_bytes(42, 1000, 1001)))
        );
        assert_eq!(
            resolve_getsockopt_bytes(SOL_SOCKET, 9999, snap, (0, 0, 0)),
            Err(SockOptError::OpNotSupported)
        );
        for opt in [SO_PEERSEC, SO_PEERGROUPS, SO_PEERPIDFD] {
            assert_eq!(
                resolve_getsockopt_bytes(SOL_SOCKET, opt, snap, (0, 0, 0)),
                Err(SockOptError::NoProtoOpt)
            );
        }
        assert_eq!(
            UnboundSockAddr::for_domain(AF_UNIX_FAMILY).as_slice().len(),
            110
        );
        assert_eq!(
            UnboundSockAddr::for_domain(AF_NETLINK_FAMILY)
                .as_slice()
                .len(),
            12
        );
        assert_eq!(
            UnboundSockAddr::for_domain(AF_INET_FAMILY).as_slice().len(),
            16
        );
    }
}
