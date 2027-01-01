//! Pure-safe Linux socket option (`setsockopt`/`getsockopt`) constants,
//! `SendFlags` / `RecvFlags`, buffer clamping, and `struct ucred` encoding.

#![cfg_attr(not(any(test, loom)), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod cbpf;
pub mod dispatch;
pub mod frame_pool;
pub mod net74_oracle;
pub mod tcp_liveness;
pub mod xtables;

use bitflags::bitflags;
use core::mem::size_of;

/// Socket option level (`SOL_SOCKET`).
pub const SOL_SOCKET: i32 = 1;
/// Allow reuse of local addresses (`SO_REUSEADDR`).
pub const SO_REUSEADDR: i32 = 2;
/// Query socket type (`SO_TYPE`).
pub const SO_TYPE: i32 = 3;
/// Query pending socket error (`SO_ERROR`).
pub const SO_ERROR: i32 = 4;
/// Send buffer size (`SO_SNDBUF`).
pub const SO_SNDBUF: i32 = 7;
/// Receive buffer size (`SO_RCVBUF`).
pub const SO_RCVBUF: i32 = 8;
/// Enable TCP keep-alive probes (`SO_KEEPALIVE`).
pub const SO_KEEPALIVE: i32 = 9;
/// Enable credential passing (`SO_PASSCRED`).
pub const SO_PASSCRED: i32 = 16;
/// Query peer credentials (`SO_PEERCRED`).
pub const SO_PEERCRED: i32 = 17;
/// Receive timeout (`SO_RCVTIMEO_OLD`, Linux `struct timeval`).
pub const SO_RCVTIMEO_OLD: i32 = 20;
/// Send timeout (`SO_SNDTIMEO_OLD`, Linux `struct timeval`).
pub const SO_SNDTIMEO_OLD: i32 = 21;
/// Attach a classic BPF socket filter (`SO_ATTACH_FILTER`).
pub const SO_ATTACH_FILTER: i32 = 26;
/// Detach a classic BPF socket filter (`SO_DETACH_FILTER`).
pub const SO_DETACH_FILTER: i32 = 27;
/// Timestamp incoming packets (`SO_TIMESTAMP`).
pub const SO_TIMESTAMP: i32 = 29;
/// Query listening state (`SO_ACCEPTCONN`).
pub const SO_ACCEPTCONN: i32 = 30;
/// Query peer security context (`SO_PEERSEC`).
pub const SO_PEERSEC: i32 = 31;
/// Force send buffer size (`SO_SNDBUFFORCE`).
pub const SO_SNDBUFFORCE: i32 = 32;
/// Force receive buffer size (`SO_RCVBUFFORCE`).
pub const SO_RCVBUFFORCE: i32 = 33;
/// Pass security context (`SO_PASSSEC`).
pub const SO_PASSSEC: i32 = 34;
/// Nanosecond timestamp incoming packets (`SO_TIMESTAMPNS`).
pub const SO_TIMESTAMPNS: i32 = 35;
/// Query socket protocol (`SO_PROTOCOL`).
pub const SO_PROTOCOL: i32 = 38;
/// Query socket domain (`SO_DOMAIN`).
pub const SO_DOMAIN: i32 = 39;
/// Query peer supplementary groups (`SO_PEERGROUPS`).
pub const SO_PEERGROUPS: i32 = 59;
/// Query peer pidfd (`SO_PEERPIDFD`).
pub const SO_PEERPIDFD: i32 = 77;
/// Pass descriptor rights (`SO_PASSRIGHTS`).
pub const SO_PASSRIGHTS: i32 = 83;
/// TCP protocol option level (`IPPROTO_TCP`).
pub const IPPROTO_TCP: i32 = 6;
/// Disable Nagle's algorithm (`TCP_NODELAY`).
pub const TCP_NODELAY: i32 = 1;
/// Netlink socket option level (`SOL_NETLINK`).
pub const SOL_NETLINK: i32 = 270;
/// Query netlink multicast group memberships (`NETLINK_LIST_MEMBERSHIPS`).
pub const NETLINK_LIST_MEMBERSHIPS: i32 = 9;

/// Default socket buffer size reported when not overridden.
pub const DEFAULT_SOCKBUF: usize = 212_992;
/// Minimum clamped socket buffer size.
pub const MIN_SOCKBUF: usize = 4096;
/// Maximum clamped socket buffer size.
pub const MAX_SOCKBUF: usize = 8 * 1024 * 1024;
/// Size of Linux `struct ucred` (`pid`, `uid`, `gid`).
pub const UCRED_SIZE: usize = 12;
/// Size of Linux LP64 `struct timeval` (`tv_sec: i64`, `tv_usec: i64`).
pub const TIMEVAL_SIZE: usize = 16;
/// Maximum valid microsecond component inside `struct timeval`.
pub const MAX_TIMEVAL_USEC: i64 = 999_999;

/// Validated Linux LP64 `struct timeval` for `SO_RCVTIMEO_OLD` / `SO_SNDTIMEO_OLD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SockTimeval {
    /// Non-negative whole seconds.
    pub sec: i64,
    /// Microseconds in `0..=999_999`.
    pub usec: i64,
}

impl SockTimeval {
    /// Zero timeout (disables socket send/receive timeout).
    pub const ZERO: Self = Self { sec: 0, usec: 0 };

    /// Converts this timeout to a [`core::time::Duration`], returning `None`
    /// when zero or negative (disables timeout).
    #[must_use]
    pub const fn to_duration(self) -> Option<core::time::Duration> {
        if self.sec <= 0 && self.usec <= 0 {
            None
        } else {
            let sec = if self.sec < 0 { 0u64 } else { self.sec as u64 };
            let usec = if self.usec < 0 {
                0u64
            } else if self.usec > MAX_TIMEVAL_USEC {
                MAX_TIMEVAL_USEC as u64
            } else {
                self.usec as u64
            };
            Some(core::time::Duration::new(sec, (usec as u32) * 1_000))
        }
    }
}

/// Decodes and validates a Linux LP64 `struct timeval` byte slice.
pub const fn decode_sock_timeval(bytes: &[u8]) -> Result<SockTimeval, SockOptError> {
    if bytes.len() < TIMEVAL_SIZE {
        return Err(SockOptError::InvalidValue);
    }
    let sec = i64::from_ne_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let usec = i64::from_ne_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    if sec < 0 || usec < 0 || usec > MAX_TIMEVAL_USEC {
        return Err(SockOptError::InvalidValue);
    }
    Ok(SockTimeval { sec, usec })
}

/// Encodes a [`SockTimeval`] into its 16-byte native-endian Linux LP64 layout.
#[must_use]
pub const fn encode_sock_timeval(tv: SockTimeval) -> [u8; TIMEVAL_SIZE] {
    let s = tv.sec.to_ne_bytes();
    let u = tv.usec.to_ne_bytes();
    [
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], u[0], u[1], u[2], u[3], u[4], u[5], u[6],
        u[7],
    ]
}

bitflags! {
    /// Flags accepted by `send` / `sendto` / `sendmsg`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct SendFlags: u32 {
        /// Confirm forward progress on link layer.
        const MSG_CONFIRM = 0x800;
        /// Bypass routing table.
        const MSG_DONT_ROUTE = 0x4;
        /// Non-blocking operation.
        const MSG_DONT_WAIT = 0x40;
        /// End of record.
        const MSG_EOR = 0x80;
        /// Caller has more data to send.
        const MSG_MORE = 0x8000;
        /// Do not raise `SIGPIPE` on peer disconnect.
        const MSG_NO_SIGNAL = 0x4000;
        /// Out-of-band data.
        const MSG_OOB = 0x1;
    }

    /// Flags accepted by `recv` / `recvfrom` / `recvmsg`.
    #[derive(Copy, Clone, Debug, PartialEq, Eq)]
    pub struct RecvFlags: u32 {
        /// Peek at incoming message without removing it from the queue.
        const MSG_PEEK = 0x2;
        /// Return real message length even when larger than the caller buffer.
        const MSG_TRUNC = 0x20;
        /// Non-blocking operation.
        const MSG_DONTWAIT = 0x40;
    }
}

/// Decodes raw `send` / `sendto` / `sendmsg` flags without discarding known bits
/// when unsupported bits are OR'd in. Returns `(known_flags, has_unknown_bits)`.
#[must_use]
pub const fn decode_send_flags(raw: i32) -> (SendFlags, bool) {
    let bits = raw as u32;
    let known = SendFlags::from_bits_truncate(bits);
    (known, (bits & !SendFlags::all().bits()) != 0)
}

/// Decodes raw `recv` / `recvfrom` / `recvmsg` flags without discarding known bits
/// when unsupported bits are OR'd in. Returns `(known_flags, has_unknown_bits)`.
#[must_use]
pub const fn decode_recv_flags(raw: i32) -> (RecvFlags, bool) {
    let bits = raw as u32;
    let known = RecvFlags::from_bits_truncate(bits);
    (known, (bits & !RecvFlags::all().bits()) != 0)
}

/// Error returned by socket option validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SockOptError {
    /// Option length too short or null buffer (`EINVAL`).
    InvalidValue,
    /// Caller lacks required capability (`EPERM`).
    NotPermitted,
    /// Unsupported option level or name (`EOPNOTSUPP`).
    OpNotSupported,
    /// Protocol option not available (`ENOPROTOOPT`).
    NoProtoOpt,
    /// Named table or extension was not found (`ENOENT`).
    NoEntry,
}

/// Clamps a requested positive `SO_SNDBUF`/`SO_RCVBUF` value into
/// `[MIN_SOCKBUF, MAX_SOCKBUF]`. Returns `None` for non-positive inputs.
#[must_use]
pub const fn clamp_sockbuf(raw: i32) -> Option<usize> {
    if raw <= 0 {
        return None;
    }
    let v = raw as usize;
    if v < MIN_SOCKBUF {
        Some(MIN_SOCKBUF)
    } else if v > MAX_SOCKBUF {
        Some(MAX_SOCKBUF)
    } else {
        Some(v)
    }
}

/// Validates an integer `setsockopt` buffer length and nullness.
pub const fn validate_i32_opt(optlen: usize, is_null: bool) -> Result<(), SockOptError> {
    if optlen < size_of::<i32>() || is_null {
        return Err(SockOptError::InvalidValue);
    }
    Ok(())
}

/// Computes the truncated byte count to copy back for `getsockopt`.
#[must_use]
pub const fn opt_copy_len(req_len: usize, value_len: usize) -> usize {
    if req_len < value_len {
        req_len
    } else {
        value_len
    }
}

/// Encodes `(pid, uid, gid)` into native-endian `struct ucred` bytes.
#[must_use]
pub fn encode_ucred_bytes(pid: i32, uid: u32, gid: u32) -> [u8; UCRED_SIZE] {
    let mut out = [0u8; UCRED_SIZE];
    out[0..4].copy_from_slice(&pid.to_ne_bytes());
    out[4..8].copy_from_slice(&uid.to_ne_bytes());
    out[8..12].copy_from_slice(&gid.to_ne_bytes());
    out
}

/// Validates a `getsockopt(SOL_NETLINK, NETLINK_LIST_MEMBERSHIPS)` probe.
///
/// Linux permits `optval == NULL` when `*optlen == 0` to query required size;
/// returns `Err(SockOptError::InvalidValue)` when `optval == NULL` with `req_len > 0`.
pub const fn validate_netlink_memberships_probe(
    req_len: usize,
    optval_is_null: bool,
) -> Result<usize, SockOptError> {
    if optval_is_null && req_len > 0 {
        return Err(SockOptError::InvalidValue);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockbuf_clamping_and_validation() {
        assert_eq!(clamp_sockbuf(0), None);
        assert_eq!(clamp_sockbuf(-5), None);
        assert_eq!(clamp_sockbuf(128), Some(MIN_SOCKBUF));
        assert_eq!(clamp_sockbuf(65_536), Some(65_536));
        assert_eq!(clamp_sockbuf(i32::MAX), Some(MAX_SOCKBUF));

        assert_eq!(validate_i32_opt(3, false), Err(SockOptError::InvalidValue));
        assert_eq!(validate_i32_opt(4, true), Err(SockOptError::InvalidValue));
        assert_eq!(validate_i32_opt(4, false), Ok(()));
    }

    #[test]
    fn ucred_and_copy_len() {
        let bytes = encode_ucred_bytes(42, 1000, 1001);
        assert_eq!(i32::from_ne_bytes(bytes[0..4].try_into().unwrap()), 42);
        assert_eq!(u32::from_ne_bytes(bytes[4..8].try_into().unwrap()), 1000);
        assert_eq!(u32::from_ne_bytes(bytes[8..12].try_into().unwrap()), 1001);
        assert_eq!(opt_copy_len(2, UCRED_SIZE), 2);
        assert_eq!(opt_copy_len(64, UCRED_SIZE), UCRED_SIZE);
    }

    #[test]
    fn netlink_memberships_probe_validation() {
        assert_eq!(SOL_NETLINK, 270);
        assert_eq!(NETLINK_LIST_MEMBERSHIPS, 9);
        assert_eq!(validate_netlink_memberships_probe(0, true), Ok(0));
        assert_eq!(validate_netlink_memberships_probe(0, false), Ok(0));
        assert_eq!(validate_netlink_memberships_probe(4, false), Ok(0));
        assert_eq!(
            validate_netlink_memberships_probe(4, true),
            Err(SockOptError::InvalidValue)
        );
    }

    #[test]
    fn recv_flags_peek_and_trunc_values() {
        assert_eq!(RecvFlags::MSG_PEEK.bits(), 0x2);
        assert_eq!(RecvFlags::MSG_TRUNC.bits(), 0x20);
        assert_eq!(RecvFlags::MSG_DONTWAIT.bits(), 0x40);
        assert_eq!((RecvFlags::MSG_PEEK | RecvFlags::MSG_TRUNC).bits(), 0x22);
    }

    #[test]
    fn decode_flags_preserves_known_bits_with_unknown_bits() {
        let (rf, unk) = decode_recv_flags((RecvFlags::MSG_DONTWAIT.bits() | 0x4000_0000) as i32);
        assert!(rf.contains(RecvFlags::MSG_DONTWAIT));
        assert!(!rf.contains(RecvFlags::MSG_PEEK));
        assert!(unk);

        let (rf2, unk2) =
            decode_recv_flags((RecvFlags::MSG_PEEK | RecvFlags::MSG_TRUNC).bits() as i32);
        assert_eq!(rf2, RecvFlags::MSG_PEEK | RecvFlags::MSG_TRUNC);
        assert!(!unk2);

        let (sf, sunk) = decode_send_flags(
            (SendFlags::MSG_DONT_WAIT | SendFlags::MSG_NO_SIGNAL).bits() as i32 | 0x100,
        );
        assert!(sf.contains(SendFlags::MSG_DONT_WAIT));
        assert!(sf.contains(SendFlags::MSG_NO_SIGNAL));
        assert!(sunk);

        let (sf2, sunk2) = decode_send_flags(SendFlags::MSG_NO_SIGNAL.bits() as i32);
        assert_eq!(sf2, SendFlags::MSG_NO_SIGNAL);
        assert!(!sunk2);
    }

    #[test]
    fn sock_timeval_roundtrip_and_bounds() {
        assert_eq!(SO_RCVTIMEO_OLD, 20);
        assert_eq!(SO_SNDTIMEO_OLD, 21);
        let tv = SockTimeval {
            sec: 5,
            usec: 250_000,
        };
        let raw = encode_sock_timeval(tv);
        assert_eq!(decode_sock_timeval(&raw), Ok(tv));
        assert_eq!(
            decode_sock_timeval(&raw[..15]),
            Err(SockOptError::InvalidValue)
        );
        let neg_sec = encode_sock_timeval(SockTimeval { sec: -1, usec: 0 });
        assert_eq!(
            decode_sock_timeval(&neg_sec),
            Err(SockOptError::InvalidValue)
        );
        let neg_usec = encode_sock_timeval(SockTimeval { sec: 0, usec: -1 });
        assert_eq!(
            decode_sock_timeval(&neg_usec),
            Err(SockOptError::InvalidValue)
        );
        let big_usec = encode_sock_timeval(SockTimeval {
            sec: 0,
            usec: 1_000_000,
        });
        assert_eq!(
            decode_sock_timeval(&big_usec),
            Err(SockOptError::InvalidValue)
        );
        assert_eq!(SockTimeval::ZERO.to_duration(), None);
        assert_eq!((SockTimeval { sec: -1, usec: 0 }).to_duration(), None);
        assert_eq!(
            tv.to_duration(),
            Some(core::time::Duration::new(5, 250_000_000))
        );
        assert_eq!(
            (SockTimeval {
                sec: 0,
                usec: 2_000_000
            })
            .to_duration(),
            Some(core::time::Duration::new(0, 999_999_000))
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_clamp_sockbuf_in_range() {
        let raw: i32 = kani::any();
        match clamp_sockbuf(raw) {
            None => assert!(raw <= 0),
            Some(v) => {
                assert!(raw > 0);
                assert!(v >= MIN_SOCKBUF && v <= MAX_SOCKBUF);
            }
        }
    }

    #[kani::proof]
    fn kani_netlink_memberships_probe() {
        let req_len: usize = kani::any();
        let is_null: bool = kani::any();
        match validate_netlink_memberships_probe(req_len, is_null) {
            Ok(olen) => {
                assert_eq!(olen, 0);
                assert!(!is_null || req_len == 0);
            }
            Err(SockOptError::InvalidValue) => assert!(is_null && req_len > 0),
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_decode_msg_flags_preserves_dontwait() {
        let raw: i32 = kani::any();
        let bits = raw as u32;
        let (sf, sunk) = decode_send_flags(raw);
        assert_eq!(sf.bits(), bits & SendFlags::all().bits());
        assert_eq!(sunk, (bits & !SendFlags::all().bits()) != 0);
        assert_eq!(
            sf.contains(SendFlags::MSG_DONT_WAIT),
            (bits & SendFlags::MSG_DONT_WAIT.bits()) != 0
        );
        assert_eq!(
            sf.contains(SendFlags::MSG_NO_SIGNAL),
            (bits & SendFlags::MSG_NO_SIGNAL.bits()) != 0
        );

        let (rf, runk) = decode_recv_flags(raw);
        assert_eq!(rf.bits(), bits & RecvFlags::all().bits());
        assert_eq!(runk, (bits & !RecvFlags::all().bits()) != 0);
        assert_eq!(
            rf.contains(RecvFlags::MSG_DONTWAIT),
            (bits & RecvFlags::MSG_DONTWAIT.bits()) != 0
        );
    }

    #[kani::proof]
    fn kani_sock_timeval_roundtrip_and_reject() {
        let sec: i64 = kani::any();
        let usec: i64 = kani::any();
        let raw = encode_sock_timeval(SockTimeval { sec, usec });
        match decode_sock_timeval(&raw) {
            Ok(tv) => {
                assert!(tv.sec >= 0);
                assert!(tv.usec >= 0 && tv.usec <= MAX_TIMEVAL_USEC);
                assert_eq!(tv.sec, sec);
                assert_eq!(tv.usec, usec);
            }
            Err(SockOptError::InvalidValue) => {
                assert!(sec < 0 || usec < 0 || usec > MAX_TIMEVAL_USEC);
            }
            Err(_) => unreachable!(),
        }
    }
}
