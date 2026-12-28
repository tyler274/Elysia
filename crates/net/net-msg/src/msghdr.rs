//! Pure-safe Linux 64-bit `struct msghdr` encoding and decoding.

/// Exact byte size of Linux 64-bit `struct msghdr`.
pub const MSGHDR_SIZE: usize = 56;
/// Exact byte size of Linux 64-bit `struct mmsghdr` (`msghdr` + `u32 msg_len` + 4B pad).
pub const MMSGHDR_SIZE: usize = 64;
/// Byte offset of `msg_len` inside Linux 64-bit `struct mmsghdr`.
pub const MMSGHDR_LEN_OFFSET: usize = MSGHDR_SIZE;
/// Linux `UIO_MAXIOV` cap enforced by `sendmmsg(2)` on `vlen`.
pub const UIO_MAXIOV: u32 = 1024;

/// Clamps `sendmmsg(2)` `vlen` to Linux's `UIO_MAXIOV` upper bound.
#[must_use]
pub const fn clamp_sendmmsg_vlen(vlen: u32) -> u32 {
    if vlen > UIO_MAXIOV { UIO_MAXIOV } else { vlen }
}

/// Computes `(entry_addr, len_addr)` for `msgvec[index]` with null and overflow checks.
#[must_use]
pub const fn checked_mmsghdr_entry_addr(base: usize, index: usize) -> Option<(usize, usize)> {
    if base == 0 {
        return None;
    }
    let Some(off) = index.checked_mul(MMSGHDR_SIZE) else {
        return None;
    };
    let Some(entry) = base.checked_add(off) else {
        return None;
    };
    let Some(len_addr) = entry.checked_add(MMSGHDR_LEN_OFFSET) else {
        return None;
    };
    if len_addr.checked_add(core::mem::size_of::<u32>()).is_none() {
        return None;
    }
    Some((entry, len_addr))
}

/// Sums `iov_len` values with saturation so attacker lengths cannot wrap or panic.
#[must_use]
pub fn saturating_iov_total(lens: impl IntoIterator<Item = usize>) -> usize {
    lens.into_iter().fold(0usize, usize::saturating_add)
}

/// Typed pure-safe view of Linux 64-bit `struct msghdr`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserMsgHdr {
    /// Optional peer address pointer (`msg_name`).
    pub msg_name: usize,
    /// Peer address byte length (`msg_namelen`).
    pub msg_namelen: u32,
    /// Scatter-gather `iovec` array pointer (`msg_iov`).
    pub msg_iov: usize,
    /// Number of entries in `msg_iov` (`msg_iovlen`).
    pub msg_iovlen: usize,
    /// Ancillary control buffer pointer (`msg_control`).
    pub msg_control: usize,
    /// Ancillary control buffer length (`msg_controllen`).
    pub msg_controllen: usize,
    /// Output flags on `recvmsg(2)` (`msg_flags`).
    pub msg_flags: i32,
}

/// Decodes a 64-bit little-endian `struct msghdr` from raw bytes.
#[must_use]
pub fn decode_user_msghdr(raw: &[u8; MSGHDR_SIZE]) -> UserMsgHdr {
    let rd_usize = |off: usize| usize::from_ne_bytes(raw[off..off + 8].try_into().unwrap());
    let rd_u32 = |off: usize| u32::from_ne_bytes(raw[off..off + 4].try_into().unwrap());
    let rd_i32 = |off: usize| i32::from_ne_bytes(raw[off..off + 4].try_into().unwrap());
    UserMsgHdr {
        msg_name: rd_usize(0),
        msg_namelen: rd_u32(8),
        msg_iov: rd_usize(16),
        msg_iovlen: rd_usize(24),
        msg_control: rd_usize(32),
        msg_controllen: rd_usize(40),
        msg_flags: rd_i32(48),
    }
}

/// Encodes a `UserMsgHdr` into its 56-byte Linux 64-bit wire layout.
#[must_use]
pub fn encode_user_msghdr(msg: UserMsgHdr) -> [u8; MSGHDR_SIZE] {
    let mut out = [0u8; MSGHDR_SIZE];
    out[0..8].copy_from_slice(&msg.msg_name.to_ne_bytes());
    out[8..12].copy_from_slice(&msg.msg_namelen.to_ne_bytes());
    out[16..24].copy_from_slice(&msg.msg_iov.to_ne_bytes());
    out[24..32].copy_from_slice(&msg.msg_iovlen.to_ne_bytes());
    out[32..40].copy_from_slice(&msg.msg_control.to_ne_bytes());
    out[40..48].copy_from_slice(&msg.msg_controllen.to_ne_bytes());
    out[48..52].copy_from_slice(&msg.msg_flags.to_ne_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_msghdr_offsets() {
        let msg = UserMsgHdr {
            msg_name: 0x1122_3344_5566_7788,
            msg_namelen: 22,
            msg_iov: 0x2000,
            msg_iovlen: 3,
            msg_control: 0x3000,
            msg_controllen: 24,
            msg_flags: 0x20,
        };
        let raw = encode_user_msghdr(msg);
        assert_eq!(&raw[12..16], &[0; 4]);
        assert_eq!(&raw[52..56], &[0; 4]);
        assert_eq!(decode_user_msghdr(&raw), msg);
    }

    #[test]
    fn mmsghdr_layout_and_vlen_clamp() {
        assert_eq!(MMSGHDR_SIZE, 64);
        assert_eq!(MMSGHDR_LEN_OFFSET, MSGHDR_SIZE);
        assert_eq!(clamp_sendmmsg_vlen(0), 0);
        assert_eq!(clamp_sendmmsg_vlen(17), 17);
        assert_eq!(clamp_sendmmsg_vlen(UIO_MAXIOV), UIO_MAXIOV);
        assert_eq!(clamp_sendmmsg_vlen(u32::MAX), UIO_MAXIOV);
        assert_eq!(checked_mmsghdr_entry_addr(0, 0), None);
        assert_eq!(
            checked_mmsghdr_entry_addr(0x1000, 2),
            Some((0x1080, 0x1080 + MMSGHDR_LEN_OFFSET))
        );
        assert_eq!(checked_mmsghdr_entry_addr(usize::MAX - 32, 0), None);
        assert_eq!(checked_mmsghdr_entry_addr(0x1000, usize::MAX), None);
        assert_eq!(saturating_iov_total([usize::MAX, 16]), usize::MAX);
        assert_eq!(saturating_iov_total([12, 30]), 42);
    }
}
