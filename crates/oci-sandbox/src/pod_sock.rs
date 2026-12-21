//! Per-user `pod.sock` control-plane policy, Linux `v7.4` `SO_PEERCRED` +
//! `SO_PASSPIDFD_THREAD` anti-TOCTOU authentication, and bounded framing.
//!
//! Socket constants match `/include/uapi/asm-generic/socket.h`,
//! `/include/linux/socket.h`, `/include/uapi/linux/pidfd.h`, and
//! `/include/uapi/asm-generic/fcntl.h` in Linux `v7.4`.

use crate::OciSandboxError;
use crate::subid::INVALID_ID;

/// Linux `SOL_SOCKET` option level.
pub const SOL_SOCKET: u32 = 1;
/// Linux `SO_PEERCRED` socket option (`struct ucred`).
pub const SO_PEERCRED: u32 = 17;
/// Linux `SO_PASSPIDFD` socket option (receive `SCM_PIDFD`).
pub const SO_PASSPIDFD: u32 = 76;
/// Linux `SO_PEERPIDFD` socket option (retrieve peer process pidfd).
pub const SO_PEERPIDFD: u32 = 77;
/// Linux `SO_PASSPIDFD_THREAD` socket option (receive thread-scoped `SCM_PIDFD`).
pub const SO_PASSPIDFD_THREAD: u32 = 86;
/// Linux `SO_PEERPIDFD_THREAD` socket option (retrieve thread-scoped peer pidfd).
pub const SO_PEERPIDFD_THREAD: u32 = 87;

/// Linux `SCM_RIGHTS` ancillary data type.
pub const SCM_RIGHTS: u32 = 0x01;
/// Linux `SCM_CREDENTIALS` ancillary data type.
pub const SCM_CREDENTIALS: u32 = 0x02;
/// Linux `SCM_PIDFD` ancillary data type.
pub const SCM_PIDFD: u32 = 0x04;

/// Linux `PIDFD_THREAD` flag (`O_EXCL = 1 << 7`).
pub const PIDFD_THREAD: u32 = 1 << 7;
/// Linux `PIDFD_NONBLOCK` flag (`O_NONBLOCK = 1 << 11`).
pub const PIDFD_NONBLOCK: u32 = 1 << 11;

/// Magic header bytes `"ELYS"` in little-endian wire format.
pub const POD_SOCK_MAGIC: u32 = 0x5359_4C45;
/// Current `pod.sock` wire protocol version.
pub const POD_SOCK_VERSION: u16 = 1;
/// Fixed encoded byte length of [`PodSockHeader`].
pub const POD_SOCK_HEADER_LEN: usize = 24;
/// Default maximum payload length accepted on `pod.sock` (64 KiB).
pub const POD_SOCK_MAX_FRAME_BYTES: u32 = 64 * 1024;

/// Validated Linux `struct ucred` peer credential snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerCred {
    /// Peer process ID (`> 0`).
    pub pid: u32,
    /// Peer effective user ID (`!= INVALID_ID`).
    pub uid: u32,
    /// Peer effective group ID (`!= INVALID_ID`).
    pub gid: u32,
}

/// Abstract immutable thread-scoped pidfd identity received via
/// `SO_PASSPIDFD_THREAD` / `SCM_PIDFD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PidfdCred {
    /// Kernel-assigned monotonic pidfd inode/token identifier (`!= 0`).
    pub pidfd_id: u64,
    /// Thread-group leader ID (TGID).
    pub tgid: u32,
    /// Specific thread ID (TID) bound when `is_thread_scoped` is `true`.
    pub tid: u32,
    /// Monotonic process/thread start timestamp in nanoseconds (anti-PID-reuse).
    pub start_time_ns: u64,
    /// `true` if opened/passed with `PIDFD_THREAD` / `SO_PASSPIDFD_THREAD`.
    pub is_thread_scoped: bool,
    /// `true` if the referenced thread is still alive.
    pub alive: bool,
}

/// Ownership and mode policy for a per-user `pod.sock` endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PodSockPathPolicy {
    /// Unprivileged owner UID (`!= 0`, `!= INVALID_ID`).
    pub owner_uid: u32,
    /// Unprivileged owner GID (`!= 0`, `!= INVALID_ID`).
    pub owner_gid: u32,
    /// Runtime directory owner UID.
    pub dir_uid: u32,
    /// Runtime directory mode bits (must be strictly `0o700`, no SUID/SGID/sticky).
    pub dir_mode: u32,
    /// Socket inode owner UID.
    pub sock_uid: u32,
    /// Socket inode mode bits (must be strictly `0o600`, no SUID/SGID/sticky).
    pub sock_mode: u32,
    /// `true` if the socket path or parent component traversed a symlink.
    pub is_symlink: bool,
}

impl PodSockPathPolicy {
    /// Validates strict per-user directory (`0700`) and socket (`0600`) policy.
    #[inline]
    pub const fn validate(&self) -> Result<(), OciSandboxError> {
        if self.owner_uid == 0
            || self.owner_uid == INVALID_ID
            || self.owner_gid == 0
            || self.owner_gid == INVALID_ID
        {
            return Err(OciSandboxError::PrivilegedIdRejected);
        }
        if self.is_symlink {
            return Err(OciSandboxError::InvalidSocketPath);
        }
        if self.dir_uid != self.owner_uid || self.sock_uid != self.owner_uid {
            return Err(OciSandboxError::OwnershipMismatch);
        }
        // Reject any group/other bits or SUID/SGID/sticky bits (0o7777).
        if (self.dir_mode & 0o7777) != 0o700 || (self.sock_mode & 0o7777) != 0o600 {
            return Err(OciSandboxError::InsecurePermissions);
        }
        Ok(())
    }
}

/// Validates a relative `pod.sock` subpath (rejects empty, leading `/`, NUL,
/// empty segments, `.`, and `..` traversal components).
pub fn validate_relative_socket_path(path: &[u8]) -> Result<(), OciSandboxError> {
    if path.is_empty() || path[0] == b'/' || path[path.len() - 1] == b'/' {
        return Err(OciSandboxError::InvalidSocketPath);
    }
    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i <= path.len() {
        let at_end = i == path.len();
        if !at_end && path[i] == 0 {
            return Err(OciSandboxError::InvalidSocketPath);
        }
        if at_end || path[i] == b'/' {
            let seg = &path[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return Err(OciSandboxError::InvalidSocketPath);
            }
            seg_start = i + 1;
        }
        i += 1;
    }
    Ok(())
}

/// Socket security options configured on a per-user `pod.sock` listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PodSockOptions {
    /// Require `SO_PEERCRED` verification.
    pub pass_peercred: bool,
    /// Require thread-scoped `SO_PASSPIDFD_THREAD` verification.
    pub pass_pidfd_thread: bool,
    /// Maximum allowed frame payload bytes.
    pub max_frame_bytes: u32,
}

impl PodSockOptions {
    /// Default hardened per-user `pod.sock` configuration.
    pub const fn hardened() -> Self {
        Self {
            pass_peercred: true,
            pass_pidfd_thread: true,
            max_frame_bytes: POD_SOCK_MAX_FRAME_BYTES,
        }
    }
}

/// Immutable peer authentication receipt produced by [`authenticate_peer`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticatedPeer {
    /// Verified host UID matching the socket owner.
    pub uid: u32,
    /// Verified host GID.
    pub gid: u32,
    /// Verified thread-group ID (TGID).
    pub tgid: u32,
    /// Verified thread ID (TID) bound by `SO_PASSPIDFD_THREAD`.
    pub tid: u32,
    /// Verified pidfd token identifier.
    pub pidfd_id: u64,
    /// Verified monotonic start timestamp (ns).
    pub start_time_ns: u64,
    /// Monotonic peer session generation for frame binding.
    pub peer_generation: u64,
}

/// Authenticates a connecting `pod.sock` peer against `policy`, `opts`,
/// `SO_PEERCRED`, and `SO_PASSPIDFD_THREAD` identity.
///
/// Fails closed on insecure socket policy, root/mismatched UID, dead or
/// non-thread-scoped pidfd, TGID mismatch, or start-time mismatch (PID reuse).
pub const fn authenticate_peer(
    policy: &PodSockPathPolicy,
    opts: &PodSockOptions,
    cred: &PeerCred,
    pidfd: Option<&PidfdCred>,
    expected_start_time_ns: u64,
    peer_generation: u64,
) -> Result<AuthenticatedPeer, OciSandboxError> {
    if let Err(e) = policy.validate() {
        return Err(e);
    }
    if !opts.pass_peercred || !opts.pass_pidfd_thread {
        return Err(OciSandboxError::PeerAuthFailed);
    }
    if cred.pid == 0 || cred.uid == 0 || cred.uid == INVALID_ID || cred.gid == INVALID_ID {
        return Err(OciSandboxError::PeerAuthFailed);
    }
    if cred.uid != policy.owner_uid {
        return Err(OciSandboxError::OwnershipMismatch);
    }
    let pfd = match pidfd {
        Some(p) => p,
        None => return Err(OciSandboxError::PeerAuthFailed),
    };
    if !pfd.alive || !pfd.is_thread_scoped || pfd.pidfd_id == 0 || pfd.tid == 0 {
        return Err(OciSandboxError::PeerAuthFailed);
    }
    if pfd.tgid != cred.pid || pfd.start_time_ns != expected_start_time_ns {
        return Err(OciSandboxError::PeerAuthFailed);
    }
    if peer_generation == 0 {
        return Err(OciSandboxError::PeerAuthFailed);
    }
    Ok(AuthenticatedPeer {
        uid: cred.uid,
        gid: cred.gid,
        tgid: pfd.tgid,
        tid: pfd.tid,
        pidfd_id: pfd.pidfd_id,
        start_time_ns: pfd.start_time_ns,
        peer_generation,
    })
}

/// Control-plane message opcodes accepted over `pod.sock`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum PodSockMsgKind {
    /// Create a sandbox instance.
    Create = 1,
    /// Start a prepared sandbox instance.
    Start = 2,
    /// Stop a running or paused sandbox instance.
    Stop = 3,
    /// Inspect sandbox state and active grants.
    Inspect = 4,
    /// Renew an active storage/dataset lease.
    LeaseRenew = 5,
    /// Execute a process inside the sandbox.
    Exec = 6,
    /// Positive acknowledgement.
    Ack = 7,
    /// Error response.
    Error = 8,
}

impl PodSockMsgKind {
    /// Decodes a wire opcode into a [`PodSockMsgKind`].
    #[inline]
    pub const fn from_u16(v: u16) -> Result<Self, OciSandboxError> {
        match v {
            1 => Ok(Self::Create),
            2 => Ok(Self::Start),
            3 => Ok(Self::Stop),
            4 => Ok(Self::Inspect),
            5 => Ok(Self::LeaseRenew),
            6 => Ok(Self::Exec),
            7 => Ok(Self::Ack),
            8 => Ok(Self::Error),
            _ => Err(OciSandboxError::InvalidFrame),
        }
    }
}

/// Fixed 24-byte little-endian `pod.sock` frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PodSockHeader {
    /// Protocol magic (`POD_SOCK_MAGIC`).
    pub magic: u32,
    /// Protocol version (`POD_SOCK_VERSION`).
    pub version: u16,
    /// Control-plane message kind.
    pub kind: PodSockMsgKind,
    /// Reserved flags (must be `0` in version 1).
    pub flags: u16,
    /// Payload length in bytes.
    pub payload_len: u32,
    /// Monotonic request sequence number.
    pub seq: u32,
    /// Session generation bound to [`AuthenticatedPeer::peer_generation`].
    pub peer_generation: u64,
}

impl PodSockHeader {
    /// Encodes the header into 24 little-endian bytes.
    pub const fn encode_le(self) -> [u8; POD_SOCK_HEADER_LEN] {
        let m = self.magic.to_le_bytes();
        let v = self.version.to_le_bytes();
        let k = (self.kind as u16).to_le_bytes();
        let f = self.flags.to_le_bytes();
        let l = self.payload_len.to_le_bytes();
        let s = self.seq.to_le_bytes();
        let g = self.peer_generation.to_le_bytes();
        [
            m[0], m[1], m[2], m[3], v[0], v[1], k[0], k[1], f[0], f[1], 0, 0, l[0], l[1], l[2],
            l[3], s[0], s[1], s[2], s[3], g[0], g[1], g[2], g[3],
        ]
    }

    /// Decodes and validates a 24-byte little-endian header against
    /// `max_frame_bytes`.
    pub const fn decode_le(bytes: &[u8], max_frame_bytes: u32) -> Result<Self, OciSandboxError> {
        if bytes.len() < POD_SOCK_HEADER_LEN {
            return Err(OciSandboxError::InvalidFrame);
        }
        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != POD_SOCK_MAGIC {
            return Err(OciSandboxError::InvalidFrame);
        }
        let version = u16::from_le_bytes([bytes[4], bytes[5]]);
        if version != POD_SOCK_VERSION {
            return Err(OciSandboxError::InvalidFrame);
        }
        let kind_raw = u16::from_le_bytes([bytes[6], bytes[7]]);
        let kind = match PodSockMsgKind::from_u16(kind_raw) {
            Ok(k) => k,
            Err(e) => return Err(e),
        };
        let flags = u16::from_le_bytes([bytes[8], bytes[9]]);
        let reserved = u16::from_le_bytes([bytes[10], bytes[11]]);
        if flags != 0 || reserved != 0 {
            return Err(OciSandboxError::InvalidFrame);
        }
        let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if payload_len > max_frame_bytes {
            return Err(OciSandboxError::InvalidFrame);
        }
        let seq = u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let peer_gen_lo = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        Ok(Self {
            magic,
            version,
            kind,
            flags,
            payload_len,
            seq,
            peer_generation: peer_gen_lo as u64,
        })
    }
}

/// Verified `pod.sock` request frame binding header to an authenticated peer
/// session and strictly monotonic sequence counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PodSockRequestFrame {
    /// Decoded wire header.
    pub header: PodSockHeader,
    /// Authenticated peer UID.
    pub peer_uid: u32,
    /// Authenticated thread ID (`SO_PASSPIDFD_THREAD`).
    pub peer_tid: u32,
}

impl PodSockRequestFrame {
    /// Validates an incoming frame against `peer`, `opts`, and `last_seq`.
    pub const fn validate(
        header: PodSockHeader,
        peer: &AuthenticatedPeer,
        opts: &PodSockOptions,
        last_seq: u32,
    ) -> Result<Self, OciSandboxError> {
        if header.magic != POD_SOCK_MAGIC
            || header.version != POD_SOCK_VERSION
            || header.flags != 0
            || header.payload_len > opts.max_frame_bytes
        {
            return Err(OciSandboxError::InvalidFrame);
        }
        // Wire v1 carries the lower 32 bits of the peer session generation.
        if header.peer_generation != (peer.peer_generation & u32::MAX as u64) {
            return Err(OciSandboxError::PeerAuthFailed);
        }
        if header.seq <= last_seq {
            return Err(OciSandboxError::ReplayDetected);
        }
        Ok(Self {
            header,
            peer_uid: peer.uid,
            peer_tid: peer.tid,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_policy() -> PodSockPathPolicy {
        PodSockPathPolicy {
            owner_uid: 1000,
            owner_gid: 1000,
            dir_uid: 1000,
            dir_mode: 0o700,
            sock_uid: 1000,
            sock_mode: 0o600,
            is_symlink: false,
        }
    }

    fn good_pidfd() -> PidfdCred {
        PidfdCred {
            pidfd_id: 42,
            tgid: 1234,
            tid: 1235,
            start_time_ns: 999_000,
            is_thread_scoped: true,
            alive: true,
        }
    }

    #[test]
    fn peer_auth_and_anti_toctou() {
        let policy = good_policy();
        let opts = PodSockOptions::hardened();
        let cred = PeerCred {
            pid: 1234,
            uid: 1000,
            gid: 1000,
        };
        let pfd = good_pidfd();
        let peer = authenticate_peer(&policy, &opts, &cred, Some(&pfd), 999_000, 7).unwrap();
        assert_eq!(peer.tid, 1235);

        // Wrong owner UID rejected.
        let mut wrong_uid = cred;
        wrong_uid.uid = 1001;
        assert_eq!(
            authenticate_peer(&policy, &opts, &wrong_uid, Some(&pfd), 999_000, 7),
            Err(OciSandboxError::OwnershipMismatch)
        );

        // Stale start_time_ns (PID reuse) rejected.
        assert_eq!(
            authenticate_peer(&policy, &opts, &cred, Some(&pfd), 999_001, 7),
            Err(OciSandboxError::PeerAuthFailed)
        );

        // Non-thread-scoped or dead pidfd rejected.
        let mut proc_scoped = pfd;
        proc_scoped.is_thread_scoped = false;
        assert_eq!(
            authenticate_peer(&policy, &opts, &cred, Some(&proc_scoped), 999_000, 7),
            Err(OciSandboxError::PeerAuthFailed)
        );
        let mut dead = pfd;
        dead.alive = false;
        assert_eq!(
            authenticate_peer(&policy, &opts, &cred, Some(&dead), 999_000, 7),
            Err(OciSandboxError::PeerAuthFailed)
        );

        // Insecure mode or symlink rejected.
        let mut bad_mode = policy;
        bad_mode.sock_mode = 0o660;
        assert_eq!(
            bad_mode.validate(),
            Err(OciSandboxError::InsecurePermissions)
        );
        let mut symlink = policy;
        symlink.is_symlink = true;
        assert_eq!(symlink.validate(), Err(OciSandboxError::InvalidSocketPath));
    }

    #[test]
    fn socket_path_and_frame_roundtrip() {
        assert!(validate_relative_socket_path(b"elysia/pod.sock").is_ok());
        assert_eq!(
            validate_relative_socket_path(b"/run/user/1000/pod.sock"),
            Err(OciSandboxError::InvalidSocketPath)
        );
        assert_eq!(
            validate_relative_socket_path(b"elysia/../pod.sock"),
            Err(OciSandboxError::InvalidSocketPath)
        );
        assert_eq!(
            validate_relative_socket_path(b"elysia/pod\0.sock"),
            Err(OciSandboxError::InvalidSocketPath)
        );

        let hdr = PodSockHeader {
            magic: POD_SOCK_MAGIC,
            version: POD_SOCK_VERSION,
            kind: PodSockMsgKind::Create,
            flags: 0,
            payload_len: 128,
            seq: 5,
            peer_generation: 7,
        };
        let enc = hdr.encode_le();
        let dec = PodSockHeader::decode_le(&enc, POD_SOCK_MAX_FRAME_BYTES).unwrap();
        assert_eq!(dec, hdr);

        let opts = PodSockOptions::hardened();
        let peer = authenticate_peer(
            &good_policy(),
            &opts,
            &PeerCred {
                pid: 1234,
                uid: 1000,
                gid: 1000,
            },
            Some(&good_pidfd()),
            999_000,
            7,
        )
        .unwrap();
        assert!(PodSockRequestFrame::validate(dec, &peer, &opts, 4).is_ok());
        assert_eq!(
            PodSockRequestFrame::validate(dec, &peer, &opts, 5),
            Err(OciSandboxError::ReplayDetected)
        );
    }
}
