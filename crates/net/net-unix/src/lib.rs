//! Pure-safe `AF_UNIX` path parsing, datagram queueing, endpoint registry,
//! backlog accounting, and shutdown state machine.
//!
//! No `KPipe`, `uaccess`, or async executor dependencies live here; the kernel
//! facade layers those primitives onto [`UnixEndpointTable`] and
//! [`UnixDgramQueue`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

use alloc::{
    collections::{BTreeMap, VecDeque},
    vec::Vec,
};

/// Default listen backlog when callers pass `backlog <= 0`.
pub const DEFAULT_UNIX_BACKLOG: usize = 4096;
/// Default upper bound on distinct accept/readiness waiters per endpoint.
pub const DEFAULT_MAX_WAITERS: usize = 64;
/// Default `SO_SNDBUF` / `SO_RCVBUF` size for Unix sockets.
pub const DEFAULT_UNIX_BUF_SIZE: usize = 212_992;
/// Maximum file descriptors permitted in a single `SCM_RIGHTS` control message
/// (matches Linux `SCM_MAX_FD`).
pub const MAX_SCM_RIGHTS_FDS: usize = 253;

/// Unix domain socket flavor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixSocketType {
    /// Byte-stream socket (`SOCK_STREAM`).
    Stream,
    /// Unreliable message-boundary socket (`SOCK_DGRAM`).
    Datagram,
    /// Reliable sequenced message socket (`SOCK_SEQPACKET`).
    SeqPacket,
}

impl UnixSocketType {
    /// Returns whether this socket type supports `listen(2)` / `accept(2)`.
    #[must_use]
    pub const fn supports_listen(self) -> bool {
        matches!(self, Self::Stream | Self::SeqPacket)
    }

    /// Returns whether `send(2)` requires a connected state.
    #[must_use]
    pub const fn requires_connect_on_send(self) -> bool {
        matches!(self, Self::Stream | Self::SeqPacket)
    }
}

/// Pure-safe errors returned by `AF_UNIX` registry and state operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixError {
    /// Empty path, already-bound path, or invalid socket state.
    InvalidValue,
    /// Target endpoint was not found.
    NotFound,
    /// Listening backlog is full.
    TryAgain,
    /// Operation not supported for this socket type.
    NotSupported,
}

/// Returns the NUL-terminated path slice from a `sun_path` byte array without
/// allocating. Returns `None` if the path starts with NUL or is empty.
#[must_use]
pub fn extract_unix_path_slice(sun_path: &[u8]) -> Option<&[u8]> {
    let end = sun_path
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(sun_path.len());
    if end == 0 {
        None
    } else {
        Some(&sun_path[..end])
    }
}

/// Validates a Linux `struct sockaddr_un` byte length and returns its
/// `sun_path` payload length (`total_len - sizeof(sa_family_t)`).
pub const fn unix_path_len(total_len: usize) -> Result<usize, UnixError> {
    if total_len < 2 || total_len > 110 {
        Err(UnixError::InvalidValue)
    } else {
        Ok(total_len - 2)
    }
}

/// Extracts a pathname or abstract `AF_UNIX` registry key from `sun_path[..path_len]`.
#[must_use]
pub fn extract_unix_addr_key_with_len(sun_path: &[u8], path_len: usize) -> Option<Vec<u8>> {
    let n = path_len.min(sun_path.len());
    if n == 0 {
        return None;
    }
    let slice = &sun_path[..n];
    if slice[0] == 0 {
        if n == 1 { None } else { Some(slice.to_vec()) }
    } else {
        extract_unix_path(slice)
    }
}

/// Extracts a pathname or abstract `AF_UNIX` registry key from a fixed-size
/// `sun_path` buffer (trailing NUL bytes are trimmed for abstract names).
#[must_use]
pub fn extract_unix_addr_key(sun_path: &[u8]) -> Option<Vec<u8>> {
    if sun_path.is_empty() {
        return None;
    }
    if sun_path[0] == 0 {
        let end = sun_path.iter().rposition(|&b| b != 0)?;
        Some(sun_path[..=end].to_vec())
    } else {
        extract_unix_path(sun_path)
    }
}

/// Extracts the NUL-terminated path slice from a `sun_path` byte array.
/// Returns `None` if the path starts with NUL (empty).
#[must_use]
pub fn extract_unix_path(sun_path: &[u8]) -> Option<Vec<u8>> {
    extract_unix_path_slice(sun_path).map(<[u8]>::to_vec)
}

/// Extracts a UTF-8 filesystem path from a pathname `sun_path`, returning `None`
/// for abstract (`\0`-prefixed) or empty socket names.
#[must_use]
pub fn extract_unix_vfs_path(sun_path: &[u8]) -> Option<&str> {
    core::str::from_utf8(extract_unix_path_slice(sun_path)?).ok()
}

/// Validates total byte length of a coalesced `SOCK_DGRAM` scatter-gather payload.
pub fn checked_dgram_total_len(lens: impl IntoIterator<Item = usize>) -> Result<usize, UnixError> {
    let mut total = 0usize;
    for len in lens {
        total = total
            .checked_add(len)
            .filter(|&n| n <= DEFAULT_UNIX_BUF_SIZE)
            .ok_or(UnixError::InvalidValue)?;
    }
    Ok(total)
}

/// Validates that an `SCM_RIGHTS` descriptor count stays within [`MAX_SCM_RIGHTS_FDS`].
pub const fn validate_scm_rights_count(count: usize) -> Result<(), UnixError> {
    if count > MAX_SCM_RIGHTS_FDS {
        Err(UnixError::InvalidValue)
    } else {
        Ok(())
    }
}

/// Normalizes a `listen(2)` backlog parameter.
#[must_use]
pub const fn normalize_backlog(backlog: i32) -> usize {
    if backlog <= 0 {
        DEFAULT_UNIX_BACKLOG
    } else {
        backlog as usize
    }
}

/// Verified sender credentials stored alongside an `AF_UNIX` datagram.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixCred {
    /// Sender process ID (TGID).
    pub pid: i32,
    /// Sender effective UID.
    pub uid: u32,
    /// Sender effective GID.
    pub gid: u32,
}

/// One queued `AF_UNIX` datagram with sender address bytes, optional verified
/// credentials, and payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnixDatagram<A> {
    /// Sender socket address.
    pub sender: A,
    /// Kernel-verified sender credentials, when recorded.
    pub cred: Option<UnixCred>,
    /// Raw datagram payload bytes.
    pub data: Vec<u8>,
}

/// FIFO datagram queue with peer-closed flag.
pub struct UnixDgramQueue<A> {
    queue: VecDeque<UnixDatagram<A>>,
    peer_closed: bool,
}

impl<A> Default for UnixDgramQueue<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A> UnixDgramQueue<A> {
    /// Creates an empty open datagram queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            peer_closed: false,
        }
    }

    /// Enqueues a datagram without credentials.
    pub fn push(&mut self, sender: A, data: Vec<u8>) {
        self.push_with_cred(sender, data, None);
    }

    /// Enqueues a datagram with kernel-verified sender credentials.
    pub fn push_with_cred(&mut self, sender: A, data: Vec<u8>, cred: Option<UnixCred>) {
        self.queue.push_back(UnixDatagram { sender, cred, data });
    }

    /// Dequeues the oldest datagram.
    pub fn pop(&mut self) -> Option<UnixDatagram<A>> {
        self.queue.pop_front()
    }

    /// Peeks at the oldest datagram without removing it.
    #[must_use]
    pub fn front(&self) -> Option<&UnixDatagram<A>> {
        self.queue.front()
    }

    /// Returns whether no datagrams are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Marks the peer closed.
    pub fn mark_peer_closed(&mut self) {
        self.peer_closed = true;
    }

    /// Returns whether the peer has closed.
    #[must_use]
    pub const fn is_peer_closed(&self) -> bool {
        self.peer_closed
    }
}

/// Shutdown bit-state for a Unix socket endpoint.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnixShutdownState {
    /// Read half shut down (`SHUT_RD` / `SHUT_RDWR`).
    pub read: bool,
    /// Write half shut down (`SHUT_WR` / `SHUT_RDWR`).
    pub write: bool,
}

impl UnixShutdownState {
    /// Marks read side shut down.
    pub fn shutdown_read(&mut self) {
        self.read = true;
    }

    /// Marks write side shut down.
    pub fn shutdown_write(&mut self) {
        self.write = true;
    }

    /// Marks both sides shut down.
    pub fn shutdown_both(&mut self) {
        self.read = true;
        self.write = true;
    }

    /// Applies a `shutdown(2)` mode (`0=RD, 1=WR, 2=RDWR`) and returns
    /// `(close_peer_read, close_peer_write)`.
    pub fn apply_how(&mut self, how: u8) -> (bool, bool) {
        match how {
            0 => {
                self.shutdown_read();
                (true, false)
            }
            1 => {
                self.shutdown_write();
                (false, true)
            }
            _ => {
                self.shutdown_both();
                (true, true)
            }
        }
    }
}

/// Linux `SIOCOUTQ` / `TIOCOUTQ` socket ioctl (unsent queued bytes).
pub const SIOCOUTQ: usize = 0x5411;
/// Linux `SIOCINQ` / `FIONREAD` socket ioctl (readable queued bytes).
pub const SIOCINQ: usize = 0x541B;

/// Pure-safe classification of `AF_UNIX` socket queue ioctls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixIoctlCmd {
    /// Query unsent bytes queued in the peer receive buffer (`SIOCOUTQ` / `TIOCOUTQ`).
    OutQueue,
    /// Query unread bytes queued in this socket's receive buffer (`SIOCINQ` / `FIONREAD`).
    InQueue,
}

/// Maps a raw Linux `ioctl(2)` request number to [`UnixIoctlCmd`].
#[must_use]
pub const fn classify_unix_ioctl(request: usize) -> Option<UnixIoctlCmd> {
    match request {
        SIOCOUTQ => Some(UnixIoctlCmd::OutQueue),
        SIOCINQ => Some(UnixIoctlCmd::InQueue),
        _ => None,
    }
}

/// Pure-safe admission check before queuing `SCM_RIGHTS` onto a peer inbox.
#[must_use]
pub const fn unix_rights_send_gate(
    write_shutdown_or_peer_closed: bool,
    nonblock: bool,
    peer_full: bool,
) -> UnixPipeSendOutcome {
    classify_unix_pipe_send(write_shutdown_or_peer_closed, nonblock, !peer_full as usize)
}

/// Action for a zero-length `AF_UNIX` `recv`/`recvmsg` call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixZeroRecvAction {
    /// Return `Ok(0)` immediately (delivering queued ancillary rights if any).
    ReturnZero,
    /// Return `-EAGAIN` because the inbox has neither data nor queued rights.
    TryAgain,
}

/// Decides how a zero-length `AF_UNIX` `recv`/`recvmsg` call should complete.
///
/// For `MSG_PEEK` / `MSG_TRUNC` probes (such as systemd's `receive_one_fd`
/// with `iovlen == 0`), an empty nonblocking socket must return `TryAgain`
/// instead of `0` with no `SCM_RIGHTS` control message (which callers treat
/// as `-EIO`).
#[must_use]
pub const fn unix_zero_recv_action(
    is_probe: bool,
    has_rights: bool,
    has_data: bool,
    peer_write_closed: bool,
    nonblock: bool,
) -> UnixZeroRecvAction {
    if !is_probe || has_rights || has_data || peer_write_closed || !nonblock {
        UnixZeroRecvAction::ReturnZero
    } else {
        UnixZeroRecvAction::TryAgain
    }
}

/// Pure-safe outcome of a `SOCK_STREAM` `AF_UNIX` send attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnixPipeSendOutcome {
    /// Proceed with write (value returned when `written > 0`).
    WriteOk,
    /// Peer closed its read end (`EPIPE`).
    BrokenPipe,
    /// Non-blocking buffer full (`EAGAIN`).
    TryAgain,
}

/// Pure-safe decision predicate for non-blocking/half-duplex `AF_UNIX` stream sends.
#[must_use]
pub const fn classify_unix_pipe_send(
    peer_read_closed: bool,
    nonblock: bool,
    written: usize,
) -> UnixPipeSendOutcome {
    if peer_read_closed {
        UnixPipeSendOutcome::BrokenPipe
    } else if nonblock && written == 0 {
        UnixPipeSendOutcome::TryAgain
    } else {
        UnixPipeSendOutcome::WriteOk
    }
}

/// Bound `AF_UNIX` endpoint entry storing its inbox handle, backlog, and accept queue.
pub struct UnixEndpoint<I, S, W> {
    /// Inbox handle of the bound socket.
    pub inbox: I,
    /// Whether `listen(2)` has been called on this endpoint.
    pub listening: bool,
    /// Maximum queued pending connections.
    pub backlog_max: usize,
    /// Pending server-side sockets waiting for `accept(2)`.
    pub pending: VecDeque<S>,
    /// Bounded deduplicated wakers awaiting incoming connections.
    pub waiters: Vec<W>,
    /// Whether at least one distinct waiter overflowed [`DEFAULT_MAX_WAITERS`].
    pub waiters_overflow: bool,
}

impl<I, S, W> UnixEndpoint<I, S, W> {
    /// Registers `waker` if no matching waiter is present and capacity remains.
    ///
    /// Returns `true` when the endpoint is saturated with distinct waiters so
    /// the caller can wake `waker` after dropping any lock.
    pub fn push_waiter_dedup(&mut self, waker: W, same: impl Fn(&W, &W) -> bool) -> bool {
        if self.waiters.iter().any(|existing| same(existing, &waker)) {
            return false;
        }
        if self.waiters.len() >= DEFAULT_MAX_WAITERS {
            self.waiters_overflow = true;
            return true;
        }
        self.waiters.push(waker);
        false
    }
}

/// Pure-safe registry mapping Unix socket path bytes to [`UnixEndpoint`] records.
pub struct UnixEndpointTable<I, S, W> {
    endpoints: BTreeMap<Vec<u8>, UnixEndpoint<I, S, W>>,
    inodes: BTreeMap<(u64, u64), Vec<u8>>,
}

impl<I, S, W> Default for UnixEndpointTable<I, S, W> {
    fn default() -> Self {
        Self::new()
    }
}

impl<I, S, W> UnixEndpointTable<I, S, W> {
    /// Creates an empty endpoint table.
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoints: BTreeMap::new(),
            inodes: BTreeMap::new(),
        }
    }

    /// Binds `path` to `inbox`; rejects duplicate bindings.
    pub fn bind(&mut self, path: Vec<u8>, inbox: I) -> Result<(), UnixError> {
        if path.is_empty() || self.endpoints.contains_key(&path) {
            return Err(UnixError::InvalidValue);
        }
        self.endpoints.insert(
            path,
            UnixEndpoint {
                inbox,
                listening: false,
                backlog_max: DEFAULT_UNIX_BACKLOG,
                pending: VecDeque::new(),
                waiters: Vec::new(),
                waiters_overflow: false,
            },
        );
        Ok(())
    }

    /// Removes a bound endpoint from the table if present.
    pub fn unbind(&mut self, path: &[u8]) -> Option<UnixEndpoint<I, S, W>> {
        self.endpoints.remove(path)
    }

    /// Associates a filesystem inode key `(fs_id, inode_id)` with a bound path.
    pub fn bind_inode(&mut self, inode_key: (u64, u64), path: Vec<u8>) {
        self.inodes.insert(inode_key, path);
    }

    /// Removes the inode mapping and unbinds its endpoint if present.
    pub fn unbind_inode(&mut self, inode_key: (u64, u64)) -> Option<UnixEndpoint<I, S, W>> {
        let path = self.inodes.remove(&inode_key)?;
        self.unbind(&path)
    }

    /// Transitions a bound endpoint into listening mode with normalized backlog.
    pub fn listen(&mut self, path: &[u8], backlog: i32) -> Result<usize, UnixError> {
        let ep = self
            .endpoints
            .get_mut(path)
            .ok_or(UnixError::InvalidValue)?;
        let cap = normalize_backlog(backlog);
        ep.listening = true;
        ep.backlog_max = cap;
        Ok(cap)
    }

    /// Returns a shared reference to a bound endpoint.
    #[must_use]
    pub fn get(&self, path: &[u8]) -> Option<&UnixEndpoint<I, S, W>> {
        self.endpoints.get(path)
    }

    /// Returns a mutable reference to a bound endpoint.
    pub fn get_mut(&mut self, path: &[u8]) -> Option<&mut UnixEndpoint<I, S, W>> {
        self.endpoints.get_mut(path)
    }

    /// Queues an accepted server-side socket if under backlog, returning waiters to wake.
    pub fn enqueue_pending(&mut self, path: &[u8], sock: S) -> Result<Vec<W>, UnixError> {
        let ep = self.endpoints.get_mut(path).ok_or(UnixError::NotFound)?;
        if !ep.listening {
            return Err(UnixError::InvalidValue);
        }
        if ep.pending.len() >= ep.backlog_max {
            return Err(UnixError::TryAgain);
        }
        ep.pending.push_back(sock);
        ep.waiters_overflow = false;
        if ep.waiters.is_empty() {
            Ok(Vec::new())
        } else {
            Ok(core::mem::take(&mut ep.waiters))
        }
    }

    /// Dequeues the oldest pending connection in FIFO order.
    pub fn dequeue_pending(&mut self, path: &[u8]) -> Result<Option<S>, UnixError> {
        let ep = self
            .endpoints
            .get_mut(path)
            .ok_or(UnixError::InvalidValue)?;
        Ok(ep.pending.pop_front())
    }

    /// Registers a waiter on a bound endpoint.
    pub fn push_waiter(&mut self, path: &[u8], waker: W) -> Result<(), UnixError> {
        let ep = self
            .endpoints
            .get_mut(path)
            .ok_or(UnixError::InvalidValue)?;
        ep.waiters.push(waker);
        Ok(())
    }

    /// Registers a waiter with deduplication and strict [`DEFAULT_MAX_WAITERS`]
    /// bounding. Returns `Ok(true)` on overflow so the caller can self-wake
    /// after dropping any lock.
    pub fn push_waiter_dedup(
        &mut self,
        path: &[u8],
        waker: W,
        same: impl Fn(&W, &W) -> bool,
    ) -> Result<bool, UnixError> {
        let ep = self
            .endpoints
            .get_mut(path)
            .ok_or(UnixError::InvalidValue)?;
        Ok(ep.push_waiter_dedup(waker, same))
    }

    /// Number of currently bound endpoints.
    #[must_use]
    pub fn len(&self) -> usize {
        self.endpoints.len()
    }

    /// Returns whether no endpoints are bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.endpoints.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_extraction_and_socket_type_rules() {
        assert_eq!(
            extract_unix_path_slice(b"/tmp/s\0garbage"),
            Some(b"/tmp/s".as_slice())
        );
        assert_eq!(extract_unix_path_slice(b"\0ignored"), None);
        assert_eq!(extract_unix_path_slice(b""), None);
        assert_eq!(
            extract_unix_path(b"/tmp/s\0garbage"),
            Some(b"/tmp/s".to_vec())
        );
        assert_eq!(extract_unix_path(b"\0ignored"), None);
        assert_eq!(extract_unix_path(b"no-nul"), Some(b"no-nul".to_vec()));
        assert_eq!(unix_path_len(1), Err(UnixError::InvalidValue));
        assert_eq!(unix_path_len(2), Ok(0));
        assert_eq!(unix_path_len(22), Ok(20));
        assert_eq!(unix_path_len(110), Ok(108));
        assert_eq!(unix_path_len(111), Err(UnixError::InvalidValue));
        assert_eq!(
            extract_unix_addr_key_with_len(b"/run/systemd/notifyX", 19),
            Some(b"/run/systemd/notify".to_vec())
        );
        assert_eq!(
            extract_unix_addr_key_with_len(b"\0/org/freedesktop/plymouthd", 27),
            Some(b"\0/org/freedesktop/plymouthd".to_vec())
        );
        assert_eq!(
            extract_unix_addr_key_with_len(b"\0foo\0", 5),
            Some(b"\0foo\0".to_vec())
        );
        assert_eq!(extract_unix_addr_key_with_len(b"\0", 1), None);
        assert_eq!(
            extract_unix_addr_key(b"\0/org/freedesktop/plymouthd\0\0"),
            Some(b"\0/org/freedesktop/plymouthd".to_vec())
        );
        assert_eq!(extract_unix_addr_key(b"\0\0\0"), None);
        assert_eq!(checked_dgram_total_len([4, 25]), Ok(29));
        assert_eq!(
            checked_dgram_total_len([DEFAULT_UNIX_BUF_SIZE, 1]),
            Err(UnixError::InvalidValue)
        );
        assert_eq!(
            checked_dgram_total_len([usize::MAX, 1]),
            Err(UnixError::InvalidValue)
        );
        assert_eq!(validate_scm_rights_count(0), Ok(()));
        assert_eq!(validate_scm_rights_count(MAX_SCM_RIGHTS_FDS), Ok(()));
        assert_eq!(
            validate_scm_rights_count(MAX_SCM_RIGHTS_FDS + 1),
            Err(UnixError::InvalidValue)
        );
        assert!(UnixSocketType::Stream.supports_listen());
        assert!(UnixSocketType::SeqPacket.supports_listen());
        assert!(!UnixSocketType::Datagram.supports_listen());
        assert!(!UnixSocketType::Datagram.requires_connect_on_send());
        assert_eq!(normalize_backlog(0), DEFAULT_UNIX_BACKLOG);
        assert_eq!(normalize_backlog(-5), DEFAULT_UNIX_BACKLOG);
        assert_eq!(normalize_backlog(16), 16);
    }

    #[test]
    fn endpoint_table_bind_listen_backlog_and_fifo_accept() {
        let mut table: UnixEndpointTable<u32, u32, u32> = UnixEndpointTable::new();
        table.bind(b"/run/a".to_vec(), 1).unwrap();
        assert_eq!(
            table.bind(b"/run/a".to_vec(), 2),
            Err(UnixError::InvalidValue)
        );
        assert_eq!(table.bind(Vec::new(), 3), Err(UnixError::InvalidValue));
        assert_eq!(table.listen(b"/run/a", 2), Ok(2));

        table.push_waiter(b"/run/a", 99).unwrap();
        let w = table.enqueue_pending(b"/run/a", 10).unwrap();
        assert_eq!(w, alloc::vec![99]);
        table.enqueue_pending(b"/run/a", 20).unwrap();
        assert_eq!(
            table.enqueue_pending(b"/run/a", 30),
            Err(UnixError::TryAgain)
        );
        assert_eq!(table.dequeue_pending(b"/run/a"), Ok(Some(10)));
        assert_eq!(table.dequeue_pending(b"/run/a"), Ok(Some(20)));
        assert_eq!(table.dequeue_pending(b"/run/a"), Ok(None));
    }

    #[test]
    fn endpoint_waiter_dedup_and_bound_under_repeated_polls() {
        let mut table: UnixEndpointTable<u32, u32, u32> = UnixEndpointTable::new();
        table.bind(b"/run/poll".to_vec(), 1).unwrap();
        table.listen(b"/run/poll", 8).unwrap();

        // 120_000 repeated polls with the same waiter must stay at len == 1 (bounded under Miri interpreter).
        #[cfg(not(miri))]
        const POLL_ITERS: usize = 120_000;
        #[cfg(miri)]
        const POLL_ITERS: usize = 256;
        for _ in 0..POLL_ITERS {
            assert_eq!(
                table.push_waiter_dedup(b"/run/poll", 7, |a, b| a == b),
                Ok(false)
            );
        }
        assert_eq!(table.get(b"/run/poll").unwrap().waiters.len(), 1);
        assert!(!table.get(b"/run/poll").unwrap().waiters_overflow);

        // Fill remaining slots up to DEFAULT_MAX_WAITERS with distinct waiters.
        for id in 100..(100 + DEFAULT_MAX_WAITERS as u32 - 1) {
            assert_eq!(
                table.push_waiter_dedup(b"/run/poll", id, |a, b| a == b),
                Ok(false)
            );
        }
        assert_eq!(
            table.get(b"/run/poll").unwrap().waiters.len(),
            DEFAULT_MAX_WAITERS
        );
        // Next distinct waiter reports overflow without growing the vector.
        assert_eq!(
            table.push_waiter_dedup(b"/run/poll", 9999, |a, b| a == b),
            Ok(true)
        );
        assert_eq!(
            table.get(b"/run/poll").unwrap().waiters.len(),
            DEFAULT_MAX_WAITERS
        );
        assert!(table.get(b"/run/poll").unwrap().waiters_overflow);

        let woken = table.enqueue_pending(b"/run/poll", 42).unwrap();
        assert_eq!(woken.len(), DEFAULT_MAX_WAITERS);
        assert!(!table.get(b"/run/poll").unwrap().waiters_overflow);
    }

    #[test]
    fn dgram_queue_and_shutdown_state() {
        let mut q = UnixDgramQueue::new();
        q.push(1u32, b"hello".to_vec());
        q.push(2u32, b"world".to_vec());
        assert_eq!(
            q.pop(),
            Some(UnixDatagram {
                sender: 1,
                cred: None,
                data: b"hello".to_vec()
            })
        );
        q.mark_peer_closed();
        assert!(q.is_peer_closed());
        let mut sd = UnixShutdownState::default();
        sd.shutdown_read();
        assert!(sd.read && !sd.write);
        sd.shutdown_write();
        assert!(sd.read && sd.write);
    }

    #[test]
    fn extract_vfs_path_and_unbind_endpoint() {
        assert_eq!(
            extract_unix_vfs_path(b"/run/nscd/socket\0garbage"),
            Some("/run/nscd/socket")
        );
        assert_eq!(extract_unix_vfs_path(b"\0abstract"), None);
        assert_eq!(extract_unix_vfs_path(b""), None);

        let mut table: UnixEndpointTable<u32, u32, u32> = UnixEndpointTable::new();
        table.bind(b"/run/nscd/socket".to_vec(), 7).unwrap();
        table.listen(b"/run/nscd/socket", 8).unwrap();
        assert!(
            !table
                .push_waiter_dedup(b"/run/nscd/socket", 99, |a, b| a == b)
                .unwrap()
        );
        let removed = table.unbind(b"/run/nscd/socket").unwrap();
        assert_eq!(removed.inbox, 7);
        assert_eq!(removed.waiters, [99]);
        assert!(table.get(b"/run/nscd/socket").is_none());
        assert!(table.unbind(b"/run/nscd/socket").is_none());
        table.bind(b"/run/nscd/socket".to_vec(), 8).unwrap();
        table.bind_inode((1, 42), b"/run/nscd/socket".to_vec());
        assert_eq!(table.unbind_inode((1, 42)).unwrap().inbox, 8);
        assert!(table.unbind_inode((1, 42)).is_none());
        assert!(table.get(b"/run/nscd/socket").is_none());
    }

    #[test]
    fn unix_ioctl_and_rights_gate() {
        assert_eq!(classify_unix_ioctl(SIOCOUTQ), Some(UnixIoctlCmd::OutQueue));
        assert_eq!(classify_unix_ioctl(SIOCINQ), Some(UnixIoctlCmd::InQueue));
        assert_eq!(classify_unix_ioctl(0x5401), None);
        assert_eq!(
            unix_rights_send_gate(true, false, false),
            UnixPipeSendOutcome::BrokenPipe
        );
        assert_eq!(
            unix_rights_send_gate(false, true, true),
            UnixPipeSendOutcome::TryAgain
        );
        assert_eq!(
            unix_rights_send_gate(false, false, true),
            UnixPipeSendOutcome::WriteOk
        );
        assert_eq!(
            unix_rights_send_gate(false, true, false),
            UnixPipeSendOutcome::WriteOk
        );
    }

    #[test]
    fn unix_zero_recv_probe_returns_try_again_only_when_empty_and_nonblock() {
        assert_eq!(
            unix_zero_recv_action(true, false, false, false, true),
            UnixZeroRecvAction::TryAgain
        );
        assert_eq!(
            unix_zero_recv_action(true, true, false, false, true),
            UnixZeroRecvAction::ReturnZero
        );
        assert_eq!(
            unix_zero_recv_action(true, false, true, false, true),
            UnixZeroRecvAction::ReturnZero
        );
        assert_eq!(
            unix_zero_recv_action(true, false, false, true, true),
            UnixZeroRecvAction::ReturnZero
        );
        assert_eq!(
            unix_zero_recv_action(true, false, false, false, false),
            UnixZeroRecvAction::ReturnZero
        );
        assert_eq!(
            unix_zero_recv_action(false, false, false, false, true),
            UnixZeroRecvAction::ReturnZero
        );
    }

    #[test]
    #[ignore]
    fn bench_unix_path_and_endpoint() {
        extern crate std;
        let path = b"/run/elysian/wayland-display-0.sock\0trailing-garbage-bytes";
        let t0 = std::time::Instant::now();
        let mut len_sum = 0usize;
        for _ in 0..200_000u32 {
            if let Some(p) = extract_unix_path(path) {
                len_sum += p.len();
            }
        }
        let path_alloc_us = t0.elapsed().as_micros();

        let t0a = std::time::Instant::now();
        let mut alloc_bb_sum = 0usize;
        for _ in 0..200_000u32 {
            if let Some(p) = extract_unix_path(core::hint::black_box(path)) {
                alloc_bb_sum += core::hint::black_box(p.len());
            }
        }
        let path_alloc_bb_us = t0a.elapsed().as_micros();

        let t0s = std::time::Instant::now();
        let mut slice_sum = 0usize;
        for _ in 0..200_000u32 {
            if let Some(p) = extract_unix_path_slice(core::hint::black_box(path)) {
                slice_sum += core::hint::black_box(p.len());
            }
        }
        let path_slice_us = t0s.elapsed().as_micros();

        let mut table: UnixEndpointTable<u32, u32, u32> = UnixEndpointTable::new();
        table.bind(b"/run/elysian/wayland-0".to_vec(), 1).unwrap();
        table.listen(b"/run/elysian/wayland-0", 64).unwrap();
        let t1 = std::time::Instant::now();
        let mut sock_sum = 0u32;
        for i in 0..200_000u32 {
            let w = table.enqueue_pending(b"/run/elysian/wayland-0", i).unwrap();
            sock_sum = sock_sum.wrapping_add(w.len() as u32);
            if let Some(s) = table.dequeue_pending(b"/run/elysian/wayland-0").unwrap() {
                sock_sum = sock_sum.wrapping_add(s);
            }
        }
        let ep_us = t1.elapsed().as_micros();
        std::println!(
            "BENCH unix_extract_path_x200k_us={path_alloc_us} unix_alloc_bb_x200k_us={path_alloc_bb_us} unix_slice_bb_x200k_us={path_slice_us} unix_ep_enq_deq_x200k_us={ep_us} len_sum={len_sum} alloc_bb_sum={alloc_bb_sum} slice_sum={slice_sum} sock_sum={sock_sum}"
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_extract_unix_path_slice_bounded() {
        let buf: [u8; 8] = kani::any();
        if let Some(slice) = extract_unix_path_slice(&buf) {
            assert!(!slice.is_empty());
            assert!(slice.len() <= buf.len());
            let mut i = 0;
            while i < slice.len() {
                assert!(slice[i] != 0);
                i += 1;
            }
        }
    }

    #[kani::proof]
    fn kani_scm_rights_cap_enforced() {
        let count: usize = kani::any();
        match validate_scm_rights_count(count) {
            Ok(()) => assert!(count <= MAX_SCM_RIGHTS_FDS),
            Err(UnixError::InvalidValue) => assert!(count > MAX_SCM_RIGHTS_FDS),
            Err(_) => panic!("unexpected error variant"),
        }
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_unix_path_len_and_addr_key() {
        let total_len: usize = kani::any();
        match unix_path_len(total_len) {
            Ok(plen) => {
                assert!((2..=110).contains(&total_len));
                assert_eq!(plen, total_len - 2);
                assert!(plen <= 108);
            }
            Err(UnixError::InvalidValue) => {
                assert!(total_len < 2 || total_len > 110);
            }
            Err(_) => panic!("unexpected error variant"),
        }
        let buf: [u8; 8] = kani::any();
        let req_len: usize = kani::any();
        if let Some(k) = extract_unix_addr_key_with_len(&buf, req_len) {
            assert!(!k.is_empty());
            assert!(k.len() <= buf.len());
            if buf[0] == 0 {
                assert!(req_len >= 2);
            }
        }
    }

    #[kani::proof]
    fn kani_unix_zero_recv_action_exact() {
        let is_probe: bool = kani::any();
        let has_rights: bool = kani::any();
        let has_data: bool = kani::any();
        let peer_write_closed: bool = kani::any();
        let nonblock: bool = kani::any();
        let action =
            unix_zero_recv_action(is_probe, has_rights, has_data, peer_write_closed, nonblock);
        let expect_retry = is_probe && !has_rights && !has_data && !peer_write_closed && nonblock;
        assert_eq!(
            action,
            if expect_retry {
                UnixZeroRecvAction::TryAgain
            } else {
                UnixZeroRecvAction::ReturnZero
            }
        );
    }
}
