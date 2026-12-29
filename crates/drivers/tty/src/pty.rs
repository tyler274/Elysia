//! Pure-safe `#![no_std]` UNIX98 PTY state machine, bounded byte rings,
//! Linux `termios`/`termios2`/`winsize` byte codecs, and poll readiness logic.

use alloc::collections::VecDeque;

use crate::{
    Cc, DEFAULT_BAUD, DEFAULT_WIN_COLS, DEFAULT_WIN_ROWS, EditAction, LineEditor, NCCS, TCGETS,
    TCGETS2, TCSETS, TCSETS2, TCSETSW, TCSETSW2, TIOCGPGRP, TIOCGWINSZ, TIOCSPGRP, TIOCSWINSZ,
    TermiosControlFlags, TermiosInputFlags, TermiosLocalFlags, TermiosOutputFlags, VEOF,
    default_termios_cc, emit_output,
};

/// Linux `UNIX98_PTY_SLAVE_MAJOR` (`136`, `/dev/pts/<N>`).
pub const UNIX98_PTY_SLAVE_MAJOR: u64 = 136;
/// Linux `ptmx` character device major (`5`).
pub const PTMX_DEV_MAJOR: u64 = 5;
/// Linux `ptmx` character device minor (`2`).
pub const PTMX_DEV_MINOR: u64 = 2;
/// Hard per-direction ring capacity for a UNIX98 PTY pair (`CWE-400`).
pub const PTY_RING_CAP: usize = 16 * 1024;
/// Maximum canonical line buffer length for master-to-slave input (`CWE-400`).
pub const PTY_CANON_CAP: usize = 4096;
/// Hard cap on simultaneously allocated PTY slave indices (`CWE-400`).
pub const PTY_MAX_SLOTS: u32 = 1024;

/// Flush input and set `struct termios`.
pub const TCSETSF: usize = 0x5404;
/// Flush input and set `struct termios2`.
pub const TCSETSF2: usize = 0x402c_542d;
/// Return number of bytes immediately available to read.
pub const FIONREAD: usize = 0x541B;
/// Make the given terminal the controlling terminal of the calling process.
pub const TIOCSCTTY: usize = 0x540E;
/// Get PTY slave index (`unsigned int`).
pub const TIOCGPTN: usize = 0x8004_5430;
/// Set/clear PTY slave lock (`int`).
pub const TIOCSPTLCK: usize = 0x4004_5431;
/// Get PTY slave lock (`int`).
pub const TIOCGPTLCK: usize = 0x8004_5439;
/// Open PTY slave fd directly from master fd (stub constant).
pub const TIOCGPTPEER: usize = 0x5441;

/// Linux `POLLIN` bit.
pub const PTY_POLLIN: i16 = 0x001;
/// Linux `POLLOUT` bit.
pub const PTY_POLLOUT: i16 = 0x004;
/// Linux `POLLERR` bit.
pub const PTY_POLLERR: i16 = 0x008;
/// Linux `POLLHUP` bit.
pub const PTY_POLLHUP: i16 = 0x010;

/// Encoded byte length of Linux `struct winsize`.
pub const WINSIZE_BYTES: usize = 8;
/// Encoded byte length of Linux `struct termios`.
pub const TERMIOS_BYTES: usize = 36;
/// Encoded byte length of Linux `struct termios2`.
pub const TERMIOS2_BYTES: usize = 44;

/// Pure-safe representation of Linux `struct winsize` (8 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WinSize {
    /// Terminal rows.
    pub ws_row: u16,
    /// Terminal columns.
    pub ws_col: u16,
    /// Horizontal size in pixels.
    pub ws_xpixel: u16,
    /// Vertical size in pixels.
    pub ws_ypixel: u16,
}

impl Default for WinSize {
    fn default() -> Self {
        Self {
            ws_row: DEFAULT_WIN_ROWS,
            ws_col: DEFAULT_WIN_COLS,
            ws_xpixel: 0,
            ws_ypixel: 0,
        }
    }
}

impl WinSize {
    /// Encodes `self` into little-endian Linux `struct winsize` bytes.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; WINSIZE_BYTES] {
        let r = self.ws_row.to_le_bytes();
        let c = self.ws_col.to_le_bytes();
        let x = self.ws_xpixel.to_le_bytes();
        let y = self.ws_ypixel.to_le_bytes();
        [r[0], r[1], c[0], c[1], x[0], x[1], y[0], y[1]]
    }

    /// Decodes little-endian Linux `struct winsize` bytes.
    #[must_use]
    pub const fn from_le_bytes(b: [u8; WINSIZE_BYTES]) -> Self {
        Self {
            ws_row: u16::from_le_bytes([b[0], b[1]]),
            ws_col: u16::from_le_bytes([b[2], b[3]]),
            ws_xpixel: u16::from_le_bytes([b[4], b[5]]),
            ws_ypixel: u16::from_le_bytes([b[6], b[7]]),
        }
    }
}

/// Pure-safe representation of Linux `struct termios` (36 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Termios {
    /// Input mode flags.
    pub c_iflag: TermiosInputFlags,
    /// Output mode flags.
    pub c_oflag: TermiosOutputFlags,
    /// Control mode flags.
    pub c_cflag: TermiosControlFlags,
    /// Local mode flags.
    pub c_lflag: TermiosLocalFlags,
    /// Line discipline.
    pub c_line: Cc,
    /// Control characters.
    pub c_cc: [Cc; NCCS],
}

impl Termios {
    /// Encodes `self` into little-endian Linux `struct termios` bytes.
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; TERMIOS_BYTES] {
        let mut out = [0u8; TERMIOS_BYTES];
        out[0..4].copy_from_slice(&self.c_iflag.bits().to_le_bytes());
        out[4..8].copy_from_slice(&self.c_oflag.bits().to_le_bytes());
        out[8..12].copy_from_slice(&self.c_cflag.bits().to_le_bytes());
        out[12..16].copy_from_slice(&self.c_lflag.bits().to_le_bytes());
        out[16] = self.c_line;
        out[17..36].copy_from_slice(&self.c_cc);
        out
    }

    /// Decodes little-endian Linux `struct termios` bytes.
    #[must_use]
    pub fn from_le_bytes(b: [u8; TERMIOS_BYTES]) -> Self {
        let mut c_cc = [0u8; NCCS];
        c_cc.copy_from_slice(&b[17..36]);
        Self {
            c_iflag: TermiosInputFlags::from_bits_retain(u32::from_le_bytes([
                b[0], b[1], b[2], b[3],
            ])),
            c_oflag: TermiosOutputFlags::from_bits_retain(u32::from_le_bytes([
                b[4], b[5], b[6], b[7],
            ])),
            c_cflag: TermiosControlFlags::from_bits_retain(u32::from_le_bytes([
                b[8], b[9], b[10], b[11],
            ])),
            c_lflag: TermiosLocalFlags::from_bits_retain(u32::from_le_bytes([
                b[12], b[13], b[14], b[15],
            ])),
            c_line: b[16],
            c_cc,
        }
    }
}

impl From<Termios2> for Termios {
    fn from(value: Termios2) -> Self {
        Self {
            c_iflag: value.c_iflag,
            c_oflag: value.c_oflag,
            c_cflag: value.c_cflag,
            c_lflag: value.c_lflag,
            c_line: value.c_line,
            c_cc: value.c_cc,
        }
    }
}

/// Pure-safe representation of Linux `struct termios2` (44 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Termios2 {
    /// Input mode flags.
    pub c_iflag: TermiosInputFlags,
    /// Output mode flags.
    pub c_oflag: TermiosOutputFlags,
    /// Control mode flags.
    pub c_cflag: TermiosControlFlags,
    /// Local mode flags.
    pub c_lflag: TermiosLocalFlags,
    /// Line discipline.
    pub c_line: Cc,
    /// Control characters.
    pub c_cc: [Cc; NCCS],
    /// Input baud rate.
    pub i_speed: u32,
    /// Output baud rate.
    pub o_speed: u32,
}

impl Default for Termios2 {
    fn default() -> Self {
        Self {
            c_iflag: TermiosInputFlags::ICRNL,
            c_oflag: TermiosOutputFlags::OPOST | TermiosOutputFlags::ONLCR,
            c_cflag: TermiosControlFlags::CREAD | TermiosControlFlags::CS8,
            c_lflag: TermiosLocalFlags::ISIG
                | TermiosLocalFlags::ICANON
                | TermiosLocalFlags::ECHO
                | TermiosLocalFlags::ECHOE
                | TermiosLocalFlags::ECHOK
                | TermiosLocalFlags::ECHONL,
            c_line: 0,
            c_cc: default_termios_cc(),
            i_speed: DEFAULT_BAUD,
            o_speed: DEFAULT_BAUD,
        }
    }
}

impl Termios2 {
    /// Updates fields shared with legacy `struct termios`, preserving speeds.
    pub fn update_from_termios(&mut self, other: &Termios) {
        self.c_iflag = other.c_iflag;
        self.c_oflag = other.c_oflag;
        self.c_cflag = other.c_cflag;
        self.c_lflag = other.c_lflag;
        self.c_line = other.c_line;
        self.c_cc = other.c_cc;
    }

    /// Encodes `self` into little-endian Linux `struct termios2` bytes.
    #[must_use]
    pub fn to_le_bytes(self) -> [u8; TERMIOS2_BYTES] {
        let mut out = [0u8; TERMIOS2_BYTES];
        out[0..TERMIOS_BYTES].copy_from_slice(&Termios::from(self).to_le_bytes());
        out[36..40].copy_from_slice(&self.i_speed.to_le_bytes());
        out[40..44].copy_from_slice(&self.o_speed.to_le_bytes());
        out
    }

    /// Decodes little-endian Linux `struct termios2` bytes.
    #[must_use]
    pub fn from_le_bytes(b: [u8; TERMIOS2_BYTES]) -> Self {
        let mut base = [0u8; TERMIOS_BYTES];
        base.copy_from_slice(&b[0..TERMIOS_BYTES]);
        let t = Termios::from_le_bytes(base);
        Self {
            c_iflag: t.c_iflag,
            c_oflag: t.c_oflag,
            c_cflag: t.c_cflag,
            c_lflag: t.c_lflag,
            c_line: t.c_line,
            c_cc: t.c_cc,
            i_speed: u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
            o_speed: u32::from_le_bytes([b[40], b[41], b[42], b[43]]),
        }
    }
}

/// Decoded Linux TTY / PTY ioctl command and fixed user-buffer lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtyIoctlSpec {
    /// Decoded command.
    pub cmd: TtyIoctlCmd,
    /// Bytes to copy from user pointer before dispatch (`0` if none).
    pub in_len: usize,
    /// Bytes to copy to user pointer after dispatch (`0` if none).
    pub out_len: usize,
}

/// Pure-safe Linux TTY / PTY ioctl command identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TtyIoctlCmd {
    /// `TIOCGWINSZ`.
    GetWinSize,
    /// `TIOCSWINSZ`.
    SetWinSize,
    /// `TIOCGPGRP`.
    GetPgrp,
    /// `TIOCSPGRP`.
    SetPgrp,
    /// `TCGETS`.
    GetTermios,
    /// `TCGETS2`.
    GetTermios2,
    /// `TCSETS` / `TCSETSW` / `TCSETSF`.
    SetTermios {
        /// Flush pending input (`TCSETSF`).
        flush: bool,
    },
    /// `TCSETS2` / `TCSETSW2` / `TCSETSF2`.
    SetTermios2 {
        /// Flush pending input (`TCSETSF2`).
        flush: bool,
    },
    /// `TIOCGPTN`.
    GetPtn,
    /// `TIOCSPTLCK`.
    SetLock,
    /// `TIOCGPTLCK`.
    GetLock,
    /// `TIOCSCTTY`.
    SetCtty,
    /// `FIONREAD`.
    FionRead,
}

/// Decodes a 32-bit Linux TTY/PTY ioctl request into its command and buffer sizes.
#[must_use]
pub const fn decode_tty_ioctl(req: usize) -> Option<TtyIoctlSpec> {
    let (cmd, in_len, out_len) = match req {
        TIOCGWINSZ => (TtyIoctlCmd::GetWinSize, 0, WINSIZE_BYTES),
        TIOCSWINSZ => (TtyIoctlCmd::SetWinSize, WINSIZE_BYTES, 0),
        TIOCGPGRP => (TtyIoctlCmd::GetPgrp, 0, 4),
        TIOCSPGRP => (TtyIoctlCmd::SetPgrp, 4, 0),
        TCGETS => (TtyIoctlCmd::GetTermios, 0, TERMIOS_BYTES),
        TCGETS2 => (TtyIoctlCmd::GetTermios2, 0, TERMIOS2_BYTES),
        TCSETS | TCSETSW => (TtyIoctlCmd::SetTermios { flush: false }, TERMIOS_BYTES, 0),
        TCSETSF => (TtyIoctlCmd::SetTermios { flush: true }, TERMIOS_BYTES, 0),
        TCSETS2 | TCSETSW2 => (TtyIoctlCmd::SetTermios2 { flush: false }, TERMIOS2_BYTES, 0),
        TCSETSF2 => (TtyIoctlCmd::SetTermios2 { flush: true }, TERMIOS2_BYTES, 0),
        TIOCGPTN => (TtyIoctlCmd::GetPtn, 0, 4),
        TIOCSPTLCK => (TtyIoctlCmd::SetLock, 4, 0),
        TIOCGPTLCK => (TtyIoctlCmd::GetLock, 0, 4),
        TIOCSCTTY => (TtyIoctlCmd::SetCtty, 0, 0),
        FIONREAD => (TtyIoctlCmd::FionRead, 0, 4),
        _ => return None,
    };
    Some(TtyIoctlSpec {
        cmd,
        in_len,
        out_len,
    })
}

/// Applies a common termios/winsize/pgrp ioctl directly against byte slices.
/// Returns `true` if handled, `false` for PTY-specific commands.
pub fn apply_meta_ioctl(
    cmd: TtyIoctlCmd,
    buf: &mut [u8; TERMIOS2_BYTES],
    winsz: &mut WinSize,
    termios: &mut Termios2,
    fg_pgid: &mut Option<u32>,
    fallback_pgid: u32,
) -> bool {
    match cmd {
        TtyIoctlCmd::GetWinSize => buf[..WINSIZE_BYTES].copy_from_slice(&winsz.to_le_bytes()),
        TtyIoctlCmd::SetWinSize => {
            let mut b = [0u8; WINSIZE_BYTES];
            b.copy_from_slice(&buf[..WINSIZE_BYTES]);
            *winsz = WinSize::from_le_bytes(b);
        }
        TtyIoctlCmd::GetPgrp => {
            buf[..4].copy_from_slice(&fg_pgid.unwrap_or(fallback_pgid).to_le_bytes());
        }
        TtyIoctlCmd::SetPgrp => {
            *fg_pgid = Some(u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]));
        }
        TtyIoctlCmd::GetTermios => {
            buf[..TERMIOS_BYTES].copy_from_slice(&Termios::from(*termios).to_le_bytes());
        }
        TtyIoctlCmd::GetTermios2 => buf[..TERMIOS2_BYTES].copy_from_slice(&termios.to_le_bytes()),
        TtyIoctlCmd::SetTermios { .. } => {
            let mut b = [0u8; TERMIOS_BYTES];
            b.copy_from_slice(&buf[..TERMIOS_BYTES]);
            termios.update_from_termios(&Termios::from_le_bytes(b));
        }
        TtyIoctlCmd::SetTermios2 { .. } => *termios = Termios2::from_le_bytes(*buf),
        _ => return false,
    }
    true
}

/// Applies a PTY ioctl on `end`; returns `(handled, should_wake_all)`.
impl PtyPairState {
    /// Applies a decoded TTY/PTY ioctl command using a fixed 44-byte buffer.
    /// Returns `(handled, wake_all)`.
    pub fn apply_ioctl(
        &mut self,
        end: PtyEnd,
        cmd: TtyIoctlCmd,
        buf: &mut [u8; TERMIOS2_BYTES],
        fallback_pgid: u32,
        sid: u32,
    ) -> (bool, bool) {
        if apply_meta_ioctl(
            cmd,
            buf,
            &mut self.winsz,
            &mut self.termios,
            &mut self.fg_pgid,
            fallback_pgid,
        ) {
            let wake = matches!(
                cmd,
                TtyIoctlCmd::SetTermios { .. } | TtyIoctlCmd::SetTermios2 { .. }
            );
            if matches!(
                cmd,
                TtyIoctlCmd::SetTermios { flush: true } | TtyIoctlCmd::SetTermios2 { flush: true }
            ) {
                self.flush_input();
            } else if wake {
                self.bump_gen();
            }
            return (true, wake);
        }
        match cmd {
            TtyIoctlCmd::GetPtn => buf[..4].copy_from_slice(&self.index.to_le_bytes()),
            TtyIoctlCmd::SetLock if end == PtyEnd::Master => {
                self.locked = i32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) != 0;
            }
            TtyIoctlCmd::GetLock => {
                buf[..4].copy_from_slice(&i32::from(self.locked).to_le_bytes());
            }
            TtyIoctlCmd::SetCtty => {
                if self.session_id.is_none() {
                    self.session_id = Some(sid);
                }
            }
            TtyIoctlCmd::FionRead => {
                let n = self.readable_bytes(end).min(i32::MAX as usize) as i32;
                buf[..4].copy_from_slice(&n.to_le_bytes());
            }
            _ => return (false, false),
        }
        (true, false)
    }
}

/// Strictly bounded FIFO byte ring (`len() <= cap`, `CWE-400`).
#[derive(Debug, Clone)]
pub struct ByteRing {
    buf: VecDeque<u8>,
    cap: usize,
}

impl ByteRing {
    /// Creates an empty ring with fixed upper bound `cap`.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: VecDeque::new(),
            cap,
        }
    }

    /// Returns the number of queued bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Returns the configured byte capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.cap
    }

    /// Returns remaining writable byte capacity.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.cap.saturating_sub(self.buf.len())
    }

    /// Removes all queued bytes.
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Pushes as many bytes as fit without exceeding `cap`.
    pub fn push_slice(&mut self, src: &[u8]) -> usize {
        let n = src.len().min(self.remaining());
        self.buf.extend(src[..n].iter().copied());
        n
    }

    /// Pushes a single byte if capacity permits.
    pub fn push_byte(&mut self, b: u8) -> bool {
        if self.remaining() == 0 {
            false
        } else {
            self.buf.push_back(b);
            true
        }
    }

    /// Pops up to `dst.len()` bytes in FIFO order.
    pub fn pop_slice(&mut self, dst: &mut [u8]) -> usize {
        let n = dst.len().min(self.buf.len());
        for slot in &mut dst[..n] {
            if let Some(b) = self.buf.pop_front() {
                *slot = b;
            }
        }
        n
    }
}

/// Result of a non-blocking PTY read or write step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyIoResult {
    /// Bytes transferred (or `0` for EOF).
    Bytes(usize),
    /// Peer is absent/hung up (`EIO`).
    Hup,
    /// Operation cannot make progress right now (`EAGAIN` / block).
    WouldBlock,
}

/// Endpoint role of a PTY file descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyEnd {
    /// `/dev/ptmx` master end.
    Master,
    /// `/dev/pts/<N>` slave end.
    Slave,
}

/// Pure-safe state machine for one UNIX98 PTY master/slave pair.
#[derive(Debug)]
pub struct PtyPairState {
    /// Allocated slave index (`/dev/pts/<index>`).
    pub index: u32,
    /// Owning user ID captured at master open.
    pub uid: u32,
    /// Owning group ID captured at master open.
    pub gid: u32,
    /// Whether opening the slave is currently locked (`TIOCSPTLCK`).
    pub locked: bool,
    /// Whether the master file description is still open.
    pub master_open: bool,
    /// Number of open slave file descriptions.
    pub slave_opens: usize,
    /// Whether the slave has ever been opened (distinguishes pre-open wait from HUP).
    pub slave_ever_opened: bool,
    /// Pending canonical EOF marker sent by master (`^D`).
    pending_eof: bool,
    /// Line editor for master-to-slave canonical input.
    editor: LineEditor,
    /// Master-to-slave cooked input ring.
    pub m2s: ByteRing,
    /// Slave-to-master output ring.
    pub s2m: ByteRing,
    /// Active terminal attributes.
    pub termios: Termios2,
    /// Active window dimensions.
    pub winsz: WinSize,
    /// Foreground process group ID (`TIOCGPGRP`/`TIOCSPGRP`).
    pub fg_pgid: Option<u32>,
    /// Controlling session ID (`TIOCSCTTY`).
    pub session_id: Option<u32>,
    /// Monotonic state-change generation used by blocking waiters.
    state_gen: u64,
}

impl PtyPairState {
    /// Creates a new locked PTY pair with default Linux `termios` and `winsize`.
    #[must_use]
    pub fn new(index: u32, uid: u32, gid: u32) -> Self {
        Self::with_ring_cap(index, uid, gid, PTY_RING_CAP)
    }

    /// Creates a new locked PTY pair with an explicit per-direction ring capacity.
    #[must_use]
    pub fn with_ring_cap(index: u32, uid: u32, gid: u32, ring_cap: usize) -> Self {
        Self {
            index,
            uid,
            gid,
            locked: true,
            master_open: true,
            slave_opens: 0,
            slave_ever_opened: false,
            pending_eof: false,
            editor: LineEditor::with_capacity(PTY_CANON_CAP.min(ring_cap)),
            m2s: ByteRing::with_capacity(ring_cap),
            s2m: ByteRing::with_capacity(ring_cap),
            termios: Termios2::default(),
            winsz: WinSize::default(),
            fg_pgid: None,
            session_id: None,
            state_gen: 0,
        }
    }

    /// Returns the monotonic state-change generation counter.
    #[must_use]
    pub const fn state_gen(&self) -> u64 {
        self.state_gen
    }

    fn bump_gen(&mut self) {
        self.state_gen = self.state_gen.wrapping_add(1);
    }

    /// Attempts to open the slave end, returning `false` while locked or after master close.
    pub fn open_slave(&mut self) -> bool {
        if self.locked || !self.master_open {
            return false;
        }
        let Some(next) = self.slave_opens.checked_add(1) else {
            return false;
        };
        self.slave_opens = next;
        self.slave_ever_opened = true;
        self.bump_gen();
        true
    }

    /// Closes the master end.
    pub fn close_master(&mut self) {
        self.master_open = false;
        self.bump_gen();
    }

    /// Closes one open slave description.
    pub fn close_slave(&mut self) {
        self.slave_opens = self.slave_opens.saturating_sub(1);
        self.bump_gen();
    }

    /// Closes the specified endpoint.
    pub fn close_end(&mut self, end: PtyEnd) {
        match end {
            PtyEnd::Master => self.close_master(),
            PtyEnd::Slave => self.close_slave(),
        }
    }

    /// Performs a single poll-aware step for blocking/non-blocking I/O, returning
    /// `(result, wake_all)`.
    pub fn step_io(
        &mut self,
        end: PtyEnd,
        write_src: Option<&[u8]>,
        read_dst: &mut [u8],
    ) -> (PtyIoResult, bool) {
        let r = match write_src {
            Some(src) => self.write(end, src),
            None => self.read(end, read_dst),
        };
        let wake = matches!(r, PtyIoResult::Bytes(_));
        if wake {
            self.bump_gen();
        }
        (r, wake)
    }

    /// Returns `true` when both master and all slave descriptions are closed.
    #[must_use]
    pub fn is_dead(&self) -> bool {
        !self.master_open && self.slave_opens == 0
    }

    /// Returns `true` when the slave was opened and subsequently closed completely.
    #[must_use]
    pub fn slave_hung_up(&self) -> bool {
        self.slave_ever_opened && self.slave_opens == 0
    }

    /// Flushes pending slave input (`TCSETSF` / `TCSETSF2`).
    pub fn flush_input(&mut self) {
        self.m2s.clear();
        self.editor.clear();
        self.pending_eof = false;
        self.bump_gen();
    }

    /// Reads available bytes from slave-to-master output on the master fd.
    pub fn read_master(&mut self, dst: &mut [u8]) -> PtyIoResult {
        if dst.is_empty() {
            return PtyIoResult::Bytes(0);
        }
        let n = self.s2m.pop_slice(dst);
        if n > 0 {
            PtyIoResult::Bytes(n)
        } else if self.slave_hung_up() {
            PtyIoResult::Hup
        } else {
            PtyIoResult::WouldBlock
        }
    }

    /// Writes bytes from master into slave input, applying line editing and echo.
    pub fn write_master(&mut self, src: &[u8]) -> PtyIoResult {
        if src.is_empty() {
            return PtyIoResult::Bytes(0);
        }
        if self.slave_hung_up() {
            return PtyIoResult::Hup;
        }
        let iflag = self.termios.c_iflag;
        let lflag = self.termios.c_lflag;
        let oflag = self.termios.c_oflag;
        let cc = self.termios.c_cc;
        let mut consumed = 0usize;

        for &raw in src {
            let b = if !lflag.contains(TermiosLocalFlags::ICANON)
                && iflag.contains(TermiosInputFlags::ICRNL)
                && raw == b'\r'
            {
                b'\n'
            } else {
                raw
            };
            if lflag.contains(TermiosLocalFlags::ICANON) {
                let is_eol = b == b'\n' || b == b'\r';
                let is_eof_flush = b == cc[VEOF] && !self.editor.pending().is_empty();
                let extra =
                    usize::from(is_eol && self.editor.pending().len() < self.editor.max_capacity());
                if (is_eol || is_eof_flush)
                    && self.m2s.remaining() < self.editor.pending().len().saturating_add(extra)
                {
                    break;
                }
            }
            match self.editor.process_byte(b, lflag, &cc) {
                EditAction::RawByte { byte, echo } => {
                    if !self.m2s.push_byte(byte) {
                        break;
                    }
                    if echo {
                        let _ = self.s2m.push_byte(byte);
                    }
                }
                EditAction::FlushLine { echo_crlf } => {
                    let pending_len = self.editor.pending().len();
                    if self.m2s.remaining() < pending_len {
                        // Roll back nothing; editor keeps line for retry if room opens.
                        break;
                    }
                    let pushed = self.m2s.push_slice(self.editor.pending());
                    debug_assert_eq!(pushed, pending_len);
                    self.editor.clear();
                    if echo_crlf {
                        if oflag.contains(TermiosOutputFlags::OPOST)
                            && oflag.contains(TermiosOutputFlags::ONLCR)
                        {
                            if self.s2m.remaining() >= 2 {
                                let _ = self.s2m.push_slice(b"\r\n");
                            }
                        } else {
                            let _ = self.s2m.push_byte(b'\n');
                        }
                    }
                }
                EditAction::EchoErase { count } => {
                    for _ in 0..count {
                        if self.s2m.remaining() >= 3 {
                            let _ = self.s2m.push_slice(b"\x08 \x08");
                        }
                    }
                }
                EditAction::EchoByte(ch) => {
                    if self.s2m.remaining() >= 1 {
                        let _ = self.s2m.push_byte(ch);
                    }
                }
                EditAction::Eof => {
                    self.pending_eof = true;
                }
                EditAction::Signal { echo, .. } => {
                    if let Some(seq) = echo
                        && self.s2m.remaining() >= seq.len()
                    {
                        let _ = self.s2m.push_slice(seq);
                    }
                }
                EditAction::None => {}
            }
            consumed += 1;
        }

        if consumed > 0 {
            PtyIoResult::Bytes(consumed)
        } else {
            PtyIoResult::WouldBlock
        }
    }

    /// Reads available bytes from master-to-slave input on the slave fd.
    pub fn read_slave(&mut self, dst: &mut [u8]) -> PtyIoResult {
        if dst.is_empty() {
            return PtyIoResult::Bytes(0);
        }
        let n = self.m2s.pop_slice(dst);
        if n > 0 {
            PtyIoResult::Bytes(n)
        } else if self.pending_eof {
            self.pending_eof = false;
            PtyIoResult::Bytes(0)
        } else if !self.master_open {
            PtyIoResult::Bytes(0)
        } else {
            PtyIoResult::WouldBlock
        }
    }

    /// Writes bytes from slave into slave-to-master output with `OPOST`/`ONLCR`.
    pub fn write_slave(&mut self, src: &[u8]) -> PtyIoResult {
        if src.is_empty() {
            return PtyIoResult::Bytes(0);
        }
        if !self.master_open {
            return PtyIoResult::Hup;
        }
        let oflag = self.termios.c_oflag;
        if !oflag.contains(TermiosOutputFlags::OPOST) {
            let n = self.s2m.push_slice(src);
            return if n > 0 {
                PtyIoResult::Bytes(n)
            } else {
                PtyIoResult::WouldBlock
            };
        }

        let translate_nl = oflag.contains(TermiosOutputFlags::ONLCR);
        let mut consumed = 0usize;
        for &b in src {
            let needed = if translate_nl && b == b'\n' { 2 } else { 1 };
            if self.s2m.remaining() < needed {
                break;
            }
            let mut out = [0u8; 2];
            let mut olen = 0usize;
            emit_output(
                core::slice::from_ref(&b),
                oflag,
                |_| {},
                |ch| {
                    if olen < out.len() {
                        out[olen] = ch;
                        olen += 1;
                    }
                },
            );
            let _ = self.s2m.push_slice(&out[..olen]);
            consumed += 1;
        }

        if consumed > 0 {
            PtyIoResult::Bytes(consumed)
        } else {
            PtyIoResult::WouldBlock
        }
    }

    /// Computes ready `poll(2)` flags for the master end.
    #[must_use]
    pub fn poll_master(&self, requested: i16) -> i16 {
        let mut ready = 0i16;
        if !self.s2m.is_empty() {
            ready |= PTY_POLLIN;
        }
        let hup = self.slave_hung_up();
        if !hup && self.m2s.remaining() > 0 {
            ready |= PTY_POLLOUT;
        }
        if hup {
            ready |= PTY_POLLHUP;
        }
        (ready & requested) | (ready & (PTY_POLLHUP | PTY_POLLERR))
    }

    /// Computes ready `poll(2)` flags for the slave end.
    #[must_use]
    pub fn poll_slave(&self, requested: i16) -> i16 {
        let mut ready = 0i16;
        if !self.m2s.is_empty() || self.pending_eof {
            ready |= PTY_POLLIN;
        }
        if self.master_open && self.s2m.remaining() > 0 {
            ready |= PTY_POLLOUT;
        }
        if !self.master_open {
            ready |= PTY_POLLHUP;
        }
        (ready & requested) | (ready & (PTY_POLLHUP | PTY_POLLERR))
    }

    /// Dispatches `read` on either endpoint.
    pub fn read(&mut self, end: PtyEnd, dst: &mut [u8]) -> PtyIoResult {
        match end {
            PtyEnd::Master => self.read_master(dst),
            PtyEnd::Slave => self.read_slave(dst),
        }
    }

    /// Dispatches `write` on either endpoint.
    pub fn write(&mut self, end: PtyEnd, src: &[u8]) -> PtyIoResult {
        match end {
            PtyEnd::Master => self.write_master(src),
            PtyEnd::Slave => self.write_slave(src),
        }
    }

    /// Dispatches `poll` on either endpoint.
    #[must_use]
    pub fn poll(&self, end: PtyEnd, requested: i16) -> i16 {
        match end {
            PtyEnd::Master => self.poll_master(requested),
            PtyEnd::Slave => self.poll_slave(requested),
        }
    }

    /// Returns bytes immediately readable by `FIONREAD` on either endpoint.
    #[must_use]
    pub fn readable_bytes(&self, end: PtyEnd) -> usize {
        match end {
            PtyEnd::Master => self.s2m.len(),
            PtyEnd::Slave => self.m2s.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codec_roundtrips_match_linux_sizes() {
        let ws = WinSize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 800,
            ws_ypixel: 600,
        };
        assert_eq!(ws.to_le_bytes().len(), 8);
        assert_eq!(WinSize::from_le_bytes(ws.to_le_bytes()), ws);

        let t2 = Termios2::default();
        assert_eq!(t2.to_le_bytes().len(), 44);
        assert_eq!(Termios2::from_le_bytes(t2.to_le_bytes()), t2);

        let t1 = Termios::from(t2);
        assert_eq!(t1.to_le_bytes().len(), 36);
        assert_eq!(Termios::from_le_bytes(t1.to_le_bytes()), t1);

        let mut updated = Termios2 {
            i_speed: 115200,
            o_speed: 115200,
            ..Termios2::default()
        };
        let mut raw = t1;
        raw.c_oflag = TermiosOutputFlags::empty();
        updated.update_from_termios(&raw);
        assert_eq!(updated.c_oflag, TermiosOutputFlags::empty());
        assert_eq!(updated.i_speed, 115200);
        assert_eq!(updated.o_speed, 115200);
    }

    #[test]
    fn pty_lock_open_onlcr_and_hup_semantics() {
        let mut p = PtyPairState::new(3, 1000, 1000);
        // Locked by default.
        assert!(!p.open_slave());
        // Before slave is ever opened, master read blocks rather than HUP.
        let mut buf = [0u8; 16];
        assert_eq!(p.read_master(&mut buf), PtyIoResult::WouldBlock);
        assert_eq!(p.poll_master(PTY_POLLIN), 0);

        p.locked = false;
        assert!(p.open_slave());
        assert_eq!(p.write_slave(b"hi\n"), PtyIoResult::Bytes(3));
        assert_eq!(p.read_master(&mut buf), PtyIoResult::Bytes(4));
        assert_eq!(&buf[..4], b"hi\r\n");

        // Slave closes while unread data remains: master gets POLLIN | POLLHUP,
        // drains remaining bytes, then sees EIO (Hup).
        assert_eq!(p.write_slave(b"end\n"), PtyIoResult::Bytes(4));
        p.close_slave();
        assert_eq!(p.poll_master(PTY_POLLIN), PTY_POLLIN | PTY_POLLHUP);
        assert_eq!(p.read_master(&mut buf), PtyIoResult::Bytes(5));
        assert_eq!(&buf[..5], b"end\r\n");
        assert_eq!(p.read_master(&mut buf), PtyIoResult::Hup);
        assert_eq!(p.write_master(b"x"), PtyIoResult::Hup);
        assert!(!p.is_dead());
        p.close_master();
        assert!(p.is_dead());
    }

    #[test]
    fn pty_master_close_gives_slave_eof_and_eio() {
        let mut p = PtyPairState::new(0, 0, 0);
        p.locked = false;
        assert!(p.open_slave());
        p.close_master();
        let mut buf = [0u8; 8];
        assert_eq!(p.read_slave(&mut buf), PtyIoResult::Bytes(0));
        assert_eq!(p.write_slave(b"x"), PtyIoResult::Hup);
        assert_eq!(p.poll_slave(PTY_POLLIN | PTY_POLLOUT), PTY_POLLHUP);
        assert!(!p.is_dead());
        p.close_slave();
        assert!(p.is_dead());
    }

    #[test]
    fn pty_ring_bound_and_onlcr_partial_write() {
        let mut p = PtyPairState::with_ring_cap(1, 0, 0, 3);
        p.locked = false;
        assert!(p.open_slave());
        // 'a' (1B) + '\n' -> '\r\n' (2B) fits exactly 3B; trailing 'b' stops.
        assert_eq!(p.write_slave(b"a\nb"), PtyIoResult::Bytes(2));
        assert_eq!(p.s2m.len(), 3);
        assert_eq!(p.write_slave(b"b"), PtyIoResult::WouldBlock);
        let mut out = [0u8; 4];
        assert_eq!(p.read_master(&mut out), PtyIoResult::Bytes(3));
        assert_eq!(&out[..3], b"a\r\n");
        // Only 2 bytes available when '\n' needs 2 bytes: partial write stops cleanly.
        assert_eq!(p.write_slave(b"xy\n"), PtyIoResult::Bytes(2));
        assert_eq!(p.s2m.len(), 2);
        assert_eq!(p.write_slave(b"\n"), PtyIoResult::WouldBlock);
    }

    #[test]
    fn pty_canonical_and_raw_master_to_slave() {
        let mut p = PtyPairState::new(2, 0, 0);
        p.locked = false;
        assert!(p.open_slave());
        assert_eq!(p.write_master(b"abc\n"), PtyIoResult::Bytes(4));
        let mut s_buf = [0u8; 16];
        let mut m_buf = [0u8; 16];
        assert_eq!(p.read_slave(&mut s_buf), PtyIoResult::Bytes(4));
        assert_eq!(&s_buf[..4], b"abc\n");
        assert_eq!(p.read_master(&mut m_buf), PtyIoResult::Bytes(5));
        assert_eq!(&m_buf[..5], b"abc\r\n");

        // Switch to raw mode and verify passthrough without OPOST.
        p.termios.c_lflag = TermiosLocalFlags::empty();
        p.termios.c_oflag = TermiosOutputFlags::empty();
        p.termios.c_iflag = TermiosInputFlags::empty();
        assert_eq!(p.write_master(b"z\r"), PtyIoResult::Bytes(2));
        assert_eq!(p.read_slave(&mut s_buf), PtyIoResult::Bytes(2));
        assert_eq!(&s_buf[..2], b"z\r");
        assert_eq!(p.write_slave(b"1\n2"), PtyIoResult::Bytes(3));
        assert_eq!(p.read_master(&mut m_buf), PtyIoResult::Bytes(3));
        assert_eq!(&m_buf[..3], b"1\n2");
    }

    #[test]
    fn pty_canonical_flush_stops_without_dropping_line_when_ring_full() {
        let mut p = PtyPairState::with_ring_cap(4, 0, 0, 4);
        p.locked = false;
        assert!(p.open_slave());
        p.termios.c_lflag = TermiosLocalFlags::ICANON;
        // Fill m2s completely with a 4-byte line.
        assert_eq!(p.write_master(b"123\n"), PtyIoResult::Bytes(4));
        assert_eq!(p.m2s.len(), 4);
        // Second line cannot flush while m2s is full; wait cleanly instead of dropping.
        assert_eq!(p.write_master(b"ab\n"), PtyIoResult::Bytes(2));
        assert_eq!(p.write_master(b"\n"), PtyIoResult::WouldBlock);
        let mut buf = [0u8; 8];
        assert_eq!(p.read_slave(&mut buf), PtyIoResult::Bytes(4));
        assert_eq!(&buf[..4], b"123\n");
        assert_eq!(p.write_master(b"\n"), PtyIoResult::Bytes(1));
        assert_eq!(p.read_slave(&mut buf), PtyIoResult::Bytes(3));
        assert_eq!(&buf[..3], b"ab\n");
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_pty_ring_never_exceeds_capacity() {
        let cap: usize = 3;
        let mut p = PtyPairState::with_ring_cap(0, 0, 0, cap);
        p.locked = false;
        let _ = p.open_slave();
        p.termios.c_lflag = TermiosLocalFlags::empty();
        p.termios.c_oflag = TermiosOutputFlags::OPOST | TermiosOutputFlags::ONLCR;
        let mut i = 0;
        while i < 2 {
            let b: u8 = kani::any();
            let _ = p.write_slave(core::slice::from_ref(&b));
            let _ = p.write_master(core::slice::from_ref(&b));
            assert!(p.s2m.len() <= cap);
            assert!(p.m2s.len() <= cap);
            i += 1;
        }
    }

    #[kani::proof]
    fn kani_pty_lifecycle_never_dead_with_open_end() {
        let mut p = PtyPairState::with_ring_cap(0, 0, 0, 4);
        let unlock: bool = kani::any();
        p.locked = !unlock;
        let opened = p.open_slave();
        if !unlock {
            assert!(!opened);
            assert_eq!(p.slave_opens, 0);
        }
        let close_m: bool = kani::any();
        if close_m {
            p.close_master();
        }
        if opened {
            assert!(!p.is_dead());
            p.close_slave();
        }
        assert_eq!(p.is_dead(), close_m);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    fn kani_winsize_roundtrip() {
        let b: [u8; WINSIZE_BYTES] = kani::any();
        let got = WinSize::from_le_bytes(b).to_le_bytes();
        let mut i = 0;
        while i < WINSIZE_BYTES {
            assert_eq!(got[i], b[i]);
            i += 1;
        }
    }
}
