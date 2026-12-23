//! Dual-ABI Darwin syscall router (BSD vs Mach traps), `kqueue`/`kevent` filter
//! mapping, and bounded Mach port right refcount/transfer conservation.

/// Darwin BSD syscall class tag (`SYSCALL_CLASS_UNIX`).
pub const DARWIN_CLASS_BSD: u32 = 0x0200_0000;
/// Darwin Mach trap class tag (`SYSCALL_CLASS_MACH`).
pub const DARWIN_CLASS_MACH: u32 = 0x0100_0000;
/// Mask extracting the class bits from a raw Darwin syscall number.
pub const DARWIN_CLASS_MASK: u32 = 0xFF00_0000;
/// Mask extracting the per-class syscall number.
pub const DARWIN_NR_MASK: u32 = 0x00FF_FFFF;

/// Classified Darwin syscall target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DarwinSyscall {
    /// BSD/POSIX personality syscall number.
    Bsd(u32),
    /// Mach trap number.
    Mach(u32),
    /// Unknown/unsupported class rejected fail-closed.
    InvalidClass(u32),
}

/// Routes a raw Darwin syscall number strictly into BSD, Mach, or Invalid.
#[must_use]
pub const fn route_darwin_syscall(raw: u32) -> DarwinSyscall {
    let class = raw & DARWIN_CLASS_MASK;
    let nr = raw & DARWIN_NR_MASK;
    match class {
        DARWIN_CLASS_BSD => DarwinSyscall::Bsd(nr),
        DARWIN_CLASS_MACH => DarwinSyscall::Mach(nr),
        _ => DarwinSyscall::InvalidClass(class),
    }
}

/// Darwin `kqueue` event filter identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i16)]
pub enum KqueueFilter {
    /// `EVFILT_READ` (-1).
    Read = -1,
    /// `EVFILT_WRITE` (-2).
    Write = -2,
    /// `EVFILT_VNODE` (-4).
    Vnode = -4,
    /// `EVFILT_SIGNAL` (-6).
    Signal = -6,
    /// `EVFILT_TIMER` (-7).
    Timer = -7,
}

/// Linux epoll/eventfd/timerfd backend target mapped from a Darwin `kevent`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventBackend {
    /// `EPOLLIN` readiness.
    EpollIn,
    /// `EPOLLOUT` readiness.
    EpollOut,
    /// `inotify` / VFS watch.
    VfsNotify,
    /// `signalfd`.
    SignalFd,
    /// `timerfd`.
    TimerFd,
}

/// Maps a Darwin `kevent` filter code to its Elysia backend primitive.
#[must_use]
pub const fn map_kevent_filter(filter: i16) -> Option<EventBackend> {
    match filter {
        -1 => Some(EventBackend::EpollIn),
        -2 => Some(EventBackend::EpollOut),
        -4 => Some(EventBackend::VfsNotify),
        -6 => Some(EventBackend::SignalFd),
        -7 => Some(EventBackend::TimerFd),
        _ => None,
    }
}

/// Errors produced by [`MachPortTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachPortError {
    /// No free port slot remained.
    TableFull,
    /// Port index out of bounds or slot is dead.
    InvalidPort,
    /// Right count would overflow `u32`.
    RefOverflow,
    /// Right count is already zero (double release rejected).
    RefUnderflow,
    /// Transfer requires at least one live right.
    NoRightToTransfer,
}

/// Single Mach port slot tracking `send`, `send_once`, and `receive` rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachPortSlot {
    /// Whether this slot is allocated.
    pub live: bool,
    /// Count of `MACH_PORT_RIGHT_SEND` references.
    pub send_refs: u32,
    /// Count of `MACH_PORT_RIGHT_SEND_ONCE` references.
    pub send_once_refs: u32,
    /// Whether the single `MACH_PORT_RIGHT_RECEIVE` right is live.
    pub receive_live: bool,
}

impl MachPortSlot {
    const EMPTY: Self = Self {
        live: false,
        send_refs: 0,
        send_once_refs: 0,
        receive_live: false,
    };

    /// Total live rights held on this slot.
    #[must_use]
    pub const fn total_refs(&self) -> u64 {
        (self.send_refs as u64)
            + (self.send_once_refs as u64)
            + if self.receive_live { 1 } else { 0 }
    }
}

/// Fixed-capacity Mach port namespace preserving exact right conservation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachPortTable<const N: usize> {
    slots: [MachPortSlot; N],
}

impl<const N: usize> Default for MachPortTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> MachPortTable<N> {
    /// Creates an empty Mach port namespace.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            slots: [MachPortSlot::EMPTY; N],
        }
    }

    /// Allocates a new port holding one `receive` right.
    pub fn alloc_receive(&mut self) -> Result<usize, MachPortError> {
        let mut i = 0;
        while i < N {
            if !self.slots[i].live {
                self.slots[i] = MachPortSlot {
                    live: true,
                    send_refs: 0,
                    send_once_refs: 0,
                    receive_live: true,
                };
                return Ok(i);
            }
            i += 1;
        }
        Err(MachPortError::TableFull)
    }

    /// Mints one `send` right from a live port holding `receive`.
    pub fn make_send(&mut self, port: usize) -> Result<(), MachPortError> {
        let slot = self.slots.get_mut(port).ok_or(MachPortError::InvalidPort)?;
        if !slot.live || !slot.receive_live {
            return Err(MachPortError::InvalidPort);
        }
        slot.send_refs = slot
            .send_refs
            .checked_add(1)
            .ok_or(MachPortError::RefOverflow)?;
        Ok(())
    }

    /// Releases one `send` right; reaps the slot once all rights drop to zero.
    pub fn dealloc_send(&mut self, port: usize) -> Result<bool, MachPortError> {
        let slot = self.slots.get_mut(port).ok_or(MachPortError::InvalidPort)?;
        if !slot.live {
            return Err(MachPortError::InvalidPort);
        }
        if slot.send_refs == 0 {
            return Err(MachPortError::RefUnderflow);
        }
        slot.send_refs -= 1;
        if slot.total_refs() == 0 {
            *slot = MachPortSlot::EMPTY;
        }
        Ok(slot.live)
    }

    /// Transfers one `send` right atomically between two live ports.
    pub fn move_send_right(&mut self, from: usize, to: usize) -> Result<(), MachPortError> {
        if from == to {
            let slot = self.slots.get(from).ok_or(MachPortError::InvalidPort)?;
            if !slot.live || slot.send_refs == 0 {
                return Err(MachPortError::NoRightToTransfer);
            }
            return Ok(());
        }
        if from >= N || to >= N || !self.slots[from].live || !self.slots[to].live {
            return Err(MachPortError::InvalidPort);
        }
        if self.slots[from].send_refs == 0 {
            return Err(MachPortError::NoRightToTransfer);
        }
        let new_to = self.slots[to]
            .send_refs
            .checked_add(1)
            .ok_or(MachPortError::RefOverflow)?;
        self.slots[from].send_refs -= 1;
        self.slots[to].send_refs = new_to;
        if self.slots[from].total_refs() == 0 {
            self.slots[from] = MachPortSlot::EMPTY;
        }
        Ok(())
    }

    /// Releases the `receive` right; reaps the slot once all rights drop to zero.
    pub fn destroy_receive(&mut self, port: usize) -> Result<bool, MachPortError> {
        let slot = self.slots.get_mut(port).ok_or(MachPortError::InvalidPort)?;
        if !slot.live || !slot.receive_live {
            return Err(MachPortError::InvalidPort);
        }
        slot.receive_live = false;
        if slot.total_refs() == 0 {
            *slot = MachPortSlot::EMPTY;
        }
        Ok(slot.live)
    }

    /// Returns total live rights across the entire namespace.
    #[must_use]
    pub fn total_live_refs(&self) -> u64 {
        let mut sum = 0u64;
        for s in &self.slots {
            sum += s.total_refs();
        }
        sum
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn darwin_router_kqueue_and_mach_port_conservation() {
        assert_eq!(
            route_darwin_syscall(DARWIN_CLASS_BSD | 4),
            DarwinSyscall::Bsd(4)
        );
        assert_eq!(
            route_darwin_syscall(DARWIN_CLASS_MACH | 31),
            DarwinSyscall::Mach(31)
        );
        assert_eq!(
            route_darwin_syscall(0x0300_0001),
            DarwinSyscall::InvalidClass(0x0300_0000)
        );
        assert_eq!(
            map_kevent_filter(KqueueFilter::Read as i16),
            Some(EventBackend::EpollIn)
        );
        assert_eq!(map_kevent_filter(-99), None);

        let mut tbl: MachPortTable<4> = MachPortTable::new();
        let p0 = tbl.alloc_receive().unwrap();
        let p1 = tbl.alloc_receive().unwrap();
        tbl.make_send(p0).unwrap();
        assert_eq!(tbl.total_live_refs(), 3);
        tbl.move_send_right(p0, p1).unwrap();
        assert_eq!(tbl.total_live_refs(), 3);
        assert!(!tbl.destroy_receive(p0).unwrap());
        assert!(tbl.destroy_receive(p1).unwrap());
        assert!(!tbl.dealloc_send(p1).unwrap());
        assert_eq!(tbl.total_live_refs(), 0);
    }
}
