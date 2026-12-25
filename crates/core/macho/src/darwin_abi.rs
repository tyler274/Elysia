//! Dual-ABI Darwin syscall router (BSD vs Mach traps), `kqueue`/`kevent` filter
//! mapping, bounded Mach port right refcount/transfer conservation, and
//! lock-free generation-tagged Mach port capability revocation (`DAB-288`).

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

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

/// Errors produced by [`MachPortTable`] and [`AtomicMachPortTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachPortError {
    /// No free port slot remained.
    TableFull,
    /// Port index out of bounds or slot is dead.
    InvalidPort,
    /// Right count would overflow `u32` (or `u16` in atomic slots).
    RefOverflow,
    /// Right count is already zero (double release rejected).
    RefUnderflow,
    /// Transfer requires at least one live right.
    NoRightToTransfer,
    /// Capability token generation did not match the live slot (ABA guard).
    StaleGeneration,
    /// Port capability has been permanently revoked for new transfers/copies.
    Revoked,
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

/// Generation-tagged Mach port capability handle preventing ABA reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachPortName {
    /// Slot index inside [`AtomicMachPortTable`].
    pub slot: u32,
    /// Monotonic generation stamped when the slot was allocated.
    pub generation: u16,
}

/// Unpacked representation of one atomic Mach port slot state word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AtomicPortState {
    /// Monotonic generation counter (`0` = never allocated, `u16::MAX` = retired).
    pub generation: u16,
    /// Active `MACH_PORT_RIGHT_SEND` count (`0..=u16::MAX`).
    pub send_refs: u16,
    /// Active `MACH_PORT_RIGHT_SEND_ONCE` count (`0..=u16::MAX`).
    pub send_once_refs: u16,
    /// Slot is currently allocated.
    pub live: bool,
    /// Receive right is currently held.
    pub receive_live: bool,
    /// Terminal revocation latch blocking new mint/copy/move operations.
    pub revoked: bool,
}

const PORT_FLAG_LIVE: u64 = 1u64 << 48;
const PORT_FLAG_RECEIVE: u64 = 1u64 << 49;
const PORT_FLAG_REVOKED: u64 = 1u64 << 50;
/// Internal in-flight `move_send_into` reservation counter stored in bits `51..64`.
/// Reserves destination capacity and pins `live`/`generation` without exposing
/// uncommitted `send_refs` to concurrent `copy_send` or `dealloc_send` callers.
const PORT_PENDING_SHIFT: u32 = 51;
const PORT_PENDING_MASK: u64 = 0x1FFF;
const PORT_PENDING_MAX: u16 = 0x1FFF;

#[inline]
const fn unpack_pending(word: u64) -> u16 {
    ((word >> PORT_PENDING_SHIFT) & PORT_PENDING_MASK) as u16
}

#[inline]
const fn pack_with_pending(st: AtomicPortState, pending: u16) -> u64 {
    st.pack() | (((pending as u64) & PORT_PENDING_MASK) << PORT_PENDING_SHIFT)
}

#[inline]
const fn is_slot_idle(st: AtomicPortState, pending: u16) -> bool {
    st.total_refs() == 0 && pending == 0
}

impl AtomicPortState {
    /// Packs the capability state into a single lock-free `u64` word.
    #[must_use]
    pub const fn pack(self) -> u64 {
        let mut w = (self.generation as u64)
            | ((self.send_refs as u64) << 16)
            | ((self.send_once_refs as u64) << 32);
        if self.live {
            w |= PORT_FLAG_LIVE;
        }
        if self.receive_live {
            w |= PORT_FLAG_RECEIVE;
        }
        if self.revoked {
            w |= PORT_FLAG_REVOKED;
        }
        w
    }

    /// Unpacks a `u64` slot word into [`AtomicPortState`].
    #[must_use]
    pub const fn unpack(word: u64) -> Self {
        Self {
            generation: (word & 0xFFFF) as u16,
            send_refs: ((word >> 16) & 0xFFFF) as u16,
            send_once_refs: ((word >> 32) & 0xFFFF) as u16,
            live: (word & PORT_FLAG_LIVE) != 0,
            receive_live: (word & PORT_FLAG_RECEIVE) != 0,
            revoked: (word & PORT_FLAG_REVOKED) != 0,
        }
    }

    /// Returns total live rights (`send + send_once + receive`).
    #[must_use]
    pub const fn total_refs(self) -> u64 {
        (self.send_refs as u64)
            + (self.send_once_refs as u64)
            + if self.receive_live { 1 } else { 0 }
    }
}

/// Lock-free, fixed-capacity Mach port capability table with generation-tagged
/// port names, `COPY_SEND`, `MOVE_SEND`, and permanent revocation.
pub struct AtomicMachPortTable<const N: usize> {
    slots: [AtomicU64; N],
}

impl<const N: usize> Default for AtomicMachPortTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> AtomicMachPortTable<N> {
    /// Creates an empty lock-free Mach port namespace.
    #[must_use]
    pub fn new() -> Self {
        Self {
            slots: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Allocates a free slot holding one `receive` right and returns its
    /// generation-tagged [`MachPortName`]. Slots reaching `generation == u16::MAX`
    /// stay permanently retired to prevent ABA handle forgery.
    pub fn alloc_receive(&self) -> Result<MachPortName, MachPortError> {
        let mut i = 0;
        while i < N {
            let slot = &self.slots[i];
            let mut cur = slot.load(Ordering::Acquire);
            loop {
                let st = AtomicPortState::unpack(cur);
                if st.live || st.generation == u16::MAX {
                    break;
                }
                let next_gen = st.generation + 1;
                let next = AtomicPortState {
                    generation: next_gen,
                    send_refs: 0,
                    send_once_refs: 0,
                    live: true,
                    receive_live: true,
                    revoked: false,
                }
                .pack();
                match slot.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
                    Ok(_) => {
                        return Ok(MachPortName {
                            slot: i as u32,
                            generation: next_gen,
                        });
                    }
                    Err(actual) => cur = actual,
                }
            }
            i += 1;
        }
        Err(MachPortError::TableFull)
    }

    /// Mints one `send` right from a live, unrevoked port holding `receive`.
    pub fn make_send(&self, name: MachPortName) -> Result<(), MachPortError> {
        let slot = self
            .slots
            .get(name.slot as usize)
            .ok_or(MachPortError::InvalidPort)?;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            let mut st = AtomicPortState::unpack(cur);
            let pending = unpack_pending(cur);
            if !st.live {
                return Err(MachPortError::InvalidPort);
            }
            if st.generation != name.generation {
                return Err(MachPortError::StaleGeneration);
            }
            if st.revoked {
                return Err(MachPortError::Revoked);
            }
            if !st.receive_live {
                return Err(MachPortError::InvalidPort);
            }
            if st
                .send_refs
                .checked_add(pending)
                .and_then(|used| used.checked_add(1))
                .is_none()
            {
                return Err(MachPortError::RefOverflow);
            }
            st.send_refs += 1;
            match slot.compare_exchange_weak(
                cur,
                pack_with_pending(st, pending),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Duplicates an existing `send` right (`MACH_MSG_TYPE_COPY_SEND`).
    pub fn copy_send(&self, name: MachPortName) -> Result<(), MachPortError> {
        let slot = self
            .slots
            .get(name.slot as usize)
            .ok_or(MachPortError::InvalidPort)?;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            let mut st = AtomicPortState::unpack(cur);
            let pending = unpack_pending(cur);
            if !st.live {
                return Err(MachPortError::InvalidPort);
            }
            if st.generation != name.generation {
                return Err(MachPortError::StaleGeneration);
            }
            if st.revoked {
                return Err(MachPortError::Revoked);
            }
            if st.send_refs == 0 {
                return Err(MachPortError::NoRightToTransfer);
            }
            if st
                .send_refs
                .checked_add(pending)
                .and_then(|used| used.checked_add(1))
                .is_none()
            {
                return Err(MachPortError::RefOverflow);
            }
            st.send_refs += 1;
            match slot.compare_exchange_weak(
                cur,
                pack_with_pending(st, pending),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Transfers one `send` right (`MACH_MSG_TYPE_MOVE_SEND`) from `src` to `dst`
    /// using lock-free CAS reservation with exact rollback on failure.
    pub fn move_send_into(
        &self,
        src: MachPortName,
        dst: MachPortName,
    ) -> Result<(), MachPortError> {
        if src.slot == dst.slot {
            if src.generation != dst.generation {
                return Err(MachPortError::StaleGeneration);
            }
            let slot = self
                .slots
                .get(src.slot as usize)
                .ok_or(MachPortError::InvalidPort)?;
            let st = AtomicPortState::unpack(slot.load(Ordering::Acquire));
            if !st.live {
                return Err(MachPortError::InvalidPort);
            }
            if st.generation != src.generation {
                return Err(MachPortError::StaleGeneration);
            }
            if st.revoked {
                return Err(MachPortError::Revoked);
            }
            if st.send_refs == 0 {
                return Err(MachPortError::NoRightToTransfer);
            }
            return Ok(());
        }

        let src_slot = self
            .slots
            .get(src.slot as usize)
            .ok_or(MachPortError::InvalidPort)?;
        let dst_slot = self
            .slots
            .get(dst.slot as usize)
            .ok_or(MachPortError::InvalidPort)?;

        // Fast fail-closed validation on `src` before reserving on `dst`.
        let src_snap = AtomicPortState::unpack(src_slot.load(Ordering::Acquire));
        if !src_snap.live {
            return Err(MachPortError::InvalidPort);
        }
        if src_snap.generation != src.generation {
            return Err(MachPortError::StaleGeneration);
        }
        if src_snap.revoked {
            return Err(MachPortError::Revoked);
        }
        if src_snap.send_refs == 0 {
            return Err(MachPortError::NoRightToTransfer);
        }

        // Step 1: Reserve an internal pending-move slot on `dst` without
        // exposing an uncommitted `send_ref` to concurrent `copy_send` or
        // `dealloc_send`. The pending counter also pins `dst` live so its
        // generation cannot recycle before rollback or commit completes.
        let mut dcur = dst_slot.load(Ordering::Acquire);
        loop {
            let dst_st = AtomicPortState::unpack(dcur);
            let pending = unpack_pending(dcur);
            if !dst_st.live {
                return Err(MachPortError::InvalidPort);
            }
            if dst_st.generation != dst.generation {
                return Err(MachPortError::StaleGeneration);
            }
            if dst_st.revoked {
                return Err(MachPortError::Revoked);
            }
            if pending >= PORT_PENDING_MAX
                || dst_st
                    .send_refs
                    .checked_add(pending)
                    .and_then(|used| used.checked_add(1))
                    .is_none()
            {
                return Err(MachPortError::RefOverflow);
            }
            match dst_slot.compare_exchange_weak(
                dcur,
                pack_with_pending(dst_st, pending + 1),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => dcur = actual,
            }
        }

        // Step 2: Consume -1 send_ref from `src`.
        let mut scur = src_slot.load(Ordering::Acquire);
        let src_err = loop {
            let mut src_st = AtomicPortState::unpack(scur);
            let src_pending = unpack_pending(scur);
            if !src_st.live {
                break Some(MachPortError::InvalidPort);
            }
            if src_st.generation != src.generation {
                break Some(MachPortError::StaleGeneration);
            }
            if src_st.revoked {
                break Some(MachPortError::Revoked);
            }
            if src_st.send_refs == 0 {
                break Some(MachPortError::NoRightToTransfer);
            }
            src_st.send_refs -= 1;
            if is_slot_idle(src_st, src_pending) {
                src_st.live = false;
                src_st.revoked = false;
            }
            match src_slot.compare_exchange_weak(
                scur,
                pack_with_pending(src_st, src_pending),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break None,
                Err(actual) => scur = actual,
            }
        };

        // Step 3: Either release the pending reservation on failure or commit
        // it into a real `send_ref` on success. Commits proceed even if `revoke`
        // raced after Step 1 because the move already reserved capacity and
        // consumed `src`.
        let mut dcur = dst_slot.load(Ordering::Acquire);
        loop {
            let mut dst_st = AtomicPortState::unpack(dcur);
            let pending = unpack_pending(dcur);
            debug_assert!(dst_st.live && dst_st.generation == dst.generation && pending > 0);
            let next_pending = pending - 1;
            if src_err.is_none() {
                dst_st.send_refs += 1;
            } else if is_slot_idle(dst_st, next_pending) {
                dst_st.live = false;
                dst_st.revoked = false;
            }
            match dst_slot.compare_exchange_weak(
                dcur,
                pack_with_pending(dst_st, next_pending),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => dcur = actual,
            }
        }

        if let Some(err) = src_err {
            return Err(err);
        }
        Ok(())
    }

    /// Permanently revokes a live port name so future `make_send`, `copy_send`,
    /// and `move_send_into` operations fail closed with [`MachPortError::Revoked`].
    /// Existing holders may still call `dealloc_send` / `destroy_receive` to drain.
    pub fn revoke(&self, name: MachPortName) -> Result<(), MachPortError> {
        let slot = self
            .slots
            .get(name.slot as usize)
            .ok_or(MachPortError::InvalidPort)?;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            let mut st = AtomicPortState::unpack(cur);
            let pending = unpack_pending(cur);
            if !st.live {
                return Err(MachPortError::InvalidPort);
            }
            if st.generation != name.generation {
                return Err(MachPortError::StaleGeneration);
            }
            if st.revoked {
                return Ok(());
            }
            st.revoked = true;
            match slot.compare_exchange_weak(
                cur,
                pack_with_pending(st, pending),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases one `send` right; clears `live`/`revoked` once `total_refs == 0`
    /// while preserving `generation` so future allocations receive a new token.
    pub fn dealloc_send(&self, name: MachPortName) -> Result<bool, MachPortError> {
        let slot = self
            .slots
            .get(name.slot as usize)
            .ok_or(MachPortError::InvalidPort)?;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            let mut st = AtomicPortState::unpack(cur);
            let pending = unpack_pending(cur);
            if !st.live {
                return Err(MachPortError::InvalidPort);
            }
            if st.generation != name.generation {
                return Err(MachPortError::StaleGeneration);
            }
            if st.send_refs == 0 {
                return Err(MachPortError::RefUnderflow);
            }
            st.send_refs -= 1;
            let still_live = !is_slot_idle(st, pending);
            if !still_live {
                st.live = false;
                st.revoked = false;
            }
            match slot.compare_exchange_weak(
                cur,
                pack_with_pending(st, pending),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(still_live),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases the `receive` right; clears `live`/`revoked` once `total_refs == 0`.
    pub fn destroy_receive(&self, name: MachPortName) -> Result<bool, MachPortError> {
        let slot = self
            .slots
            .get(name.slot as usize)
            .ok_or(MachPortError::InvalidPort)?;
        let mut cur = slot.load(Ordering::Acquire);
        loop {
            let mut st = AtomicPortState::unpack(cur);
            let pending = unpack_pending(cur);
            if !st.live {
                return Err(MachPortError::InvalidPort);
            }
            if st.generation != name.generation {
                return Err(MachPortError::StaleGeneration);
            }
            if !st.receive_live {
                return Err(MachPortError::InvalidPort);
            }
            st.receive_live = false;
            let still_live = !is_slot_idle(st, pending);
            if !still_live {
                st.live = false;
                st.revoked = false;
            }
            match slot.compare_exchange_weak(
                cur,
                pack_with_pending(st, pending),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(still_live),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Reads the current unpacked state of `slot` if in bounds.
    #[must_use]
    pub fn snapshot(&self, slot: usize) -> Option<AtomicPortState> {
        self.slots
            .get(slot)
            .map(|a| AtomicPortState::unpack(a.load(Ordering::Acquire)))
    }

    /// Returns total live rights observed across the namespace.
    #[must_use]
    pub fn total_live_refs(&self) -> u64 {
        let mut sum = 0u64;
        for s in &self.slots {
            sum += AtomicPortState::unpack(s.load(Ordering::Acquire)).total_refs();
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
