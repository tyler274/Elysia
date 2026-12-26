//! Pure-safe `#![no_std]` hot-swap control plane providing `sysfs`/udev netlink
//! event framing, bounded event queueing, path/subsystem validation, an
//! absorbing fault state machine, and a lock-free quiesce fence (`DAB-1431`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

/// Maximum queued hot-swap control events (`CWE-400`).
pub const MAX_HOTSWAP_EVENTS: usize = 64;
/// Maximum `devpath` length in bytes.
pub const MAX_DEVPATH_LEN: usize = 128;
/// Maximum `subsystem` token length in bytes.
pub const MAX_SUBSYSTEM_LEN: usize = 32;
/// All-ones 32-bit MMIO poison value (`DAB-1213`).
pub const POISON_U32: u32 = 0xFFFF_FFFF;
/// All-ones 64-bit MMIO poison value (`DAB-1213`).
pub const POISON_U64: u64 = 0xFFFF_FFFF_FFFF_FFFF;
/// Absorbing fault bit inside [`AtomicHotswapFence`].
pub const FENCE_FAULTED_BIT: u64 = 1u64 << 63;
/// Epoch mask inside [`AtomicHotswapFence`].
pub const FENCE_EPOCH_MASK: u64 = !FENCE_FAULTED_BIT;

/// Uevent action emitted over the hot-swap netlink control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HotswapAction {
    /// Device or CPU added.
    Add = 0,
    /// Device or CPU removed.
    Remove = 1,
    /// Resource taken offline.
    Offline = 2,
    /// Resource brought online.
    Online = 3,
    /// Quiesce initiated prior to offline/remove.
    Quiesce = 4,
    /// Attribute or link-state change notification.
    Change = 5,
}

impl HotswapAction {
    /// Wire-format Linux uevent `ACTION=` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
            Self::Offline => "offline",
            Self::Online => "online",
            Self::Quiesce => "quiesce",
            Self::Change => "change",
        }
    }
}

/// Lifecycle phase of a hot-swappable device or CPU slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HotswapPhase {
    /// Slot is unoccupied/removed.
    Idle = 0,
    /// Draining active queues, DMA, IRQs, or runqueue tasks.
    Quiescing = 1,
    /// Quiesced and safe to detach or power down.
    Offline = 2,
    /// Teardown in progress.
    Removing = 3,
    /// Active and serving requests.
    Online = 4,
    /// Terminal faulted state (absorbing; requires explicit platform reset).
    Faulted = 5,
}

/// Pure scalar validation error returned by `elysia-hotswap-ctrl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotswapCtrlError {
    /// Invalid lifecycle transition.
    InvalidTransition,
    /// Invalid or malicious `devpath`.
    InvalidDevpath,
    /// Invalid or malicious `subsystem`.
    InvalidSubsystem,
    /// Non-monotonic, zero, or poison sequence number.
    InvalidSequence,
    /// MMIO all-ones poison value observed (`DAB-1213`).
    PoisonValue,
    /// Fence has entered the absorbing faulted state.
    FenceFaulted,
}

/// Pure scalar transition check matching `formal/verus/w83d_hotswap_ctrl_perf.rs`.
///
/// `Faulted` (`5`) is strictly absorbing; unknown phase tags always fail closed.
#[must_use]
pub const fn is_valid_hotswap_transition(cur: u8, next: u8) -> bool {
    if cur > HotswapPhase::Faulted as u8 || next > HotswapPhase::Faulted as u8 {
        return false;
    }
    if cur == HotswapPhase::Faulted as u8 {
        return false;
    }
    if next == HotswapPhase::Faulted as u8 {
        return true;
    }
    matches!(
        (cur, next),
        (0, 1 | 4) | (1, 2 | 4) | (2, 3 | 4) | (3, 0) | (4, 1 | 2)
    )
}

/// Returns `true` if `val` equals the 32-bit all-ones MMIO poison marker.
#[must_use]
pub const fn is_poison_mmio_u32(val: u32) -> bool {
    val == POISON_U32
}

/// Returns `true` if `val` equals the 64-bit all-ones MMIO poison marker.
#[must_use]
pub const fn is_poison_mmio_u64(val: u64) -> bool {
    val == POISON_U64
}

/// Validates a `sysfs` subsystem token (`[A-Za-z0-9._-]`, non-empty, `<= max_len`).
#[must_use]
pub const fn validate_subsystem_bytes(bytes: &[u8], max_len: usize) -> bool {
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        let ok = b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.';
        if !ok {
            return false;
        }
        i += 1;
    }
    // Reject "." and ".." traversal tokens.
    if bytes.len() == 1 && bytes[0] == b'.' {
        return false;
    }
    if bytes.len() == 2 && bytes[0] == b'.' && bytes[1] == b'.' {
        return false;
    }
    true
}

/// Validates a Linux uevent `devpath` (starts with `/`, `<= MAX_DEVPATH_LEN`,
/// rejects NUL, whitespace, control bytes, `//`, `.`, and `..` segments).
#[must_use]
pub const fn validate_devpath_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes.len() > MAX_DEVPATH_LEN || bytes[0] != b'/' {
        return false;
    }
    if bytes[bytes.len() - 1] == b'/' {
        return false;
    }
    let mut i = 1;
    let mut seg_start = 1;
    while i <= bytes.len() {
        let at_end = i == bytes.len();
        let is_sep = !at_end && bytes[i] == b'/';
        if is_sep || at_end {
            let seg_len = i - seg_start;
            if seg_len == 0 {
                return false;
            }
            if seg_len == 1 && bytes[seg_start] == b'.' {
                return false;
            }
            if seg_len == 2 && bytes[seg_start] == b'.' && bytes[seg_start + 1] == b'.' {
                return false;
            }
            seg_start = i + 1;
        } else {
            let b = bytes[i];
            let ok = b.is_ascii_alphanumeric()
                || b == b'_'
                || b == b'-'
                || b == b'.'
                || b == b':'
                || b == b'@';
            if !ok {
                return false;
            }
        }
        i += 1;
    }
    true
}

/// One validated hot-swap control event ready for `sysfs`/udev netlink export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotswapEvent {
    /// Strictly monotonic event sequence number (`1..u64::MAX`).
    pub seq: u64,
    /// Action verb.
    pub action: HotswapAction,
    /// Validated `sysfs` subsystem name (e.g. `"cpu"`, `"pci"`, `"nvme"`).
    pub subsystem: String,
    /// Validated `devpath` (e.g. `"/devices/pci0000:00/0000:00:01.0"`).
    pub devpath: String,
    /// Measured quiesce latency in microseconds.
    pub quiesce_us: u64,
}

impl HotswapEvent {
    /// Constructs a validated [`HotswapEvent`], failing closed on poison or
    /// malformed paths/subsystems.
    pub fn try_new(
        seq: u64,
        action: HotswapAction,
        subsystem: &str,
        devpath: &str,
        quiesce_us: u64,
    ) -> Result<Self, HotswapCtrlError> {
        if seq == 0 || is_poison_mmio_u64(seq) {
            return Err(HotswapCtrlError::InvalidSequence);
        }
        if is_poison_mmio_u64(quiesce_us) {
            return Err(HotswapCtrlError::PoisonValue);
        }
        if !validate_subsystem_bytes(subsystem.as_bytes(), MAX_SUBSYSTEM_LEN) {
            return Err(HotswapCtrlError::InvalidSubsystem);
        }
        if !validate_devpath_bytes(devpath.as_bytes()) {
            return Err(HotswapCtrlError::InvalidDevpath);
        }
        Ok(Self {
            seq,
            action,
            subsystem: String::from(subsystem),
            devpath: String::from(devpath),
            quiesce_us,
        })
    }

    /// Encodes the event as a NUL-delimited Linux uevent netlink frame.
    #[must_use]
    pub fn encode_uevent_frame(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.subsystem.len() + self.devpath.len());
        out.extend_from_slice(b"ACTION=");
        out.extend_from_slice(self.action.as_str().as_bytes());
        out.push(0);
        out.extend_from_slice(b"DEVPATH=");
        out.extend_from_slice(self.devpath.as_bytes());
        out.push(0);
        out.extend_from_slice(b"SUBSYSTEM=");
        out.extend_from_slice(self.subsystem.as_bytes());
        out.push(0);
        out.extend_from_slice(format!("SEQNUM={}", self.seq).as_bytes());
        out.push(0);
        out.extend_from_slice(format!("QUIESCE_US={}", self.quiesce_us).as_bytes());
        out.push(0);
        out
    }
}

/// Bounded FIFO queue holding hot-swap events with strictly monotonic `seq`.
#[derive(Clone, Debug, Default)]
pub struct HotswapEventQueue {
    events: VecDeque<HotswapEvent>,
    last_seq: u64,
    dropped: u64,
}

impl HotswapEventQueue {
    /// Creates an empty queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events: VecDeque::new(),
            last_seq: 0,
            dropped: 0,
        }
    }

    /// Number of currently queued events (`<= MAX_HOTSWAP_EVENTS`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    /// True if no events are currently queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Number of events evicted due to capacity saturation.
    #[must_use]
    pub const fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Enqueues an event if `event.seq > last_seq`; evicts oldest at capacity.
    pub fn push(&mut self, event: HotswapEvent) -> Result<(), HotswapCtrlError> {
        if event.seq == 0 || is_poison_mmio_u64(event.seq) || event.seq <= self.last_seq {
            return Err(HotswapCtrlError::InvalidSequence);
        }
        if self.events.len() >= MAX_HOTSWAP_EVENTS {
            let _ = self.events.pop_front();
            self.dropped = self.dropped.saturating_add(1);
        }
        self.last_seq = event.seq;
        self.events.push_back(event);
        Ok(())
    }

    /// Pops the oldest event in FIFO order.
    pub fn pop(&mut self) -> Option<HotswapEvent> {
        self.events.pop_front()
    }
}

/// Lock-free epoch-tagged hot-swap quiesce fence with absorbing fault bit.
pub struct AtomicHotswapFence {
    word: AtomicU64,
}

impl Default for AtomicHotswapFence {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicHotswapFence {
    /// Initializes an unfaulted fence at epoch `0`.
    #[must_use]
    pub fn new() -> Self {
        Self {
            word: AtomicU64::new(0),
        }
    }

    /// Returns `(epoch, faulted)`.
    #[must_use]
    pub fn load(&self) -> (u64, bool) {
        let w = self.word.load(Ordering::Acquire);
        (w & FENCE_EPOCH_MASK, (w & FENCE_FAULTED_BIT) != 0)
    }

    /// Advances the quiesce epoch monotonically unless faulted or saturated.
    pub fn advance_epoch(&self) -> Result<u64, HotswapCtrlError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & FENCE_FAULTED_BIT) != 0 {
                return Err(HotswapCtrlError::FenceFaulted);
            }
            let epoch = cur & FENCE_EPOCH_MASK;
            let next_epoch = epoch
                .checked_add(1)
                .ok_or(HotswapCtrlError::InvalidSequence)?;
            if next_epoch > FENCE_EPOCH_MASK {
                return Err(HotswapCtrlError::InvalidSequence);
            }
            match self.word.compare_exchange_weak(
                cur,
                next_epoch,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(next_epoch),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Trips the absorbing fault bit while preserving the observed epoch.
    pub fn trip_fault(&self) {
        let _ = self.word.fetch_or(FENCE_FAULTED_BIT, Ordering::AcqRel);
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn phase_transitions_and_fault_absorption() {
        assert!(is_valid_hotswap_transition(
            HotswapPhase::Idle as u8,
            HotswapPhase::Online as u8
        ));
        assert!(is_valid_hotswap_transition(
            HotswapPhase::Online as u8,
            HotswapPhase::Quiescing as u8
        ));
        assert!(is_valid_hotswap_transition(
            HotswapPhase::Quiescing as u8,
            HotswapPhase::Offline as u8
        ));
        assert!(is_valid_hotswap_transition(
            HotswapPhase::Offline as u8,
            HotswapPhase::Removing as u8
        ));
        assert!(is_valid_hotswap_transition(
            HotswapPhase::Removing as u8,
            HotswapPhase::Idle as u8
        ));
        // Faulted is strictly absorbing.
        for next in 0..=6u8 {
            assert!(!is_valid_hotswap_transition(
                HotswapPhase::Faulted as u8,
                next
            ));
        }
        assert!(!is_valid_hotswap_transition(
            HotswapPhase::Idle as u8,
            HotswapPhase::Removing as u8
        ));
    }

    #[test]
    fn validates_paths_subsystems_uevent_framing_and_queue_bounds() {
        assert_eq!(
            HotswapEvent::try_new(0, HotswapAction::Add, "pci", "/devices/pci0", 12),
            Err(HotswapCtrlError::InvalidSequence)
        );
        assert_eq!(
            HotswapEvent::try_new(u64::MAX, HotswapAction::Add, "pci", "/devices/pci0", 12),
            Err(HotswapCtrlError::InvalidSequence)
        );
        assert_eq!(
            HotswapEvent::try_new(1, HotswapAction::Add, "pci", "/devices/pci0", u64::MAX),
            Err(HotswapCtrlError::PoisonValue)
        );
        assert_eq!(
            HotswapEvent::try_new(1, HotswapAction::Add, "..", "/devices/pci0", 12),
            Err(HotswapCtrlError::InvalidSubsystem)
        );
        for bad in [
            "",
            "devices/pci0",
            "/devices/../etc",
            "/devices//pci0",
            "/devices/pci0/",
            "/devices/pci0\0bad",
            "/devices/pci 0",
        ] {
            assert_eq!(
                HotswapEvent::try_new(1, HotswapAction::Add, "pci", bad, 12),
                Err(HotswapCtrlError::InvalidDevpath),
                "expected reject for {bad:?}"
            );
        }

        let mut q = HotswapEventQueue::new();
        for seq in 1..=(MAX_HOTSWAP_EVENTS as u64 + 5) {
            let ev = HotswapEvent::try_new(
                seq,
                HotswapAction::Quiesce,
                "pci",
                "/devices/pci0000:00/0000:00:01.0",
                125,
            )
            .unwrap();
            if seq == 1 {
                let frame = ev.encode_uevent_frame();
                assert!(frame.starts_with(b"ACTION=quiesce\0DEVPATH=/devices/pci0000:00/0000:00:01.0\0SUBSYSTEM=pci\0SEQNUM=1\0QUIESCE_US=125\0"));
            }
            q.push(ev).unwrap();
        }
        assert_eq!(q.len(), MAX_HOTSWAP_EVENTS);
        assert_eq!(q.dropped(), 5);
        assert_eq!(
            q.push(
                HotswapEvent::try_new(5, HotswapAction::Add, "pci", "/devices/pci0", 1).unwrap()
            ),
            Err(HotswapCtrlError::InvalidSequence)
        );
    }

    #[test]
    fn fence_advances_and_fault_absorbs() {
        let fence = AtomicHotswapFence::new();
        assert_eq!(fence.load(), (0, false));
        assert_eq!(fence.advance_epoch(), Ok(1));
        assert_eq!(fence.advance_epoch(), Ok(2));
        fence.trip_fault();
        assert_eq!(fence.load(), (2, true));
        assert_eq!(fence.advance_epoch(), Err(HotswapCtrlError::FenceFaulted));
    }
}
