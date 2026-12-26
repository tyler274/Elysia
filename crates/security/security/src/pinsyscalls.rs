//! Pure-safe `#![no_std]` OpenBSD-style syscall-origin pinning (`pinsyscalls`)
//! and `MAP_STACK` stack-pivot enforcement policies (`M7.9c.2`).
//!
//! This module provides two independent, fail-closed policy state machines:
//! - [`PinSyscallsTable`]: opt-in table mapping syscall numbers to authorized
//!   user instruction-pointer (`RIP`) ranges with monotonic lock-once sealing.
//!   When enabled, any syscall issued from an unauthorized `RIP` (or an
//!   unpinned syscall number) returns [`PinDecision::DenySigAbrt`] (`SIGABRT`).
//! - [`MapStackPolicy`]: tracks `MAP_STACK`-flagged guarded stack VMAs
//!   (excluding guard pages from usable bounds) plus an optional `sigaltstack`
//!   also flagged `MAP_STACK`, with monotonic enforcement enablement. When
//!   enforced, any user `RSP` or signal-frame span outside an active usable
//!   `MAP_STACK` region—or any wrapping/overflowing span—returns
//!   [`StackDecision::DenySigSegv`] (`SIGSEGV`).
//!
//! Policy evaluation only; live syscall-entry / signal-delivery hooks, ELF
//! `PT_OPENBSD_SYSCALLS` loading, and `mmap(MAP_STACK)` VMA tracking are wired
//! separately in the kernel runtime.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

use crate::uaccess::{USER_VA_MAX, is_canonical_user_va};

/// POSIX `SIGABRT` signal number delivered on syscall-origin pin violations.
pub const SIGABRT: u32 = 6;
/// POSIX `SIGSEGV` signal number delivered on `MAP_STACK` pivot violations.
pub const SIGSEGV: u32 = 11;
/// Architectural base page size (4 KiB) used for stack VMA and guard alignment.
pub const PAGE_SIZE: u64 = 4096;
/// Linux x86_64 `MAP_STACK` `mmap(2)` flag bit.
pub const MAP_STACK: u64 = 0x20000;
/// Default inline entry capacity for [`PinSyscallsTable`].
pub const MAX_PIN_ENTRIES: usize = 64;
/// Default inline thread-stack VMA capacity for [`MapStackPolicy`].
pub const MAX_STACK_VMAS: usize = 16;
/// OpenBSD ELF program header type for `pinsyscalls` syscall-origin tables.
pub const PT_OPENBSD_SYSCALLS: u32 = 0x65a3_dde6;
/// Encoded wire size of one OpenBSD `pinsyscalls` record (`offset: u32, sysno: u32`).
pub const OPENBSD_PIN_RECORD_SIZE: usize = 8;
/// Maximum number of OpenBSD `pinsyscalls` records accepted per table load.
pub const MAX_OPENBSD_PIN_RECORDS: usize = 64;
/// Bit in [`AtomicPinSyscallsGate`] enabling `pinsyscalls` origin checking.
pub const PIN_GATE_ENABLED: u8 = 1 << 0;
/// Bit in [`AtomicPinSyscallsGate`] permanently sealing policy mutations.
pub const PIN_GATE_SEALED: u8 = 1 << 1;
/// Bit in [`AtomicPinSyscallsGate`] enabling `MAP_STACK` pivot checking.
pub const PIN_GATE_MAP_STACK: u8 = 1 << 2;

/// Decoded OpenBSD `PT_OPENBSD_SYSCALLS` table entry (`offset: u32, sysno: u32`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenBsdPinRecord {
    /// Byte offset from the ELF load bias (`base_va`) to the `syscall` site.
    pub offset: u32,
    /// Authorized system call number.
    pub sysno: u32,
}

/// Validates and loads an OpenBSD `PT_OPENBSD_SYSCALLS` table (`(offset: u32, sysno: u32)` LE)
/// into `table`.
///
/// Validation is strictly two-phase: every record is decoded, checked for
/// `base_va + offset` overflow and canonical user-space bounds, and checked
/// against remaining capacity before any entry is inserted into `table`.
/// If any record fails validation, `table` is left completely unmodified.
pub fn parse_openbsd_pinsyscalls<const N: usize>(
    buf: &[u8],
    base_va: u64,
    table: &mut PinSyscallsTable<N>,
) -> Result<usize, PinError> {
    if table.is_sealed() {
        return Err(PinError::Sealed);
    }
    if !is_canonical_user_va(base_va) {
        return Err(PinError::InvalidRange);
    }
    if buf.is_empty() || !buf.len().is_multiple_of(OPENBSD_PIN_RECORD_SIZE) {
        return Err(PinError::InvalidRange);
    }
    let count = buf.len() / OPENBSD_PIN_RECORD_SIZE;
    if count > MAX_OPENBSD_PIN_RECORDS {
        return Err(PinError::InvalidRange);
    }

    // Phase 1: validate every record and count net new entries before mutating `table`.
    let mut new_entries = 0usize;
    let mut i = 0usize;
    while i < count {
        let off = i * OPENBSD_PIN_RECORD_SIZE;
        let rec_offset = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let rec_sysno =
            u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let rip = base_va
            .checked_add(rec_offset as u64)
            .ok_or(PinError::InvalidRange)?;
        let range = RipRange::single(rip)?;
        let entry = PinEntry {
            syscall_nr: rec_sysno,
            range,
        };

        let mut already = false;
        let mut t = 0usize;
        while t < table.len {
            if table.entries[t] == Some(entry) {
                already = true;
                break;
            }
            t += 1;
        }
        if !already {
            let mut j = 0usize;
            while j < i {
                let prev_off = j * OPENBSD_PIN_RECORD_SIZE;
                let prev_offset = u32::from_le_bytes([
                    buf[prev_off],
                    buf[prev_off + 1],
                    buf[prev_off + 2],
                    buf[prev_off + 3],
                ]);
                let prev_sysno = u32::from_le_bytes([
                    buf[prev_off + 4],
                    buf[prev_off + 5],
                    buf[prev_off + 6],
                    buf[prev_off + 7],
                ]);
                if prev_offset == rec_offset && prev_sysno == rec_sysno {
                    already = true;
                    break;
                }
                j += 1;
            }
        }
        if !already {
            new_entries += 1;
        }
        i += 1;
    }

    if table.len.saturating_add(new_entries) > N {
        return Err(PinError::TableFull);
    }

    // Phase 2: commit validated records (cannot fail).
    let mut k = 0usize;
    while k < count {
        let off = k * OPENBSD_PIN_RECORD_SIZE;
        let rec_offset = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let rec_sysno =
            u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let rip = base_va + (rec_offset as u64);
        table.add_pin(rec_sysno, rip)?;
        k += 1;
    }
    Ok(count)
}

/// Single-word lock-free monotonic gate tracking `pinsyscalls` enablement,
/// `MAP_STACK` enforcement, and permanent lock-once sealing.
#[derive(Debug)]
pub struct AtomicPinSyscallsGate {
    bits: AtomicU8,
}

impl Default for AtomicPinSyscallsGate {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicPinSyscallsGate {
    /// Creates an unarmed, unsealed gate.
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    /// Creates an unarmed, unsealed gate under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            bits: AtomicU8::new(0),
        }
    }

    fn set_bit_if_unsealed(&self, bit: u8) -> Result<u8, PinError> {
        let mut cur = self.bits.load(Ordering::Acquire);
        loop {
            if (cur & PIN_GATE_SEALED) != 0 {
                return Err(PinError::Sealed);
            }
            let next = cur | bit;
            match self
                .bits
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next),
                Err(obs) => cur = obs,
            }
        }
    }

    /// Enables `pinsyscalls` enforcement if the gate is not yet sealed.
    pub fn enable_pinsyscalls(&self) -> Result<u8, PinError> {
        self.set_bit_if_unsealed(PIN_GATE_ENABLED)
    }

    /// Enables `MAP_STACK` enforcement if the gate is not yet sealed.
    pub fn enable_map_stack(&self) -> Result<u8, PinError> {
        self.set_bit_if_unsealed(PIN_GATE_MAP_STACK)
    }

    /// Permanently seals this gate against further flag mutations.
    pub fn seal(&self) -> u8 {
        self.bits.fetch_or(PIN_GATE_SEALED, Ordering::AcqRel) | PIN_GATE_SEALED
    }

    /// Returns `true` iff `pinsyscalls` origin checking is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        (self.bits.load(Ordering::Acquire) & PIN_GATE_ENABLED) != 0
    }

    /// Returns `true` iff `MAP_STACK` stack-pivot checking is enabled.
    #[must_use]
    pub fn is_map_stack_enforced(&self) -> bool {
        (self.bits.load(Ordering::Acquire) & PIN_GATE_MAP_STACK) != 0
    }

    /// Returns `true` iff the gate has been permanently sealed.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        (self.bits.load(Ordering::Acquire) & PIN_GATE_SEALED) != 0
    }

    /// Returns the raw gate bitmask with `Acquire` ordering.
    #[must_use]
    pub fn raw_bits(&self) -> u8 {
        self.bits.load(Ordering::Acquire)
    }
}

/// Verdict returned by [`PinSyscallsTable::check_syscall`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinDecision {
    /// Syscall origin matched an authorized pin (or table enforcement is disabled).
    Allow,
    /// Syscall origin violated the pinned table; terminate with [`SIGABRT`].
    DenySigAbrt,
}

impl PinDecision {
    /// Returns the POSIX signal number to deliver, or `None` when allowed.
    #[inline]
    pub const fn signal(self) -> Option<u32> {
        match self {
            Self::Allow => None,
            Self::DenySigAbrt => Some(SIGABRT),
        }
    }

    /// Returns `true` iff the syscall is permitted to proceed.
    #[inline]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Opt-in enforcement state of a [`PinSyscallsTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinMode {
    /// Enforcement is inactive; all syscalls return [`PinDecision::Allow`].
    Disabled,
    /// Enforcement is active; every syscall must match an authorized RIP range.
    Enabled,
}

/// Errors returned when constructing or mutating a [`PinSyscallsTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PinError {
    /// The table is sealed and cannot be modified, widened, enabled, or disabled.
    Sealed,
    /// Zero-length, overflowing, null, kernel, or non-canonical RIP range.
    InvalidRange,
    /// The fixed-capacity pin table is full.
    TableFull,
    /// No matching pin entry was found for removal.
    NotFound,
}

/// Validated non-empty, non-overflowing canonical user instruction-pointer range
/// `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RipRange {
    start: u64,
    end: u64,
}

impl RipRange {
    /// Builds a validated `[start, start + len)` range in canonical user space.
    ///
    /// Rejects `len == 0`, `u64` overflow, null, kernel, and non-canonical
    /// addresses with [`PinError::InvalidRange`].
    #[inline]
    pub const fn new(start: u64, len: u64) -> Result<Self, PinError> {
        if len == 0 || !is_canonical_user_va(start) {
            return Err(PinError::InvalidRange);
        }
        let Some(end) = start.checked_add(len) else {
            return Err(PinError::InvalidRange);
        };
        if end > USER_VA_MAX {
            return Err(PinError::InvalidRange);
        }
        Ok(Self { start, end })
    }

    /// Builds a single-address stub range `[rip, rip + 1)`.
    #[inline]
    pub const fn single(rip: u64) -> Result<Self, PinError> {
        Self::new(rip, 1)
    }

    /// Builds a validated `[start, end)` range from explicit inclusive/exclusive bounds.
    #[inline]
    pub const fn from_bounds(start: u64, end: u64) -> Result<Self, PinError> {
        if end <= start || !is_canonical_user_va(start) || end > USER_VA_MAX {
            return Err(PinError::InvalidRange);
        }
        Ok(Self { start, end })
    }

    /// Inclusive start address of the authorized RIP range.
    #[inline]
    pub const fn start(self) -> u64 {
        self.start
    }

    /// Exclusive end address of the authorized RIP range.
    #[inline]
    pub const fn end(self) -> u64 {
        self.end
    }

    /// Byte length of the authorized RIP range (`end - start`).
    #[inline]
    pub const fn len(self) -> u64 {
        self.end - self.start
    }

    /// Returns `true` if the range is empty (always `false` for validated ranges).
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    /// Overflow-free membership test: `start <= rip && rip < end`.
    #[inline]
    pub const fn contains(self, rip: u64) -> bool {
        rip >= self.start && rip < self.end
    }
}

/// One authorized `(syscall_nr -> RIP range)` entry in a [`PinSyscallsTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinEntry {
    /// Allowed syscall number.
    pub syscall_nr: u32,
    /// Authorized canonical user RIP range `[start, end)`.
    pub range: RipRange,
}

/// Fixed-capacity OpenBSD-style syscall-origin pinning table.
///
/// Multiple authorized call sites may be registered for the same syscall number
/// (for example, both a libc stub and a vDSO/`rt_sigreturn` trampoline).
/// Calling [`Self::seal`] is monotonic and lock-once: once sealed, every
/// mutating operation (adding, removing, clearing, widening, enabling, or
/// disabling) fails unconditionally with [`PinError::Sealed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinSyscallsTable<const N: usize = MAX_PIN_ENTRIES> {
    entries: [Option<PinEntry>; N],
    len: usize,
    mode: PinMode,
    sealed: bool,
}

impl PinSyscallsTable<MAX_PIN_ENTRIES> {
    /// Creates an empty, disabled, unsealed table with default capacity
    /// [`MAX_PIN_ENTRIES`].
    #[inline]
    pub const fn new() -> Self {
        Self::empty()
    }
}

impl Default for PinSyscallsTable<MAX_PIN_ENTRIES> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> PinSyscallsTable<N> {
    /// Creates an empty, disabled, unsealed table with capacity `N`.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            entries: [None; N],
            len: 0,
            mode: PinMode::Disabled,
            sealed: false,
        }
    }

    /// Returns the current opt-in enforcement mode.
    #[inline]
    pub const fn mode(&self) -> PinMode {
        self.mode
    }

    /// Returns `true` iff enforcement is currently [`PinMode::Enabled`].
    #[inline]
    pub const fn is_enabled(&self) -> bool {
        matches!(self.mode, PinMode::Enabled)
    }

    /// Returns `true` iff the table has been permanently sealed.
    #[inline]
    pub const fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Returns the number of registered pin entries.
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no pin entries are registered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Enables syscall-origin enforcement.
    ///
    /// Fails with [`PinError::Sealed`] once [`Self::seal`] has been called.
    pub fn enable(&mut self) -> Result<(), PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        self.mode = PinMode::Enabled;
        Ok(())
    }

    /// Disables syscall-origin enforcement.
    ///
    /// Fails with [`PinError::Sealed`] once [`Self::seal`] has been called.
    pub fn disable(&mut self) -> Result<(), PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        self.mode = PinMode::Disabled;
        Ok(())
    }

    /// Permanently seals this table.
    ///
    /// Sealing is monotonic and idempotent: it can never be undone, and every
    /// subsequent mutation attempt fails with [`PinError::Sealed`].
    #[inline]
    pub fn seal(&mut self) {
        self.sealed = true;
    }

    /// Registers an authorized single-RIP stub `[rip, rip + 1)` for `syscall_nr`.
    pub fn add_pin(&mut self, syscall_nr: u32, rip: u64) -> Result<(), PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        let range = RipRange::single(rip)?;
        self.add_rip_range(syscall_nr, range)
    }

    /// Registers an authorized RIP range `[start, start + len)` for `syscall_nr`.
    pub fn add_range(&mut self, syscall_nr: u32, start: u64, len: u64) -> Result<(), PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        let range = RipRange::new(start, len)?;
        self.add_rip_range(syscall_nr, range)
    }

    /// Registers a pre-validated [`RipRange`] for `syscall_nr`.
    ///
    /// Exact duplicate `(syscall_nr, range)` entries are idempotent while the
    /// table is unsealed. Once sealed, every call fails unconditionally with
    /// [`PinError::Sealed`].
    pub fn add_rip_range(&mut self, syscall_nr: u32, range: RipRange) -> Result<(), PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        let entry = PinEntry { syscall_nr, range };
        let mut idx = 0usize;
        while idx < self.len {
            if self.entries[idx] == Some(entry) {
                return Ok(());
            }
            idx += 1;
        }
        if self.len >= N {
            return Err(PinError::TableFull);
        }
        self.entries[self.len] = Some(entry);
        self.len += 1;
        Ok(())
    }

    /// Removes the exact `(syscall_nr, range)` entry.
    ///
    /// Fails with [`PinError::Sealed`] once sealed, or [`PinError::NotFound`]
    /// if the entry is absent.
    pub fn remove_pin(&mut self, syscall_nr: u32, range: RipRange) -> Result<(), PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        let target = PinEntry { syscall_nr, range };
        let mut idx = 0usize;
        while idx < self.len {
            if self.entries[idx] == Some(target) {
                let last = self.len - 1;
                self.entries[idx] = self.entries[last];
                self.entries[last] = None;
                self.len = last;
                return Ok(());
            }
            idx += 1;
        }
        Err(PinError::NotFound)
    }

    /// Removes all pin entries for `syscall_nr`, returning the count removed.
    pub fn remove_syscall(&mut self, syscall_nr: u32) -> Result<usize, PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        let mut idx = 0usize;
        let mut removed = 0usize;
        while idx < self.len {
            if matches!(self.entries[idx], Some(entry) if entry.syscall_nr == syscall_nr) {
                let last = self.len - 1;
                self.entries[idx] = self.entries[last];
                self.entries[last] = None;
                self.len = last;
                removed += 1;
            } else {
                idx += 1;
            }
        }
        if removed == 0 {
            Err(PinError::NotFound)
        } else {
            Ok(removed)
        }
    }

    /// Removes all pin entries while keeping the current enforcement mode.
    ///
    /// Fails with [`PinError::Sealed`] once sealed.
    pub fn clear(&mut self) -> Result<(), PinError> {
        if self.sealed {
            return Err(PinError::Sealed);
        }
        let mut idx = 0usize;
        while idx < self.len {
            self.entries[idx] = None;
            idx += 1;
        }
        self.len = 0;
        Ok(())
    }

    /// Returns `true` if at least one authorized RIP range is registered for `syscall_nr`.
    pub fn is_pinned(&self, syscall_nr: u32) -> bool {
        let mut idx = 0usize;
        while idx < self.len {
            if matches!(self.entries[idx], Some(entry) if entry.syscall_nr == syscall_nr) {
                return true;
            }
            idx += 1;
        }
        false
    }

    /// Returns the number of authorized RIP ranges registered for `syscall_nr`.
    pub fn pin_count_for(&self, syscall_nr: u32) -> usize {
        let mut idx = 0usize;
        let mut count = 0usize;
        while idx < self.len {
            if matches!(self.entries[idx], Some(entry) if entry.syscall_nr == syscall_nr) {
                count += 1;
            }
            idx += 1;
        }
        count
    }

    /// Checks whether issuing `syscall_nr` from user instruction pointer `rip`
    /// is authorized.
    ///
    /// - When [`PinMode::Disabled`], returns [`PinDecision::Allow`].
    /// - When [`PinMode::Enabled`], returns [`PinDecision::Allow`] iff `rip` is
    ///   a canonical user VA and matches an active `(syscall_nr, range)` entry;
    ///   otherwise (including unpinned syscall numbers and non-canonical RIPs)
    ///   returns [`PinDecision::DenySigAbrt`].
    pub fn check_syscall(&self, syscall_nr: u32, rip: u64) -> PinDecision {
        if !matches!(self.mode, PinMode::Enabled) {
            return PinDecision::Allow;
        }
        if !is_canonical_user_va(rip) {
            return PinDecision::DenySigAbrt;
        }
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(entry) = self.entries[idx]
                && entry.syscall_nr == syscall_nr
                && entry.range.contains(rip)
            {
                return PinDecision::Allow;
            }
            idx += 1;
        }
        PinDecision::DenySigAbrt
    }
}

/// Verdict returned by [`MapStackPolicy`] stack-pivot checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackDecision {
    /// Stack pointer or signal frame lies within an active usable `MAP_STACK`
    /// region (or enforcement is disabled).
    Allow,
    /// Stack pivot, guard-page hit, unmapped stack, or overflowing/wrapping span;
    /// deliver [`SIGSEGV`].
    DenySigSegv,
}

impl StackDecision {
    /// Returns the POSIX signal number to deliver, or `None` when allowed.
    #[inline]
    pub const fn signal(self) -> Option<u32> {
        match self {
            Self::Allow => None,
            Self::DenySigSegv => Some(SIGSEGV),
        }
    }

    /// Returns `true` iff the stack check passed.
    #[inline]
    pub const fn is_allow(self) -> bool {
        matches!(self, Self::Allow)
    }
}

/// Kind of `MAP_STACK` region tracked by [`MapStackPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackKind {
    /// Primary process or thread stack VMA.
    ThreadStack,
    /// Alternate signal stack registered via `sigaltstack(2)`.
    SigAltStack,
}

/// Errors returned when validating or mutating a [`MapStackPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StackError {
    /// Mapping lacks the required [`MAP_STACK`] flag.
    MissingMapStackFlag,
    /// Invalid base/length/alignment, guard-page exhaustion, overflow, or
    /// non-canonical user address.
    InvalidRange,
    /// New mapping overlaps an existing stack VMA (including its guard pages).
    Overlaps,
    /// Stack kind does not match the registration call.
    WrongKind,
    /// The fixed-capacity VMA table is full.
    TableFull,
    /// No active mapping matched the requested base address.
    NotFound,
}

/// Validated `MAP_STACK`-flagged guarded stack VMA.
///
/// The full mapping spans `[base, end)`. The low `guard_pages * PAGE_SIZE`
/// bytes `[base, usable_start)` are guard pages and are strictly excluded from
/// usable stack bounds `[usable_start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StackVma {
    base: u64,
    end: u64,
    guard_pages: u64,
    usable_start: u64,
    kind: StackKind,
    flags: u64,
}

impl StackVma {
    /// Constructs a validated `MAP_STACK` VMA with explicit `mmap` flags.
    ///
    /// Rejects mappings without [`MAP_STACK`], unaligned bounds, zero length,
    /// overflow, non-canonical user VAs, or guard pages that leave no usable
    /// stack space.
    #[inline]
    pub const fn new_with_flags(
        base: u64,
        len: u64,
        guard_pages: u64,
        kind: StackKind,
        flags: u64,
    ) -> Result<Self, StackError> {
        if (flags & MAP_STACK) == 0 {
            return Err(StackError::MissingMapStackFlag);
        }
        if len == 0
            || !base.is_multiple_of(PAGE_SIZE)
            || !len.is_multiple_of(PAGE_SIZE)
            || !is_canonical_user_va(base)
        {
            return Err(StackError::InvalidRange);
        }
        let Some(end) = base.checked_add(len) else {
            return Err(StackError::InvalidRange);
        };
        if end > USER_VA_MAX {
            return Err(StackError::InvalidRange);
        }
        let Some(guard_bytes) = guard_pages.checked_mul(PAGE_SIZE) else {
            return Err(StackError::InvalidRange);
        };
        let Some(usable_start) = base.checked_add(guard_bytes) else {
            return Err(StackError::InvalidRange);
        };
        if usable_start >= end {
            return Err(StackError::InvalidRange);
        }
        Ok(Self {
            base,
            end,
            guard_pages,
            usable_start,
            kind,
            flags,
        })
    }

    /// Constructs a validated [`MAP_STACK`]-flagged VMA.
    #[inline]
    pub const fn new(
        base: u64,
        len: u64,
        guard_pages: u64,
        kind: StackKind,
    ) -> Result<Self, StackError> {
        Self::new_with_flags(base, len, guard_pages, kind, MAP_STACK)
    }

    /// Mapping base address (start of guard region, if `guard_pages > 0`).
    #[inline]
    pub const fn base(self) -> u64 {
        self.base
    }

    /// Exclusive mapping end address.
    #[inline]
    pub const fn end(self) -> u64 {
        self.end
    }

    /// Number of excluded guard pages at the low end of the mapping.
    #[inline]
    pub const fn guard_pages(self) -> u64 {
        self.guard_pages
    }

    /// Inclusive start of usable (non-guard) stack memory.
    #[inline]
    pub const fn usable_start(self) -> u64 {
        self.usable_start
    }

    /// Exclusive end of usable stack memory.
    #[inline]
    pub const fn usable_end(self) -> u64 {
        self.end
    }

    /// Stack classification (`ThreadStack` or `SigAltStack`).
    #[inline]
    pub const fn kind(self) -> StackKind {
        self.kind
    }

    /// Returns `true` iff the [`MAP_STACK`] flag is set.
    #[inline]
    pub const fn is_map_stack(self) -> bool {
        (self.flags & MAP_STACK) != 0
    }

    /// Returns `true` iff the full mappings (including guard pages) overlap.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.base < other.end && other.base < self.end
    }

    /// Returns `true` iff `rsp` lies inside usable `[usable_start, usable_end)`.
    #[inline]
    pub const fn contains_usable_rsp(self, rsp: u64) -> bool {
        self.is_map_stack() && rsp >= self.usable_start && rsp < self.end
    }

    /// Returns `true` iff the full half-open span `[start, end)` lies inside
    /// usable `[usable_start, usable_end)` with `start < end`.
    #[inline]
    pub const fn contains_usable_span(self, start: u64, end: u64) -> bool {
        self.is_map_stack() && start < end && start >= self.usable_start && end <= self.end
    }
}

/// Fixed-capacity policy tracking `MAP_STACK` thread stacks and an optional
/// `MAP_STACK`-flagged `sigaltstack`.
///
/// Enforcement enablement via [`Self::enable_enforcement`] is monotonic: once
/// enabled, it cannot be turned off.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapStackPolicy<const N: usize = MAX_STACK_VMAS> {
    vmas: [Option<StackVma>; N],
    len: usize,
    sigaltstack: Option<StackVma>,
    enforced: bool,
}

impl MapStackPolicy<MAX_STACK_VMAS> {
    /// Creates an empty, un-enforced policy with default capacity [`MAX_STACK_VMAS`].
    #[inline]
    pub const fn new() -> Self {
        Self::empty()
    }
}

impl Default for MapStackPolicy<MAX_STACK_VMAS> {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> MapStackPolicy<N> {
    /// Creates an empty, un-enforced policy with thread-stack capacity `N`.
    #[inline]
    pub const fn empty() -> Self {
        Self {
            vmas: [None; N],
            len: 0,
            sigaltstack: None,
            enforced: false,
        }
    }

    /// Returns `true` iff `MAP_STACK` enforcement is active.
    #[inline]
    pub const fn is_enforced(&self) -> bool {
        self.enforced
    }

    /// Monotonically enables `MAP_STACK` stack-pivot enforcement.
    ///
    /// Once enabled, enforcement cannot be disabled.
    #[inline]
    pub fn enable_enforcement(&mut self) {
        self.enforced = true;
    }

    /// Returns the number of registered thread-stack VMAs (excluding `sigaltstack`).
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if no thread-stack VMAs are registered.
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the active alternate signal stack, if configured.
    #[inline]
    pub const fn sigaltstack(&self) -> Option<StackVma> {
        self.sigaltstack
    }

    /// Registers a non-overlapping `MAP_STACK` thread-stack VMA.
    pub fn register_vma(&mut self, vma: StackVma) -> Result<(), StackError> {
        if !vma.is_map_stack() {
            return Err(StackError::MissingMapStackFlag);
        }
        if vma.kind() != StackKind::ThreadStack {
            return Err(StackError::WrongKind);
        }
        if self.overlaps_any(vma) {
            return Err(StackError::Overlaps);
        }
        if self.len >= N {
            return Err(StackError::TableFull);
        }
        self.vmas[self.len] = Some(vma);
        self.len += 1;
        Ok(())
    }

    /// Unmaps the registered thread-stack VMA whose mapping begins at `base`.
    ///
    /// Partial unmaps are not modeled; pass the exact [`StackVma::base`].
    pub fn unmap_vma(&mut self, base: u64) -> Result<StackVma, StackError> {
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(vma) = self.vmas[idx]
                && vma.base() == base
            {
                let last = self.len - 1;
                self.vmas[idx] = self.vmas[last];
                self.vmas[last] = None;
                self.len = last;
                return Ok(vma);
            }
            idx += 1;
        }
        Err(StackError::NotFound)
    }

    /// Installs or replaces the optional `MAP_STACK`-flagged `sigaltstack`.
    ///
    /// Rejects non-`MAP_STACK` VMAs, wrong [`StackKind`], or mappings that
    /// overlap any registered thread-stack VMA (including guard pages).
    pub fn set_sigaltstack(&mut self, vma: StackVma) -> Result<(), StackError> {
        if !vma.is_map_stack() {
            return Err(StackError::MissingMapStackFlag);
        }
        if vma.kind() != StackKind::SigAltStack {
            return Err(StackError::WrongKind);
        }
        if self.overlaps_thread_vmas(vma) {
            return Err(StackError::Overlaps);
        }
        self.sigaltstack = Some(vma);
        Ok(())
    }

    /// Clears any configured alternate signal stack.
    #[inline]
    pub fn clear_sigaltstack(&mut self) {
        self.sigaltstack = None;
    }

    /// Checks whether user `rsp` on syscall entry lies inside an active usable
    /// `MAP_STACK` VMA (strictly excluding guard pages).
    pub fn check_syscall_rsp(&self, rsp: u64) -> StackDecision {
        if !self.enforced {
            return StackDecision::Allow;
        }
        if !is_canonical_user_va(rsp) {
            return StackDecision::DenySigSegv;
        }
        if let Some(alt) = self.sigaltstack
            && alt.contains_usable_rsp(rsp)
        {
            return StackDecision::Allow;
        }
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(vma) = self.vmas[idx]
                && vma.contains_usable_rsp(rsp)
            {
                return StackDecision::Allow;
            }
            idx += 1;
        }
        StackDecision::DenySigSegv
    }

    /// Checks whether delivering a downward-growing signal frame of
    /// `frame_size` bytes below `rsp` (span `[rsp - frame_size, rsp)`) stays
    /// completely inside one active usable `MAP_STACK` VMA.
    ///
    /// Denies zero-sized frames, `u64` underflow, non-canonical spans, guard
    /// page touches, heap/anon pivots, and spans crossing VMA boundaries.
    pub fn check_signal_frame(&self, rsp: u64, frame_size: u64) -> StackDecision {
        if !self.enforced {
            return StackDecision::Allow;
        }
        if frame_size == 0 || rsp > USER_VA_MAX {
            return StackDecision::DenySigSegv;
        }
        let Some(frame_start) = rsp.checked_sub(frame_size) else {
            return StackDecision::DenySigSegv;
        };
        if !is_canonical_user_va(frame_start) {
            return StackDecision::DenySigSegv;
        }
        self.check_contained_span(frame_start, rsp)
    }

    /// Checks whether an explicit half-open signal frame
    /// `[frame_start, frame_start + frame_size)` stays completely inside one
    /// active usable `MAP_STACK` VMA.
    ///
    /// Denies zero-sized frames, `u64` overflow, non-canonical spans, guard
    /// page touches, heap/anon pivots, and spans crossing VMA boundaries.
    pub fn check_signal_frame_span(&self, frame_start: u64, frame_size: u64) -> StackDecision {
        if !self.enforced {
            return StackDecision::Allow;
        }
        if frame_size == 0 || !is_canonical_user_va(frame_start) {
            return StackDecision::DenySigSegv;
        }
        let Some(frame_end) = frame_start.checked_add(frame_size) else {
            return StackDecision::DenySigSegv;
        };
        if frame_end > USER_VA_MAX {
            return StackDecision::DenySigSegv;
        }
        self.check_contained_span(frame_start, frame_end)
    }

    fn check_contained_span(&self, frame_start: u64, frame_end: u64) -> StackDecision {
        if let Some(alt) = self.sigaltstack
            && alt.contains_usable_span(frame_start, frame_end)
        {
            return StackDecision::Allow;
        }
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(vma) = self.vmas[idx]
                && vma.contains_usable_span(frame_start, frame_end)
            {
                return StackDecision::Allow;
            }
            idx += 1;
        }
        StackDecision::DenySigSegv
    }

    fn overlaps_thread_vmas(&self, candidate: StackVma) -> bool {
        let mut idx = 0usize;
        while idx < self.len {
            if let Some(existing) = self.vmas[idx]
                && existing.overlaps(candidate)
            {
                return true;
            }
            idx += 1;
        }
        false
    }

    fn overlaps_any(&self, candidate: StackVma) -> bool {
        if let Some(alt) = self.sigaltstack
            && alt.overlaps(candidate)
        {
            return true;
        }
        self.overlaps_thread_vmas(candidate)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    const LIBC_BASE: u64 = 0x7F00_0010_0000;
    const VDSO_BASE: u64 = 0x7FFF_F000_1000;
    const STACK_BASE: u64 = 0x7FFF_0000_0000;
    const STACK_LEN: u64 = 16 * PAGE_SIZE;
    const ALT_BASE: u64 = 0x7FFE_0000_0000;
    const ALT_LEN: u64 = 4 * PAGE_SIZE;

    #[test]
    fn pinsyscalls_disabled_allows_all_and_enabled_denies_unpinned() {
        let mut table = PinSyscallsTable::new();
        assert_eq!(table.mode(), PinMode::Disabled);
        assert!(!table.is_sealed());
        assert_eq!(table.check_syscall(1, 0x4000), PinDecision::Allow);
        assert_eq!(table.check_syscall(1, 0x4000).signal(), None);

        table.add_range(1, LIBC_BASE, 0x10).unwrap();
        table.enable().unwrap();
        assert!(table.is_enabled());

        assert_eq!(table.check_syscall(1, LIBC_BASE), PinDecision::Allow);
        assert_eq!(table.check_syscall(1, LIBC_BASE + 0x0f), PinDecision::Allow);
        // Past exclusive end -> SIGABRT.
        assert_eq!(
            table.check_syscall(1, LIBC_BASE + 0x10),
            PinDecision::DenySigAbrt
        );
        assert_eq!(
            table.check_syscall(1, LIBC_BASE + 0x10).signal(),
            Some(SIGABRT)
        );
        // Unpinned syscall number -> SIGABRT when enabled.
        assert_eq!(table.check_syscall(2, LIBC_BASE), PinDecision::DenySigAbrt);
        // Kernel / non-canonical RIP -> SIGABRT.
        assert_eq!(
            table.check_syscall(1, 0xFFFF_8000_0000_1000),
            PinDecision::DenySigAbrt
        );
        assert_eq!(table.check_syscall(1, 0), PinDecision::DenySigAbrt);
    }

    #[test]
    fn pinsyscalls_supports_multiple_call_sites_per_syscall() {
        let mut table = PinSyscallsTable::new();
        table.add_pin(15, LIBC_BASE + 0x20).unwrap(); // rt_sigreturn libc stub
        table.add_range(15, VDSO_BASE, 4).unwrap(); // vdso trampoline
        // Duplicate exact entry is idempotent while unsealed.
        table.add_pin(15, LIBC_BASE + 0x20).unwrap();
        assert_eq!(table.len(), 2);
        assert_eq!(table.pin_count_for(15), 2);
        assert!(table.is_pinned(15));
        assert!(!table.is_pinned(16));

        table.enable().unwrap();
        assert_eq!(
            table.check_syscall(15, LIBC_BASE + 0x20),
            PinDecision::Allow
        );
        assert_eq!(
            table.check_syscall(15, LIBC_BASE + 0x21),
            PinDecision::DenySigAbrt
        );
        assert_eq!(table.check_syscall(15, VDSO_BASE + 3), PinDecision::Allow);
        assert_eq!(
            table.check_syscall(15, VDSO_BASE + 4),
            PinDecision::DenySigAbrt
        );
    }

    #[test]
    fn pinsyscalls_seal_is_monotonic_and_rejects_all_mutations() {
        let mut table = PinSyscallsTable::new();
        let r1 = RipRange::new(LIBC_BASE, 8).unwrap();
        let r2 = RipRange::new(VDSO_BASE, 8).unwrap();
        table.add_rip_range(1, r1).unwrap();
        table.enable().unwrap();
        table.seal();
        // Sealing again is idempotent.
        table.seal();
        assert!(table.is_sealed());

        assert_eq!(table.add_pin(2, LIBC_BASE), Err(PinError::Sealed));
        assert_eq!(table.add_pin(1, LIBC_BASE), Err(PinError::Sealed));
        assert_eq!(table.add_range(1, LIBC_BASE, 16), Err(PinError::Sealed));
        assert_eq!(table.add_rip_range(1, r1), Err(PinError::Sealed));
        assert_eq!(table.add_rip_range(1, r2), Err(PinError::Sealed));
        assert_eq!(table.remove_pin(1, r1), Err(PinError::Sealed));
        assert_eq!(table.remove_syscall(1), Err(PinError::Sealed));
        assert_eq!(table.clear(), Err(PinError::Sealed));
        assert_eq!(table.disable(), Err(PinError::Sealed));
        assert_eq!(table.enable(), Err(PinError::Sealed));
        assert!(table.is_enabled());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn pinsyscalls_unsealed_removal_and_overflow_rejection() {
        let mut table = PinSyscallsTable::<2>::empty();
        assert_eq!(table.add_range(1, 0x1000, 0), Err(PinError::InvalidRange));
        assert_eq!(
            table.add_range(1, u64::MAX - 4, 8),
            Err(PinError::InvalidRange)
        );
        assert_eq!(
            table.add_range(1, USER_VA_MAX, 4),
            Err(PinError::InvalidRange)
        );
        assert_eq!(
            table.add_range(1, USER_VA_MAX - 4, 8),
            Err(PinError::InvalidRange)
        );
        assert_eq!(table.add_pin(1, 0), Err(PinError::InvalidRange));

        let r1 = RipRange::new(LIBC_BASE, 4).unwrap();
        let r2 = RipRange::new(LIBC_BASE + 0x100, 4).unwrap();
        let r3 = RipRange::new(LIBC_BASE + 0x200, 4).unwrap();
        table.add_rip_range(1, r1).unwrap();
        table.add_rip_range(1, r2).unwrap();
        assert_eq!(table.add_rip_range(2, r3), Err(PinError::TableFull));

        table.remove_pin(1, r1).unwrap();
        assert_eq!(table.remove_pin(1, r1), Err(PinError::NotFound));
        assert_eq!(table.remove_syscall(99), Err(PinError::NotFound));
        assert_eq!(table.remove_syscall(1), Ok(1));
        assert!(table.is_empty());
    }

    #[test]
    fn map_stack_guards_sigaltstack_and_pivot_enforcement() {
        let mut policy = MapStackPolicy::new();
        let thread = StackVma::new(STACK_BASE, STACK_LEN, 2, StackKind::ThreadStack).unwrap();
        assert_eq!(thread.usable_start(), STACK_BASE + 2 * PAGE_SIZE);
        assert_eq!(thread.usable_end(), STACK_BASE + STACK_LEN);

        // Un-enforced policy allows everything.
        assert!(!policy.is_enforced());
        assert_eq!(policy.check_syscall_rsp(0x1234), StackDecision::Allow);
        assert_eq!(policy.check_signal_frame(0x10, 0x100), StackDecision::Allow);

        policy.register_vma(thread).unwrap();
        let alt = StackVma::new(ALT_BASE, ALT_LEN, 1, StackKind::SigAltStack).unwrap();
        policy.set_sigaltstack(alt).unwrap();
        policy.enable_enforcement();
        assert!(policy.is_enforced());

        // Usable thread stack RSP.
        assert_eq!(
            policy.check_syscall_rsp(thread.usable_start()),
            StackDecision::Allow
        );
        assert_eq!(
            policy.check_syscall_rsp(thread.usable_end() - 8),
            StackDecision::Allow
        );
        // Exclusive upper bound is not a valid pushed RSP.
        assert_eq!(
            policy.check_syscall_rsp(thread.usable_end()),
            StackDecision::DenySigSegv
        );
        // Guard pages are strictly excluded.
        assert_eq!(
            policy.check_syscall_rsp(STACK_BASE),
            StackDecision::DenySigSegv
        );
        assert_eq!(
            policy.check_syscall_rsp(thread.usable_start() - 1),
            StackDecision::DenySigSegv
        );
        assert_eq!(
            policy.check_syscall_rsp(thread.usable_start() - 1).signal(),
            Some(SIGSEGV)
        );
        // Heap / anon / unmapped pivot.
        assert_eq!(
            policy.check_syscall_rsp(0x5555_0000_1000),
            StackDecision::DenySigSegv
        );
        assert_eq!(
            policy.check_syscall_rsp(0xFFFF_8000_0000_1000),
            StackDecision::DenySigSegv
        );

        // Signal frame containment: full [rsp - frame_size, rsp) inside usable region.
        assert_eq!(
            policy.check_signal_frame(thread.usable_end(), 256),
            StackDecision::Allow
        );
        assert_eq!(
            policy.check_signal_frame(thread.usable_start() + 256, 256),
            StackDecision::Allow
        );
        // Crossing into guard page by 1 byte -> SIGSEGV.
        assert_eq!(
            policy.check_signal_frame(thread.usable_start() + 255, 256),
            StackDecision::DenySigSegv
        );
        // Zero-size and underflowing/overflowing frames -> SIGSEGV.
        assert_eq!(
            policy.check_signal_frame(thread.usable_end(), 0),
            StackDecision::DenySigSegv
        );
        assert_eq!(
            policy.check_signal_frame(thread.usable_start(), u64::MAX),
            StackDecision::DenySigSegv
        );
        assert_eq!(
            policy.check_signal_frame_span(thread.usable_start(), 256),
            StackDecision::Allow
        );
        assert_eq!(
            policy.check_signal_frame_span(thread.usable_end() - 128, 256),
            StackDecision::DenySigSegv
        );
        assert_eq!(
            policy.check_signal_frame_span(thread.usable_start(), u64::MAX),
            StackDecision::DenySigSegv
        );

        // Alternate signal stack works while installed, denied after clearing.
        assert_eq!(
            policy.check_signal_frame(alt.usable_end(), 128),
            StackDecision::Allow
        );
        assert_eq!(
            policy.check_signal_frame(alt.usable_start() + 64, 128),
            StackDecision::DenySigSegv
        );
        policy.clear_sigaltstack();
        assert_eq!(
            policy.check_signal_frame(alt.usable_end(), 128),
            StackDecision::DenySigSegv
        );

        // Unmapping thread stack removes access.
        assert_eq!(policy.unmap_vma(STACK_BASE), Ok(thread));
        assert_eq!(policy.unmap_vma(STACK_BASE), Err(StackError::NotFound));
        assert_eq!(
            policy.check_syscall_rsp(thread.usable_end() - 8),
            StackDecision::DenySigSegv
        );
    }

    #[test]
    fn map_stack_rejects_missing_flag_overlap_and_bad_bounds() {
        assert_eq!(
            StackVma::new_with_flags(STACK_BASE, STACK_LEN, 1, StackKind::ThreadStack, 0),
            Err(StackError::MissingMapStackFlag)
        );
        assert_eq!(
            StackVma::new(STACK_BASE, 0, 0, StackKind::ThreadStack),
            Err(StackError::InvalidRange)
        );
        assert_eq!(
            StackVma::new(STACK_BASE + 1, STACK_LEN, 0, StackKind::ThreadStack),
            Err(StackError::InvalidRange)
        );
        assert_eq!(
            StackVma::new(STACK_BASE, STACK_LEN, 16, StackKind::ThreadStack),
            Err(StackError::InvalidRange)
        );
        assert_eq!(
            StackVma::new(STACK_BASE, STACK_LEN, u64::MAX, StackKind::ThreadStack),
            Err(StackError::InvalidRange)
        );
        assert_eq!(
            StackVma::new(
                USER_VA_MAX - PAGE_SIZE,
                2 * PAGE_SIZE,
                0,
                StackKind::ThreadStack
            ),
            Err(StackError::InvalidRange)
        );

        let mut policy = MapStackPolicy::<2>::empty();
        let a = StackVma::new(STACK_BASE, STACK_LEN, 2, StackKind::ThreadStack).unwrap();
        policy.register_vma(a).unwrap();

        // Overlapping even just guard pages is rejected.
        let overlap_guard = StackVma::new(
            STACK_BASE - PAGE_SIZE,
            2 * PAGE_SIZE,
            0,
            StackKind::ThreadStack,
        )
        .unwrap();
        assert_eq!(
            policy.register_vma(overlap_guard),
            Err(StackError::Overlaps)
        );

        let alt_wrong = StackVma::new(ALT_BASE, ALT_LEN, 1, StackKind::ThreadStack).unwrap();
        assert_eq!(
            policy.set_sigaltstack(alt_wrong),
            Err(StackError::WrongKind)
        );

        let alt = StackVma::new(ALT_BASE, ALT_LEN, 1, StackKind::SigAltStack).unwrap();
        policy.set_sigaltstack(alt).unwrap();
        // Thread stack cannot overlap sigaltstack.
        let overlap_alt = StackVma::new(ALT_BASE, PAGE_SIZE, 0, StackKind::ThreadStack).unwrap();
        assert_eq!(policy.register_vma(overlap_alt), Err(StackError::Overlaps));

        let b =
            StackVma::new(STACK_BASE + STACK_LEN, STACK_LEN, 1, StackKind::ThreadStack).unwrap();
        let c = StackVma::new(
            STACK_BASE + 2 * STACK_LEN,
            STACK_LEN,
            1,
            StackKind::ThreadStack,
        )
        .unwrap();
        policy.register_vma(b).unwrap();
        assert_eq!(policy.register_vma(c), Err(StackError::TableFull));
    }

    #[test]
    fn openbsd_pinsyscalls_parser_is_two_phase_and_gate_seals_monotonically() {
        assert_eq!(PT_OPENBSD_SYSCALLS, 0x65a3_dde6);
        let mut buf = [0u8; 16];
        buf[0..4].copy_from_slice(&0x100u32.to_le_bytes());
        buf[4..8].copy_from_slice(&1u32.to_le_bytes()); // write
        buf[8..12].copy_from_slice(&0x100u32.to_le_bytes());
        buf[12..16].copy_from_slice(&1u32.to_le_bytes()); // duplicate

        let mut table = PinSyscallsTable::<1>::empty();
        assert_eq!(
            parse_openbsd_pinsyscalls(&buf, LIBC_BASE, &mut table),
            Ok(2)
        );
        assert_eq!(table.len(), 1);
        table.enable().unwrap();
        assert_eq!(
            table.check_syscall(1, LIBC_BASE + 0x100),
            PinDecision::Allow
        );
        assert_eq!(
            table.check_syscall(1, LIBC_BASE + 0x104),
            PinDecision::DenySigAbrt
        );

        // Bad length / unaligned / overflow / sealed leave table untouched.
        let mut t2 = PinSyscallsTable::<2>::empty();
        assert_eq!(
            parse_openbsd_pinsyscalls(&buf[..7], LIBC_BASE, &mut t2),
            Err(PinError::InvalidRange)
        );
        let mut overflow_buf = [0u8; 16];
        overflow_buf[0..4].copy_from_slice(&0x10u32.to_le_bytes());
        overflow_buf[4..8].copy_from_slice(&2u32.to_le_bytes());
        overflow_buf[8..12].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        overflow_buf[12..16].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            parse_openbsd_pinsyscalls(&overflow_buf, USER_VA_MAX - 0x20, &mut t2),
            Err(PinError::InvalidRange)
        );
        assert_eq!(t2.len(), 0);

        table.seal();
        assert_eq!(
            parse_openbsd_pinsyscalls(&buf, LIBC_BASE, &mut table),
            Err(PinError::Sealed)
        );

        let gate = AtomicPinSyscallsGate::new();
        assert!(!gate.is_enabled());
        assert!(!gate.is_map_stack_enforced());
        assert!(!gate.is_sealed());
        assert!(gate.enable_pinsyscalls().is_ok());
        assert!(gate.enable_map_stack().is_ok());
        assert!((gate.seal() & PIN_GATE_SEALED) != 0);
        assert!(gate.is_sealed());
        assert_eq!(gate.enable_pinsyscalls(), Err(PinError::Sealed));
        assert_eq!(gate.enable_map_stack(), Err(PinError::Sealed));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_pin_gate_monotonic_seal_and_enable() {
        loom::model(|| {
            let gate = Arc::new(AtomicPinSyscallsGate::new());
            let g1 = Arc::clone(&gate);
            let g2 = Arc::clone(&gate);
            let t_en = thread::spawn(move || g1.enable_pinsyscalls());
            let t_seal = thread::spawn(move || g2.seal());
            let en_res = t_en.join().unwrap();
            let _ = t_seal.join().unwrap();
            assert!(gate.is_sealed());
            match en_res {
                Ok(_) => assert!(gate.is_enabled()),
                Err(PinError::Sealed) => assert!(!gate.is_enabled()),
                Err(_) => panic!("unexpected pin error"),
            }
        });
    }

    #[test]
    fn loom_pin_gate_concurrent_enable_map_stack() {
        loom::model(|| {
            let gate = Arc::new(AtomicPinSyscallsGate::new());
            let g1 = Arc::clone(&gate);
            let g2 = Arc::clone(&gate);
            let t1 = thread::spawn(move || g1.enable_pinsyscalls());
            let t2 = thread::spawn(move || g2.enable_map_stack());
            assert!(t1.join().unwrap().is_ok());
            assert!(t2.join().unwrap().is_ok());
            assert!(gate.is_enabled());
            assert!(gate.is_map_stack_enforced());
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_openbsd_pin_parser_rejects_malformed_and_preserves_bounds() {
        let raw: [u8; 8] = kani::any();
        let base_va: u64 = kani::any();
        let mut table = PinSyscallsTable::<1>::empty();
        let res = parse_openbsd_pinsyscalls(&raw, base_va, &mut table);
        match res {
            Ok(n) => {
                assert_eq!(n, 1);
                assert_eq!(table.len(), 1);
                let off = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as u64;
                let end = base_va.checked_add(off).unwrap();
                assert!(is_canonical_user_va(base_va));
                assert!(is_canonical_user_va(end));
                assert!(end < USER_VA_MAX);
            }
            Err(_) => {
                assert_eq!(table.len(), 0);
            }
        }
    }
}
