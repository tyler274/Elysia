//! Defensive purple-team syscall/info-leak isolation helpers (`DAB-1160`, `DAB-1159`).
//!
//! Pure-safe `#![no_std]` primitives (zero `unsafe`, zero heap allocation):
//! - [`scrub_kmsg_pointers_in_place`]: scrubs both `0x`/`0X`-prefixed high-half
//!   kernel pointers (`0xffff...`, including near EOF) and unprefixed 16-hex-digit
//!   canonical kernel pointers (`ffff...` / `FFFF...`) in panic/IRQ-safe log buffers.
//! - [`can_ptrace_strict_partition`]: strict `INTEGRITY` partition-isolation
//!   check where cross-partition `ptrace` / `process_vm_*` fails closed even
//!   when the caller holds `CAP_SYS_PTRACE`.
//! - [`IsoAuditCounters`]: lock-free telemetry counters for denied isolation
//!   probes and scrubbed kernel pointers (`loom::sync::atomic` strictly under
//!   `#[cfg(all(test, loom))]`).

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::SecurityError;
use crate::mitigations::KptrRestrict;
use crate::ptrace::{CredSnapshot, DumpableState, PtraceMode, can_ptrace_or_vm_access};

/// Minimum number of leading `f`/`F` hex nibbles marking a high-half kernel pointer.
pub const KPTR_PREFIX_F_COUNT: usize = 4;

/// Exact hex-digit length of an unprefixed canonical 64-bit kernel pointer.
pub const KPTR_BARE_HEX_LEN: usize = 16;

/// Maximum hex digits scanned after a `0x`/`0X` prefix.
pub const KPTR_MAX_HEX_DIGITS: usize = 16;

#[inline]
const fn is_ascii_hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

#[inline]
const fn is_f_nibble(b: u8) -> bool {
    b == b'f' || b == b'F'
}

#[inline]
const fn is_hex_word_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Attempts to scrub a single kernel pointer starting at byte offset `i`.
///
/// Returns `Some(end)` (exclusive end offset) if a pointer was masked in place,
/// or `None` if `buf[i..]` does not begin with a valid kernel-pointer token.
pub fn try_scrub_at(buf: &mut [u8], i: usize) -> Option<usize> {
    let len = buf.len();
    if i >= len {
        return None;
    }
    let left_ok = i == 0 || !is_hex_word_char(buf[i - 1]);
    if !left_ok {
        return None;
    }

    // Case 1: `0x`/`0X`-prefixed high-half kernel pointer (`0xffff...`).
    if i + 2 + KPTR_PREFIX_F_COUNT < len
        && buf[i] == b'0'
        && (buf[i + 1] == b'x' || buf[i + 1] == b'X')
    {
        let digits_start = i + 2;
        let all_f = is_f_nibble(buf[digits_start])
            && is_f_nibble(buf[digits_start + 1])
            && is_f_nibble(buf[digits_start + 2])
            && is_f_nibble(buf[digits_start + 3]);
        if all_f && is_ascii_hex(buf[digits_start + 4]) {
            let mut end = digits_start + KPTR_PREFIX_F_COUNT;
            while end < len && is_ascii_hex(buf[end]) && end - digits_start < KPTR_MAX_HEX_DIGITS {
                end += 1;
            }
            if end == len || !is_ascii_hex(buf[end]) {
                let mut k = digits_start;
                while k < end {
                    buf[k] = b'0';
                    k += 1;
                }
                return Some(end);
            }
        }
    }

    // Case 2: unprefixed standalone 16-hex-digit canonical kernel pointer.
    if i + KPTR_BARE_HEX_LEN <= len {
        let end = i + KPTR_BARE_HEX_LEN;
        let right_ok = end == len || !is_hex_word_char(buf[end]);
        let starts_high = is_f_nibble(buf[i])
            && is_f_nibble(buf[i + 1])
            && is_f_nibble(buf[i + 2])
            && is_f_nibble(buf[i + 3]);
        if right_ok && starts_high {
            let mut all_hex = true;
            let mut k = i;
            while k < end {
                if !is_ascii_hex(buf[k]) {
                    all_hex = false;
                    break;
                }
                k += 1;
            }
            if all_hex {
                let mut k = i;
                while k < end {
                    buf[k] = b'0';
                    k += 1;
                }
                return Some(end);
            }
        }
    }

    None
}

/// Scrubs canonical high-half kernel pointers in `buf` in place, returning the
/// number of pointers masked.
///
/// Zero-allocation and panic/IRQ-safe; preserves `buf.len()` verbatim by
/// overwriting hex digits of matched pointers with `b'0'`.
///
/// Matches:
/// 1. `0x`/`0X`-prefixed tokens starting with at least [`KPTR_PREFIX_F_COUNT`]
///    leading `f`/`F` nibbles followed by at least one additional hex digit
///    (up to [`KPTR_MAX_HEX_DIGITS`] total hex digits), even at EOF.
/// 2. Standalone [`KPTR_BARE_HEX_LEN`]-digit hex tokens starting with
///    [`KPTR_PREFIX_F_COUNT`] leading `f`/`F` nibbles bounded by non-hex-word
///    characters on both sides (matching panic/register dumps such as
///    `RIP: ffffffff81001234` or `CR2=ffff888000000000`).
pub fn scrub_kmsg_pointers_in_place(
    buf: &mut [u8],
    level: KptrRestrict,
    has_cap_syslog: bool,
) -> usize {
    match level {
        KptrRestrict::Off => return 0,
        KptrRestrict::CapSyslogOnly if has_cap_syslog => return 0,
        KptrRestrict::CapSyslogOnly | KptrRestrict::ZeroAlways => {}
    }

    let len = buf.len();
    let mut i = 0usize;
    let mut scrubbed = 0usize;

    while i < len {
        if let Some(end) = try_scrub_at(buf, i) {
            scrubbed += 1;
            i = end;
        } else {
            i += 1;
        }
    }

    scrubbed
}

/// Strict partition-confined `ptrace` / `process_vm_*` access check.
///
/// Unlike legacy `can_ptrace_or_vm_access`, enforces `INTEGRITY` partition
/// equality **before** honoring `CAP_SYS_PTRACE`, preventing a privileged
/// process inside a tenant partition from inspecting or modifying another
/// partition.
#[inline]
pub const fn can_ptrace_strict_partition(
    caller: &CredSnapshot,
    target: &CredSnapshot,
    target_dumpable: DumpableState,
    mode: PtraceMode,
) -> Result<(), SecurityError> {
    if caller.partition_id != target.partition_id {
        return Err(SecurityError::Eperm);
    }
    can_ptrace_or_vm_access(caller, target, target_dumpable, mode)
}

/// Lock-free telemetry counters tracking defensive isolation events.
#[derive(Debug)]
pub struct IsoAuditCounters {
    kptr_scrubbed: AtomicU64,
    proc_denied: AtomicU64,
    iov_denied: AtomicU64,
}

impl Default for IsoAuditCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl IsoAuditCounters {
    /// Creates zero-initialized counters.
    #[cfg(not(all(test, loom)))]
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            kptr_scrubbed: AtomicU64::new(0),
            proc_denied: AtomicU64::new(0),
            iov_denied: AtomicU64::new(0),
        }
    }

    /// Creates zero-initialized counters (non-`const` under `cfg(all(test, loom))`).
    #[cfg(all(test, loom))]
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self {
            kptr_scrubbed: AtomicU64::new(0),
            proc_denied: AtomicU64::new(0),
            iov_denied: AtomicU64::new(0),
        }
    }

    /// Records `count` scrubbed kernel pointers.
    #[inline]
    pub fn record_kptr_scrubbed(&self, count: u64) {
        self.kptr_scrubbed.fetch_add(count, Ordering::Relaxed);
    }

    /// Records one denied `/proc/<pid>/*` or `ptrace` access probe.
    #[inline]
    pub fn record_proc_denied(&self) {
        self.proc_denied.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one rejected malformed or overflowing `iovec` array.
    #[inline]
    pub fn record_iov_denied(&self) {
        self.iov_denied.fetch_add(1, Ordering::Relaxed);
    }

    /// Returns `(kptr_scrubbed, proc_denied, iov_denied)`.
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.kptr_scrubbed.load(Ordering::Acquire),
            self.proc_denied.load(Ordering::Acquire),
            self.iov_denied.load(Ordering::Acquire),
        )
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn scrubs_prefixed_eof_and_unprefixed_kernel_pointers() {
        let mut msg = *b"RIP: ffffffff81001234 CR2=0xffff8880";
        let count = scrub_kmsg_pointers_in_place(&mut msg, KptrRestrict::CapSyslogOnly, false);
        assert_eq!(count, 2);
        assert_eq!(&msg, b"RIP: 0000000000000000 CR2=0x00000000");

        // Idempotent second pass scrubs zero tokens.
        assert_eq!(
            scrub_kmsg_pointers_in_place(&mut msg, KptrRestrict::CapSyslogOnly, false),
            0
        );
    }

    #[test]
    fn preserves_privileged_cap_syslog_only_and_scrubs_zero_always() {
        let orig = *b"addr=0xffffffff81234567 bare=ffffa00000100000";
        let mut buf = orig;
        assert_eq!(
            scrub_kmsg_pointers_in_place(&mut buf, KptrRestrict::CapSyslogOnly, true),
            0
        );
        assert_eq!(buf, orig);

        assert_eq!(
            scrub_kmsg_pointers_in_place(&mut buf, KptrRestrict::ZeroAlways, true),
            2
        );
        assert_eq!(&buf, b"addr=0x0000000000000000 bare=0000000000000000");
    }

    #[test]
    fn ignores_non_pointers_and_overlong_hex_words() {
        let orig = *b"id=0x12345678 hash=ffffffff81001234deadbeef tag=z0xffff8880";
        let mut buf = orig;
        assert_eq!(
            scrub_kmsg_pointers_in_place(&mut buf, KptrRestrict::CapSyslogOnly, false),
            0
        );
        assert_eq!(buf, orig);
    }

    #[test]
    fn strict_partition_blocks_cross_partition_even_with_cap_sys_ptrace() {
        let tenant_priv = CredSnapshot {
            cap_sys_ptrace: true,
            ..CredSnapshot::unprivileged(0, 0, 2)
        };
        let root_target = CredSnapshot::unprivileged(1000, 1000, 0);
        let same_part_target = CredSnapshot::unprivileged(1000, 1000, 2);

        assert_eq!(
            can_ptrace_strict_partition(
                &tenant_priv,
                &root_target,
                DumpableState::User,
                PtraceMode::Read
            ),
            Err(SecurityError::Eperm)
        );
        assert_eq!(
            can_ptrace_strict_partition(
                &tenant_priv,
                &same_part_target,
                DumpableState::NotDumpable,
                PtraceMode::Attach
            ),
            Ok(())
        );
    }

    #[test]
    fn audit_counters_accumulate_exact_counts() {
        let counters = IsoAuditCounters::new();
        counters.record_kptr_scrubbed(3);
        counters.record_proc_denied();
        counters.record_iov_denied();
        assert_eq!(counters.snapshot(), (3, 1, 1));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_iso_audit_counters_lose_no_increments() {
        loom::model(|| {
            let counters = Arc::new(IsoAuditCounters::new());
            let c1 = Arc::clone(&counters);
            let c2 = Arc::clone(&counters);

            let t1 = thread::spawn(move || {
                c1.record_kptr_scrubbed(2);
                c1.record_proc_denied();
            });
            let t2 = thread::spawn(move || {
                c2.record_kptr_scrubbed(5);
                c2.record_iov_denied();
            });

            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(counters.snapshot(), (7, 1, 1));
        });
    }
}
