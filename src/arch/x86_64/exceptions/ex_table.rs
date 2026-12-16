//! Ring-0 exception-fixup table (`__moss_ex_table`) for x86_64 (`RT-M6.1`).
//!
//! Fault-tolerant Ring-0 memory probes (`kdebug_peek_u64`, `probe_mmio_u32`)
//! emit `(insn_rip, fixup_rip)` pairs into the read-only `.__moss_ex_table`
//! section (compatible with both `rust-lld` and `ElyLD`). When a Ring-0 `#PF`
//! or `#GP` occurs at a registered `insn_rip`, [`fixup_exception`] redirects
//! `frame.rip` to `fixup_rip` instead of panicking the kernel.

use core::arch::asm;
use core::mem::size_of;
use core::slice;

use libkernel::fault_recovery::{ExTable, ExTableEntry};

use super::X86_64ExceptionFrame;

unsafe extern "C" {
    static __start_moss_ex_table: u8;
    static __stop_moss_ex_table: u8;
}

/// Returns the linker-emitted slice of `.__moss_ex_table` entries.
#[inline]
pub fn entries() -> &'static [ExTableEntry] {
    let start = (&raw const __start_moss_ex_table).addr();
    let stop = (&raw const __stop_moss_ex_table).addr();
    let byte_len = stop.saturating_sub(start);
    let count = byte_len / size_of::<ExTableEntry>();
    if count == 0 {
        return &[];
    }
    // SAFETY: `__start_moss_ex_table..__stop_moss_ex_table` is an 8-byte-aligned
    // read-only linker section containing `count` `ExTableEntry` values.
    unsafe { slice::from_raw_parts((&raw const __start_moss_ex_table).cast(), count) }
}

/// Attempts to redirect a faulting Ring-0 exception frame using
/// `.__moss_ex_table`.
///
/// Returns `true` if `frame.rip` matched an entry and `frame.rip` was updated
/// to the entry's fixup landing pad; returns `false` if this is a genuine
/// unrecoverable kernel fault (fail-closed).
pub fn fixup_exception(frame: &mut X86_64ExceptionFrame) -> bool {
    if let Some(fixup_rip) = ExTable::lookup(entries(), frame.rip) {
        frame.rip = fixup_rip;
        true
    } else {
        false
    }
}

/// Fault-tolerant Ring-0 64-bit memory peek backed by `.__moss_ex_table`.
///
/// Returns `Some(value)` if `addr` is readable in the current kernel address
/// space, or `None` if reading `addr` triggers `#PF` or `#GP`.
pub fn kdebug_peek_u64(addr: usize) -> Option<u64> {
    let val: u64;
    let faulted: u64;
    // SAFETY: The single faulting load at label `2:` is registered in
    // `.__moss_ex_table` with fixup landing pad `3:`. If `#PF` or `#GP` fires,
    // `fixup_exception` redirects RIP to `3:` which sets `faulted = 1`.
    unsafe {
        asm!(
            "xor {faulted:e}, {faulted:e}",
            "xor {val:e}, {val:e}",
            "2:",
            "mov {val}, qword ptr [{addr}]",
            "jmp 4f",
            "3:",
            "mov {faulted:e}, 1",
            "4:",
            ".pushsection .__moss_ex_table, \"a\"",
            ".balign 8",
            ".quad 2b",
            ".quad 3b",
            ".popsection",
            addr = in(reg) addr,
            val = out(reg) val,
            faulted = out(reg) faulted,
            options(nostack),
        );
    }
    if faulted == 0 { Some(val) } else { None }
}

/// Fault-tolerant Ring-0 32-bit MMIO probe backed by `.__moss_ex_table`.
///
/// Returns `Some(value)` if `addr` is readable, or `None` if reading `addr`
/// triggers `#PF` or `#GP`.
#[allow(dead_code)]
pub fn probe_mmio_u32(addr: usize) -> Option<u32> {
    let val: u32;
    let faulted: u64;
    // SAFETY: Same `.__moss_ex_table` contract as `kdebug_peek_u64`.
    unsafe {
        asm!(
            "xor {faulted:e}, {faulted:e}",
            "xor {val:e}, {val:e}",
            "2:",
            "mov {val:e}, dword ptr [{addr}]",
            "jmp 4f",
            "3:",
            "mov {faulted:e}, 1",
            "4:",
            ".pushsection .__moss_ex_table, \"a\"",
            ".balign 8",
            ".quad 2b",
            ".quad 3b",
            ".popsection",
            addr = in(reg) addr,
            val = out(reg) val,
            faulted = out(reg) faulted,
            options(nostack),
        );
    }
    if faulted == 0 { Some(val) } else { None }
}

/// Boot-time self-test verifying `.__moss_ex_table` + `fixup_exception` on
/// live hardware/KVM for both valid reads and `#GP`/`#PF` recovery.
pub fn run_boot_self_test() {
    let sentinel: u64 = 0x5A3C_96A5_1357_2468;
    let valid_addr = (&raw const sentinel).addr();
    assert_eq!(
        kdebug_peek_u64(valid_addr),
        Some(sentinel),
        "ex_table kdebug_peek_u64 failed on valid stack address"
    );
    // Non-canonical address triggers Ring-0 #GP -> caught by __moss_ex_table.
    assert_eq!(
        kdebug_peek_u64(0xDEAD_BEEF_DEAD_BEEF),
        None,
        "ex_table kdebug_peek_u64 failed to recover from non-canonical #GP"
    );
    // Unmapped low canonical address triggers Ring-0 #PF -> caught by __moss_ex_table.
    assert_eq!(
        kdebug_peek_u64(0x1000),
        None,
        "ex_table kdebug_peek_u64 failed to recover from unmapped #PF"
    );
    assert!(
        !entries().is_empty(),
        "__moss_ex_table section unexpectedly empty"
    );
    log::info!(
        "x86_64 __moss_ex_table self-test PASSED: {} entry(ies) (valid read, #GP non-canonical, #PF unmapped recovered)",
        entries().len()
    );
}
