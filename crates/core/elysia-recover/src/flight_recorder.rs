//! Kernel `FaultReport` ABI handoff, audited stack-safe trampoline contract,
//! and lock-free `RT-M7` flight-recorder telemetry (`DAB-229`).

use core::mem::{align_of, offset_of, size_of};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

use crate::abi::{
    ELYSIA_FAULT_ACCESS_MASK, ElysiaFaultPolicy, FaultAccessFlags, FaultKind, FaultReport,
    RecoverError,
};
use crate::scope::FaultDisposition;

/// Minimum alternate recovery stack size in bytes (16 KiB, matching
/// `include/elysia/recover.h`).
pub const ELYSIA_ALT_STACK_MIN_BYTES: u64 = 16_384;
/// Required stack-pointer alignment in bytes (System V x86_64 / AAPCS64).
pub const ELYSIA_TRAMPOLINE_SP_ALIGN: u64 = 16;
/// Required minimum headroom reserved below the top of the alternate stack for
/// the recovery trampoline frame and register save area (512 bytes).
pub const ELYSIA_TRAMPOLINE_RED_ZONE_BYTES: u64 = 512;
/// Exact encoded byte size of [`FlightRecord`] (`struct elysia_flight_record`).
pub const ELYSIA_FLIGHT_RECORD_SIZE: usize = 48;
/// Exact encoded byte size of [`TrampolineContract`] (`struct elysia_trampoline_contract`).
pub const ELYSIA_TRAMPOLINE_CONTRACT_SIZE: usize = 40;

// x86_64 page-fault error-code bits used by `build_kernel_fault_report`.
const X86_PF_PRESENT: u64 = 1 << 0;
const X86_PF_WRITE: u64 = 1 << 1;
const X86_PF_USER: u64 = 1 << 2;
const X86_PF_INSTR_FETCH: u64 = 1 << 4;

// Disposition codes encoded in `FlightRecord::disposition_code`.
/// Encoded disposition: fail-closed escalation.
pub const FLIGHT_DISP_ESCALATE_FAIL_CLOSED: u8 = 0;
/// Encoded disposition: delivered to POSIX `SIGSEGV`.
pub const FLIGHT_DISP_DELIVER_SIGSEGV: u8 = 1;
/// Encoded disposition: delivered to `userfaultfd(2)`.
pub const FLIGHT_DISP_DELIVER_USERFAULTFD: u8 = 2;
/// Encoded disposition: resumed at armed checkpoint.
pub const FLIGHT_DISP_RESUME_CHECKPOINT: u8 = 3;
/// Encoded disposition: warm partition restart.
pub const FLIGHT_DISP_RESTART_WARM: u8 = 4;
/// Encoded disposition: cold partition restart.
pub const FLIGHT_DISP_RESTART_COLD: u8 = 5;
/// Encoded disposition: permanently quarantined.
pub const FLIGHT_DISP_QUARANTINED: u8 = 6;

/// Maps a [`FaultDisposition`] into its stable ABI telemetry code (`0..=6`).
#[inline]
#[must_use]
pub const fn encode_disposition_code(disp: FaultDisposition) -> u8 {
    match disp {
        FaultDisposition::EscalateFailClosed => FLIGHT_DISP_ESCALATE_FAIL_CLOSED,
        FaultDisposition::DeliverSigsegv => FLIGHT_DISP_DELIVER_SIGSEGV,
        FaultDisposition::DeliverUserfaultfd => FLIGHT_DISP_DELIVER_USERFAULTFD,
        FaultDisposition::ResumeCheckpoint { .. } => FLIGHT_DISP_RESUME_CHECKPOINT,
        FaultDisposition::RestartWarm { .. } => FLIGHT_DISP_RESTART_WARM,
        FaultDisposition::RestartCold { .. } => FLIGHT_DISP_RESTART_COLD,
        FaultDisposition::Quarantined => FLIGHT_DISP_QUARANTINED,
    }
}

/// Errors produced when validating a stack-safe recovery trampoline contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrampolineError {
    /// Alternate stack base is zero (null).
    NullAltStack,
    /// Alternate stack size is below [`ELYSIA_ALT_STACK_MIN_BYTES`].
    AltStackTooSmall,
    /// `alt_stack_base + alt_stack_size` overflows `u64`.
    AltStackOverflow,
    /// `alt_stack_base` or `alt_stack_size` is not 16-byte aligned.
    AltStackMisaligned,
    /// `resume_ip` is zero (null).
    NullResumeIp,
    /// `resume_sp` lies outside the alternate stack or leaves insufficient headroom.
    ResumeSpOutOfBounds,
    /// `resume_sp` is not 16-byte aligned.
    ResumeSpMisaligned,
    /// `resume_sp` overlaps the faulting stack pointer after a stack-overflow fault.
    OverlapsFaultStack,
}

/// Audited, pure-safe contract describing a recovery trampoline stack switch
/// (`struct elysia_trampoline_contract` in `<elysia/recover.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrampolineContract {
    /// Base address of the dedicated alternate recovery stack.
    pub alt_stack_base: u64,
    /// Size of the alternate recovery stack in bytes.
    pub alt_stack_size: u64,
    /// Entry instruction pointer of the recovery trampoline.
    pub resume_ip: u64,
    /// Initial stack pointer loaded when switching to the alternate stack.
    pub resume_sp: u64,
    /// Minimum frame/save-area headroom required below `resume_sp`.
    pub min_headroom_bytes: u64,
}

const _: () = {
    assert!(size_of::<TrampolineContract>() == ELYSIA_TRAMPOLINE_CONTRACT_SIZE);
    assert!(align_of::<TrampolineContract>() == 8);
    assert!(offset_of!(TrampolineContract, alt_stack_base) == 0x00);
    assert!(offset_of!(TrampolineContract, alt_stack_size) == 0x08);
    assert!(offset_of!(TrampolineContract, resume_ip) == 0x10);
    assert!(offset_of!(TrampolineContract, resume_sp) == 0x18);
    assert!(offset_of!(TrampolineContract, min_headroom_bytes) == 0x20);
};

impl TrampolineContract {
    /// Validates alignment, non-overflow, minimum stack size, headroom, and
    /// stack-overflow disjointness before an architecture trampoline switches SP.
    pub const fn validate(
        &self,
        fault_sp: u64,
        is_stack_overflow: bool,
    ) -> Result<(), TrampolineError> {
        if self.alt_stack_base == 0 {
            return Err(TrampolineError::NullAltStack);
        }
        if self.alt_stack_size < ELYSIA_ALT_STACK_MIN_BYTES {
            return Err(TrampolineError::AltStackTooSmall);
        }
        if (self.alt_stack_base & (ELYSIA_TRAMPOLINE_SP_ALIGN - 1)) != 0
            || (self.alt_stack_size & (ELYSIA_TRAMPOLINE_SP_ALIGN - 1)) != 0
        {
            return Err(TrampolineError::AltStackMisaligned);
        }
        let Some(alt_end) = self.alt_stack_base.checked_add(self.alt_stack_size) else {
            return Err(TrampolineError::AltStackOverflow);
        };
        if self.resume_ip == 0 {
            return Err(TrampolineError::NullResumeIp);
        }
        if (self.resume_sp & (ELYSIA_TRAMPOLINE_SP_ALIGN - 1)) != 0 {
            return Err(TrampolineError::ResumeSpMisaligned);
        }
        let required_headroom = if self.min_headroom_bytes < ELYSIA_TRAMPOLINE_RED_ZONE_BYTES {
            ELYSIA_TRAMPOLINE_RED_ZONE_BYTES
        } else {
            self.min_headroom_bytes
        };
        let Some(min_sp) = self.alt_stack_base.checked_add(required_headroom) else {
            return Err(TrampolineError::ResumeSpOutOfBounds);
        };
        if self.resume_sp < min_sp || self.resume_sp > alt_end {
            return Err(TrampolineError::ResumeSpOutOfBounds);
        }
        if is_stack_overflow && fault_sp >= self.alt_stack_base && fault_sp < alt_end {
            return Err(TrampolineError::OverlapsFaultStack);
        }
        Ok(())
    }
}

/// Converts x86_64 page-fault error-code bits into validated [`FaultAccessFlags`].
#[inline]
#[must_use]
pub const fn x86_pf_error_to_access_flags(pf_err: u64) -> u32 {
    let mut flags = 0u32;
    if (pf_err & X86_PF_WRITE) != 0 {
        flags |= FaultAccessFlags::WRITE;
    } else {
        flags |= FaultAccessFlags::READ;
    }
    if (pf_err & X86_PF_INSTR_FETCH) != 0 {
        flags |= FaultAccessFlags::EXEC;
    }
    if (pf_err & X86_PF_USER) != 0 {
        flags |= FaultAccessFlags::USER;
    }
    flags & ELYSIA_FAULT_ACCESS_MASK
}

/// Classifies an x86_64 page fault into a [`FaultKind`] without panicking.
#[inline]
#[must_use]
pub const fn classify_x86_page_fault(
    fault_addr: u64,
    fault_sp: u64,
    pf_err: u64,
    in_guard_page: bool,
) -> FaultKind {
    if in_guard_page {
        return FaultKind::GuardPage;
    }
    if fault_addr < 4096 {
        return FaultKind::NullDeref;
    }
    if fault_sp >= fault_addr && (fault_sp - fault_addr) <= 4096 {
        return FaultKind::StackOverflow;
    }
    if (pf_err & X86_PF_PRESENT) != 0 {
        FaultKind::SegvAccErr
    } else {
        FaultKind::SegvMapErr
    }
}

/// Builds a strictly validated 64-byte [`FaultReport`] at the kernel-to-user
/// `elysia_fault_info` handoff boundary.
#[allow(clippy::too_many_arguments)]
pub fn build_kernel_fault_report(
    policy: ElysiaFaultPolicy,
    fault_addr: u64,
    fault_ip: u64,
    fault_sp: u64,
    pf_err: u64,
    in_guard_page: bool,
    attempt: u32,
    timestamp_ns: u64,
) -> Result<FaultReport, RecoverError> {
    let kind = classify_x86_page_fault(fault_addr, fault_sp, pf_err, in_guard_page);
    let access_bits = x86_pf_error_to_access_flags(pf_err);
    let access = FaultAccessFlags::from_bits(access_bits)?;
    let report = FaultReport::new(
        kind,
        policy,
        fault_addr,
        fault_ip,
        fault_sp,
        access,
        attempt,
        timestamp_ns,
    );
    report.validate()?;
    Ok(report)
}

/// Fixed-layout `RT-M7` flight-recorder telemetry entry matching
/// `struct elysia_flight_record` in `<elysia/recover.h>`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlightRecord {
    /// Monotonic 1-based sequence number assigned at publish time.
    pub seq: u64,
    /// Faulting linear address.
    pub fault_addr: u64,
    /// Faulting instruction pointer.
    pub fault_ip: u64,
    /// Faulting stack pointer.
    pub fault_sp: u64,
    /// Monotonic kernel timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Number of dirty pages restored by `VMA_CHECKPOINT_COW` rollback.
    pub restored_pages: u32,
    /// Raw [`FaultKind`] discriminant.
    pub fault_kind: u8,
    /// Raw [`ElysiaFaultPolicy`] discriminant.
    pub policy: u8,
    /// Encoded disposition code (`FLIGHT_DISP_*`).
    pub disposition_code: u8,
    /// Access flags bitmask (`0..=0x0F`).
    pub access_flags: u8,
}

const _: () = {
    assert!(size_of::<FlightRecord>() == ELYSIA_FLIGHT_RECORD_SIZE);
    assert!(align_of::<FlightRecord>() == 8);
    assert!(offset_of!(FlightRecord, seq) == 0x00);
    assert!(offset_of!(FlightRecord, fault_addr) == 0x08);
    assert!(offset_of!(FlightRecord, fault_ip) == 0x10);
    assert!(offset_of!(FlightRecord, fault_sp) == 0x18);
    assert!(offset_of!(FlightRecord, timestamp_ns) == 0x20);
    assert!(offset_of!(FlightRecord, restored_pages) == 0x28);
    assert!(offset_of!(FlightRecord, fault_kind) == 0x2C);
    assert!(offset_of!(FlightRecord, policy) == 0x2D);
    assert!(offset_of!(FlightRecord, disposition_code) == 0x2E);
    assert!(offset_of!(FlightRecord, access_flags) == 0x2F);
};

impl FlightRecord {
    /// Builds a telemetry entry from a validated [`FaultReport`].
    pub fn from_report(
        seq: u64,
        report: &FaultReport,
        disposition: FaultDisposition,
        restored_pages: u32,
    ) -> Result<Self, RecoverError> {
        report.validate()?;
        Ok(Self {
            seq,
            fault_addr: report.fault_addr,
            fault_ip: report.fault_ip,
            fault_sp: report.fault_sp,
            timestamp_ns: report.timestamp_ns,
            restored_pages,
            fault_kind: report.fault_kind as u8,
            policy: report.policy as u8,
            disposition_code: encode_disposition_code(disposition),
            access_flags: (report.access_flags & ELYSIA_FAULT_ACCESS_MASK) as u8,
        })
    }

    #[inline]
    const fn pack_tail(self) -> u64 {
        (self.restored_pages as u64)
            | ((self.fault_kind as u64) << 32)
            | ((self.policy as u64) << 40)
            | ((self.disposition_code as u64) << 48)
            | ((self.access_flags as u64) << 56)
    }

    #[inline]
    const fn unpack_tail(word: u64) -> (u32, u8, u8, u8, u8) {
        (
            word as u32,
            (word >> 32) as u8,
            (word >> 40) as u8,
            (word >> 48) as u8,
            (word >> 56) as u8,
        )
    }
}

/// Pure-safe seqlock slot holding one atomic [`FlightRecord`].
struct FlightSlot {
    /// `0` = empty, odd = write in progress, even >= 2 = committed `2 * seq`.
    stamp: AtomicU64,
    seq: AtomicU64,
    fault_addr: AtomicU64,
    fault_ip: AtomicU64,
    fault_sp: AtomicU64,
    timestamp_ns: AtomicU64,
    tail: AtomicU64,
}

impl FlightSlot {
    #[cfg(not(all(test, loom)))]
    const fn new() -> Self {
        Self {
            stamp: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            fault_addr: AtomicU64::new(0),
            fault_ip: AtomicU64::new(0),
            fault_sp: AtomicU64::new(0),
            timestamp_ns: AtomicU64::new(0),
            tail: AtomicU64::new(0),
        }
    }

    #[cfg(all(test, loom))]
    fn new() -> Self {
        Self {
            stamp: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            fault_addr: AtomicU64::new(0),
            fault_ip: AtomicU64::new(0),
            fault_sp: AtomicU64::new(0),
            timestamp_ns: AtomicU64::new(0),
            tail: AtomicU64::new(0),
        }
    }

    fn write(&self, rec: FlightRecord) {
        let prev = self.stamp.fetch_add(1, Ordering::AcqRel);
        let odd = prev.wrapping_add(1);
        debug_assert!((odd & 1) == 1);
        self.seq.store(rec.seq, Ordering::Release);
        self.fault_addr.store(rec.fault_addr, Ordering::Release);
        self.fault_ip.store(rec.fault_ip, Ordering::Release);
        self.fault_sp.store(rec.fault_sp, Ordering::Release);
        self.timestamp_ns.store(rec.timestamp_ns, Ordering::Release);
        self.tail.store(rec.pack_tail(), Ordering::Release);
        self.stamp.store(odd.wrapping_add(1), Ordering::Release);
    }

    fn read_consistent(&self) -> Option<FlightRecord> {
        let s1 = self.stamp.load(Ordering::Acquire);
        if s1 == 0 || (s1 & 1) != 0 {
            return None;
        }
        let seq = self.seq.load(Ordering::Acquire);
        let fault_addr = self.fault_addr.load(Ordering::Acquire);
        let fault_ip = self.fault_ip.load(Ordering::Acquire);
        let fault_sp = self.fault_sp.load(Ordering::Acquire);
        let timestamp_ns = self.timestamp_ns.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        let s2 = self.stamp.load(Ordering::Acquire);
        if s1 != s2 {
            return None;
        }
        let (restored_pages, fault_kind, policy, disposition_code, access_flags) =
            FlightRecord::unpack_tail(tail);
        Some(FlightRecord {
            seq,
            fault_addr,
            fault_ip,
            fault_sp,
            timestamp_ns,
            restored_pages,
            fault_kind,
            policy,
            disposition_code,
            access_flags,
        })
    }
}

/// Lock-free fixed-capacity `RT-M7` flight-recorder ring buffer.
///
/// Capacity `N` must be a non-zero power of two (enforced at compile time).
/// Uses per-slot seqlocks with `AcqRel` odd marks and `Release` payload stores
/// so concurrent readers never observe torn records on weakly ordered targets.
pub struct FlightRecorder<const N: usize> {
    next_seq: AtomicU64,
    dropped: AtomicU64,
    slots: [FlightSlot; N],
}

impl<const N: usize> FlightRecorder<N> {
    /// Creates an empty flight recorder.
    #[must_use]
    pub fn new() -> Self {
        const {
            assert!(
                N > 0 && N.is_power_of_two(),
                "FlightRecorder capacity must be a power of two"
            );
        }
        Self {
            next_seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            slots: core::array::from_fn(|_| FlightSlot::new()),
        }
    }

    /// Returns ring capacity `N`.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        N
    }

    /// Returns total records published (including overwritten records).
    #[must_use]
    pub fn total_recorded(&self) -> u64 {
        self.next_seq.load(Ordering::Acquire)
    }

    /// Returns total overwritten records evicted after wrapping past `N`.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Acquire)
    }

    /// Records a validated [`FaultReport`] into the ring and returns the
    /// assigned monotonic sequence number.
    pub fn record(
        &self,
        report: &FaultReport,
        disposition: FaultDisposition,
        restored_pages: u32,
    ) -> Result<u64, RecoverError> {
        // Validate BEFORE incrementing next_seq so invalid reports never create
        // sequence holes or inflate total_recorded() (CWE-362/CWE-190).
        report.validate()?;
        let seq = self.next_seq.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
        let rec = FlightRecord::from_report(seq, report, disposition, restored_pages)?;
        let idx = ((seq - 1) as usize) & (N - 1);
        self.slots[idx].write(rec);
        if seq > (N as u64) {
            self.dropped.fetch_add(1, Ordering::AcqRel);
        }
        Ok(seq)
    }

    /// Reads the record at ring slot `slot_idx` (`slot_idx & (N - 1)`),
    /// returning `None` if empty or if a concurrent write invalidated the read.
    #[must_use]
    pub fn read_slot(&self, slot_idx: usize) -> Option<FlightRecord> {
        self.slots[slot_idx & (N - 1)].read_consistent()
    }
}

impl<const N: usize> Default for FlightRecorder<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(kani)]
mod kani_flight_proofs {
    use super::*;

    #[kani::proof]
    fn kani_trampoline_contract_rejects_overflow_and_misalignment() {
        let base: u64 = kani::any();
        let size: u64 = kani::any();
        let resume_ip: u64 = kani::any();
        let resume_sp: u64 = kani::any();
        let headroom: u64 = kani::any();
        let fault_sp: u64 = kani::any();
        let is_overflow: bool = kani::any();
        let contract = TrampolineContract {
            alt_stack_base: base,
            alt_stack_size: size,
            resume_ip,
            resume_sp,
            min_headroom_bytes: headroom,
        };
        if contract.validate(fault_sp, is_overflow).is_ok() {
            assert!(base != 0);
            assert!(size >= ELYSIA_ALT_STACK_MIN_BYTES);
            assert!((base & 0xF) == 0);
            assert!((size & 0xF) == 0);
            assert!((resume_sp & 0xF) == 0);
            assert!(resume_ip != 0);
            let end = base.checked_add(size).unwrap();
            assert!(resume_sp >= base);
            assert!(resume_sp <= end);
            if is_overflow {
                assert!(fault_sp < base || fault_sp >= end);
            }
        }
    }

    #[kani::proof]
    fn kani_x86_pf_error_flags_stay_masked() {
        let pf_err: u64 = kani::any();
        let flags = x86_pf_error_to_access_flags(pf_err);
        assert!((flags & !ELYSIA_FAULT_ACCESS_MASK) == 0);
        assert!(FaultAccessFlags::from_bits(flags).is_ok());
    }

    #[kani::proof]
    fn kani_flight_record_tail_pack_roundtrip() {
        let restored_pages: u32 = kani::any();
        let fault_kind: u8 = kani::any();
        let policy: u8 = kani::any();
        let disposition_code: u8 = kani::any();
        let access_flags: u8 = kani::any();
        let rec = FlightRecord {
            seq: 1,
            fault_addr: 0,
            fault_ip: 0,
            fault_sp: 0,
            timestamp_ns: 0,
            restored_pages,
            fault_kind,
            policy,
            disposition_code,
            access_flags,
        };
        let (rp, fk, pol, disp, acc) = FlightRecord::unpack_tail(rec.pack_tail());
        assert!(rp == restored_pages);
        assert!(fk == fault_kind);
        assert!(pol == policy);
        assert!(disp == disposition_code);
        assert!(acc == access_flags);
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn trampoline_contract_accepts_valid_and_rejects_hazards() {
        let valid = TrampolineContract {
            alt_stack_base: 0x0010_0000,
            alt_stack_size: 32_768,
            resume_ip: 0x0040_1200,
            resume_sp: 0x0010_8000,
            min_headroom_bytes: 512,
        };
        assert_eq!(valid.validate(0x7FFF_0000_0000, true), Ok(()));

        let mut null_base = valid;
        null_base.alt_stack_base = 0;
        assert_eq!(
            null_base.validate(0, false),
            Err(TrampolineError::NullAltStack)
        );

        let mut small = valid;
        small.alt_stack_size = 4096;
        assert_eq!(
            small.validate(0, false),
            Err(TrampolineError::AltStackTooSmall)
        );

        let mut ovf = valid;
        ovf.alt_stack_base = u64::MAX - 0x0F;
        assert_eq!(
            ovf.validate(0, false),
            Err(TrampolineError::AltStackOverflow)
        );

        let mut mis = valid;
        mis.resume_sp += 8;
        assert_eq!(
            mis.validate(0, false),
            Err(TrampolineError::ResumeSpMisaligned)
        );

        let mut oob = valid;
        oob.resume_sp = valid.alt_stack_base + 256;
        assert_eq!(
            oob.validate(0, false),
            Err(TrampolineError::ResumeSpOutOfBounds)
        );

        // Overflow fault whose SP already lies inside the alt stack must fail closed.
        assert_eq!(
            valid.validate(0x0010_4000, true),
            Err(TrampolineError::OverlapsFaultStack)
        );
    }

    #[test]
    fn kernel_handoff_and_flight_recorder_wrap_cleanly() {
        let report = build_kernel_fault_report(
            ElysiaFaultPolicy::SafeResumeCheckpoint,
            0xDEAD_1000,
            0x0040_2000,
            0x0040_9000,
            X86_PF_WRITE | X86_PF_USER,
            false,
            1,
            1_000,
        )
        .expect("valid report");
        assert_eq!(report.fault_kind, FaultKind::SegvMapErr as u32);
        assert_eq!(
            report.access_flags,
            FaultAccessFlags::WRITE | FaultAccessFlags::USER
        );

        let guard = build_kernel_fault_report(
            ElysiaFaultPolicy::SafeResumeCheckpoint,
            0xDEAD_2000,
            0x0040_2000,
            0x0040_2500,
            X86_PF_PRESENT,
            true,
            2,
            2_000,
        )
        .expect("guard report");
        assert_eq!(guard.fault_kind, FaultKind::GuardPage as u32);

        let rec = FlightRecorder::<2>::new();
        assert_eq!(rec.capacity(), 2);
        assert_eq!(rec.read_slot(0), None);
        let s1 = rec
            .record(
                &report,
                FaultDisposition::ResumeCheckpoint { attempt: 1 },
                2,
            )
            .unwrap();
        let s2 = rec
            .record(&guard, FaultDisposition::ResumeCheckpoint { attempt: 2 }, 1)
            .unwrap();
        let s3 = rec
            .record(&guard, FaultDisposition::Quarantined, 0)
            .unwrap();
        assert_eq!((s1, s2, s3), (1, 2, 3));
        assert_eq!(rec.total_recorded(), 3);
        assert_eq!(rec.dropped_count(), 1);
        let slot0 = rec.read_slot(0).expect("slot 0 populated");
        assert_eq!(slot0.seq, 3);
        assert_eq!(slot0.disposition_code, FLIGHT_DISP_QUARANTINED);
        let slot1 = rec.read_slot(1).expect("slot 1 populated");
        assert_eq!(slot1.seq, 2);
        assert_eq!(slot1.restored_pages, 1);

        // Invalid report must NOT increment next_seq or write a slot.
        let mut bad = guard;
        bad.reserved = 1;
        assert_eq!(
            rec.record(&bad, FaultDisposition::Quarantined, 0),
            Err(RecoverError::NonZeroReserved)
        );
        assert_eq!(rec.total_recorded(), 3);
        assert_eq!(rec.dropped_count(), 1);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_flight_recorder_never_returns_torn_record() {
        loom::model(|| {
            let rec = Arc::new(FlightRecorder::<2>::new());
            let writer = Arc::clone(&rec);
            let reader = Arc::clone(&rec);
            let report = FaultReport::new(
                FaultKind::SegvAccErr,
                ElysiaFaultPolicy::SafeResumeCheckpoint,
                0xCAFE_BABE,
                0x1111_2222,
                0x3333_4444,
                FaultAccessFlags::default(),
                1,
                99,
            );
            let t_w = thread::spawn(move || {
                let _ = writer.record(
                    &report,
                    FaultDisposition::ResumeCheckpoint { attempt: 1 },
                    4,
                );
            });
            let t_r = thread::spawn(move || reader.read_slot(0));
            t_w.join().unwrap();
            if let Some(got) = t_r.join().unwrap() {
                assert_eq!(got.seq, 1);
                assert_eq!(got.fault_addr, 0xCAFE_BABE);
                assert_eq!(got.fault_ip, 0x1111_2222);
                assert_eq!(got.fault_sp, 0x3333_4444);
                assert_eq!(got.timestamp_ns, 99);
                assert_eq!(got.restored_pages, 4);
                assert_eq!(got.disposition_code, FLIGHT_DISP_RESUME_CHECKPOINT);
            }
        });
    }
}
