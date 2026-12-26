//! Easy Anti-Cheat (EAC) Linux v2 kernel lockdown policy, `PhiLia093`
//! `elysian-eac` UKI handoff enforcement, signed module / `ptrace` / `kmem`
//! lockdown gates, and single-word monotonic atomic latch (`DAB-624`).
//!
//! Uses `loom::sync::atomic` strictly under `#[cfg(all(test, loom))]`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU8, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU8, Ordering};

/// Opt-in activation state for the EAC Linux v2 kernel lockdown profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacProfileState {
    /// Profile disabled (default; preserves standard desktop/server behavior).
    Disabled,
    /// Evaluate invariants and audit gaps without blocking operations.
    Audit,
    /// Fail closed on every violated EAC Linux v2 lockdown or handoff invariant.
    Enforcing,
}

/// Monotonic kernel lockdown tier for EAC Linux v2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum EacLockdownLevel {
    /// No lockdown enforced.
    None = 0,
    /// Blocks unsigned modules, `kexec`, unsigned BPF, `kmem` writes, and unverified `ptrace`.
    Integrity = 1,
    /// Additionally blocks kernel memory reads (`/dev/mem`, `/dev/kmem`, `/proc/kcore`).
    Confidentiality = 2,
}

impl EacLockdownLevel {
    const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            1 => Self::Integrity,
            2 | 3 => Self::Confidentiality,
            _ => Self::None,
        }
    }

    /// Returns `true` when `self` enforces at least `required`.
    #[must_use]
    pub const fn at_least(self, required: Self) -> bool {
        (self as u8) >= (required as u8)
    }

    /// Returns the stricter of `self` and `other`.
    #[must_use]
    pub const fn tighten(self, other: Self) -> Self {
        if (self as u8) >= (other as u8) {
            self
        } else {
            other
        }
    }
}

/// Expected boot-handoff invariants for an `elysian-eac` UKI launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EacHandoffExpectation {
    /// Require active UEFI Secure Boot enforcement.
    pub require_secure_boot: bool,
    /// Require active firmware TPM 2.0 PCR banks.
    pub require_tpm2: bool,
    /// Require verified pre-boot DMA locking.
    pub require_dma_lock: bool,
    /// Require a populated KARL/FG-KASLR slot (`PL093HND` bytes `48..60`).
    pub require_karl: bool,
    /// Minimum required signed `.vdb` driver blocklist anti-rollback epoch (`0` disables check).
    pub min_blocklist_epoch: u32,
}

impl EacHandoffExpectation {
    /// Strict default expectations for the `elysian-eac` UKI profile.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            require_secure_boot: true,
            require_tpm2: true,
            require_dma_lock: true,
            require_karl: true,
            min_blocklist_epoch: 1,
        }
    }
}

/// Boot-time posture observed from `PhiLia093` `PL093HND`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EacHandoffObserved {
    /// True when Secure Boot is in User or Deployed enforcing mode.
    pub secure_boot_enforcing: bool,
    /// Active TPM 2.0 PCR bank bitmask (`0` when absent).
    pub tpm2_pcr_banks: u32,
    /// True when pre-boot DMA locking is active.
    pub dma_locked: bool,
    /// Boot-generation counter from `PL093HND` bytes `48..52`.
    pub karl_boot_gen: u32,
    /// Truncated seed commitment from `PL093HND` bytes `52..60`.
    pub karl_seed_commitment: u64,
    /// True when a signed `.vdb` driver blocklist was verified and loaded.
    pub blocklist_loaded: bool,
    /// Anti-rollback epoch of the loaded driver blocklist.
    pub blocklist_epoch: u32,
}

/// Kernel operation gated by EAC Linux v2 lockdown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacGateOp {
    /// Load a kernel module (`signed = true` only when signature verified against trusted keyring).
    LoadKernelModule {
        /// Whether the module signature verified cleanly.
        signed: bool,
    },
    /// Attempt `ptrace` or `process_vm_{read,write}v` against a protected game process.
    PtraceProtectedTarget {
        /// Whether the subject is a registered EAC agent.
        subject_verified_eac: bool,
        /// Whether the subject binary signature verified cleanly.
        subject_signed: bool,
    },
    /// Read from `/dev/mem`.
    ReadDevMem,
    /// Write to `/dev/mem`.
    WriteDevMem,
    /// Read from `/dev/kmem`.
    ReadDevKmem,
    /// Write to `/dev/kmem`.
    WriteDevKmem,
    /// Read from `/proc/kcore`.
    ReadProcKcore,
    /// Invoke `kexec_load` / `kexec_file_load`.
    KexecLoad,
    /// Load unsigned eBPF program.
    LoadUnsignedBpf,
    /// Mutate `debugfs` tracing/kernel interfaces.
    DebugfsWrite,
}

/// Fail-closed rejection returned by EAC Linux v2 handoff or runtime gate checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EacV2Error {
    /// Secure Boot is not enforcing.
    SecureBootRequired,
    /// TPM 2.0 reported no active PCR banks.
    Tpm2Unavailable,
    /// Pre-boot DMA locking is required but inactive.
    DmaLockRequired,
    /// KARL/FG-KASLR handoff slot is partially populated.
    KarlHandoffPartial,
    /// KARL/FG-KASLR handoff slot is missing when required.
    KarlHandoffRequired,
    /// Driver blocklist is missing or below the minimum anti-rollback epoch.
    BlocklistEpochTooLow,
    /// Attempted to downgrade the monotonic lockdown tier.
    LockdownDowngrade,
    /// Attempted to mutate an already-sealed EAC lockdown profile.
    ProfileSealed,
    /// Unsigned kernel module loading is forbidden.
    UnsignedModuleForbidden,
    /// `ptrace` against a protected target is restricted to signed verified EAC agents.
    PtraceForbidden,
    /// Kernel memory access (`/dev/mem`, `/dev/kmem`, `/proc/kcore`) is forbidden.
    KmemAccessForbidden,
    /// `kexec_load` is forbidden under EAC lockdown.
    KexecForbidden,
    /// Unsigned BPF loading is forbidden under EAC lockdown.
    UnsignedBpfForbidden,
    /// `debugfs` writes are forbidden under EAC lockdown.
    DebugfsForbidden,
}

/// Returns `true` when `(boot_gen, seed_commitment)` is well-formed (both zero or both non-zero).
#[must_use]
pub const fn karl_pair_well_formed(boot_gen: u32, seed_commitment: u64) -> bool {
    (boot_gen == 0) == (seed_commitment == 0)
}

/// Enforces `PhiLia093` `elysian-eac` UKI handoff invariants prior to enabling EAC Linux v2.
///
/// Returns `Ok(false)` when `profile == EacProfileState::Disabled`, `Ok(true)` when
/// enforcement checks pass (or audit mode accepts a non-partial slot), and fails closed
/// with [`EacV2Error`] on any gap in `Enforcing` mode.
pub const fn enforce_eac_uki_handoff(
    profile: EacProfileState,
    exp: &EacHandoffExpectation,
    obs: &EacHandoffObserved,
) -> Result<bool, EacV2Error> {
    if matches!(profile, EacProfileState::Disabled) {
        return Ok(false);
    }
    if !karl_pair_well_formed(obs.karl_boot_gen, obs.karl_seed_commitment) {
        return Err(EacV2Error::KarlHandoffPartial);
    }
    if !matches!(profile, EacProfileState::Enforcing) {
        return Ok(true);
    }
    if exp.require_secure_boot && !obs.secure_boot_enforcing {
        return Err(EacV2Error::SecureBootRequired);
    }
    if exp.require_tpm2 && obs.tpm2_pcr_banks == 0 {
        return Err(EacV2Error::Tpm2Unavailable);
    }
    if exp.require_dma_lock && !obs.dma_locked {
        return Err(EacV2Error::DmaLockRequired);
    }
    if exp.require_karl && obs.karl_boot_gen == 0 {
        return Err(EacV2Error::KarlHandoffRequired);
    }
    if exp.min_blocklist_epoch > 0
        && (!obs.blocklist_loaded || obs.blocklist_epoch < exp.min_blocklist_epoch)
    {
        return Err(EacV2Error::BlocklistEpochTooLow);
    }
    Ok(true)
}

/// Evaluates signed-module, `ptrace`, `kmem`, `kexec`, BPF, and `debugfs` lockdown gates.
pub const fn check_eac_v2_gate(
    profile: EacProfileState,
    level: EacLockdownLevel,
    op: EacGateOp,
) -> Result<(), EacV2Error> {
    if !matches!(profile, EacProfileState::Enforcing) {
        return Ok(());
    }
    match op {
        EacGateOp::LoadKernelModule { signed } => {
            if !signed {
                Err(EacV2Error::UnsignedModuleForbidden)
            } else {
                Ok(())
            }
        }
        EacGateOp::PtraceProtectedTarget {
            subject_verified_eac,
            subject_signed,
        } => {
            if subject_verified_eac && subject_signed {
                Ok(())
            } else {
                Err(EacV2Error::PtraceForbidden)
            }
        }
        EacGateOp::WriteDevMem | EacGateOp::WriteDevKmem => Err(EacV2Error::KmemAccessForbidden),
        EacGateOp::ReadDevMem | EacGateOp::ReadDevKmem | EacGateOp::ReadProcKcore => {
            if level.at_least(EacLockdownLevel::Confidentiality) {
                Err(EacV2Error::KmemAccessForbidden)
            } else {
                Ok(())
            }
        }
        EacGateOp::KexecLoad => Err(EacV2Error::KexecForbidden),
        EacGateOp::LoadUnsignedBpf => Err(EacV2Error::UnsignedBpfForbidden),
        EacGateOp::DebugfsWrite => Err(EacV2Error::DebugfsForbidden),
    }
}

/// Bitmask: profile sealed (no further transitions allowed).
const EAC_SEALED_BIT: u8 = 1 << 2;
/// Bitmask: KARL/FG-KASLR boot-generation slot verified and bound.
const EAC_KARL_BOUND_BIT: u8 = 1 << 3;

/// Single-word lock-free monotonic EAC Linux v2 lockdown latch.
///
/// Bits `0..=1` store [`EacLockdownLevel`]; bit `2` is the absorbing seal flag;
/// bit `3` records KARL slot binding. Packing all fields in one `AtomicU8`
/// prevents any split-atomic intermediate state from being observed by readers.
pub struct AtomicEacLockdownLatch {
    state: AtomicU8,
}

impl AtomicEacLockdownLatch {
    /// Creates an unlocked, unsealed latch (`EacLockdownLevel::None`).
    #[cfg(not(all(test, loom)))]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Creates an unlocked, unsealed latch under Loom.
    #[cfg(all(test, loom))]
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(0),
        }
    }

    /// Returns the current monotonic lockdown tier.
    #[must_use]
    pub fn level(&self) -> EacLockdownLevel {
        EacLockdownLevel::from_bits(self.state.load(Ordering::Acquire))
    }

    /// Returns `true` once the profile has been sealed.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        (self.state.load(Ordering::Acquire) & EAC_SEALED_BIT) != 0
    }

    /// Returns `true` once a valid KARL handoff slot has been bound.
    #[must_use]
    pub fn is_karl_bound(&self) -> bool {
        (self.state.load(Ordering::Acquire) & EAC_KARL_BOUND_BIT) != 0
    }

    /// Monotonically escalates the lockdown tier to `target`.
    ///
    /// Rejects downgrades with [`EacV2Error::LockdownDowngrade`] and post-seal
    /// mutations with [`EacV2Error::ProfileSealed`].
    pub fn escalate(&self, target: EacLockdownLevel) -> Result<EacLockdownLevel, EacV2Error> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & EAC_SEALED_BIT) != 0 {
                return Err(EacV2Error::ProfileSealed);
            }
            let cur_level = EacLockdownLevel::from_bits(cur);
            if !target.at_least(cur_level) {
                return Err(EacV2Error::LockdownDowngrade);
            }
            let next = (cur & !0b11) | (target as u8);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(target),
                Err(observed) => cur = observed,
            }
        }
    }

    /// Atomically binds KARL verification (when `karl_bound` is true), enforces
    /// at least `min_level`, and sets the absorbing seal bit in one CAS word.
    pub fn seal(
        &self,
        min_level: EacLockdownLevel,
        karl_bound: bool,
    ) -> Result<EacLockdownLevel, EacV2Error> {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            if (cur & EAC_SEALED_BIT) != 0 {
                return Err(EacV2Error::ProfileSealed);
            }
            let next_level = EacLockdownLevel::from_bits(cur).tighten(min_level);
            let mut next = (cur & !0b11) | (next_level as u8) | EAC_SEALED_BIT;
            if karl_bound {
                next |= EAC_KARL_BOUND_BIT;
            }
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(next_level),
                Err(observed) => cur = observed,
            }
        }
    }
}

impl Default for AtomicEacLockdownLatch {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    fn passing_obs() -> EacHandoffObserved {
        EacHandoffObserved {
            secure_boot_enforcing: true,
            tpm2_pcr_banks: 0x07,
            dma_locked: true,
            karl_boot_gen: 15,
            karl_seed_commitment: 0xdead_beef_1234_5678,
            blocklist_loaded: true,
            blocklist_epoch: 3,
        }
    }

    #[test]
    fn handoff_enforcement_fails_closed_on_every_gap() {
        let exp = EacHandoffExpectation::strict();
        let obs = passing_obs();
        assert_eq!(
            enforce_eac_uki_handoff(
                EacProfileState::Disabled,
                &exp,
                &EacHandoffObserved::default()
            ),
            Ok(false)
        );
        assert_eq!(
            enforce_eac_uki_handoff(EacProfileState::Enforcing, &exp, &obs),
            Ok(true)
        );

        let mut bad = obs;
        bad.secure_boot_enforcing = false;
        assert_eq!(
            enforce_eac_uki_handoff(EacProfileState::Enforcing, &exp, &bad),
            Err(EacV2Error::SecureBootRequired)
        );

        let mut bad = obs;
        bad.tpm2_pcr_banks = 0;
        assert_eq!(
            enforce_eac_uki_handoff(EacProfileState::Enforcing, &exp, &bad),
            Err(EacV2Error::Tpm2Unavailable)
        );

        let mut bad = obs;
        bad.dma_locked = false;
        assert_eq!(
            enforce_eac_uki_handoff(EacProfileState::Enforcing, &exp, &bad),
            Err(EacV2Error::DmaLockRequired)
        );

        let mut bad = obs;
        bad.karl_seed_commitment = 0;
        assert_eq!(
            enforce_eac_uki_handoff(EacProfileState::Enforcing, &exp, &bad),
            Err(EacV2Error::KarlHandoffPartial)
        );

        let mut bad = obs;
        bad.karl_boot_gen = 0;
        bad.karl_seed_commitment = 0;
        assert_eq!(
            enforce_eac_uki_handoff(EacProfileState::Enforcing, &exp, &bad),
            Err(EacV2Error::KarlHandoffRequired)
        );

        let mut bad = obs;
        bad.blocklist_epoch = 0;
        assert_eq!(
            enforce_eac_uki_handoff(EacProfileState::Enforcing, &exp, &bad),
            Err(EacV2Error::BlocklistEpochTooLow)
        );
    }

    #[test]
    fn gate_enforces_module_ptrace_and_kmem_lockdown() {
        assert!(
            check_eac_v2_gate(
                EacProfileState::Disabled,
                EacLockdownLevel::None,
                EacGateOp::WriteDevKmem
            )
            .is_ok()
        );
        assert_eq!(
            check_eac_v2_gate(
                EacProfileState::Enforcing,
                EacLockdownLevel::Integrity,
                EacGateOp::LoadKernelModule { signed: false }
            ),
            Err(EacV2Error::UnsignedModuleForbidden)
        );
        assert!(
            check_eac_v2_gate(
                EacProfileState::Enforcing,
                EacLockdownLevel::Integrity,
                EacGateOp::LoadKernelModule { signed: true }
            )
            .is_ok()
        );
        assert_eq!(
            check_eac_v2_gate(
                EacProfileState::Enforcing,
                EacLockdownLevel::Integrity,
                EacGateOp::PtraceProtectedTarget {
                    subject_verified_eac: true,
                    subject_signed: false
                }
            ),
            Err(EacV2Error::PtraceForbidden)
        );
        assert!(
            check_eac_v2_gate(
                EacProfileState::Enforcing,
                EacLockdownLevel::Integrity,
                EacGateOp::PtraceProtectedTarget {
                    subject_verified_eac: true,
                    subject_signed: true
                }
            )
            .is_ok()
        );
        assert_eq!(
            check_eac_v2_gate(
                EacProfileState::Enforcing,
                EacLockdownLevel::Integrity,
                EacGateOp::WriteDevKmem
            ),
            Err(EacV2Error::KmemAccessForbidden)
        );
        assert!(
            check_eac_v2_gate(
                EacProfileState::Enforcing,
                EacLockdownLevel::Integrity,
                EacGateOp::ReadProcKcore
            )
            .is_ok()
        );
        assert_eq!(
            check_eac_v2_gate(
                EacProfileState::Enforcing,
                EacLockdownLevel::Confidentiality,
                EacGateOp::ReadProcKcore
            ),
            Err(EacV2Error::KmemAccessForbidden)
        );
    }

    #[test]
    fn latch_escalates_monotonically_and_seals() {
        let latch = AtomicEacLockdownLatch::new();
        assert_eq!(latch.level(), EacLockdownLevel::None);
        assert_eq!(
            latch.escalate(EacLockdownLevel::Integrity),
            Ok(EacLockdownLevel::Integrity)
        );
        assert_eq!(
            latch.escalate(EacLockdownLevel::None),
            Err(EacV2Error::LockdownDowngrade)
        );
        assert_eq!(
            latch.seal(EacLockdownLevel::Confidentiality, true),
            Ok(EacLockdownLevel::Confidentiality)
        );
        assert!(latch.is_sealed());
        assert!(latch.is_karl_bound());
        assert_eq!(
            latch.escalate(EacLockdownLevel::Confidentiality),
            Err(EacV2Error::ProfileSealed)
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_eac_lockdown_latch_monotonic_and_single_seal() {
        loom::model(|| {
            let latch = Arc::new(AtomicEacLockdownLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let lr = Arc::clone(&latch);

            let t1 = thread::spawn(move || l1.seal(EacLockdownLevel::Integrity, true));
            let t2 = thread::spawn(move || l2.seal(EacLockdownLevel::Confidentiality, false));
            let tr = thread::spawn(move || (lr.is_sealed(), lr.level(), lr.is_karl_bound()));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            let (seen_sealed, seen_level, seen_karl) = tr.join().unwrap();

            assert_ne!(r1.is_ok(), r2.is_ok());
            assert!(latch.is_sealed());
            if r1.is_ok() {
                assert_eq!(latch.level(), EacLockdownLevel::Integrity);
                assert!(latch.is_karl_bound());
            } else {
                assert_eq!(latch.level(), EacLockdownLevel::Confidentiality);
                assert!(!latch.is_karl_bound());
            }
            if seen_sealed {
                assert!(seen_level.at_least(EacLockdownLevel::Integrity));
                assert_eq!(seen_karl, r1.is_ok());
            }
        });
    }

    #[test]
    fn loom_eac_lockdown_escalate_never_downgrades() {
        loom::model(|| {
            let latch = Arc::new(AtomicEacLockdownLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);

            let t1 = thread::spawn(move || l1.escalate(EacLockdownLevel::Confidentiality));
            let t2 = thread::spawn(move || l2.escalate(EacLockdownLevel::Integrity));

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert_eq!(r1, Ok(EacLockdownLevel::Confidentiality));
            assert_eq!(latch.level(), EacLockdownLevel::Confidentiality);
            assert!(matches!(
                r2,
                Ok(EacLockdownLevel::Integrity) | Err(EacV2Error::LockdownDowngrade)
            ));
        });
    }
}
