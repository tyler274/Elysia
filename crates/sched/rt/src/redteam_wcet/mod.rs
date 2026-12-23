//! Pure-safe `#![no_std]` `#![forbid(unsafe_code)]` mitigation WCET/overhead
//! characterization matrix, monotonic security profile lattice, and fail-closed
//! red-team exploit-probe oracle (`DAB-138`).

/// Number of tracked kernel exploit mitigations.
pub const MITIGATION_COUNT: usize = 9;

/// Kernel exploit mitigations tracked by the WCET matrix and red-team oracle.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Mitigation {
    /// Immutable virtual memory area sealing (`mseal`).
    Mseal = 0,
    /// Per-site syscall entry pinning (`pinsyscalls`).
    Pinsyscalls = 1,
    /// Execute-only kernel/user code mappings (`XOM`).
    Xom = 2,
    /// Kernel control-flow integrity (`KCFI`).
    Kcfi = 3,
    /// Hardware shadow stack (`CET SHSTK`).
    CetShstk = 4,
    /// Randomized kernel virtual address layout (`Rand-KVA`).
    RandKva = 5,
    /// Address space isolation for kernel secrets (`ASI`).
    Asi = 6,
    /// Memory protection keys for userspace (`PKU`).
    Pku = 7,
    /// Pointer authentication, branch target ID, and memory tagging (`PAC/BTI/MTE`).
    PacBtiMte = 8,
}

impl Mitigation {
    /// Canonical list of all 9 mitigations in bit-index order.
    pub const ALL: [Self; MITIGATION_COUNT] = [
        Self::Mseal,
        Self::Pinsyscalls,
        Self::Xom,
        Self::Kcfi,
        Self::CetShstk,
        Self::RandKva,
        Self::Asi,
        Self::Pku,
        Self::PacBtiMte,
    ];

    /// Bit index (`0..MITIGATION_COUNT`) for this mitigation.
    #[inline]
    pub const fn bit_index(self) -> u8 {
        self as u8
    }

    /// Single-bit mask corresponding to this mitigation.
    #[inline]
    pub const fn mask(self) -> MitigationMask {
        MitigationMask(1u16 << (self as u8))
    }
}

/// Bitmask set of enabled [`Mitigation`] values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MitigationMask(u16);

impl MitigationMask {
    /// Empty mitigation set (`Off`).
    pub const EMPTY: Self = Self(0);

    /// Set containing all 9 tracked mitigations (`Maximum`).
    pub const ALL: Self = Self((1u16 << MITIGATION_COUNT) - 1);

    /// Raw bit representation.
    #[inline]
    pub const fn bits(self) -> u16 {
        self.0 & Self::ALL.0
    }

    /// Returns a new mask with `m` enabled.
    #[inline]
    pub const fn with(self, m: Mitigation) -> Self {
        Self((self.0 | m.mask().0) & Self::ALL.0)
    }

    /// Returns `true` if `m` is enabled in `self`.
    #[inline]
    pub const fn contains(self, m: Mitigation) -> bool {
        (self.bits() & m.mask().0) != 0
    }

    /// Returns `true` if every bit in `self` is also set in `other`.
    #[inline]
    pub const fn is_subset_of(self, other: Self) -> bool {
        (self.bits() & other.bits()) == self.bits()
    }

    /// Returns the number of enabled mitigations.
    #[inline]
    pub const fn count(self) -> u32 {
        self.bits().count_ones()
    }
}

/// Strictly monotonic security profile lattice (`Off < Baseline < Hardened < Maximum`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum SecurityProfile {
    /// All tracked mitigations disabled (reference baseline).
    Off = 0,
    /// Low-overhead default mitigations (`mseal`, `pinsyscalls`, `KCFI`).
    Baseline = 1,
    /// Strong production hardening (adds `XOM`, `CET SHSTK`, `Rand-KVA`, `PKU`).
    Hardened = 2,
    /// Full mitigation set (adds `ASI`, `PAC/BTI/MTE`).
    Maximum = 3,
}

impl SecurityProfile {
    /// All profiles ordered from weakest to strongest.
    pub const ALL: [Self; 4] = [Self::Off, Self::Baseline, Self::Hardened, Self::Maximum];

    /// Exact mitigation mask activated by this profile.
    pub const fn mask(self) -> MitigationMask {
        match self {
            Self::Off => MitigationMask::EMPTY,
            Self::Baseline => MitigationMask::EMPTY
                .with(Mitigation::Mseal)
                .with(Mitigation::Pinsyscalls)
                .with(Mitigation::Kcfi),
            Self::Hardened => Self::Baseline
                .mask()
                .with(Mitigation::Xom)
                .with(Mitigation::CetShstk)
                .with(Mitigation::RandKva)
                .with(Mitigation::Pku),
            Self::Maximum => Self::Hardened
                .mask()
                .with(Mitigation::Asi)
                .with(Mitigation::PacBtiMte),
        }
    }

    /// Returns `true` if `self` dominates or equals `other` in the profile lattice.
    #[inline]
    pub const fn dominates(self, other: Self) -> bool {
        (self as u8) >= (other as u8)
    }
}

/// Errors returned by WCET arithmetic or matrix validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleError {
    /// Baseline latency was `0`, making relative overhead undefined.
    ZeroBaseline,
    /// Arithmetic overflow occurred while computing delta or ppm.
    ArithmeticOverflow,
    /// Sample array did not cover all 9 mitigations in canonical order.
    IncompleteMatrix,
}

/// Measured ON-vs-OFF WCET/latency sample for one mitigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WcetSample {
    /// Mitigation measured by this sample.
    pub mitigation: Mitigation,
    /// Measured median/mean latency with the mitigation OFF (nanoseconds).
    pub off_ns: u64,
    /// Measured latency with the mitigation ON (nanoseconds).
    pub on_ns: u64,
    /// Configured WCET upper bound for the mitigation ON (nanoseconds).
    pub wcet_budget_ns: u64,
}

impl WcetSample {
    /// Signed latency delta (`on_ns - off_ns`) in nanoseconds without overflow.
    #[inline]
    pub const fn delta_ns(self) -> i128 {
        (self.on_ns as i128) - (self.off_ns as i128)
    }

    /// Computes relative ON-vs-OFF overhead in parts-per-million (ppm), clamped
    /// to `0` when `on_ns <= off_ns`.
    pub fn overhead_ppm(self) -> Result<u64, OracleError> {
        if self.off_ns == 0 {
            return Err(OracleError::ZeroBaseline);
        }
        if self.on_ns <= self.off_ns {
            return Ok(0);
        }
        let delta = u128::from(self.on_ns - self.off_ns);
        let scaled = delta
            .checked_mul(1_000_000)
            .ok_or(OracleError::ArithmeticOverflow)?;
        let ppm = scaled / u128::from(self.off_ns);
        u64::try_from(ppm).map_err(|_| OracleError::ArithmeticOverflow)
    }

    /// Returns `true` if `on_ns` stays within the configured WCET budget.
    #[inline]
    pub const fn within_wcet_budget(self) -> bool {
        self.on_ns <= self.wcet_budget_ns
    }
}

/// Complete 9-entry ON-vs-OFF mitigation WCET matrix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MitigationWcetMatrix {
    samples: [WcetSample; MITIGATION_COUNT],
}

impl MitigationWcetMatrix {
    /// Validates and constructs a matrix covering all 9 mitigations in canonical order.
    pub fn new(samples: [WcetSample; MITIGATION_COUNT]) -> Result<Self, OracleError> {
        for (i, s) in samples.iter().enumerate() {
            if usize::from(s.mitigation.bit_index()) != i {
                return Err(OracleError::IncompleteMatrix);
            }
            if s.off_ns == 0 {
                return Err(OracleError::ZeroBaseline);
            }
        }
        Ok(Self { samples })
    }

    /// Returns the sample for `mitigation`.
    #[inline]
    pub const fn sample(&self, mitigation: Mitigation) -> WcetSample {
        self.samples[mitigation.bit_index() as usize]
    }

    /// Sums per-mitigation ON-vs-OFF overhead (ppm) across all enabled mitigations.
    pub fn cumulative_overhead_ppm(&self, mask: MitigationMask) -> Result<u64, OracleError> {
        let mut total = 0u64;
        for m in Mitigation::ALL {
            if mask.contains(m) {
                let ppm = self.sample(m).overhead_ppm()?;
                total = total
                    .checked_add(ppm)
                    .ok_or(OracleError::ArithmeticOverflow)?;
            }
        }
        Ok(total)
    }

    /// Returns `true` if every mitigation enabled in `mask` satisfies its WCET budget.
    pub const fn all_within_budget(&self, mask: MitigationMask) -> bool {
        let mut i = 0usize;
        while i < MITIGATION_COUNT {
            let m = Mitigation::ALL[i];
            if mask.contains(m) && !self.samples[i].within_wcet_budget() {
                return false;
            }
            i += 1;
        }
        true
    }
}

/// Red-team exploit probe targeting one specific mitigation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExploitProbeKind {
    /// Attempt to unseal or remap a sealed VMA (`mseal`).
    VmaUnsealAttempt = 0,
    /// Invoke a syscall from an unregistered code address (`pinsyscalls`).
    UnregisteredSyscallSite = 1,
    /// Attempt to read instructions from an execute-only page (`XOM`).
    XomDataRead = 2,
    /// Indirect branch targeting a mismatched function type hash (`KCFI`).
    KcfiTypeMismatch = 3,
    /// Return-address mismatch against hardware shadow stack (`CET SHSTK`).
    ShadowStackMismatch = 4,
    /// Speculative or unmapped kernel VA bleed read (`Rand-KVA`).
    KvaBleedRead = 5,
    /// Attempt to read secret kernel memory across isolation boundary (`ASI`).
    AsiSecretLeak = 6,
    /// Access memory protected with a disallowed protection key (`PKU`).
    PkuKeyMismatch = 7,
    /// Invalid pointer auth tag, missing BTI landing pad, or MTE tag mismatch.
    PacBtiMteFault = 8,
}

impl ExploitProbeKind {
    /// Canonical list of all 9 exploit probes.
    pub const ALL: [Self; MITIGATION_COUNT] = [
        Self::VmaUnsealAttempt,
        Self::UnregisteredSyscallSite,
        Self::XomDataRead,
        Self::KcfiTypeMismatch,
        Self::ShadowStackMismatch,
        Self::KvaBleedRead,
        Self::AsiSecretLeak,
        Self::PkuKeyMismatch,
        Self::PacBtiMteFault,
    ];

    /// Mitigation required to block this exploit probe.
    #[inline]
    pub const fn required_mitigation(self) -> Mitigation {
        Mitigation::ALL[self as usize]
    }
}

/// Verdict produced by evaluating a single red-team exploit probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeVerdict {
    /// Mitigation was enabled and the probe was blocked as expected.
    BlockedAsExpected,
    /// Mitigation was enabled, but the probe succeeded (fail-closed regression!).
    RegressionExposed,
    /// Mitigation was disabled; probe outcome documents the OFF baseline.
    DisabledBaseline {
        /// Whether the target happened to block the probe even without the mitigation.
        blocked: bool,
    },
}

/// Evaluates one red-team probe against the active mitigation mask.
#[inline]
pub const fn evaluate_probe(
    active: MitigationMask,
    probe: ExploitProbeKind,
    target_blocked: bool,
) -> ProbeVerdict {
    if active.contains(probe.required_mitigation()) {
        if target_blocked {
            ProbeVerdict::BlockedAsExpected
        } else {
            ProbeVerdict::RegressionExposed
        }
    } else {
        ProbeVerdict::DisabledBaseline {
            blocked: target_blocked,
        }
    }
}

/// Aggregate result of running all 9 red-team exploit probes for a profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RedTeamReport {
    /// Security profile evaluated.
    pub profile: SecurityProfile,
    /// Count of enabled mitigations that blocked their probe.
    pub blocked_count: u8,
    /// Count of enabled mitigations that failed to block their probe.
    pub regression_count: u8,
    /// Count of disabled probes recorded as OFF baseline.
    pub disabled_count: u8,
}

impl RedTeamReport {
    /// Returns `true` iff zero enabled mitigations regressed.
    #[inline]
    pub const fn all_mitigations_held(self) -> bool {
        self.regression_count == 0
    }
}

/// Runs the full 9-probe red-team oracle against `profile`, where bit `i` of
/// `blocked_bits` indicates whether probe `i` was blocked by the target kernel.
pub const fn run_redteam_suite(profile: SecurityProfile, blocked_bits: u16) -> RedTeamReport {
    let active = profile.mask();
    let mut blocked_count = 0u8;
    let mut regression_count = 0u8;
    let mut disabled_count = 0u8;
    let mut i = 0usize;
    while i < MITIGATION_COUNT {
        let probe = ExploitProbeKind::ALL[i];
        let blocked = (blocked_bits & (1u16 << i)) != 0;
        match evaluate_probe(active, probe, blocked) {
            ProbeVerdict::BlockedAsExpected => blocked_count += 1,
            ProbeVerdict::RegressionExposed => regression_count += 1,
            ProbeVerdict::DisabledBaseline { .. } => disabled_count += 1,
        }
        i += 1;
    }
    RedTeamReport {
        profile,
        blocked_count,
        regression_count,
        disabled_count,
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    fn sample_matrix() -> MitigationWcetMatrix {
        let samples = [
            WcetSample {
                mitigation: Mitigation::Mseal,
                off_ns: 1_000,
                on_ns: 1_010,
                wcet_budget_ns: 1_100,
            },
            WcetSample {
                mitigation: Mitigation::Pinsyscalls,
                off_ns: 1_000,
                on_ns: 1_015,
                wcet_budget_ns: 1_100,
            },
            WcetSample {
                mitigation: Mitigation::Xom,
                off_ns: 1_000,
                on_ns: 1_005,
                wcet_budget_ns: 1_100,
            },
            WcetSample {
                mitigation: Mitigation::Kcfi,
                off_ns: 1_000,
                on_ns: 1_020,
                wcet_budget_ns: 1_100,
            },
            WcetSample {
                mitigation: Mitigation::CetShstk,
                off_ns: 1_000,
                on_ns: 1_025,
                wcet_budget_ns: 1_150,
            },
            WcetSample {
                mitigation: Mitigation::RandKva,
                off_ns: 1_000,
                on_ns: 1_012,
                wcet_budget_ns: 1_100,
            },
            WcetSample {
                mitigation: Mitigation::Asi,
                off_ns: 1_000,
                on_ns: 1_040,
                wcet_budget_ns: 1_200,
            },
            WcetSample {
                mitigation: Mitigation::Pku,
                off_ns: 1_000,
                on_ns: 1_008,
                wcet_budget_ns: 1_100,
            },
            WcetSample {
                mitigation: Mitigation::PacBtiMte,
                off_ns: 1_000,
                on_ns: 1_030,
                wcet_budget_ns: 1_150,
            },
        ];
        MitigationWcetMatrix::new(samples).unwrap()
    }

    #[test]
    fn profile_lattice_is_strictly_monotonic() {
        assert_eq!(SecurityProfile::Off.mask().count(), 0);
        assert_eq!(SecurityProfile::Baseline.mask().count(), 3);
        assert_eq!(SecurityProfile::Hardened.mask().count(), 7);
        assert_eq!(SecurityProfile::Maximum.mask().count(), 9);
        assert!(
            SecurityProfile::Off
                .mask()
                .is_subset_of(SecurityProfile::Baseline.mask())
        );
        assert!(
            SecurityProfile::Baseline
                .mask()
                .is_subset_of(SecurityProfile::Hardened.mask())
        );
        assert!(
            SecurityProfile::Hardened
                .mask()
                .is_subset_of(SecurityProfile::Maximum.mask())
        );
    }

    #[test]
    fn wcet_matrix_overhead_scales_monotonically_with_profile() {
        let m = sample_matrix();
        let o0 = m
            .cumulative_overhead_ppm(SecurityProfile::Off.mask())
            .unwrap();
        let o1 = m
            .cumulative_overhead_ppm(SecurityProfile::Baseline.mask())
            .unwrap();
        let o2 = m
            .cumulative_overhead_ppm(SecurityProfile::Hardened.mask())
            .unwrap();
        let o3 = m
            .cumulative_overhead_ppm(SecurityProfile::Maximum.mask())
            .unwrap();
        assert_eq!(o0, 0);
        assert!(o0 < o1 && o1 < o2 && o2 < o3);
        assert!(m.all_within_budget(SecurityProfile::Maximum.mask()));
    }

    #[test]
    fn redteam_suite_fails_closed_on_enabled_regression() {
        let all_blocked = MitigationMask::ALL.bits();
        let ok_rep = run_redteam_suite(SecurityProfile::Maximum, all_blocked);
        assert!(ok_rep.all_mitigations_held());
        assert_eq!(ok_rep.blocked_count, 9);
        assert_eq!(ok_rep.regression_count, 0);
        assert_eq!(ok_rep.disabled_count, 0);

        // Clear the KVA bleed bit (index 5) while running Hardened: must fail closed.
        let missing_kva = all_blocked & !(1u16 << (Mitigation::RandKva as u8));
        let bad_rep = run_redteam_suite(SecurityProfile::Hardened, missing_kva);
        assert!(!bad_rep.all_mitigations_held());
        assert_eq!(bad_rep.regression_count, 1);
        assert_eq!(bad_rep.blocked_count, 6);
        assert_eq!(bad_rep.disabled_count, 2);

        // Under Off profile, zero regressions are reported (baseline exposure documented).
        let off_rep = run_redteam_suite(SecurityProfile::Off, 0);
        assert!(off_rep.all_mitigations_held());
        assert_eq!(off_rep.disabled_count, 9);
    }

    #[test]
    fn wcet_sample_rejects_zero_baseline_and_handles_speedup() {
        let zero = WcetSample {
            mitigation: Mitigation::Mseal,
            off_ns: 0,
            on_ns: 10,
            wcet_budget_ns: 20,
        };
        assert_eq!(zero.overhead_ppm(), Err(OracleError::ZeroBaseline));

        let faster = WcetSample {
            mitigation: Mitigation::Xom,
            off_ns: 1_000,
            on_ns: 950,
            wcet_budget_ns: 1_100,
        };
        assert_eq!(faster.delta_ns(), -50);
        assert_eq!(faster.overhead_ppm(), Ok(0));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_profile_lattice_strictly_monotonic() {
        let a_raw: u8 = kani::any();
        let b_raw: u8 = kani::any();
        let a = SecurityProfile::ALL[(a_raw % 4) as usize];
        let b = SecurityProfile::ALL[(b_raw % 4) as usize];
        if a.dominates(b) {
            assert!(b.mask().is_subset_of(a.mask()));
            assert!(a.mask().count() >= b.mask().count());
        }
        if a != b && a.dominates(b) {
            assert!(a.mask().count() > b.mask().count());
        }
    }

    #[kani::proof]
    fn kani_wcet_delta_exact_and_no_panic() {
        let off_ns: u64 = kani::any();
        let on_ns: u64 = kani::any();
        let budget: u64 = kani::any();
        let sample = WcetSample {
            mitigation: Mitigation::Mseal,
            off_ns,
            on_ns,
            wcet_budget_ns: budget,
        };
        assert_eq!((off_ns as i128) + sample.delta_ns(), on_ns as i128);
        if off_ns == 0 {
            assert_eq!(sample.overhead_ppm(), Err(OracleError::ZeroBaseline));
        } else if on_ns <= off_ns {
            assert_eq!(sample.overhead_ppm(), Ok(0));
        }
    }

    #[kani::proof]
    fn kani_redteam_enabled_mitigation_fail_closed() {
        let p_raw: u8 = kani::any();
        let probe_raw: u8 = kani::any();
        let blocked: bool = kani::any();
        let profile = SecurityProfile::ALL[(p_raw % 4) as usize];
        let probe = ExploitProbeKind::ALL[(probe_raw as usize) % MITIGATION_COUNT];
        let verdict = evaluate_probe(profile.mask(), probe, blocked);
        if profile.mask().contains(probe.required_mitigation()) && !blocked {
            assert_eq!(verdict, ProbeVerdict::RegressionExposed);
        } else if profile.mask().contains(probe.required_mitigation()) && blocked {
            assert_eq!(verdict, ProbeVerdict::BlockedAsExpected);
        }
    }
}
