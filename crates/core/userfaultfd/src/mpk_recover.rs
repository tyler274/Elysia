//! Signal-free `UFFD_USER_MODE_ONLY` enforcement and x86_64 MPK/PKRU
//! protection-key fault-recovery integration (`DAB-243`).
//!
//! Pure-safe `#![no_std]` model:
//! - Requires `UFFD_USER_MODE_ONLY` and rejects kernel-mode faults when active.
//! - Never escalates to POSIX `SIGSEGV` when `no_signal` is configured.
//! - Decodes x86_64 `PKRU` `AD` (access-disable) and `WD` (write-disable) bit
//!   pairs for keys `0..16`, clearing only the faulting key's pair on restore.
//! - Bounds recovery attempts monotonically via a lock-free CAS loop.
//!
//! Uses `loom::sync::atomic` strictly under `#[cfg(all(test, loom))]`.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU32, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU32, Ordering};

use crate::{UFFD_USER_MODE_ONLY, UffdError, validate_api_handshake, validate_create_flags};

/// Number of x86_64 MPK protection keys encoded in the 32-bit `PKRU` register.
pub const MPK_MAX_KEYS: u8 = 16;

/// `PKRU` Access-Disable (`AD`) bit within a key's 2-bit field.
pub const PKRU_AD_BIT: u32 = 1 << 0;

/// `PKRU` Write-Disable (`WD`) bit within a key's 2-bit field.
pub const PKRU_WD_BIT: u32 = 1 << 1;

/// Validates `userfaultfd(2)` create flags and requires [`UFFD_USER_MODE_ONLY`].
pub const fn require_user_mode_only(flags: u32) -> Result<u32, UffdError> {
    if !validate_create_flags(flags) || (flags & UFFD_USER_MODE_ONLY) == 0 {
        return Err(UffdError::InvalidValue);
    }
    Ok(flags)
}

/// Validates a strictly signal-free `UFFD_USER_MODE_ONLY` setup handshake.
pub const fn validate_signal_free_uffd(
    flags: u32,
    api: u64,
    features: u64,
    no_signal: bool,
) -> Result<(), UffdError> {
    if !no_signal {
        return Err(UffdError::InvalidValue);
    }
    if require_user_mode_only(flags).is_err() {
        return Err(UffdError::InvalidValue);
    }
    if !validate_api_handshake(api, features) {
        return Err(UffdError::InvalidValue);
    }
    Ok(())
}

/// Returns `true` when `pkey`'s `PKRU` Access-Disable (`AD`) bit is set.
pub const fn pkru_access_denied(pkru: u32, pkey: u8) -> Result<bool, UffdError> {
    if pkey >= MPK_MAX_KEYS {
        return Err(UffdError::InvalidValue);
    }
    let shift = (pkey as u32) * 2;
    Ok(((pkru >> shift) & PKRU_AD_BIT) != 0)
}

/// Returns `true` when `pkey`'s `PKRU` Write-Disable (`WD`) bit is set.
pub const fn pkru_write_denied(pkru: u32, pkey: u8) -> Result<bool, UffdError> {
    if pkey >= MPK_MAX_KEYS {
        return Err(UffdError::InvalidValue);
    }
    let shift = (pkey as u32) * 2;
    Ok(((pkru >> shift) & PKRU_WD_BIT) != 0)
}

/// Clears selected `AD`/`WD` bits for `pkey` without disturbing any other key.
pub const fn pkru_clear_key_bits(
    pkru: u32,
    pkey: u8,
    clear_ad: bool,
    clear_wd: bool,
) -> Result<u32, UffdError> {
    if pkey >= MPK_MAX_KEYS {
        return Err(UffdError::InvalidValue);
    }
    let mut clear_mask = 0u32;
    if clear_ad {
        clear_mask |= PKRU_AD_BIT;
    }
    if clear_wd {
        clear_mask |= PKRU_WD_BIT;
    }
    let shift = (pkey as u32) * 2;
    Ok(pkru & !(clear_mask << shift))
}

/// Classification of an MPK/PKRU fault rejection or violation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpkFaultCause {
    /// `PKRU.AD` denied a read or write access to the key.
    AccessDenied,
    /// `PKRU.WD` denied a write access to the key.
    WriteDenied,
    /// Protection key index exceeded `0..16`.
    InvalidKey,
    /// Kernel-mode fault rejected under `UFFD_USER_MODE_ONLY`.
    KernelModeRejected,
    /// Policy disallowed recovery (missing `no_signal`, unallowlisted key, or budget exhausted).
    PolicyDenied,
}

/// Action returned by [`MpkRecoveryTracker::classify_and_consume`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpkRecoveryAction {
    /// Dispatch fault to the signal-free `userfaultfd(2)` handler queue.
    HandleInUffd {
        /// Protection key associated with the faulting page.
        pkey: u8,
        /// Whether the faulting access was a write.
        write: bool,
        /// Always `true`; confirms no POSIX `SIGSEGV` delivery.
        signal_free: bool,
    },
    /// Clear the faulting key's `PKRU` restriction bits and retry instruction.
    RestorePkruKey {
        /// Protection key whose `AD`/`WD` bits were cleared.
        pkey: u8,
        /// Updated 32-bit `PKRU` value with only `pkey`'s targeted bits cleared.
        updated_pkru: u32,
        /// Always `true`; confirms no POSIX `SIGSEGV` delivery.
        signal_free: bool,
    },
    /// Fail closed without sending a signal or mutating `PKRU`.
    EscalateFailClosed {
        /// Reason recovery was declined.
        cause: MpkFaultCause,
    },
}

/// Fault metadata passed to [`MpkRecoveryTracker::classify_and_consume`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpkFaultInfo {
    /// Hardware protection key (`0..16`).
    pub pkey: u8,
    /// Current 32-bit `PKRU` register value at the faulting instruction.
    pub pkru: u32,
    /// Faulting virtual address (`CR2`).
    pub fault_addr: u64,
    /// `true` if the faulting memory access was a write.
    pub is_write: bool,
    /// `true` if the faulting access originated in user mode (CPL3).
    pub is_user_mode: bool,
}

/// Policy configuring signal-free `userfaultfd` + MPK fault recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MpkRecoveryPolicy {
    /// Enforce `UFFD_USER_MODE_ONLY` (reject kernel-mode faults).
    pub user_mode_only: bool,
    /// Guarantee signal-free handling (never emit POSIX `SIGSEGV`).
    pub no_signal: bool,
    /// Bitmask of protection keys (`0..16`) eligible for recovery.
    pub allowed_pkey_mask: u16,
    /// Subset of keys whose `PKRU` bits may be cleared automatically on fault.
    pub auto_restore_mask: u16,
    /// Maximum number of recoveries permitted before failing closed.
    pub max_recoveries: u32,
}

impl MpkRecoveryPolicy {
    /// Strict fail-closed policy allowing zero recoveries.
    #[must_use]
    pub const fn fail_closed() -> Self {
        Self {
            user_mode_only: true,
            no_signal: true,
            allowed_pkey_mask: 0,
            auto_restore_mask: 0,
            max_recoveries: 0,
        }
    }
}

/// Lock-free bounded tracker for signal-free MPK/`userfaultfd` recoveries.
pub struct MpkRecoveryTracker {
    policy: MpkRecoveryPolicy,
    recoveries: AtomicU32,
}

impl MpkRecoveryTracker {
    /// Creates a new tracker governed by `policy`.
    #[must_use]
    pub fn new(policy: MpkRecoveryPolicy) -> Self {
        Self {
            policy,
            recoveries: AtomicU32::new(0),
        }
    }

    /// Creates a strict fail-closed tracker permitting zero recoveries.
    #[must_use]
    pub fn fail_closed() -> Self {
        Self::new(MpkRecoveryPolicy::fail_closed())
    }

    /// Returns the number of recoveries consumed so far.
    #[must_use]
    pub fn recoveries_used(&self) -> u32 {
        self.recoveries.load(Ordering::Acquire)
    }

    /// Resets the consumed recovery counter (for example after a cold partition reset).
    pub fn reset_budget(&self) {
        self.recoveries.store(0, Ordering::Release);
    }

    /// Classifies an MPK fault and atomically consumes one recovery slot if permitted.
    pub fn classify_and_consume(&self, info: MpkFaultInfo) -> MpkRecoveryAction {
        if info.pkey >= MPK_MAX_KEYS {
            return MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::InvalidKey,
            };
        }
        if self.policy.user_mode_only && !info.is_user_mode {
            return MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::KernelModeRejected,
            };
        }
        if !self.policy.no_signal {
            return MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::PolicyDenied,
            };
        }

        let ad = match pkru_access_denied(info.pkru, info.pkey) {
            Ok(v) => v,
            Err(_) => {
                return MpkRecoveryAction::EscalateFailClosed {
                    cause: MpkFaultCause::InvalidKey,
                };
            }
        };
        let wd = match pkru_write_denied(info.pkru, info.pkey) {
            Ok(v) => v,
            Err(_) => {
                return MpkRecoveryAction::EscalateFailClosed {
                    cause: MpkFaultCause::InvalidKey,
                };
            }
        };

        if !ad && !(info.is_write && wd) {
            return MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::PolicyDenied,
            };
        }

        let key_bit = 1u16 << info.pkey;
        if (self.policy.allowed_pkey_mask & key_bit) == 0 {
            return MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::PolicyDenied,
            };
        }

        if !self.try_reserve_slot() {
            return MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::PolicyDenied,
            };
        }

        if (self.policy.auto_restore_mask & key_bit) != 0 {
            let clear_ad = ad;
            let clear_wd = info.is_write && wd;
            if let Ok(updated_pkru) = pkru_clear_key_bits(info.pkru, info.pkey, clear_ad, clear_wd)
            {
                return MpkRecoveryAction::RestorePkruKey {
                    pkey: info.pkey,
                    updated_pkru,
                    signal_free: true,
                };
            }
        }

        MpkRecoveryAction::HandleInUffd {
            pkey: info.pkey,
            write: info.is_write,
            signal_free: true,
        }
    }

    fn try_reserve_slot(&self) -> bool {
        let max = self.policy.max_recoveries;
        let mut cur = self.recoveries.load(Ordering::Acquire);
        loop {
            if cur >= max {
                return false;
            }
            let Some(next) = cur.checked_add(1) else {
                return false;
            };
            match self
                .recoveries
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::{O_CLOEXEC_RAW, O_NONBLOCK_RAW, UFFD_API};

    #[test]
    fn user_mode_only_and_signal_free_validation() {
        assert_eq!(
            require_user_mode_only(O_CLOEXEC_RAW | O_NONBLOCK_RAW | UFFD_USER_MODE_ONLY),
            Ok(O_CLOEXEC_RAW | O_NONBLOCK_RAW | UFFD_USER_MODE_ONLY)
        );
        assert_eq!(
            require_user_mode_only(O_CLOEXEC_RAW | O_NONBLOCK_RAW),
            Err(UffdError::InvalidValue)
        );
        assert_eq!(
            require_user_mode_only(UFFD_USER_MODE_ONLY | (1 << 8)),
            Err(UffdError::InvalidValue)
        );

        assert_eq!(
            validate_signal_free_uffd(UFFD_USER_MODE_ONLY, UFFD_API, 0, true),
            Ok(())
        );
        assert_eq!(
            validate_signal_free_uffd(UFFD_USER_MODE_ONLY, UFFD_API, 0, false),
            Err(UffdError::InvalidValue)
        );
        assert_eq!(
            validate_signal_free_uffd(0, UFFD_API, 0, true),
            Err(UffdError::InvalidValue)
        );
        assert_eq!(
            validate_signal_free_uffd(UFFD_USER_MODE_ONLY, UFFD_API + 1, 0, true),
            Err(UffdError::InvalidValue)
        );
    }

    #[test]
    fn pkru_bit_decode_and_isolated_clear() {
        // Key 3 has AD|WD (0b11 << 6), Key 5 has WD only (0b10 << 10).
        let pkru = (0b11u32 << 6) | (0b10u32 << 10);
        assert_eq!(pkru_access_denied(pkru, 3), Ok(true));
        assert_eq!(pkru_write_denied(pkru, 3), Ok(true));
        assert_eq!(pkru_access_denied(pkru, 5), Ok(false));
        assert_eq!(pkru_write_denied(pkru, 5), Ok(true));
        assert_eq!(pkru_access_denied(pkru, 16), Err(UffdError::InvalidValue));
        assert_eq!(pkru_write_denied(pkru, 16), Err(UffdError::InvalidValue));

        let cleared = pkru_clear_key_bits(pkru, 3, true, true).unwrap();
        assert_eq!(cleared, 0b10u32 << 10);
        assert_eq!(pkru_write_denied(cleared, 5), Ok(true));
        assert_eq!(
            pkru_clear_key_bits(pkru, 16, true, true),
            Err(UffdError::InvalidValue)
        );
    }

    #[test]
    fn tracker_handles_uffd_restore_budget_and_fail_closed_paths() {
        let tracker = MpkRecoveryTracker::new(MpkRecoveryPolicy {
            user_mode_only: true,
            no_signal: true,
            allowed_pkey_mask: (1 << 2) | (1 << 4),
            auto_restore_mask: 1 << 4,
            max_recoveries: 2,
        });

        // Invalid key rejected.
        assert_eq!(
            tracker.classify_and_consume(MpkFaultInfo {
                pkey: 16,
                pkru: u32::MAX,
                fault_addr: 0x1000,
                is_write: true,
                is_user_mode: true,
            }),
            MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::InvalidKey
            }
        );

        // Kernel-mode fault rejected under user_mode_only.
        assert_eq!(
            tracker.classify_and_consume(MpkFaultInfo {
                pkey: 2,
                pkru: PKRU_AD_BIT << 4,
                fault_addr: 0x1000,
                is_write: false,
                is_user_mode: false,
            }),
            MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::KernelModeRejected
            }
        );

        // Unallowlisted key rejected.
        assert_eq!(
            tracker.classify_and_consume(MpkFaultInfo {
                pkey: 1,
                pkru: PKRU_AD_BIT << 2,
                fault_addr: 0x1000,
                is_write: false,
                is_user_mode: true,
            }),
            MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::PolicyDenied
            }
        );

        // Allowed key 2 routes signal-free to userfaultfd.
        assert_eq!(
            tracker.classify_and_consume(MpkFaultInfo {
                pkey: 2,
                pkru: PKRU_AD_BIT << 4,
                fault_addr: 0x2000,
                is_write: false,
                is_user_mode: true,
            }),
            MpkRecoveryAction::HandleInUffd {
                pkey: 2,
                write: false,
                signal_free: true,
            }
        );

        // Auto-restore key 4 clears only its own WD bit while preserving key 5.
        let pkru = (PKRU_WD_BIT << 8) | (PKRU_AD_BIT << 10);
        assert_eq!(
            tracker.classify_and_consume(MpkFaultInfo {
                pkey: 4,
                pkru,
                fault_addr: 0x4000,
                is_write: true,
                is_user_mode: true,
            }),
            MpkRecoveryAction::RestorePkruKey {
                pkey: 4,
                updated_pkru: PKRU_AD_BIT << 10,
                signal_free: true,
            }
        );

        // Budget exhausted -> fail closed.
        assert_eq!(tracker.recoveries_used(), 2);
        assert_eq!(
            tracker.classify_and_consume(MpkFaultInfo {
                pkey: 2,
                pkru: PKRU_AD_BIT << 4,
                fault_addr: 0x2000,
                is_write: false,
                is_user_mode: true,
            }),
            MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::PolicyDenied
            }
        );

        // Budget reset restores capacity.
        tracker.reset_budget();
        assert_eq!(tracker.recoveries_used(), 0);
    }

    #[test]
    fn no_signal_false_always_fails_closed() {
        let tracker = MpkRecoveryTracker::new(MpkRecoveryPolicy {
            user_mode_only: true,
            no_signal: false,
            allowed_pkey_mask: u16::MAX,
            auto_restore_mask: u16::MAX,
            max_recoveries: 8,
        });
        assert_eq!(
            tracker.classify_and_consume(MpkFaultInfo {
                pkey: 0,
                pkru: PKRU_AD_BIT,
                fault_addr: 0x1000,
                is_write: false,
                is_user_mode: true,
            }),
            MpkRecoveryAction::EscalateFailClosed {
                cause: MpkFaultCause::PolicyDenied
            }
        );
        assert_eq!(tracker.recoveries_used(), 0);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_require_user_mode_only_rejects_missing_flag_and_unknown_bits() {
        let flags: u32 = kani::any();
        if let Ok(validated) = require_user_mode_only(flags) {
            assert!(validated == flags);
            assert!((validated & UFFD_USER_MODE_ONLY) != 0);
            assert!(validate_create_flags(validated));
        } else {
            assert!(!validate_create_flags(flags) || (flags & UFFD_USER_MODE_ONLY) == 0);
        }
    }

    #[kani::proof]
    fn kani_pkru_clear_key_bits_preserves_other_keys() {
        let pkru: u32 = kani::any();
        let target: u8 = kani::any();
        let other: u8 = kani::any();
        let clear_ad: bool = kani::any();
        let clear_wd: bool = kani::any();
        if target < MPK_MAX_KEYS && other < MPK_MAX_KEYS && target != other {
            let updated = pkru_clear_key_bits(pkru, target, clear_ad, clear_wd).unwrap();
            let shift = (other as u32) * 2;
            assert!(((updated >> shift) & 0b11) == ((pkru >> shift) & 0b11));
        }
    }

    #[kani::proof]
    #[kani::unwind(3)]
    fn kani_mpk_tracker_enforces_user_mode_only_and_budget() {
        let tracker = MpkRecoveryTracker::new(MpkRecoveryPolicy {
            user_mode_only: true,
            no_signal: true,
            allowed_pkey_mask: kani::any(),
            auto_restore_mask: kani::any(),
            max_recoveries: 1,
        });
        let info = MpkFaultInfo {
            pkey: kani::any(),
            pkru: kani::any(),
            fault_addr: kani::any(),
            is_write: kani::any(),
            is_user_mode: kani::any(),
        };
        let first = tracker.classify_and_consume(info);
        match first {
            MpkRecoveryAction::HandleInUffd {
                pkey, signal_free, ..
            }
            | MpkRecoveryAction::RestorePkruKey {
                pkey, signal_free, ..
            } => {
                assert!(pkey < MPK_MAX_KEYS);
                assert!(signal_free);
                assert!(info.is_user_mode);
                assert!(tracker.recoveries_used() == 1);
                // Budget of 1 guarantees second call fails closed.
                assert!(matches!(
                    tracker.classify_and_consume(info),
                    MpkRecoveryAction::EscalateFailClosed {
                        cause: MpkFaultCause::PolicyDenied
                    }
                ));
            }
            MpkRecoveryAction::EscalateFailClosed { .. } => {
                assert!(tracker.recoveries_used() == 0);
            }
        }
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_mpk_budget_allows_at_most_max_recoveries_under_contention() {
        loom::model(|| {
            let tracker = Arc::new(MpkRecoveryTracker::new(MpkRecoveryPolicy {
                user_mode_only: true,
                no_signal: true,
                allowed_pkey_mask: 1 << 3,
                auto_restore_mask: 0,
                max_recoveries: 1,
            }));
            let info = MpkFaultInfo {
                pkey: 3,
                pkru: PKRU_AD_BIT << 6,
                fault_addr: 0x3000,
                is_write: false,
                is_user_mode: true,
            };

            let t1_ref = Arc::clone(&tracker);
            let t2_ref = Arc::clone(&tracker);

            let t1 = thread::spawn(move || {
                matches!(
                    t1_ref.classify_and_consume(info),
                    MpkRecoveryAction::HandleInUffd { .. }
                )
            });
            let t2 = thread::spawn(move || {
                matches!(
                    t2_ref.classify_and_consume(info),
                    MpkRecoveryAction::HandleInUffd { .. }
                )
            });

            let ok1 = t1.join().unwrap();
            let ok2 = t2.join().unwrap();
            assert_eq!(u32::from(ok1) + u32::from(ok2), 1);
            assert_eq!(tracker.recoveries_used(), 1);
        });
    }
}
