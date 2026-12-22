//! Composed `VTL1` Key Guard, `HVCI` / `AMD GMET`, `CET`, and `SBAT` driver-load
//! bridge policy state machine.
//!
//! Coordinates existing [`PinnedRegGuard`], [`KernelCetGuard`], [`GmetHardwareState`],
//! [`HvciPolicyEngine`], [`SbatDriverBlocklist`], and opaque [`EnclaveKeyHandle`] /
//! [`KeyHandle`] dispatch rules without duplicating any underlying state machine.

#![forbid(unsafe_code)]

use crate::backend::VtlId;
use crate::dma_drtm::{
    KernelCetGuard, SbatDriverBlocklist, SbatDriverMetadata, SbatRevocationReason,
};
use crate::enclave::{EnclaveKeyHandle, KeyOp};
use crate::gmet_npt::GmetHardwareState;
use crate::hvci::HvciPolicyEngine;
use crate::npt::{AccessKind, AccessPerm, PageOwner};
use crate::pinned::PinnedRegGuard;
use crate::zfs_vault::KeyHandle;

/// Errors returned when [`KeyGuardBridge`] rejects a posture transition, key-handle
/// operation, or driver image load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyGuardBridgeError {
    /// Boot posture is already locked and cannot be weakened or re-sealed.
    AlreadyLocked,
    /// Boot posture has not been locked yet; runtime key operations fail closed.
    PostureNotLocked,
    /// `AMD Zen 5 GMET` is not active on the hardware state snapshot.
    GmetNotActive,
    /// `PinnedRegGuard` invariants were violated (weakened control register or MSR).
    PinnedRegViolation,
    /// `KernelCetGuard` is unlocked or disagrees with [`PinnedRegGuard`].
    CetNotLocked,
    /// `HVCI` policy invariants (`W^X`, non-overlapping regions) do not hold.
    HvciInvariantViolation,
    /// Caller is outside the permitted `VTL` privilege boundary.
    WrongVtl,
    /// Opaque key handle is invalid (zero generation, expired, or exhausted).
    InvalidKeyHandle,
    /// Requested operation is not permitted by the handle's `KeyOpMask`.
    OpNotPermitted,
    /// Raw key export across the `VTL1 -> VTL0` boundary is strictly prohibited.
    RawKeyExportDenied,
    /// Driver image was rejected by [`SbatDriverBlocklist`].
    DriverBlocked(SbatRevocationReason),
    /// Driver page permission request violates `W^X` or touches protected `VTL1`/`L0` memory.
    DriverPermDenied,
}

/// Summary record for a verified, handle-only `VTL0 -> VTL1` key operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorizedKeyOp {
    /// Slot index of the opaque key handle.
    pub slot: usize,
    /// Non-zero generation of the opaque key handle.
    pub generation: u64,
    /// Operation authorized (never exports raw key material).
    pub op: KeyOp,
}

/// Pure-safe bridge uniting boot-posture sealing, `VTL1` opaque-handle gating,
/// and `HVCI` + `SBAT` driver-load validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyGuardBridge {
    boot_locked: bool,
    drtm_bound: bool,
    authorized_ops: u64,
    denied_ops: u64,
    verified_drivers: u64,
    blocked_drivers: u64,
}

impl Default for KeyGuardBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyGuardBridge {
    /// Creates an unlocked [`KeyGuardBridge`] with zeroed audit counters.
    #[inline]
    pub const fn new() -> Self {
        Self {
            boot_locked: false,
            drtm_bound: false,
            authorized_ops: 0,
            denied_ops: 0,
            verified_drivers: 0,
            blocked_drivers: 0,
        }
    }

    /// Returns `true` once [`Self::lock_boot_posture`] has succeeded.
    #[inline]
    pub const fn is_boot_locked(&self) -> bool {
        self.boot_locked
    }

    /// Returns `true` if `AMD SKINIT` DRTM PCR binding was active when posture locked.
    #[inline]
    pub const fn is_drtm_bound(&self) -> bool {
        self.drtm_bound
    }

    /// Returns the number of authorized handle-only key operations.
    #[inline]
    pub const fn authorized_ops(&self) -> u64 {
        self.authorized_ops
    }

    /// Returns the number of denied key operations.
    #[inline]
    pub const fn denied_ops(&self) -> u64 {
        self.denied_ops
    }

    /// Returns the number of verified driver loads.
    #[inline]
    pub const fn verified_drivers(&self) -> u64 {
        self.verified_drivers
    }

    /// Returns the number of blocked driver loads.
    #[inline]
    pub const fn blocked_drivers(&self) -> u64 {
        self.blocked_drivers
    }

    /// Monotonically locks the boot security posture after verifying every prerequisite:
    /// `PinnedRegGuard`, `KernelCetGuard` (locked and consistent), `GmetHardwareState`
    /// (`gmet_enabled`), and `HvciPolicyEngine` (`invariants_hold`).
    pub fn lock_boot_posture<
        const MAX_REGIONS: usize,
        const MAX_BLOCKLIST: usize,
        const MAX_SHSTK: usize,
    >(
        &mut self,
        pinned: &PinnedRegGuard,
        cet: &KernelCetGuard<MAX_SHSTK>,
        gmet: GmetHardwareState,
        hvci: &HvciPolicyEngine<MAX_REGIONS, MAX_BLOCKLIST>,
        drtm_bound: bool,
    ) -> Result<(), KeyGuardBridgeError> {
        if self.boot_locked {
            return Err(KeyGuardBridgeError::AlreadyLocked);
        }
        Self::verify_posture_invariants(pinned, cet, gmet, hvci)?;
        self.boot_locked = true;
        self.drtm_bound = drtm_bound;
        Ok(())
    }

    /// Re-verifies every live hardware/policy invariant required to keep `VTL1` keys open.
    pub fn verify_posture_invariants<
        const MAX_REGIONS: usize,
        const MAX_BLOCKLIST: usize,
        const MAX_SHSTK: usize,
    >(
        pinned: &PinnedRegGuard,
        cet: &KernelCetGuard<MAX_SHSTK>,
        gmet: GmetHardwareState,
        hvci: &HvciPolicyEngine<MAX_REGIONS, MAX_BLOCKLIST>,
    ) -> Result<(), KeyGuardBridgeError> {
        if !gmet.gmet_enabled {
            return Err(KeyGuardBridgeError::GmetNotActive);
        }
        if !cet.is_locked() || !cet.cet_bits_intact() {
            return Err(KeyGuardBridgeError::CetNotLocked);
        }
        if !cet.consistent_with_pinned_guard(pinned) {
            return Err(KeyGuardBridgeError::PinnedRegViolation);
        }
        if !hvci.invariants_hold() {
            return Err(KeyGuardBridgeError::HvciInvariantViolation);
        }
        Ok(())
    }

    /// Authorizes an opaque-handle [`EnclaveKeyHandle`] operation requested by `caller_vtl`.
    ///
    /// Enforces locked boot posture, live posture invariants, non-zero handle generations,
    /// `max_uses > 0`, `now_tick <= expires_at_tick`, and `handle.allowed_ops.allows(op)`.
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_enclave_key_op<
        const MAX_REGIONS: usize,
        const MAX_BLOCKLIST: usize,
        const MAX_SHSTK: usize,
    >(
        &mut self,
        caller_vtl: VtlId,
        handle: &EnclaveKeyHandle,
        op: KeyOp,
        now_tick: u64,
        pinned: &PinnedRegGuard,
        cet: &KernelCetGuard<MAX_SHSTK>,
        gmet: GmetHardwareState,
        hvci: &HvciPolicyEngine<MAX_REGIONS, MAX_BLOCKLIST>,
    ) -> Result<AuthorizedKeyOp, KeyGuardBridgeError> {
        if !self.boot_locked {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(KeyGuardBridgeError::PostureNotLocked);
        }
        if !matches!(caller_vtl, VtlId::Vtl0) {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(KeyGuardBridgeError::WrongVtl);
        }
        if let Err(err) = Self::verify_posture_invariants(pinned, cet, gmet, hvci) {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(err);
        }
        if handle.enclave_id.generation == 0
            || handle.generation == 0
            || handle.max_uses == 0
            || now_tick > handle.expires_at_tick
        {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(KeyGuardBridgeError::InvalidKeyHandle);
        }
        if !handle.allowed_ops.permits(op) {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(KeyGuardBridgeError::OpNotPermitted);
        }
        self.authorized_ops = self.authorized_ops.saturating_add(1);
        Ok(AuthorizedKeyOp {
            slot: handle.slot,
            generation: handle.generation,
            op,
        })
    }

    /// Validates a `VTL0` handle-only Elysia-ZFS vault request against boot posture and lifetime.
    ///
    /// Never accepts raw key export (`export_raw_key == true` always returns
    /// [`KeyGuardBridgeError::RawKeyExportDenied`]).
    #[allow(clippy::too_many_arguments)]
    pub fn authorize_zfs_key_handle<
        const MAX_REGIONS: usize,
        const MAX_BLOCKLIST: usize,
        const MAX_SHSTK: usize,
    >(
        &mut self,
        handle: &KeyHandle,
        now_tick: u64,
        export_raw_key: bool,
        pinned: &PinnedRegGuard,
        cet: &KernelCetGuard<MAX_SHSTK>,
        gmet: GmetHardwareState,
        hvci: &HvciPolicyEngine<MAX_REGIONS, MAX_BLOCKLIST>,
    ) -> Result<(), KeyGuardBridgeError> {
        if export_raw_key {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(KeyGuardBridgeError::RawKeyExportDenied);
        }
        if !self.boot_locked {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(KeyGuardBridgeError::PostureNotLocked);
        }
        if let Err(err) = Self::verify_posture_invariants(pinned, cet, gmet, hvci) {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(err);
        }
        if handle.generation == 0 || handle.max_uses == 0 || now_tick > handle.expires_at_tick {
            self.denied_ops = self.denied_ops.saturating_add(1);
            return Err(KeyGuardBridgeError::InvalidKeyHandle);
        }
        self.authorized_ops = self.authorized_ops.saturating_add(1);
        Ok(())
    }

    /// Validates a driver image load against [`SbatDriverBlocklist`], `W^X`, and page ownership.
    ///
    /// Rejects drivers targeting `L0Private` or `Vtl1Private` frames or requesting writable +
    /// executable (`W+X`) mappings.
    pub fn verify_driver_load<
        const MAX_HASHES: usize,
        const MAX_SERIALS: usize,
        const MAX_BUILDS: usize,
    >(
        &mut self,
        sbat: &SbatDriverBlocklist<MAX_HASHES, MAX_SERIALS, MAX_BUILDS>,
        meta: &SbatDriverMetadata,
        owner: PageOwner,
        requested_perm: AccessPerm,
        access: AccessKind,
    ) -> Result<(), KeyGuardBridgeError> {
        if !self.boot_locked {
            self.blocked_drivers = self.blocked_drivers.saturating_add(1);
            return Err(KeyGuardBridgeError::PostureNotLocked);
        }
        if let Err(reason) = sbat.check_driver(meta) {
            self.blocked_drivers = self.blocked_drivers.saturating_add(1);
            return Err(KeyGuardBridgeError::DriverBlocked(reason));
        }
        if !matches!(owner, PageOwner::Vtl0Ram) {
            self.blocked_drivers = self.blocked_drivers.saturating_add(1);
            return Err(KeyGuardBridgeError::DriverPermDenied);
        }
        if !requested_perm.is_wx_safe()
            || (matches!(access, AccessKind::Execute) && requested_perm.write)
        {
            self.blocked_drivers = self.blocked_drivers.saturating_add(1);
            return Err(KeyGuardBridgeError::DriverPermDenied);
        }
        self.verified_drivers = self.verified_drivers.saturating_add(1);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::VsmArch;
    use crate::dma_drtm::REQUIRED_S_CET_BITS;
    use crate::enclave::{EnclaveId, KeyOpMask, SecretClass};
    use crate::gmet_npt::{CPUID_8000_000A_EDX_GMET, SVM_MISC_ENABLE_GMET, SVM_MISC_ENABLE_NP};
    use crate::hvci::{DriverBlocklist, ExecModeCaps};
    use crate::pinned::{
        PINNED_CR0_SECURITY_BITS, PINNED_CR4_SECURITY_BITS, PINNED_EFER_SECURITY_BITS,
    };

    fn locked_fixtures() -> (
        PinnedRegGuard,
        KernelCetGuard<4>,
        GmetHardwareState,
        HvciPolicyEngine<4, 4>,
    ) {
        let mut pinned = PinnedRegGuard::new();
        pinned
            .lock_from_l0(
                PINNED_CR0_SECURITY_BITS,
                PINNED_CR4_SECURITY_BITS,
                PINNED_EFER_SECURITY_BITS,
                0xFFFF_FFFF_8100_0000,
                0xFFFF_FFFF_8100_0100,
            )
            .unwrap();
        let mut cet = KernelCetGuard::<4>::new();
        cet.lock_from_l0(PINNED_CR4_SECURITY_BITS, REQUIRED_S_CET_BITS)
            .unwrap();
        let gmet = GmetHardwareState::from_hw(
            CPUID_8000_000A_EDX_GMET,
            SVM_MISC_ENABLE_NP | SVM_MISC_ENABLE_GMET,
        );
        let hvci = HvciPolicyEngine::<4, 4>::new(
            VsmArch::AmdSvm,
            ExecModeCaps::amd_zen5_gmet(),
            [0xAB; 32],
            DriverBlocklist::new(),
        );
        (pinned, cet, gmet, hvci)
    }

    #[test]
    fn bridge_locks_posture_and_gates_key_handles_and_drivers() {
        let (pinned, cet, gmet, hvci) = locked_fixtures();
        let mut bridge = KeyGuardBridge::new();

        let handle = EnclaveKeyHandle {
            enclave_id: EnclaveId {
                slot: 0,
                generation: 1,
            },
            slot: 2,
            generation: 7,
            secret_class: SecretClass::ZfsWrapKey,
            allowed_ops: KeyOpMask::UNWRAP_AND_SEAL,
            max_uses: 4,
            expires_at_tick: 100,
        };

        // Unlocked posture fails closed.
        assert_eq!(
            bridge.authorize_enclave_key_op(
                VtlId::Vtl0,
                &handle,
                KeyOp::Unwrap,
                10,
                &pinned,
                &cet,
                gmet,
                &hvci
            ),
            Err(KeyGuardBridgeError::PostureNotLocked)
        );

        // Lock fails if GMET is off.
        let no_gmet = GmetHardwareState::from_hw(0, SVM_MISC_ENABLE_NP);
        assert_eq!(
            bridge.lock_boot_posture(&pinned, &cet, no_gmet, &hvci, true),
            Err(KeyGuardBridgeError::GmetNotActive)
        );

        // Lock succeeds once all invariants hold, and cannot be re-locked.
        assert_eq!(
            bridge.lock_boot_posture(&pinned, &cet, gmet, &hvci, true),
            Ok(())
        );
        assert!(bridge.is_boot_locked() && bridge.is_drtm_bound());
        assert_eq!(
            bridge.lock_boot_posture(&pinned, &cet, gmet, &hvci, false),
            Err(KeyGuardBridgeError::AlreadyLocked)
        );

        // Permitted op succeeds; disallowed op / expired / wrong VTL fail closed.
        assert_eq!(
            bridge.authorize_enclave_key_op(
                VtlId::Vtl0,
                &handle,
                KeyOp::Unwrap,
                50,
                &pinned,
                &cet,
                gmet,
                &hvci
            ),
            Ok(AuthorizedKeyOp {
                slot: 2,
                generation: 7,
                op: KeyOp::Unwrap,
            })
        );
        assert_eq!(
            bridge.authorize_enclave_key_op(
                VtlId::Vtl0,
                &handle,
                KeyOp::Sign,
                50,
                &pinned,
                &cet,
                gmet,
                &hvci
            ),
            Err(KeyGuardBridgeError::OpNotPermitted)
        );
        assert_eq!(
            bridge.authorize_enclave_key_op(
                VtlId::Vtl0,
                &handle,
                KeyOp::Unwrap,
                101,
                &pinned,
                &cet,
                gmet,
                &hvci
            ),
            Err(KeyGuardBridgeError::InvalidKeyHandle)
        );
        assert_eq!(
            bridge.authorize_enclave_key_op(
                VtlId::Vtl1,
                &handle,
                KeyOp::Unwrap,
                50,
                &pinned,
                &cet,
                gmet,
                &hvci
            ),
            Err(KeyGuardBridgeError::WrongVtl)
        );

        // ZFS key handle never allows raw key export.
        let zfs_handle = KeyHandle {
            slot: 1,
            generation: 3,
            dataset_hash: [0x11; 32],
            pcr_policy_digest: [0x22; 32],
            max_uses: 2,
            expires_at_tick: 100,
        };
        assert_eq!(
            bridge.authorize_zfs_key_handle(&zfs_handle, 50, true, &pinned, &cet, gmet, &hvci),
            Err(KeyGuardBridgeError::RawKeyExportDenied)
        );
        assert_eq!(
            bridge.authorize_zfs_key_handle(&zfs_handle, 50, false, &pinned, &cet, gmet, &hvci),
            Ok(())
        );

        // Driver load rejects W+X, VTL1-private targets, and revoked SBAT entries.
        let mut sbat = SbatDriverBlocklist::<4, 4, 4>::new(2);
        sbat.revoke_serial(0xDEAD).unwrap();
        let good_drv = SbatDriverMetadata {
            sha256: [0x33; 32],
            signer_serial: 0x1234,
            version_epoch: 2,
            build_id: [0x44; 16],
        };
        let bad_drv = SbatDriverMetadata {
            signer_serial: 0xDEAD,
            ..good_drv
        };
        let rx = AccessPerm {
            read: true,
            write: false,
            exec: true,
        };
        let rwx = AccessPerm {
            read: true,
            write: true,
            exec: true,
        };
        assert_eq!(
            bridge.verify_driver_load(
                &sbat,
                &good_drv,
                PageOwner::Vtl0Ram,
                rx,
                AccessKind::Execute
            ),
            Ok(())
        );
        assert_eq!(
            bridge.verify_driver_load(
                &sbat,
                &good_drv,
                PageOwner::Vtl0Ram,
                rwx,
                AccessKind::Execute
            ),
            Err(KeyGuardBridgeError::DriverPermDenied)
        );
        assert_eq!(
            bridge.verify_driver_load(
                &sbat,
                &good_drv,
                PageOwner::Vtl1Private,
                rx,
                AccessKind::Execute,
            ),
            Err(KeyGuardBridgeError::DriverPermDenied)
        );
        assert_eq!(
            bridge.verify_driver_load(&sbat, &bad_drv, PageOwner::Vtl0Ram, rx, AccessKind::Execute),
            Err(KeyGuardBridgeError::DriverBlocked(
                SbatRevocationReason::SignerSerialRevoked
            ))
        );
        assert_eq!(bridge.authorized_ops(), 2);
        assert_eq!(bridge.denied_ops(), 5);
        assert_eq!(bridge.verified_drivers(), 1);
        assert_eq!(bridge.blocked_drivers(), 3);
    }
}
