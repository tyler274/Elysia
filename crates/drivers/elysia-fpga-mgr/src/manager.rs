//! Pure-safe FPGA Manager, Partial Reconfiguration (PR/DFX) bridge decoupler
//! state machine, IOMMU-isolated PR region contract, and lock-free single-word
//! slot concurrency guard.

use crate::crypto::SHA384_LEN;
use crate::envelope::{EnvelopeError, TrustAnchor, VerifiedBitstream, verify_bitstream_envelope};
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Required page alignment for IOMMU-isolated PR regions (4 KiB).
pub const PR_REGION_PAGE_SIZE: u64 = 4096;

/// All-ones 32-bit PCIe/MMIO poison address sentinel (`DAB-1213`).
pub const PR_POISON_ADDR_32: u64 = 0xFFFF_FFFF;

/// All-ones 64-bit poison address sentinel (`DAB-1213`).
pub const PR_POISON_ADDR_64: u64 = u64::MAX;

/// Maximum number of PR regions tracked per FPGA Manager instance.
pub const MAX_PR_REGIONS: usize = 8;

/// FPGA configuration lifecycle state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FpgaState {
    /// Initial uninitialized hardware state.
    Unknown = 0,
    /// FPGA fabric powered off.
    PowerOff = 1,
    /// FPGA fabric held in reset before full programming.
    Reset = 2,
    /// Programming interface initialized and ready for bitstream chunks.
    WriteInit = 3,
    /// Bitstream write actively in progress.
    Write = 4,
    /// Bitstream write complete; awaiting CRC/DONE handshake and TPM2 extend.
    WriteComplete = 5,
    /// Verified image active and operating.
    Operating = 6,
    /// Partial Reconfiguration (PR/DFX) active on a decoupled region.
    Reconfiguring = 7,
    /// Fail-closed error state; bridges remain decoupled until explicit reset recovery.
    Error = 8,
}

/// AXI/PR bridge isolation state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum BridgeState {
    /// Bridge actively forwarding transactions between PS/host and PR region.
    Enabled = 0,
    /// Bridge electrically/logically decoupled (safe for reconfiguration).
    Decoupled = 1,
    /// Bridge held in synchronous reset during recovery.
    Resetting = 2,
}

/// Errors produced by the FPGA Manager and PR/DFX bridge decoupler state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FpgaError {
    /// Signed bitstream envelope validation failed.
    Envelope(EnvelopeError),
    /// Operation is illegal in the current [`FpgaState`].
    InvalidState(FpgaState),
    /// Bridge must be [`BridgeState::Decoupled`] before starting or during programming.
    BridgeNotDecoupled,
    /// Requested PR region is invalid, unaligned, poisoned, or overflows `u64`.
    InvalidPrRegion,
    /// PR region overlaps an existing registered IOMMU PR region.
    RegionOverlap,
    /// PR region registry capacity ([`MAX_PR_REGIONS`]) reached.
    RegionTableFull,
    /// Target PR region was not registered with an IOMMU isolation domain.
    RegionNotFound,
    /// PR region DMA is not quiesced or IOTLB has not been invalidated.
    IommuNotIsolated,
    /// Target region ID did not match the verified bitstream envelope.
    RegionMismatch,
    /// No verified bitstream is bound to the current transaction.
    NotVerified,
    /// Hardware controller or TPM2 sink rejected the operation.
    HardwareFault,
    /// Concurrent reconfiguration holds the atomic slot lock or slot is faulted.
    SlotBusyOrFaulted,
}

impl From<EnvelopeError> for FpgaError {
    fn from(value: EnvelopeError) -> Self {
        Self::Envelope(value)
    }
}

/// Pure-safe validator for a PR region IOVA range `[base_iova, base_iova + size)`.
#[must_use]
pub const fn validate_pr_iova_range(base_iova: u64, size: u64, domain_id: u32) -> bool {
    if domain_id == 0 || base_iova == 0 || size == 0 {
        return false;
    }
    if base_iova == PR_POISON_ADDR_32 || base_iova == PR_POISON_ADDR_64 {
        return false;
    }
    if !base_iova.is_multiple_of(PR_REGION_PAGE_SIZE) || !size.is_multiple_of(PR_REGION_PAGE_SIZE) {
        return false;
    }
    let Some(end) = base_iova.checked_add(size) else {
        return false;
    };
    end > base_iova
}

/// Returns `true` if two half-open ranges `[a_base, a_base + a_size)` and
/// `[b_base, b_base + b_size)` overlap (overflow-safe).
#[must_use]
pub const fn pr_regions_overlap(a_base: u64, a_size: u64, b_base: u64, b_size: u64) -> bool {
    let Some(a_end) = a_base.checked_add(a_size) else {
        return true;
    };
    let Some(b_end) = b_base.checked_add(b_size) else {
        return true;
    };
    a_base < b_end && b_base < a_end
}

/// IOMMU isolation descriptor for one Partial Reconfiguration (PR/DFX) region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuPrRegion {
    /// Logical PR region identifier matching `BitstreamHeader::region_id`.
    pub region_id: u32,
    /// Non-zero IOMMU domain ID enforcing DMA isolation.
    pub domain_id: u32,
    /// Page-aligned base IOVA assigned to this PR region.
    pub base_iova: u64,
    /// Page-aligned size in bytes.
    pub size: u64,
    /// `true` once in-flight DMA from this region has been quiesced.
    pub dma_quiesced: bool,
    /// `true` once the IOMMU IOTLB for `domain_id` has been invalidated after quiesce.
    pub iotlb_invalidated: bool,
}

impl IommuPrRegion {
    /// Validates and creates a new IOMMU-isolated PR region descriptor.
    pub const fn new(
        region_id: u32,
        domain_id: u32,
        base_iova: u64,
        size: u64,
    ) -> Result<Self, FpgaError> {
        if !validate_pr_iova_range(base_iova, size, domain_id) {
            return Err(FpgaError::InvalidPrRegion);
        }
        Ok(Self {
            region_id,
            domain_id,
            base_iova,
            size,
            dma_quiesced: false,
            iotlb_invalidated: false,
        })
    }

    /// Marks in-flight DMA drained/quiesced for this region.
    pub fn quiesce_dma(&mut self) {
        self.dma_quiesced = true;
    }

    /// Records completion of IOMMU IOTLB invalidation (requires prior DMA quiesce).
    pub fn invalidate_iotlb(&mut self) -> Result<(), FpgaError> {
        if !self.dma_quiesced {
            return Err(FpgaError::IommuNotIsolated);
        }
        self.iotlb_invalidated = true;
        Ok(())
    }

    /// Returns `true` only when DMA is quiesced and the IOTLB has been invalidated.
    #[must_use]
    pub const fn is_ready_for_pr(&self) -> bool {
        self.dma_quiesced && self.iotlb_invalidated
    }

    /// Releases isolation after PR completes (requires IOTLB invalidated before rebinding).
    pub fn release_for_operation(&mut self) -> Result<(), FpgaError> {
        if !self.is_ready_for_pr() {
            return Err(FpgaError::IommuNotIsolated);
        }
        self.dma_quiesced = false;
        self.iotlb_invalidated = false;
        Ok(())
    }
}

/// Hardware/TPM2 sink for extending measured bitstream digests into a PCR.
pub trait Tpm2MeasurementSink {
    /// Returns the current SHA-384 digest stored in `pcr_index`.
    fn read_pcr_sha384(&self, pcr_index: u32) -> Result<[u8; SHA384_LEN], FpgaError>;
    /// Extends `pcr_index` with `measurement_sha384` (hardware computes `sha384(old || new)`).
    fn extend_pcr_sha384(
        &mut self,
        pcr_index: u32,
        measurement_sha384: &[u8; SHA384_LEN],
    ) -> Result<[u8; SHA384_LEN], FpgaError>;
}

/// Pure-safe FPGA Manager with strict bridge decoupler and IOMMU PR isolation guards.
#[derive(Clone, Debug)]
pub struct FpgaManager {
    state: FpgaState,
    bridge: BridgeState,
    anchor: TrustAnchor,
    active_epoch: u64,
    pending: Option<VerifiedBitstream>,
    regions: [Option<IommuPrRegion>; MAX_PR_REGIONS],
    bytes_written: usize,
}

impl FpgaManager {
    /// Creates a new FPGA Manager initialized in `PowerOff` with bridges `Decoupled`.
    #[must_use]
    pub const fn new(anchor: TrustAnchor) -> Self {
        Self {
            state: FpgaState::PowerOff,
            bridge: BridgeState::Decoupled,
            active_epoch: anchor.min_anti_rollback_epoch,
            anchor,
            pending: None,
            regions: [None; MAX_PR_REGIONS],
            bytes_written: 0,
        }
    }

    /// Current FPGA lifecycle state.
    #[must_use]
    pub const fn state(&self) -> FpgaState {
        self.state
    }

    /// Current AXI/PR bridge decoupler state.
    #[must_use]
    pub const fn bridge_state(&self) -> BridgeState {
        self.bridge
    }

    /// Current monotonic anti-rollback epoch floor.
    #[must_use]
    pub const fn active_epoch(&self) -> u64 {
        self.active_epoch
    }

    /// Registers a non-overlapping IOMMU-isolated PR region.
    pub fn register_pr_region(&mut self, region: IommuPrRegion) -> Result<(), FpgaError> {
        if !validate_pr_iova_range(region.base_iova, region.size, region.domain_id) {
            return Err(FpgaError::InvalidPrRegion);
        }
        let mut free_slot = None;
        let mut i = 0;
        while i < MAX_PR_REGIONS {
            match self.regions[i] {
                Some(existing) => {
                    if existing.region_id == region.region_id
                        || pr_regions_overlap(
                            existing.base_iova,
                            existing.size,
                            region.base_iova,
                            region.size,
                        )
                    {
                        return Err(FpgaError::RegionOverlap);
                    }
                }
                None => {
                    if free_slot.is_none() {
                        free_slot = Some(i);
                    }
                }
            }
            i += 1;
        }
        let Some(slot) = free_slot else {
            return Err(FpgaError::RegionTableFull);
        };
        self.regions[slot] = Some(region);
        Ok(())
    }

    /// Prepares a registered PR region for reconfiguration (quiesce DMA + invalidate IOTLB).
    pub fn isolate_pr_region(&mut self, region_id: u32) -> Result<(), FpgaError> {
        let mut i = 0;
        while i < MAX_PR_REGIONS {
            if let Some(ref mut r) = self.regions[i]
                && r.region_id == region_id
            {
                r.quiesce_dma();
                r.invalidate_iotlb()?;
                return Ok(());
            }
            i += 1;
        }
        Err(FpgaError::RegionNotFound)
    }

    /// Electrically/logically decouples the AXI/PR bridge before programming or reset.
    pub fn decouple_bridge(&mut self) {
        self.bridge = BridgeState::Decoupled;
    }

    /// Transitions into `Reset` (requires bridge `Decoupled`; from `Error`, call `reset_recover`).
    pub fn enter_reset(&mut self) -> Result<(), FpgaError> {
        if self.bridge != BridgeState::Decoupled {
            return Err(FpgaError::BridgeNotDecoupled);
        }
        if self.state == FpgaState::Error {
            return Err(FpgaError::InvalidState(self.state));
        }
        self.pending = None;
        self.bytes_written = 0;
        self.state = FpgaState::Reset;
        Ok(())
    }

    /// Verifies a signed bitstream envelope, binds TPM2 PCR measurement, checks IOMMU PR
    /// isolation and bridge decoupling, and enters `WriteInit`.
    ///
    /// On any error, bridges remain `Decoupled` (fail-closed) and state transitions to `Error`
    /// only if a write had already begun.
    pub fn begin_program<S: Tpm2MeasurementSink>(
        &mut self,
        target_region_id: u32,
        header_bytes: &[u8],
        payload: &[u8],
        tpm_sink: &S,
    ) -> Result<VerifiedBitstream, FpgaError> {
        if self.bridge != BridgeState::Decoupled {
            return Err(FpgaError::BridgeNotDecoupled);
        }
        if !matches!(self.state, FpgaState::Reset | FpgaState::Operating) {
            return Err(FpgaError::InvalidState(self.state));
        }

        let mut anchor = self.anchor;
        anchor.min_anti_rollback_epoch = self.active_epoch;

        // Read PCR 16 default first; envelope check re-verifies exact policy-allowed index.
        let pcr_idx = if header_bytes.len() >= 32 {
            u32::from_le_bytes([
                header_bytes[28],
                header_bytes[29],
                header_bytes[30],
                header_bytes[31],
            ])
        } else {
            return Err(FpgaError::Envelope(EnvelopeError::BadHeaderLength));
        };
        let current_pcr = tpm_sink.read_pcr_sha384(pcr_idx)?;
        let verified = verify_bitstream_envelope(header_bytes, payload, &anchor, &current_pcr)?;
        if verified.region_id != target_region_id {
            return Err(FpgaError::RegionMismatch);
        }

        if verified.is_partial {
            let mut found = false;
            let mut i = 0;
            while i < MAX_PR_REGIONS {
                if let Some(r) = self.regions[i]
                    && r.region_id == target_region_id
                {
                    if !r.is_ready_for_pr() {
                        return Err(FpgaError::IommuNotIsolated);
                    }
                    found = true;
                    break;
                }
                i += 1;
            }
            if !found {
                return Err(FpgaError::RegionNotFound);
            }
            self.state = FpgaState::Reconfiguring;
        } else {
            if self.state != FpgaState::Reset {
                return Err(FpgaError::InvalidState(self.state));
            }
            self.state = FpgaState::WriteInit;
        }

        self.pending = Some(verified);
        self.bytes_written = 0;
        Ok(verified)
    }

    /// Streams verified bitstream chunk bytes into the manager state machine.
    pub fn write_chunk(&mut self, chunk_len: usize) -> Result<(), FpgaError> {
        if self.bridge != BridgeState::Decoupled {
            self.fail_closed();
            return Err(FpgaError::BridgeNotDecoupled);
        }
        if !matches!(
            self.state,
            FpgaState::WriteInit | FpgaState::Reconfiguring | FpgaState::Write
        ) {
            return Err(FpgaError::InvalidState(self.state));
        }
        let Some(verified) = self.pending else {
            self.fail_closed();
            return Err(FpgaError::NotVerified);
        };
        let Some(next) = self.bytes_written.checked_add(chunk_len) else {
            self.fail_closed();
            return Err(FpgaError::HardwareFault);
        };
        if next > verified.payload_len {
            self.fail_closed();
            return Err(FpgaError::HardwareFault);
        }
        self.bytes_written = next;
        self.state = FpgaState::Write;
        Ok(())
    }

    /// Completes programming, extends the measured digest into TPM2 PCR, advances the
    /// monotonic anti-rollback floor, and transitions to `Operating` (bridge stays `Decoupled`
    /// until explicit [`Self::enable_bridge`]).
    pub fn finish_program<S: Tpm2MeasurementSink>(
        &mut self,
        tpm_sink: &mut S,
    ) -> Result<VerifiedBitstream, FpgaError> {
        if self.bridge != BridgeState::Decoupled {
            self.fail_closed();
            return Err(FpgaError::BridgeNotDecoupled);
        }
        if self.state != FpgaState::Write {
            return Err(FpgaError::InvalidState(self.state));
        }
        let Some(verified) = self.pending else {
            self.fail_closed();
            return Err(FpgaError::NotVerified);
        };
        if self.bytes_written != verified.payload_len {
            self.fail_closed();
            return Err(FpgaError::HardwareFault);
        }
        self.state = FpgaState::WriteComplete;

        let extended = tpm_sink
            .extend_pcr_sha384(verified.tpm2_pcr_index, &verified.payload_sha384)
            .inspect_err(|_| self.fail_closed())?;
        if !crate::crypto::ct_eq(&extended, &verified.extended_pcr_sha384) {
            self.fail_closed();
            return Err(FpgaError::HardwareFault);
        }

        if verified.is_partial {
            let mut i = 0;
            while i < MAX_PR_REGIONS {
                if let Some(ref mut r) = self.regions[i]
                    && r.region_id == verified.region_id
                {
                    r.release_for_operation()
                        .inspect_err(|_| self.fail_closed())?;
                    break;
                }
                i += 1;
            }
        }

        if verified.epoch > self.active_epoch {
            self.active_epoch = verified.epoch;
        }
        self.pending = None;
        self.bytes_written = 0;
        self.state = FpgaState::Operating;
        Ok(verified)
    }

    /// Re-enables the AXI/PR bridge strictly from `Operating` state.
    pub fn enable_bridge(&mut self) -> Result<(), FpgaError> {
        if self.state != FpgaState::Operating {
            return Err(FpgaError::BridgeNotDecoupled);
        }
        self.bridge = BridgeState::Enabled;
        Ok(())
    }

    /// Fail-closed fault hook: forces bridge `Decoupled`, clears pending transaction, enters `Error`.
    pub fn fail_closed(&mut self) {
        self.bridge = BridgeState::Decoupled;
        self.pending = None;
        self.bytes_written = 0;
        self.state = FpgaState::Error;
    }

    /// Recovers from `Error` into `Reset` while keeping bridges strictly `Decoupled`.
    pub fn reset_recover(&mut self) -> Result<(), FpgaError> {
        if self.state != FpgaState::Error {
            return Err(FpgaError::InvalidState(self.state));
        }
        self.bridge = BridgeState::Decoupled;
        self.pending = None;
        self.bytes_written = 0;
        self.state = FpgaState::Reset;
        Ok(())
    }
}

/// Lock-free single-word concurrency guard for an FPGA PR slot.
///
/// Bit layout (`u64`):
/// - bits `0..32`: monotonic epoch (low 32 bits)
/// - bit `32`: `LOCK_BIT` (exclusive reconfiguration active)
/// - bit `33`: `DECOUPLED_BIT` (bridge electrically decoupled)
/// - bit `34`: `ERROR_BIT` (absorbing fault until explicit reset recovery)
pub struct AtomicFpgaSlotState {
    word: AtomicU64,
}

/// Exclusive write-lock bit in [`AtomicFpgaSlotState`].
pub const SLOT_LOCK_BIT: u64 = 1u64 << 32;
/// Bridge-decoupled bit in [`AtomicFpgaSlotState`].
pub const SLOT_DECOUPLED_BIT: u64 = 1u64 << 33;
/// Absorbing error/lockout bit in [`AtomicFpgaSlotState`].
pub const SLOT_ERROR_BIT: u64 = 1u64 << 34;

impl AtomicFpgaSlotState {
    /// Creates a new unlocked, decoupled slot at `initial_epoch`.
    #[must_use]
    pub fn new(initial_epoch: u32) -> Self {
        Self {
            word: AtomicU64::new((initial_epoch as u64) | SLOT_DECOUPLED_BIT),
        }
    }

    /// Reads the raw packed state word with `Acquire` ordering.
    #[must_use]
    pub fn load(&self) -> u64 {
        self.word.load(Ordering::Acquire)
    }

    /// Atomically acquires exclusive PR ownership only when decoupled, unlocked, and error-free.
    pub fn try_acquire_pr(&self) -> Result<u32, FpgaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & SLOT_ERROR_BIT) != 0 || (cur & SLOT_LOCK_BIT) != 0 {
                return Err(FpgaError::SlotBusyOrFaulted);
            }
            if (cur & SLOT_DECOUPLED_BIT) == 0 {
                return Err(FpgaError::BridgeNotDecoupled);
            }
            let next = cur | SLOT_LOCK_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(cur as u32),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases exclusive PR ownership while keeping `SLOT_DECOUPLED_BIT` set and advancing epoch.
    pub fn finish_pr_release(&self, new_epoch: u32) -> Result<(), FpgaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & SLOT_ERROR_BIT) != 0 || (cur & SLOT_LOCK_BIT) == 0 {
                return Err(FpgaError::SlotBusyOrFaulted);
            }
            let old_epoch = cur as u32;
            let eff_epoch = if new_epoch >= old_epoch {
                new_epoch
            } else {
                old_epoch
            };
            let next = (eff_epoch as u64) | SLOT_DECOUPLED_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }

    /// Latches `SLOT_ERROR_BIT`, forces `SLOT_DECOUPLED_BIT`, and clears `SLOT_LOCK_BIT`.
    pub fn latch_error(&self) {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            let next = (cur & 0xFFFF_FFFF) | SLOT_DECOUPLED_BIT | SLOT_ERROR_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Attempts to enable the bridge; fails whenever locked or faulted.
    pub fn try_enable_bridge(&self) -> Result<(), FpgaError> {
        let mut cur = self.word.load(Ordering::Acquire);
        loop {
            if (cur & (SLOT_ERROR_BIT | SLOT_LOCK_BIT)) != 0 {
                return Err(FpgaError::SlotBusyOrFaulted);
            }
            let next = cur & !SLOT_DECOUPLED_BIT;
            match self
                .word
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(()),
                Err(actual) => cur = actual,
            }
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::crypto::{sha384, sha384_pair};
    use crate::envelope::{BitstreamHeader, FPGA_DEFAULT_PCR_INDEX, FPGA_ENV_FLAG_PARTIAL};

    /// Deterministic mock TPM2 PCR bank for host unit tests.
    struct MockTpm {
        pcr16: [u8; SHA384_LEN],
    }

    impl Tpm2MeasurementSink for MockTpm {
        fn read_pcr_sha384(&self, pcr_index: u32) -> Result<[u8; SHA384_LEN], FpgaError> {
            if pcr_index == FPGA_DEFAULT_PCR_INDEX {
                Ok(self.pcr16)
            } else {
                Err(FpgaError::HardwareFault)
            }
        }

        fn extend_pcr_sha384(
            &mut self,
            pcr_index: u32,
            measurement_sha384: &[u8; SHA384_LEN],
        ) -> Result<[u8; SHA384_LEN], FpgaError> {
            if pcr_index != FPGA_DEFAULT_PCR_INDEX {
                return Err(FpgaError::HardwareFault);
            }
            self.pcr16 = sha384_pair(&self.pcr16, measurement_sha384);
            Ok(self.pcr16)
        }
    }

    #[test]
    fn iommu_pr_region_validation_and_overlap() {
        assert_eq!(
            IommuPrRegion::new(1, 0, 0x1000_0000, 0x1000),
            Err(FpgaError::InvalidPrRegion)
        );
        assert_eq!(
            IommuPrRegion::new(1, 1, 0xFFFF_FFFF, 0x1000),
            Err(FpgaError::InvalidPrRegion)
        );
        assert_eq!(
            IommuPrRegion::new(1, 1, u64::MAX - 0xFFF, 0x2000),
            Err(FpgaError::InvalidPrRegion)
        );
        assert_eq!(
            IommuPrRegion::new(1, 1, 0x1000_0001, 0x1000),
            Err(FpgaError::InvalidPrRegion)
        );

        let mut r = IommuPrRegion::new(1, 7, 0x1000_0000, 0x4000).unwrap();
        assert_eq!(r.invalidate_iotlb(), Err(FpgaError::IommuNotIsolated));
        r.quiesce_dma();
        r.invalidate_iotlb().unwrap();
        assert!(r.is_ready_for_pr());
        r.release_for_operation().unwrap();
        assert!(!r.is_ready_for_pr());
        assert!(pr_regions_overlap(0x1000, 0x2000, 0x2000, 0x1000));
        assert!(!pr_regions_overlap(0x1000, 0x1000, 0x2000, 0x1000));
    }

    #[test]
    fn manager_blocks_unisolated_pr_and_retains_decoupled_bridge_on_error() {
        let pubkey = [0x11; 32];
        let anchor = TrustAnchor {
            pubkey,
            min_anti_rollback_epoch: 1,
            allowed_pcr_mask: 1u32 << FPGA_DEFAULT_PCR_INDEX,
            allow_partial_reconfig: true,
        };
        let mut mgr = FpgaManager::new(anchor);
        mgr.register_pr_region(IommuPrRegion::new(3, 9, 0x2000_0000, 0x8000).unwrap())
            .unwrap();
        assert_eq!(
            mgr.register_pr_region(IommuPrRegion::new(4, 10, 0x2000_4000, 0x8000).unwrap()),
            Err(FpgaError::RegionOverlap)
        );
        mgr.enter_reset().unwrap();
        let tpm = MockTpm { pcr16: [0; 48] };

        let payload = b"pr-bitstream";
        let h = BitstreamHeader {
            flags: FPGA_ENV_FLAG_PARTIAL,
            region_id: 3,
            anti_rollback_epoch: 2,
            payload_len: payload.len() as u32,
            tpm2_pcr_index: FPGA_DEFAULT_PCR_INDEX,
            payload_sha384: sha384(payload),
            signer_pubkey: pubkey,
            signature: [0x22; 64],
        };
        // Even before signature verification passes, envelope verification fails closed
        // and keeps the bridge decoupled.
        assert_eq!(
            mgr.begin_program(3, &h.to_bytes(), payload, &tpm),
            Err(FpgaError::Envelope(EnvelopeError::BadSignature))
        );
        assert_eq!(mgr.bridge_state(), BridgeState::Decoupled);
        assert_eq!(mgr.enable_bridge(), Err(FpgaError::BridgeNotDecoupled));

        // Fail-closed error requires explicit reset recovery before re-entry.
        mgr.fail_closed();
        assert_eq!(mgr.state(), FpgaState::Error);
        assert_eq!(mgr.bridge_state(), BridgeState::Decoupled);
        assert_eq!(
            mgr.enter_reset(),
            Err(FpgaError::InvalidState(FpgaState::Error))
        );
        mgr.reset_recover().unwrap();
        assert_eq!(mgr.state(), FpgaState::Reset);
        assert_eq!(mgr.bridge_state(), BridgeState::Decoupled);
        assert!(tpm.read_pcr_sha384(FPGA_DEFAULT_PCR_INDEX).is_ok());
    }

    #[test]
    fn atomic_slot_blocks_re_enable_when_locked_or_faulted() {
        let slot = AtomicFpgaSlotState::new(3);
        assert_eq!(slot.try_acquire_pr(), Ok(3));
        assert_eq!(slot.try_acquire_pr(), Err(FpgaError::SlotBusyOrFaulted));
        assert_eq!(slot.try_enable_bridge(), Err(FpgaError::SlotBusyOrFaulted));
        slot.finish_pr_release(2).unwrap(); // stale epoch does not regress
        assert_eq!(slot.load() as u32, 3);
        slot.finish_pr_release_check_noop();
        slot.latch_error();
        assert_eq!(slot.try_acquire_pr(), Err(FpgaError::SlotBusyOrFaulted));
        assert_eq!(slot.try_enable_bridge(), Err(FpgaError::SlotBusyOrFaulted));
        assert_ne!(slot.load() & SLOT_DECOUPLED_BIT, 0);
    }

    trait CheckNoop {
        fn finish_pr_release_check_noop(&self);
    }
    impl CheckNoop for AtomicFpgaSlotState {
        fn finish_pr_release_check_noop(&self) {
            assert_eq!(self.finish_pr_release(4), Err(FpgaError::SlotBusyOrFaulted));
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "pure-Rust 512-bit Ed25519 scalar mul times out under Miri; runs on host CI"
    )]
    fn end_to_end_signed_partial_reconfig_happy_path_and_replay_reject() {
        // Non-secret deterministic RFC 8032 test vector derived from seed 0..32.
        const PUBKEY: [u8; 32] = [
            3, 161, 7, 191, 243, 206, 16, 190, 29, 112, 221, 24, 231, 75, 192, 153, 103, 228, 214,
            48, 155, 165, 13, 95, 29, 220, 134, 100, 18, 85, 49, 184,
        ];
        const SIG: [u8; 64] = [
            248, 45, 78, 166, 30, 156, 101, 111, 15, 98, 127, 151, 147, 162, 195, 140, 99, 21, 157,
            231, 183, 120, 189, 99, 72, 95, 251, 103, 61, 193, 30, 142, 189, 181, 125, 226, 94,
            240, 129, 129, 53, 77, 68, 103, 114, 255, 83, 193, 108, 135, 189, 83, 83, 27, 100, 218,
            61, 75, 8, 225, 93, 80, 149, 5,
        ];
        let payload = b"elysia-pr-test-bitstream";
        let digest = sha384(payload);
        let h = BitstreamHeader {
            flags: FPGA_ENV_FLAG_PARTIAL,
            region_id: 3,
            anti_rollback_epoch: 2,
            payload_len: payload.len() as u32,
            tpm2_pcr_index: FPGA_DEFAULT_PCR_INDEX,
            payload_sha384: digest,
            signer_pubkey: PUBKEY,
            signature: SIG,
        };
        let wire = h.to_bytes();

        let anchor = TrustAnchor {
            pubkey: PUBKEY,
            min_anti_rollback_epoch: 1,
            allowed_pcr_mask: 1u32 << FPGA_DEFAULT_PCR_INDEX,
            allow_partial_reconfig: true,
        };
        let mut mgr = FpgaManager::new(anchor);
        mgr.register_pr_region(IommuPrRegion::new(3, 9, 0x2000_0000, 0x8000).unwrap())
            .unwrap();
        mgr.enter_reset().unwrap();

        let mut tpm = MockTpm { pcr16: [0; 48] };
        let initial_pcr = tpm.pcr16;
        let expected_pcr = sha384_pair(&initial_pcr, &digest);

        // Must fail while IOMMU PR region is not quiesced / IOTLB invalidated.
        assert_eq!(
            mgr.begin_program(3, &wire, payload, &tpm),
            Err(FpgaError::IommuNotIsolated)
        );
        mgr.isolate_pr_region(3).unwrap();

        let verified = mgr.begin_program(3, &wire, payload, &tpm).unwrap();
        assert_eq!(verified.extended_pcr_sha384, expected_pcr);
        assert_eq!(mgr.state(), FpgaState::Reconfiguring);
        assert_eq!(mgr.bridge_state(), BridgeState::Decoupled);
        assert_eq!(mgr.enable_bridge(), Err(FpgaError::BridgeNotDecoupled));

        mgr.write_chunk(10).unwrap();
        mgr.write_chunk(payload.len() - 10).unwrap();
        let done = mgr.finish_program(&mut tpm).unwrap();
        assert_eq!(done.epoch, 2);
        assert_eq!(tpm.pcr16, expected_pcr);
        assert_eq!(mgr.active_epoch(), 2);
        assert_eq!(mgr.state(), FpgaState::Operating);
        // Bridge stays decoupled until explicitly enabled.
        assert_eq!(mgr.bridge_state(), BridgeState::Decoupled);
        mgr.enable_bridge().unwrap();
        assert_eq!(mgr.bridge_state(), BridgeState::Enabled);
    }
}
