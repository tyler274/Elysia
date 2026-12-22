//! Pure-safe PHY firmware load and verification state machine for RTL8126.
//!
//! Enforces strict monotonic phase ordering:
//! `Idle -> Resetting -> Validating -> Uploading { offset, total } -> Verifying -> Ready`.
//! It never embeds or decodes proprietary vendor blobs; callers supply images
//! conforming to [`crate::FW_MAGIC`] and [`crate::validate_firmware`].

use crate::{
    FirmwareError, Rtl8126Error, crc32_ieee,
    mmio::{MmioBus, Rtl8126Mmio},
    validate_firmware,
};

/// Default MDIO register window used for synthetic PHY firmware word staging.
pub const PHY_FW_DATA_REG: u8 = 0x1F;

/// Phase of [`PhyFirmwareLoader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhyFwPhase {
    Idle,
    Resetting,
    Validating,
    Uploading { offset: usize, total: usize },
    Verifying,
    Ready { crc32: u32, payload_len: usize },
    Failed(PhyFwError),
}

/// Errors returned by [`PhyFirmwareLoader`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhyFwError {
    InvalidTransition,
    Validation(FirmwareError),
    Device(Rtl8126Error),
    ChunkOverflow {
        offset: usize,
        chunk_len: usize,
        total: usize,
    },
    IncompleteUpload {
        offset: usize,
        total: usize,
    },
    CrcMismatch {
        expected: u32,
        actual: u32,
    },
}

/// Deterministic PHY firmware load/verify state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhyFirmwareLoader {
    phase: PhyFwPhase,
    expected_crc32: u32,
    expected_len: usize,
}

impl Default for PhyFirmwareLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl PhyFirmwareLoader {
    /// Creates a loader in [`PhyFwPhase::Idle`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: PhyFwPhase::Idle,
            expected_crc32: 0,
            expected_len: 0,
        }
    }

    /// Current loader phase.
    #[must_use]
    pub const fn phase(&self) -> PhyFwPhase {
        self.phase
    }

    /// Returns `true` only when the full load and CRC verification pipeline succeeded.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.phase, PhyFwPhase::Ready { .. })
    }

    /// Steps `Idle -> Resetting` and issues a bounded soft reset over `bus`.
    pub fn begin_reset(&mut self, bus: &mut impl MmioBus) -> Result<u32, PhyFwError> {
        if !matches!(self.phase, PhyFwPhase::Idle | PhyFwPhase::Failed(_)) {
            return Err(PhyFwError::InvalidTransition);
        }
        self.phase = PhyFwPhase::Resetting;
        match Rtl8126Mmio::soft_reset(bus) {
            Ok(polls) => {
                self.phase = PhyFwPhase::Validating;
                Ok(polls)
            }
            Err(e) => {
                let err = PhyFwError::Device(e);
                self.phase = PhyFwPhase::Failed(err);
                Err(err)
            }
        }
    }

    /// Validates firmware container header, chip revision, version, and CRC32.
    /// Transitions `Validating -> Uploading { offset: 0, total }`.
    pub fn validate_image<'a>(
        &mut self,
        image: &'a [u8],
        expected_chip_rev: u16,
    ) -> Result<&'a [u8], PhyFwError> {
        if !matches!(self.phase, PhyFwPhase::Validating) {
            return Err(PhyFwError::InvalidTransition);
        }
        match validate_firmware(image, expected_chip_rev) {
            Ok(fw) => {
                self.expected_crc32 = fw.crc32;
                self.expected_len = fw.payload.len();
                self.phase = PhyFwPhase::Uploading {
                    offset: 0,
                    total: fw.payload.len(),
                };
                Ok(fw.payload)
            }
            Err(e) => {
                let err = PhyFwError::Validation(e);
                self.phase = PhyFwPhase::Failed(err);
                Err(err)
            }
        }
    }

    /// Uploads one contiguous chunk of validated firmware payload via `PHYAR`.
    /// Transitions to `Verifying` once `offset == total`.
    pub fn upload_chunk(
        &mut self,
        bus: &mut impl MmioBus,
        chunk: &[u8],
    ) -> Result<PhyFwPhase, PhyFwError> {
        let (offset, total) = match self.phase {
            PhyFwPhase::Uploading { offset, total } => (offset, total),
            _ => return Err(PhyFwError::InvalidTransition),
        };
        let new_offset = offset.checked_add(chunk.len()).ok_or({
            let err = PhyFwError::ChunkOverflow {
                offset,
                chunk_len: chunk.len(),
                total,
            };
            self.phase = PhyFwPhase::Failed(err);
            err
        })?;
        if new_offset > total {
            let err = PhyFwError::ChunkOverflow {
                offset,
                chunk_len: chunk.len(),
                total,
            };
            self.phase = PhyFwPhase::Failed(err);
            return Err(err);
        }

        let mut i = 0usize;
        while i < chunk.len() {
            let lo = chunk[i];
            let hi = if i + 1 < chunk.len() { chunk[i + 1] } else { 0 };
            let word = u16::from_le_bytes([lo, hi]);
            if let Err(e) = Rtl8126Mmio::phy_write(bus, PHY_FW_DATA_REG, word) {
                let err = PhyFwError::Device(e);
                self.phase = PhyFwPhase::Failed(err);
                return Err(err);
            }
            i += 2;
        }

        self.phase = if new_offset == total {
            PhyFwPhase::Verifying
        } else {
            PhyFwPhase::Uploading {
                offset: new_offset,
                total,
            }
        };
        Ok(self.phase)
    }

    /// Verifies the staged firmware payload CRC32 and transitions `Verifying -> Ready`.
    pub fn finalize_verify(&mut self, staged_payload: &[u8]) -> Result<u32, PhyFwError> {
        if !matches!(self.phase, PhyFwPhase::Verifying) {
            return Err(PhyFwError::InvalidTransition);
        }
        if staged_payload.len() != self.expected_len {
            let err = PhyFwError::IncompleteUpload {
                offset: staged_payload.len(),
                total: self.expected_len,
            };
            self.phase = PhyFwPhase::Failed(err);
            return Err(err);
        }
        let actual = crc32_ieee(staged_payload);
        if actual != self.expected_crc32 {
            let err = PhyFwError::CrcMismatch {
                expected: self.expected_crc32,
                actual,
            };
            self.phase = PhyFwPhase::Failed(err);
            return Err(err);
        }
        self.phase = PhyFwPhase::Ready {
            crc32: actual,
            payload_len: self.expected_len,
        };
        Ok(actual)
    }
}
