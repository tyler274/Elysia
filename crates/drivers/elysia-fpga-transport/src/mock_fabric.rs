//! Deterministic mock discrete FPGA fabric and TPM2 PCR sink for host, Kani,
//! and Miri testing (`DAB-1434`).

use crate::transport::{
    MAX_JTAG_CHUNK_BYTES, TRANSPORT_MMIO_POISON_32, TransportEndpoint, TransportError,
    TransportKind, TransportOps, is_poisoned_mmio32,
};
use elysia_fpga_mgr::crypto::{SHA384_LEN, sha384};
use elysia_fpga_mgr::envelope::FPGA_MAX_PCR_INDEX;
use elysia_fpga_mgr::manager::{FpgaError, Tpm2MeasurementSink};

/// Fault injection mode for [`MockFpgaFabric`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultInjection {
    /// Normal deterministic fabric behavior.
    None,
    /// Return `0xFFFF_FFFF` poison sentinel on register reads.
    MmioPoison,
    /// Report physical link down / surprise removal.
    LinkDown,
    /// Fail bitstream chunk writes after accepting prior bytes.
    ChunkWriteFail,
    /// Report CRC/DONE failure during [`TransportOps::query_done`].
    DoneTimeout,
    /// Simulate watchdog expiry during reconfiguration.
    WatchdogExpired,
}

/// Number of simulated 32-bit control registers in [`MockFpgaFabric`].
pub const MOCK_REG_COUNT: usize = 16;

/// Maximum PR slots simulated by [`MockFpgaFabric`].
pub const MOCK_MAX_SLOTS: usize = 8;

/// Deterministic in-memory discrete FPGA fabric implementing [`TransportOps`].
#[derive(Clone, Debug)]
pub struct MockFpgaFabric {
    endpoint: TransportEndpoint,
    regs: [u32; MOCK_REG_COUNT],
    decoupled: [bool; MOCK_MAX_SLOTS],
    bytes_written: [usize; MOCK_MAX_SLOTS],
    fault: FaultInjection,
    total_writes: u64,
    total_reads: u64,
}

impl MockFpgaFabric {
    /// Creates a new deterministic mock fabric for a validated endpoint.
    pub fn new(endpoint: TransportEndpoint) -> Result<Self, TransportError> {
        endpoint.validate()?;
        Ok(Self {
            endpoint,
            regs: [0; MOCK_REG_COUNT],
            decoupled: [true; MOCK_MAX_SLOTS],
            bytes_written: [0; MOCK_MAX_SLOTS],
            fault: FaultInjection::None,
            total_writes: 0,
            total_reads: 0,
        })
    }

    /// Configures active fault injection mode.
    pub fn set_fault(&mut self, fault: FaultInjection) {
        self.fault = fault;
    }

    /// Returns active fault injection mode.
    #[must_use]
    pub const fn fault(&self) -> FaultInjection {
        self.fault
    }

    /// Returns whether `slot_id`'s PR decoupler is currently asserted.
    #[must_use]
    pub const fn is_decoupled(&self, slot_id: u8) -> bool {
        let idx = slot_id as usize;
        if idx >= MOCK_MAX_SLOTS {
            false
        } else {
            self.decoupled[idx]
        }
    }

    /// Returns total bitstream bytes streamed into `slot_id`.
    #[must_use]
    pub const fn bytes_written(&self, slot_id: u8) -> usize {
        let idx = slot_id as usize;
        if idx >= MOCK_MAX_SLOTS {
            0
        } else {
            self.bytes_written[idx]
        }
    }

    /// Resets per-slot byte counter (used after rollback or completion).
    pub fn reset_slot_counter(&mut self, slot_id: u8) {
        let idx = slot_id as usize;
        if idx < MOCK_MAX_SLOTS {
            self.bytes_written[idx] = 0;
        }
    }

    /// Returns total register write operations observed.
    #[must_use]
    pub const fn total_writes(&self) -> u64 {
        self.total_writes
    }

    /// Returns total register read operations observed.
    #[must_use]
    pub const fn total_reads(&self) -> u64 {
        self.total_reads
    }
}

impl TransportOps for MockFpgaFabric {
    fn kind(&self) -> TransportKind {
        self.endpoint.kind()
    }

    fn read_reg32(&mut self, offset: u32) -> Result<u32, TransportError> {
        self.total_reads = self.total_reads.saturating_add(1);
        if self.fault == FaultInjection::LinkDown || !self.endpoint.is_online() {
            return Err(TransportError::LinkDown);
        }
        if self.fault == FaultInjection::MmioPoison {
            let _ = TRANSPORT_MMIO_POISON_32;
            return Err(TransportError::MmioPoison);
        }
        let idx = (offset / 4) as usize;
        if !offset.is_multiple_of(4) || idx >= MOCK_REG_COUNT {
            return Err(TransportError::InvalidConfig);
        }
        let val = self.regs[idx];
        if is_poisoned_mmio32(val) {
            return Err(TransportError::MmioPoison);
        }
        Ok(val)
    }

    fn write_reg32(&mut self, offset: u32, value: u32) -> Result<(), TransportError> {
        self.total_writes = self.total_writes.saturating_add(1);
        if self.fault == FaultInjection::LinkDown || !self.endpoint.is_online() {
            return Err(TransportError::LinkDown);
        }
        if self.fault == FaultInjection::MmioPoison {
            return Err(TransportError::MmioPoison);
        }
        let idx = (offset / 4) as usize;
        if !offset.is_multiple_of(4) || idx >= MOCK_REG_COUNT {
            return Err(TransportError::InvalidConfig);
        }
        self.regs[idx] = value;
        Ok(())
    }

    fn assert_pr_decouple(&mut self, slot_id: u8, decouple: bool) -> Result<(), TransportError> {
        if self.fault == FaultInjection::LinkDown || !self.endpoint.is_online() {
            return Err(TransportError::LinkDown);
        }
        let idx = slot_id as usize;
        if idx >= MOCK_MAX_SLOTS {
            return Err(TransportError::InvalidConfig);
        }
        self.decoupled[idx] = decouple;
        Ok(())
    }

    fn write_bitstream_chunk(&mut self, slot_id: u8, chunk: &[u8]) -> Result<(), TransportError> {
        if self.fault == FaultInjection::LinkDown || !self.endpoint.is_online() {
            return Err(TransportError::LinkDown);
        }
        if self.fault == FaultInjection::WatchdogExpired {
            return Err(TransportError::WatchdogExpired);
        }
        if self.fault == FaultInjection::ChunkWriteFail {
            return Err(TransportError::ProgramFailed);
        }
        let idx = slot_id as usize;
        if idx >= MOCK_MAX_SLOTS {
            return Err(TransportError::InvalidConfig);
        }
        if !self.decoupled[idx] {
            return Err(TransportError::DecouplerNotAsserted);
        }
        if chunk.is_empty() || chunk.len() > MAX_JTAG_CHUNK_BYTES {
            return Err(TransportError::TransferTooLarge);
        }
        let next = self.bytes_written[idx]
            .checked_add(chunk.len())
            .ok_or(TransportError::TransferTooLarge)?;
        self.bytes_written[idx] = next;
        Ok(())
    }

    fn query_done(&mut self, slot_id: u8) -> Result<bool, TransportError> {
        if self.fault == FaultInjection::LinkDown || !self.endpoint.is_online() {
            return Err(TransportError::LinkDown);
        }
        if self.fault == FaultInjection::WatchdogExpired {
            return Err(TransportError::WatchdogExpired);
        }
        if self.fault == FaultInjection::DoneTimeout {
            return Err(TransportError::ProgramFailed);
        }
        let idx = slot_id as usize;
        if idx >= MOCK_MAX_SLOTS {
            return Err(TransportError::InvalidConfig);
        }
        Ok(self.bytes_written[idx] > 0)
    }
}

/// Deterministic in-memory SHA-384 TPM2 PCR sink implementing [`Tpm2MeasurementSink`].
#[derive(Clone, Debug)]
pub struct MockTpm2Sink {
    pcrs: [[u8; SHA384_LEN]; (FPGA_MAX_PCR_INDEX as usize) + 1],
    fail_extend: bool,
}

impl Default for MockTpm2Sink {
    fn default() -> Self {
        Self::new()
    }
}

impl MockTpm2Sink {
    /// Creates a zero-initialized mock TPM2 PCR bank.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pcrs: [[0u8; SHA384_LEN]; (FPGA_MAX_PCR_INDEX as usize) + 1],
            fail_extend: false,
        }
    }

    /// Configures whether `extend_pcr_sha384` injects a hardware failure.
    pub fn set_fail_extend(&mut self, fail: bool) {
        self.fail_extend = fail;
    }
}

impl Tpm2MeasurementSink for MockTpm2Sink {
    fn read_pcr_sha384(&self, pcr_index: u32) -> Result<[u8; SHA384_LEN], FpgaError> {
        if pcr_index > FPGA_MAX_PCR_INDEX {
            return Err(FpgaError::HardwareFault);
        }
        Ok(self.pcrs[pcr_index as usize])
    }

    fn extend_pcr_sha384(
        &mut self,
        pcr_index: u32,
        measurement_sha384: &[u8; SHA384_LEN],
    ) -> Result<[u8; SHA384_LEN], FpgaError> {
        if self.fail_extend || pcr_index > FPGA_MAX_PCR_INDEX {
            return Err(FpgaError::HardwareFault);
        }
        let mut buf = [0u8; SHA384_LEN * 2];
        buf[..SHA384_LEN].copy_from_slice(&self.pcrs[pcr_index as usize]);
        buf[SHA384_LEN..].copy_from_slice(measurement_sha384);
        let next = sha384(&buf);
        self.pcrs[pcr_index as usize] = next;
        Ok(next)
    }
}
