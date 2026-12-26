//! Zynq UltraScale+ CSU / PCAP FPGA bitstream loader state machine
//! (UG1085 register offsets), DMA-bounded and decoupler-gated, paired with a
//! deterministic [`MockCsuPcap`] register-trace harness.

use crate::board::{PhysRange, ZU3EG_DMA_ALIGN, is_dma_range_clear, is_valid_ddr_dma_range};

/// CSU register offset: `CSU_STATUS`.
pub const CSU_STATUS_OFF: u32 = 0x0000;
/// CSU register offset: `CSU_CTRL`.
pub const CSU_CTRL_OFF: u32 = 0x0004;
/// CSU register offset: `CSU_SSS_CFG` (Secure Stream Switch configuration).
pub const CSU_SSS_CFG_OFF: u32 = 0x0008;
/// CSU DMA source address register offset (low 32 bits).
pub const CSU_DMA_SRC_ADDR_OFF: u32 = 0x0800;
/// CSU DMA source size register offset (32-bit word count shifted or raw).
pub const CSU_DMA_SRC_SIZE_OFF: u32 = 0x0804;
/// CSU DMA source status register offset.
pub const CSU_DMA_SRC_STS_OFF: u32 = 0x0808;
/// CSU DMA source control register offset.
pub const CSU_DMA_SRC_CTRL_OFF: u32 = 0x080C;
/// PCAP register offset: `PCAP_PROG`.
pub const PCAP_PROG_OFF: u32 = 0x3000;
/// PCAP register offset: `PCAP_RDWR`.
pub const PCAP_RDWR_OFF: u32 = 0x3004;
/// PCAP register offset: `PCAP_CTRL`.
pub const PCAP_CTRL_OFF: u32 = 0x3008;
/// PCAP register offset: `PCAP_RESET`.
pub const PCAP_RESET_OFF: u32 = 0x300C;
/// PCAP register offset: `PCAP_STATUS`.
pub const PCAP_STATUS_OFF: u32 = 0x3010;

/// Value written to `CSU_SSS_CFG` to route CSU DMA source stream into PCAP.
pub const CSU_SSS_PCAP_DMA_SRC: u32 = 0x0050_0000;
/// `PCAP_STATUS` bit: PL write interface idle.
pub const PCAP_STATUS_WR_IDLE: u32 = 1 << 0;
/// `PCAP_STATUS` bit: End-Of-Startup (partial reconfiguration complete).
pub const PCAP_STATUS_EOS: u32 = 1 << 1;
/// `PCAP_STATUS` bit: `PL_INIT` ready after `PCAP_PROG`.
pub const PCAP_STATUS_PL_INIT: u32 = 1 << 2;
/// `PCAP_STATUS` bit: `PL_DONE` (full bitstream configuration complete).
pub const PCAP_STATUS_PL_DONE: u32 = 1 << 3;
/// `PCAP_CTRL` bit enabling partial reconfiguration (PR/DFX) mode.
pub const PCAP_CTRL_PR_MODE: u32 = 1 << 0;
/// `PCAP_PROG` assert bit (pulsed for full bitstream loads).
pub const PCAP_PROG_ASSERT: u32 = 1 << 0;
/// `PCAP_RESET` assert bit.
pub const PCAP_RESET_ASSERT: u32 = 1 << 0;
/// `CSU_DMA_SRC_STS` bit indicating DMA transfer completion.
pub const CSU_DMA_DONE_MASK: u32 = 1 << 31;
/// Sentinel value indicating an aborted/poisoned MMIO read (`0xFFFF_FFFF`).
pub const MMIO_POISON_U32: u32 = 0xFFFF_FFFF;

/// Maximum bounded bitstream payload size on Ultra96-V2 (`ZU3EG`, 8 MiB cap).
pub const ZU3EG_MAX_BITSTREAM_BYTES: u64 = 8 * 1024 * 1024;
/// Maximum poll iterations allowed before timing out.
pub const PCAP_MAX_POLL_ITERS: u32 = 1024;
/// Maximum number of recorded register accesses in [`MockCsuPcap`].
pub const MOCK_TRACE_CAP: usize = 32;

/// PL-to-PS bridge decoupler state gating PCAP access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecouplerState {
    /// AXI bridges are live; PCAP programming is strictly forbidden.
    Coupled,
    /// AXI bridges are isolated and quiesced; PCAP programming is allowed.
    Decoupled,
}

/// Lifecycle phase of the CSU/PCAP loader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcapPhase {
    /// Idle with bridges coupled (no active load).
    Idle,
    /// Decoupled and ready to accept a validated bitstream load.
    Decoupled,
    /// Full or partial configuration succeeded and PL is ready.
    Ready,
    /// Absorbing fault state requiring explicit [`PcapLoader::reset_fault`].
    Faulted,
}

/// Fail-closed error returned by the CSU/PCAP loader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcapError {
    /// Attempted to program PL while bridges remained [`DecouplerState::Coupled`].
    BridgeNotDecoupled,
    /// Full reconfiguration requested while AXI-DMA rings were not quiesced.
    DmaNotQuiesced,
    /// Bitstream length is zero, not 4-byte word aligned, or exceeds 8 MiB cap.
    InvalidBitstreamSize,
    /// DMA source buffer failed alignment, LPDDR4 bounds, overflow, or overlap check.
    InvalidDmaBuffer,
    /// Bitstream monotonic anti-rollback revision is not strictly greater.
    RollbackRejected,
    /// Loader is in [`PcapPhase::Faulted`] and must be explicitly reset.
    Faulted,
    /// Poll count exceeded [`PCAP_MAX_POLL_ITERS`] or caller bound.
    Timeout,
    /// Register read returned `0xFFFF_FFFF` indicating bus/device fault.
    MmioPoisoned,
}

/// Validated parameters for a single CSU/PCAP bitstream load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitstreamRequest {
    /// `true` for partial reconfiguration (DFX/PR); `false` for full bitstream.
    pub is_partial: bool,
    /// Physical LPDDR4 source address (must be `ZU3EG_DMA_ALIGN`-aligned).
    pub src_addr: u64,
    /// Payload size in bytes (`4..=ZU3EG_MAX_BITSTREAM_BYTES`, multiple of 4).
    pub byte_len: u64,
    /// Signed envelope monotonic revision (must exceed `prev_rev`).
    pub monotonic_rev: u64,
    /// Previously loaded monotonic revision.
    pub prev_rev: u64,
    /// `true` when all affected AXI-DMA/ACP rings are revoked and drained.
    pub ring_quiesced: bool,
}

/// Pure scalar validation predicate for CSU/PCAP bitstream requests.
///
/// Used directly by unit tests, Kani harnesses, and Verus correspondence.
#[inline]
pub const fn validate_pcap_request_scalars(
    decoupler: DecouplerState,
    is_partial: bool,
    src_addr: u64,
    byte_len: u64,
    monotonic_rev: u64,
    prev_rev: u64,
    ring_quiesced: bool,
) -> Result<(), PcapError> {
    if !matches!(decoupler, DecouplerState::Decoupled) {
        return Err(PcapError::BridgeNotDecoupled);
    }
    if !is_partial && !ring_quiesced {
        return Err(PcapError::DmaNotQuiesced);
    }
    if is_partial && !ring_quiesced {
        return Err(PcapError::DmaNotQuiesced);
    }
    if byte_len == 0 || byte_len > ZU3EG_MAX_BITSTREAM_BYTES || !byte_len.is_multiple_of(4) {
        return Err(PcapError::InvalidBitstreamSize);
    }
    if !src_addr.is_multiple_of(ZU3EG_DMA_ALIGN) || !is_valid_ddr_dma_range(src_addr, byte_len) {
        return Err(PcapError::InvalidDmaBuffer);
    }
    if monotonic_rev <= prev_rev {
        return Err(PcapError::RollbackRejected);
    }
    Ok(())
}

/// Hardware abstraction for CSU/PCAP register access.
pub trait PcapBackend {
    /// Reads a 32-bit register at `offset` relative to `ZU3EG_CSU_BASE`.
    fn read_reg(&mut self, offset: u32) -> u32;
    /// Writes `value` to a 32-bit register at `offset` relative to `ZU3EG_CSU_BASE`.
    fn write_reg(&mut self, offset: u32, value: u32);
}

/// Safe CSU/PCAP loader driving the UG1085 programming sequence.
pub struct PcapLoader<B: PcapBackend> {
    backend: B,
    decoupler: DecouplerState,
    phase: PcapPhase,
    current_rev: u64,
    max_polls: u32,
}

impl<B: PcapBackend> PcapLoader<B> {
    /// Creates a new loader starting in [`DecouplerState::Coupled`] / [`PcapPhase::Idle`].
    #[must_use]
    pub const fn new(backend: B, initial_rev: u64, max_polls: u32) -> Self {
        let bounded_polls = if max_polls == 0 {
            1
        } else if max_polls > PCAP_MAX_POLL_ITERS {
            PCAP_MAX_POLL_ITERS
        } else {
            max_polls
        };
        Self {
            backend,
            decoupler: DecouplerState::Coupled,
            phase: PcapPhase::Idle,
            current_rev: initial_rev,
            max_polls: bounded_polls,
        }
    }

    /// Returns the current bridge decoupler state.
    #[inline]
    #[must_use]
    pub const fn decoupler(&self) -> DecouplerState {
        self.decoupler
    }

    /// Returns the current loader lifecycle phase.
    #[inline]
    #[must_use]
    pub const fn phase(&self) -> PcapPhase {
        self.phase
    }

    /// Returns the highest successfully committed monotonic revision.
    #[inline]
    #[must_use]
    pub const fn current_rev(&self) -> u64 {
        self.current_rev
    }

    /// Returns an immutable reference to the underlying register backend.
    #[inline]
    #[must_use]
    pub const fn backend(&self) -> &B {
        &self.backend
    }

    /// Transitions the bridge decoupler to [`DecouplerState::Decoupled`].
    pub fn decouple(&mut self) {
        self.decoupler = DecouplerState::Decoupled;
        if matches!(self.phase, PcapPhase::Idle) {
            self.phase = PcapPhase::Decoupled;
        }
    }

    /// Re-couples PL bridges only when not in [`PcapPhase::Faulted`].
    pub fn recouple(&mut self) -> Result<(), PcapError> {
        if matches!(self.phase, PcapPhase::Faulted) {
            return Err(PcapError::Faulted);
        }
        self.decoupler = DecouplerState::Coupled;
        if matches!(self.phase, PcapPhase::Decoupled) {
            self.phase = PcapPhase::Idle;
        }
        Ok(())
    }

    /// Clears [`PcapPhase::Faulted`] back to [`PcapPhase::Decoupled`] while isolated.
    pub fn reset_fault(&mut self) -> Result<(), PcapError> {
        if !matches!(self.decoupler, DecouplerState::Decoupled) {
            return Err(PcapError::BridgeNotDecoupled);
        }
        self.backend.write_reg(PCAP_RESET_OFF, PCAP_RESET_ASSERT);
        self.phase = PcapPhase::Decoupled;
        Ok(())
    }

    /// Polls `offset` until `(val & mask) == mask`, rejecting `0xFFFF_FFFF`.
    fn poll_mask(&mut self, offset: u32, mask: u32) -> Result<(), PcapError> {
        let mut iter = 0u32;
        while iter < self.max_polls {
            let val = self.backend.read_reg(offset);
            if val == MMIO_POISON_U32 {
                self.phase = PcapPhase::Faulted;
                return Err(PcapError::MmioPoisoned);
            }
            if (val & mask) == mask {
                return Ok(());
            }
            iter += 1;
        }
        self.phase = PcapPhase::Faulted;
        Err(PcapError::Timeout)
    }

    /// Executes a validated, decoupler-gated CSU/PCAP bitstream load.
    pub fn load_bitstream(
        &mut self,
        req: BitstreamRequest,
        reserved: &[PhysRange],
    ) -> Result<(), PcapError> {
        if matches!(self.phase, PcapPhase::Faulted) {
            return Err(PcapError::Faulted);
        }
        validate_pcap_request_scalars(
            self.decoupler,
            req.is_partial,
            req.src_addr,
            req.byte_len,
            req.monotonic_rev,
            self.current_rev.max(req.prev_rev),
            req.ring_quiesced,
        )?;
        if !is_dma_range_clear(req.src_addr, req.byte_len, reserved) {
            return Err(PcapError::InvalidDmaBuffer);
        }
        // Only lower 32 bits fit in ZU3EG LPDDR4 (< 2 GiB).
        let src_lo = u32::try_from(req.src_addr).map_err(|_| PcapError::InvalidDmaBuffer)?;
        let word_count =
            u32::try_from(req.byte_len / 4).map_err(|_| PcapError::InvalidBitstreamSize)?;

        // 1. Route CSU DMA source stream to PCAP.
        self.backend
            .write_reg(CSU_SSS_CFG_OFF, CSU_SSS_PCAP_DMA_SRC);

        // 2. Full bitstream pulses PCAP_PROG & waits for PL_INIT; PR sets PR_MODE.
        if req.is_partial {
            self.backend.write_reg(PCAP_CTRL_OFF, PCAP_CTRL_PR_MODE);
            self.backend.write_reg(PCAP_RDWR_OFF, 0);
        } else {
            self.backend.write_reg(PCAP_CTRL_OFF, 0);
            self.backend.write_reg(PCAP_RESET_OFF, PCAP_RESET_ASSERT);
            self.backend.write_reg(PCAP_PROG_OFF, PCAP_PROG_ASSERT);
            self.poll_mask(PCAP_STATUS_OFF, PCAP_STATUS_PL_INIT)?;
            self.backend.write_reg(PCAP_RESET_OFF, 0);
        }

        // 3. Program bounded CSU DMA transfer (size in 32-bit words).
        self.backend.write_reg(CSU_DMA_SRC_ADDR_OFF, src_lo);
        self.backend.write_reg(CSU_DMA_SRC_SIZE_OFF, word_count);
        self.backend.write_reg(CSU_DMA_SRC_CTRL_OFF, 1);

        // 4. Bounded poll for CSU DMA completion and PL_DONE / EOS.
        self.poll_mask(CSU_DMA_SRC_STS_OFF, CSU_DMA_DONE_MASK)?;
        let done_bit = if req.is_partial {
            PCAP_STATUS_EOS | PCAP_STATUS_WR_IDLE
        } else {
            PCAP_STATUS_PL_DONE
        };
        self.poll_mask(PCAP_STATUS_OFF, done_bit)?;

        self.current_rev = req.monotonic_rev;
        self.phase = PcapPhase::Ready;
        Ok(())
    }
}

/// Recorded register access entry for [`MockCsuPcap`] assertions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RegAccess {
    /// `true` for write, `false` for read.
    pub is_write: bool,
    /// Register offset relative to `ZU3EG_CSU_BASE`.
    pub offset: u32,
    /// Value read or written.
    pub value: u32,
}

/// Deterministic fault injection mode for [`MockCsuPcap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MockFault {
    /// Normal completion after `ready_after_polls`.
    None,
    /// Return `0xFFFF_FFFF` on `PCAP_STATUS` read.
    PoisonPcapStatus,
    /// Return `0xFFFF_FFFF` on `CSU_DMA_SRC_STS` read.
    PoisonDmaStatus,
    /// Never assert `PL_INIT`.
    StallPlInit,
    /// Never assert `CSU_DMA_DONE_MASK`.
    StallDmaDone,
    /// Never assert `PL_DONE` / `EOS`.
    StallPlDone,
}

/// Deterministic mock CSU/PCAP hardware backend with bounded register trace.
pub struct MockCsuPcap {
    fault: MockFault,
    trace: [RegAccess; MOCK_TRACE_CAP],
    trace_len: usize,
    pcap_polls: u32,
    dma_polls: u32,
    last_sss_cfg: u32,
    last_dma_addr: u32,
    last_dma_words: u32,
    last_pcap_ctrl: u32,
}

impl MockCsuPcap {
    /// Constructs a new mock CSU/PCAP peripheral with the given fault mode.
    #[must_use]
    pub const fn new(fault: MockFault) -> Self {
        Self {
            fault,
            trace: [RegAccess {
                is_write: false,
                offset: 0,
                value: 0,
            }; MOCK_TRACE_CAP],
            trace_len: 0,
            pcap_polls: 0,
            dma_polls: 0,
            last_sss_cfg: 0,
            last_dma_addr: 0,
            last_dma_words: 0,
            last_pcap_ctrl: 0,
        }
    }

    /// Returns the recorded register accesses in chronological order.
    #[inline]
    #[must_use]
    pub fn trace(&self) -> &[RegAccess] {
        &self.trace[..self.trace_len]
    }

    /// Returns the last DMA source address programmed into `CSU_DMA_SRC_ADDR`.
    #[inline]
    #[must_use]
    pub const fn last_dma_addr(&self) -> u32 {
        self.last_dma_addr
    }

    /// Returns the last DMA word count programmed into `CSU_DMA_SRC_SIZE`.
    #[inline]
    #[must_use]
    pub const fn last_dma_words(&self) -> u32 {
        self.last_dma_words
    }

    fn record(&mut self, is_write: bool, offset: u32, value: u32) {
        if self.trace_len < MOCK_TRACE_CAP {
            self.trace[self.trace_len] = RegAccess {
                is_write,
                offset,
                value,
            };
            self.trace_len += 1;
        }
    }
}

impl PcapBackend for MockCsuPcap {
    fn read_reg(&mut self, offset: u32) -> u32 {
        let val = match offset {
            PCAP_STATUS_OFF => {
                if matches!(self.fault, MockFault::PoisonPcapStatus) {
                    MMIO_POISON_U32
                } else {
                    self.pcap_polls = self.pcap_polls.saturating_add(1);
                    let mut v = PCAP_STATUS_WR_IDLE;
                    if !matches!(self.fault, MockFault::StallPlInit) {
                        v |= PCAP_STATUS_PL_INIT;
                    }
                    if !matches!(self.fault, MockFault::StallPlDone) && self.dma_polls > 0 {
                        v |= PCAP_STATUS_PL_DONE | PCAP_STATUS_EOS;
                    }
                    v
                }
            }
            CSU_DMA_SRC_STS_OFF => {
                if matches!(self.fault, MockFault::PoisonDmaStatus) {
                    MMIO_POISON_U32
                } else {
                    self.dma_polls = self.dma_polls.saturating_add(1);
                    if matches!(self.fault, MockFault::StallDmaDone) {
                        0
                    } else {
                        CSU_DMA_DONE_MASK
                    }
                }
            }
            _ => 0,
        };
        self.record(false, offset, val);
        val
    }

    fn write_reg(&mut self, offset: u32, value: u32) {
        match offset {
            CSU_SSS_CFG_OFF => self.last_sss_cfg = value,
            CSU_DMA_SRC_ADDR_OFF => self.last_dma_addr = value,
            CSU_DMA_SRC_SIZE_OFF => self.last_dma_words = value,
            PCAP_CTRL_OFF => self.last_pcap_ctrl = value,
            _ => {}
        }
        self.record(true, offset, value);
    }
}
