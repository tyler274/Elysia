//! Pure-safe Blackwell (`GB202`) and Ada (`AD102`) GSP-RM RPC ring and boot state machine.

/// Signature word (`"GRPC"` little-endian) identifying a GSP-RM RPC header.
pub const GSP_RPC_SIGNATURE: u32 = 0x4350_5247;
/// Current GSP-RM RPC header version word mirrored from open-gpu-kernel-modules.
pub const GSP_RPC_HEADER_VERSION: u32 = 0x0300_0000;
/// Fixed byte size of [`GspRpcHeader`].
pub const GSP_RPC_HEADER_BYTES: usize = 32;

/// NVIDIA GPU architecture class supported by this shim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuArch {
    /// Turing (`TU10x`).
    Turing,
    /// Ampere (`GA10x`).
    Ampere,
    /// Ada Lovelace (`AD102`, e.g. RTX 4090 `0x2684`).
    Ada,
    /// Blackwell (`GB202`, e.g. RTX 5090 `0x2B85`).
    Blackwell,
}

impl GpuArch {
    /// Classifies common PCI device IDs into a supported [`GpuArch`].
    #[must_use]
    pub const fn from_device_id(device_id: u16) -> Option<Self> {
        match device_id {
            0x1E00..=0x1FFF => Some(Self::Turing),
            0x2200..=0x25FF => Some(Self::Ampere),
            0x2600..=0x28FF => Some(Self::Ada),
            0x2B00..=0x2CFF => Some(Self::Blackwell),
            _ => None,
        }
    }
}

/// Core GSP-RM RPC message function identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum GspRpcOpcode {
    /// Host -> GSP system info handshake.
    SetSystemInfo = 0x0001,
    /// GSP -> Host initialization complete event.
    InitDone = 0x1001,
    /// GSP -> Host fault / NOCAT diagnostic record.
    PostNocatRecord = 0x1002,
    /// Host -> GSP RM object allocation.
    RmAlloc = 0x000A,
    /// Host -> GSP RM object free.
    RmFree = 0x000B,
    /// Host -> GSP RM control call.
    RmControl = 0x000C,
    /// Host -> GSP graceful driver unload notification.
    UnloadingGuestDriver = 0x0024,
}

impl GspRpcOpcode {
    /// Converts a raw opcode word into a typed [`GspRpcOpcode`].
    #[must_use]
    pub const fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0x0001 => Some(Self::SetSystemInfo),
            0x1001 => Some(Self::InitDone),
            0x1002 => Some(Self::PostNocatRecord),
            0x000A => Some(Self::RmAlloc),
            0x000B => Some(Self::RmFree),
            0x000C => Some(Self::RmControl),
            0x0024 => Some(Self::UnloadingGuestDriver),
            _ => None,
        }
    }
}

/// Errors produced by GSP-RM RPC header validation and ring transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspRpcError {
    /// Invalid signature or header version.
    InvalidHeader,
    /// Message length is below header size, misaligned, or exceeds slot capacity.
    InvalidLength,
    /// Command queue is full.
    RingFull,
    /// Status/command queue is empty.
    RingEmpty,
    /// Completion sequence ID does not match the oldest in-flight command.
    SequenceMismatch,
    /// Operation is illegal in the current [`GspBootPhase`].
    InvalidPhase,
}

/// 32-byte GSP-RM RPC message header.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspRpcHeader {
    /// Magic signature ([`GSP_RPC_SIGNATURE`]).
    pub signature: u32,
    /// Header version ([`GSP_RPC_HEADER_VERSION`]).
    pub header_version: u32,
    /// Total message length in bytes (including this 32-byte header).
    pub length: u32,
    /// RPC function opcode.
    pub function: u32,
    /// Primary RM return status code (`0` = OK).
    pub rpc_result: u32,
    /// Secondary private status code.
    pub rpc_result_private: u32,
    /// Monotonic command sequence identifier.
    pub sequence: u32,
    /// Flags word (`0` for standard requests).
    pub flags: u32,
}

impl GspRpcHeader {
    /// Constructs a new request header with default signature and version.
    #[must_use]
    pub const fn new(opcode: GspRpcOpcode, sequence: u32, payload_bytes: u32) -> Option<Self> {
        let Some(length) = (GSP_RPC_HEADER_BYTES as u32).checked_add(payload_bytes) else {
            return None;
        };
        if (length & 3) != 0 {
            return None;
        }
        Some(Self {
            signature: GSP_RPC_SIGNATURE,
            header_version: GSP_RPC_HEADER_VERSION,
            length,
            function: opcode as u32,
            rpc_result: 0,
            rpc_result_private: 0,
            sequence,
            flags: 0,
        })
    }

    /// Validates framing invariants against `max_slot_bytes`.
    pub const fn validate(&self, max_slot_bytes: u32) -> Result<(), GspRpcError> {
        if self.signature != GSP_RPC_SIGNATURE || self.header_version != GSP_RPC_HEADER_VERSION {
            return Err(GspRpcError::InvalidHeader);
        }
        if self.length < GSP_RPC_HEADER_BYTES as u32
            || self.length > max_slot_bytes
            || (self.length & 3) != 0
        {
            return Err(GspRpcError::InvalidLength);
        }
        Ok(())
    }
}

/// Entry stored inside the fixed-capacity [`GspRpcRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RpcSlot {
    header: GspRpcHeader,
    status_ready: bool,
}

impl RpcSlot {
    const EMPTY: Self = Self {
        header: GspRpcHeader {
            signature: 0,
            header_version: 0,
            length: 0,
            function: 0,
            rpc_result: 0,
            rpc_result_private: 0,
            sequence: 0,
            flags: 0,
        },
        status_ready: false,
    };
}

/// Bounded zero-allocation GSP-RM command/status ring state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspRpcRing<const N: usize> {
    slots: [RpcSlot; N],
    head: usize,
    tail: usize,
    count: usize,
    next_seq: u32,
    last_completed_seq: Option<u32>,
    max_slot_bytes: u32,
}

impl<const N: usize> GspRpcRing<N> {
    /// Creates an empty ring with the given per-slot byte cap (`>= 32`).
    #[must_use]
    pub const fn new(max_slot_bytes: u32) -> Self {
        Self {
            slots: [RpcSlot::EMPTY; N],
            head: 0,
            tail: 0,
            count: 0,
            next_seq: 1,
            last_completed_seq: None,
            max_slot_bytes,
        }
    }

    /// Number of currently queued/in-flight commands.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` when zero commands are in flight.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Returns `true` when the ring has reached capacity `N`.
    #[must_use]
    pub const fn is_full(&self) -> bool {
        self.count >= N
    }

    /// Most recently retired sequence identifier, if any.
    #[must_use]
    pub const fn last_completed_seq(&self) -> Option<u32> {
        self.last_completed_seq
    }

    /// Enqueues a new RPC command, returning its assigned monotonic sequence ID.
    pub fn submit(&mut self, opcode: GspRpcOpcode, payload_bytes: u32) -> Result<u32, GspRpcError> {
        if N == 0 || self.count >= N {
            return Err(GspRpcError::RingFull);
        }
        let seq = self.next_seq;
        let hdr =
            GspRpcHeader::new(opcode, seq, payload_bytes).ok_or(GspRpcError::InvalidLength)?;
        hdr.validate(self.max_slot_bytes)?;
        self.slots[self.tail] = RpcSlot {
            header: hdr,
            status_ready: false,
        };
        self.tail = (self.tail + 1) % N;
        self.count += 1;
        self.next_seq = self.next_seq.wrapping_add(1).max(1);
        Ok(seq)
    }

    /// Marks the oldest in-flight command complete if `sequence` matches.
    pub fn complete(
        &mut self,
        sequence: u32,
        rpc_result: u32,
    ) -> Result<GspRpcHeader, GspRpcError> {
        if N == 0 || self.count == 0 {
            return Err(GspRpcError::RingEmpty);
        }
        let slot = &mut self.slots[self.head];
        if slot.header.sequence != sequence {
            return Err(GspRpcError::SequenceMismatch);
        }
        slot.header.rpc_result = rpc_result;
        slot.status_ready = true;
        let done = slot.header;
        self.slots[self.head] = RpcSlot::EMPTY;
        self.head = (self.head + 1) % N;
        self.count -= 1;
        self.last_completed_seq = Some(sequence);
        Ok(done)
    }

    /// Resets the ring to an empty state (used on GPU reset / fault recovery).
    pub fn reset(&mut self) {
        self.slots = [RpcSlot::EMPTY; N];
        self.head = 0;
        self.tail = 0;
        self.count = 0;
        self.last_completed_seq = None;
    }
}

/// Strict monotonic GSP-RM boot sequencer states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GspBootPhase {
    /// Initial power-on state before firmware validation.
    Cold,
    /// Firmware ELF header, arch match, and signature verified.
    FirmwareVerified,
    /// WPR2 VRAM region validated and programmed.
    Wpr2Configured,
    /// Libos boot arguments staged in system/coherent memory.
    BootArgsStaged,
    /// GSP processor started; awaiting `GSP_INIT_DONE`.
    GspRunning,
    /// `GSP_INIT_DONE` received; RPC ring ready for RM calls.
    InitDone,
    /// Unrecoverable error observed; requires explicit reset.
    Faulted,
}

/// Pure-safe GSP-RM boot sequencer enforcing strict phase order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GspBootFsm {
    phase: GspBootPhase,
    arch: GpuArch,
}

impl GspBootFsm {
    /// Creates a new boot sequencer in [`GspBootPhase::Cold`].
    #[must_use]
    pub const fn new(arch: GpuArch) -> Self {
        Self {
            phase: GspBootPhase::Cold,
            arch,
        }
    }

    /// Current boot phase.
    #[must_use]
    pub const fn phase(&self) -> GspBootPhase {
        self.phase
    }

    /// Target GPU architecture.
    #[must_use]
    pub const fn arch(&self) -> GpuArch {
        self.arch
    }

    /// Advances `Cold -> FirmwareVerified`.
    pub fn mark_firmware_verified(&mut self) -> Result<(), GspRpcError> {
        if self.phase != GspBootPhase::Cold {
            return Err(GspRpcError::InvalidPhase);
        }
        self.phase = GspBootPhase::FirmwareVerified;
        Ok(())
    }

    /// Advances `FirmwareVerified -> Wpr2Configured`.
    pub fn mark_wpr2_configured(&mut self) -> Result<(), GspRpcError> {
        if self.phase != GspBootPhase::FirmwareVerified {
            return Err(GspRpcError::InvalidPhase);
        }
        self.phase = GspBootPhase::Wpr2Configured;
        Ok(())
    }

    /// Advances `Wpr2Configured -> BootArgsStaged`.
    pub fn mark_boot_args_staged(&mut self) -> Result<(), GspRpcError> {
        if self.phase != GspBootPhase::Wpr2Configured {
            return Err(GspRpcError::InvalidPhase);
        }
        self.phase = GspBootPhase::BootArgsStaged;
        Ok(())
    }

    /// Advances `BootArgsStaged -> GspRunning`.
    pub fn mark_gsp_running(&mut self) -> Result<(), GspRpcError> {
        if self.phase != GspBootPhase::BootArgsStaged {
            return Err(GspRpcError::InvalidPhase);
        }
        self.phase = GspBootPhase::GspRunning;
        Ok(())
    }

    /// Advances `GspRunning -> InitDone`.
    pub fn mark_init_done(&mut self) -> Result<(), GspRpcError> {
        if self.phase != GspBootPhase::GspRunning {
            return Err(GspRpcError::InvalidPhase);
        }
        self.phase = GspBootPhase::InitDone;
        Ok(())
    }

    /// Transitions into [`GspBootPhase::Faulted`] from any non-faulted state.
    pub fn fault(&mut self) {
        self.phase = GspBootPhase::Faulted;
    }

    /// Resets the sequencer back to [`GspBootPhase::Cold`].
    pub fn reset(&mut self) {
        self.phase = GspBootPhase::Cold;
    }

    /// Returns `true` only when `GSP_INIT_DONE` has completed cleanly.
    #[must_use]
    pub const fn rpc_ready(&self) -> bool {
        matches!(self.phase, GspBootPhase::InitDone)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpc_ring_wraparound_and_sequence_enforcement() {
        let mut ring: GspRpcRing<2> = GspRpcRing::new(4096);
        assert!(ring.is_empty());
        let s1 = ring.submit(GspRpcOpcode::RmAlloc, 64).unwrap();
        let s2 = ring.submit(GspRpcOpcode::RmControl, 128).unwrap();
        assert!(ring.is_full());
        assert_eq!(
            ring.submit(GspRpcOpcode::RmFree, 16),
            Err(GspRpcError::RingFull)
        );
        assert_eq!(ring.complete(s2, 0), Err(GspRpcError::SequenceMismatch));
        assert_eq!(ring.complete(s1, 0).unwrap().sequence, s1);
        let s3 = ring.submit(GspRpcOpcode::RmFree, 16).unwrap();
        assert_eq!(ring.complete(s2, 0).unwrap().sequence, s2);
        assert_eq!(ring.complete(s3, 0).unwrap().sequence, s3);
        assert!(ring.is_empty());
        assert_eq!(ring.complete(s3, 0), Err(GspRpcError::RingEmpty));
        assert_eq!(ring.last_completed_seq(), Some(s3));
    }

    #[test]
    fn boot_fsm_enforces_strict_phase_order() {
        let mut fsm = GspBootFsm::new(GpuArch::Blackwell);
        assert_eq!(fsm.arch(), GpuArch::Blackwell);
        assert!(!fsm.rpc_ready());
        assert_eq!(fsm.mark_init_done(), Err(GspRpcError::InvalidPhase));
        fsm.mark_firmware_verified().unwrap();
        fsm.mark_wpr2_configured().unwrap();
        fsm.mark_boot_args_staged().unwrap();
        fsm.mark_gsp_running().unwrap();
        fsm.mark_init_done().unwrap();
        assert!(fsm.rpc_ready());
        fsm.fault();
        assert!(!fsm.rpc_ready());
        assert_eq!(fsm.mark_firmware_verified(), Err(GspRpcError::InvalidPhase));
        fsm.reset();
        assert_eq!(fsm.phase(), GspBootPhase::Cold);
    }
}
