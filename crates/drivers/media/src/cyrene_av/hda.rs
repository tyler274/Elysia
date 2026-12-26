//! PCIe HDA CORB/RIRB verb ring state machine.

/// Standard CORB/RIRB entry size in bytes (4B verb, 8B response).
pub const CORB_ENTRY_BYTES: usize = 4;
/// Standard RIRB entry size in bytes.
pub const RIRB_ENTRY_BYTES: usize = 8;
/// All-ones poison value returned by faulty/hot-unplugged 32-bit HDA MMIO reads (`DAB-1213`).
pub const HDA_MMIO_POISON_U32: u32 = 0xFFFF_FFFF;
/// Intel HDA specification alignment for CORB/RIRB DMA base addresses (128 bytes).
pub const HDA_DMA_ALIGN_BYTES: u64 = 128;

/// Cyrene PCIe HDA controller IDs: NVIDIA (`10de:22ba`), AMD dGPU/iGPU (`1002:1640`),
/// and AMD chipset/CPU HDA (`1022:15e3`).
pub const CYRENE_HDA_PCI_IDS: [(u16, u16); 3] =
    [(0x10de, 0x22ba), (0x1002, 0x1640), (0x1022, 0x15e3)];

/// Returns `true` if `(vendor, device)` matches one of Cyrene's PCIe HDA controllers.
#[must_use]
pub const fn is_cyrene_hda_pci_id(vendor: u16, device: u16) -> bool {
    matches!(
        (vendor, device),
        (0x10de, 0x22ba) | (0x1002, 0x1640) | (0x1022, 0x15e3)
    )
}

/// Validated HDA verb command (`cad[31:28] | nid[27:20] | payload[19:0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdaVerb {
    /// Codec address (`0..=15`).
    pub codec_addr: u8,
    /// Node ID (`0..=127`).
    pub node_id: u8,
    /// Encoded verb + parameter (`0..=0x000f_ffff`).
    pub payload: u32,
}

impl HdaVerb {
    /// Encode into the 32-bit CORB wire format, returning `None` if fields exceed bit widths.
    #[must_use]
    pub const fn encode(self) -> Option<u32> {
        if self.codec_addr > 0x0f || self.node_id > 0x7f || self.payload > 0x000f_ffff {
            return None;
        }
        Some(((self.codec_addr as u32) << 28) | ((self.node_id as u32) << 20) | self.payload)
    }

    /// Decode a 32-bit CORB verb back into fields.
    #[must_use]
    pub const fn decode(raw: u32) -> Self {
        Self {
            codec_addr: ((raw >> 28) & 0x0f) as u8,
            node_id: ((raw >> 20) & 0x7f) as u8,
            payload: raw & 0x000f_ffff,
        }
    }
}

/// RIRB response entry matched to a codec address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HdaResponse {
    /// 32-bit response payload.
    pub data: u32,
    /// Response extended flags (codec addr + unsolicited bit).
    pub resp_ex: u32,
}

impl HdaResponse {
    /// Codec address field (`resp_ex[3:0]`).
    #[must_use]
    pub const fn codec_addr(self) -> u8 {
        (self.resp_ex & 0x0f) as u8
    }

    /// True if unsolicited (`resp_ex[4]`).
    #[must_use]
    pub const fn is_unsolicited(self) -> bool {
        (self.resp_ex & 0x10) != 0
    }
}

/// Errors emitted by CORB/RIRB ring operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HdaError {
    /// Verb field exceeded bit width.
    InvalidVerb,
    /// CORB is full (next `WP` would collide with `RP`).
    CorbFull,
    /// No pending responses in RIRB.
    RirbEmpty,
    /// Ring size is not one of the HDA-mandated sizes (`2`, `16`, or `256`).
    InvalidRingSize,
    /// Controller MMIO or DMA response returned an all-ones poison value (`DAB-1213`).
    HardwarePoison,
    /// DMA ring base address was zero, unaligned, poisoned, or overflowed.
    InvalidDmaRing,
}

/// Returns `true` if a 32-bit HDA MMIO register read returned the poison sentinel.
#[inline]
#[must_use]
pub const fn is_poison_mmio_u32(val: u32) -> bool {
    val == HDA_MMIO_POISON_U32
}

/// Validates a CORB/RIRB DMA ring base address, alignment, spec ring size, and end overflow.
pub const fn validate_hda_dma_ring_base(
    phys_addr: u64,
    entries: usize,
    entry_bytes: usize,
) -> Result<u64, HdaError> {
    if phys_addr == 0 || phys_addr == u64::MAX || phys_addr == HDA_MMIO_POISON_U32 as u64 {
        return Err(HdaError::HardwarePoison);
    }
    if !phys_addr.is_multiple_of(HDA_DMA_ALIGN_BYTES) {
        return Err(HdaError::InvalidDmaRing);
    }
    if !is_valid_hda_ring_size(entries) {
        return Err(HdaError::InvalidRingSize);
    }
    if entry_bytes == 0 {
        return Err(HdaError::InvalidDmaRing);
    }
    let Some(bytes) = (entries as u64).checked_mul(entry_bytes as u64) else {
        return Err(HdaError::InvalidDmaRing);
    };
    if phys_addr.checked_add(bytes).is_none() {
        return Err(HdaError::InvalidDmaRing);
    }
    Ok(phys_addr)
}

/// Validates a hardware CORB/RIRB read/write pointer register value.
pub const fn validate_ring_ptr(raw_ptr: u32, entries: usize) -> Result<usize, HdaError> {
    if is_poison_mmio_u32(raw_ptr) {
        return Err(HdaError::HardwarePoison);
    }
    if !is_valid_hda_ring_size(entries) {
        return Err(HdaError::InvalidRingSize);
    }
    let idx = raw_ptr as usize;
    if idx >= entries {
        return Err(HdaError::InvalidDmaRing);
    }
    Ok(idx)
}

/// Rejects an all-ones poisoned RIRB response entry (`DAB-1213`).
pub const fn validate_hda_response(resp: HdaResponse) -> Result<HdaResponse, HdaError> {
    if resp.data == HDA_MMIO_POISON_U32 && resp.resp_ex == HDA_MMIO_POISON_U32 {
        return Err(HdaError::HardwarePoison);
    }
    Ok(resp)
}

/// Validate HDA-spec CORB/RIRB entry counts (`2`, `16`, or `256`).
#[must_use]
pub const fn is_valid_hda_ring_size(entries: usize) -> bool {
    matches!(entries, 2 | 16 | 256)
}

/// Fixed-capacity CORB/RIRB register state machine (`N` must be `2`, `16`, or `256`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorbRirbState<const N: usize> {
    corb: [u32; N],
    rirb: [HdaResponse; N],
    corb_wp: usize,
    corb_rp: usize,
    rirb_wp: usize,
    rirb_rp: usize,
}

impl<const N: usize> Default for CorbRirbState<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> CorbRirbState<N> {
    /// Construct a reset CORB/RIRB pair.
    #[must_use]
    pub const fn new() -> Self {
        assert!(
            N == 2 || N == 16 || N == 256,
            "HDA CORB/RIRB size must be 2, 16, or 256"
        );
        Self {
            corb: [0u32; N],
            rirb: [HdaResponse {
                data: 0,
                resp_ex: 0,
            }; N],
            corb_wp: 0,
            corb_rp: 0,
            rirb_wp: 0,
            rirb_rp: 0,
        }
    }

    /// Submit one validated verb to CORB, returning updated write pointer.
    pub fn submit_verb(&mut self, verb: HdaVerb) -> Result<usize, HdaError> {
        let raw = verb.encode().ok_or(HdaError::InvalidVerb)?;
        let next_wp = (self.corb_wp + 1) % N;
        if next_wp == self.corb_rp {
            return Err(HdaError::CorbFull);
        }
        self.corb[self.corb_wp] = raw;
        self.corb_wp = next_wp;
        Ok(self.corb_wp)
    }

    /// Advance simulated hardware DMA completion of one CORB verb into RIRB.
    pub fn hw_complete_one(&mut self, resp_data: u32) -> Option<u32> {
        if self.corb_rp == self.corb_wp {
            return None;
        }
        let raw = self.corb[self.corb_rp];
        self.corb_rp = (self.corb_rp + 1) % N;
        let codec = HdaVerb::decode(raw).codec_addr;
        let next_rwp = (self.rirb_wp + 1) % N;
        if next_rwp != self.rirb_rp {
            self.rirb[self.rirb_wp] = HdaResponse {
                data: resp_data,
                resp_ex: codec as u32,
            };
            self.rirb_wp = next_rwp;
        }
        Some(raw)
    }

    /// Pop the next RIRB response.
    pub fn poll_response(&mut self) -> Result<HdaResponse, HdaError> {
        if self.rirb_rp == self.rirb_wp {
            return Err(HdaError::RirbEmpty);
        }
        let r = self.rirb[self.rirb_rp];
        self.rirb_rp = (self.rirb_rp + 1) % N;
        Ok(r)
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn corb_rirb_roundtrip_and_wrap() {
        assert!(is_valid_hda_ring_size(256));
        assert!(!is_valid_hda_ring_size(32));
        for (vid, pid) in CYRENE_HDA_PCI_IDS {
            assert!(is_cyrene_hda_pci_id(vid, pid));
        }
        assert!(!is_cyrene_hda_pci_id(0xffff, 0x0000));
        let mut hda = CorbRirbState::<16>::new();
        let v = HdaVerb {
            codec_addr: 2,
            node_id: 0x12,
            payload: 0x0f0000,
        };
        assert!(hda.submit_verb(v).is_ok());
        assert_eq!(hda.hw_complete_one(0x10ec_1220), v.encode());
        let resp = hda.poll_response().unwrap();
        assert_eq!(resp.codec_addr(), 2);
        assert_eq!(resp.data, 0x10ec_1220);
        assert!(!resp.is_unsolicited());
        assert_eq!(hda.poll_response(), Err(HdaError::RirbEmpty));

        // DAB-1213 DMA ring bounds and poison checks.
        assert_eq!(
            validate_hda_dma_ring_base(0x1000_0000, 256, RIRB_ENTRY_BYTES),
            Ok(0x1000_0000)
        );
        assert_eq!(
            validate_hda_dma_ring_base(HDA_MMIO_POISON_U32 as u64, 256, CORB_ENTRY_BYTES),
            Err(HdaError::HardwarePoison)
        );
        assert_eq!(
            validate_hda_dma_ring_base(u64::MAX, 256, CORB_ENTRY_BYTES),
            Err(HdaError::HardwarePoison)
        );
        assert_eq!(
            validate_hda_dma_ring_base(0x1000_0040, 256, CORB_ENTRY_BYTES),
            Err(HdaError::InvalidDmaRing)
        );
        assert_eq!(
            validate_hda_dma_ring_base(0x1000_0000, 32, CORB_ENTRY_BYTES),
            Err(HdaError::InvalidRingSize)
        );
        assert_eq!(
            validate_ring_ptr(HDA_MMIO_POISON_U32, 256),
            Err(HdaError::HardwarePoison)
        );
        assert_eq!(validate_ring_ptr(256, 256), Err(HdaError::InvalidDmaRing));
        assert_eq!(validate_ring_ptr(15, 16), Ok(15));
        assert_eq!(
            validate_hda_response(HdaResponse {
                data: HDA_MMIO_POISON_U32,
                resp_ex: HDA_MMIO_POISON_U32,
            }),
            Err(HdaError::HardwarePoison)
        );
    }
}
