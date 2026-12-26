//! Hyper-V Linux Integration Services (`hv_vmbus` and `hv_sock`) wire codec & FSM.
//!
//! Aligned with Linux `v7.4` `include/linux/hyperv.h:387,471-485,1093-1096` and
//! `net/vmw_vsock/hyperv_transport.c:153` (`00000000-facb-11e6-bd58-64006a7986d3`).

/// `CHANNELMSG_OFFERCHANNEL` (`include/linux/hyperv.h:471`).
pub const CHANNELMSG_OFFERCHANNEL: u32 = 1;
/// `CHANNELMSG_OPENCHANNEL` (`include/linux/hyperv.h:475`).
pub const CHANNELMSG_OPENCHANNEL: u32 = 5;
/// `CHANNELMSG_OPENCHANNEL_RESULT` (`include/linux/hyperv.h:476`).
pub const CHANNELMSG_OPENCHANNEL_RESULT: u32 = 6;
/// `CHANNELMSG_CLOSECHANNEL` (`include/linux/hyperv.h:477`).
pub const CHANNELMSG_CLOSECHANNEL: u32 = 7;
/// `CHANNELMSG_INITIATE_CONTACT` (`include/linux/hyperv.h:484`).
pub const CHANNELMSG_INITIATE_CONTACT: u32 = 14;
/// `CHANNELMSG_VERSION_RESPONSE` (`include/linux/hyperv.h:485`).
pub const CHANNELMSG_VERSION_RESPONSE: u32 = 15;

/// `VMBUS_CHANNEL_TLNPI_PROVIDER_OFFER` flag marking `hv_sock` offers (`hyperv.h:387`).
pub const VMBUS_CHANNEL_TLNPI_PROVIDER_OFFER: u16 = 0x2000;

/// Fixed 12-byte suffix of Hyper-V `hv_sock` GUID `00000000-facb-11e6-bd58-64006a7986d3`.
pub const HVSOCK_GUID_SUFFIX: [u8; 12] = [
    0xcb, 0xfa, 0xe6, 0x11, 0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3,
];

/// Encoded byte length of [`VmbusOfferMsg`].
pub const VMBUS_OFFER_MSG_SIZE: usize = 44;

/// Encoded byte length of [`VmbusRingHeader`].
pub const VMBUS_RING_HEADER_SIZE: usize = 16;

/// Maximum supported multi-arch nested virtualization depth (`L0 = 0`, `L1 = 1`, `L2 = 2`).
pub const MAX_NESTED_DEPTH: u8 = 2;

/// Reserved `AF_VSOCK` host CID (`VMADDR_CID_HOST`).
pub const VMADDR_CID_HOST: u32 = 2;

/// Wildcard `AF_VSOCK` CID (`VMADDR_CID_ANY`).
pub const VMADDR_CID_ANY: u32 = u32::MAX;

/// Minimum assignable unprivileged guest `AF_VSOCK` CID.
pub const MIN_GUEST_VSOCK_CID: u32 = 3;

/// Errors returned by `hv_vmbus` / `hv_sock` validation and codec operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypervError {
    /// Input slice is shorter than the required wire structure.
    Truncated,
    /// Unexpected VMBus channel message type ID.
    InvalidMessageType,
    /// GUID does not match the Hyper-V `hv_sock` template suffix.
    NotHvsockGuid,
    /// State-machine transition is illegal from the current [`VmbusChannelState`].
    InvalidStateTransition,
    /// Ring buffer capacity is zero or not a power of two.
    InvalidRingCapacity,
    /// Ring buffer index exceeds capacity.
    RingIndexOutOfBounds,
    /// `AF_VSOCK` / `hv_sock` route violated host-only mediation or CID binding.
    VsockIsolationViolation,
    /// Requested nesting depth exceeds [`MAX_NESTED_DEPTH`].
    NestedDepthExceeded,
}

/// Validates that `hv_sock` / `AF_VSOCK` traffic only flows between the host
/// CID (`2`) and the authenticated guest CID (`3..=u32::MAX - 1`), rejecting
/// host CID spoofing and direct guest-to-guest routing.
#[inline]
pub const fn validate_hvsock_cid_isolation(
    bound_guest_cid: u32,
    src_cid: u32,
    dst_cid: u32,
    from_guest: bool,
) -> Result<(), HypervError> {
    if bound_guest_cid < MIN_GUEST_VSOCK_CID || bound_guest_cid == VMADDR_CID_ANY {
        return Err(HypervError::VsockIsolationViolation);
    }
    if from_guest {
        if src_cid != bound_guest_cid || dst_cid != VMADDR_CID_HOST {
            return Err(HypervError::VsockIsolationViolation);
        }
    } else if src_cid != VMADDR_CID_HOST || dst_cid != bound_guest_cid {
        return Err(HypervError::VsockIsolationViolation);
    }
    Ok(())
}

/// Validates that a multi-arch nested guest depth stays within `0..=MAX_NESTED_DEPTH`.
#[inline]
pub const fn validate_nested_depth(depth: u8) -> Result<(), HypervError> {
    if depth > MAX_NESTED_DEPTH {
        return Err(HypervError::NestedDepthExceeded);
    }
    Ok(())
}

/// Convert a 32-bit `AF_VSOCK` port into its Hyper-V `hv_sock` service GUID (mixed-endian).
#[inline]
#[must_use]
pub const fn vsock_port_to_hvsock_guid(port: u32) -> [u8; 16] {
    let p = port.to_le_bytes();
    [
        p[0],
        p[1],
        p[2],
        p[3],
        HVSOCK_GUID_SUFFIX[0],
        HVSOCK_GUID_SUFFIX[1],
        HVSOCK_GUID_SUFFIX[2],
        HVSOCK_GUID_SUFFIX[3],
        HVSOCK_GUID_SUFFIX[4],
        HVSOCK_GUID_SUFFIX[5],
        HVSOCK_GUID_SUFFIX[6],
        HVSOCK_GUID_SUFFIX[7],
        HVSOCK_GUID_SUFFIX[8],
        HVSOCK_GUID_SUFFIX[9],
        HVSOCK_GUID_SUFFIX[10],
        HVSOCK_GUID_SUFFIX[11],
    ]
}

/// Extract a 32-bit `AF_VSOCK` port from a Hyper-V `hv_sock` service GUID.
pub fn hvsock_guid_to_vsock_port(guid: &[u8; 16]) -> Result<u32, HypervError> {
    if guid[4..16] != HVSOCK_GUID_SUFFIX {
        return Err(HypervError::NotHvsockGuid);
    }
    Ok(u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]))
}

/// Minimal `vmbus_channel_offer_channel` header for channel discovery & `hv_sock` routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmbusOfferMsg {
    /// Interface type GUID (mixed-endian, matching `hv_sock` template for sockets).
    pub interface_type: [u8; 16],
    /// Unique channel instance GUID.
    pub interface_instance: [u8; 16],
    /// Relative channel identifier assigned by host.
    pub child_relid: u32,
    /// Channel flags (`VMBUS_CHANNEL_TLNPI_PROVIDER_OFFER` marks `hv_sock`).
    pub chn_flags: u16,
    /// Sub-channel index (`0` for primary channel).
    pub sub_channel_index: u16,
}

impl VmbusOfferMsg {
    /// Returns `true` when this offer represents an `hv_sock` stream channel.
    #[inline]
    #[must_use]
    pub const fn is_hvsock_offer(&self) -> bool {
        (self.chn_flags & VMBUS_CHANNEL_TLNPI_PROVIDER_OFFER) != 0
    }

    /// Encode message type (`CHANNELMSG_OFFERCHANNEL`) + offer fields into 44 LE bytes.
    #[must_use]
    pub fn encode(&self) -> [u8; VMBUS_OFFER_MSG_SIZE] {
        let mut out = [0u8; VMBUS_OFFER_MSG_SIZE];
        out[0..4].copy_from_slice(&CHANNELMSG_OFFERCHANNEL.to_le_bytes());
        out[4..20].copy_from_slice(&self.interface_type);
        out[20..36].copy_from_slice(&self.interface_instance);
        out[36..40].copy_from_slice(&self.child_relid.to_le_bytes());
        out[40..42].copy_from_slice(&self.chn_flags.to_le_bytes());
        out[42..44].copy_from_slice(&self.sub_channel_index.to_le_bytes());
        out
    }

    /// Decode and validate a `CHANNELMSG_OFFERCHANNEL` wire buffer.
    pub fn decode(bytes: &[u8]) -> Result<Self, HypervError> {
        if bytes.len() < VMBUS_OFFER_MSG_SIZE {
            return Err(HypervError::Truncated);
        }
        let msg_type = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if msg_type != CHANNELMSG_OFFERCHANNEL {
            return Err(HypervError::InvalidMessageType);
        }
        let mut interface_type = [0u8; 16];
        let mut interface_instance = [0u8; 16];
        interface_type.copy_from_slice(&bytes[4..20]);
        interface_instance.copy_from_slice(&bytes[20..36]);
        let child_relid = u32::from_le_bytes([bytes[36], bytes[37], bytes[38], bytes[39]]);
        let chn_flags = u16::from_le_bytes([bytes[40], bytes[41]]);
        let sub_channel_index = u16::from_le_bytes([bytes[42], bytes[43]]);
        Ok(Self {
            interface_type,
            interface_instance,
            child_relid,
            chn_flags,
            sub_channel_index,
        })
    }
}

/// VMBus channel lifecycle state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmbusChannelState {
    /// Channel has not been offered or has been fully torn down.
    Closed,
    /// Host sent `CHANNELMSG_OFFERCHANNEL`.
    Offered,
    /// Guest sent `CHANNELMSG_OPENCHANNEL`, awaiting host result.
    Opening,
    /// Channel is open and ring-buffer I/O is permitted.
    Open,
    /// Guest initiated `CHANNELMSG_CLOSECHANNEL`.
    Closing,
}

/// State-machine tracker for a single VMBus / `hv_sock` channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmbusChannelFsm {
    /// Current lifecycle state.
    pub state: VmbusChannelState,
    /// Assigned host `child_relid` while offered/open.
    pub child_relid: Option<u32>,
    /// True if this channel carries `hv_sock` stream traffic.
    pub is_hvsock: bool,
}

impl Default for VmbusChannelFsm {
    fn default() -> Self {
        Self::new()
    }
}

impl VmbusChannelFsm {
    /// Construct a new channel FSM in [`VmbusChannelState::Closed`].
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: VmbusChannelState::Closed,
            child_relid: None,
            is_hvsock: false,
        }
    }

    /// Accept a host `CHANNELMSG_OFFERCHANNEL` (`Closed -> Offered`).
    pub const fn on_offer(&mut self, offer: &VmbusOfferMsg) -> Result<(), HypervError> {
        if !matches!(self.state, VmbusChannelState::Closed) {
            return Err(HypervError::InvalidStateTransition);
        }
        self.state = VmbusChannelState::Offered;
        self.child_relid = Some(offer.child_relid);
        self.is_hvsock = offer.is_hvsock_offer();
        Ok(())
    }

    /// Send `CHANNELMSG_OPENCHANNEL` (`Offered -> Opening`).
    pub const fn begin_open(&mut self) -> Result<(), HypervError> {
        if !matches!(self.state, VmbusChannelState::Offered) {
            return Err(HypervError::InvalidStateTransition);
        }
        self.state = VmbusChannelState::Opening;
        Ok(())
    }

    /// Handle `CHANNELMSG_OPENCHANNEL_RESULT` (`Opening -> Open` on status 0, else `Offered`).
    pub const fn on_open_result(&mut self, status: u32) -> Result<(), HypervError> {
        if !matches!(self.state, VmbusChannelState::Opening) {
            return Err(HypervError::InvalidStateTransition);
        }
        self.state = if status == 0 {
            VmbusChannelState::Open
        } else {
            VmbusChannelState::Offered
        };
        Ok(())
    }

    /// Check whether ring-buffer data I/O is currently allowed.
    #[inline]
    #[must_use]
    pub const fn can_transfer(&self) -> bool {
        matches!(self.state, VmbusChannelState::Open)
    }

    /// Initiate `CHANNELMSG_CLOSECHANNEL` (`Offered | Open -> Closing`).
    pub const fn begin_close(&mut self) -> Result<(), HypervError> {
        if !matches!(
            self.state,
            VmbusChannelState::Offered | VmbusChannelState::Open
        ) {
            return Err(HypervError::InvalidStateTransition);
        }
        self.state = VmbusChannelState::Closing;
        Ok(())
    }

    /// Complete teardown (`Closing -> Closed`).
    pub const fn finish_close(&mut self) -> Result<(), HypervError> {
        if !matches!(self.state, VmbusChannelState::Closing) {
            return Err(HypervError::InvalidStateTransition);
        }
        self.state = VmbusChannelState::Closed;
        self.child_relid = None;
        self.is_hvsock = false;
        Ok(())
    }
}

/// Bounds-checked VMBus ring-buffer header (`write_index`, `read_index`, `interrupt_mask`, `pending_send_sz`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmbusRingHeader {
    /// Producer byte offset (`< capacity`).
    pub write_index: u32,
    /// Consumer byte offset (`< capacity`).
    pub read_index: u32,
    /// Non-zero masks host/guest interrupts.
    pub interrupt_mask: u32,
    /// Pending packet size threshold for deferred wakeup.
    pub pending_send_sz: u32,
}

impl VmbusRingHeader {
    /// Encode into 16 little-endian bytes.
    #[inline]
    #[must_use]
    pub const fn encode(self) -> [u8; VMBUS_RING_HEADER_SIZE] {
        let w = self.write_index.to_le_bytes();
        let r = self.read_index.to_le_bytes();
        let m = self.interrupt_mask.to_le_bytes();
        let p = self.pending_send_sz.to_le_bytes();
        [
            w[0], w[1], w[2], w[3], r[0], r[1], r[2], r[3], m[0], m[1], m[2], m[3], p[0], p[1],
            p[2], p[3],
        ]
    }

    /// Decode and validate indices against `ring_capacity` (must be a non-zero power of two).
    pub fn decode(bytes: &[u8], ring_capacity: u32) -> Result<Self, HypervError> {
        if ring_capacity == 0 || !ring_capacity.is_power_of_two() {
            return Err(HypervError::InvalidRingCapacity);
        }
        if bytes.len() < VMBUS_RING_HEADER_SIZE {
            return Err(HypervError::Truncated);
        }
        let write_index = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let read_index = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let interrupt_mask = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let pending_send_sz = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if write_index >= ring_capacity || read_index >= ring_capacity {
            return Err(HypervError::RingIndexOutOfBounds);
        }
        Ok(Self {
            write_index,
            read_index,
            interrupt_mask,
            pending_send_sz,
        })
    }

    /// Bytes currently available to read (with modular wraparound).
    pub const fn bytes_to_read(&self, ring_capacity: u32) -> Result<u32, HypervError> {
        if ring_capacity == 0 || !ring_capacity.is_power_of_two() {
            return Err(HypervError::InvalidRingCapacity);
        }
        if self.write_index >= ring_capacity || self.read_index >= ring_capacity {
            return Err(HypervError::RingIndexOutOfBounds);
        }
        Ok(if self.write_index >= self.read_index {
            self.write_index - self.read_index
        } else {
            ring_capacity - (self.read_index - self.write_index)
        })
    }

    /// Bytes currently available to write (leaving 1 sentinel byte to distinguish full vs empty).
    pub const fn bytes_to_write(&self, ring_capacity: u32) -> Result<u32, HypervError> {
        let used = match self.bytes_to_read(ring_capacity) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        Ok(ring_capacity - used - 1)
    }
}
