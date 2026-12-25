//! Clean-room ioctl command envelope and bounds validation for NVIDIA nodes.

use crate::dev_nodes::NvDevNode;

/// Ioctl type magic for `/dev/nvidiactl` and `/dev/nvidia<N>`.
pub const NV_IOCTL_MAGIC: u8 = b'F';
/// Ioctl type magic for `/dev/nvidia-uvm` and `/dev/nvidia-uvm-tools`.
pub const NV_UVM_MAGIC: u8 = b'U';
/// Ioctl type magic for `/dev/nvidia-modeset`.
pub const NV_MODESET_MAGIC: u8 = b'M';
/// Maximum permitted size field in a generic Linux `_IOC` command.
pub const MAX_IOC_SIZE: u16 = (1 << 14) - 1;
/// Hard ceiling on user payload bytes accepted by the clean-room shim.
pub const MAX_NV_IOCTL_PAYLOAD: usize = 4096;

/// Direction bits in a generic Linux `_IOC` command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoctlDir {
    /// No data transfer (`_IO`).
    None = 0,
    /// User writes to kernel (`_IOW`).
    Write = 1,
    /// Kernel writes to user (`_IOR`).
    Read = 2,
    /// Bidirectional transfer (`_IOWR`).
    ReadWrite = 3,
}

/// Decoded generic Linux `_IOC` command envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvIoctlHeader {
    /// Transfer direction.
    pub dir: IoctlDir,
    /// Subsystem magic byte.
    pub magic: u8,
    /// Command ordinal.
    pub nr: u8,
    /// Encoded argument byte size (`<= MAX_IOC_SIZE`).
    pub size: u16,
}

impl NvIoctlHeader {
    /// Encodes this header into a 32-bit generic Linux `_IOC` number.
    #[must_use]
    pub const fn encode(self) -> Option<u32> {
        if self.size > MAX_IOC_SIZE {
            return None;
        }
        let dir = self.dir as u32;
        Some(
            (dir << 30)
                | ((self.size as u32) << 16)
                | ((self.magic as u32) << 8)
                | (self.nr as u32),
        )
    }

    /// Decodes a raw 32-bit generic Linux `_IOC` number.
    #[must_use]
    pub const fn decode(raw: u32) -> Self {
        let dir = match (raw >> 30) & 0x3 {
            1 => IoctlDir::Write,
            2 => IoctlDir::Read,
            3 => IoctlDir::ReadWrite,
            _ => IoctlDir::None,
        };
        Self {
            dir,
            size: ((raw >> 16) & (MAX_IOC_SIZE as u32)) as u16,
            magic: ((raw >> 8) & 0xFF) as u8,
            nr: (raw & 0xFF) as u8,
        }
    }
}

/// Errors produced by ioctl envelope validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoctlError {
    /// Command magic does not match the target device node.
    WrongNodeMagic,
    /// Encoded size exceeds [`MAX_NV_IOCTL_PAYLOAD`].
    PayloadTooLarge,
    /// Caller buffer length does not match encoded ioctl size.
    SizeMismatch,
    /// Data-transfer command carried a zero-sized payload.
    ZeroPayload,
    /// Direction `None` command carried a non-zero payload.
    UnexpectedPayload,
}

/// Returns the expected ioctl magic byte for `node`.
#[must_use]
pub const fn expected_magic(node: NvDevNode) -> u8 {
    match node {
        NvDevNode::Control | NvDevNode::Gpu(_) => NV_IOCTL_MAGIC,
        NvDevNode::Uvm | NvDevNode::UvmTools => NV_UVM_MAGIC,
        NvDevNode::Modeset => NV_MODESET_MAGIC,
    }
}

/// Validated ioctl request envelope ready for typed subsystem dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatedIoctl {
    /// Target device node.
    pub node: NvDevNode,
    /// Verified `_IOC` header.
    pub header: NvIoctlHeader,
    /// Verified payload byte length (`<= MAX_NV_IOCTL_PAYLOAD`).
    pub payload_len: usize,
}

/// Validates a raw ioctl command and caller buffer size against `node`.
pub const fn validate_ioctl_envelope(
    node: NvDevNode,
    raw_cmd: u32,
    user_buf_len: usize,
) -> Result<ValidatedIoctl, IoctlError> {
    let header = NvIoctlHeader::decode(raw_cmd);
    if header.magic != expected_magic(node) {
        return Err(IoctlError::WrongNodeMagic);
    }
    let encoded_len = header.size as usize;
    if encoded_len > MAX_NV_IOCTL_PAYLOAD || user_buf_len > MAX_NV_IOCTL_PAYLOAD {
        return Err(IoctlError::PayloadTooLarge);
    }
    if encoded_len != user_buf_len {
        return Err(IoctlError::SizeMismatch);
    }
    match header.dir {
        IoctlDir::None => {
            if encoded_len != 0 {
                return Err(IoctlError::UnexpectedPayload);
            }
        }
        IoctlDir::Write | IoctlDir::Read | IoctlDir::ReadWrite => {
            if encoded_len == 0 {
                return Err(IoctlError::ZeroPayload);
            }
        }
    }
    Ok(ValidatedIoctl {
        node,
        header,
        payload_len: encoded_len,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn ioc_round_trip_and_envelope_validation() {
        let hdr = NvIoctlHeader {
            dir: IoctlDir::ReadWrite,
            magic: NV_IOCTL_MAGIC,
            nr: 0x2A,
            size: 64,
        };
        let raw = hdr.encode().unwrap();
        assert_eq!(NvIoctlHeader::decode(raw), hdr);

        let ok = validate_ioctl_envelope(NvDevNode::Control, raw, 64).unwrap();
        assert_eq!(ok.payload_len, 64);
        assert_eq!(
            validate_ioctl_envelope(NvDevNode::Uvm, raw, 64),
            Err(IoctlError::WrongNodeMagic)
        );
        assert_eq!(
            validate_ioctl_envelope(NvDevNode::Control, raw, 32),
            Err(IoctlError::SizeMismatch)
        );

        let too_big = NvIoctlHeader {
            dir: IoctlDir::ReadWrite,
            magic: NV_IOCTL_MAGIC,
            nr: 0x2B,
            size: 8192,
        }
        .encode()
        .unwrap();
        assert_eq!(
            validate_ioctl_envelope(NvDevNode::Control, too_big, 8192),
            Err(IoctlError::PayloadTooLarge)
        );

        let zero_rw = NvIoctlHeader {
            dir: IoctlDir::Read,
            magic: NV_UVM_MAGIC,
            nr: 0x01,
            size: 0,
        }
        .encode()
        .unwrap();
        assert_eq!(
            validate_ioctl_envelope(NvDevNode::Uvm, zero_rw, 0),
            Err(IoctlError::ZeroPayload)
        );

        let bad_none = NvIoctlHeader {
            dir: IoctlDir::None,
            magic: NV_MODESET_MAGIC,
            nr: 0x02,
            size: 4,
        }
        .encode()
        .unwrap();
        assert_eq!(
            validate_ioctl_envelope(NvDevNode::Modeset, bad_none, 4),
            Err(IoctlError::UnexpectedPayload)
        );
    }
}
