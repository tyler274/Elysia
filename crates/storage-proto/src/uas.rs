//! USB Attached SCSI (`UAS`) Information Unit codecs and tag table aligned
//! with Linux `v7.4` `include/linux/usb/uas.h`.

use crate::StorageProtoError;

/// `IU_ID_COMMAND` (`0x01`).
pub const IU_ID_COMMAND: u8 = 0x01;
/// `IU_ID_STATUS` / Sense IU (`0x03`).
pub const IU_ID_STATUS: u8 = 0x03;
/// `IU_ID_RESPONSE` (`0x04`).
pub const IU_ID_RESPONSE: u8 = 0x04;
/// `IU_ID_TASK_MGMT` (`0x05`).
pub const IU_ID_TASK_MGMT: u8 = 0x05;
/// `IU_ID_READ_READY` (`0x06`).
pub const IU_ID_READ_READY: u8 = 0x06;
/// `IU_ID_WRITE_READY` (`0x07`).
pub const IU_ID_WRITE_READY: u8 = 0x07;

/// `TMF_ABORT_TASK` (`0x01`).
pub const TMF_ABORT_TASK: u8 = 0x01;
/// `TMF_LOGICAL_UNIT_RESET` (`0x08`).
pub const TMF_LOGICAL_UNIT_RESET: u8 = 0x08;

/// `RC_TMF_COMPLETE` (`0x00`).
pub const RC_TMF_COMPLETE: u8 = 0x00;
/// `RC_INVALID_INFO_UNIT` (`0x02`).
pub const RC_INVALID_INFO_UNIT: u8 = 0x02;
/// `RC_OVERLAPPED_TAG` (`0x0A`).
pub const RC_OVERLAPPED_TAG: u8 = 0x0A;

/// Encoded byte length of a standard 16-byte CDB `CommandIu`.
pub const UAS_COMMAND_IU_LEN: usize = 32;
/// Encoded byte length of a `ResponseIu`.
pub const UAS_RESPONSE_IU_LEN: usize = 8;

/// UAS Command Information Unit (`32` bytes big-endian wire form).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommandIu {
    /// Non-zero command stream tag (`1..=0xFFFF`).
    pub tag: u16,
    /// Task priority / attributes byte.
    pub prio_attr: u8,
    /// 8-byte SCSI LUN descriptor.
    pub lun: [u8; 8],
    /// Standard 16-byte SCSI CDB.
    pub cdb: [u8; 16],
}

impl CommandIu {
    /// Encodes `self` into the 32-byte big-endian UAS wire format.
    #[must_use]
    pub const fn encode(&self) -> [u8; UAS_COMMAND_IU_LEN] {
        let mut b = [0u8; UAS_COMMAND_IU_LEN];
        b[0] = IU_ID_COMMAND;
        let t = self.tag.to_be_bytes();
        b[2] = t[0];
        b[3] = t[1];
        b[4] = self.prio_attr;
        let mut i = 0;
        while i < 8 {
            b[8 + i] = self.lun[i];
            i += 1;
        }
        let mut j = 0;
        while j < 16 {
            b[16 + j] = self.cdb[j];
            j += 1;
        }
        b
    }

    /// Decodes a 32-byte UAS Command IU from wire bytes.
    pub const fn decode(raw: &[u8]) -> Result<Self, StorageProtoError> {
        if raw.len() < UAS_COMMAND_IU_LEN {
            return Err(StorageProtoError::BufferTooShort);
        }
        if raw[0] != IU_ID_COMMAND || raw[1] != 0 || raw[6] != 0 {
            return Err(StorageProtoError::InvalidMagic);
        }
        let tag = u16::from_be_bytes([raw[2], raw[3]]);
        if tag == 0 {
            return Err(StorageProtoError::InvalidGeometry);
        }
        let mut lun = [0u8; 8];
        let mut i = 0;
        while i < 8 {
            lun[i] = raw[8 + i];
            i += 1;
        }
        let mut cdb = [0u8; 16];
        let mut j = 0;
        while j < 16 {
            cdb[j] = raw[16 + j];
            j += 1;
        }
        Ok(Self {
            tag,
            prio_attr: raw[4],
            lun,
            cdb,
        })
    }
}

/// UAS Response Information Unit (`8` bytes big-endian wire form).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseIu {
    /// Command/TMF tag.
    pub tag: u16,
    /// Additional response info (bytes `4..=6`).
    pub add_response_info: [u8; 3],
    /// Response code (`RC_*`).
    pub response_code: u8,
}

impl ResponseIu {
    /// Decodes an 8-byte `ResponseIu`.
    pub const fn decode(raw: &[u8]) -> Result<Self, StorageProtoError> {
        if raw.len() < UAS_RESPONSE_IU_LEN {
            return Err(StorageProtoError::BufferTooShort);
        }
        if raw[0] != IU_ID_RESPONSE {
            return Err(StorageProtoError::InvalidMagic);
        }
        Ok(Self {
            tag: u16::from_be_bytes([raw[2], raw[3]]),
            add_response_info: [raw[4], raw[5], raw[6]],
            response_code: raw[7],
        })
    }
}

/// Zero-`alloc` active command tag table rejecting overlapped tags (`RC_OVERLAPPED_TAG`).
#[derive(Debug)]
pub struct UasTagTable<const MAX_TAGS: usize> {
    active: [Option<u16>; MAX_TAGS],
}

impl<const MAX_TAGS: usize> Default for UasTagTable<MAX_TAGS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_TAGS: usize> UasTagTable<MAX_TAGS> {
    /// Creates an empty tag table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            active: [None; MAX_TAGS],
        }
    }

    /// Reserves `tag` (must be non-zero and not already active).
    pub fn acquire(&mut self, tag: u16) -> Result<(), StorageProtoError> {
        if tag == 0 {
            return Err(StorageProtoError::InvalidGeometry);
        }
        if self.active.contains(&Some(tag)) {
            return Err(StorageProtoError::OverlappedTag);
        }
        for slot in &mut self.active {
            if slot.is_none() {
                *slot = Some(tag);
                return Ok(());
            }
        }
        Err(StorageProtoError::Full)
    }

    /// Releases an active `tag`.
    pub fn release(&mut self, tag: u16) -> Result<(), StorageProtoError> {
        for slot in &mut self.active {
            if *slot == Some(tag) {
                *slot = None;
                return Ok(());
            }
        }
        Err(StorageProtoError::UnknownTag)
    }

    /// Count of currently active tags.
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.active.iter().filter(|s| s.is_some()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uas_command_iu_roundtrip_and_tag_table() {
        let iu = CommandIu {
            tag: 0x0102,
            prio_attr: 0,
            lun: [0; 8],
            cdb: [0x28, 0, 0, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0],
        };
        let wire = iu.encode();
        assert_eq!(CommandIu::decode(&wire), Ok(iu));

        let mut tags = UasTagTable::<4>::new();
        tags.acquire(1).unwrap();
        assert_eq!(tags.acquire(1), Err(StorageProtoError::OverlappedTag));
        assert_eq!(tags.acquire(0), Err(StorageProtoError::InvalidGeometry));
        tags.release(1).unwrap();
        assert_eq!(tags.release(1), Err(StorageProtoError::UnknownTag));
        assert_eq!(tags.active_count(), 0);
    }
}
