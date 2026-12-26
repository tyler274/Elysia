//! MediaTek MT7925 Wi-Fi 7 MLO/6 GHz frame and Bluetooth HCI length/overflow
//! hardening (`DAB-221`, `DAB-1213`).

use crate::btmtk::HciPacketType;

/// Maximum IEEE 802.11be MLO links supported on MT7925 (`2.4 + 5 + 6 GHz`).
pub const WIFI7_MAX_MLO_LINKS: u8 = 3;
/// Maximum validated Wi-Fi 7 MPDU frame size (bytes).
pub const WIFI7_MAX_FRAME_BYTES: usize = 2304;
/// Minimum 6 GHz UNII-5 channel center frequency (MHz).
pub const WIFI7_6GHZ_MIN_FREQ_MHZ: u16 = 5955;
/// Maximum 6 GHz UNII-8 channel center frequency (MHz).
pub const WIFI7_6GHZ_MAX_FREQ_MHZ: u16 = 7115;
/// Maximum Bluetooth HCI ACL payload length (bytes).
pub const HCI_MAX_ACL_BYTES: usize = 1024;
/// Maximum Bluetooth HCI Event parameter length (bytes).
pub const HCI_MAX_EVENT_PARAM_BYTES: usize = 255;

/// Errors emitted by frame length and frequency validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameGuardError {
    /// Invalid MLO link count (`0` or `> 3`).
    InvalidMloLinks,
    /// Frequency outside the 6 GHz band (`5955..=7115` MHz).
    InvalidFrequency,
    /// Header + payload length overflowed or exceeded cap/buffer.
    LengthBounds,
    /// Unexpected H:4 HCI packet type indicator.
    InvalidHciType,
    /// HCI packet truncated or declared length mismatched slice length.
    MalformedHciLength,
}

/// Validates a Wi-Fi 7 6 GHz MLO frame envelope without integer overflow.
pub const fn validate_wifi7_6ghz_mlo_frame(
    link_count: u8,
    freq_mhz: u16,
    hdr_len: usize,
    payload_len: usize,
    buf_len: usize,
) -> Result<usize, FrameGuardError> {
    if link_count == 0 || link_count > WIFI7_MAX_MLO_LINKS {
        return Err(FrameGuardError::InvalidMloLinks);
    }
    if freq_mhz < WIFI7_6GHZ_MIN_FREQ_MHZ || freq_mhz > WIFI7_6GHZ_MAX_FREQ_MHZ {
        return Err(FrameGuardError::InvalidFrequency);
    }
    if hdr_len == 0 {
        return Err(FrameGuardError::LengthBounds);
    }
    let Some(total) = hdr_len.checked_add(payload_len) else {
        return Err(FrameGuardError::LengthBounds);
    };
    if total > WIFI7_MAX_FRAME_BYTES || total > buf_len {
        return Err(FrameGuardError::LengthBounds);
    }
    Ok(total)
}

/// Validates an H:4-prefixed Bluetooth HCI ACL data frame (`indicator + handle/flags + len + payload`).
pub fn validate_bt_hci_acl_frame(packet: &[u8]) -> Result<usize, FrameGuardError> {
    if packet.len() < 5 {
        return Err(FrameGuardError::MalformedHciLength);
    }
    if packet[0] != HciPacketType::AclData as u8 {
        return Err(FrameGuardError::InvalidHciType);
    }
    let declared = usize::from(u16::from_le_bytes([packet[3], packet[4]]));
    if declared == 0 || declared > HCI_MAX_ACL_BYTES {
        return Err(FrameGuardError::MalformedHciLength);
    }
    let total = 5usize
        .checked_add(declared)
        .ok_or(FrameGuardError::MalformedHciLength)?;
    if packet.len() != total {
        return Err(FrameGuardError::MalformedHciLength);
    }
    Ok(declared)
}

/// Validates an H:4-prefixed Bluetooth HCI Event frame (`indicator + code + param_len + params`).
pub fn validate_bt_hci_event_frame(packet: &[u8]) -> Result<usize, FrameGuardError> {
    if packet.len() < 3 {
        return Err(FrameGuardError::MalformedHciLength);
    }
    if packet[0] != HciPacketType::Event as u8 {
        return Err(FrameGuardError::InvalidHciType);
    }
    let param_len = usize::from(packet[2]);
    if param_len > HCI_MAX_EVENT_PARAM_BYTES {
        return Err(FrameGuardError::MalformedHciLength);
    }
    let total = 3usize
        .checked_add(param_len)
        .ok_or(FrameGuardError::MalformedHciLength)?;
    if packet.len() != total {
        return Err(FrameGuardError::MalformedHciLength);
    }
    Ok(param_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi7_6ghz_mlo_and_bt_hci_bounds() {
        assert_eq!(
            validate_wifi7_6ghz_mlo_frame(2, 6115, 32, 1400, 1500),
            Ok(1432)
        );
        assert_eq!(
            validate_wifi7_6ghz_mlo_frame(0, 6115, 32, 10, 100),
            Err(FrameGuardError::InvalidMloLinks)
        );
        assert_eq!(
            validate_wifi7_6ghz_mlo_frame(1, 5180, 32, 10, 100),
            Err(FrameGuardError::InvalidFrequency)
        );
        assert_eq!(
            validate_wifi7_6ghz_mlo_frame(1, 6115, usize::MAX, 1, 100),
            Err(FrameGuardError::LengthBounds)
        );

        let acl_ok = [0x02u8, 0x01, 0x20, 0x03, 0x00, 0xAA, 0xBB, 0xCC];
        assert_eq!(validate_bt_hci_acl_frame(&acl_ok), Ok(3));
        let acl_trunc = [0x02u8, 0x01, 0x20, 0x04, 0x00, 0xAA];
        assert_eq!(
            validate_bt_hci_acl_frame(&acl_trunc),
            Err(FrameGuardError::MalformedHciLength)
        );
        let ev_ok = [0x04u8, 0x0E, 0x02, 0x01, 0x00];
        assert_eq!(validate_bt_hci_event_frame(&ev_ok), Ok(2));
        let ev_bad = [0x01u8, 0x0E, 0x00];
        assert_eq!(
            validate_bt_hci_event_frame(&ev_bad),
            Err(FrameGuardError::InvalidHciType)
        );
    }
}
