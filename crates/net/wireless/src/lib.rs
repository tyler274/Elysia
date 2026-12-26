//! Pure-safe `#![no_std]` wireless core primitives for Elysia (`M6.8f`).
//!
//! Provides hardware-neutral, allocation-free protocol and state-machine
//! building blocks targeting Cyrene's MediaTek MT7925 Wi-Fi 7 / Bluetooth
//! combo adapter (no proprietary firmware blobs are included):
//! - [`mt7925`]: `14c3:0717` MCU command/event framing, WFDMA TX/RX ring
//!   descriptors and bounded rings, firmware-header validator, and IEEE
//!   802.11be station state machine.
//! - [`btmtk`]: `0e8d:0717` HCI command/event framing, WMT-over-HCI vendor
//!   packet helpers, patch-download state machine, and device quirk table.
//! - [`rfkill`]: Unified soft/hard kill-switch lattice matching Cyrene's
//!   blocked-by-default radio posture.
//! - [`nl80211`]: `nl80211`/`cfg80211` scan and connect control-plane state
//!   machine layered over [`StationStateMachine`].

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod btmtk;
pub mod frame_guard;
pub mod mt7925;
pub mod nl80211;
pub mod rfkill;
pub mod ring_bounds;

#[cfg(kani)]
mod kani_frame_guard;
#[cfg(kani)]
mod kani_proofs;

pub use btmtk::{
    BTMTK_QUIRKS, BtMtkQuirkEntry, BtMtkQuirks, HciCommand, HciError, HciEvent, HciPacketType,
    MT7925_BT_USB_PRODUCT, MT7925_BT_USB_VENDOR, PatchPhase, PatchStateMachine, WMT_HCI_EVENT_CODE,
    WMT_HCI_OPCODE, WMT_MAX_PATCH_CHUNK, WmtEvent, lookup_btmtk_quirks, pack_opcode, unpack_opcode,
};
pub use mt7925::{
    FirmwareHeader, MCU_HEADER_BYTES, MCU_MAX_PAYLOAD_BYTES, MT7925_PCI_DEVICE,
    MT7925_PCI_DEVICE_ALT, MT7925_PCI_VENDOR, McuHeader, McuPacketType, MloConfig, SetQuery,
    StationState, StationStateMachine, WFDMA_DESC_BYTES, WfdmaDesc, WfdmaRing, WirelessError,
    is_mt7925_pci_id, validate_firmware_region,
};
pub use nl80211::{
    Cfg80211Cmd, Cfg80211Event, ConnectRequest, MAX_SCAN_RESULTS, MAX_SSID_LEN, Nl80211Session,
    ScanRequest, ScanResult, Ssid, WifiBand,
};
pub use rfkill::{
    EffectiveRadioState, KillSwitchState, RFKILL_EVENT_SIZE_V1, RFKILL_IDX_BLUETOOTH,
    RFKILL_IDX_WIFI, RadioKind, RfkillBroadcastRing, RfkillController, RfkillError, RfkillEvent,
    RfkillOp, RfkillType,
};
pub use ring_bounds::{BtPatchChunkGuard, McuCmdQuota, WfdmaRingQueue};

#[cfg(test)]
mod ring_bounds_tests {
    use super::*;

    #[test]
    fn mt7925_ids_wfdma_mcu_and_bt_patch_guard() {
        assert!(is_mt7925_pci_id(MT7925_PCI_VENDOR, MT7925_PCI_DEVICE));
        assert!(is_mt7925_pci_id(MT7925_PCI_VENDOR, MT7925_PCI_DEVICE_ALT));
        assert!(!is_mt7925_pci_id(0x8086, MT7925_PCI_DEVICE_ALT));

        let mut q: WfdmaRingQueue<4> = WfdmaRingQueue::new().unwrap();
        assert!(q.submit(0, 64, 0).is_err());
        assert!(q.submit(0x1002, 64, 0).is_err());
        for i in 0..4u64 {
            assert_eq!(
                q.submit(0x10_0000 + i * 0x1000, 128, i as u32),
                Ok(i as usize)
            );
        }
        assert_eq!(q.submit(0x20_0000, 128, 0), Err(WirelessError::RingFull));
        assert!(q.mark_dma_done(0).is_ok());
        assert!(matches!(q.complete_one(), Ok(Some(_))));
        assert!(q.submit(0x20_0000, 128, 4).is_ok());
        assert!(q.conservation_holds());

        let mut quota = McuCmdQuota::new(2).unwrap();
        let s0 = quota.issue().unwrap();
        let s1 = quota.issue().unwrap();
        assert_eq!(quota.issue(), Err(WirelessError::RingFull));
        assert!(quota.complete(s0).is_ok());
        assert!(quota.complete(s0).is_err());
        assert!(quota.complete(s1).is_ok());
        assert_eq!(quota.in_flight(), 0);

        let mut guard = BtPatchChunkGuard::new(WMT_MAX_PATCH_CHUNK as u32 + 16).unwrap();
        assert_eq!(guard.push_chunk(WMT_MAX_PATCH_CHUNK as u32), Ok(16));
        assert!(!guard.is_complete());
        assert_eq!(guard.push_chunk(16), Ok(0));
        assert!(guard.is_complete());
        assert!(guard.push_chunk(1).is_err());
        assert!(guard.is_failed());
    }
}
