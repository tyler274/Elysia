//! Pure-safe `#![no_std]` USB / xHCI core primitives for Elysia (`M6.8c`).
//!
//! Provides hardware-neutral, allocation-free building blocks ready for the live
//! PCIe xHCI MMIO driver and `/dev/uinput` / `usbfs` layers:
//! - [`xhci`]: 16-byte TRB encode/decode, [`ProducerRing`], [`EventRing`], and
//!   USB 2.0/3.x/3.2 slot and endpoint context builders.
//! - [`quirks`]: Cyrene xHCI controller quirk table covering all 6 host
//!   controllers plus the companion `ASM4242` USB4 host router marker (`M8.6d`).
//! - [`hid`]: `usbhid` boot-protocol keyboard/mouse report decoders, Cyrene HID
//!   device ID table, rollover error preservation, and hot-plug detach reset.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod desc;
pub mod enum_sm;
pub mod gamepad;
pub mod hid;
pub mod hidraw;
pub mod quirks;
pub mod usb4_uac2;
pub mod xhci;

#[cfg(kani)]
mod kani_proofs;

pub use desc::{
    ConfigHeader, DescError, DeviceDescriptor, HidBootKeyboardInfo, HidBootMouseInfo,
    HidFunctionKind, HidInterfaceInfo, USB_CLASS_HID, USB_CLASS_VENDOR_SPEC, USB_CONFIG_HEADER_LEN,
    USB_DESC_CONFIG, USB_DESC_DEVICE, USB_DESC_ENDPOINT, USB_DESC_INTERFACE, USB_DEVICE_DESC_LEN,
    USB_ENDPOINT_DESC_LEN, USB_EP_ATTR_TYPE_MASK, USB_EP_TYPE_INTERRUPT, USB_INTERFACE_DESC_LEN,
    USB_PROTO_KEYBOARD, USB_PROTO_MOUSE, USB_REQ_GET_DESCRIPTOR, USB_SUBCLASS_BOOT,
    XINPUT_PROTO_GAMEPAD, XINPUT_SUBCLASS, find_hid_boot_keyboard, find_hid_boot_mouse,
    find_hid_interface, get_config_descriptor_trbs, get_device_descriptor_trbs,
    parse_config_header, parse_device_descriptor,
};
pub use gamepad::{
    ABS_RX, ABS_RY, ABS_RZ, ABS_X, ABS_Y, ABS_Z, GENERIC_GAMEPAD_MIN_REPORT_LEN, GamepadEvent,
    GamepadEventBatch, GamepadReport, GamepadReportFormat, GamepadState, MAX_GAMEPAD_EVENTS,
    XINPUT_INPUT_REPORT_LEN, XINPUT_REPORT_TYPE_INPUT, xinput_button_to_linux_btn,
};
pub use hidraw::{HIDRAW_BUS_USB, HIDRAW_IOC_GRAWINFO, HidrawRing, encode_hidraw_devinfo};

pub use enum_sm::{
    AddressDeviceInputCtx, ConfigureInterruptInCtx, EnumError, HID_BOOT_KBD_REPORT_LEN,
    HID_PROTOCOL_BOOT, HID_REQ_SET_IDLE, HID_REQ_SET_PROTOCOL, HidPollOutcome, PortMmio,
    PortResetResult, USB_REQ_SET_CONFIGURATION, XHCI_PORTSC_PRESERVE_MASK, XhciEnumState,
    build_address_device_input_ctx, build_configure_interrupt_in_ctx, device_context_bytes,
    hid_kbd_interrupt_in_trb, hid_set_boot_protocol_trbs, hid_set_configuration_trbs,
    hid_set_idle_trbs, portsc_begin_reset, portsc_clear_change_bits, portsc_reset_done,
    reset_root_port,
};

pub use hid::{
    CYRENE_HID_DEVICES, HidDeviceClass, HidDeviceEntry, HidError, KEY_ERR_ROLL_OVER,
    KEY_ERR_UNDEFINED, KEY_POST_FAIL, KeyEvent, KeyEventBatch, KeyboardReport, KeyboardState,
    MAX_KEY_EVENTS, MAX_MOUSE_EVENTS, MouseEvent, MouseEventBatch, MouseReport, MouseState,
    REL_WHEEL, REL_X, REL_Y, VtKeyDecoder, hid_modifier_to_linux_key, hid_usage_to_linux_key,
    key_event_to_linux, linux_key_to_ascii, lookup_cyrene_hid, mouse_button_to_linux_btn,
};
pub use quirks::{
    CYRENE_USB4_HOST_ROUTER_ID, CYRENE_XHCI_CONTROLLER_COUNT, CYRENE_XHCI_QUIRKS, ControllerKind,
    ControllerQuirkEntry, PciId, XhciQuirks, expected_total_xhci_instances, is_usb4_host_router,
    lookup_quirks, requires_iommu_dma_guard,
};
pub use usb4_uac2::{
    ALC4080_USB_PID, ALC4082_USB_PID, FOCUSRITE_USB_VENDOR, ISO_FRAME_MOD, REALTEK_USB_VENDOR,
    SCARLETT_4I4_GEN3_PID, SCARLETT_4I4_GEN4_PID, UAC2_MAX_CHANNELS, USB4_GEN3_X2_CAPACITY_MBPS,
    Uac2ClockDomain, Uac2DeviceKind, Uac2IsoRing, Usb4AudioError, Usb4TunnelBandwidth,
    lookup_cyrene_uac2,
};
pub use xhci::{
    CompletionCode, ContextSize, EndpointContext, EndpointType, EventRing, InputControlContext,
    ProducerRing, RawTrb, SlotContext, TRB_BYTES, TransferType, Trb, TrbType, UsbSpeed,
    XHCI_PCI_CLASS, XHCI_PCI_PROG_IF, XHCI_PCI_SUBCLASS, XHCI_PORTSC_CCS, XHCI_PORTSC_CEC,
    XHCI_PORTSC_CSC, XHCI_PORTSC_OCC, XHCI_PORTSC_PEC, XHCI_PORTSC_PED, XHCI_PORTSC_PLC,
    XHCI_PORTSC_PP, XHCI_PORTSC_PR, XHCI_PORTSC_PRC, XHCI_PORTSC_W1C_MASK, XHCI_PORTSC_WRC,
    XHCI_USBCMD_HCRST, XHCI_USBCMD_INTE, XHCI_USBCMD_RS, XHCI_USBSTS_CNR, XHCI_USBSTS_EINT,
    XHCI_USBSTS_HCH, XHCI_USBSTS_HSE, XHCI_USBSTS_PCD, XhciError, encode_erst_entry, endpoint_id,
    is_xhci_pci_class, parse_hccparams1_context_size, parse_hcsparams1_max_intrs,
    parse_hcsparams1_max_ports, parse_hcsparams1_max_slots, parse_portsc_speed,
};

#[cfg(test)]
mod usb4_uac2_tests {
    use super::*;

    #[test]
    fn usb4_bandwidth_and_uac2_clock_iso_ring() {
        assert_eq!(
            lookup_cyrene_uac2(FOCUSRITE_USB_VENDOR, SCARLETT_4I4_GEN4_PID),
            Some(Uac2DeviceKind::Scarlett4i4)
        );
        assert_eq!(
            lookup_cyrene_uac2(REALTEK_USB_VENDOR, ALC4080_USB_PID),
            Some(Uac2DeviceKind::RealtekAlc408x)
        );
        assert_eq!(lookup_cyrene_uac2(0x1234, 0x5678), None);

        let mut bw = Usb4TunnelBandwidth::new(USB4_GEN3_X2_CAPACITY_MBPS);
        assert!(bw.alloc_dp(20_000).is_ok());
        assert!(bw.alloc_pcie(15_000).is_ok());
        assert_eq!(
            bw.alloc_usb3(6_000),
            Err(Usb4AudioError::InsufficientBandwidth)
        );
        assert!(bw.alloc_usb3(5_000).is_ok());
        assert_eq!(bw.available_mbps(), 0);
        assert!(bw.conservation_holds());
        assert!(bw.release_dp(20_000).is_ok());
        assert_eq!(
            bw.release_dp(1),
            Err(Usb4AudioError::InvalidBandwidthRelease)
        );
        assert!(bw.conservation_holds());

        let clk = Uac2ClockDomain::new(96_000, 24, 4).unwrap();
        assert_eq!(clk.bytes_per_frame(), 12);
        assert_eq!(clk.max_bytes_per_microframe(), 144);
        assert!(Uac2ClockDomain::new(12_345, 24, 2).is_err());

        let mut iso: Uac2IsoRing<4> = Uac2IsoRing::new().unwrap();
        assert!(!iso.drain_one());
        assert_eq!(iso.underruns(), 1);
        for f in 0..4u16 {
            assert_eq!(iso.enqueue(), Ok(f));
        }
        assert_eq!(iso.enqueue(), Err(Usb4AudioError::RingFull));
        assert_eq!(iso.overruns(), 1);
        assert!(iso.drain_one());
        assert_eq!(iso.enqueue(), Ok(4));
        assert!(iso.conservation_holds());
    }
}
