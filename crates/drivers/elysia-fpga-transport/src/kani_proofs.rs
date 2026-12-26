//! Bounded Kani/CBMC harnesses for `elysia-fpga-transport` (`0` `kani::assume`).

use crate::latch::{
    MAX_LEASE_COUNT, MAX_TRANSPORT_EPOCH, TransportLatchState, pack_transport_word,
    unpack_transport_word,
};
use crate::transport::{
    CxlFpgaConfig, CxlMode, MAX_JTAG_CHUNK_BYTES, MAX_TRANSPORT_BAR_LEN, PcieFpgaConfig,
    TRANSPORT_MMIO_POISON_32, TRANSPORT_MMIO_POISON_64, UsbJtagConfig, is_poisoned_mmio32,
    is_poisoned_mmio64, validate_cxl_config, validate_pcie_config, validate_usb_jtag_config,
};

#[kani::proof]
fn proof_pcie_config_rejects_poison_and_overflow() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let cfg = PcieFpgaConfig {
        vendor_id: kani::any(),
        device_id: kani::any(),
        bdf: kani::any(),
        bar0_base: base,
        bar0_len: len,
        link_up: kani::any(),
    };
    if validate_pcie_config(&cfg) {
        assert!(cfg.vendor_id != 0 && cfg.vendor_id != u16::MAX);
        assert!(cfg.device_id != 0 && cfg.device_id != u16::MAX);
        assert!(base != 0 && base != (TRANSPORT_MMIO_POISON_32 as u64) && base != u64::MAX);
        assert!(len != 0 && len <= MAX_TRANSPORT_BAR_LEN);
        assert!(base % 4096 == 0 && len % 4096 == 0);
        assert!(base.checked_add(len).is_some());
    }
}

#[kani::proof]
fn proof_cxl_config_rejects_poison_and_unaligned() {
    let base: u64 = kani::any();
    let len: u64 = kani::any();
    let cfg = CxlFpgaConfig {
        vendor_id: kani::any(),
        device_id: kani::any(),
        hdm_base: base,
        hdm_len: len,
        mode: CxlMode::Type2Full,
        decoder_committed: kani::any(),
    };
    if validate_cxl_config(&cfg) {
        assert!(base != 0 && base != (TRANSPORT_MMIO_POISON_32 as u64) && base != u64::MAX);
        assert!(len != 0 && len <= MAX_TRANSPORT_BAR_LEN);
        assert!(base % 4096 == 0 && len % 4096 == 0);
        assert!(base.checked_add(len).is_some());
    }
}

#[kani::proof]
fn proof_usb_jtag_config_bounds() {
    let cfg = UsbJtagConfig {
        vendor_id: kani::any(),
        product_id: kani::any(),
        interface_num: kani::any(),
        max_packet_size: kani::any(),
        max_chunk_bytes: kani::any(),
    };
    if validate_usb_jtag_config(&cfg) {
        assert!(cfg.max_packet_size >= 8 && cfg.max_packet_size <= 1024);
        assert!(cfg.max_packet_size.is_power_of_two());
        assert!(cfg.max_chunk_bytes >= 1 && cfg.max_chunk_bytes <= MAX_JTAG_CHUNK_BYTES);
    }
}

#[kani::proof]
fn proof_poison_sentinels_exact() {
    let v32: u32 = kani::any();
    let v64: u64 = kani::any();
    assert!(is_poisoned_mmio32(v32) == (v32 == TRANSPORT_MMIO_POISON_32));
    assert!(is_poisoned_mmio64(v64) == (v64 == TRANSPORT_MMIO_POISON_64));
}

#[kani::proof]
fn proof_transport_word_round_trip() {
    let state_bits: u8 = kani::any::<u8>() % 5;
    let state = match state_bits {
        0 => TransportLatchState::Idle,
        1 => TransportLatchState::Online,
        2 => TransportLatchState::Reconfiguring,
        3 => TransportLatchState::Draining,
        _ => TransportLatchState::Faulted,
    };
    let leases: u8 = kani::any::<u8>() & MAX_LEASE_COUNT;
    let epoch: u64 = kani::any::<u64>() & MAX_TRANSPORT_EPOCH;
    let word = pack_transport_word(state, leases, epoch);
    let (s2, l2, e2) = unpack_transport_word(word);
    assert!(s2 == state);
    assert!(l2 == leases);
    assert!(e2 == epoch);
}
