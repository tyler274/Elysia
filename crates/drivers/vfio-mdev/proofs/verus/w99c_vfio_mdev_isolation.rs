use vstd::prelude::*;

verus! {

// Mirrored constants verified by scripts/check-proof-drift.py via
// formal/proof-manifest.d/w99c-vfio-mdev-isolation.toml (binding = "model-bound").
pub const MDEV_FAULT_BIT: u64 = 1;
pub const MDEV_EPOCH_SHIFT: u32 = 1;
pub const MAX_MDEV_EPOCH: u64 = 9_223_372_036_854_775_807;

pub const MAX_MDEV_DEVICES: usize = 64;
pub const MAX_MDEV_TYPES: usize = 8;

pub const PCI_CFG_SPACE_LEN: usize = 256;
pub const PCI_BAR_COUNT: usize = 6;
pub const PCI_BAR_MIN_SIZE: u64 = 4_096;
pub const PCI_CMD_WRITABLE_MASK: u16 = 0x0407;
pub const MAX_MSIX_VECTORS: u16 = 64;

pub const PCI_VENDOR_SAMSUNG: u16 = 0x144D;
pub const PCI_DEVICE_NVME_PRIMARY: u16 = 0xA80A;
pub const PCI_DEVICE_NVME_SECONDARY: u16 = 0xA80C;
pub const PCI_CLASS_MASS_STORAGE: u8 = 0x01;
pub const PCI_VENDOR_NVIDIA: u16 = 0x10DE;
pub const PCI_DEVICE_RTX4090_GPU: u16 = 0x2684;
pub const PCI_DEVICE_RTX4090_AUDIO: u16 = 0x22BA;

pub open spec fn spec_pack_mdev_latch(faulted: bool, epoch: u64) -> u64 {
    (epoch << MDEV_EPOCH_SHIFT) | (if faulted { MDEV_FAULT_BIT } else { 0u64 })
}

pub open spec fn spec_is_protected_nvme(vendor: u16, device: u16) -> bool {
    vendor == PCI_VENDOR_SAMSUNG
        && (device == PCI_DEVICE_NVME_PRIMARY || device == PCI_DEVICE_NVME_SECONDARY)
}

pub open spec fn spec_is_rtx4090(vendor: u16, device: u16) -> bool {
    vendor == PCI_VENDOR_NVIDIA
        && (device == PCI_DEVICE_RTX4090_GPU || device == PCI_DEVICE_RTX4090_AUDIO)
}

// 0 = Denied, 1 = Allow, 2 = AllowMediatedWithRestore.
pub open spec fn spec_check_vgpu_attach(
    vendor: u16,
    device: u16,
    base_class: u8,
    rpool: bool,
    boot: bool,
    opt_in: bool,
    restore_armed: bool,
) -> u8 {
    if spec_is_protected_nvme(vendor, device)
        || base_class == PCI_CLASS_MASS_STORAGE
        || rpool
        || boot
    {
        0u8
    } else if spec_is_rtx4090(vendor, device) {
        if opt_in && restore_armed { 2u8 } else { 0u8 }
    } else {
        1u8
    }
}

pub proof fn lemma_mdev_latch_roundtrip_and_absorbing(faulted: bool, epoch: u64, other: u64)
    requires
        epoch <= MAX_MDEV_EPOCH,
    ensures
        ((spec_pack_mdev_latch(faulted, epoch) & MDEV_FAULT_BIT) != 0) == faulted,
        (spec_pack_mdev_latch(faulted, epoch) >> MDEV_EPOCH_SHIFT) == epoch,
        ((spec_pack_mdev_latch(true, epoch) | other) & MDEV_FAULT_BIT) != 0,
{
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) & 1u64 != 0) == faulted)
        by (bit_vector)
        requires epoch <= 9_223_372_036_854_775_807u64;
    assert((((epoch << 1u32) | (if faulted { 1u64 } else { 0u64 })) >> 1u32) == epoch)
        by (bit_vector)
        requires epoch <= 9_223_372_036_854_775_807u64;
    assert(((((epoch << 1u32) | 1u64) | other) & 1u64) != 0) by (bit_vector);
}

pub proof fn lemma_m286_host_storage_always_denied(
    vendor: u16,
    device: u16,
    base_class: u8,
    rpool: bool,
    boot: bool,
    opt_in: bool,
    restore_armed: bool,
)
    ensures
        (spec_is_protected_nvme(vendor, device)
            || base_class == PCI_CLASS_MASS_STORAGE
            || rpool
            || boot)
            ==> spec_check_vgpu_attach(vendor, device, base_class, rpool, boot, opt_in, restore_armed) == 0u8,
        (spec_is_rtx4090(vendor, device) && (!opt_in || !restore_armed))
            ==> spec_check_vgpu_attach(vendor, device, base_class, rpool, boot, opt_in, restore_armed) == 0u8,
        (spec_is_rtx4090(vendor, device)
            && !rpool
            && !boot
            && base_class != PCI_CLASS_MASS_STORAGE
            && opt_in
            && restore_armed)
            ==> spec_check_vgpu_attach(vendor, device, base_class, rpool, boot, opt_in, restore_armed) == 2u8,
{
}

pub proof fn lemma_mdev_bus_and_pci_bounds()
    ensures
        MAX_MDEV_DEVICES == 64usize,
        MAX_MDEV_TYPES == 8usize,
        PCI_CFG_SPACE_LEN == 256usize,
        PCI_BAR_COUNT == 6usize,
        PCI_BAR_MIN_SIZE == 4_096u64,
        MAX_MSIX_VECTORS == 64u16,
        (PCI_CMD_WRITABLE_MASK & !0x0407u16) == 0u16,
{
    assert((0x0407u16 & !0x0407u16) == 0u16) by (bit_vector);
}

// States: 0 = HostBound, 1 = MediatedActive, 2 = FlrPending, 3 = RestoredToHost, 4 = Faulted.
// Events: 0 = EnterMediated, 1 = BeginTeardown, 2 = FlrComplete, 3 = RebindHost, 4 = Fault.
pub open spec fn spec_next_restore_state(state: u8, event: u8) -> u8 {
    if event == 4u8 {
        4u8
    } else if state == 0u8 && event == 0u8 {
        1u8
    } else if state == 1u8 && event == 1u8 {
        2u8
    } else if state == 2u8 && event == 2u8 {
        3u8
    } else if state == 3u8 && event == 3u8 {
        0u8
    } else {
        255u8 // InvalidRestoreTransition
    }
}

pub proof fn lemma_restore_fsm_requires_flr_before_rebind()
    ensures
        spec_next_restore_state(1u8, 3u8) == 255u8,
        spec_next_restore_state(2u8, 3u8) == 255u8,
        spec_next_restore_state(2u8, 2u8) == 3u8,
        spec_next_restore_state(3u8, 3u8) == 0u8,
        spec_next_restore_state(4u8, 0u8) == 255u8,
{
}

fn main() {}

} // verus!
