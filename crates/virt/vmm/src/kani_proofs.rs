use crate::nested::{
    ALLOWED_NESTED_V_TPR_INT_CTL_MASK, ALLOWED_NESTED_VIRT_EXT_MASK, SvmFeatures,
    merge_vmcb01_to_vmcb02, normalize_tlb_control,
};
use crate::npt::{NPT_PAGE_SIZE, NPT_PTE_NX, NPT_PTE_WRITE, NptPerm, NptSlot, encode_npt_leaf_pte};
use crate::shadow_npt::intersect_perms;
use crate::vmcb::{
    CR0_PE, CR0_PG, EFER_SVME, INTERCEPT_CLGI, INTERCEPT_STGI, INTERCEPT_VMLOAD, INTERCEPT_VMRUN,
    INTERCEPT_VMSAVE, NP_ENABLE_BIT, TLB_CONTROL_DO_NOTHING, TLB_CONTROL_FLUSH_ALL_ASID,
    TLB_CONTROL_FLUSH_ASID, V_GIF_ENABLE_MASK, V_GIF_MASK, VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK, Vmcb,
    is_canonical_va,
};
use crate::vmexit::VmExitReason;

#[kani::proof]
fn kani_vmcb_layout_and_validation_sound() {
    let mut vmcb = Vmcb::default();
    vmcb.control.guest_asid = kani::any();
    vmcb.control.intercept_misc1 = kani::any();
    vmcb.control.intercept_misc2 = kani::any();
    vmcb.control.iopm_base_pa = kani::any();
    vmcb.control.msrpm_base_pa = kani::any();
    vmcb.control.np_enable = kani::any();
    vmcb.control.ncr3 = kani::any();
    vmcb.save.efer = kani::any();
    vmcb.save.cr0 = kani::any();
    vmcb.save.rip = kani::any();
    vmcb.save.rsp = kani::any();

    if vmcb.validate().is_ok() {
        assert!(vmcb.control.guest_asid != 0);
        assert!((vmcb.save.efer & EFER_SVME) != 0);
        assert!((vmcb.save.cr0 & CR0_PG) == 0 || (vmcb.save.cr0 & CR0_PE) != 0);
        assert!((vmcb.control.np_enable & NP_ENABLE_BIT) == 0 || (vmcb.control.ncr3 & 0xFFF) == 0);
        assert!(is_canonical_va(vmcb.save.rip));
        assert!(is_canonical_va(vmcb.save.rsp));
    }
}

#[kani::proof]
fn kani_npt_slot_containment_and_wx_enforced() {
    let slot = NptSlot {
        slot_id: kani::any(),
        guest_phys_addr: kani::any(),
        memory_size: kani::any(),
        host_phys_base: kani::any(),
    };
    let gpa: u64 = kani::any();
    let perm = NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };

    if slot.validate().is_ok() {
        if let Some(hpa) = slot.translate_page(gpa) {
            assert!(gpa >= slot.guest_phys_addr);
            assert!(gpa + NPT_PAGE_SIZE <= slot.guest_phys_addr + slot.memory_size);
            assert!(hpa >= slot.host_phys_base);
            assert!(hpa + NPT_PAGE_SIZE <= slot.host_phys_base + slot.memory_size);
            if let Ok(pte) = encode_npt_leaf_pte(hpa, perm) {
                assert!(perm.is_wx_safe());
                assert_eq!(pte & 0x000F_FFFF_FFFF_F000, hpa);
                let is_w = (pte & NPT_PTE_WRITE) != 0;
                let is_x = (pte & NPT_PTE_NX) == 0;
                assert!(!(is_w && is_x));
            } else {
                assert!(!perm.is_wx_safe());
            }
        }
    }
}

#[kani::proof]
fn kani_vmexit_decode_panic_free() {
    let exit_code: u64 = kani::any();
    let info1: u64 = kani::any();
    let info2: u64 = kani::any();
    let next_rip: u64 = kani::any();

    let decoded = VmExitReason::decode(exit_code, info1, info2, next_rip);
    if let VmExitReason::Ioio { size, .. } = decoded {
        assert!(size == 1 || size == 2 || size == 4);
    }
}

#[kani::proof]
fn kani_nested_intercept_merge_dominance_and_caps() {
    let mut vmcb01 = Vmcb::default();
    vmcb01.control.intercept_cr_rw = kani::any();
    vmcb01.control.intercept_dr_rw = kani::any();
    vmcb01.control.intercept_exceptions = kani::any();
    vmcb01.control.intercept_misc1 = kani::any();
    vmcb01.control.intercept_misc2 = kani::any();
    vmcb01.control.intercept_misc3 = kani::any();
    vmcb01.control.tsc_offset = kani::any();
    vmcb01.control.v_tpr_int_ctl = kani::any();

    let mut vmcb12 = Vmcb::default();
    vmcb12.control.intercept_cr_rw = kani::any();
    vmcb12.control.intercept_dr_rw = kani::any();
    vmcb12.control.intercept_exceptions = kani::any();
    vmcb12.control.intercept_misc1 = kani::any();
    vmcb12.control.intercept_misc2 = kani::any();
    vmcb12.control.intercept_misc3 = kani::any();
    vmcb12.control.tsc_offset = kani::any();
    vmcb12.control.v_tpr_int_ctl = kani::any();
    vmcb12.control.lbr_virt_enable = kani::any();
    vmcb12.control.avic_apic_bar = kani::any();
    vmcb12.control.guest_pa_of_ghcb = kani::any();
    vmcb12.control.avic_backing_page_ptr = kani::any();
    vmcb12.control.avic_logical_table_ptr = kani::any();
    vmcb12.control.avic_physical_table_ptr = kani::any();
    vmcb12.control.vmsa_ptr = kani::any();

    let shadow_ncr3: u64 = kani::any();
    let l2_asid: u32 = kani::any();
    let tlb_flush: u8 = kani::any();
    let features = SvmFeatures {
        svm_rev: 1,
        nasid: 64,
        np: kani::any(),
        lbr_virt: kani::any(),
        svm_lock: true,
        nrips: kani::any(),
        tsc_rate_msr: true,
        vmcb_clean: true,
        flush_by_asid: kani::any(),
        decode_assists: true,
        pause_filter: false,
        pause_filter_threshold: false,
        v_vmsave_vmload: kani::any(),
        vgif: kani::any(),
    };

    if let Ok(vmcb02) =
        merge_vmcb01_to_vmcb02(&vmcb01, &vmcb12, shadow_ncr3, l2_asid, features, tlb_flush)
    {
        // Intercept dominance: union of L0 and L1 intercepts always preserved.
        assert_eq!(
            vmcb02.control.intercept_cr_rw & vmcb01.control.intercept_cr_rw,
            vmcb01.control.intercept_cr_rw
        );
        assert_eq!(
            vmcb02.control.intercept_misc1 & vmcb01.control.intercept_misc1,
            vmcb01.control.intercept_misc1
        );
        assert_eq!(
            vmcb02.control.intercept_misc1 & vmcb12.control.intercept_misc1,
            vmcb12.control.intercept_misc1
        );
        assert_ne!(vmcb02.control.intercept_misc2 & INTERCEPT_VMRUN, 0);
        // L0 shadow nCR3 & L0 IOPM/MSRPM never replaced by L1 addresses, and
        // AVIC / GHCB / VMSA / upper control bits are strictly zeroed.
        assert_eq!(vmcb02.control.ncr3, shadow_ncr3);
        assert_eq!(vmcb02.control.iopm_base_pa, vmcb01.control.iopm_base_pa);
        assert_eq!(vmcb02.control.msrpm_base_pa, vmcb01.control.msrpm_base_pa);
        assert_eq!(vmcb02.control.avic_apic_bar, 0);
        assert_eq!(vmcb02.control.guest_pa_of_ghcb, 0);
        assert_eq!(vmcb02.control.avic_backing_page_ptr, 0);
        assert_eq!(vmcb02.control.avic_logical_table_ptr, 0);
        assert_eq!(vmcb02.control.avic_physical_table_ptr, 0);
        assert_eq!(vmcb02.control.vmsa_ptr, 0);
        assert_eq!(
            vmcb02.control.v_tpr_int_ctl & !ALLOWED_NESTED_V_TPR_INT_CTL_MASK,
            0
        );
        assert_eq!(
            vmcb02.control.lbr_virt_enable & !ALLOWED_NESTED_VIRT_EXT_MASK,
            0
        );
        // Capability gating for VGIF, V_VMSAVE_VMLOAD, and FLUSH_BY_ASID.
        if !features.vgif {
            assert_eq!(
                vmcb02.control.v_tpr_int_ctl & (V_GIF_ENABLE_MASK | V_GIF_MASK),
                0
            );
            assert_ne!(
                vmcb02.control.intercept_misc2 & (INTERCEPT_STGI | INTERCEPT_CLGI),
                0
            );
        }
        if !features.v_vmsave_vmload {
            assert_eq!(
                vmcb02.control.lbr_virt_enable & VIRTUAL_VMLOAD_VMSAVE_ENABLE_MASK,
                0
            );
            assert_ne!(
                vmcb02.control.intercept_misc2 & (INTERCEPT_VMLOAD | INTERCEPT_VMSAVE),
                0
            );
        }
        if !features.flush_by_asid && tlb_flush != TLB_CONTROL_DO_NOTHING {
            assert_eq!(vmcb02.control.tlb_control, TLB_CONTROL_FLUSH_ALL_ASID);
        } else {
            assert_eq!(
                vmcb02.control.tlb_control,
                normalize_tlb_control(tlb_flush, features.flush_by_asid)
            );
        }
        assert!(vmcb02.control.tlb_control != TLB_CONTROL_FLUSH_ASID || features.flush_by_asid);
    }
}

#[kani::proof]
fn kani_shadow_npt_perm_intersection_and_wx() {
    let l1_perm = NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };
    let l2_perm = NptPerm {
        read: kani::any(),
        write: kani::any(),
        exec: kani::any(),
    };
    if !(l1_perm.is_wx_safe() && l2_perm.is_wx_safe()) {
        return;
    }

    let eff = intersect_perms(l1_perm, l2_perm);
    assert!(eff.is_wx_safe());
    assert!(!eff.read || (l1_perm.read && l2_perm.read));
    assert!(!eff.write || (l1_perm.write && l2_perm.write));
    assert!(!eff.exec || (l1_perm.exec && l2_perm.exec));

    let hpa: u64 = kani::any();
    if let Ok(pte) = encode_npt_leaf_pte(hpa, eff) {
        let is_w = (pte & NPT_PTE_WRITE) != 0;
        let is_x = (pte & NPT_PTE_NX) == 0;
        assert!(!(is_w && is_x));
    }
}

#[kani::proof]
fn kani_passthrough_revoke_before_free_and_bar_bounds() {
    use crate::VmmError;
    use crate::passthrough::{PassthroughBarSlot, PassthroughFenceLatch};

    // 1. Symbolic BAR validation and guest/host overlap symmetry.
    let bar_a = PassthroughBarSlot {
        bdf_key: 0x0001_0000,
        guest_phys_addr: kani::any(),
        host_phys_base: kani::any(),
        size: kani::any(),
        prefetchable: kani::any(),
    };
    let bar_b = PassthroughBarSlot {
        bdf_key: 0x0002_0000,
        guest_phys_addr: kani::any(),
        host_phys_base: kani::any(),
        size: kani::any(),
        prefetchable: kani::any(),
    };
    if bar_a.validate().is_ok() && bar_b.validate().is_ok() {
        assert!(bar_a.guest_overlaps(&bar_b) == bar_b.guest_overlaps(&bar_a));
        assert!(bar_a.host_overlaps(&bar_b) == bar_b.host_overlaps(&bar_a));
    }

    // 2. Symbolic revoke-before-free fence latch semantics.
    let latch = PassthroughFenceLatch::new();
    assert!(!latch.is_safe_to_free());
    let probe_epoch: u64 = kani::any();
    let epoch = latch.begin_revoke();
    assert!(epoch == 1);
    assert!(!latch.is_safe_to_free());
    if probe_epoch != epoch {
        assert!(latch.ack_epoch(probe_epoch) == Err(VmmError::InvalidKvmArg));
        assert!(!latch.is_safe_to_free());
    }
    assert!(latch.ack_epoch(epoch).is_ok());
    assert!(latch.is_safe_to_free());
}

#[kani::proof]
fn kani_vmm_gpa_range_and_mmio_poison_sound() {
    use crate::npt::{MAX_NPT_GPA_END, NPT_PAGE_MASK, validate_gpa_range};
    use crate::vmexit::{
        MMIO_POISON_U32, MMIO_POISON_U64, reject_mmio_poison_u32, reject_mmio_poison_u64,
    };

    let base: u64 = kani::any();
    let len: u64 = kani::any();
    if let Ok(end) = validate_gpa_range(base, len) {
        assert!(len > 0);
        assert_eq!(base & NPT_PAGE_MASK, 0);
        assert_eq!(len & NPT_PAGE_MASK, 0);
        assert!(end > base && end <= MAX_NPT_GPA_END);
    }

    let r32: u32 = kani::any();
    assert_eq!(reject_mmio_poison_u32(r32).is_ok(), r32 != MMIO_POISON_U32);
    let r64: u64 = kani::any();
    assert_eq!(reject_mmio_poison_u64(r64).is_ok(), r64 != MMIO_POISON_U64);
}

#[kani::proof]
fn kani_ioeventfd_match_and_extint_bounds() {
    use crate::eventfd::{
        EVENT_INJ_VALID, KVM_IOEVENTFD_FLAG_PIO, KVM_IRQ_BASE_VECTOR, MAX_IRQCHIP_GSI,
        can_inject_extint, encode_extint_event_inj, matches_ioeventfd,
    };

    let entry_addr: u64 = kani::any();
    let access_addr: u64 = kani::any();
    let entry_len: u32 = kani::any();
    let access_len: u32 = kani::any();
    let dm: u64 = kani::any();
    let val: u64 = kani::any();
    let flags: u32 = kani::any();
    let is_pio: bool = kani::any();
    if matches_ioeventfd(
        entry_addr,
        entry_len,
        dm,
        flags,
        access_addr,
        access_len,
        val,
        is_pio,
    ) {
        assert_eq!(entry_addr, access_addr);
        assert_eq!((flags & KVM_IOEVENTFD_FLAG_PIO) != 0, is_pio);
        assert!(entry_len == 0 || entry_len == access_len);
    }

    let gsi: u32 = kani::any();
    match encode_extint_event_inj(gsi) {
        Some(word) => {
            assert!((gsi as usize) < MAX_IRQCHIP_GSI);
            assert_eq!(word & EVENT_INJ_VALID, EVENT_INJ_VALID);
            assert_eq!(word & 0xFF, (KVM_IRQ_BASE_VECTOR as u64) + (gsi as u64));
        }
        None => {
            assert!((gsi as usize) >= MAX_IRQCHIP_GSI);
        }
    }

    let rflags: u64 = kani::any();
    let cur_inj: u64 = kani::any();
    if can_inject_extint(rflags, cur_inj) {
        assert_eq!(cur_inj & EVENT_INJ_VALID, 0);
        assert_ne!(rflags & (1u64 << 9), 0);
    }
}

#[kani::proof]
fn kani_x86_mov_decode_and_mmio_datamatch_fail_closed() {
    use crate::eventfd::{
        KVM_IOEVENTFD_FLAG_DATAMATCH, decode_x86_mov_write_operand, matches_mmio_ioeventfd,
    };

    let insn: [u8; 8] = kani::any();
    let gprs = [0x1122_3344_5566_7788u64; 16];
    if let Some((width, _val, len)) = decode_x86_mov_write_operand(&insn, &gprs) {
        assert!(matches!(width, 1 | 2 | 4 | 8));
        assert!(len >= 2 && len <= insn.len());
    }

    let addr: u64 = kani::any();
    let dm: u64 = kani::any();
    assert!(!matches_mmio_ioeventfd(
        addr,
        4,
        dm,
        KVM_IOEVENTFD_FLAG_DATAMATCH,
        addr,
        None,
    ));
}

#[kani::proof]
fn kani_vcpu_irq_mailbox_ctrl_pack_roundtrip() {
    use crate::vcpu_sync::{
        CTRL_PENDING_INIT, CTRL_PENDING_NMI, CTRL_PENDING_SIPI_VALID, CTRL_SIPI_VEC_MASK,
        PendingCtrl, VcpuIrqMailbox, pack_ctrl, unpack_ctrl,
    };

    // Flag and vector fields must be pairwise disjoint.
    assert_eq!(CTRL_PENDING_NMI & CTRL_PENDING_INIT, 0);
    assert_eq!(CTRL_PENDING_NMI & CTRL_PENDING_SIPI_VALID, 0);
    assert_eq!(CTRL_PENDING_INIT & CTRL_PENDING_SIPI_VALID, 0);
    assert_eq!(
        (CTRL_PENDING_NMI | CTRL_PENDING_INIT | CTRL_PENDING_SIPI_VALID) & CTRL_SIPI_VEC_MASK,
        0
    );

    let nmi: bool = kani::any();
    let init: bool = kani::any();
    let sipi_valid: bool = kani::any();
    let sipi_vec: u8 = kani::any();
    let sipi = if sipi_valid { Some(sipi_vec) } else { None };
    let packed = pack_ctrl(nmi, init, sipi);
    assert_eq!(
        unpack_ctrl(packed),
        PendingCtrl {
            nmi,
            init,
            sipi_vector: sipi,
        }
    );

    // Wait-free mailbox methods preserve independent control bits.
    // (`post_sipi` loops on `compare_exchange_weak`, which Kani models with
    // spurious failures; concurrent INIT/SIPI CAS ordering is exhaustively
    // verified by `loom_tests::loom_concurrent_init_and_sipi_ordering`.)
    let mb = VcpuIrqMailbox::new();
    if nmi {
        mb.post_nmi();
    }
    if init {
        mb.post_init();
    }
    assert_eq!(
        mb.drain_ctrl(),
        PendingCtrl {
            nmi,
            init,
            sipi_vector: None,
        }
    );
    assert_eq!(mb.drain_ctrl(), PendingCtrl::default());
}

#[kani::proof]
fn kani_ioapic_redir_entry_roundtrip() {
    use crate::ioapic::IoApicRedirEntry;

    let raw: u64 = kani::any();
    let entry = IoApicRedirEntry::from_raw(raw);
    assert_eq!(entry.raw(), raw);
    assert_eq!(entry.vector(), (raw & 0xFF) as u8);
    assert_eq!(entry.destination(), ((raw >> 56) & 0xFF) as u8);
    assert!(entry.with_masked(true).is_masked());
    assert!(!entry.with_masked(false).is_masked());
}

#[kani::proof]
fn kani_ioapic_table_bounds_and_irr() {
    use crate::ioapic::{IOAPIC_IRR_MASK, IOAPIC_NUM_PINS, IoApicRedirEntry, IoApicRedirTable};

    let raw: u64 = kani::any();
    let gsi: usize = kani::any();
    let irr_pin: usize = kani::any();
    let entry = IoApicRedirEntry::from_raw(raw);
    let mut table = IoApicRedirTable::new();
    assert_eq!(table.set_entry_raw(gsi, raw), gsi < IOAPIC_NUM_PINS);
    if gsi < IOAPIC_NUM_PINS {
        assert_eq!(table.entry(gsi), Some(entry));
    } else {
        assert_eq!(table.entry(gsi), None);
    }
    table.assert_gsi_irr(irr_pin);
    assert_eq!(table.irr() & !IOAPIC_IRR_MASK, 0);
}

#[kani::proof]
fn kani_ioapic_irqchip_codec_roundtrip() {
    use crate::ioapic::IoApicRedirTable;

    let raw: u64 = kani::any();
    let base: u64 = kani::any();
    let ioregsel: u32 = kani::any();
    let id: u32 = kani::any();
    let mut table = IoApicRedirTable::new();
    table.base_address = base;
    table.ioregsel = ioregsel;
    table.id = id;
    assert!(table.set_entry_raw(0, raw));
    table.assert_gsi_irr(0);

    let encoded = table.to_kvm_irqchip_bytes();
    let decoded = IoApicRedirTable::from_kvm_irqchip_bytes(&encoded).unwrap();
    assert_eq!(decoded, table);
}

#[kani::proof]
fn kani_ioapic_route_redir_entry_bounds() {
    use crate::ioapic::{IoApicRedirEntry, route_redir_entry};

    let raw: u64 = kani::any();
    let entry = IoApicRedirEntry::from_raw(raw);
    let apic_ids: [u8; 4] = kani::any();
    let ldrs: [u8; 4] = kani::any();
    if let Some(route) = route_redir_entry(entry, &apic_ids, &ldrs) {
        assert!(!entry.is_masked());
        assert!(!entry.delivery_mode().is_reserved());
        assert_eq!(route.target_vcpu_mask & !0b1111u64, 0);
    }
}
