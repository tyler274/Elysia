//! Integration tests for `elysia-vgsp`.

use vgsp::{
    AtomicVgspLatch, BAR0_MAX_GUEST_OFFSET, BAR0_READONLY_END, DEFAULT_TIMESLICE_US,
    DeniedCategory, GMMU_LARGE_PAGE_BYTES, GMMU_PAGE_BYTES, GMMU_PTE_PRESENT, GMMU_PTE_WRITABLE,
    GmmuPte, MAX_HANG_TIMEOUT_US, MAX_RPC_PAYLOAD_BYTES, MAX_TENANT_AGG_QUOTA_US,
    MAX_TENANT_QUOTA_US, MAX_TIMESLICE_US, MAX_TSGS_PER_TENANT, MIN_TIMESLICE_US, PhysHandle,
    RPC_FLAG_EVENT, RPC_FLAG_REQUEST, RPC_HEADER_BYTES, RmObjectKind, RpcClass, RpcDecision,
    RpcHeader, TenantHandleTable, TenantId, TsgScheduler, TsgState, VGSP_RPC_VERSION, VgspError,
    VirtHandle, VramAllocator, VramProfile, VramSliceState, authorize_rpc_frame,
    classify_rpc_command, encode_rpc_frame, intervals_disjoint, is_rpc_command_allowed,
    parse_rpc_frame, translate_bar1_access, validate_bar0_access, validate_gmmu_pte,
};

#[test]
fn rpc_framing_roundtrip_and_adversarial_rejection() {
    let hdr = RpcHeader {
        version: VGSP_RPC_VERSION,
        flags: RPC_FLAG_REQUEST,
        function_id: RpcClass::RmAllocObject as u32,
        sequence_id: 42,
        payload_len: 4,
        status: 0,
    };
    let mut buf = [0u8; RPC_HEADER_BYTES + 4];
    let n = encode_rpc_frame(hdr, &[1, 2, 3, 4], &mut buf).unwrap();
    assert_eq!(n, RPC_HEADER_BYTES + 4);
    let parsed = parse_rpc_frame(&buf).unwrap();
    assert_eq!(parsed.header, hdr);
    assert_eq!(parsed.payload, &[1, 2, 3, 4]);

    assert_eq!(parse_rpc_frame(&[]), Err(VgspError::TruncatedFrame));
    assert_eq!(
        parse_rpc_frame(&buf[..RPC_HEADER_BYTES + 3]),
        Err(VgspError::TruncatedFrame)
    );

    let mut bad_magic = buf;
    bad_magic[0] ^= 0xff;
    assert_eq!(parse_rpc_frame(&bad_magic), Err(VgspError::BadMagic));

    let mut extra = [0u8; RPC_HEADER_BYTES + 5];
    extra[..buf.len()].copy_from_slice(&buf);
    assert_eq!(parse_rpc_frame(&extra), Err(VgspError::LengthMismatch));

    let mut oversized = hdr;
    oversized.payload_len = (MAX_RPC_PAYLOAD_BYTES as u32) + 1;
    let mut dummy = [0u8; RPC_HEADER_BYTES];
    assert_eq!(
        encode_rpc_frame(oversized, &[], &mut dummy),
        Err(VgspError::OversizedPayload)
    );

    let mut bad_seq = hdr;
    bad_seq.sequence_id = 0;
    assert_eq!(
        encode_rpc_frame(bad_seq, &[1, 2, 3, 4], &mut buf),
        Err(VgspError::InvalidSequence)
    );

    let mut bad_event_status = RpcHeader {
        flags: RPC_FLAG_EVENT,
        sequence_id: 0,
        status: 9,
        payload_len: 0,
        ..hdr
    };
    assert_eq!(
        encode_rpc_frame(bad_event_status, &[], &mut dummy),
        Err(VgspError::InvalidSequence)
    );
    bad_event_status.status = 0;
    assert_eq!(
        encode_rpc_frame(bad_event_status, &[], &mut dummy),
        Ok(RPC_HEADER_BYTES)
    );
}

#[test]
fn allowlist_default_deny_matrix() {
    for id in 0x0001u32..=0x000A {
        assert!(is_rpc_command_allowed(id));
    }
    assert_eq!(
        classify_rpc_command(0x1001),
        RpcDecision::Deny(DeniedCategory::VbiosAccess)
    );
    assert_eq!(
        classify_rpc_command(0x2002),
        RpcDecision::Deny(DeniedCategory::DisplayI2cDdc)
    );
    assert_eq!(
        classify_rpc_command(0x3003),
        RpcDecision::Deny(DeniedCategory::PmuClockVoltage)
    );
    assert_eq!(
        classify_rpc_command(0x4004),
        RpcDecision::Deny(DeniedCategory::EccFuseRegister)
    );
    assert_eq!(
        classify_rpc_command(0x5005),
        RpcDecision::Deny(DeniedCategory::HostPhysicalDma)
    );
    assert_eq!(
        classify_rpc_command(0xDEAD_BEEF),
        RpcDecision::Deny(DeniedCategory::UnknownDefaultDeny)
    );
    assert_eq!(
        authorize_rpc_frame(RpcHeader {
            version: VGSP_RPC_VERSION,
            flags: RPC_FLAG_REQUEST,
            function_id: 0x5000,
            sequence_id: 1,
            payload_len: 0,
            status: 0,
        }),
        Err(VgspError::CommandDenied(DeniedCategory::HostPhysicalDma))
    );
}

#[test]
fn handle_table_enforces_disjoint_tenant_isolation() {
    let mut table = TenantHandleTable::new();
    let t1 = TenantId(1);
    let t2 = TenantId(2);
    table
        .insert(
            t1,
            VirtHandle(0x10),
            PhysHandle(0xA001),
            RmObjectKind::Client,
        )
        .unwrap();
    table
        .insert(
            t2,
            VirtHandle(0x10),
            PhysHandle(0xB001),
            RmObjectKind::Client,
        )
        .unwrap();
    table
        .insert(
            t1,
            VirtHandle(0x20),
            PhysHandle(0xA002),
            RmObjectKind::Channel,
        )
        .unwrap();

    // Global physical handle aliasing denied across tenants.
    assert_eq!(
        table.insert(
            t2,
            VirtHandle(0x30),
            PhysHandle(0xA001),
            RmObjectKind::Device
        ),
        Err(VgspError::HandleCollision)
    );
    // Cross-tenant lookup and remove fail closed.
    assert_eq!(
        table.lookup(t2, VirtHandle(0x20)),
        Err(VgspError::CrossTenantAccess)
    );
    assert_eq!(
        table.remove(t2, VirtHandle(0x20)),
        Err(VgspError::CrossTenantAccess)
    );
    assert_eq!(
        table.lookup(t1, VirtHandle(0x20)).unwrap().phys,
        PhysHandle(0xA002)
    );
    assert_eq!(table.active_tenant_count(), 2);
    assert_eq!(table.teardown_tenant(t1), 2);
    assert_eq!(table.total_handles(), 1);
}

#[test]
fn tsg_scheduler_fairness_quota_and_hang_reset() {
    let mut sched = TsgScheduler::new();
    assert_eq!(
        sched.register_tsg(1, TenantId(1), MIN_TIMESLICE_US - 1, 10_000),
        Err(VgspError::InvalidTimeslice)
    );
    assert_eq!(
        sched.register_tsg(1, TenantId(1), MAX_TIMESLICE_US + 1, 10_000),
        Err(VgspError::InvalidTimeslice)
    );
    sched
        .register_tsg(1, TenantId(1), DEFAULT_TIMESLICE_US, 10_000)
        .unwrap();
    sched
        .register_tsg(2, TenantId(2), DEFAULT_TIMESLICE_US, 10_000)
        .unwrap();

    let d1 = sched.pick_next().unwrap();
    assert_eq!(d1.tsg_id, 1);
    assert_eq!(sched.charge_runtime(1, 2_000), Ok(TsgState::Preempted));

    let d2 = sched.pick_next().unwrap();
    assert_eq!(d2.tsg_id, 2);
    assert_eq!(
        sched.charge_runtime(2, MAX_HANG_TIMEOUT_US + 1),
        Ok(TsgState::Hung)
    );
    sched.preempt_and_reset_hang(2).unwrap();
    assert_eq!(sched.get(2).unwrap().state, TsgState::TornDown);

    // Remaining tenant runs until quota exhaustion.
    assert_eq!(
        sched.charge_runtime(1, 8_000),
        Err(VgspError::QuotaExceeded)
    );
    assert_eq!(sched.teardown_tenant(TenantId(1)), 1);
    assert_eq!(sched.teardown_tenant(TenantId(2)), 1);
    assert_eq!(sched.tsg_count(), 0);
}

#[test]
fn vgsp_latch_fault_absorbs() {
    let latch = AtomicVgspLatch::new(3, 1);
    assert!(!latch.is_faulted());
    assert_eq!(latch.register_tenant(), (3, 2, false));
    assert_eq!(latch.unregister_tenant(), (3, 1, false));
    assert_eq!(latch.register_tenant(), (3, 2, false));
    assert_eq!(latch.latch_fault(), (3, 2, true));
    assert_eq!(latch.register_tenant(), (3, 3, true));
    assert_eq!(latch.unregister_tenant(), (3, 2, true));
    assert_eq!(latch.advance_epoch(), (4, 2, true));
    assert!(latch.is_faulted());
    assert_eq!(latch.unregister_tenant(), (4, 1, true));
    assert_eq!(latch.unregister_tenant(), (4, 0, true));
    assert_eq!(latch.unregister_tenant(), (4, 0, true));
}

#[test]
fn vram_disjoint_partitions_and_mandatory_scrub() {
    let base = 0x10_0000_0000u64;
    let total = 24u64 * 1024 * 1024 * 1024;
    let mut alloc = VramAllocator::new(base, total).unwrap();
    let t1 = TenantId(1);
    let t2 = TenantId(2);
    let t3 = TenantId(3);

    let s1 = alloc.allocate(t1, VramProfile::Profile4G).unwrap();
    let s2 = alloc.allocate(t2, VramProfile::Profile8G).unwrap();
    let s3 = alloc.allocate(t3, VramProfile::Profile12G).unwrap();
    assert!(intervals_disjoint(
        s1.base_pa,
        s1.size_bytes,
        s2.base_pa,
        s2.size_bytes
    ));
    assert!(intervals_disjoint(
        s2.base_pa,
        s2.size_bytes,
        s3.base_pa,
        s3.size_bytes
    ));
    assert!(intervals_disjoint(
        s1.base_pa,
        s1.size_bytes,
        s3.base_pa,
        s3.size_bytes
    ));
    assert_eq!(
        alloc.allocate(TenantId(4), VramProfile::Profile4G),
        Err(VgspError::VramPoolFull)
    );

    // Cross-tenant teardown rejected with CrossTenantAccess telemetry error.
    assert_eq!(
        alloc.begin_teardown(t2, s1.slice_id),
        Err(VgspError::CrossTenantAccess)
    );
    alloc.begin_teardown(t1, s1.slice_id).unwrap();
    assert_eq!(
        alloc.get_slice(s1.slice_id).unwrap().state,
        VramSliceState::PendingScrub
    );
    // Cannot reuse while PendingScrub or Scrubbing.
    assert_eq!(
        alloc.allocate(TenantId(4), VramProfile::Profile4G),
        Err(VgspError::VramPoolFull)
    );
    let half = s1.size_bytes / 2;
    assert_eq!(
        alloc.advance_scrub(s1.slice_id, half),
        Ok(VramSliceState::Scrubbing)
    );
    assert_eq!(
        alloc.allocate(TenantId(4), VramProfile::Profile4G),
        Err(VgspError::VramPoolFull)
    );
    assert_eq!(
        alloc.advance_scrub(s1.slice_id, half),
        Ok(VramSliceState::Free)
    );
    // Now reusable cleanly at the same physical base.
    let s4 = alloc.allocate(TenantId(4), VramProfile::Profile4G).unwrap();
    assert_eq!(s4.base_pa, s1.base_pa);
    assert_eq!(s4.state, VramSliceState::Allocated);

    // Faulted slice is permanently quarantined.
    alloc.mark_slice_faulted(s4.slice_id).unwrap();
    assert_eq!(
        alloc.begin_teardown(TenantId(4), s4.slice_id),
        Err(VgspError::InvalidVramState)
    );
}

#[test]
fn gmmu_pte_and_bar0_bar1_confine_tenant() {
    let base = 0x20_0000_0000u64;
    let mut alloc = VramAllocator::new(base, VramProfile::Profile4G.bytes()).unwrap();
    let slice = alloc.allocate(TenantId(1), VramProfile::Profile4G).unwrap();

    let ok4k = GmmuPte {
        gva: 0x4000,
        target_pa: base + 0x2000,
        size_bytes: GMMU_PAGE_BYTES,
        flags: GMMU_PTE_PRESENT | GMMU_PTE_WRITABLE,
    };
    assert!(validate_gmmu_pte(ok4k, &slice).is_ok());

    let ok2m = GmmuPte {
        gva: 0,
        target_pa: base,
        size_bytes: GMMU_LARGE_PAGE_BYTES,
        flags: GMMU_PTE_PRESENT,
    };
    assert!(validate_gmmu_pte(ok2m, &slice).is_ok());

    // Reject privileged flags, out-of-slice PA, host RAM, and unaligned target.
    let mut priv_pte = ok4k;
    priv_pte.flags = 4;
    assert_eq!(
        validate_gmmu_pte(priv_pte, &slice),
        Err(VgspError::InvalidGmmuPte)
    );
    let mut oos = ok4k;
    oos.target_pa = base + slice.size_bytes;
    assert_eq!(
        validate_gmmu_pte(oos, &slice),
        Err(VgspError::GmmuOutOfSlice)
    );
    let mut host_ram = ok4k;
    host_ram.target_pa = 0x10_0000;
    assert_eq!(
        validate_gmmu_pte(host_ram, &slice),
        Err(VgspError::GmmuOutOfSlice)
    );
    let mut unaligned = ok4k;
    unaligned.target_pa = base + 128;
    assert_eq!(
        validate_gmmu_pte(unaligned, &slice),
        Err(VgspError::InvalidGmmuPte)
    );

    // BAR0 allows read in [0..RO_END), denies write in [0..RO_END), denies >= MAX_GUEST_OFFSET.
    assert_eq!(validate_bar0_access(0, 4, false), Ok(0));
    assert_eq!(
        validate_bar0_access(0, 4, true),
        Err(VgspError::BarTrapDenied)
    );
    assert_eq!(
        validate_bar0_access(BAR0_READONLY_END, 4, true),
        Ok(BAR0_READONLY_END)
    );
    assert_eq!(
        validate_bar0_access(BAR0_MAX_GUEST_OFFSET, 4, false),
        Err(VgspError::BarTrapDenied)
    );
    assert_eq!(
        validate_bar0_access(0x101, 4, false),
        Err(VgspError::BarTrapDenied)
    );

    // BAR1 translates strictly inside tenant slice.
    assert_eq!(translate_bar1_access(0x1000, 8, &slice), Ok(base + 0x1000));
    assert_eq!(
        translate_bar1_access(slice.size_bytes, 4, &slice),
        Err(VgspError::GmmuOutOfSlice)
    );

    // PendingScrub blocks both GMMU PTEs and BAR1 accesses.
    alloc.begin_teardown(TenantId(1), slice.slice_id).unwrap();
    let pending = alloc.get_slice(slice.slice_id).unwrap();
    assert_eq!(
        validate_gmmu_pte(ok4k, &pending),
        Err(VgspError::VramSliceNotReady)
    );
    assert_eq!(
        translate_bar1_access(0, 4, &pending),
        Err(VgspError::VramSliceNotReady)
    );
}

#[test]
fn guest_handle_lookup_and_per_tenant_tsg_caps() {
    let mut table = TenantHandleTable::new();
    table
        .insert(
            TenantId(1),
            VirtHandle(10),
            PhysHandle(100),
            RmObjectKind::Channel,
        )
        .unwrap();
    // Internal lookup retains CrossTenantAccess; guest-facing hides existence.
    assert_eq!(
        table.lookup(TenantId(2), VirtHandle(10)),
        Err(VgspError::CrossTenantAccess)
    );
    assert_eq!(
        table.lookup_guest(TenantId(2), VirtHandle(10)),
        Err(VgspError::HandleNotFound)
    );
    assert_eq!(
        table.remove_guest(TenantId(2), VirtHandle(10)),
        Err(VgspError::HandleNotFound)
    );

    let mut sched = TsgScheduler::new();
    for id in 1..=(MAX_TSGS_PER_TENANT as u32) {
        sched
            .register_tsg(id, TenantId(1), DEFAULT_TIMESLICE_US, 100_000)
            .unwrap();
    }
    assert_eq!(
        sched.register_tsg(100, TenantId(1), DEFAULT_TIMESLICE_US, 100_000),
        Err(VgspError::TenantTsgLimitExceeded)
    );

    // Aggregate quota cap across TSGs of a single tenant.
    let mut sched2 = TsgScheduler::new();
    sched2
        .register_tsg(1, TenantId(9), DEFAULT_TIMESLICE_US, MAX_TENANT_QUOTA_US)
        .unwrap();
    sched2
        .register_tsg(2, TenantId(9), DEFAULT_TIMESLICE_US, MAX_TENANT_QUOTA_US)
        .unwrap();
    const {
        assert!(MAX_TENANT_AGG_QUOTA_US == 2 * MAX_TENANT_QUOTA_US);
    }
    assert_eq!(
        sched2.register_tsg(3, TenantId(9), DEFAULT_TIMESLICE_US, 1),
        Err(VgspError::QuotaExceeded)
    );
}
