//! Integration tests for `elysia-vgsp`.

use vgsp::{
    AtomicVgspLatch, DEFAULT_TIMESLICE_US, DeniedCategory, MAX_HANG_TIMEOUT_US,
    MAX_RPC_PAYLOAD_BYTES, MAX_TIMESLICE_US, MIN_TIMESLICE_US, PhysHandle, RPC_FLAG_EVENT,
    RPC_FLAG_REQUEST, RPC_HEADER_BYTES, RmObjectKind, RpcClass, RpcDecision, RpcHeader,
    TenantHandleTable, TenantId, TsgScheduler, TsgState, VGSP_RPC_VERSION, VgspError, VirtHandle,
    authorize_rpc_frame, classify_rpc_command, encode_rpc_frame, is_rpc_command_allowed,
    parse_rpc_frame,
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
    assert_eq!(latch.latch_fault(), (3, 2, true));
    assert_eq!(latch.register_tenant(), (3, 3, true));
    assert_eq!(latch.advance_epoch(), (4, 3, true));
    assert!(latch.is_faulted());
}
