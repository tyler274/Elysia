use elysia_virtio_vsock::{
    AtomicVsockLatch, MAX_VSOCK_PKT_BYTES, VMADDR_CID_HOST, VSOCK_OP_REQUEST, VSOCK_OP_RW,
    VSOCK_TYPE_STREAM, VsockCreditState, VsockError, VsockHdr, VsockRing,
};

#[test]
fn vsock_header_roundtrip_and_guards() {
    let rw = VsockHdr {
        src_cid: VMADDR_CID_HOST,
        dst_cid: 3,
        src_port: 5000,
        dst_port: 6000,
        len: 128,
        sock_type: VSOCK_TYPE_STREAM,
        op: VSOCK_OP_RW,
        flags: 0,
        buf_alloc: 65_536,
        fwd_cnt: 64,
    };
    let enc = rw.encode().unwrap();
    assert_eq!(VsockHdr::decode(&enc).unwrap(), rw);

    let mut bad_ctrl = rw;
    bad_ctrl.op = VSOCK_OP_REQUEST;
    assert_eq!(bad_ctrl.encode(), Err(VsockError::MalformedHeader));

    let mut too_big = rw;
    too_big.len = MAX_VSOCK_PKT_BYTES + 1;
    assert_eq!(too_big.encode(), Err(VsockError::PacketTooLarge));
}

#[test]
fn vsock_credit_and_ring_bounds() {
    let mut cred = VsockCreditState::new(4096);
    cred.apply_peer_credit(1024, 0);
    assert_eq!(cred.peer_free_space(), 1024);
    assert!(cred.reserve_tx(512).is_ok());
    assert_eq!(cred.peer_free_space(), 512);
    assert_eq!(cred.reserve_tx(513), Err(VsockError::NoCredit));
    cred.apply_peer_credit(1024, 512);
    assert_eq!(cred.peer_free_space(), 1024);
    cred.record_rx_forwarded(256);
    assert_eq!(cred.fwd_cnt, 256);

    assert_eq!(VsockRing::new(6), Err(VsockError::InvalidRingSize));
    let mut ring = VsockRing::new(4).unwrap();
    assert_eq!(ring.pop_avail(5), Err(VsockError::RingOverflow));
    assert_eq!(ring.pop_avail(1).unwrap(), 0);
    assert_eq!(ring.push_used().unwrap(), 0);
    assert_eq!(ring.push_used(), Err(VsockError::RingOverflow));
}

#[test]
fn vsock_latch_absorbs_fault() {
    let latch = AtomicVsockLatch::new();
    assert_eq!(latch.activate().unwrap(), 1);
    assert_eq!(latch.fault(), 2);
    assert!(latch.is_faulted());
    assert_eq!(latch.activate(), Err(VsockError::Faulted));
}
