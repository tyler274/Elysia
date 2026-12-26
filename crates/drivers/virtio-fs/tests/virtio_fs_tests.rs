use elysia_virtio_fs::{
    AtomicQueueLatch, FUSE_IN_HEADER_LEN, FUSE_OUT_HEADER_LEN, FUSE_READ, FuseInHeader,
    FuseOutHeader, MAX_FUSE_PAYLOAD_BYTES, SplitVirtqueue, VIRTQ_DESC_F_INDIRECT,
    VIRTQ_DESC_F_NEXT, VirtioFsError, VirtqDesc, validate_fs_tag,
};

#[test]
fn virtqueue_ring_and_chain_invariants() {
    assert_eq!(SplitVirtqueue::new(0), Err(VirtioFsError::InvalidQueueSize));
    assert_eq!(SplitVirtqueue::new(3), Err(VirtioFsError::InvalidQueueSize));
    let mut q = SplitVirtqueue::new(4).unwrap();
    assert_eq!(q.pending_avail(5), Err(VirtioFsError::RingOverflow));
    assert_eq!(q.pop_avail(0), Err(VirtioFsError::RingOverflow));
    assert_eq!(q.pop_avail(2).unwrap(), 0);
    assert_eq!(q.push_used().unwrap(), 0);

    let ok_table = [
        VirtqDesc {
            addr: 0x1000,
            len: 64,
            flags: VIRTQ_DESC_F_NEXT,
            next: 1,
        },
        VirtqDesc {
            addr: 0x2000,
            len: 64,
            flags: 0,
            next: 0,
        },
        VirtqDesc::default(),
        VirtqDesc::default(),
    ];
    assert_eq!(q.validate_chain(&ok_table, 0, 0x1_0000).unwrap(), 2);
    assert_eq!(
        q.validate_chain(&ok_table, 0, 0x1500),
        Err(VirtioFsError::GpaOutOfRange)
    );

    let cycle_table = [
        VirtqDesc {
            addr: 0x1000,
            len: 16,
            flags: VIRTQ_DESC_F_NEXT,
            next: 0,
        },
        VirtqDesc::default(),
        VirtqDesc::default(),
        VirtqDesc::default(),
    ];
    assert_eq!(
        q.validate_chain(&cycle_table, 0, 0x1_0000),
        Err(VirtioFsError::DescriptorCycle)
    );

    let indirect_table = [
        VirtqDesc {
            addr: 0x1000,
            len: 16,
            flags: VIRTQ_DESC_F_INDIRECT,
            next: 0,
        },
        VirtqDesc::default(),
        VirtqDesc::default(),
        VirtqDesc::default(),
    ];
    assert_eq!(
        q.validate_chain(&indirect_table, 0, 0x1_0000),
        Err(VirtioFsError::UnsupportedIndirect)
    );
}

#[test]
fn fuse_headers_and_tag_validation() {
    assert!(validate_fs_tag(b"host-share").is_ok());
    assert_eq!(validate_fs_tag(b""), Err(VirtioFsError::InvalidTag));
    assert_eq!(validate_fs_tag(b"a/b"), Err(VirtioFsError::InvalidTag));
    assert_eq!(validate_fs_tag(&[b'x'; 37]), Err(VirtioFsError::InvalidTag));

    let in_hdr = FuseInHeader {
        len: FUSE_IN_HEADER_LEN as u32 + 64,
        opcode: FUSE_READ,
        unique: 99,
        nodeid: 1,
        uid: 1000,
        gid: 1000,
        pid: 77,
        padding: 0,
    };
    let enc = in_hdr.encode().unwrap();
    assert_eq!(FuseInHeader::decode(&enc).unwrap(), in_hdr);

    let mut bad_pad = enc;
    bad_pad[39] = 1;
    assert_eq!(
        FuseInHeader::decode(&bad_pad),
        Err(VirtioFsError::MalformedHeader)
    );

    let out_hdr = FuseOutHeader {
        len: FUSE_OUT_HEADER_LEN as u32 + 64,
        error: -2,
        unique: 99,
    };
    let oenc = out_hdr.encode().unwrap();
    assert_eq!(FuseOutHeader::decode(&oenc).unwrap(), out_hdr);

    let bad_len = FuseOutHeader {
        len: FUSE_OUT_HEADER_LEN as u32 + MAX_FUSE_PAYLOAD_BYTES + 1,
        error: 0,
        unique: 1,
    };
    assert_eq!(bad_len.encode(), Err(VirtioFsError::InvalidLength));
}

#[test]
fn queue_latch_absorbing_fault() {
    let latch = AtomicQueueLatch::new();
    assert!(!latch.is_live());
    assert_eq!(latch.activate().unwrap(), 1);
    assert!(latch.is_live());
    assert_eq!(latch.fault(), 2);
    assert!(latch.is_faulted());
    assert!(!latch.is_live());
    assert_eq!(latch.activate(), Err(VirtioFsError::QueueFaulted));
}
