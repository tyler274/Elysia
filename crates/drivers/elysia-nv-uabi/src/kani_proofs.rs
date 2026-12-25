//! Zero-`kani::assume` Kani verification harnesses for `elysia-nv-uabi`.

use crate::capabilities::{
    ApiDomain, ApiVersion, CAP_CUDA_FP4_TENSOR, CAP_DLSS_FRAME_GEN, CAP_DLSS_MULTI_FRAME_GEN,
    CAP_VK_EXTERNAL_MEMORY_FD, CAP_VK_TIMELINE_SEMAPHORE, CapabilityNegotiator, CapabilityRequest,
    GpuArchGen, GpuCapabilityProfile, KNOWN_CAP_MASK, check_prerequisites,
};
use crate::dev_nodes::{MAX_NV_GPUS, NvDevNode, NvDeviceTable, NvProcNode};
use crate::ioctl_abi::{
    IoctlDir, MAX_IOC_SIZE, MAX_NV_IOCTL_PAYLOAD, NV_IOCTL_MAGIC, NvIoctlHeader, expected_magic,
    validate_ioctl_envelope,
};

#[kani::proof]
fn uabi_dev_node_minor_bounds_and_gpu_unique() {
    let idx: u8 = kani::any();
    let mut tbl: NvDeviceTable<2> = NvDeviceTable::new();
    match tbl.register_gpu(idx) {
        Ok(node) => {
            assert!(idx < MAX_NV_GPUS);
            assert_eq!(node, NvDevNode::Gpu(idx));
            assert_eq!(node.static_minor(), Some(idx as u32));
            assert!(tbl.register_gpu(idx).is_err());
            assert_eq!(tbl.open_gpu(idx), Ok(1));
            assert!(tbl.unregister_gpu(idx).is_err());
            assert_eq!(tbl.close_gpu(idx), Ok(0));
            assert!(tbl.unregister_gpu(idx).is_ok());
        }
        Err(_) => {
            assert!(idx >= MAX_NV_GPUS);
        }
    }
}

#[kani::proof]
fn uabi_proc_node_read_only_rejects_write() {
    let is_root: bool = kani::any();
    let in_video: bool = kani::any();
    let node = match kani::any::<u8>() & 3 {
        0 => NvProcNode::Version,
        1 => NvProcNode::Params,
        2 => NvProcNode::GpuInfo(0),
        _ => NvProcNode::MigCapabilities,
    };
    assert!(!node.allows_unprivileged_write());
    assert!(!node.check_access(is_root, in_video, true));
}

#[kani::proof]
fn uabi_ioc_encode_decode_round_trip() {
    let dir_bits: u8 = kani::any();
    let magic: u8 = kani::any();
    let nr: u8 = kani::any();
    let size: u16 = kani::any();
    let dir = match dir_bits & 3 {
        1 => IoctlDir::Write,
        2 => IoctlDir::Read,
        3 => IoctlDir::ReadWrite,
        _ => IoctlDir::None,
    };
    let hdr = NvIoctlHeader {
        dir,
        magic,
        nr,
        size,
    };
    if size <= MAX_IOC_SIZE {
        let raw = hdr.encode().unwrap();
        assert_eq!(NvIoctlHeader::decode(raw), hdr);
    } else {
        assert!(hdr.encode().is_none());
    }
}

#[kani::proof]
fn uabi_ioctl_envelope_rejects_overflow_and_cross_node() {
    let node = match kani::any::<u8>() & 3 {
        0 => NvDevNode::Control,
        1 => NvDevNode::Gpu(0),
        2 => NvDevNode::Uvm,
        _ => NvDevNode::Modeset,
    };
    let raw_cmd: u32 = kani::any();
    let buf_len: usize = kani::any();
    if let Ok(val) = validate_ioctl_envelope(node, raw_cmd, buf_len) {
        assert_eq!(val.header.magic, expected_magic(node));
        assert_eq!(val.payload_len, buf_len);
        assert!(val.payload_len <= MAX_NV_IOCTL_PAYLOAD);
        assert_eq!(val.header.size as usize, buf_len);
    } else {
        let hdr = NvIoctlHeader::decode(raw_cmd);
        let invalid = hdr.magic != expected_magic(node)
            || hdr.size as usize > MAX_NV_IOCTL_PAYLOAD
            || buf_len > MAX_NV_IOCTL_PAYLOAD
            || hdr.size as usize != buf_len
            || (matches!(hdr.dir, IoctlDir::None) && hdr.size != 0)
            || (!matches!(hdr.dir, IoctlDir::None) && hdr.size == 0);
        assert!(invalid);
    }
    let _ = NV_IOCTL_MAGIC;
}

#[kani::proof]
fn uabi_capability_negotiation_subset_and_no_unknown_bits() {
    let req_caps: u64 = kani::any();
    let v = ApiVersion {
        major: 1,
        minor: 3,
        patch: 0,
    };
    let profile = GpuCapabilityProfile {
        arch: GpuArchGen::Blackwell,
        advertised_caps: CAP_VK_TIMELINE_SEMAPHORE
            | CAP_VK_EXTERNAL_MEMORY_FD
            | CAP_DLSS_FRAME_GEN
            | CAP_DLSS_MULTI_FRAME_GEN
            | CAP_CUDA_FP4_TENSOR,
        min_version: v,
        max_version: v,
    };
    let mut neg = CapabilityNegotiator::new();
    assert!(neg.probe(profile).is_ok());
    let req = CapabilityRequest {
        domain: ApiDomain::Dlss,
        requested_version: v,
        requested_caps: req_caps,
    };
    if let Ok(agreed) = neg.negotiate(req) {
        assert_eq!(agreed, req_caps);
        assert_eq!(agreed & !KNOWN_CAP_MASK, 0);
        assert_eq!(agreed & !profile.advertised_caps, 0);
        assert!(neg.lock().is_ok());
    }
}

#[kani::proof]
fn uabi_dlss_mfg_and_fp4_require_blackwell() {
    let arch = match kani::any::<u8>() % 5 {
        0 => GpuArchGen::Unknown,
        1 => GpuArchGen::Turing,
        2 => GpuArchGen::Ampere,
        3 => GpuArchGen::Ada,
        _ => GpuArchGen::Blackwell,
    };
    let base = CAP_VK_TIMELINE_SEMAPHORE | CAP_VK_EXTERNAL_MEMORY_FD | CAP_DLSS_FRAME_GEN;
    if check_prerequisites(arch, base | CAP_DLSS_MULTI_FRAME_GEN) {
        assert_eq!(arch, GpuArchGen::Blackwell);
    }
    if check_prerequisites(arch, CAP_CUDA_FP4_TENSOR) {
        assert_eq!(arch, GpuArchGen::Blackwell);
    }
}
