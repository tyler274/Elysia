//! Zero-`kani::assume` bounded model-checking proofs for `gds_llm` (`DAB-1094`, `DAB-1081`).

use crate::acs_iommu::{ACS_SAFE_DIRECT_P2P_MASK, AcsPortState, AmdViDomainState, PciBdf};
use crate::gds_llm::{
    GdsStreamError, StorageBusKind, StreamAdmissionPolicy, StreamPayloadKind, TopologyDescriptor,
    TransportBenchSample, TransportClass, classify_transport,
};

#[kani::proof]
fn kani_usb_uasp_never_routes_pcie_p2p() {
    let gpu_bar: bool = kani::any();
    let staging: bool = kani::any();
    let passthrough: bool = kani::any();
    let quarantined: bool = kani::any();
    let src = PciBdf {
        domain: 0,
        bus: 1,
        dev: 0,
        func: 0,
    };
    let dst = PciBdf {
        domain: 0,
        bus: 2,
        dev: 0,
        func: 0,
    };
    let ports = [AcsPortState {
        acs_present: true,
        cap: ACS_SAFE_DIRECT_P2P_MASK,
        ctrl: ACS_SAFE_DIRECT_P2P_MASK,
    }];
    let iommu = AmdViDomainState {
        iommu_present: true,
        passthrough,
        dma_remapping: true,
        int_remapping: true,
        fault_quarantined: quarantined,
        same_domain: true,
    };
    let cls = classify_transport(
        src,
        dst,
        &ports,
        iommu,
        TopologyDescriptor {
            storage_bus: StorageBusKind::UsbXhciUaspBridge,
            gpu_bar_p2p_capable: gpu_bar,
            pinned_staging_available: staging,
        },
    );
    assert_ne!(cls, TransportClass::PcieP2p);
}

#[kani::proof]
fn kani_quarantine_or_passthrough_always_denied() {
    let iommu_present: bool = kani::any();
    let passthrough: bool = kani::any();
    let dma_remapping: bool = kani::any();
    let fault_quarantined: bool = kani::any();
    let same_domain: bool = kani::any();
    let src = PciBdf {
        domain: 0,
        bus: 1,
        dev: 0,
        func: 0,
    };
    let dst = PciBdf {
        domain: 0,
        bus: 2,
        dev: 0,
        func: 0,
    };
    let ports = [AcsPortState {
        acs_present: true,
        cap: ACS_SAFE_DIRECT_P2P_MASK,
        ctrl: ACS_SAFE_DIRECT_P2P_MASK,
    }];
    let iommu = AmdViDomainState {
        iommu_present,
        passthrough,
        dma_remapping,
        int_remapping: true,
        fault_quarantined,
        same_domain,
    };
    let cls = classify_transport(
        src,
        dst,
        &ports,
        iommu,
        TopologyDescriptor {
            storage_bus: StorageBusKind::PcieNvmeDirect,
            gpu_bar_p2p_capable: true,
            pinned_staging_available: true,
        },
    );
    if !iommu_present || passthrough || !dma_remapping || fault_quarantined {
        assert_eq!(cls, TransportClass::Denied);
    } else {
        assert_eq!(cls, TransportClass::PcieP2p);
    }
}

#[kani::proof]
fn kani_arc_critical_backpressure_blocks_alloc() {
    let arc_used: u64 = kani::any();
    let len_bytes: u64 = kani::any();
    let is_write_snap: bool = kani::any();
    let policy = StreamAdmissionPolicy {
        max_inflight_bytes: 16 * 1024 * 1024,
        max_pinned_bytes: 32 * 1024 * 1024,
        arc_high_watermark_bytes: 1000,
        arc_critical_watermark_bytes: 2000,
    };
    let res = policy.admit(
        StreamPayloadKind::DenseWeights,
        len_bytes,
        0,
        0,
        arc_used,
        is_write_snap,
    );
    if is_write_snap {
        assert_eq!(res, Err(GdsStreamError::CowSnapshotProtected));
    } else if len_bytes == 0 || !len_bytes.is_multiple_of(4096) {
        assert!(res.is_err());
    } else if arc_used >= 2000 || arc_used >= 1000 {
        assert_eq!(res, Err(GdsStreamError::Backpressure));
    }
}

#[kani::proof]
fn kani_bench_throughput_overflow_free() {
    let bytes: u64 = kani::any();
    let elapsed_ns: u64 = kani::any();
    let sample = TransportBenchSample {
        transport: TransportClass::PcieP2p,
        bytes_transferred: bytes,
        elapsed_ns,
        ttft_ns: 0,
        host_copies: 0,
        backpressure_events: 0,
    };
    let out = sample.throughput_mbps();
    if elapsed_ns == 0 {
        assert!(out.is_none());
    }
}
