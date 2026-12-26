//! Host and Miri unit tests for `elysia-ultra96v2`.

extern crate std;
use std::vec::Vec;

use elysia_fw_tables::fdt::{FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_MAGIC, FDT_PROP};
use elysia_ultra96v2::axi_dma::{
    AtomicRingFence, AxiCacheAttr, AxiDmaDesc, AxiDmaError, AxiDmaRing, RingPhase,
};
use elysia_ultra96v2::board::{
    BoardError, PhysRange, ZU3EG_CSU_BASE, ZU3EG_DDR_END, parse_ultra96v2_fdt,
};
use elysia_ultra96v2::pcap::{
    BitstreamRequest, CSU_DMA_SRC_ADDR_OFF, CSU_DMA_SRC_SIZE_OFF, CSU_SSS_CFG_OFF,
    CSU_SSS_PCAP_DMA_SRC, MockCsuPcap, MockFault, PCAP_CTRL_OFF, PCAP_CTRL_PR_MODE, PCAP_PROG_OFF,
    PcapError, PcapLoader, PcapPhase,
};
use elysia_ultra96v2::silicon_gate::{SiliconStatus, ULTRA96V2_SILICON_GATES, blocked_gate_count};

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u64(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn pad4(buf: &mut Vec<u8>) {
    while !buf.len().is_multiple_of(4) {
        buf.push(0);
    }
}

fn add_string(strings: &mut Vec<u8>, s: &[u8]) -> u32 {
    let off = strings.len() as u32;
    strings.extend_from_slice(s);
    strings.push(0);
    off
}

fn push_begin(s: &mut Vec<u8>, name: &[u8]) {
    push_u32(s, FDT_BEGIN_NODE);
    s.extend_from_slice(name);
    s.push(0);
    pad4(s);
}

fn push_prop(s: &mut Vec<u8>, strings: &mut Vec<u8>, name: &[u8], val: &[u8]) {
    let nameoff = add_string(strings, name);
    push_u32(s, FDT_PROP);
    push_u32(s, val.len() as u32);
    push_u32(s, nameoff);
    s.extend_from_slice(val);
    pad4(s);
}

fn build_ultra96v2_dtb(
    root_compat: &[u8],
    cpu_count: u32,
    mem_base: u64,
    mem_size: u64,
    rsv_entry: Option<(u64, u64)>,
    include_pcap: bool,
) -> Vec<u8> {
    let mut s = Vec::new();
    let mut strings = Vec::new();

    push_begin(&mut s, b"");
    push_prop(&mut s, &mut strings, b"compatible", root_compat);

    push_begin(&mut s, b"cpus");
    for i in 0..cpu_count {
        let name = std::format!("cpu@{i}");
        push_begin(&mut s, name.as_bytes());
        push_u32(&mut s, FDT_END_NODE);
    }
    push_u32(&mut s, FDT_END_NODE);

    push_begin(&mut s, b"memory@0");
    let mut reg = Vec::new();
    push_u64(&mut reg, mem_base);
    push_u64(&mut reg, mem_size);
    push_prop(&mut s, &mut strings, b"reg", &reg);
    push_u32(&mut s, FDT_END_NODE);

    push_begin(&mut s, b"interrupt-controller@f9010000");
    push_prop(&mut s, &mut strings, b"compatible", b"arm,gic-400\0");
    push_u32(&mut s, FDT_END_NODE);

    push_begin(&mut s, b"serial@ff000000");
    push_prop(&mut s, &mut strings, b"compatible", b"cdns,uart-r1p12\0");
    push_u32(&mut s, FDT_END_NODE);

    if include_pcap {
        push_begin(&mut s, b"pcap");
        push_prop(
            &mut s,
            &mut strings,
            b"compatible",
            b"xlnx,zynqmp-pcap-fpga\0",
        );
        push_u32(&mut s, FDT_END_NODE);
    }

    push_u32(&mut s, FDT_END_NODE);
    push_u32(&mut s, FDT_END);

    let mut rsv = Vec::new();
    if let Some((a, sz)) = rsv_entry {
        push_u64(&mut rsv, a);
        push_u64(&mut rsv, sz);
    }
    push_u64(&mut rsv, 0);
    push_u64(&mut rsv, 0);

    let off_mem_rsvmap = 40u32;
    let off_dt_struct = off_mem_rsvmap + rsv.len() as u32;
    let off_dt_strings = off_dt_struct + s.len() as u32;
    let totalsize = off_dt_strings + strings.len() as u32;

    let mut dtb = Vec::with_capacity(totalsize as usize);
    push_u32(&mut dtb, FDT_MAGIC);
    push_u32(&mut dtb, totalsize);
    push_u32(&mut dtb, off_dt_struct);
    push_u32(&mut dtb, off_dt_strings);
    push_u32(&mut dtb, off_mem_rsvmap);
    push_u32(&mut dtb, 17);
    push_u32(&mut dtb, 16);
    push_u32(&mut dtb, 0);
    push_u32(&mut dtb, strings.len() as u32);
    push_u32(&mut dtb, s.len() as u32);
    dtb.extend_from_slice(&rsv);
    dtb.extend_from_slice(&s);
    dtb.extend_from_slice(&strings);
    dtb
}

#[test]
fn fdt_parser_accepts_ultra96v2_and_rejects_invalid_boards() {
    let dtb = build_ultra96v2_dtb(
        b"avnet,ultra96v2\0xlnx,zynqmp\0",
        4,
        0,
        ZU3EG_DDR_END,
        Some((0x1000_0000, 0x0010_0000)),
        true,
    );
    let desc = parse_ultra96v2_fdt(&dtb).expect("valid ultra96v2 dtb");
    assert!(desc.is_ultra96v2);
    assert_eq!(desc.cpu_count, 4);
    assert_eq!(desc.memory.size, ZU3EG_DDR_END);
    assert_eq!(desc.reserved_count, 1);
    assert!(desc.has_pcap_fpga && desc.has_uart && desc.has_gic400);

    // Foreign board rejected.
    let foreign = build_ultra96v2_dtb(b"raspberrypi,4-model-b\0", 4, 0, ZU3EG_DDR_END, None, true);
    assert_eq!(
        parse_ultra96v2_fdt(&foreign),
        Err(BoardError::UnsupportedBoard)
    );

    // Too many CPUs rejected.
    let bad_cpus = build_ultra96v2_dtb(b"avnet,ultra96v2\0", 5, 0, ZU3EG_DDR_END, None, true);
    assert_eq!(
        parse_ultra96v2_fdt(&bad_cpus),
        Err(BoardError::InvalidCpuCount)
    );

    // Reserved range overlapping CSU/PCAP rejected.
    let bad_rsv = build_ultra96v2_dtb(
        b"avnet,ultra96v2\0",
        4,
        0,
        ZU3EG_DDR_END,
        Some((ZU3EG_CSU_BASE, 0x1000)),
        true,
    );
    assert_eq!(
        parse_ultra96v2_fdt(&bad_rsv),
        Err(BoardError::InvalidReservedRange)
    );

    // Memory exceeding 2 GiB LPDDR4 rejected.
    let bad_mem = build_ultra96v2_dtb(
        b"avnet,ultra96v2\0",
        4,
        0,
        ZU3EG_DDR_END + 0x1000,
        None,
        true,
    );
    assert_eq!(
        parse_ultra96v2_fdt(&bad_mem),
        Err(BoardError::InvalidMemoryRange)
    );

    // Missing PCAP peripheral rejected.
    let no_pcap = build_ultra96v2_dtb(b"avnet,ultra96v2\0", 4, 0, ZU3EG_DDR_END, None, false);
    assert_eq!(
        parse_ultra96v2_fdt(&no_pcap),
        Err(BoardError::MissingPeripheral)
    );
}

#[test]
fn pcap_loader_enforces_decoupler_order_bounds_rollback_and_faults() {
    let reserved = [PhysRange {
        base: 0x1000_0000,
        size: 0x0010_0000,
    }];
    let req = BitstreamRequest {
        is_partial: false,
        src_addr: 0x0100_0000,
        byte_len: 4096,
        monotonic_rev: 2,
        prev_rev: 1,
        ring_quiesced: true,
    };

    let mut loader = PcapLoader::new(MockCsuPcap::new(MockFault::None), 1, 8);
    // Coupled bridge must reject.
    assert_eq!(
        loader.load_bitstream(req, &reserved),
        Err(PcapError::BridgeNotDecoupled)
    );
    assert!(loader.backend().trace().is_empty());

    // Decouple and run happy-path full load.
    loader.decouple();
    loader.load_bitstream(req, &reserved).expect("full load");
    assert_eq!(loader.phase(), PcapPhase::Ready);
    assert_eq!(loader.current_rev(), 2);
    assert_eq!(loader.backend().last_dma_addr(), 0x0100_0000);
    assert_eq!(loader.backend().last_dma_words(), 1024);

    // Verify UG1085 ordering: SSS_CFG routed before PCAP_PROG and DMA size.
    let trace = loader.backend().trace();
    let sss_pos = trace
        .iter()
        .position(|r| r.is_write && r.offset == CSU_SSS_CFG_OFF && r.value == CSU_SSS_PCAP_DMA_SRC)
        .expect("sss write");
    let prog_pos = trace
        .iter()
        .position(|r| r.is_write && r.offset == PCAP_PROG_OFF)
        .expect("pcap prog write");
    let dma_addr_pos = trace
        .iter()
        .position(|r| r.is_write && r.offset == CSU_DMA_SRC_ADDR_OFF)
        .expect("dma addr write");
    let dma_sz_pos = trace
        .iter()
        .position(|r| r.is_write && r.offset == CSU_DMA_SRC_SIZE_OFF)
        .expect("dma size write");
    assert!(sss_pos < prog_pos && prog_pos < dma_addr_pos && dma_addr_pos < dma_sz_pos);

    // Replay/rollback rejected.
    assert_eq!(
        loader.load_bitstream(req, &reserved),
        Err(PcapError::RollbackRejected)
    );

    // Reserved-memory overlap rejected.
    let overlap_req = BitstreamRequest {
        src_addr: 0x1000_0000,
        monotonic_rev: 3,
        prev_rev: 2,
        ..req
    };
    assert_eq!(
        loader.load_bitstream(overlap_req, &reserved),
        Err(PcapError::InvalidDmaBuffer)
    );

    // Partial reconfiguration sets PR_MODE and succeeds.
    let pr_req = BitstreamRequest {
        is_partial: true,
        monotonic_rev: 3,
        prev_rev: 2,
        ..req
    };
    loader.load_bitstream(pr_req, &reserved).expect("pr load");
    assert!(
        loader
            .backend()
            .trace()
            .iter()
            .any(|r| r.is_write && r.offset == PCAP_CTRL_OFF && r.value == PCAP_CTRL_PR_MODE)
    );

    // Fault injection: poisoned MMIO read and timeouts enter Faulted state.
    for (fault, expected) in [
        (MockFault::PoisonPcapStatus, PcapError::MmioPoisoned),
        (MockFault::PoisonDmaStatus, PcapError::MmioPoisoned),
        (MockFault::StallPlInit, PcapError::Timeout),
        (MockFault::StallDmaDone, PcapError::Timeout),
        (MockFault::StallPlDone, PcapError::Timeout),
    ] {
        let mut fl = PcapLoader::new(MockCsuPcap::new(fault), 0, 4);
        fl.decouple();
        assert_eq!(
            fl.load_bitstream(
                BitstreamRequest {
                    monotonic_rev: 1,
                    prev_rev: 0,
                    ..req
                },
                &reserved
            ),
            Err(expected)
        );
        assert_eq!(fl.phase(), PcapPhase::Faulted);
        assert_eq!(fl.recouple(), Err(PcapError::Faulted));
        fl.reset_fault().expect("reset while decoupled");
        assert_eq!(fl.phase(), PcapPhase::Decoupled);
    }
}

#[test]
fn axi_dma_ring_enforces_coherency_poison_and_revoke_before_free() {
    let fence = AtomicRingFence::new(5);
    let mut ring: AxiDmaRing<4> = AxiDmaRing::new(5);
    let reserved = [PhysRange {
        base: 0x1000_0000,
        size: 0x0010_0000,
    }];

    let base_desc = AxiDmaDesc {
        next_desc: 0x0200_0000,
        buf_addr: 0x0201_0000,
        buf_len: 4096,
        control: 0x0C00_0000,
        status: 0,
        cache_attr: AxiCacheAttr::AcpCoherent,
        epoch: 0,
    };

    // Non-coherent HP descriptor without cache maintenance rejected.
    let hp_dirty = AxiDmaDesc {
        cache_attr: AxiCacheAttr::HpNonCoherent {
            cache_maint_done: false,
        },
        ..base_desc
    };
    assert_eq!(
        ring.submit(hp_dirty, &fence, &reserved),
        Err(AxiDmaError::CacheMaintRequired)
    );

    // Reserved range rejected.
    let bad_buf = AxiDmaDesc {
        buf_addr: 0x1000_0040,
        ..base_desc
    };
    assert_eq!(
        ring.submit(bad_buf, &fence, &reserved),
        Err(AxiDmaError::InvalidAddress)
    );

    // Submit ACP coherent descriptor, verify wire roundtrip.
    let slot = ring.submit(base_desc, &fence, &reserved).expect("submit");
    assert_eq!(slot, 0);
    assert_eq!(ring.len(), 1);
    let encoded = AxiDmaDesc {
        epoch: 5,
        ..base_desc
    }
    .encode_le();
    assert_eq!(AxiDmaDesc::decode_le(&encoded).epoch, 5);

    // Revoking while descriptor is in flight forbids buffer reclaim until drained.
    fence.revoke();
    assert!(!fence.can_reclaim_buffers());
    assert_eq!(
        ring.submit(base_desc, &fence, &reserved),
        Err(AxiDmaError::FenceRevokedOrStale)
    );

    let done = ring.complete(0x8000_1000, &fence).expect("complete");
    assert_eq!(done.status, 0x8000_1000);
    assert_eq!(fence.snapshot(), (RingPhase::Revoked, 5, 0));
    assert!(fence.can_reclaim_buffers());

    // MMIO poison on completion revokes fence automatically.
    let fence2 = AtomicRingFence::new(9);
    let mut ring2: AxiDmaRing<2> = AxiDmaRing::new(9);
    ring2.submit(base_desc, &fence2, &reserved).expect("submit");
    assert_eq!(
        ring2.complete(0xFFFF_FFFF, &fence2),
        Err(AxiDmaError::MmioPoisoned)
    );
    assert!(fence2.can_reclaim_buffers());
}

#[test]
fn silicon_gates_are_honestly_hardware_blocked() {
    assert_eq!(blocked_gate_count(), 6);
    for gate in ULTRA96V2_SILICON_GATES {
        assert_eq!(gate.status, SiliconStatus::HardwareBlocked);
        assert!(!gate.prerequisite.is_empty());
    }
}
