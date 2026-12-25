//! GPUDirect Storage (`DMA-NVMe <-> GPU P2P`) LLM weight, MoE expert layer, and
//! paged KV-cache streaming contracts, transport capability classifier, ZFS CoW
//! pin/unpin lease fence with bounded ARC backpressure, and differential
//! benchmark report schema (`DAB-1094`, `DAB-1081`).
//!
//! Zero `unsafe` code. No hardcoded personal device serial numbers.

#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};

use crate::acs_iommu::{
    AcsPortState, AmdViDomainState, P2pRouteDecision, PciBdf, evaluate_p2p_route,
};
use crate::uapi::{DmabufError, NVME_CTRL_PAGE_SIZE};

/// Maximum concurrent active pin leases tracked by [`AtomicGdsPinFence`].
pub const MAX_GDS_PINS: u32 = 1024;

/// Maximum inflight `cuFile` streaming slots tracked in one context.
pub const MAX_STREAM_SLOTS: usize = 32;

/// Flag indicating ZFS scrub or reclaim has fenced the mapping.
const FLAG_SCRUB_RECLAIM: u32 = 1 << 0;
/// Flag indicating caller cancelled in-flight DMA.
const FLAG_DMA_CANCELLED: u32 = 1 << 1;
/// Flag guaranteeing the drain/unmap callback fires strictly once.
const FLAG_DRAINED: u32 = 1 << 2;

/// Physical storage interconnect class feeding the transport classifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StorageBusKind {
    /// Direct PCIe M.2 / U.2 / AIC NVMe endpoint.
    PcieNvmeDirect,
    /// USB xHCI / UASP bridge enclosure (for example 10 Gbps `RTL9210B-CG` class).
    UsbXhciUaspBridge,
    /// Paravirtualized block device (no PCIe peer BAR).
    VirtualBlock,
    /// Unclassified or unrecognized bus topology.
    Unknown,
}

/// Selected data-plane transport class for LLM weight/KV streaming.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TransportClass {
    /// Zero-copy PCIe NVMe <-> GPU peer-to-peer DMA.
    PcieP2p = 0,
    /// Pinned host-staged DMA fallback for USB xHCI/UASP bridges.
    UsbUaspStaged = 1,
    /// Fail-safe CPU-staged bounce path.
    CpuStaged = 2,
    /// Hard-denied by ACS / `AMD-Vi` quarantine, passthrough, or isolation failure.
    Denied = 3,
}

/// Topology metadata supplied to [`classify_transport`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopologyDescriptor {
    /// Storage controller interconnect class.
    pub storage_bus: StorageBusKind,
    /// Whether the target GPU exposes a P2P-accessible BAR region.
    pub gpu_bar_p2p_capable: bool,
    /// Whether the USB/bridge path supports pinned host staging buffers.
    pub pinned_staging_available: bool,
}

/// Classifies the highest-performing safe transport without weakening PCIe ACS
/// or `AMD-Vi` quarantine checks.
///
/// Rules:
/// - Any `QuarantineDenied` result from [`evaluate_p2p_route`] always yields
///   [`TransportClass::Denied`].
/// - [`StorageBusKind::UsbXhciUaspBridge`] never selects [`TransportClass::PcieP2p`];
///   it routes to [`TransportClass::UsbUaspStaged`] when pinned staging is available,
///   otherwise [`TransportClass::CpuStaged`].
/// - [`TransportClass::PcieP2p`] requires [`StorageBusKind::PcieNvmeDirect`],
///   `gpu_bar_p2p_capable == true`, and [`P2pRouteDecision::AllowDirectP2p`].
#[must_use]
pub const fn classify_transport(
    src: PciBdf,
    dst: PciBdf,
    path_ports: &[AcsPortState],
    iommu: AmdViDomainState,
    topology: TopologyDescriptor,
) -> TransportClass {
    let route = evaluate_p2p_route(src, dst, path_ports, iommu);
    match route {
        P2pRouteDecision::QuarantineDenied => TransportClass::Denied,
        P2pRouteDecision::ForceHostBounce => match topology.storage_bus {
            StorageBusKind::UsbXhciUaspBridge if topology.pinned_staging_available => {
                TransportClass::UsbUaspStaged
            }
            _ => TransportClass::CpuStaged,
        },
        P2pRouteDecision::AllowDirectP2p => match topology.storage_bus {
            StorageBusKind::PcieNvmeDirect if topology.gpu_bar_p2p_capable => {
                TransportClass::PcieP2p
            }
            StorageBusKind::UsbXhciUaspBridge if topology.pinned_staging_available => {
                TransportClass::UsbUaspStaged
            }
            _ => TransportClass::CpuStaged,
        },
    }
}

/// LLM streaming payload category driving backpressure priority.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamPayloadKind {
    /// Static dense transformer weight shard.
    DenseWeights,
    /// Dynamically routed MoE expert layer slice.
    MoeExpertLayer,
    /// Active inference paged KV-cache block.
    PagedKvCache,
}

/// Lifecycle phase of a pure-safe `cuFile`-compatible streaming handle.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CuFileStreamPhase {
    /// Handle initialized but no buffer registered.
    Idle = 0,
    /// Backing buffer and transport class registered.
    Registered = 1,
    /// Pages pinned under an active ZFS CoW lease.
    Pinned = 2,
    /// DMA transfer actively in flight.
    InFlight = 3,
    /// Transfer completed cleanly (still awaiting unpin/release).
    Completed = 4,
    /// Transfer cancelled (awaiting guaranteed unpin/drain).
    Cancelled = 5,
    /// Fully unpinned and drained; terminal state.
    Released = 6,
}

/// Errors returned by the `cuFile`-compatible streaming state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GdsStreamError {
    /// Underlying `dmabuf-nvme` validation or permission error.
    Dmabuf(DmabufError),
    /// Invalid state-machine transition.
    InvalidPhase,
    /// Transport denied by ACS / `AMD-Vi` quarantine policy.
    TransportDenied,
    /// ZFS ARC or pin watermark backpressure prevented new allocation.
    Backpressure,
    /// Pin lease table or counter saturated.
    PinLimitExceeded,
    /// Attempted to write directly to a CoW snapshotted extent.
    CowSnapshotProtected,
}

/// Bounded memory-pressure policy preventing ZFS ARC/swap deadlock during eviction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamAdmissionPolicy {
    /// Hard ceiling on total in-flight bytes.
    pub max_inflight_bytes: u64,
    /// Hard ceiling on total pinned GDS bytes.
    pub max_pinned_bytes: u64,
    /// ARC watermark above which weight/MoE prefetches are throttled.
    pub arc_high_watermark_bytes: u64,
    /// Critical ARC watermark above which all new allocations fail closed with backpressure.
    pub arc_critical_watermark_bytes: u64,
}

impl StreamAdmissionPolicy {
    /// Validates policy ordering (`high <= critical`).
    pub const fn validate(self) -> Result<Self, GdsStreamError> {
        if self.max_inflight_bytes == 0
            || self.max_pinned_bytes == 0
            || self.arc_high_watermark_bytes > self.arc_critical_watermark_bytes
        {
            return Err(GdsStreamError::Dmabuf(DmabufError::Invalid));
        }
        Ok(self)
    }

    /// Evaluates whether a new streaming transfer may pin and enter flight.
    ///
    /// Release, unpin, and cancel paths bypass admission so eviction can always
    /// make forward progress without deadlock.
    pub const fn admit(
        self,
        payload: StreamPayloadKind,
        len_bytes: u64,
        current_inflight_bytes: u64,
        current_pinned_bytes: u64,
        arc_used_bytes: u64,
        is_write_to_snapshot: bool,
    ) -> Result<(), GdsStreamError> {
        if is_write_to_snapshot {
            return Err(GdsStreamError::CowSnapshotProtected);
        }
        if len_bytes == 0 || !len_bytes.is_multiple_of(NVME_CTRL_PAGE_SIZE) {
            return Err(GdsStreamError::Dmabuf(DmabufError::Invalid));
        }
        if arc_used_bytes >= self.arc_critical_watermark_bytes {
            return Err(GdsStreamError::Backpressure);
        }
        if arc_used_bytes >= self.arc_high_watermark_bytes
            && !matches!(payload, StreamPayloadKind::PagedKvCache)
        {
            return Err(GdsStreamError::Backpressure);
        }
        let Some(next_inflight) = current_inflight_bytes.checked_add(len_bytes) else {
            return Err(GdsStreamError::Dmabuf(DmabufError::Overflow));
        };
        let Some(next_pinned) = current_pinned_bytes.checked_add(len_bytes) else {
            return Err(GdsStreamError::Dmabuf(DmabufError::Overflow));
        };
        if next_inflight > self.max_inflight_bytes || next_pinned > self.max_pinned_bytes {
            return Err(GdsStreamError::Backpressure);
        }
        Ok(())
    }
}

/// Pure-safe `cuFile`-compatible streaming handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CuFileStreamHandle {
    phase: CuFileStreamPhase,
    transport: TransportClass,
    payload: StreamPayloadKind,
    len_bytes: u64,
    cow_snapshotted: bool,
}

impl CuFileStreamHandle {
    /// Creates an unregistered handle for `payload`.
    pub const fn new(payload: StreamPayloadKind) -> Self {
        Self {
            phase: CuFileStreamPhase::Idle,
            transport: TransportClass::Denied,
            payload,
            len_bytes: 0,
            cow_snapshotted: false,
        }
    }

    /// Current lifecycle phase.
    #[inline]
    pub const fn phase(self) -> CuFileStreamPhase {
        self.phase
    }

    /// Selected transport class.
    #[inline]
    pub const fn transport(self) -> TransportClass {
        self.transport
    }

    /// Registers buffer length, CoW snapshot flag, and classified transport.
    pub const fn register(
        &mut self,
        transport: TransportClass,
        len_bytes: u64,
        cow_snapshotted: bool,
    ) -> Result<(), GdsStreamError> {
        if !matches!(self.phase, CuFileStreamPhase::Idle) {
            return Err(GdsStreamError::InvalidPhase);
        }
        if matches!(transport, TransportClass::Denied) {
            return Err(GdsStreamError::TransportDenied);
        }
        if len_bytes == 0 || !len_bytes.is_multiple_of(NVME_CTRL_PAGE_SIZE) {
            return Err(GdsStreamError::Dmabuf(DmabufError::Invalid));
        }
        self.transport = transport;
        self.len_bytes = len_bytes;
        self.cow_snapshotted = cow_snapshotted;
        self.phase = CuFileStreamPhase::Registered;
        Ok(())
    }

    /// Pins pages under ZFS CoW lease after passing [`StreamAdmissionPolicy::admit`].
    pub const fn pin(
        &mut self,
        policy: StreamAdmissionPolicy,
        current_inflight_bytes: u64,
        current_pinned_bytes: u64,
        arc_used_bytes: u64,
        is_write: bool,
    ) -> Result<(), GdsStreamError> {
        if !matches!(self.phase, CuFileStreamPhase::Registered) {
            return Err(GdsStreamError::InvalidPhase);
        }
        match policy.admit(
            self.payload,
            self.len_bytes,
            current_inflight_bytes,
            current_pinned_bytes,
            arc_used_bytes,
            is_write && self.cow_snapshotted,
        ) {
            Ok(()) => {
                self.phase = CuFileStreamPhase::Pinned;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Marks the DMA submission in flight.
    pub const fn submit(&mut self) -> Result<(), GdsStreamError> {
        if !matches!(self.phase, CuFileStreamPhase::Pinned) {
            return Err(GdsStreamError::InvalidPhase);
        }
        self.phase = CuFileStreamPhase::InFlight;
        Ok(())
    }

    /// Marks an in-flight transfer complete.
    pub const fn complete(&mut self) -> Result<(), GdsStreamError> {
        if !matches!(self.phase, CuFileStreamPhase::InFlight) {
            return Err(GdsStreamError::InvalidPhase);
        }
        self.phase = CuFileStreamPhase::Completed;
        Ok(())
    }

    /// Cancels a pinned or in-flight transfer (always permitted under pressure).
    pub const fn cancel(&mut self) -> Result<(), GdsStreamError> {
        match self.phase {
            CuFileStreamPhase::Pinned | CuFileStreamPhase::InFlight => {
                self.phase = CuFileStreamPhase::Cancelled;
                Ok(())
            }
            _ => Err(GdsStreamError::InvalidPhase),
        }
    }

    /// Unpins and releases a completed, cancelled, or registered-never-pinned handle.
    pub const fn release(&mut self) -> Result<(), GdsStreamError> {
        match self.phase {
            CuFileStreamPhase::Registered
            | CuFileStreamPhase::Pinned
            | CuFileStreamPhase::Completed
            | CuFileStreamPhase::Cancelled => {
                self.phase = CuFileStreamPhase::Released;
                Ok(())
            }
            _ => Err(GdsStreamError::InvalidPhase),
        }
    }
}

/// Lock-free single-word fence synchronizing active GDS DMA pins against
/// concurrent ZFS scrub/reclaim and DMA cancellation.
///
/// Packs `(active_pins: u32, flags: u32)` into one `AtomicU64`.
/// Guarantees the drain/unmap edge fires **exactly once** and blocks any new
/// pin acquisition once scrub/reclaim or cancellation starts.
pub struct AtomicGdsPinFence {
    state: AtomicU64,
}

impl AtomicGdsPinFence {
    /// Creates an open fence with `0` active pins and no flags set.
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Attempts to acquire one DMA pin lease.
    ///
    /// Fails closed once scrub/reclaim or DMA cancel has begun, or at [`MAX_GDS_PINS`].
    pub fn try_pin(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let pins = (cur >> 32) as u32;
            let flags = cur as u32;
            if (flags & (FLAG_SCRUB_RECLAIM | FLAG_DMA_CANCELLED | FLAG_DRAINED)) != 0 {
                return false;
            }
            if pins >= MAX_GDS_PINS {
                return false;
            }
            let next = (u64::from(pins + 1) << 32) | u64::from(flags);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Releases one previously acquired pin lease.
    ///
    /// Returns `true` strictly once if this release drops the last pin while
    /// fenced for scrub/reclaim or cancellation.
    pub fn unpin_and_check_drain(&self) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let pins = (cur >> 32) as u32;
            let flags = cur as u32;
            if pins == 0 {
                return false;
            }
            let next_pins = pins - 1;
            let fenced = (flags & (FLAG_SCRUB_RECLAIM | FLAG_DMA_CANCELLED)) != 0;
            let fire_drain = next_pins == 0 && fenced && (flags & FLAG_DRAINED) == 0;
            let next_flags = if fire_drain {
                flags | FLAG_DRAINED
            } else {
                flags
            };
            let next = (u64::from(next_pins) << 32) | u64::from(next_flags);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return fire_drain,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Fences the mapping for ZFS scrub/reclaim.
    ///
    /// Returns `true` strictly once if no pins remain and drain has not yet fired.
    pub fn begin_scrub_reclaim_and_check_drain(&self) -> bool {
        self.set_fence_flag(FLAG_SCRUB_RECLAIM)
    }

    /// Fences the mapping due to DMA cancellation.
    ///
    /// Returns `true` strictly once if no pins remain and drain has not yet fired.
    pub fn cancel_dma_and_check_drain(&self) -> bool {
        self.set_fence_flag(FLAG_DMA_CANCELLED)
    }

    fn set_fence_flag(&self, bit: u32) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let pins = (cur >> 32) as u32;
            let flags = cur as u32;
            let with_bit = flags | bit;
            let fire_drain = pins == 0 && (with_bit & FLAG_DRAINED) == 0;
            let next_flags = if fire_drain {
                with_bit | FLAG_DRAINED
            } else {
                with_bit
            };
            let next = (u64::from(pins) << 32) | u64::from(next_flags);
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return fire_drain,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Returns the number of currently active DMA pins.
    pub fn active_pins(&self) -> u32 {
        (self.state.load(Ordering::Acquire) >> 32) as u32
    }

    /// Returns `true` once the drain edge has fired.
    pub fn is_drained(&self) -> bool {
        ((self.state.load(Ordering::Acquire) as u32) & FLAG_DRAINED) != 0
    }
}

impl Default for AtomicGdsPinFence {
    fn default() -> Self {
        Self::new()
    }
}

/// Measured latency, TTFT, and copy-count sample for one transport class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransportBenchSample {
    /// Transport class measured.
    pub transport: TransportClass,
    /// Total payload bytes transferred.
    pub bytes_transferred: u64,
    /// Total transfer wall-clock duration (ns).
    pub elapsed_ns: u64,
    /// Time to first token observed after streaming started (ns).
    pub ttft_ns: u64,
    /// Number of host RAM bounce copies performed (`0` for true P2P).
    pub host_copies: u32,
    /// Number of ARC/pin backpressure events observed.
    pub backpressure_events: u32,
}

impl TransportBenchSample {
    /// Computes throughput in decimal MB/s (`bytes * 1000 / elapsed_ns`), returning
    /// `None` when `elapsed_ns == 0` or the quotient overflows `u64`.
    #[must_use]
    pub const fn throughput_mbps(self) -> Option<u64> {
        if self.elapsed_ns == 0 {
            return None;
        }
        let num = (self.bytes_transferred as u128) * 1000u128;
        let q = num / (self.elapsed_ns as u128);
        if q > u64::MAX as u128 {
            None
        } else {
            Some(q as u64)
        }
    }
}

/// Differential comparison schema contrasting `PcieP2p`, `UsbUaspStaged`, and `CpuStaged`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GdsBenchComparison {
    /// Measured PCIe zero-copy P2P baseline.
    pub pcie_p2p: TransportBenchSample,
    /// Measured USB xHCI/UASP pinned-staged fallback.
    pub usb_uasp_staged: TransportBenchSample,
    /// Measured CPU-staged bounce baseline.
    pub cpu_staged: TransportBenchSample,
    /// Throughput ratio `PcieP2p / UsbUaspStaged * 100`.
    pub p2p_vs_uasp_x100: u64,
    /// Throughput ratio `PcieP2p / CpuStaged * 100`.
    pub p2p_vs_cpu_x100: u64,
    /// Signed TTFT delta `usb_uasp_staged.ttft_ns - pcie_p2p.ttft_ns` (ns).
    pub ttft_delta_p2p_vs_uasp_ns: i128,
    /// Signed TTFT delta `cpu_staged.ttft_ns - pcie_p2p.ttft_ns` (ns).
    pub ttft_delta_p2p_vs_cpu_ns: i128,
    /// `true` iff `PcieP2p` performed zero host copies while both staged paths copied.
    pub zero_copy_advantage: bool,
}

/// Builds a validated differential benchmark comparison from three samples.
pub fn compare_transport_samples(
    pcie_p2p: TransportBenchSample,
    usb_uasp_staged: TransportBenchSample,
    cpu_staged: TransportBenchSample,
) -> Option<GdsBenchComparison> {
    if pcie_p2p.transport != TransportClass::PcieP2p
        || usb_uasp_staged.transport != TransportClass::UsbUaspStaged
        || cpu_staged.transport != TransportClass::CpuStaged
    {
        return None;
    }
    let tp_p2p = pcie_p2p.throughput_mbps()?;
    let tp_uasp = usb_uasp_staged.throughput_mbps()?;
    let tp_cpu = cpu_staged.throughput_mbps()?;
    if tp_uasp == 0 || tp_cpu == 0 {
        return None;
    }
    let p2p_vs_uasp_x100 =
        ((tp_p2p as u128) * 100u128 / (tp_uasp as u128)).min(u64::MAX as u128) as u64;
    let p2p_vs_cpu_x100 =
        ((tp_p2p as u128) * 100u128 / (tp_cpu as u128)).min(u64::MAX as u128) as u64;
    Some(GdsBenchComparison {
        pcie_p2p,
        usb_uasp_staged,
        cpu_staged,
        p2p_vs_uasp_x100,
        p2p_vs_cpu_x100,
        ttft_delta_p2p_vs_uasp_ns: (usb_uasp_staged.ttft_ns as i128) - (pcie_p2p.ttft_ns as i128),
        ttft_delta_p2p_vs_cpu_ns: (cpu_staged.ttft_ns as i128) - (pcie_p2p.ttft_ns as i128),
        zero_copy_advantage: pcie_p2p.host_copies == 0
            && usb_uasp_staged.host_copies > 0
            && cpu_staged.host_copies > 0,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::acs_iommu::ACS_SAFE_DIRECT_P2P_MASK;

    fn safe_iommu() -> AmdViDomainState {
        AmdViDomainState {
            iommu_present: true,
            passthrough: false,
            dma_remapping: true,
            int_remapping: true,
            fault_quarantined: false,
            same_domain: true,
        }
    }

    fn safe_port() -> AcsPortState {
        AcsPortState {
            acs_present: true,
            cap: ACS_SAFE_DIRECT_P2P_MASK,
            ctrl: ACS_SAFE_DIRECT_P2P_MASK,
        }
    }

    #[test]
    fn transport_classifier_routes_pcie_p2p_usb_uasp_and_denies_quarantine() {
        let src = PciBdf::new(0, 1, 0, 0).unwrap();
        let dst = PciBdf::new(0, 2, 0, 0).unwrap();
        let ports = [safe_port()];

        assert_eq!(
            classify_transport(
                src,
                dst,
                &ports,
                safe_iommu(),
                TopologyDescriptor {
                    storage_bus: StorageBusKind::PcieNvmeDirect,
                    gpu_bar_p2p_capable: true,
                    pinned_staging_available: true,
                },
            ),
            TransportClass::PcieP2p
        );
        // USB xHCI/UASP bridge (e.g. 10 Gbps RTL9210B-CG class) falls back to staged DMA.
        assert_eq!(
            classify_transport(
                src,
                dst,
                &ports,
                safe_iommu(),
                TopologyDescriptor {
                    storage_bus: StorageBusKind::UsbXhciUaspBridge,
                    gpu_bar_p2p_capable: true,
                    pinned_staging_available: true,
                },
            ),
            TransportClass::UsbUaspStaged
        );
        let mut quarantined = safe_iommu();
        quarantined.fault_quarantined = true;
        assert_eq!(
            classify_transport(
                src,
                dst,
                &ports,
                quarantined,
                TopologyDescriptor {
                    storage_bus: StorageBusKind::PcieNvmeDirect,
                    gpu_bar_p2p_capable: true,
                    pinned_staging_available: true,
                },
            ),
            TransportClass::Denied
        );
    }

    #[test]
    fn cufile_stream_enforces_backpressure_and_cow_protection() {
        let policy = StreamAdmissionPolicy {
            max_inflight_bytes: 16 * 1024 * 1024,
            max_pinned_bytes: 32 * 1024 * 1024,
            arc_high_watermark_bytes: 100,
            arc_critical_watermark_bytes: 200,
        }
        .validate()
        .unwrap();

        let mut h = CuFileStreamHandle::new(StreamPayloadKind::MoeExpertLayer);
        h.register(TransportClass::PcieP2p, 4096, true).unwrap();
        // Write to snapshot fails closed.
        assert_eq!(
            h.pin(policy, 0, 0, 50, true),
            Err(GdsStreamError::CowSnapshotProtected)
        );
        // High watermark throttles MoE prefetch.
        assert_eq!(
            h.pin(policy, 0, 0, 120, false),
            Err(GdsStreamError::Backpressure)
        );
        // Read under nominal ARC succeeds and completes cleanly.
        h.pin(policy, 0, 0, 50, false).unwrap();
        h.submit().unwrap();
        h.complete().unwrap();
        h.release().unwrap();
        assert_eq!(h.phase(), CuFileStreamPhase::Released);
    }

    #[test]
    fn differential_benchmark_comparison_computes_ratios() {
        let p2p = TransportBenchSample {
            transport: TransportClass::PcieP2p,
            bytes_transferred: 1_000_000_000,
            elapsed_ns: 200_000_000,
            ttft_ns: 15_000_000,
            host_copies: 0,
            backpressure_events: 0,
        };
        let uasp = TransportBenchSample {
            transport: TransportClass::UsbUaspStaged,
            bytes_transferred: 1_000_000_000,
            elapsed_ns: 1_000_000_000,
            ttft_ns: 80_000_000,
            host_copies: 1,
            backpressure_events: 2,
        };
        let cpu = TransportBenchSample {
            transport: TransportClass::CpuStaged,
            bytes_transferred: 1_000_000_000,
            elapsed_ns: 500_000_000,
            ttft_ns: 45_000_000,
            host_copies: 2,
            backpressure_events: 1,
        };
        let cmp = compare_transport_samples(p2p, uasp, cpu).unwrap();
        assert_eq!(cmp.p2p_vs_uasp_x100, 500);
        assert_eq!(cmp.p2p_vs_cpu_x100, 250);
        assert_eq!(cmp.ttft_delta_p2p_vs_uasp_ns, 65_000_000);
        assert!(cmp.zero_copy_advantage);
    }

    #[test]
    fn gds_pin_fence_drains_once() {
        let fence = AtomicGdsPinFence::new();
        assert!(fence.try_pin());
        assert_eq!(fence.active_pins(), 1);
        assert!(!fence.begin_scrub_reclaim_and_check_drain());
        assert!(!fence.try_pin());
        assert!(fence.unpin_and_check_drain());
        assert!(fence.is_drained());
        assert!(!fence.cancel_dma_and_check_drain());
    }
}
