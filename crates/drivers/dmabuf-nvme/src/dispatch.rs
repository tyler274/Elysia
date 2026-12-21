//! Zero-`alloc` NVMe `dma-buf` P2P controller dispatch registry and quarantine
//! coordinator.

use crate::acs_iommu::{
    AcsPortState, AmdViDomainState, P2pRouteDecision, PciBdf, QuarantineRegistry,
    evaluate_p2p_route,
};
use crate::container_scope::{
    ContainerCdiGrant, ScmRightsTransfer, validate_scm_rights_p2p_transfer,
};
use crate::p2p_fsm::{DmaBufIoCtx, NvmeDmaBufList, ReqDmabufToken};
use crate::uapi::{
    DmaDirection, DmabufError, SgEntry, decode_regbuf_desc, validate_dmabuf_regbuf_desc,
};

/// Maximum NVMe controllers tracked in the zero-`alloc` P2P dispatch table.
pub const MAX_NVME_CONTROLLERS: usize = 8;

/// Read-only status snapshot of the NVMe `dma-buf` P2P dispatch subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvmeDmabufSnapshot {
    /// Number of live attached NVMe controllers registered for P2P dispatch.
    pub controller_count: usize,
    /// Number of controllers permanently marked dead/removed.
    pub dead_controllers: usize,
}

struct ControllerEntry {
    bdf: PciBdf,
    ctxs: NvmeDmaBufList,
}

/// Zero-`alloc` dispatch registry binding PCIe NVMe controllers to
/// [`NvmeDmaBufList`] state machines and a [`QuarantineRegistry`].
pub struct NvmeDmabufDispatch {
    controllers: [Option<ControllerEntry>; MAX_NVME_CONTROLLERS],
    quarantine: QuarantineRegistry,
}

impl Default for NvmeDmabufDispatch {
    fn default() -> Self {
        Self::new()
    }
}

impl NvmeDmabufDispatch {
    /// Creates an empty dormant dispatch table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            controllers: [const { None }; MAX_NVME_CONTROLLERS],
            quarantine: QuarantineRegistry::new(),
        }
    }

    /// Registers an attached NVMe controller's PCIe BDF for P2P `dma-buf` dispatch.
    pub fn register_controller(&mut self, bdf: PciBdf) -> Result<usize, DmabufError> {
        if let Some(idx) = self.find_index(bdf) {
            return Ok(idx);
        }
        for (idx, slot) in self.controllers.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(ControllerEntry {
                    bdf,
                    ctxs: NvmeDmaBufList::new(),
                });
                return Ok(idx);
            }
        }
        Err(DmabufError::NoMem)
    }

    /// Marks an attached NVMe controller dead on removal and returns the number
    /// of in-flight `REQ_DMABUF` references that must still drain.
    pub fn remove_controller(&mut self, bdf: PciBdf) -> Result<u32, DmabufError> {
        let Some(entry) = self.find_mut(bdf) else {
            return Err(DmabufError::NoDev);
        };
        Ok(entry.ctxs.remove_device())
    }

    /// Quarantines a PCIe function after an `AMD-Vi` `IO_PAGE_FAULT` or ACS violation.
    pub fn quarantine_bdf(&mut self, bdf: PciBdf) -> Result<(), DmabufError> {
        self.quarantine.quarantine(bdf)
    }

    /// Clears quarantine for `bdf` after a privileged FLR/bus reset.
    pub fn clear_quarantine(&mut self, bdf: PciBdf) {
        self.quarantine.clear(bdf);
    }

    /// Evaluates whether direct GPU <-> NVMe P2P DMA between `src` and `dst`
    /// is permitted, automatically factoring in the quarantine registry.
    #[must_use]
    pub fn evaluate_route(
        &self,
        src: PciBdf,
        dst: PciBdf,
        path_ports: &[AcsPortState],
        mut iommu: AmdViDomainState,
    ) -> P2pRouteDecision {
        if self.quarantine.is_quarantined(src) || self.quarantine.is_quarantined(dst) {
            iommu.fault_quarantined = true;
        }
        evaluate_p2p_route(src, dst, path_ports, iommu)
    }

    /// Decodes and validates a raw 80-byte Linux `v7.4` `io_uring_regbuf_desc`,
    /// registers a P2P slot on `controller_bdf`, and maps `sg_table`.
    pub fn register_and_map_regbuf(
        &mut self,
        controller_bdf: PciBdf,
        owner_container_id: u64,
        raw_desc: &[u8],
        sg_table: &[SgEntry],
        dir: DmaDirection,
    ) -> Result<(usize, u64), DmabufError> {
        if self.quarantine.is_quarantined(controller_bdf) {
            return Err(DmabufError::NoDev);
        }
        let desc = decode_regbuf_desc(raw_desc)?;
        validate_dmabuf_regbuf_desc(&desc)?;
        let Some(entry) = self.find_mut(controller_bdf) else {
            return Err(DmabufError::NoDev);
        };
        let mut ctx = DmaBufIoCtx::new(owner_container_id, desc.size, dir);
        let generation = ctx.create_map(sg_table)?;
        let slot_id = entry.ctxs.register(ctx)?;
        Ok((slot_id, generation))
    }

    /// Acquires a validated `REQ_DMABUF` handle for an in-flight NVMe request.
    pub fn acquire_req(
        &mut self,
        controller_bdf: PciBdf,
        slot_id: usize,
        import_flags: u32,
        offset: u64,
        len: u64,
    ) -> Result<ReqDmabufToken, DmabufError> {
        if self.quarantine.is_quarantined(controller_bdf) {
            return Err(DmabufError::NoDev);
        }
        let Some(entry) = self.find_mut(controller_bdf) else {
            return Err(DmabufError::NoDev);
        };
        let Some(ctx) = entry.ctxs.get_mut(slot_id) else {
            return Err(DmabufError::Invalid);
        };
        ctx.acquire_req(slot_id, import_flags, offset, len)
    }

    /// Releases a previously acquired `REQ_DMABUF` handle.
    pub fn release_req(
        &mut self,
        controller_bdf: PciBdf,
        tok: ReqDmabufToken,
    ) -> Result<bool, DmabufError> {
        let Some(entry) = self.find_mut(controller_bdf) else {
            return Err(DmabufError::NoDev);
        };
        let Some(ctx) = entry.ctxs.get_mut(tok.ctx_id) else {
            return Err(DmabufError::Invalid);
        };
        ctx.release_req(tok)
    }

    /// Handles exporter `invalidate_mappings` for a registered slot.
    pub fn invalidate_slot(
        &mut self,
        controller_bdf: PciBdf,
        slot_id: usize,
    ) -> Result<bool, DmabufError> {
        let Some(entry) = self.find_mut(controller_bdf) else {
            return Err(DmabufError::NoDev);
        };
        let Some(ctx) = entry.ctxs.get_mut(slot_id) else {
            return Err(DmabufError::Invalid);
        };
        ctx.invalidate_mappings()
    }

    /// Authorizes an `SCM_RIGHTS` `dma-buf` transfer using live ACS/IOMMU/quarantine state.
    pub fn validate_scm_rights_transfer(
        &self,
        sender: &ContainerCdiGrant,
        receiver: &ContainerCdiGrant,
        xfer: &ScmRightsTransfer,
        path_ports: &[AcsPortState],
        iommu: AmdViDomainState,
    ) -> Result<(), DmabufError> {
        let route = self.evaluate_route(xfer.src_gpu, xfer.target_nvme, path_ports, iommu);
        validate_scm_rights_p2p_transfer(sender, receiver, xfer, route)
    }

    /// Returns a read-only telemetry snapshot of the dispatch table.
    #[must_use]
    pub fn snapshot(&self) -> NvmeDmabufSnapshot {
        let mut controller_count = 0usize;
        let mut dead_controllers = 0usize;
        for entry in self.controllers.iter().flatten() {
            controller_count += 1;
            if entry.ctxs.is_dead() {
                dead_controllers += 1;
            }
        }
        NvmeDmabufSnapshot {
            controller_count,
            dead_controllers,
        }
    }

    fn find_index(&self, bdf: PciBdf) -> Option<usize> {
        self.controllers
            .iter()
            .position(|slot| matches!(slot, Some(e) if e.bdf == bdf))
    }

    fn find_mut(&mut self, bdf: PciBdf) -> Option<&mut ControllerEntry> {
        self.controllers.iter_mut().find_map(|slot| match slot {
            Some(e) if e.bdf == bdf => Some(e),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acs_iommu::{ACS_SAFE_DIRECT_P2P_MASK, PCI_ACS_SV, PCI_ACS_TB};
    use crate::uapi::{
        IO_REGBUF_IMPORT_ALLOW_DMABUF, IO_REGBUF_TYPE_DMABUF, IO_URING_REGBUF_DESC_SIZE,
    };

    #[test]
    fn dispatch_lifecycle_and_quarantine() {
        let mut disp = NvmeDmabufDispatch::new();
        let gpu = PciBdf::new(0, 1, 0, 0).unwrap();
        let nvme = PciBdf::new(0, 4, 0, 0).unwrap();

        let mut raw = [0u8; IO_URING_REGBUF_DESC_SIZE];
        raw[0..4].copy_from_slice(&IO_REGBUF_TYPE_DMABUF.to_le_bytes());
        raw[8..16].copy_from_slice(&(8192u64).to_le_bytes());
        raw[24..28].copy_from_slice(&3i32.to_le_bytes());
        raw[28..32].copy_from_slice(&4i32.to_le_bytes());
        let sg = [SgEntry {
            dma_addr: 0x1000_0000,
            len: 8192,
        }];
        assert_eq!(
            disp.register_and_map_regbuf(nvme, 1, &raw, &sg, DmaDirection::Bidirectional),
            Err(DmabufError::NoDev)
        );

        assert_eq!(disp.register_controller(nvme), Ok(0));
        let (slot, generation) = disp
            .register_and_map_regbuf(nvme, 1, &raw, &sg, DmaDirection::Bidirectional)
            .unwrap();
        assert_eq!(generation, 1);

        // Old draft flag (1 << 0) must fail closed against Linux v7.4 (1 << 1).
        assert_eq!(
            disp.acquire_req(nvme, slot, 1 << 0, 0, 4096),
            Err(DmabufError::Invalid)
        );
        let tok = disp
            .acquire_req(nvme, slot, IO_REGBUF_IMPORT_ALLOW_DMABUF, 0, 4096)
            .unwrap();
        assert_eq!(disp.invalidate_slot(nvme, slot), Ok(false));
        assert_eq!(disp.release_req(nvme, tok), Ok(true));

        let good_port = AcsPortState {
            acs_present: true,
            cap: ACS_SAFE_DIRECT_P2P_MASK,
            ctrl: ACS_SAFE_DIRECT_P2P_MASK,
        };
        let safe_iommu = AmdViDomainState {
            iommu_present: true,
            passthrough: false,
            dma_remapping: true,
            int_remapping: true,
            fault_quarantined: false,
            same_domain: true,
        };
        assert_eq!(
            disp.evaluate_route(gpu, nvme, &[good_port], safe_iommu),
            P2pRouteDecision::AllowDirectP2p
        );
        disp.quarantine_bdf(nvme).unwrap();
        assert_eq!(
            disp.evaluate_route(gpu, nvme, &[good_port], safe_iommu),
            P2pRouteDecision::QuarantineDenied
        );
        assert_eq!(
            disp.register_and_map_regbuf(nvme, 1, &raw, &sg, DmaDirection::Bidirectional),
            Err(DmabufError::NoDev)
        );
        disp.clear_quarantine(nvme);
        let weak_port = AcsPortState {
            acs_present: true,
            cap: PCI_ACS_SV | PCI_ACS_TB,
            ctrl: PCI_ACS_SV | PCI_ACS_TB,
        };
        assert_eq!(
            disp.evaluate_route(gpu, nvme, &[weak_port], safe_iommu),
            P2pRouteDecision::ForceHostBounce
        );
        assert_eq!(disp.remove_controller(nvme), Ok(0));
        assert_eq!(disp.snapshot().dead_controllers, 1);
    }
}
