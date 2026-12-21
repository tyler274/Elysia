//! PCIe Access Control Services (`ACS`) and `AMD-Vi` IOMMU isolation /
//! quarantine policy for `dma-buf` <-> `nvme-pci` P2P DMA.
//!
//! Register offsets and bitmasks match Linux `v7.4` `include/uapi/linux/pci_regs.h:738,1018-1028`.

use crate::uapi::DmabufError;

/// `PCI_EXT_CAP_ID_ACS` (`include/uapi/linux/pci_regs.h:738`).
pub const PCI_EXT_CAP_ID_ACS: u16 = 0x000D;
/// `PCI_ACS_CAP` register offset.
pub const PCI_ACS_CAP: u16 = 0x04;
/// `PCI_ACS_CTRL` register offset.
pub const PCI_ACS_CTRL: u16 = 0x06;

/// `PCI_ACS_SV`: Source Validation.
pub const PCI_ACS_SV: u16 = 0x0001;
/// `PCI_ACS_TB`: Translation Blocking.
pub const PCI_ACS_TB: u16 = 0x0002;
/// `PCI_ACS_RR`: P2P Request Redirect.
pub const PCI_ACS_RR: u16 = 0x0004;
/// `PCI_ACS_CR`: P2P Completion Redirect.
pub const PCI_ACS_CR: u16 = 0x0008;
/// `PCI_ACS_UF`: Upstream Forwarding.
pub const PCI_ACS_UF: u16 = 0x0010;
/// `PCI_ACS_EC`: P2P Egress Control.
pub const PCI_ACS_EC: u16 = 0x0020;
/// `PCI_ACS_DT`: Direct Translated P2P.
pub const PCI_ACS_DT: u16 = 0x0040;

/// Minimum ACS control mask required for safe isolated peer-to-peer DMA when
/// traversing a PCIe switch/root port: `SV | TB | DT`.
pub const ACS_SAFE_DIRECT_P2P_MASK: u16 = PCI_ACS_SV | PCI_ACS_TB | PCI_ACS_DT;
/// Redirect mask (`RR | CR | UF`): requests detour upward through the root complex.
pub const ACS_REDIRECT_MASK: u16 = PCI_ACS_RR | PCI_ACS_CR | PCI_ACS_UF;

/// Maximum quarantined PCIe functions tracked in the zero-`alloc` registry.
pub const MAX_QUARANTINED_BDFS: usize = 32;

/// PCIe segment:bus:device.function address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PciBdf {
    /// PCI domain/segment (`0..=u16::MAX`).
    pub domain: u16,
    /// Bus (`0..=255`).
    pub bus: u8,
    /// Device (`0..=31`).
    pub dev: u8,
    /// Function (`0..=7`).
    pub func: u8,
}

impl PciBdf {
    /// Constructs a validated BDF (`dev < 32`, `func < 8`).
    pub const fn new(domain: u16, bus: u8, dev: u8, func: u8) -> Result<Self, DmabufError> {
        if dev >= 32 || func >= 8 {
            return Err(DmabufError::Invalid);
        }
        Ok(Self {
            domain,
            bus,
            dev,
            func,
        })
    }
}

/// ACS capability and control snapshot of a PCIe root/switch port along a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcsPortState {
    /// Whether the port advertises `PCI_EXT_CAP_ID_ACS`.
    pub acs_present: bool,
    /// Raw `PCI_ACS_CAP` value.
    pub cap: u16,
    /// Raw `PCI_ACS_CTRL` value.
    pub ctrl: u16,
}

impl AcsPortState {
    /// Returns `true` if effective control bits satisfy `mask` (cannot claim a
    /// control bit not supported in `cap` or without `acs_present`).
    #[must_use]
    pub const fn has_enabled(self, mask: u16) -> bool {
        self.acs_present && ((self.cap & self.ctrl & mask) == mask)
    }
}

/// `AMD-Vi` IOMMU domain security snapshot governing P2P DMA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmdViDomainState {
    /// Whether `AMD-Vi` hardware IOMMU is present and active.
    pub iommu_present: bool,
    /// Whether `iommu.passthrough=1` bypasses DMA translation (**must fail closed**).
    pub passthrough: bool,
    /// Whether DMA remapping (page tables) is enforced.
    pub dma_remapping: bool,
    /// Whether interrupt remapping is enabled.
    pub int_remapping: bool,
    /// Whether either endpoint has been fault-quarantined due to `IO_PAGE_FAULT`.
    pub fault_quarantined: bool,
    /// Whether `src` and `dst` are inside the same trusted isolation domain.
    pub same_domain: bool,
}

/// Fail-closed P2P DMA routing decision.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum P2pRouteDecision {
    /// Direct GPU <-> NVMe P2P DMA allowed under active `AMD-Vi` translation.
    AllowDirectP2p = 0,
    /// Direct P2P disallowed; software/host-bounce path required within domain.
    ForceHostBounce = 1,
    /// Hard-denied: IOMMU fault quarantine, passthrough, missing ACS, or
    /// cross-domain isolation failure.
    QuarantineDenied = 2,
}

/// Evaluates whether direct PCIe P2P DMA between `src` and `dst` over
/// `path_ports` is permitted under Elysia's fail-closed ACS / `AMD-Vi` policy.
///
/// Rules:
/// 1. Missing `AMD-Vi`, `passthrough == true`, `!dma_remapping`, or
///    `fault_quarantined == true` => [`P2pRouteDecision::QuarantineDenied`].
/// 2. Empty `path_ports` (unknown topology) => [`P2pRouteDecision::QuarantineDenied`].
/// 3. Any port lacking ACS or `SV | TB` => `QuarantineDenied` if cross-domain,
///    else `ForceHostBounce`.
/// 4. If `RR | CR | UF` redirect is active without `DT` (Direct Translated P2P)
///    => `ForceHostBounce` (detours through host root complex).
/// 5. Otherwise => [`P2pRouteDecision::AllowDirectP2p`].
#[must_use]
pub const fn evaluate_p2p_route(
    src: PciBdf,
    dst: PciBdf,
    path_ports: &[AcsPortState],
    iommu: AmdViDomainState,
) -> P2pRouteDecision {
    if !iommu.iommu_present
        || iommu.passthrough
        || !iommu.dma_remapping
        || iommu.fault_quarantined
        || src.dev >= 32
        || src.func >= 8
        || dst.dev >= 32
        || dst.func >= 8
    {
        return P2pRouteDecision::QuarantineDenied;
    }
    if path_ports.is_empty() {
        return P2pRouteDecision::QuarantineDenied;
    }

    let mut need_bounce = false;
    let mut i = 0;
    while i < path_ports.len() {
        let port = path_ports[i];
        if !port.has_enabled(PCI_ACS_SV | PCI_ACS_TB) {
            if !iommu.same_domain {
                return P2pRouteDecision::QuarantineDenied;
            }
            need_bounce = true;
        }
        if !port.has_enabled(ACS_SAFE_DIRECT_P2P_MASK) {
            if (port.cap & port.ctrl & ACS_REDIRECT_MASK) != 0 {
                need_bounce = true;
            } else if !iommu.same_domain {
                return P2pRouteDecision::QuarantineDenied;
            } else {
                need_bounce = true;
            }
        }
        i += 1;
    }

    if need_bounce {
        P2pRouteDecision::ForceHostBounce
    } else {
        P2pRouteDecision::AllowDirectP2p
    }
}

/// Zero-`alloc` quarantine registry for PCIe functions that raised an `AMD-Vi`
/// `IO_PAGE_FAULT` or ACS violation.
#[derive(Debug)]
pub struct QuarantineRegistry {
    entries: [Option<PciBdf>; MAX_QUARANTINED_BDFS],
}

impl Default for QuarantineRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl QuarantineRegistry {
    /// Creates an empty quarantine registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_QUARANTINED_BDFS],
        }
    }

    /// Quarantines `bdf` (idempotent). Returns `NoMem` if the registry is full.
    pub fn quarantine(&mut self, bdf: PciBdf) -> Result<(), DmabufError> {
        if self.is_quarantined(bdf) {
            return Ok(());
        }
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(bdf);
                return Ok(());
            }
        }
        Err(DmabufError::NoMem)
    }

    /// Returns `true` if `bdf` is currently quarantined.
    #[must_use]
    pub fn is_quarantined(&self, bdf: PciBdf) -> bool {
        self.entries.contains(&Some(bdf))
    }

    /// Removes `bdf` from quarantine after privileged bus/FLR reset.
    pub fn clear(&mut self, bdf: PciBdf) {
        for slot in &mut self.entries {
            if *slot == Some(bdf) {
                *slot = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acs_and_amdvi_enforce_fail_closed_p2p_policy() {
        let gpu = PciBdf::new(0, 1, 0, 0).unwrap();
        let nvme = PciBdf::new(0, 4, 0, 0).unwrap();
        let good_port = AcsPortState {
            acs_present: true,
            cap: ACS_SAFE_DIRECT_P2P_MASK | ACS_REDIRECT_MASK,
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
            evaluate_p2p_route(gpu, nvme, &[good_port], safe_iommu),
            P2pRouteDecision::AllowDirectP2p
        );

        let mut pt = safe_iommu;
        pt.passthrough = true;
        assert_eq!(
            evaluate_p2p_route(gpu, nvme, &[good_port], pt),
            P2pRouteDecision::QuarantineDenied
        );

        let redirect_port = AcsPortState {
            acs_present: true,
            cap: ACS_SAFE_DIRECT_P2P_MASK | ACS_REDIRECT_MASK,
            ctrl: PCI_ACS_SV | PCI_ACS_TB | PCI_ACS_RR | PCI_ACS_CR,
        };
        assert_eq!(
            evaluate_p2p_route(gpu, nvme, &[redirect_port], safe_iommu),
            P2pRouteDecision::ForceHostBounce
        );

        let no_acs = AcsPortState {
            acs_present: false,
            cap: 0,
            ctrl: 0,
        };
        let mut cross = safe_iommu;
        cross.same_domain = false;
        assert_eq!(
            evaluate_p2p_route(gpu, nvme, &[no_acs], cross),
            P2pRouteDecision::QuarantineDenied
        );
    }

    #[test]
    fn quarantine_registry_tracks_and_clears_bdfs() {
        let bdf = PciBdf::new(0, 4, 0, 0).unwrap();
        let mut reg = QuarantineRegistry::new();
        assert!(!reg.is_quarantined(bdf));
        reg.quarantine(bdf).unwrap();
        reg.quarantine(bdf).unwrap(); // idempotent
        assert!(reg.is_quarantined(bdf));
        reg.clear(bdf);
        assert!(!reg.is_quarantined(bdf));
    }
}
