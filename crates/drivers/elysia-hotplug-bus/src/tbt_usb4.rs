//! Thunderbolt / USB4 domain tunnel teardown ordering (`DAB-1429`, `M23.2`).
//!
//! Enforces strict teardown ordering: dependent `PCIe`, `DisplayPort`, and
//! `USB3` tunnels must be torn down (or latched `Poisoned` on `0xFFFF_FFFF`
//! surprise removal) before the `HostInterface` domain router can be released
//! for IOMMU revocation.

use alloc::vec::Vec;

use crate::pcie_slot::is_surprise_removed_u32;

/// Maximum number of active tunnels tracked per Thunderbolt/USB4 domain.
pub const MAX_TBT_TUNNELS: usize = 32;

/// Tunnel transport type inside a Thunderbolt/USB4 fabric.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelKind {
    /// PCIe data tunnel.
    Pcie,
    /// DisplayPort video/audio tunnel.
    DisplayPort,
    /// USB3 SuperSpeed tunnel.
    Usb3,
    /// Root Host Interface (NHI) control tunnel (must tear down last).
    HostInterface,
}

/// Lifecycle state of a single Thunderbolt/USB4 tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TunnelState {
    /// Tunnel inactive / unallocated.
    Down,
    /// Tunnel actively carrying traffic.
    Active,
    /// Tunnel draining in-flight packets.
    Draining,
    /// Tunnel cleanly torn down.
    TornDown,
    /// Router read returned `0xFFFF_FFFF` poison; tunnel permanently fenced.
    Poisoned,
}

/// Error returned on illegal tunnel teardown ordering or capacity breaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TbtError {
    /// Tunnel table reached [`MAX_TBT_TUNNELS`].
    CapacityExceeded,
    /// Tunnel identifier is out of bounds.
    UnknownTunnel,
    /// Attempted to tear down `HostInterface` while dependent tunnels remain active.
    DependentTunnelsActive,
    /// Attempted to release router/IOMMU before all tunnels are torn down or poisoned.
    TeardownIncomplete,
    /// Transition disallowed in current tunnel state.
    InvalidState(TunnelState),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TunnelEntry {
    kind: TunnelKind,
    state: TunnelState,
}

/// Per-domain Thunderbolt/USB4 tunnel teardown coordinator.
#[derive(Clone, Debug, Default)]
pub struct TbtDomainTeardown {
    tunnels: Vec<TunnelEntry>,
    router_poisoned: bool,
}

impl TbtDomainTeardown {
    /// Creates an empty teardown tracker.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            tunnels: Vec::new(),
            router_poisoned: false,
        }
    }

    /// Registers an active tunnel and returns its index.
    pub fn register_tunnel(&mut self, kind: TunnelKind) -> Result<usize, TbtError> {
        if self.tunnels.len() >= MAX_TBT_TUNNELS {
            return Err(TbtError::CapacityExceeded);
        }
        let idx = self.tunnels.len();
        self.tunnels.push(TunnelEntry {
            kind,
            state: TunnelState::Active,
        });
        Ok(idx)
    }

    /// Checks a 32-bit NHI/router register read; if poisoned (`0xFFFF_FFFF`),
    /// latches every non-closed tunnel `Poisoned` immediately.
    pub fn observe_router_read(&mut self, val: u32) -> bool {
        if is_surprise_removed_u32(val) {
            self.router_poisoned = true;
            for entry in &mut self.tunnels {
                if !matches!(entry.state, TunnelState::TornDown | TunnelState::Down) {
                    entry.state = TunnelState::Poisoned;
                }
            }
            return true;
        }
        false
    }

    /// Returns `true` iff the router observed a poisoned MMIO read.
    #[inline]
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.router_poisoned
    }

    /// Returns `true` iff any non-`HostInterface` tunnel is still `Active` or `Draining`.
    #[must_use]
    pub fn has_live_dependents(&self) -> bool {
        self.tunnels.iter().any(|t| {
            t.kind != TunnelKind::HostInterface
                && matches!(t.state, TunnelState::Active | TunnelState::Draining)
        })
    }

    /// Tears down one tunnel cleanly, rejecting early `HostInterface` teardown
    /// while any dependent `PCIe`, `DisplayPort`, or `USB3` tunnel remains live.
    pub fn teardown_tunnel(&mut self, idx: usize) -> Result<(), TbtError> {
        let kind = self.tunnels.get(idx).ok_or(TbtError::UnknownTunnel)?.kind;
        if kind == TunnelKind::HostInterface && self.has_live_dependents() {
            return Err(TbtError::DependentTunnelsActive);
        }
        let entry = &mut self.tunnels[idx];
        match entry.state {
            TunnelState::Active | TunnelState::Draining | TunnelState::Poisoned => {
                entry.state = TunnelState::TornDown;
                Ok(())
            }
            other => Err(TbtError::InvalidState(other)),
        }
    }

    /// Verifies every registered tunnel is `TornDown`, `Down`, or `Poisoned`
    /// before permitting router release and IOMMU revocation.
    pub fn ready_for_iommu_revoke(&self) -> Result<(), TbtError> {
        if self
            .tunnels
            .iter()
            .any(|t| matches!(t.state, TunnelState::Active | TunnelState::Draining))
        {
            return Err(TbtError::TeardownIncomplete);
        }
        Ok(())
    }

    /// Returns the state of tunnel `idx`.
    #[must_use]
    pub fn tunnel_state(&self, idx: usize) -> Option<TunnelState> {
        self.tunnels.get(idx).map(|t| t.state)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn host_interface_teardown_waits_for_dependent_tunnels() {
        let mut tbt = TbtDomainTeardown::new();
        let nhi = tbt.register_tunnel(TunnelKind::HostInterface).unwrap();
        let pcie = tbt.register_tunnel(TunnelKind::Pcie).unwrap();
        let dp = tbt.register_tunnel(TunnelKind::DisplayPort).unwrap();
        let usb = tbt.register_tunnel(TunnelKind::Usb3).unwrap();

        assert_eq!(
            tbt.teardown_tunnel(nhi),
            Err(TbtError::DependentTunnelsActive)
        );
        assert_eq!(
            tbt.ready_for_iommu_revoke(),
            Err(TbtError::TeardownIncomplete)
        );

        tbt.teardown_tunnel(pcie).unwrap();
        tbt.teardown_tunnel(dp).unwrap();
        assert_eq!(
            tbt.teardown_tunnel(nhi),
            Err(TbtError::DependentTunnelsActive)
        );
        tbt.teardown_tunnel(usb).unwrap();
        tbt.teardown_tunnel(nhi).unwrap();
        assert_eq!(tbt.ready_for_iommu_revoke(), Ok(()));
    }

    #[test]
    fn router_poison_latches_all_live_tunnels() {
        let mut tbt = TbtDomainTeardown::new();
        let pcie = tbt.register_tunnel(TunnelKind::Pcie).unwrap();
        let nhi = tbt.register_tunnel(TunnelKind::HostInterface).unwrap();
        assert!(!tbt.observe_router_read(0x0001_0001));
        assert!(tbt.observe_router_read(0xFFFF_FFFF));
        assert!(tbt.is_poisoned());
        assert_eq!(tbt.tunnel_state(pcie), Some(TunnelState::Poisoned));
        assert_eq!(tbt.tunnel_state(nhi), Some(TunnelState::Poisoned));
        assert_eq!(tbt.ready_for_iommu_revoke(), Ok(()));
    }
}
