//! Sandboxed container GPU CDI device grants, VRAM quota accounting, and
//! `SCM_RIGHTS` `dma-buf` P2P transfer scoping (`DAB-606`).

use crate::acs_iommu::{P2pRouteDecision, PciBdf};
use crate::uapi::{DmabufError, NVME_CTRL_PAGE_SIZE};

/// Explicit Container Device Interface (CDI) grant authorizing a sandboxed
/// container to use a specific GPU + NVMe pair up to a hard VRAM byte ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ContainerCdiGrant {
    /// Unique sandbox container ID (`0` reserved for host root).
    pub container_id: u64,
    /// Granted GPU PCIe function (e.g. RTX 4090 `0000:01:00.0`).
    pub allowed_gpu: PciBdf,
    /// Granted NVMe PCIe function (if P2P allowed).
    pub allowed_nvme: PciBdf,
    /// Hard VRAM quota in bytes.
    pub vram_quota_bytes: u64,
    /// Currently charged VRAM in bytes (`<= vram_quota_bytes`).
    pub vram_used_bytes: u64,
    /// Whether direct GPU <-> NVMe P2P DMA is authorized.
    pub allow_p2p: bool,
    /// Whether this container may export `dma-buf` fds over `SCM_RIGHTS`.
    pub allow_scm_rights_export: bool,
    /// Whether the container grant has been revoked (kill / teardown).
    pub revoked: bool,
}

impl ContainerCdiGrant {
    /// Overflow-free VRAM charge. Fails closed with `NoSpace` if quota exceeded
    /// or `NoDev` if revoked.
    pub fn charge_vram(&mut self, bytes: u64) -> Result<(), DmabufError> {
        if self.revoked {
            return Err(DmabufError::NoDev);
        }
        if bytes == 0 || !bytes.is_multiple_of(NVME_CTRL_PAGE_SIZE) {
            return Err(DmabufError::Invalid);
        }
        let next = self
            .vram_used_bytes
            .checked_add(bytes)
            .ok_or(DmabufError::Overflow)?;
        if next > self.vram_quota_bytes {
            return Err(DmabufError::NoSpace);
        }
        self.vram_used_bytes = next;
        Ok(())
    }

    /// Checked VRAM release preventing underflow.
    pub fn release_vram(&mut self, bytes: u64) -> Result<(), DmabufError> {
        if bytes > self.vram_used_bytes {
            return Err(DmabufError::Invalid);
        }
        self.vram_used_bytes -= bytes;
        Ok(())
    }

    /// Revokes the grant, blocking new allocations and transfers immediately.
    pub fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Conservation invariant checked in unit tests, Kani, and Verus.
    #[must_use]
    pub const fn invariant_holds(&self) -> bool {
        self.vram_used_bytes <= self.vram_quota_bytes
    }
}

/// Metadata describing one `SCM_RIGHTS` `dma-buf` fd transfer for P2P I/O.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScmRightsTransfer {
    /// Opaque `dma-buf` identifier.
    pub dmabuf_id: u64,
    /// Buffer byte size (4 KiB-aligned, `<= u32::MAX`).
    pub size_bytes: u64,
    /// Sender container ID.
    pub sender_id: u64,
    /// Receiver container ID.
    pub receiver_id: u64,
    /// Source GPU exporting the `dma-buf`.
    pub src_gpu: PciBdf,
    /// Target NVMe controller importing the `dma-buf` for P2P.
    pub target_nvme: PciBdf,
}

/// Fail-closed authorization check for passing a `dma-buf` fd over `SCM_RIGHTS`
/// from `sender` to `receiver` for direct `nvme-pci` P2P DMA.
///
/// Enforces:
/// 1. Neither grant is revoked (`-ENODEV`).
/// 2. Transfer IDs match sender/receiver (`-EACCES`).
/// 3. Sender permits `SCM_RIGHTS` export and owns `src_gpu` (`-EPERM`).
/// 4. Receiver permits P2P, matches `src_gpu` and `target_nvme` CDI grants (`-EACCES`).
/// 5. ACS / `AMD-Vi` decision is strictly [`P2pRouteDecision::AllowDirectP2p`] (`-EPERM`).
/// 6. Receiver VRAM quota accommodates `xfer.size_bytes` without overflow (`-ENOSPC`).
pub const fn validate_scm_rights_p2p_transfer(
    sender: &ContainerCdiGrant,
    receiver: &ContainerCdiGrant,
    xfer: &ScmRightsTransfer,
    route: P2pRouteDecision,
) -> Result<(), DmabufError> {
    if sender.revoked || receiver.revoked {
        return Err(DmabufError::NoDev);
    }
    if xfer.size_bytes == 0
        || xfer.size_bytes > (u32::MAX as u64)
        || !xfer.size_bytes.is_multiple_of(NVME_CTRL_PAGE_SIZE)
    {
        return Err(DmabufError::Invalid);
    }
    if xfer.sender_id != sender.container_id || xfer.receiver_id != receiver.container_id {
        return Err(DmabufError::Access);
    }
    if !sender.allow_scm_rights_export || !bdf_eq(sender.allowed_gpu, xfer.src_gpu) {
        return Err(DmabufError::Perm);
    }
    if !receiver.allow_p2p
        || !bdf_eq(receiver.allowed_gpu, xfer.src_gpu)
        || !bdf_eq(receiver.allowed_nvme, xfer.target_nvme)
    {
        return Err(DmabufError::Access);
    }
    if !matches!(route, P2pRouteDecision::AllowDirectP2p) {
        return Err(DmabufError::Perm);
    }
    match receiver.vram_used_bytes.checked_add(xfer.size_bytes) {
        Some(next) if next <= receiver.vram_quota_bytes => Ok(()),
        Some(_) => Err(DmabufError::NoSpace),
        None => Err(DmabufError::Overflow),
    }
}

const fn bdf_eq(a: PciBdf, b: PciBdf) -> bool {
    a.domain == b.domain && a.bus == b.bus && a.dev == b.dev && a.func == b.func
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scm_rights_p2p_and_vram_quota_fail_closed() {
        let gpu = PciBdf::new(0, 1, 0, 0).unwrap();
        let nvme = PciBdf::new(0, 4, 0, 0).unwrap();
        let other_nvme = PciBdf::new(0, 5, 0, 0).unwrap();

        let sender = ContainerCdiGrant {
            container_id: 10,
            allowed_gpu: gpu,
            allowed_nvme: nvme,
            vram_quota_bytes: 1 << 30,
            vram_used_bytes: 4096,
            allow_p2p: true,
            allow_scm_rights_export: true,
            revoked: false,
        };
        let mut receiver = ContainerCdiGrant {
            container_id: 20,
            allowed_gpu: gpu,
            allowed_nvme: nvme,
            vram_quota_bytes: 8192,
            vram_used_bytes: 0,
            allow_p2p: true,
            allow_scm_rights_export: false,
            revoked: false,
        };
        let xfer = ScmRightsTransfer {
            dmabuf_id: 42,
            size_bytes: 8192,
            sender_id: 10,
            receiver_id: 20,
            src_gpu: gpu,
            target_nvme: nvme,
        };

        assert_eq!(
            validate_scm_rights_p2p_transfer(
                &sender,
                &receiver,
                &xfer,
                P2pRouteDecision::AllowDirectP2p
            ),
            Ok(())
        );
        assert_eq!(
            validate_scm_rights_p2p_transfer(
                &sender,
                &receiver,
                &xfer,
                P2pRouteDecision::QuarantineDenied
            ),
            Err(DmabufError::Perm)
        );
        let mut bad_nvme = xfer;
        bad_nvme.target_nvme = other_nvme;
        assert_eq!(
            validate_scm_rights_p2p_transfer(
                &sender,
                &receiver,
                &bad_nvme,
                P2pRouteDecision::AllowDirectP2p
            ),
            Err(DmabufError::Access)
        );

        receiver.charge_vram(4096).unwrap();
        assert_eq!(
            validate_scm_rights_p2p_transfer(
                &sender,
                &receiver,
                &xfer,
                P2pRouteDecision::AllowDirectP2p
            ),
            Err(DmabufError::NoSpace)
        );
        receiver.release_vram(4096).unwrap();
        assert_eq!(receiver.release_vram(4096), Err(DmabufError::Invalid));
        receiver.revoke();
        assert_eq!(receiver.charge_vram(4096), Err(DmabufError::NoDev));
    }
}
