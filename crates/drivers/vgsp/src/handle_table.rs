//! Disjoint per-tenant virtual-to-physical RM object handle table.
//!
//! Guarantees that no two tenants can alias the same physical RM handle and
//! that cross-tenant lookups or frees always fail closed with
//! [`VgspError::CrossTenantAccess`].

use alloc::vec::Vec;

use crate::VgspError;

/// Maximum number of concurrent tenants tracked in one handle table.
pub const MAX_TENANTS: usize = 64;
/// Maximum number of RM object handles owned by a single tenant.
pub const MAX_HANDLES_PER_TENANT: usize = 256;
/// Global cap on active virtual-to-physical RM object mappings.
pub const MAX_TOTAL_HANDLES: usize = 4_096;

/// Opaque non-zero tenant identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TenantId(pub u32);

/// Tenant-local virtual RM object handle (non-zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtHandle(pub u32);

/// Backing physical RM object handle assigned by the host driver (non-zero).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysHandle(pub u64);

/// Isolated RM object class tracked per tenant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RmObjectKind {
    /// RM client root handle.
    Client,
    /// Virtual GPU device handle.
    Device,
    /// Virtual GPU subdevice handle.
    Subdevice,
    /// Hardware submission channel handle.
    Channel,
    /// Context share handle (`ctxshare`).
    CtxShare,
}

/// Single virtual-to-physical handle table binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    /// Owning tenant.
    pub tenant: TenantId,
    /// Tenant-visible virtual handle.
    pub virt: VirtHandle,
    /// Host-assigned physical handle (globally unique across all tenants).
    pub phys: PhysHandle,
    /// RM object kind.
    pub kind: RmObjectKind,
}

/// Disjoint per-tenant RM handle table enforcing zero cross-tenant aliasing.
#[derive(Clone, Debug, Default)]
pub struct TenantHandleTable {
    entries: Vec<HandleEntry>,
}

impl TenantHandleTable {
    /// Creates an empty handle table.
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns the total number of active handles across all tenants.
    pub fn total_handles(&self) -> usize {
        self.entries.len()
    }

    /// Returns the number of handles currently owned by `tenant`.
    pub fn tenant_handle_count(&self, tenant: TenantId) -> usize {
        self.entries.iter().filter(|e| e.tenant == tenant).count()
    }

    /// Returns the number of distinct tenants with at least one active handle.
    pub fn active_tenant_count(&self) -> usize {
        let mut distinct = Vec::<TenantId>::new();
        for entry in &self.entries {
            if !distinct.contains(&entry.tenant) {
                distinct.push(entry.tenant);
            }
        }
        distinct.len()
    }

    /// Inserts a new disjoint `(tenant, virt) -> phys` mapping.
    pub fn insert(
        &mut self,
        tenant: TenantId,
        virt: VirtHandle,
        phys: PhysHandle,
        kind: RmObjectKind,
    ) -> Result<(), VgspError> {
        if tenant.0 == 0 {
            return Err(VgspError::InvalidTenant);
        }
        if virt.0 == 0 || phys.0 == 0 {
            return Err(VgspError::InvalidHandle);
        }
        if self.entries.len() >= MAX_TOTAL_HANDLES {
            return Err(VgspError::TableFull);
        }

        let mut tenant_count = 0usize;
        let mut tenant_seen = false;
        let mut distinct_tenants = 0usize;
        for i in 0..self.entries.len() {
            let e = self.entries[i];
            if e.phys == phys {
                return Err(VgspError::HandleCollision);
            }
            if e.tenant == tenant {
                tenant_seen = true;
                tenant_count += 1;
                if e.virt == virt {
                    return Err(VgspError::HandleCollision);
                }
            } else {
                let first_for_other = !self.entries[..i].iter().any(|prev| prev.tenant == e.tenant);
                if first_for_other {
                    distinct_tenants += 1;
                }
            }
        }
        if !tenant_seen && distinct_tenants >= MAX_TENANTS {
            return Err(VgspError::TableFull);
        }
        if tenant_count >= MAX_HANDLES_PER_TENANT {
            return Err(VgspError::TableFull);
        }

        self.entries.push(HandleEntry {
            tenant,
            virt,
            phys,
            kind,
        });
        Ok(())
    }

    /// Resolves `(tenant, virt)` to its physical handle, rejecting cross-tenant access.
    pub fn lookup(&self, tenant: TenantId, virt: VirtHandle) -> Result<HandleEntry, VgspError> {
        if tenant.0 == 0 {
            return Err(VgspError::InvalidTenant);
        }
        if virt.0 == 0 {
            return Err(VgspError::InvalidHandle);
        }
        let mut seen_other_tenant = false;
        for entry in &self.entries {
            if entry.virt == virt {
                if entry.tenant == tenant {
                    return Ok(*entry);
                }
                seen_other_tenant = true;
            }
        }
        if seen_other_tenant {
            Err(VgspError::CrossTenantAccess)
        } else {
            Err(VgspError::HandleNotFound)
        }
    }

    /// Guest-facing lookup that hides cross-tenant existence by mapping
    /// [`VgspError::CrossTenantAccess`] to uniform [`VgspError::HandleNotFound`].
    ///
    /// Internal audit paths should continue using [`Self::lookup`].
    pub fn lookup_guest(
        &self,
        tenant: TenantId,
        virt: VirtHandle,
    ) -> Result<HandleEntry, VgspError> {
        match self.lookup(tenant, virt) {
            Err(VgspError::CrossTenantAccess) => Err(VgspError::HandleNotFound),
            other => other,
        }
    }

    /// Removes a handle owned by `tenant`, failing closed if owned by another tenant.
    pub fn remove(&mut self, tenant: TenantId, virt: VirtHandle) -> Result<HandleEntry, VgspError> {
        if tenant.0 == 0 {
            return Err(VgspError::InvalidTenant);
        }
        if virt.0 == 0 {
            return Err(VgspError::InvalidHandle);
        }
        let mut other_owner = false;
        let mut match_idx = None;
        for (idx, entry) in self.entries.iter().enumerate() {
            if entry.virt == virt {
                if entry.tenant == tenant {
                    match_idx = Some(idx);
                    break;
                }
                other_owner = true;
            }
        }
        if let Some(idx) = match_idx {
            Ok(self.entries.swap_remove(idx))
        } else if other_owner {
            Err(VgspError::CrossTenantAccess)
        } else {
            Err(VgspError::HandleNotFound)
        }
    }

    /// Guest-facing removal mapping [`VgspError::CrossTenantAccess`] to
    /// uniform [`VgspError::HandleNotFound`] to prevent handle probing.
    pub fn remove_guest(
        &mut self,
        tenant: TenantId,
        virt: VirtHandle,
    ) -> Result<HandleEntry, VgspError> {
        match self.remove(tenant, virt) {
            Err(VgspError::CrossTenantAccess) => Err(VgspError::HandleNotFound),
            other => other,
        }
    }

    /// Removes all handles belonging to `tenant` during teardown and returns count freed.
    pub fn teardown_tenant(&mut self, tenant: TenantId) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.tenant != tenant);
        before - self.entries.len()
    }
}
