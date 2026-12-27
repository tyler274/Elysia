//! Per-tenant disjoint VRAM partitioning and mandatory zero-on-teardown scrub
//! state machine (`DAB-1831`, Milestone M40.2).

use alloc::vec::Vec;

use crate::VgspError;
use crate::handle_table::TenantId;

/// Hardware VRAM page granularity (4 KiB).
pub const VRAM_PAGE_SIZE: u64 = 4_096;
/// 4 GiB per-tenant VRAM partition profile.
pub const VRAM_SLICE_4G_BYTES: u64 = 4_294_967_296;
/// 8 GiB per-tenant VRAM partition profile.
pub const VRAM_SLICE_8G_BYTES: u64 = 8_589_934_592;
/// 12 GiB per-tenant VRAM partition profile.
pub const VRAM_SLICE_12G_BYTES: u64 = 12_884_901_888;
/// Maximum concurrent VRAM slices tracked per physical GPU pool.
pub const MAX_VRAM_SLICES: usize = 16;
/// Default incremental zero-scrub chunk size (16 MiB).
pub const VRAM_SCRUB_CHUNK_BYTES: u64 = 16_777_216;

/// Supported per-tenant disjoint VRAM partition profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VramProfile {
    /// 4 GiB isolated VRAM partition.
    Profile4G,
    /// 8 GiB isolated VRAM partition.
    Profile8G,
    /// 12 GiB isolated VRAM partition.
    Profile12G,
}

impl VramProfile {
    /// Returns the exact slice length in bytes for this profile.
    pub const fn bytes(self) -> u64 {
        match self {
            Self::Profile4G => VRAM_SLICE_4G_BYTES,
            Self::Profile8G => VRAM_SLICE_8G_BYTES,
            Self::Profile12G => VRAM_SLICE_12G_BYTES,
        }
    }
}

/// Fail-closed lifecycle state enforcing mandatory scrub before reuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VramSliceState {
    /// Cleanly scrubbed and eligible for reallocation.
    Free,
    /// Actively bound to a single owning tenant.
    Allocated,
    /// Released by tenant; awaiting zero-fill scrub before reuse.
    PendingScrub,
    /// Zero-fill scrub actively in progress; reuse forbidden.
    Scrubbing,
    /// Permanently quarantined after hardware or scrub fault.
    Faulted,
}

/// Descriptor for a single disjoint physical VRAM slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VramSlice {
    /// Unique non-zero slice identifier within the allocator.
    pub slice_id: u32,
    /// Owning tenant while `Allocated` (or last owner while awaiting scrub).
    pub owner: Option<TenantId>,
    /// Page-aligned physical base address inside the GPU VRAM pool.
    pub base_pa: u64,
    /// Slice length in bytes matching `profile.bytes()`.
    pub size_bytes: u64,
    /// Partition size profile.
    pub profile: VramProfile,
    /// Current scrub/allocation state.
    pub state: VramSliceState,
    /// Bytes zero-scrubbed since entering `PendingScrub`.
    pub scrubbed_bytes: u64,
}

/// Overflow-safe disjoint VRAM slice allocator with fail-closed zero-on-teardown.
#[derive(Clone, Debug)]
pub struct VramAllocator {
    pool_base_pa: u64,
    pool_size_bytes: u64,
    slices: Vec<VramSlice>,
    next_slice_id: u32,
}

/// Returns `true` when `[a_start, a_start + a_len)` and `[b_start, b_start + b_len)`
/// do not overlap (assuming both end addresses fit in `u64`).
pub const fn intervals_disjoint(a_start: u64, a_len: u64, b_start: u64, b_len: u64) -> bool {
    let Some(a_end) = a_start.checked_add(a_len) else {
        return false;
    };
    let Some(b_end) = b_start.checked_add(b_len) else {
        return false;
    };
    a_end <= b_start || b_end <= a_start
}

impl VramAllocator {
    /// Creates an allocator spanning `[pool_base_pa, pool_base_pa + pool_size_bytes)`.
    pub fn new(pool_base_pa: u64, pool_size_bytes: u64) -> Result<Self, VgspError> {
        if pool_size_bytes == 0
            || (pool_base_pa & (VRAM_PAGE_SIZE - 1)) != 0
            || (pool_size_bytes & (VRAM_PAGE_SIZE - 1)) != 0
        {
            return Err(VgspError::VramPoolInvalid);
        }
        if pool_base_pa.checked_add(pool_size_bytes).is_none() {
            return Err(VgspError::ArithmeticOverflow);
        }
        Ok(Self {
            pool_base_pa,
            pool_size_bytes,
            slices: Vec::new(),
            next_slice_id: 1,
        })
    }

    /// Returns total tracked slice entries (including `Free` and `PendingScrub`).
    pub fn slice_count(&self) -> usize {
        self.slices.len()
    }

    /// Returns a snapshot of `slice_id` if present.
    pub fn get_slice(&self, slice_id: u32) -> Option<VramSlice> {
        self.slices.iter().copied().find(|s| s.slice_id == slice_id)
    }

    /// Allocates a disjoint VRAM slice for `tenant`, never reusing unscrubbed memory.
    pub fn allocate(
        &mut self,
        tenant: TenantId,
        profile: VramProfile,
    ) -> Result<VramSlice, VgspError> {
        if tenant.0 == 0 {
            return Err(VgspError::InvalidTenant);
        }
        let req_len = profile.bytes();
        // First try to reuse a cleanly scrubbed Free slice of exact matching profile.
        if let Some(s) = self
            .slices
            .iter_mut()
            .find(|s| s.state == VramSliceState::Free && s.profile == profile)
        {
            s.owner = Some(tenant);
            s.state = VramSliceState::Allocated;
            s.scrubbed_bytes = 0;
            return Ok(*s);
        }

        if self.slices.len() >= MAX_VRAM_SLICES {
            return Err(VgspError::VramPoolFull);
        }
        let pool_end = self
            .pool_base_pa
            .checked_add(self.pool_size_bytes)
            .ok_or(VgspError::ArithmeticOverflow)?;

        // Collect candidate start offsets (pool base plus every existing slice end).
        let mut chosen: Option<u64> = None;
        let mut candidates = Vec::with_capacity(self.slices.len() + 1);
        candidates.push(self.pool_base_pa);
        for s in &self.slices {
            if let Some(end) = s.base_pa.checked_add(s.size_bytes) {
                candidates.push(end);
            }
        }
        candidates.sort_unstable();

        for cand in candidates {
            if (cand & (VRAM_PAGE_SIZE - 1)) != 0 || cand < self.pool_base_pa {
                continue;
            }
            let Some(cand_end) = cand.checked_add(req_len) else {
                continue;
            };
            if cand_end > pool_end {
                continue;
            }
            let overlaps = self
                .slices
                .iter()
                .any(|s| !intervals_disjoint(cand, req_len, s.base_pa, s.size_bytes));
            if !overlaps {
                chosen = Some(cand);
                break;
            }
        }

        let base_pa = chosen.ok_or(VgspError::VramPoolFull)?;
        let slice_id = self.next_slice_id;
        self.next_slice_id = self
            .next_slice_id
            .checked_add(1)
            .ok_or(VgspError::ArithmeticOverflow)?;
        let slice = VramSlice {
            slice_id,
            owner: Some(tenant),
            base_pa,
            size_bytes: req_len,
            profile,
            state: VramSliceState::Allocated,
            scrubbed_bytes: 0,
        };
        self.slices.push(slice);
        Ok(slice)
    }

    /// Transitions an `Allocated` slice owned by `tenant` into `PendingScrub`.
    pub fn begin_teardown(&mut self, tenant: TenantId, slice_id: u32) -> Result<(), VgspError> {
        if tenant.0 == 0 {
            return Err(VgspError::InvalidTenant);
        }
        let s = self
            .slices
            .iter_mut()
            .find(|s| s.slice_id == slice_id)
            .ok_or(VgspError::VramSliceNotFound)?;
        if s.owner != Some(tenant) {
            return Err(VgspError::CrossTenantAccess);
        }
        if s.state != VramSliceState::Allocated {
            return Err(VgspError::InvalidVramState);
        }
        s.state = VramSliceState::PendingScrub;
        s.scrubbed_bytes = 0;
        Ok(())
    }

    /// Advances zero-on-teardown scrubbing; only marks `Free` once all bytes are scrubbed.
    pub fn advance_scrub(
        &mut self,
        slice_id: u32,
        chunk_bytes: u64,
    ) -> Result<VramSliceState, VgspError> {
        if chunk_bytes == 0 || (chunk_bytes & (VRAM_PAGE_SIZE - 1)) != 0 {
            return Err(VgspError::InvalidScrubChunk);
        }
        let s = self
            .slices
            .iter_mut()
            .find(|s| s.slice_id == slice_id)
            .ok_or(VgspError::VramSliceNotFound)?;
        if !matches!(
            s.state,
            VramSliceState::PendingScrub | VramSliceState::Scrubbing
        ) {
            return Err(VgspError::InvalidVramState);
        }
        let next = s
            .scrubbed_bytes
            .checked_add(chunk_bytes)
            .ok_or(VgspError::ArithmeticOverflow)?;
        if next >= s.size_bytes {
            s.scrubbed_bytes = s.size_bytes;
            s.owner = None;
            s.state = VramSliceState::Free;
        } else {
            s.scrubbed_bytes = next;
            s.state = VramSliceState::Scrubbing;
        }
        Ok(s.state)
    }

    /// Permanently quarantines a slice after a scrub or hardware memory error.
    pub fn mark_slice_faulted(&mut self, slice_id: u32) -> Result<(), VgspError> {
        let s = self
            .slices
            .iter_mut()
            .find(|s| s.slice_id == slice_id)
            .ok_or(VgspError::VramSliceNotFound)?;
        s.state = VramSliceState::Faulted;
        Ok(())
    }

    /// Looks up a tenant-owned slice, returning `CrossTenantAccess` for audit telemetry.
    pub fn lookup_tenant_slice(
        &self,
        tenant: TenantId,
        slice_id: u32,
    ) -> Result<VramSlice, VgspError> {
        if tenant.0 == 0 {
            return Err(VgspError::InvalidTenant);
        }
        let s = self
            .slices
            .iter()
            .copied()
            .find(|s| s.slice_id == slice_id)
            .ok_or(VgspError::VramSliceNotFound)?;
        if s.owner != Some(tenant) {
            return Err(VgspError::CrossTenantAccess);
        }
        Ok(s)
    }
}
