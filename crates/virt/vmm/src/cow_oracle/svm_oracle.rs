//! AMD SVM PML dirty-log ring, RMPOPT permission table, `guest_memfd` in-place
//! private<->shared folio conversion FSM, and IOMMU PerfOpt validation.

/// Errors returned by the PML dirty-log ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PmlError {
    /// PML dirty-log buffer is full; VM must flush dirty pages before resuming.
    BufferFull,
    /// Guest physical address is not 4 KiB page-aligned.
    MisalignedGpa,
}

/// Fixed-capacity AMD SVM PML dirty-log ring buffer (zero heap alloc).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PmlRing<const N: usize> {
    entries: [u64; N],
    head: usize,
    tail: usize,
    count: usize,
}

impl<const N: usize> PmlRing<N> {
    /// Creates an empty PML dirty-log ring.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [0; N],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    /// Returns the number of queued dirty GPAs.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no dirty GPAs are pending.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Logs a 4 KiB-aligned dirty guest physical address.
    pub fn push_dirty_gpa(&mut self, gpa: u64) -> Result<(), PmlError> {
        if !gpa.is_multiple_of(4096) {
            return Err(PmlError::MisalignedGpa);
        }
        if N == 0 || self.count >= N {
            return Err(PmlError::BufferFull);
        }
        self.entries[self.tail] = gpa;
        self.tail = (self.tail + 1) % N;
        self.count += 1;
        Ok(())
    }

    /// Drains the oldest dirty GPA in FIFO order.
    pub fn pop_dirty_gpa(&mut self) -> Option<u64> {
        if N == 0 || self.count == 0 {
            return None;
        }
        let gpa = self.entries[self.head];
        self.head = (self.head + 1) % N;
        self.count -= 1;
        Some(gpa)
    }
}

impl<const N: usize> Default for PmlRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Single entry in an AMD SVM RMPOPT permission table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmpOptEntry {
    /// Host physical frame number (PFN).
    pub hpa_pfn: u64,
    /// Owning guest ASID.
    pub asid: u32,
    /// Whether the page is assigned to a confidential guest.
    pub assigned: bool,
    /// Whether the guest has executed `PVALIDATE` on the page.
    pub validated: bool,
    /// Whether the page is immutable (hypervisor writes forbidden).
    pub immutable: bool,
}

/// Fixed-capacity RMPOPT permission table enforcing unique guest ownership per HPA PFN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RmpOptTable<const N: usize> {
    entries: [Option<RmpOptEntry>; N],
    len: usize,
}

impl<const N: usize> RmpOptTable<N> {
    /// Creates an empty RMPOPT table.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; N],
            len: 0,
        }
    }

    /// Returns the number of active entries.
    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` if the table is empty.
    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Assigns an HPA PFN to `asid`, rejecting duplicate/aliased ownership.
    pub fn assign(&mut self, hpa_pfn: u64, asid: u32) -> bool {
        if self.len >= N {
            return false;
        }
        for e in self.entries.iter().flatten() {
            if e.hpa_pfn == hpa_pfn {
                return false;
            }
        }
        for slot in &mut self.entries {
            if slot.is_none() {
                *slot = Some(RmpOptEntry {
                    hpa_pfn,
                    asid,
                    assigned: true,
                    validated: false,
                    immutable: false,
                });
                self.len += 1;
                return true;
            }
        }
        false
    }

    /// Validates an assigned page for its exact owning `asid`.
    pub fn pvalidate(&mut self, hpa_pfn: u64, asid: u32) -> bool {
        for e in self.entries.iter_mut().flatten() {
            if e.hpa_pfn == hpa_pfn {
                if e.assigned && e.asid == asid && !e.immutable {
                    e.validated = true;
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Checks whether hypervisor write access is permitted to `hpa_pfn`.
    #[must_use]
    pub fn host_write_allowed(&self, hpa_pfn: u64) -> bool {
        for e in self.entries.iter().flatten() {
            if e.hpa_pfn == hpa_pfn {
                return !e.assigned && !e.immutable;
            }
        }
        true
    }
}

impl<const N: usize> Default for RmpOptTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

/// Ownership domain of a `guest_memfd` folio during in-place conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolioDomain {
    /// Confidential guest-private folio (zero host read/write allowed).
    Private,
    /// Mandatory zero/scrub barrier preventing cross-domain residue leak.
    Zeroing,
    /// Host-visible shared folio.
    Shared,
}

/// Errors returned by `guest_memfd` folio conversion state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FolioTransitionError {
    /// Direct `Private <-> Shared` jump without passing through `Zeroing` forbidden.
    MissingScrubBarrier,
    /// Folio is already in the requested domain or scrub state.
    InvalidTransition,
}

/// In-place `guest_memfd` folio conversion FSM preventing cross-domain data leaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestMemfdFolio {
    domain: FolioDomain,
    scrubbed: bool,
    generation: u64,
}

impl GuestMemfdFolio {
    /// Allocates a new scrubbed private folio.
    #[inline]
    #[must_use]
    pub const fn new_private() -> Self {
        Self {
            domain: FolioDomain::Private,
            scrubbed: true,
            generation: 0,
        }
    }

    /// Returns the current [`FolioDomain`].
    #[inline]
    #[must_use]
    pub const fn domain(self) -> FolioDomain {
        self.domain
    }

    /// Returns `true` if the folio has been zero-scrubbed for conversion.
    #[inline]
    #[must_use]
    pub const fn is_scrubbed(self) -> bool {
        self.scrubbed
    }

    /// Returns the monotonic conversion generation.
    #[inline]
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.generation
    }

    /// Marks folio dirty (e.g. guest/host wrote bytes), clearing the scrub bit.
    pub fn mark_dirty(&mut self) {
        self.scrubbed = false;
    }

    /// Begins in-place conversion by entering the mandatory `Zeroing` state.
    pub fn begin_zero_scrub(&mut self) -> Result<(), FolioTransitionError> {
        if self.domain == FolioDomain::Zeroing {
            return Err(FolioTransitionError::InvalidTransition);
        }
        self.domain = FolioDomain::Zeroing;
        self.scrubbed = false;
        Ok(())
    }

    /// Completes the zero-scrub pass while in `Zeroing`.
    pub fn finish_zero_scrub(&mut self) -> Result<(), FolioTransitionError> {
        if self.domain != FolioDomain::Zeroing {
            return Err(FolioTransitionError::InvalidTransition);
        }
        self.scrubbed = true;
        Ok(())
    }

    /// Publishes the scrubbed folio into `target` (`Private` or `Shared`).
    ///
    /// Rejects any direct transition that bypassed `Zeroing` + `finish_zero_scrub`.
    pub fn commit_domain(&mut self, target: FolioDomain) -> Result<(), FolioTransitionError> {
        if target == FolioDomain::Zeroing {
            return Err(FolioTransitionError::InvalidTransition);
        }
        if self.domain != FolioDomain::Zeroing || !self.scrubbed {
            return Err(FolioTransitionError::MissingScrubBarrier);
        }
        self.domain = target;
        self.generation = self.generation.saturating_add(1);
        Ok(())
    }
}

/// IOMMU PerfOpt configuration knobs checked for confidential-VM isolation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IommuPerfOptConfig {
    /// Whether DMA remapping (IOMMU translation) is active.
    pub dma_remapping_enabled: bool,
    /// Whether batched TLB invalidations respect epoch flush barriers.
    pub epoch_flush_barrier: bool,
    /// Whether confidential guests prohibit unencrypted device passthrough.
    pub confidential_guest: bool,
    /// Whether the target device supports encrypted DMA (TEE-IO / TDISP).
    pub tdisp_verified: bool,
}

/// Validates that an IOMMU PerfOpt configuration cannot bypass DMA isolation.
#[inline]
#[must_use]
pub const fn validate_iommu_perfopt(cfg: IommuPerfOptConfig) -> bool {
    if !cfg.dma_remapping_enabled || !cfg.epoch_flush_barrier {
        return false;
    }
    if cfg.confidential_guest && !cfg.tdisp_verified {
        return false;
    }
    true
}
