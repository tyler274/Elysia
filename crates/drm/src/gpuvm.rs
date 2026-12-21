//! `drm_gpuvm`: disjoint GPU virtual address space manager with split/merge.

use crate::gem::DRM_PAGE_SIZE;

/// Mapping permission flags on a [`GpuVaMapping`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuVmFlags(u32);

impl GpuVmFlags {
    /// Readable by GPU shaders/engines.
    pub const READ: Self = Self(1 << 0);
    /// Writable by GPU shaders/engines.
    pub const WRITE: Self = Self(1 << 1);
    /// Executable shader/kernel text.
    pub const EXEC: Self = Self(1 << 2);
    /// Sparse / zero-read virtual mapping.
    pub const SPARSE: Self = Self(1 << 3);

    /// Read-write default mapping flags.
    pub const RW: Self = Self(Self::READ.0 | Self::WRITE.0);

    /// Returns raw flag bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Errors returned by [`GpuVm`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpuVmError {
    /// Zero length, misaligned VA/offset, or outside VM bounds.
    InvalidRange,
    /// Arithmetic overflow in address or BO offset calculation.
    Overflow,
    /// Requested range overlaps an existing mapping.
    Overlap,
    /// Requested mapping was not found.
    NotFound,
    /// Mapping table capacity reached.
    TableFull,
    /// Adjacent mappings cannot be merged.
    CannotMerge,
}

/// Single contiguous GPU VA mapping backed by a GEM handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuVaMapping {
    /// Page-aligned GPU virtual start address.
    pub va_start: u64,
    /// Page-aligned non-zero length in bytes.
    pub va_len: u64,
    /// Backing GEM object handle (`0` only for sparse mappings).
    pub gem_handle: u32,
    /// Byte offset inside the backing GEM object.
    pub gem_offset: u64,
    /// Access flags.
    pub flags: GpuVmFlags,
}

impl GpuVaMapping {
    /// Exclusive end address of this mapping (checked).
    #[must_use]
    pub const fn va_end(self) -> Option<u64> {
        self.va_start.checked_add(self.va_len)
    }
}

/// Bounded `drm_gpuvm` virtual address space table preserving disjointness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuVm<const MAX: usize> {
    va_min: u64,
    va_max: u64,
    entries: [Option<GpuVaMapping>; MAX],
}

impl<const MAX: usize> GpuVm<MAX> {
    /// Creates an empty GPU VM spanning `[va_min, va_max)`.
    pub const fn new(va_min: u64, va_max: u64) -> Result<Self, GpuVmError> {
        if va_min >= va_max
            || (va_min & (DRM_PAGE_SIZE - 1)) != 0
            || (va_max & (DRM_PAGE_SIZE - 1)) != 0
        {
            return Err(GpuVmError::InvalidRange);
        }
        Ok(Self {
            va_min,
            va_max,
            entries: [None; MAX],
        })
    }

    /// Number of active mappings.
    #[must_use]
    pub fn len(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX {
            if self.entries[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns `true` when no mappings exist.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn validate_range(&self, start: u64, len: u64) -> Result<u64, GpuVmError> {
        if len == 0 || (start & (DRM_PAGE_SIZE - 1)) != 0 || (len & (DRM_PAGE_SIZE - 1)) != 0 {
            return Err(GpuVmError::InvalidRange);
        }
        let end = start.checked_add(len).ok_or(GpuVmError::Overflow)?;
        if start < self.va_min || end > self.va_max {
            return Err(GpuVmError::InvalidRange);
        }
        Ok(end)
    }

    /// Inserts a non-overlapping mapping.
    pub fn map(&mut self, mapping: GpuVaMapping) -> Result<(), GpuVmError> {
        let end = self.validate_range(mapping.va_start, mapping.va_len)?;
        if (mapping.gem_offset & (DRM_PAGE_SIZE - 1)) != 0 {
            return Err(GpuVmError::InvalidRange);
        }
        mapping
            .gem_offset
            .checked_add(mapping.va_len)
            .ok_or(GpuVmError::Overflow)?;
        let mut free_idx = None;
        let mut i = 0;
        while i < MAX {
            if let Some(cur) = self.entries[i] {
                let cur_end = cur.va_end().ok_or(GpuVmError::Overflow)?;
                if mapping.va_start < cur_end && cur.va_start < end {
                    return Err(GpuVmError::Overlap);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }
        let idx = free_idx.ok_or(GpuVmError::TableFull)?;
        self.entries[idx] = Some(mapping);
        Ok(())
    }

    /// Removes an exact mapping matching `(va_start, va_len)`.
    pub fn unmap(&mut self, va_start: u64, va_len: u64) -> Result<GpuVaMapping, GpuVmError> {
        let mut i = 0;
        while i < MAX {
            if let Some(cur) = self.entries[i]
                && cur.va_start == va_start
                && cur.va_len == va_len
            {
                self.entries[i] = None;
                return Ok(cur);
            }
            i += 1;
        }
        Err(GpuVmError::NotFound)
    }

    /// Looks up the active mapping containing `va`.
    #[must_use]
    pub fn lookup(&self, va: u64) -> Option<GpuVaMapping> {
        let mut i = 0;
        while i < MAX {
            if let Some(cur) = self.entries[i]
                && let Some(end) = cur.va_end()
                && va >= cur.va_start
                && va < end
            {
                return Some(cur);
            }
            i += 1;
        }
        None
    }

    /// Splits the mapping containing `split_va` into two disjoint contiguous halves.
    pub fn split_at(&mut self, split_va: u64) -> Result<(GpuVaMapping, GpuVaMapping), GpuVmError> {
        if (split_va & (DRM_PAGE_SIZE - 1)) != 0 {
            return Err(GpuVmError::InvalidRange);
        }
        let mut target_idx = None;
        let mut free_idx = None;
        let mut i = 0;
        while i < MAX {
            match self.entries[i] {
                Some(cur) => {
                    if let Some(end) = cur.va_end()
                        && split_va > cur.va_start
                        && split_va < end
                    {
                        target_idx = Some(i);
                    }
                }
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(i);
                    }
                }
            }
            i += 1;
        }
        let t_idx = target_idx.ok_or(GpuVmError::NotFound)?;
        let f_idx = free_idx.ok_or(GpuVmError::TableFull)?;
        let cur = self.entries[t_idx].ok_or(GpuVmError::NotFound)?;
        let left_len = split_va - cur.va_start;
        let right_len = cur.va_len - left_len;
        let right_gem_off = cur
            .gem_offset
            .checked_add(left_len)
            .ok_or(GpuVmError::Overflow)?;
        let left = GpuVaMapping {
            va_len: left_len,
            ..cur
        };
        let right = GpuVaMapping {
            va_start: split_va,
            va_len: right_len,
            gem_offset: right_gem_off,
            ..cur
        };
        self.entries[t_idx] = Some(left);
        self.entries[f_idx] = Some(right);
        Ok((left, right))
    }

    /// Merges the mapping starting at `first_va` with its immediately following
    /// neighbor when both share the same GEM handle, contiguous offset, and flags.
    pub fn merge_adjacent(&mut self, first_va: u64) -> Result<GpuVaMapping, GpuVmError> {
        let mut left_idx = None;
        let mut i = 0;
        while i < MAX {
            if let Some(cur) = self.entries[i]
                && cur.va_start == first_va
            {
                left_idx = Some(i);
                break;
            }
            i += 1;
        }
        let l_idx = left_idx.ok_or(GpuVmError::NotFound)?;
        let left = self.entries[l_idx].ok_or(GpuVmError::NotFound)?;
        let left_end = left.va_end().ok_or(GpuVmError::Overflow)?;
        let expected_off = left
            .gem_offset
            .checked_add(left.va_len)
            .ok_or(GpuVmError::Overflow)?;
        let mut r_idx = None;
        let mut j = 0;
        while j < MAX {
            if j != l_idx
                && let Some(cur) = self.entries[j]
                && cur.va_start == left_end
            {
                r_idx = Some(j);
                break;
            }
            j += 1;
        }
        let right_slot = r_idx.ok_or(GpuVmError::CannotMerge)?;
        let right = self.entries[right_slot].ok_or(GpuVmError::CannotMerge)?;
        if right.gem_handle != left.gem_handle
            || right.gem_offset != expected_off
            || right.flags != left.flags
        {
            return Err(GpuVmError::CannotMerge);
        }
        let merged_len = left
            .va_len
            .checked_add(right.va_len)
            .ok_or(GpuVmError::Overflow)?;
        let merged = GpuVaMapping {
            va_len: merged_len,
            ..left
        };
        self.entries[l_idx] = Some(merged);
        self.entries[right_slot] = None;
        Ok(merged)
    }

    /// Returns `true` iff every pair of active mappings is strictly disjoint.
    #[must_use]
    pub fn is_disjoint(&self) -> bool {
        let mut i = 0;
        while i < MAX {
            if let Some(a) = self.entries[i] {
                let Some(a_end) = a.va_end() else {
                    return false;
                };
                let mut j = i + 1;
                while j < MAX {
                    if let Some(b) = self.entries[j] {
                        let Some(b_end) = b.va_end() else {
                            return false;
                        };
                        if a.va_start < b_end && b.va_start < a_end {
                            return false;
                        }
                    }
                    j += 1;
                }
            }
            i += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpuvm_map_split_merge_and_overlap() {
        let mut vm: GpuVm<4> = GpuVm::new(0x1_0000, 0x10_0000).unwrap();
        let m = GpuVaMapping {
            va_start: 0x2_0000,
            va_len: 0x4000,
            gem_handle: 1,
            gem_offset: 0,
            flags: GpuVmFlags::RW,
        };
        vm.map(m).unwrap();
        assert_eq!(vm.map(m), Err(GpuVmError::Overlap));
        let (l, r) = vm.split_at(0x2_1000).unwrap();
        assert_eq!(l.va_len, 0x1000);
        assert_eq!(r.va_start, 0x2_1000);
        assert_eq!(r.gem_offset, 0x1000);
        assert!(vm.is_disjoint());
        assert_eq!(vm.lookup(0x2_2000), Some(r));
        let merged = vm.merge_adjacent(0x2_0000).unwrap();
        assert_eq!(merged, m);
        assert_eq!(vm.unmap(0x2_0000, 0x4000), Ok(m));
        assert!(vm.is_empty());
    }
}
