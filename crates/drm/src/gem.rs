//! GEM buffer object lifecycle, handle table, flink names, and `mmap` offsets.

/// Standard 4 KiB page alignment required for GEM objects.
pub const DRM_PAGE_SIZE: u64 = 4096;

/// Errors returned by [`GemTable`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GemError {
    /// Size is zero, unaligned, or exceeds the table cap.
    InvalidSize,
    /// Handle was zero or not present.
    InvalidHandle,
    /// Handle table capacity reached.
    TableFull,
    /// Object already has a flink name or requested name is missing.
    FlinkError,
    /// Export refcount underflow or overflow.
    RefCountError,
    /// Offset allocation overflowed `u64`.
    OffsetOverflow,
}

/// Live metadata for one GEM buffer object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GemObject {
    /// Unique non-zero handle within the owning DRM file.
    pub handle: u32,
    /// Backing page-store identity shared across PRIME imports.
    pub backing_id: u64,
    /// Page-aligned buffer size in bytes.
    pub size: u64,
    /// Unique `mmap` fake offset within the DRM file.
    pub map_offset: u64,
    /// Optional global flink name (`0` when unnamed).
    pub flink_name: u32,
    /// Active GEM handle reference count (`1` on creation).
    pub handle_refs: u32,
    /// Active PRIME `dma-buf` export reference count.
    pub export_refs: u32,
}

impl GemObject {
    /// Returns `true` while any handle or export reference keeps backing pages alive.
    #[must_use]
    pub const fn pages_alive(self) -> bool {
        self.handle_refs > 0 || self.export_refs > 0
    }
}

/// Bounded per-DRM-file GEM object table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GemTable<const MAX: usize> {
    slots: [Option<GemObject>; MAX],
    next_handle: u32,
    next_backing_id: u64,
    next_map_offset: u64,
    next_flink: u32,
    max_obj_bytes: u64,
}

impl<const MAX: usize> GemTable<MAX> {
    /// Creates an empty GEM table enforcing `max_obj_bytes` per object.
    #[must_use]
    pub const fn new(max_obj_bytes: u64) -> Self {
        Self {
            slots: [None; MAX],
            next_handle: 1,
            next_backing_id: 1,
            next_map_offset: DRM_PAGE_SIZE,
            next_flink: 1,
            max_obj_bytes,
        }
    }

    /// Number of currently tracked live objects.
    #[must_use]
    pub fn len(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX {
            if self.slots[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns `true` when no objects are live.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn validate_size(&self, size: u64) -> Result<(), GemError> {
        if size == 0 || (size & (DRM_PAGE_SIZE - 1)) != 0 || size > self.max_obj_bytes {
            return Err(GemError::InvalidSize);
        }
        Ok(())
    }

    fn find_slot(&self, handle: u32) -> Option<usize> {
        if handle == 0 {
            return None;
        }
        let mut i = 0;
        while i < MAX {
            if let Some(obj) = self.slots[i]
                && obj.handle == handle
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Allocates a new GEM object backed by a fresh `backing_id`.
    pub fn create(&mut self, size: u64) -> Result<GemObject, GemError> {
        let backing_id = self.next_backing_id;
        let next_b = backing_id.checked_add(1).ok_or(GemError::OffsetOverflow)?;
        let obj = self.insert_with_backing(backing_id, size)?;
        self.next_backing_id = next_b;
        Ok(obj)
    }

    /// Imports an existing `backing_id`, returning the existing handle when
    /// already mapped into this DRM file.
    pub fn import_backing(&mut self, backing_id: u64, size: u64) -> Result<GemObject, GemError> {
        self.validate_size(size)?;
        let mut i = 0;
        while i < MAX {
            if let Some(mut obj) = self.slots[i]
                && obj.backing_id == backing_id
            {
                obj.handle_refs = obj
                    .handle_refs
                    .checked_add(1)
                    .ok_or(GemError::RefCountError)?;
                self.slots[i] = Some(obj);
                return Ok(obj);
            }
            i += 1;
        }
        self.insert_with_backing(backing_id, size)
    }

    fn insert_with_backing(&mut self, backing_id: u64, size: u64) -> Result<GemObject, GemError> {
        self.validate_size(size)?;
        let mut free_idx = None;
        let mut i = 0;
        while i < MAX {
            if self.slots[i].is_none() {
                free_idx = Some(i);
                break;
            }
            i += 1;
        }
        let idx = free_idx.ok_or(GemError::TableFull)?;
        let handle = self.next_handle;
        let next_h = handle.checked_add(1).ok_or(GemError::TableFull)?;
        let map_offset = self.next_map_offset;
        let next_off = map_offset
            .checked_add(size)
            .ok_or(GemError::OffsetOverflow)?;
        let obj = GemObject {
            handle,
            backing_id,
            size,
            map_offset,
            flink_name: 0,
            handle_refs: 1,
            export_refs: 0,
        };
        self.slots[idx] = Some(obj);
        self.next_handle = next_h;
        self.next_map_offset = next_off;
        Ok(obj)
    }

    /// Looks up a GEM object by handle.
    #[must_use]
    pub fn get(&self, handle: u32) -> Option<GemObject> {
        self.find_slot(handle).and_then(|i| self.slots[i])
    }

    /// Assigns (or returns) a global flink name for `handle`.
    pub fn flink(&mut self, handle: u32) -> Result<u32, GemError> {
        let idx = self.find_slot(handle).ok_or(GemError::InvalidHandle)?;
        let mut obj = self.slots[idx].ok_or(GemError::InvalidHandle)?;
        if obj.flink_name != 0 {
            return Ok(obj.flink_name);
        }
        let name = self.next_flink;
        self.next_flink = name.checked_add(1).ok_or(GemError::FlinkError)?;
        obj.flink_name = name;
        self.slots[idx] = Some(obj);
        Ok(name)
    }

    /// Opens an existing object by flink name, incrementing `handle_refs`.
    pub fn open_flink(&mut self, name: u32) -> Result<GemObject, GemError> {
        if name == 0 {
            return Err(GemError::FlinkError);
        }
        let mut i = 0;
        while i < MAX {
            if let Some(mut obj) = self.slots[i]
                && obj.flink_name == name
            {
                obj.handle_refs = obj
                    .handle_refs
                    .checked_add(1)
                    .ok_or(GemError::RefCountError)?;
                self.slots[i] = Some(obj);
                return Ok(obj);
            }
            i += 1;
        }
        Err(GemError::FlinkError)
    }

    /// Records a PRIME `dma-buf` export referencing `handle`.
    pub fn inc_export(&mut self, handle: u32) -> Result<GemObject, GemError> {
        let idx = self.find_slot(handle).ok_or(GemError::InvalidHandle)?;
        let mut obj = self.slots[idx].ok_or(GemError::InvalidHandle)?;
        obj.export_refs = obj
            .export_refs
            .checked_add(1)
            .ok_or(GemError::RefCountError)?;
        self.slots[idx] = Some(obj);
        Ok(obj)
    }

    /// Releases a PRIME `dma-buf` export reference; frees slot if dead.
    pub fn dec_export(&mut self, handle: u32) -> Result<bool, GemError> {
        let idx = self.find_slot(handle).ok_or(GemError::InvalidHandle)?;
        let mut obj = self.slots[idx].ok_or(GemError::InvalidHandle)?;
        if obj.export_refs == 0 {
            return Err(GemError::RefCountError);
        }
        obj.export_refs -= 1;
        let alive = obj.pages_alive();
        self.slots[idx] = if alive { Some(obj) } else { None };
        Ok(alive)
    }

    /// Closes one handle reference; keeps slot alive if `export_refs > 0`.
    pub fn close_handle(&mut self, handle: u32) -> Result<bool, GemError> {
        let idx = self.find_slot(handle).ok_or(GemError::InvalidHandle)?;
        let mut obj = self.slots[idx].ok_or(GemError::InvalidHandle)?;
        if obj.handle_refs == 0 {
            return Err(GemError::RefCountError);
        }
        obj.handle_refs -= 1;
        let alive = obj.pages_alive();
        self.slots[idx] = if alive { Some(obj) } else { None };
        Ok(alive)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gem_lifecycle_flink_and_export_refs() {
        let mut tbl: GemTable<4> = GemTable::new(1024 * 1024);
        assert_eq!(tbl.create(0), Err(GemError::InvalidSize));
        assert_eq!(tbl.create(123), Err(GemError::InvalidSize));
        let obj = tbl.create(8192).unwrap();
        assert_eq!(obj.handle, 1);
        assert_eq!(obj.map_offset, 4096);
        let name = tbl.flink(obj.handle).unwrap();
        let opened = tbl.open_flink(name).unwrap();
        assert_eq!(opened.handle_refs, 2);
        assert!(tbl.inc_export(obj.handle).is_ok());
        assert_eq!(tbl.close_handle(obj.handle), Ok(true));
        assert_eq!(tbl.close_handle(obj.handle), Ok(true));
        // Still alive due to export_refs == 1.
        assert_eq!(tbl.get(obj.handle).unwrap().export_refs, 1);
        assert_eq!(tbl.dec_export(obj.handle), Ok(false));
        assert!(tbl.is_empty());
    }
}
