//! `dma-buf` exporter/importer, attachment tracking, `move_notify`, and naming.

use crate::gem::DRM_PAGE_SIZE;

/// Maximum `dma-buf` name length matching Linux `DMA_BUF_NAME_LEN`.
pub const DMA_BUF_NAME_LEN: usize = 32;
/// `DMA_BUF_SYNC_READ`.
pub const DMA_BUF_SYNC_READ: u64 = 1 << 0;
/// `DMA_BUF_SYNC_WRITE`.
pub const DMA_BUF_SYNC_WRITE: u64 = 1 << 1;
/// `DMA_BUF_SYNC_RW`.
pub const DMA_BUF_SYNC_RW: u64 = DMA_BUF_SYNC_READ | DMA_BUF_SYNC_WRITE;
/// `DMA_BUF_SYNC_END`.
pub const DMA_BUF_SYNC_END: u64 = 1 << 2;
/// Valid flag mask for `DMA_BUF_IOCTL_SYNC`.
pub const DMA_BUF_SYNC_VALID_FLAGS_MASK: u64 = DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END;

/// Errors returned by [`DmaBufObject`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaBufError {
    /// Zero or unaligned buffer size.
    InvalidSize,
    /// Invalid sync flag bits.
    InvalidFlags,
    /// Non-printable byte in `dma-buf` name.
    InvalidName,
    /// Attachment or listener table full.
    TableFull,
    /// Duplicate or missing attachment / listener.
    NotFound,
    /// Reference count underflow or overflow.
    RefCountError,
}

/// Validates `DMA_BUF_IOCTL_SYNC` flags.
pub const fn validate_sync_flags(flags: u64) -> Result<(), DmaBufError> {
    if (flags & !DMA_BUF_SYNC_VALID_FLAGS_MASK) != 0 {
        Err(DmaBufError::InvalidFlags)
    } else {
        Ok(())
    }
}

/// Sanitizes a NUL-terminated printable ASCII name into [`DMA_BUF_NAME_LEN`] bytes.
pub fn sanitize_name(raw: &[u8]) -> Result<([u8; DMA_BUF_NAME_LEN], usize), DmaBufError> {
    let mut out = [0u8; DMA_BUF_NAME_LEN];
    let limit = raw.len().min(DMA_BUF_NAME_LEN);
    let mut len = 0;
    while len < limit {
        let b = raw[len];
        if b == 0 {
            return Ok((out, len));
        }
        if !(0x20..=0x7E).contains(&b) {
            return Err(DmaBufError::InvalidName);
        }
        out[len] = b;
        len += 1;
    }
    Ok((out, len))
}

/// Exported `dma-buf` descriptor tracking exporter/importer references, device
/// attachments, and `move_notify` eviction listeners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufObject<const MAX_ATTACH: usize, const MAX_LISTENERS: usize> {
    /// Shared backing page-store identity.
    pub backing_id: u64,
    /// Page-aligned buffer size in bytes.
    pub size: u64,
    /// Whether writable shared mappings are allowed (`DRM_RDWR`).
    pub writable: bool,
    gem_refs: u32,
    fd_refs: u32,
    attachments: [Option<u32>; MAX_ATTACH],
    listeners: [Option<u64>; MAX_LISTENERS],
    next_listener_token: u64,
    name: [u8; DMA_BUF_NAME_LEN],
    name_len: usize,
    notify_epoch: u64,
}

impl<const MAX_ATTACH: usize, const MAX_LISTENERS: usize> DmaBufObject<MAX_ATTACH, MAX_LISTENERS> {
    /// Creates an exported `dma-buf` with one exporter GEM reference and one fd reference.
    pub const fn export(backing_id: u64, size: u64, writable: bool) -> Result<Self, DmaBufError> {
        if size == 0 || (size & (DRM_PAGE_SIZE - 1)) != 0 {
            return Err(DmaBufError::InvalidSize);
        }
        Ok(Self {
            backing_id,
            size,
            writable,
            gem_refs: 1,
            fd_refs: 1,
            attachments: [None; MAX_ATTACH],
            listeners: [None; MAX_LISTENERS],
            next_listener_token: 1,
            name: [0; DMA_BUF_NAME_LEN],
            name_len: 0,
            notify_epoch: 0,
        })
    }

    /// Number of active importer device attachments.
    #[must_use]
    pub fn attachment_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_ATTACH {
            if self.attachments[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Number of registered `move_notify` listeners.
    #[must_use]
    pub fn listener_count(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_LISTENERS {
            if self.listeners[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns `true` while any GEM handle, `dma-buf` fd, or device attachment remains.
    #[must_use]
    pub fn pages_alive(&self) -> bool {
        self.gem_refs > 0 || self.fd_refs > 0 || self.attachment_count() > 0
    }

    /// Returns the total number of `move_notify` broadcasts performed.
    #[must_use]
    pub const fn notify_epoch(&self) -> u64 {
        self.notify_epoch
    }

    /// Returns the stored name slice.
    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    /// Updates the validated `dma-buf` debug name.
    pub fn set_name(&mut self, raw: &[u8]) -> Result<(), DmaBufError> {
        let (buf, len) = sanitize_name(raw)?;
        self.name = buf;
        self.name_len = len;
        Ok(())
    }

    /// Duplicates a `dma-buf` fd reference.
    pub fn dup_fd(&mut self) -> Result<(), DmaBufError> {
        self.fd_refs = self
            .fd_refs
            .checked_add(1)
            .ok_or(DmaBufError::RefCountError)?;
        Ok(())
    }

    /// Closes one `dma-buf` fd reference.
    pub fn close_fd(&mut self) -> Result<bool, DmaBufError> {
        if self.fd_refs == 0 {
            return Err(DmaBufError::RefCountError);
        }
        self.fd_refs -= 1;
        Ok(self.pages_alive())
    }

    /// Imports backing into a GEM handle reference.
    pub fn import_gem(&mut self) -> Result<(), DmaBufError> {
        if self.fd_refs == 0 {
            return Err(DmaBufError::RefCountError);
        }
        self.gem_refs = self
            .gem_refs
            .checked_add(1)
            .ok_or(DmaBufError::RefCountError)?;
        Ok(())
    }

    /// Closes one GEM handle reference.
    pub fn close_gem(&mut self) -> Result<bool, DmaBufError> {
        if self.gem_refs == 0 {
            return Err(DmaBufError::RefCountError);
        }
        self.gem_refs -= 1;
        Ok(self.pages_alive())
    }

    /// Attaches importer device `dev_id`.
    pub fn attach(&mut self, dev_id: u32) -> Result<(), DmaBufError> {
        let mut free_idx = None;
        let mut i = 0;
        while i < MAX_ATTACH {
            if self.attachments[i] == Some(dev_id) {
                return Err(DmaBufError::RefCountError);
            }
            if self.attachments[i].is_none() && free_idx.is_none() {
                free_idx = Some(i);
            }
            i += 1;
        }
        let idx = free_idx.ok_or(DmaBufError::TableFull)?;
        self.attachments[idx] = Some(dev_id);
        Ok(())
    }

    /// Detaches importer device `dev_id`.
    pub fn detach(&mut self, dev_id: u32) -> Result<bool, DmaBufError> {
        let mut i = 0;
        while i < MAX_ATTACH {
            if self.attachments[i] == Some(dev_id) {
                self.attachments[i] = None;
                return Ok(self.pages_alive());
            }
            i += 1;
        }
        Err(DmaBufError::NotFound)
    }

    /// Registers a `move_notify` callback token.
    pub fn register_move_notify(&mut self) -> Result<u64, DmaBufError> {
        let mut i = 0;
        while i < MAX_LISTENERS {
            if self.listeners[i].is_none() {
                let token = self.next_listener_token;
                self.next_listener_token = token.checked_add(1).ok_or(DmaBufError::TableFull)?;
                self.listeners[i] = Some(token);
                return Ok(token);
            }
            i += 1;
        }
        Err(DmaBufError::TableFull)
    }

    /// Unregisters a `move_notify` callback token.
    pub fn unregister_move_notify(&mut self, token: u64) -> Result<(), DmaBufError> {
        let mut i = 0;
        while i < MAX_LISTENERS {
            if self.listeners[i] == Some(token) {
                self.listeners[i] = None;
                return Ok(());
            }
            i += 1;
        }
        Err(DmaBufError::NotFound)
    }

    /// Broadcasts an eviction notification and returns the listener count notified.
    pub fn move_notify(&mut self) -> usize {
        self.notify_epoch = self.notify_epoch.saturating_add(1);
        self.listener_count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmabuf_attach_notify_and_lifetime() {
        let mut db: DmaBufObject<4, 4> = DmaBufObject::export(7, 16384, true).unwrap();
        db.set_name(b"elysia-frame\0trailing").unwrap();
        assert_eq!(db.name(), b"elysia-frame");
        assert_eq!(db.set_name(b"bad\x01"), Err(DmaBufError::InvalidName));
        assert_eq!(
            validate_sync_flags(DMA_BUF_SYNC_RW | DMA_BUF_SYNC_END),
            Ok(())
        );
        assert_eq!(validate_sync_flags(1 << 5), Err(DmaBufError::InvalidFlags));
        db.attach(42).unwrap();
        let tok = db.register_move_notify().unwrap();
        assert_eq!(db.move_notify(), 1);
        assert_eq!(db.notify_epoch(), 1);
        assert_eq!(db.close_gem(), Ok(true));
        assert_eq!(db.close_fd(), Ok(true));
        // Still alive while device 42 is attached.
        assert!(db.pages_alive());
        db.unregister_move_notify(tok).unwrap();
        assert_eq!(db.detach(42), Ok(false));
        assert!(!db.pages_alive());
    }
}
