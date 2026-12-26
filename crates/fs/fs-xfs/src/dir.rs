//! XFS directory entry validation and types.

use crate::XfsError;
use alloc::string::String;

/// Maximum XFS directory entry name length (bytes).
pub const XFS_MAX_NAME_LEN: usize = 255;

/// Directory entry file type (`ftype` feature enabled on XFS v5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    /// Regular file (`XFS_DIR3_FT_REG_FILE = 1`).
    Regular = 1,
    /// Directory (`XFS_DIR3_FT_DIR = 2`).
    Directory = 2,
    /// Symbolic link (`XFS_DIR3_FT_SYMLINK = 7`).
    Symlink = 7,
}

/// Directory entry returned by `readdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Target inode number.
    pub ino: u64,
    /// Entry file type.
    pub ftype: FileType,
    /// Entry name (validated UTF-8 without `/`, NUL, `.`, or `..`).
    pub name: String,
}

/// Validates a single directory entry name component.
///
/// # Errors
/// Returns [`XfsError::InvalidName`] for empty names, `.`, `..`, names containing
/// `/` or NUL, or names longer than [`XFS_MAX_NAME_LEN`].
pub fn validate_name(name: &str) -> Result<(), XfsError> {
    if name.is_empty() || name.len() > XFS_MAX_NAME_LEN {
        return Err(XfsError::InvalidName);
    }
    if name == "." || name == ".." {
        return Err(XfsError::InvalidName);
    }
    if name.contains('/') || name.contains('\\') || name.as_bytes().contains(&0) {
        return Err(XfsError::InvalidName);
    }
    Ok(())
}
