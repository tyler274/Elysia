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

impl FileType {
    /// Combines the POSIX file-type bits for this variant with masked permission bits.
    #[must_use]
    pub const fn mode(self, permissions: u16) -> u16 {
        let kind = match self {
            Self::Regular => 0o100_000,
            Self::Directory => 0o040_000,
            Self::Symlink => 0o120_000,
        };
        kind | (permissions & 0o7777)
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_type_mode_masks_supplied_type_bits() {
        assert_eq!(FileType::Regular.mode(0o140_644), 0o100_644);
        assert_eq!(FileType::Directory.mode(0o100_755), 0o040_755);
        assert_eq!(FileType::Symlink.mode(0o040_777), 0o120_777);
    }
}
