//! `elysia-zfs` export policy table, export-root path confinement, UID/GID
//! squashing, NFSv4 <-> ZFS ACL translation, and read-only `.zfs/snapshot/*`
//! handling.

use alloc::string::String;
use alloc::vec::Vec;

use crate::NfsError;
use crate::kerberos::GssService;

/// UID/GID mapped by `root_squash` and `all_squash` (`nobody` / `nogroup`).
pub const SQUASH_NOBODY_ID: u32 = 65_534;

/// Maximum directory components accepted during path normalization.
const MAX_PATH_COMPONENTS: usize = 32;

/// NFS export UID/GID squashing policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SquashMode {
    /// Preserve caller UID/GID verbatim (`no_root_squash`).
    None,
    /// Map UID `0` (and primary GID `0`) to [`SQUASH_NOBODY_ID`].
    RootSquash,
    /// Map every caller UID/GID to [`SQUASH_NOBODY_ID`].
    AllSquash,
}

/// Applies `squash` to `(uid, gid)`.
#[inline]
pub const fn squash_credentials(uid: u32, gid: u32, squash: SquashMode) -> (u32, u32) {
    match squash {
        SquashMode::None => (uid, gid),
        SquashMode::RootSquash => (
            if uid == 0 { SQUASH_NOBODY_ID } else { uid },
            if uid == 0 { SQUASH_NOBODY_ID } else { gid },
        ),
        SquashMode::AllSquash => (SQUASH_NOBODY_ID, SQUASH_NOBODY_ID),
    }
}

/// Classified normalized path relative to an export root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfinedPath {
    /// Clean slash-separated relative path (`""` for export root).
    pub relative: String,
    /// `true` if the path resolves inside `.zfs/snapshot/...` (always read-only).
    pub is_snapshot: bool,
    /// Snapshot name when `is_snapshot` is `true` and a snapshot segment is present.
    pub snapshot_name: Option<String>,
}

/// Normalizes `raw_path` and confines it strictly beneath an export root.
///
/// Rejects null bytes, backslash separators, excessive nesting, and any `..`
/// segment that attempts to traverse above the export root. Paths beneath
/// `.zfs/snapshot/<name>` are tagged `is_snapshot = true`.
pub fn normalize_and_confine_path(raw_path: &str) -> Result<ConfinedPath, NfsError> {
    let bytes = raw_path.as_bytes();
    let mut k = 0;
    while k < bytes.len() {
        if bytes[k] == 0 || bytes[k] == b'\\' {
            return Err(NfsError::PathTraversal);
        }
        k += 1;
    }

    let mut stack: [&str; MAX_PATH_COMPONENTS] = [""; MAX_PATH_COMPONENTS];
    let mut depth: usize = 0;
    let mut start: usize = 0;
    let mut i: usize = 0;
    while i <= bytes.len() {
        if i == bytes.len() || bytes[i] == b'/' {
            let seg = &raw_path[start..i];
            start = i + 1;
            if !seg.is_empty() && seg != "." {
                if seg == ".." {
                    if depth == 0 {
                        return Err(NfsError::PathTraversal);
                    }
                    depth -= 1;
                } else {
                    if depth >= MAX_PATH_COMPONENTS {
                        return Err(NfsError::PathTraversal);
                    }
                    stack[depth] = seg;
                    depth += 1;
                }
            }
        }
        i += 1;
    }

    let is_snapshot = depth >= 2 && stack[0] == ".zfs" && stack[1] == "snapshot";
    let snapshot_name = if is_snapshot && depth >= 3 {
        Some(String::from(stack[2]))
    } else {
        None
    };

    let mut relative = String::new();
    let mut j = 0;
    while j < depth {
        if j > 0 {
            relative.push('/');
        }
        relative.push_str(stack[j]);
        j += 1;
    }

    Ok(ConfinedPath {
        relative,
        is_snapshot,
        snapshot_name,
    })
}

/// Export configuration entry mapping a pseudo-root path to an `elysia-zfs` dataset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportEntry {
    /// Backing `elysia-zfs` dataset name (e.g., `tank/shared`).
    pub dataset: String,
    /// Exported pseudo-filesystem path (e.g., `/shared`).
    pub export_path: String,
    /// When `true`, all mutating operations fail with `EROFS`.
    pub read_only: bool,
    /// UID/GID squashing policy.
    pub squash: SquashMode,
    /// Expose `.zfs/snapshot/<name>` read-only when `true`.
    pub expose_snapshots: bool,
    /// Minimum `RPCSEC_GSS` security level required (`None` allows `AUTH_SYS`).
    pub min_gss: Option<GssService>,
}

impl ExportEntry {
    /// Creates an export entry with `min_gss = None` (permits `AUTH_SYS` or `RPCSEC_GSS`).
    pub fn new(
        dataset: &str,
        export_path: &str,
        read_only: bool,
        squash: SquashMode,
        expose_snapshots: bool,
    ) -> Self {
        Self {
            dataset: String::from(dataset),
            export_path: String::from(export_path),
            read_only,
            squash,
            expose_snapshots,
            min_gss: None,
        }
    }

    /// Requires at least `min_gss` (`krb5`, `krb5i`, or `krb5p`) on this export.
    #[inline]
    pub const fn with_min_gss(mut self, min_gss: GssService) -> Self {
        self.min_gss = Some(min_gss);
        self
    }

    /// Validates whether `relative_path` may be accessed for `is_write`.
    pub fn authorize_path(&self, raw_path: &str, is_write: bool) -> Result<ConfinedPath, NfsError> {
        let confined = normalize_and_confine_path(raw_path)?;
        if confined.is_snapshot {
            if !self.expose_snapshots {
                return Err(NfsError::AccessDenied);
            }
            if is_write {
                return Err(NfsError::ReadOnlyExport);
            }
        }
        if is_write && self.read_only {
            return Err(NfsError::ReadOnlyExport);
        }
        Ok(confined)
    }
}

/// Fixed-order export table shared by the NFSv4 server.
#[derive(Clone, Debug, Default)]
pub struct ExportTable {
    entries: Vec<ExportEntry>,
}

impl ExportTable {
    /// Creates an empty export table.
    #[inline]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Registers an export entry, validating non-empty safe dataset and root-anchored traversal-free path.
    pub fn add_export(&mut self, entry: ExportEntry) -> Result<(), NfsError> {
        if entry.dataset.is_empty() || !entry.export_path.starts_with('/') {
            return Err(NfsError::InvalidArgument);
        }
        // Reject path traversal, NUL bytes, or backslashes in dataset and export_path.
        if entry.dataset.starts_with('/')
            || entry.dataset.contains('\0')
            || entry.dataset.contains('\\')
            || entry
                .dataset
                .split('/')
                .any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(NfsError::PathTraversal);
        }
        if entry.export_path.contains('\0')
            || entry.export_path.contains('\\')
            || entry.export_path.split('/').any(|s| s == "." || s == "..")
        {
            return Err(NfsError::PathTraversal);
        }
        let _ = normalize_and_confine_path(&entry.export_path)?;
        if self
            .entries
            .iter()
            .any(|e| e.export_path == entry.export_path)
        {
            return Err(NfsError::AlreadyExists);
        }
        self.entries.push(entry);
        Ok(())
    }

    /// Returns all configured exports.
    #[inline]
    pub fn entries(&self) -> &[ExportEntry] {
        &self.entries
    }

    /// Looks up an export by exact pseudo-root path.
    pub fn get(&self, export_path: &str) -> Option<&ExportEntry> {
        self.entries.iter().find(|e| e.export_path == export_path)
    }
}

/// NFSv4 ACE type (RFC 7530 section 6.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Nfs4AceType {
    /// Explicitly allow access mask bits.
    Allow = 0,
    /// Explicitly deny access mask bits.
    Deny = 1,
}

/// NFSv4 access mask bit: read data / list directory.
pub const ACE4_READ_DATA: u32 = 0x0000_0001;
/// NFSv4 access mask bit: write data / add file.
pub const ACE4_WRITE_DATA: u32 = 0x0000_0002;
/// NFSv4 access mask bit: append data / add subdir.
pub const ACE4_APPEND_DATA: u32 = 0x0000_0004;
/// NFSv4 access mask bit: execute / search directory.
pub const ACE4_EXECUTE: u32 = 0x0000_0020;

/// Simplified NFSv4 Access Control Entry mapped to `elysia-zfs` ACL entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nfs4Ace {
    /// Allow or deny.
    pub ace_type: Nfs4AceType,
    /// ACE flags (inheritance, group, etc.).
    pub flags: u32,
    /// Access mask bits (`ACE4_*`).
    pub access_mask: u32,
    /// Principal identity string (`OWNER@`, `GROUP@`, `EVERYONE@`, or user name).
    pub who: String,
}

/// Equivalent `elysia-zfs` NFSv4-native ACL entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZfsAce {
    /// `true` for allow, `false` for deny.
    pub allow: bool,
    /// Inherit/flag bits preserved losslessly.
    pub flags: u32,
    /// Access permission mask preserved losslessly.
    pub perms: u32,
    /// Principal name.
    pub principal: String,
}

/// Converts an NFSv4 ACE into an `elysia-zfs` ACE.
pub fn nfs4_ace_to_zfs(ace: &Nfs4Ace) -> ZfsAce {
    ZfsAce {
        allow: matches!(ace.ace_type, Nfs4AceType::Allow),
        flags: ace.flags,
        perms: ace.access_mask,
        principal: ace.who.clone(),
    }
}

/// Converts an `elysia-zfs` ACE back into an NFSv4 ACE.
pub fn zfs_ace_to_nfs4(ace: &ZfsAce) -> Nfs4Ace {
    Nfs4Ace {
        ace_type: if ace.allow {
            Nfs4AceType::Allow
        } else {
            Nfs4AceType::Deny
        },
        flags: ace.flags,
        access_mask: ace.perms,
        who: ace.principal.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_export_rejects_dataset_and_path_traversal() {
        let mut table = ExportTable::new();
        assert!(
            table
                .add_export(ExportEntry::new(
                    "tank/shared",
                    "/shared",
                    false,
                    SquashMode::RootSquash,
                    true,
                ))
                .is_ok()
        );
        for (ds, path) in [
            ("tank/../secret", "/s1"),
            ("/tank/abs", "/s2"),
            ("tank//bad", "/s3"),
            ("tank/a\\b", "/s4"),
            ("tank/ok", "/../etc"),
            ("tank/ok", "/bad\\path"),
            ("tank/ok", "/bad\0path"),
        ] {
            assert_eq!(
                table.add_export(ExportEntry::new(
                    ds,
                    path,
                    true,
                    SquashMode::AllSquash,
                    false
                )),
                Err(NfsError::PathTraversal)
            );
        }
    }
}
