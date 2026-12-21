//! Delegated Elysia-ZFS dataset grants, quotas, path validation, and digest checks
//! (`M8.7c`, `DAB-602`).

use crate::lease_fsm::LeaseError;

/// Permission bit: create child datasets / import image layers.
pub const PERM_CREATE: u32 = 1 << 0;
/// Permission bit: clone snapshotted base layers into writable container rootfs.
pub const PERM_CLONE: u32 = 1 << 1;
/// Permission bit: create read-only immutable layer snapshots.
pub const PERM_SNAPSHOT: u32 = 1 << 2;
/// Permission bit: destroy unreferenced layers or container rootfs clones.
pub const PERM_DESTROY: u32 = 1 << 3;
/// Permission bit: mount delegated container datasets.
pub const PERM_MOUNT: u32 = 1 << 4;
/// Permission bit: update quota settings within delegated ceiling.
pub const PERM_QUOTA: u32 = 1 << 5;
/// Permission bit: roll back delegated dataset snapshots.
pub const PERM_ROLLBACK: u32 = 1 << 6;
/// Bitmask covering all defined delegation permissions.
pub const PERM_ALL: u32 = PERM_CREATE
    | PERM_CLONE
    | PERM_SNAPSHOT
    | PERM_DESTROY
    | PERM_MOUNT
    | PERM_QUOTA
    | PERM_ROLLBACK;

/// Maximum byte length of a validated relative ZFS container dataset path.
pub const MAX_DATASET_PATH_LEN: usize = 128;

/// Overflow-safe byte quota enforced on a delegated container dataset subtree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DatasetQuota {
    /// Hard ceiling covering dataset plus snapshots/clones (bytes).
    pub quota_bytes: u64,
    /// Currently accounted usage across imported layers and clones (bytes).
    pub used_bytes: u64,
}

impl DatasetQuota {
    /// Creates a new empty quota with ceiling `quota_bytes`.
    pub const fn new(quota_bytes: u64) -> Result<Self, LeaseError> {
        if quota_bytes == 0 {
            return Err(LeaseError::InvalidQuota);
        }
        Ok(Self {
            quota_bytes,
            used_bytes: 0,
        })
    }

    /// Atomically reserves `bytes`, failing closed on overflow or over-quota.
    pub fn try_reserve(&mut self, bytes: u64) -> Result<(), LeaseError> {
        let next = self
            .used_bytes
            .checked_add(bytes)
            .ok_or(LeaseError::InvalidQuota)?;
        if next > self.quota_bytes {
            return Err(LeaseError::QuotaExceeded);
        }
        self.used_bytes = next;
        Ok(())
    }

    /// Releases previously reserved `bytes`, failing closed on underflow.
    pub fn try_release(&mut self, bytes: u64) -> Result<(), LeaseError> {
        let next = self
            .used_bytes
            .checked_sub(bytes)
            .ok_or(LeaseError::InvalidQuota)?;
        self.used_bytes = next;
        Ok(())
    }

    /// Returns remaining free bytes under the quota ceiling.
    #[must_use]
    pub const fn available_bytes(&self) -> u64 {
        self.quota_bytes.saturating_sub(self.used_bytes)
    }
}

/// Rootless delegated dataset grant restricting a UID to one ZFS subtree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegatedDatasetGrant {
    /// Unprivileged UID authorized to operate on this delegated subtree.
    pub owner_uid: u32,
    /// Bitmask of allowed `PERM_*` operations.
    pub perms: u32,
    /// Hash or identifier of the delegated parent dataset root.
    pub root_id: u64,
    /// Quota enforced across all layers and rootfs clones under this grant.
    pub quota: DatasetQuota,
    /// Whether the delegation grant is currently active.
    pub active: bool,
}

impl DelegatedDatasetGrant {
    /// Creates a new active delegation grant, rejecting unknown permission bits.
    pub const fn new(
        owner_uid: u32,
        perms: u32,
        root_id: u64,
        quota_bytes: u64,
    ) -> Result<Self, LeaseError> {
        if (perms & !PERM_ALL) != 0 {
            return Err(LeaseError::PermissionDenied);
        }
        let quota = match DatasetQuota::new(quota_bytes) {
            Ok(q) => q,
            Err(e) => return Err(e),
        };
        Ok(Self {
            owner_uid,
            perms,
            root_id,
            quota,
            active: true,
        })
    }

    /// Checks that `caller_uid` owns the active grant and holds all `required` bits.
    pub const fn authorize(&self, caller_uid: u32, required: u32) -> Result<(), LeaseError> {
        if !self.active || caller_uid != self.owner_uid {
            return Err(LeaseError::PermissionDenied);
        }
        if (required & !self.perms) != 0 {
            return Err(LeaseError::PermissionDenied);
        }
        Ok(())
    }

    /// Revokes the grant so all subsequent operations fail closed.
    pub const fn revoke(&mut self) {
        self.active = false;
    }
}

/// Validates a relative ZFS container dataset path against traversal and illegal bytes.
///
/// Rejects empty paths, paths longer than [`MAX_DATASET_PATH_LEN`], leading or
/// trailing `/`, empty segments (`//`), `.` or `..` segments, whitespace, control
/// bytes, and characters outside `[A-Za-z0-9._:@-]`.
pub fn validate_dataset_rel_path(path: &[u8]) -> Result<(), LeaseError> {
    if path.is_empty() || path.len() > MAX_DATASET_PATH_LEN {
        return Err(LeaseError::InvalidPath);
    }
    if path[0] == b'/' || path[path.len() - 1] == b'/' {
        return Err(LeaseError::InvalidPath);
    }

    let mut seg_start = 0usize;
    let mut i = 0usize;
    while i <= path.len() {
        let is_sep = i == path.len() || path[i] == b'/';
        if is_sep {
            let seg = &path[seg_start..i];
            if seg.is_empty() || seg == b"." || seg == b".." {
                return Err(LeaseError::InvalidPath);
            }
            seg_start = i + 1;
        } else {
            let b = path[i];
            let ok = b.is_ascii_alphanumeric()
                || b == b'.'
                || b == b'_'
                || b == b':'
                || b == b'@'
                || b == b'-';
            if !ok {
                return Err(LeaseError::InvalidPath);
            }
        }
        i += 1;
    }
    Ok(())
}

/// Validates a 64-byte lowercase hexadecimal SHA-256 image layer digest.
pub fn validate_sha256_digest(digest: &[u8]) -> Result<(), LeaseError> {
    if digest.len() != 64 {
        return Err(LeaseError::InvalidDigest);
    }
    let mut i = 0usize;
    while i < 64 {
        let b = digest[i];
        if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
            return Err(LeaseError::InvalidDigest);
        }
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_and_digest_validation_reject_traversal_and_malformed_inputs() {
        assert_eq!(validate_dataset_rel_path(b"layers/sha256:abc_1-2"), Ok(()));
        assert_eq!(validate_dataset_rel_path(b"ctr/web@snap1"), Ok(()));

        for bad in [
            &b""[..],
            &b"/abs"[..],
            &b"trail/"[..],
            &b"a//b"[..],
            &b"."[..],
            &b".."[..],
            &b"a/../b"[..],
            &b"a/./b"[..],
            &b"a/b c"[..],
            &b"a/\0b"[..],
        ] {
            assert_eq!(validate_dataset_rel_path(bad), Err(LeaseError::InvalidPath));
        }

        let good_digest = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(validate_sha256_digest(good_digest), Ok(()));
        assert_eq!(
            validate_sha256_digest(&good_digest[..63]),
            Err(LeaseError::InvalidDigest)
        );
        let upper = b"0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            validate_sha256_digest(upper),
            Err(LeaseError::InvalidDigest)
        );
    }

    #[test]
    fn delegation_grant_and_quota_enforce_uid_perms_and_bounds() {
        let mut grant = DelegatedDatasetGrant::new(1000, PERM_ALL, 42, 1024).unwrap();
        assert_eq!(grant.authorize(1000, PERM_CREATE | PERM_CLONE), Ok(()));
        assert_eq!(
            grant.authorize(1001, PERM_CREATE),
            Err(LeaseError::PermissionDenied)
        );
        assert_eq!(
            DelegatedDatasetGrant::new(1000, 1 << 31, 42, 1024),
            Err(LeaseError::PermissionDenied)
        );

        assert_eq!(grant.quota.try_reserve(600), Ok(()));
        assert_eq!(grant.quota.available_bytes(), 424);
        assert_eq!(grant.quota.try_reserve(500), Err(LeaseError::QuotaExceeded));
        assert_eq!(
            grant.quota.try_reserve(u64::MAX),
            Err(LeaseError::InvalidQuota)
        );
        assert_eq!(grant.quota.try_release(700), Err(LeaseError::InvalidQuota));
        assert_eq!(grant.quota.try_release(600), Ok(()));

        grant.revoke();
        assert_eq!(
            grant.authorize(1000, PERM_CREATE),
            Err(LeaseError::PermissionDenied)
        );
    }
}
