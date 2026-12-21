//! Zero-SUID subordinate UID/GID grants (`SubIdGrant`) and bijective
//! container-to-host ID mapping validation.
//!
//! Matches Linux `v7.4` `UID_GID_MAP_MAX_BASE_EXTENTS = 5` for fixed-size inline
//! maps with zero heap allocation and zero `unsafe`.

use crate::OciSandboxError;

/// Default inline base extent limit matching Linux `v7.4`
/// `UID_GID_MAP_MAX_BASE_EXTENTS` (`include/linux/user_namespace.h`).
pub const MAX_ID_MAP_EXTENTS: usize = 5;

/// Default maximum number of active grants held by [`SubIdRegistry`].
pub const MAX_SUBID_GRANTS: usize = 32;

/// Conventional lower bound for delegated unprivileged subordinate ID pools.
pub const MIN_SUBID_START: u32 = 100_000;

/// Standard overflow UID/GID for unmapped identities (`nobody`/`nogroup`).
pub const ID_OVERFLOW: u32 = 65_534;

/// Sentinel invalid UID/GID rejected everywhere (`(uid_t)-1`).
pub const INVALID_ID: u32 = u32::MAX;

/// Namespace identity kind governed by a [`SubIdGrant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubIdKind {
    /// Subordinate user ID range (`/etc/subuid` equivalent).
    Uid,
    /// Subordinate group ID range (`/etc/subgid` equivalent).
    Gid,
}

/// Half-open contiguous ID range `[start, start + count)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubIdRange {
    /// First ID in the range.
    pub start: u32,
    /// Number of consecutive IDs in the range (`>= 1`).
    pub count: u32,
}

impl SubIdRange {
    /// Constructs a validated non-empty range that does not exceed
    /// `INVALID_ID` (`u32::MAX` is reserved as invalid sentinel).
    #[inline]
    pub const fn new(start: u32, count: u32) -> Result<Self, OciSandboxError> {
        if count == 0 {
            return Err(OciSandboxError::EmptyInput);
        }
        let end = match (start as u64).checked_add(count as u64) {
            Some(v) => v,
            None => return Err(OciSandboxError::Overflow),
        };
        if end > INVALID_ID as u64 {
            return Err(OciSandboxError::Overflow);
        }
        Ok(Self { start, count })
    }

    /// Returns exclusive upper bound as `u64`, or `None` on overflow.
    #[inline]
    pub const fn end_exclusive(self) -> Option<u64> {
        let end = match (self.start as u64).checked_add(self.count as u64) {
            Some(v) => v,
            None => return None,
        };
        if end > INVALID_ID as u64 {
            None
        } else {
            Some(end)
        }
    }

    /// Returns `true` if `id` lies within `[start, start + count)`.
    #[inline]
    pub const fn contains(self, id: u32) -> bool {
        match self.end_exclusive() {
            Some(end) => {
                let v = id as u64;
                v >= self.start as u64 && v < end
            }
            None => false,
        }
    }

    /// Returns `true` if `other` is completely contained inside `self`.
    #[inline]
    pub const fn contains_range(self, other: Self) -> bool {
        let (self_end, other_end) = match (self.end_exclusive(), other.end_exclusive()) {
            (Some(a), Some(b)) => (a, b),
            _ => return false,
        };
        other.count > 0 && other.start as u64 >= self.start as u64 && other_end <= self_end
    }

    /// Symmetric overlap predicate between two validated half-open ranges.
    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        let (a_end, b_end) = match (self.end_exclusive(), other.end_exclusive()) {
            (Some(a), Some(b)) => (a, b),
            _ => return false,
        };
        if self.count == 0 || other.count == 0 {
            return false;
        }
        (self.start as u64) < b_end && (other.start as u64) < a_end
    }

    /// Validates that a range is non-empty, overflow-free, and excludes root
    /// (`0`) and `INVALID_ID`.
    #[inline]
    pub const fn validate_unprivileged(self) -> Result<Self, OciSandboxError> {
        let r = match Self::new(self.start, self.count) {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if r.start == 0 {
            return Err(OciSandboxError::PrivilegedIdRejected);
        }
        Ok(r)
    }
}

/// Zero-SUID delegated subordinate ID grant issued to an unprivileged user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubIdGrant {
    /// Owning unprivileged host UID (`!= 0`, `!= INVALID_ID`).
    pub owner_uid: u32,
    /// Owning unprivileged host GID (`!= 0`, `!= INVALID_ID`).
    pub owner_gid: u32,
    /// UID or GID delegation kind.
    pub kind: SubIdKind,
    /// Delegated contiguous host ID range (excludes root `0`).
    pub range: SubIdRange,
    /// Strictly monotonic grant generation identifier.
    pub generation: u64,
    /// Whether this grant is currently active.
    pub active: bool,
    /// Mandatory `PR_SET_NO_NEW_PRIVS` flag backing the zero-SUID guarantee.
    pub no_new_privs: bool,
}

impl SubIdGrant {
    /// Issues a validated zero-SUID grant.
    ///
    /// Fails closed if `owner_uid == 0`, `owner_gid == 0`, either equals
    /// `INVALID_ID`, `no_new_privs == false`, `range` starts below
    /// [`MIN_SUBID_START`], or `range` includes the caller's own primary ID.
    #[inline]
    pub const fn new_unprivileged(
        owner_uid: u32,
        owner_gid: u32,
        kind: SubIdKind,
        range: SubIdRange,
        generation: u64,
        no_new_privs: bool,
    ) -> Result<Self, OciSandboxError> {
        if owner_uid == 0 || owner_uid == INVALID_ID || owner_gid == 0 || owner_gid == INVALID_ID {
            return Err(OciSandboxError::PrivilegedIdRejected);
        }
        if !no_new_privs {
            return Err(OciSandboxError::ZeroSuidRequired);
        }
        let validated = match range.validate_unprivileged() {
            Ok(v) => v,
            Err(e) => return Err(e),
        };
        if validated.start < MIN_SUBID_START {
            return Err(OciSandboxError::PrivilegedIdRejected);
        }
        let owner_primary = match kind {
            SubIdKind::Uid => owner_uid,
            SubIdKind::Gid => owner_gid,
        };
        if validated.contains(owner_primary) {
            return Err(OciSandboxError::RangeOverlap);
        }
        Ok(Self {
            owner_uid,
            owner_gid,
            kind,
            range: validated,
            generation,
            active: true,
            no_new_privs,
        })
    }

    /// Revokes this grant in place.
    #[inline]
    pub const fn revoke(&mut self) {
        self.active = false;
    }

    /// Returns `true` if this grant authorizes `outside_range` for `owner_uid`
    /// and `kind`.
    #[inline]
    pub const fn authorizes(
        &self,
        owner_uid: u32,
        kind: SubIdKind,
        outside_range: SubIdRange,
    ) -> bool {
        self.active
            && self.no_new_privs
            && self.owner_uid == owner_uid
            && matches!(
                (self.kind, kind),
                (SubIdKind::Uid, SubIdKind::Uid) | (SubIdKind::Gid, SubIdKind::Gid)
            )
            && self.range.contains_range(outside_range)
    }
}

/// One bijective container-to-host ID map extent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdMapEntry {
    /// Starting ID inside the user namespace.
    pub inside_id: u32,
    /// Starting ID on the host.
    pub outside_id: u32,
    /// Number of consecutively mapped IDs (`>= 1`).
    pub length: u32,
}

impl IdMapEntry {
    /// Returns the inside namespace range.
    #[inline]
    pub const fn inside_range(self) -> Result<SubIdRange, OciSandboxError> {
        SubIdRange::new(self.inside_id, self.length)
    }

    /// Returns the outside host range (must exclude root `0`).
    #[inline]
    pub const fn outside_range(self) -> Result<SubIdRange, OciSandboxError> {
        SubIdRange::validate_unprivileged(SubIdRange {
            start: self.outside_id,
            count: self.length,
        })
    }
}

/// Fixed-capacity bijective ID map enforcing zero-SUID delegated authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdMap<const N: usize = MAX_ID_MAP_EXTENTS> {
    kind: SubIdKind,
    entries: [IdMapEntry; N],
    len: usize,
}

impl<const N: usize> IdMap<N> {
    /// Creates an empty ID map for `kind`.
    #[inline]
    pub const fn new(kind: SubIdKind) -> Self {
        Self {
            kind,
            entries: [IdMapEntry {
                inside_id: 0,
                outside_id: 0,
                length: 0,
            }; N],
            len: 0,
        }
    }

    /// Returns the active map entries.
    #[inline]
    pub fn entries(&self) -> &[IdMapEntry] {
        &self.entries[..self.len]
    }

    /// Returns the map kind (`Uid` or `Gid`).
    #[inline]
    pub const fn kind(&self) -> SubIdKind {
        self.kind
    }

    /// Validates and inserts `entry` if it is non-overlapping on both sides and
    /// authorized for `owner_uid` without SUID privileges.
    ///
    /// An outside extent is authorized iff either:
    /// 1. `entry.length == 1 && entry.outside_id == owner_primary` (caller's own
    ///    unprivileged ID), or
    /// 2. an active matching [`SubIdGrant`] for `owner_uid` contains the entire
    ///    outside range.
    pub fn push_entry_checked(
        &mut self,
        entry: IdMapEntry,
        owner_uid: u32,
        owner_primary: u32,
        grants: &[SubIdGrant],
    ) -> Result<(), OciSandboxError> {
        if owner_uid == 0
            || owner_uid == INVALID_ID
            || owner_primary == 0
            || owner_primary == INVALID_ID
        {
            return Err(OciSandboxError::PrivilegedIdRejected);
        }
        if self.len >= N {
            return Err(OciSandboxError::CapacityExceeded);
        }
        let inside = entry.inside_range()?;
        let outside = entry.outside_range()?;

        let self_map = entry.length == 1 && entry.outside_id == owner_primary;
        if !self_map {
            let mut authorized = false;
            for g in grants {
                if g.authorizes(owner_uid, self.kind, outside) {
                    authorized = true;
                    break;
                }
            }
            if !authorized {
                return Err(OciSandboxError::GrantUnauthorized);
            }
        }

        for existing in self.entries() {
            let ex_in = existing.inside_range()?;
            let ex_out = existing.outside_range()?;
            if inside.overlaps(ex_in) || outside.overlaps(ex_out) {
                return Err(OciSandboxError::RangeOverlap);
            }
        }

        self.entries[self.len] = entry;
        self.len += 1;
        Ok(())
    }

    /// Translates a container namespace ID to its host ID, or `None` if unmapped.
    pub fn translate_to_host(&self, inside_id: u32) -> Option<u32> {
        for e in self.entries() {
            if let Ok(r) = e.inside_range()
                && r.contains(inside_id)
            {
                let offset = inside_id - e.inside_id;
                return e.outside_id.checked_add(offset);
            }
        }
        None
    }

    /// Translates a host ID back to its container namespace ID, or `None` if unmapped.
    pub fn translate_to_container(&self, outside_id: u32) -> Option<u32> {
        for e in self.entries() {
            if let Ok(r) = e.outside_range()
                && r.contains(outside_id)
            {
                let offset = outside_id - e.outside_id;
                return e.inside_id.checked_add(offset);
            }
        }
        None
    }

    /// Re-verifies that every extent in the map remains authorized under the
    /// currently active `grants` and maps no privileged host ID.
    pub fn is_zero_suid_valid(
        &self,
        owner_uid: u32,
        owner_primary: u32,
        grants: &[SubIdGrant],
    ) -> bool {
        if owner_uid == 0
            || owner_uid == INVALID_ID
            || owner_primary == 0
            || owner_primary == INVALID_ID
        {
            return false;
        }
        for e in self.entries() {
            let outside = match e.outside_range() {
                Ok(r) => r,
                Err(_) => return false,
            };
            if e.length == 1 && e.outside_id == owner_primary {
                continue;
            }
            let mut ok = false;
            for g in grants {
                if g.authorizes(owner_uid, self.kind, outside) {
                    ok = true;
                    break;
                }
            }
            if !ok {
                return false;
            }
        }
        true
    }
}

/// Fixed-capacity non-overlapping registry of delegated [`SubIdGrant`] records.
#[derive(Clone, Copy, Debug)]
pub struct SubIdRegistry<const MAX_GRANTS: usize = MAX_SUBID_GRANTS> {
    slots: [Option<SubIdGrant>; MAX_GRANTS],
    next_generation: u64,
}

impl<const MAX_GRANTS: usize> Default for SubIdRegistry<MAX_GRANTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_GRANTS: usize> SubIdRegistry<MAX_GRANTS> {
    /// Creates an empty registry starting at generation `1`.
    pub const fn new() -> Self {
        Self {
            slots: [None; MAX_GRANTS],
            next_generation: 1,
        }
    }

    /// Issues and stores a non-overlapping zero-SUID grant.
    pub fn issue_grant(
        &mut self,
        owner_uid: u32,
        owner_gid: u32,
        kind: SubIdKind,
        range: SubIdRange,
        no_new_privs: bool,
    ) -> Result<SubIdGrant, OciSandboxError> {
        let generation = self.next_generation;
        let grant = SubIdGrant::new_unprivileged(
            owner_uid,
            owner_gid,
            kind,
            range,
            generation,
            no_new_privs,
        )?;

        // Reject overlaps with any active grant of the same kind.
        let mut free_idx = None;
        for (i, slot) in self.slots.iter().enumerate() {
            match slot {
                Some(existing) if existing.active => {
                    let same_kind = matches!(
                        (existing.kind, kind),
                        (SubIdKind::Uid, SubIdKind::Uid) | (SubIdKind::Gid, SubIdKind::Gid)
                    );
                    if same_kind && existing.range.overlaps(grant.range) {
                        return Err(OciSandboxError::RangeOverlap);
                    }
                }
                _ => {
                    if free_idx.is_none() {
                        free_idx = Some(i);
                    }
                }
            }
        }

        let idx = free_idx.ok_or(OciSandboxError::CapacityExceeded)?;
        self.next_generation = generation.checked_add(1).ok_or(OciSandboxError::Overflow)?;
        self.slots[idx] = Some(grant);
        Ok(grant)
    }

    /// Revokes the active grant matching `generation`.
    pub fn revoke_grant(&mut self, generation: u64) -> Result<(), OciSandboxError> {
        for slot in &mut self.slots {
            if let Some(grant) = slot
                && grant.active
                && grant.generation == generation
            {
                grant.revoke();
                return Ok(());
            }
        }
        Err(OciSandboxError::GrantInactive)
    }

    /// Checks whether any two active grants of the same kind overlap.
    pub fn has_overlap(&self) -> bool {
        for (i, slot_a) in self.slots.iter().enumerate() {
            let a = match slot_a {
                Some(g) if g.active => *g,
                _ => continue,
            };
            for slot_b in self.slots.iter().skip(i + 1) {
                let b = match slot_b {
                    Some(g) if g.active => *g,
                    _ => continue,
                };
                let same_kind = matches!(
                    (a.kind, b.kind),
                    (SubIdKind::Uid, SubIdKind::Uid) | (SubIdKind::Gid, SubIdKind::Gid)
                );
                if same_kind && a.range.overlaps(b.range) {
                    return true;
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subid_grant_rejects_privileged_and_missing_no_new_privs() {
        let r = SubIdRange::new(100_000, 65_536).unwrap();
        assert_eq!(
            SubIdGrant::new_unprivileged(0, 1000, SubIdKind::Uid, r, 1, true),
            Err(OciSandboxError::PrivilegedIdRejected)
        );
        assert_eq!(
            SubIdGrant::new_unprivileged(1000, 1000, SubIdKind::Uid, r, 1, false),
            Err(OciSandboxError::ZeroSuidRequired)
        );
        let low = SubIdRange::new(1000, 100).unwrap();
        assert_eq!(
            SubIdGrant::new_unprivileged(1000, 1000, SubIdKind::Uid, low, 1, true),
            Err(OciSandboxError::PrivilegedIdRejected)
        );
        let root_range = SubIdRange::new(0, 10).unwrap();
        assert_eq!(
            root_range.validate_unprivileged(),
            Err(OciSandboxError::PrivilegedIdRejected)
        );
        assert_eq!(
            SubIdRange::new(INVALID_ID, 2),
            Err(OciSandboxError::Overflow)
        );
    }

    #[test]
    fn id_map_bijection_and_revocation() {
        let mut reg = SubIdRegistry::<4>::new();
        let r1 = SubIdRange::new(100_000, 65_536).unwrap();
        let g1 = reg
            .issue_grant(1000, 1000, SubIdKind::Uid, r1, true)
            .unwrap();
        assert!(!reg.has_overlap());

        // Overlapping range rejected for another user.
        let overlap = SubIdRange::new(150_000, 1000).unwrap();
        assert_eq!(
            reg.issue_grant(1001, 1001, SubIdKind::Uid, overlap, true),
            Err(OciSandboxError::RangeOverlap)
        );

        let grants = [g1];
        let mut map = IdMap::<MAX_ID_MAP_EXTENTS>::new(SubIdKind::Uid);
        // Self-mapping container uid 0 -> host uid 1000 allowed.
        map.push_entry_checked(
            IdMapEntry {
                inside_id: 0,
                outside_id: 1000,
                length: 1,
            },
            1000,
            1000,
            &grants,
        )
        .unwrap();
        // Delegated range mapped inside 1..=65536.
        map.push_entry_checked(
            IdMapEntry {
                inside_id: 1,
                outside_id: 100_000,
                length: 65_536,
            },
            1000,
            1000,
            &grants,
        )
        .unwrap();

        assert_eq!(map.translate_to_host(0), Some(1000));
        assert_eq!(map.translate_to_host(1), Some(100_000));
        assert_eq!(map.translate_to_container(100_005), Some(6));
        assert!(map.is_zero_suid_valid(1000, 1000, &grants));

        // Mapping host root 0 or unauthorized range rejected.
        assert_eq!(
            map.push_entry_checked(
                IdMapEntry {
                    inside_id: 70_000,
                    outside_id: 0,
                    length: 1
                },
                1000,
                1000,
                &grants
            ),
            Err(OciSandboxError::PrivilegedIdRejected)
        );
        assert_eq!(
            map.push_entry_checked(
                IdMapEntry {
                    inside_id: 70_000,
                    outside_id: 200_000,
                    length: 10
                },
                1000,
                1000,
                &grants
            ),
            Err(OciSandboxError::GrantUnauthorized)
        );

        // Revoking grant invalidates existing map check.
        let mut revoked = g1;
        revoked.revoke();
        assert!(!map.is_zero_suid_valid(1000, 1000, &[revoked]));
        reg.revoke_grant(g1.generation).unwrap();
        assert_eq!(
            reg.revoke_grant(g1.generation),
            Err(OciSandboxError::GrantInactive)
        );
    }
}
