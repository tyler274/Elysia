use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use core::num::NonZeroU32;

/// Maximum number of positive and negative directory entries retained in memory
/// per mounted ext4 filesystem.
pub(super) const MAX_DENTRY_CACHE_ENTRIES: usize = 8_192;

/// Maximum ext4 directory entry name length in bytes.
pub(super) const MAX_DENTRY_NAME_LEN: usize = 255;

/// Returns `true` when `name_len` can be cached under a non-zero `capacity`.
#[inline]
pub(crate) const fn should_cache_dentry_name(name_len: usize, capacity: usize) -> bool {
    capacity > 0 && name_len > 0 && name_len <= MAX_DENTRY_NAME_LEN
}

/// Returns `true` when inserting a new entry requires clearing the cache to
/// stay within `capacity`.
#[inline]
pub(crate) const fn dentry_cache_needs_evict(len: usize, capacity: usize, exists: bool) -> bool {
    !exists && len >= capacity
}

/// Cached result of a case-sensitive directory lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DentryCacheEntry {
    /// Positive hit carrying the child inode number and its `(file_type, generation)` tag.
    Hit { id: NonZeroU32, tag: u64 },
    /// Negative hit (`ENOENT`).
    Negative,
}

/// Bounded positive and negative directory-entry cache keyed by
/// `(parent_inode, name)`.
///
/// Callers serialize lookups and namespace mutations with the filesystem
/// `namespace` lock and invalidate affected entries on every mutation.
pub(super) struct DentryCache {
    dirs: BTreeMap<NonZeroU32, BTreeMap<String, DentryCacheEntry>>,
    len: usize,
    capacity: usize,
}

impl DentryCache {
    pub(super) const fn new() -> Self {
        Self::with_capacity(MAX_DENTRY_CACHE_ENTRIES)
    }

    pub(super) const fn with_capacity(capacity: usize) -> Self {
        Self {
            dirs: BTreeMap::new(),
            len: 0,
            capacity,
        }
    }

    pub(super) fn get(&self, parent: NonZeroU32, name: &str) -> Option<DentryCacheEntry> {
        self.dirs
            .get(&parent)
            .and_then(|children| children.get(name))
            .copied()
    }

    pub(super) fn insert(&mut self, parent: NonZeroU32, name: &str, entry: DentryCacheEntry) {
        if !should_cache_dentry_name(name.len(), self.capacity) {
            return;
        }
        let exists = self
            .dirs
            .get(&parent)
            .is_some_and(|children| children.contains_key(name));
        if dentry_cache_needs_evict(self.len, self.capacity, exists) {
            self.clear();
        }
        let children = self.dirs.entry(parent).or_default();
        if children.insert(name.to_owned(), entry).is_none() {
            self.len += 1;
        }
    }

    pub(super) fn invalidate(&mut self, parent: NonZeroU32, name: &str) {
        if let Some(children) = self.dirs.get_mut(&parent) {
            if children.remove(name).is_some() {
                self.len -= 1;
            }
            if children.is_empty() {
                self.dirs.remove(&parent);
            }
        }
    }

    pub(super) fn invalidate_dir(&mut self, parent: NonZeroU32) {
        if let Some(children) = self.dirs.remove(&parent) {
            self.len -= children.len();
        }
    }

    pub(super) fn clear(&mut self) {
        self.dirs.clear();
        self.len = 0;
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.len
    }
}

/// Shares live inodes, without retaining every inode ever visited.
/// Each entry stores a caller-supplied identity tag (file type + generation)
/// so a reused inode number never returns a stale entry of a different type.
pub(super) struct InodeCache<T> {
    entries: BTreeMap<NonZeroU32, (u64, Weak<T>)>,
    reap_threshold: usize,
}

/// Computes the next geometric reap watermark after a `retain` pass, keeping
/// a floor of `2` so transient single-child traversals stay bounded while
/// concurrent live working sets amortize `retain` to `O(N)`.
#[inline]
pub(crate) const fn next_reap_threshold(live_count: usize) -> usize {
    let doubled = live_count.saturating_mul(2);
    if doubled < 2 { 2 } else { doubled }
}

impl<T> InodeCache<T> {
    pub(super) fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
            reap_threshold: 2,
        }
    }

    fn maybe_reap(&mut self) {
        // Reap only once the map reaches the geometric watermark: transient
        // traversals stay <= 2 entries, while large live sets avoid O(N^2) scans.
        if self.entries.len() >= self.reap_threshold {
            self.entries
                .retain(|_, (_, inode)| inode.strong_count() != 0);
            self.reap_threshold = next_reap_threshold(self.entries.len());
        }
    }

    pub(super) fn get_or_insert_with(
        &mut self,
        id: NonZeroU32,
        tag: u64,
        create: impl FnOnce() -> T,
    ) -> Arc<T> {
        if let Some((existing_tag, weak)) = self.entries.get(&id)
            && *existing_tag == tag
            && let Some(existing) = weak.upgrade()
        {
            return existing;
        }
        self.maybe_reap();
        let inode = Arc::new(create());
        self.entries.insert(id, (tag, Arc::downgrade(&inode)));
        inode
    }

    pub(super) fn insert_fresh(&mut self, id: NonZeroU32, tag: u64, value: T) -> Arc<T> {
        self.maybe_reap();
        let inode = Arc::new(value);
        self.entries.insert(id, (tag, Arc::downgrade(&inode)));
        inode
    }

    pub(super) fn get(&self, id: NonZeroU32, tag: u64) -> Option<Arc<T>> {
        self.entries
            .get(&id)
            .filter(|(existing_tag, _)| *existing_tag == tag)
            .and_then(|(_, weak)| weak.upgrade())
    }

    pub(super) fn remove(&mut self, id: NonZeroU32) {
        self.entries.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shares_live_inodes_and_reaps_closed_inodes() {
        let mut cache = InodeCache::new();
        let root_id = NonZeroU32::new(2).unwrap();
        let root = cache.get_or_insert_with(root_id, 1, || 42);
        assert!(Arc::ptr_eq(
            &root,
            &cache.get_or_insert_with(root_id, 1, || 0)
        ));
        for id in 3..4096 {
            let inode = cache.get_or_insert_with(NonZeroU32::new(id).unwrap(), 1, || id);
            assert!(cache.entries.len() <= 2);
            drop(inode);
        }
        assert_eq!(*root, 42);
    }

    #[test]
    fn inode_number_reuse_does_not_share_unlinked_state() {
        let mut cache = InodeCache::new();
        let id = NonZeroU32::new(10).unwrap();
        let old = cache.get_or_insert_with(id, 1, || 1);
        cache.remove(id);
        let new = cache.get_or_insert_with(id, 1, || 2);
        assert!(!Arc::ptr_eq(&old, &new));
        assert_eq!((*old, *new), (1, 2));
    }

    #[test]
    fn insert_fresh_and_tag_mismatch_replace_live_entry() {
        let mut cache = InodeCache::new();
        let id = NonZeroU32::new(77).unwrap();
        let old_file = cache.get_or_insert_with(id, 1, || "file");
        // Tag mismatch (e.g. reused inode now a directory) must not return old file.
        assert!(cache.get(id, 2).is_none());
        let new_dir = cache.insert_fresh(id, 2, "dir");
        assert!(!Arc::ptr_eq(&old_file, &new_dir));
        assert_eq!((*old_file, *new_dir), ("file", "dir"));
        assert!(Arc::ptr_eq(&new_dir, &cache.get(id, 2).unwrap()));
        // Same tag with insert_fresh still replaces when a new inode is created.
        let newer = cache.insert_fresh(id, 2, "dir2");
        assert!(!Arc::ptr_eq(&new_dir, &newer));
        assert_eq!(*newer, "dir2");
    }

    #[test]
    fn concurrent_live_inodes_scale_and_reap_dead_entries() {
        let mut cache = InodeCache::new();
        let mut held = alloc::vec::Vec::new();
        for id in 2..130 {
            held.push(cache.get_or_insert_with(NonZeroU32::new(id).unwrap(), 1, || id));
        }
        assert_eq!(cache.entries.len(), 128);
        assert!(cache.reap_threshold >= 128);
        held.truncate(16);
        let _ = cache.get_or_insert_with(NonZeroU32::new(500).unwrap(), 1, || 500);
        let _ = cache.get_or_insert_with(NonZeroU32::new(501).unwrap(), 1, || 501);
        assert!(cache.entries.len() <= cache.reap_threshold + 1);
    }

    #[test]
    fn dentry_cache_positive_negative_and_invalidation() {
        let mut cache = DentryCache::with_capacity(4);
        let root = NonZeroU32::new(2).unwrap();
        let child = NonZeroU32::new(10).unwrap();
        let other = NonZeroU32::new(20).unwrap();

        assert_eq!(cache.get(root, "nix"), None);
        cache.insert(root, "nix", DentryCacheEntry::Hit { id: child, tag: 7 });
        cache.insert(root, "missing", DentryCacheEntry::Negative);
        assert_eq!(
            cache.get(root, "nix"),
            Some(DentryCacheEntry::Hit { id: child, tag: 7 })
        );
        assert_eq!(cache.get(root, "missing"), Some(DentryCacheEntry::Negative));
        assert_eq!(cache.len(), 2);

        // Overwrite keeps count exact.
        cache.insert(root, "nix", DentryCacheEntry::Hit { id: child, tag: 8 });
        assert_eq!(cache.len(), 2);
        assert_eq!(
            cache.get(root, "nix"),
            Some(DentryCacheEntry::Hit { id: child, tag: 8 })
        );

        // Invalidate removes only the targeted entry and drops empty parent maps.
        cache.invalidate(root, "nix");
        assert_eq!(cache.get(root, "nix"), None);
        assert_eq!(cache.get(root, "missing"), Some(DentryCacheEntry::Negative));
        assert_eq!(cache.len(), 1);

        cache.insert(child, "store", DentryCacheEntry::Hit { id: other, tag: 2 });
        assert_eq!(cache.len(), 2);
        cache.invalidate_dir(child);
        assert_eq!(cache.get(child, "store"), None);
        assert_eq!(cache.len(), 1);

        cache.invalidate(root, "missing");
        assert_eq!(cache.len(), 0);
        assert!(cache.dirs.is_empty());
    }

    #[test]
    fn dentry_cache_enforces_capacity_and_name_bounds() {
        let mut cache = DentryCache::with_capacity(2);
        let dir = NonZeroU32::new(5).unwrap();
        let id1 = NonZeroU32::new(11).unwrap();
        let id2 = NonZeroU32::new(12).unwrap();
        let id3 = NonZeroU32::new(13).unwrap();

        let long_name = "a".repeat(MAX_DENTRY_NAME_LEN + 1);
        cache.insert(dir, "", DentryCacheEntry::Negative);
        cache.insert(dir, &long_name, DentryCacheEntry::Negative);
        assert_eq!(cache.len(), 0);

        cache.insert(dir, "a", DentryCacheEntry::Hit { id: id1, tag: 1 });
        cache.insert(dir, "b", DentryCacheEntry::Hit { id: id2, tag: 1 });
        assert_eq!(cache.len(), 2);

        // Updating an existing entry at capacity does not evict peers.
        cache.insert(dir, "a", DentryCacheEntry::Hit { id: id1, tag: 2 });
        assert_eq!(cache.len(), 2);
        assert_eq!(
            cache.get(dir, "b"),
            Some(DentryCacheEntry::Hit { id: id2, tag: 1 })
        );

        // Inserting a new entry past capacity clears before inserting.
        cache.insert(dir, "c", DentryCacheEntry::Hit { id: id3, tag: 1 });
        assert_eq!(cache.len(), 1);
        assert_eq!(
            cache.get(dir, "c"),
            Some(DentryCacheEntry::Hit { id: id3, tag: 1 })
        );
        assert_eq!(cache.get(dir, "a"), None);
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_next_reap_threshold_floor_and_monotonic() {
    let live: usize = kani::any();
    let t = next_reap_threshold(live);
    assert!(t >= 2);
    if live <= usize::MAX / 2 {
        assert_eq!(t, (live * 2).max(2));
        assert!(t >= live);
    } else {
        assert_eq!(t, usize::MAX);
    }
}

#[cfg(kani)]
#[kani::proof]
fn kani_dentry_cache_bounds() {
    let name_len: usize = kani::any();
    let capacity: usize = kani::any();
    let len: usize = kani::any();
    let exists: bool = kani::any();

    let cacheable = should_cache_dentry_name(name_len, capacity);
    assert_eq!(
        cacheable,
        capacity > 0 && name_len > 0 && name_len <= MAX_DENTRY_NAME_LEN
    );

    let evict = dentry_cache_needs_evict(len, capacity, exists);
    assert_eq!(evict, !exists && len >= capacity);
    if cacheable && !exists {
        let next_len = if evict { 1 } else { len + 1 };
        assert!(next_len <= capacity);
    }
}
