use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::num::NonZeroU32;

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
