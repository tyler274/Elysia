use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use core::num::NonZeroU32;

/// Shares live inodes, without retaining every inode ever visited.
pub(super) struct InodeCache<T> {
    entries: BTreeMap<NonZeroU32, Weak<T>>,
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

    pub(super) fn get_or_insert_with(
        &mut self,
        id: NonZeroU32,
        create: impl FnOnce() -> T,
    ) -> Arc<T> {
        if let Some(existing) = self.entries.get(&id).and_then(Weak::upgrade) {
            return existing;
        }
        // Reap only once the map reaches the geometric watermark: transient
        // traversals stay <= 2 entries, while large live sets avoid O(N^2) scans.
        if self.entries.len() >= self.reap_threshold {
            self.entries.retain(|_, inode| inode.strong_count() != 0);
            self.reap_threshold = next_reap_threshold(self.entries.len());
        }
        let inode = Arc::new(create());
        self.entries.insert(id, Arc::downgrade(&inode));
        inode
    }

    pub(super) fn get(&self, id: NonZeroU32) -> Option<Arc<T>> {
        self.entries.get(&id).and_then(Weak::upgrade)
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
        let root = cache.get_or_insert_with(root_id, || 42);
        assert!(Arc::ptr_eq(&root, &cache.get_or_insert_with(root_id, || 0)));
        for id in 3..4096 {
            let inode = cache.get_or_insert_with(NonZeroU32::new(id).unwrap(), || id);
            assert!(cache.entries.len() <= 2);
            drop(inode);
        }
        assert_eq!(*root, 42);
    }

    #[test]
    fn inode_number_reuse_does_not_share_unlinked_state() {
        let mut cache = InodeCache::new();
        let id = NonZeroU32::new(10).unwrap();
        let old = cache.get_or_insert_with(id, || 1);
        cache.remove(id);
        let new = cache.get_or_insert_with(id, || 2);
        assert!(!Arc::ptr_eq(&old, &new));
        assert_eq!((*old, *new), (1, 2));
    }

    #[test]
    fn concurrent_live_inodes_scale_and_reap_dead_entries() {
        let mut cache = InodeCache::new();
        let mut held = alloc::vec::Vec::new();
        for id in 2..130 {
            held.push(cache.get_or_insert_with(NonZeroU32::new(id).unwrap(), || id));
        }
        assert_eq!(cache.entries.len(), 128);
        assert!(cache.reap_threshold >= 128);
        held.truncate(16);
        let _ = cache.get_or_insert_with(NonZeroU32::new(500).unwrap(), || 500);
        let _ = cache.get_or_insert_with(NonZeroU32::new(501).unwrap(), || 501);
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
