//! Adversarial unit tests for `fs-ext4`'s bounded `DentryCache` and `InodeCache`.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::num::NonZeroU32;

use super::cache::{
    DentryCache, DentryCacheEntry, InodeCache, MAX_DENTRY_CACHE_ENTRIES, MAX_DENTRY_NAME_LEN,
    dentry_cache_needs_evict, should_cache_dentry_name,
};

fn nz(v: u32) -> NonZeroU32 {
    NonZeroU32::new(v).unwrap()
}

#[test]
fn dentry_cache_zero_capacity_and_boundary_lengths_fail_closed() {
    assert!(!should_cache_dentry_name(0, 0));
    assert!(!should_cache_dentry_name(1, 0));
    assert!(!should_cache_dentry_name(MAX_DENTRY_NAME_LEN, 0));
    assert!(!should_cache_dentry_name(usize::MAX, 1));
    assert!(!should_cache_dentry_name(0, MAX_DENTRY_CACHE_ENTRIES));
    assert!(should_cache_dentry_name(1, 1));
    assert!(should_cache_dentry_name(MAX_DENTRY_NAME_LEN, 1));
    assert!(!should_cache_dentry_name(MAX_DENTRY_NAME_LEN + 1, 1));

    let mut zero = DentryCache::with_capacity(0);
    zero.insert(nz(2), "etc", DentryCacheEntry::Negative);
    zero.insert(nz(2), "bin", DentryCacheEntry::Hit { id: nz(3), tag: 1 });
    assert_eq!(zero.len(), 0);
    assert_eq!(zero.get(nz(2), "etc"), None);
    assert_eq!(zero.get(nz(2), "bin"), None);

    // Exact byte-length boundary with multi-byte UTF-8: 127 x 'é' (254 bytes) + 'a' = 255 bytes
    // fits; 128 x 'é' = 256 bytes must be rejected even though char count is 128.
    let mut cache = DentryCache::with_capacity(4);
    let mut utf8_255 = String::new();
    for _ in 0..127 {
        utf8_255.push('\u{00e9}');
    }
    utf8_255.push('a');
    assert_eq!(utf8_255.len(), MAX_DENTRY_NAME_LEN);
    let mut utf8_256 = String::new();
    for _ in 0..128 {
        utf8_256.push('\u{00e9}');
    }
    assert_eq!(utf8_256.len(), MAX_DENTRY_NAME_LEN + 1);

    cache.insert(nz(2), &utf8_255, DentryCacheEntry::Negative);
    cache.insert(nz(2), &utf8_256, DentryCacheEntry::Negative);
    assert_eq!(
        cache.get(nz(2), &utf8_255),
        Some(DentryCacheEntry::Negative)
    );
    assert_eq!(cache.get(nz(2), &utf8_256), None);
    assert_eq!(cache.len(), 1);
}

#[test]
fn dentry_cache_eviction_predicate_and_capacity_thrash_stay_bounded() {
    assert!(!dentry_cache_needs_evict(0, 0, true));
    assert!(dentry_cache_needs_evict(0, 0, false));
    assert!(!dentry_cache_needs_evict(usize::MAX, usize::MAX, true));
    assert!(dentry_cache_needs_evict(usize::MAX, usize::MAX, false));
    assert!(!dentry_cache_needs_evict(3, 4, false));
    assert!(dentry_cache_needs_evict(4, 4, false));
    assert!(!dentry_cache_needs_evict(4, 4, true));

    let cap = 8usize;
    let mut cache = DentryCache::with_capacity(cap);
    for i in 0..200u32 {
        let parent = nz(2 + (i % 5));
        let name = format!("entry-{i}");
        let entry = if i % 3 == 0 {
            DentryCacheEntry::Negative
        } else {
            DentryCacheEntry::Hit {
                id: nz(100 + i),
                tag: (2u64 << 32) | u64::from(i),
            }
        };
        cache.insert(parent, &name, entry);
        assert!(cache.len() <= cap, "len={} exceeded cap={cap}", cache.len());
        assert_eq!(cache.get(parent, &name), Some(entry));
    }

    // Overwriting an existing key at full capacity must not evict peers.
    let mut full = DentryCache::with_capacity(2);
    full.insert(nz(2), "a", DentryCacheEntry::Hit { id: nz(10), tag: 1 });
    full.insert(nz(2), "b", DentryCacheEntry::Hit { id: nz(11), tag: 1 });
    full.insert(nz(2), "a", DentryCacheEntry::Hit { id: nz(10), tag: 9 });
    assert_eq!(full.len(), 2);
    assert_eq!(
        full.get(nz(2), "b"),
        Some(DentryCacheEntry::Hit { id: nz(11), tag: 1 })
    );
    assert_eq!(
        full.get(nz(2), "a"),
        Some(DentryCacheEntry::Hit { id: nz(10), tag: 9 })
    );
}

#[test]
fn dentry_cache_default_limit_flushes_instead_of_growing_unbounded() {
    let mut cache = DentryCache::new();
    let parent = nz(2);
    for i in 0..MAX_DENTRY_CACHE_ENTRIES {
        let name = format!("f{i}");
        cache.insert(parent, &name, DentryCacheEntry::Negative);
    }
    assert_eq!(cache.len(), MAX_DENTRY_CACHE_ENTRIES);

    // One entry past MAX_DENTRY_CACHE_ENTRIES triggers a bounded reset.
    cache.insert(parent, "overflow", DentryCacheEntry::Negative);
    assert_eq!(cache.len(), 1);
    assert_eq!(cache.get(parent, "f0"), None);
    assert_eq!(
        cache.get(parent, "overflow"),
        Some(DentryCacheEntry::Negative)
    );
}

#[test]
fn dentry_cache_dot_dotdot_boundary_and_safe_noop_invalidations() {
    // DentryCache itself is a length-bounded map; "." / ".." exclusion is
    // enforced by Ext4Inode::lookup in lib.rs before calling get/insert.
    let mut cache = DentryCache::with_capacity(4);
    let parent = nz(2);
    cache.insert(parent, ".", DentryCacheEntry::Hit { id: nz(2), tag: 1 });
    cache.insert(parent, "..", DentryCacheEntry::Hit { id: nz(2), tag: 1 });
    assert_eq!(cache.len(), 2);

    // Invalidating absent entries or parents never underflows len.
    cache.invalidate(nz(999), "missing");
    cache.invalidate(parent, "missing");
    cache.invalidate_dir(nz(999));
    assert_eq!(cache.len(), 2);

    cache.invalidate(parent, ".");
    cache.invalidate(parent, "..");
    assert_eq!(cache.len(), 0);
    cache.invalidate(parent, ".");
    assert_eq!(cache.len(), 0);
}

#[test]
fn dentry_cache_mutation_and_failed_op_invalidation_sequences() {
    let mut cache = DentryCache::with_capacity(8);
    let old_dir = nz(2);
    let new_dir = nz(3);
    let sub_dir = nz(4);

    // Lookup miss -> negative cache -> create invalidation clears stale Negative.
    cache.insert(old_dir, "target", DentryCacheEntry::Negative);
    assert_eq!(
        cache.get(old_dir, "target"),
        Some(DentryCacheEntry::Negative)
    );
    cache.invalidate(old_dir, "target");
    assert_eq!(cache.get(old_dir, "target"), None);

    // Create/link succeeded -> lookup populates Hit -> failed unlink still invalidates defensively.
    let file_tag_v1 = (1u64 << 32) | 10;
    cache.insert(
        old_dir,
        "target",
        DentryCacheEntry::Hit {
            id: nz(42),
            tag: file_tag_v1,
        },
    );
    cache.invalidate(old_dir, "target");
    assert_eq!(cache.get(old_dir, "target"), None);

    // Rename across directories invalidates both old and new names without touching siblings.
    cache.insert(
        old_dir,
        "src",
        DentryCacheEntry::Hit {
            id: nz(50),
            tag: file_tag_v1,
        },
    );
    cache.insert(old_dir, "sibling", DentryCacheEntry::Negative);
    cache.insert(new_dir, "dst", DentryCacheEntry::Negative);
    cache.invalidate(new_dir, "dst");
    cache.invalidate(old_dir, "src");
    assert_eq!(cache.get(old_dir, "src"), None);
    assert_eq!(cache.get(new_dir, "dst"), None);
    assert_eq!(
        cache.get(old_dir, "sibling"),
        Some(DentryCacheEntry::Negative)
    );

    // Removing a directory or toggling casefold invalidates only that directory's entries.
    cache.insert(
        sub_dir,
        "child_a",
        DentryCacheEntry::Hit {
            id: nz(60),
            tag: file_tag_v1,
        },
    );
    cache.insert(sub_dir, "child_b", DentryCacheEntry::Negative);
    assert_eq!(cache.len(), 3);
    cache.invalidate_dir(sub_dir);
    assert_eq!(cache.get(sub_dir, "child_a"), None);
    assert_eq!(cache.get(sub_dir, "child_b"), None);
    assert_eq!(
        cache.get(old_dir, "sibling"),
        Some(DentryCacheEntry::Negative)
    );
    assert_eq!(cache.len(), 1);
}

#[test]
fn inode_cache_rejects_generation_and_type_tag_mismatches() {
    let mut inodes = InodeCache::<u32>::new();
    let id = nz(100);
    let reg_gen1 = (1u64 << 32) | 1;
    let reg_gen2 = (1u64 << 32) | 2;
    let dir_gen1 = (2u64 << 32) | 1;

    let live = inodes.get_or_insert_with(id, reg_gen1, || 111);
    assert_eq!(*live, 111);

    // Exact tag matches; different generation or file type with same inode id must miss.
    let hit = inodes.get(id, reg_gen1).expect("exact tag matches");
    assert!(Arc::ptr_eq(&live, &hit));
    assert!(inodes.get(id, reg_gen2).is_none());
    assert!(inodes.get(id, dir_gen1).is_none());

    // After eviction or explicit drop, a reused inode id with a new tag never yields the old handle.
    inodes.remove(id);
    assert!(inodes.get(id, reg_gen1).is_none());
    let fresh = inodes.get_or_insert_with(id, reg_gen2, || 222);
    assert_eq!(*fresh, 222);
    assert!(!Arc::ptr_eq(&live, &fresh));
    assert!(inodes.get(id, reg_gen1).is_none());
}
