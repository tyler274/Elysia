//! `#[ktest]` regression tests for `memfd_secret(2)` quota/drop serialization.
//!
//! Kept outside `memfd_secret.rs` because `ktest_impl!` expands an `unsafe`
//! linker-section registration block, which conflicts with
//! `#![forbid(unsafe_code)]` inside `memfd_secret.rs`.

use super::memfd_secret::{SecretSizeState, apply_truncate_locked, release_secret_inode_locked};
use super::shared_anon::SharedAnon;
use crate::sync::SpinLock;
use elysia_lib::error::KernelError;
use elysia_lib::memory::PAGE_SIZE;
use elysia_lib::memory::asi_secret::AtomicSecretQuota;
use elysia_macros::ktest;

#[ktest]
fn memfd_secret_truncate_and_drop_preserve_quota_invariant() {
    let quota = AtomicSecretQuota::new(4);
    let backing = SharedAnon::new();
    let state = SpinLock::new(SecretSizeState::new());

    {
        let mut guard = state.lock_save_irq();
        apply_truncate_locked(&mut guard, &backing, &quota, 2 * PAGE_SIZE).unwrap();
        assert_eq!(guard.size, 2 * PAGE_SIZE);
        assert_eq!(guard.reserved_pages, 2);
        assert_eq!(quota.live_pages(), 2);

        // Exceeding the quota must fail closed without mutating state.
        assert_eq!(
            apply_truncate_locked(&mut guard, &backing, &quota, 5 * PAGE_SIZE),
            Err(KernelError::NoMemory)
        );
        assert_eq!(guard.size, 2 * PAGE_SIZE);
        assert_eq!(guard.reserved_pages, 2);
        assert_eq!(quota.live_pages(), 2);

        // Shrinking releases only the delta.
        apply_truncate_locked(&mut guard, &backing, &quota, PAGE_SIZE).unwrap();
        assert_eq!(guard.size, PAGE_SIZE);
        assert_eq!(guard.reserved_pages, 1);
        assert_eq!(quota.live_pages(), 1);
    }

    // Dropping releases the exact remaining pages and marks the inode dropped.
    release_secret_inode_locked(&state, &backing, &quota);
    assert_eq!(quota.live_pages(), 0);
    // Repeating drop must be idempotent (zero double-release).
    release_secret_inode_locked(&state, &backing, &quota);
    assert_eq!(quota.live_pages(), 0);

    // Any late truncate serialized after drop must fail closed with zero quota drift.
    let mut guard = state.lock_save_irq();
    assert!(guard.dropped);
    assert_eq!(
        apply_truncate_locked(&mut guard, &backing, &quota, PAGE_SIZE),
        Err(KernelError::InvalidValue)
    );
    assert_eq!(guard.size, 0);
    assert_eq!(guard.reserved_pages, 0);
    assert_eq!(quota.live_pages(), 0);
}
