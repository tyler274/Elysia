//! Pure-safe Linux `userfaultfd(2)` write-protect (`UFFDIO_WRITEPROTECT`) and
//! minor-fault (`UFFDIO_CONTINUE`) ABI contracts, plus a monotonic feature
//! negotiation latch.

/// Feature bit: page-fault write-protection support.
pub const UFFD_FEATURE_PAGEFAULT_FLAG_WP: u64 = 1 << 6;
/// Feature bit: minor fault handling on hugeTLBFS.
pub const UFFD_FEATURE_MINOR_HUGETLBFS: u64 = 1 << 9;
/// Feature bit: minor fault handling on shmem/tmpfs.
pub const UFFD_FEATURE_MINOR_SHMEM: u64 = 1 << 10;
/// Feature bit: write-protect unpopulated PTEs.
pub const UFFD_FEATURE_WP_UNPOPULATED: u64 = 1 << 12;
/// Feature bit: async write-protect tracking without synchronous fault.
pub const UFFD_FEATURE_WP_ASYNC: u64 = 1 << 15;

/// Supported `UFFDIO_API` feature mask for Linux 7.4+ WP and minor contracts.
pub const UFFD_WP_MINOR_FEATURE_MASK: u64 = UFFD_FEATURE_PAGEFAULT_FLAG_WP
    | UFFD_FEATURE_MINOR_HUGETLBFS
    | UFFD_FEATURE_MINOR_SHMEM
    | UFFD_FEATURE_WP_UNPOPULATED
    | UFFD_FEATURE_WP_ASYNC;

/// `UFFDIO_WRITEPROTECT` mode: enable write protection on the range.
pub const UFFDIO_WRITEPROTECT_MODE_WP: u64 = 1 << 0;
/// `UFFDIO_WRITEPROTECT` mode: do not wake blocked faulting threads.
pub const UFFDIO_WRITEPROTECT_MODE_DONTWAKE: u64 = 1 << 1;
/// Valid `UFFDIO_WRITEPROTECT` mode bitmask.
pub const UFFDIO_WRITEPROTECT_MODE_MASK: u64 =
    UFFDIO_WRITEPROTECT_MODE_WP | UFFDIO_WRITEPROTECT_MODE_DONTWAKE;

/// `UFFDIO_CONTINUE` mode: do not wake blocked faulting threads.
pub const UFFDIO_CONTINUE_MODE_DONTWAKE: u64 = 1 << 0;
/// `UFFDIO_CONTINUE` mode: resolve minor fault with write-protection enabled.
pub const UFFDIO_CONTINUE_MODE_WP: u64 = 1 << 1;
/// Valid `UFFDIO_CONTINUE` mode bitmask.
pub const UFFDIO_CONTINUE_MODE_MASK: u64 = UFFDIO_CONTINUE_MODE_DONTWAKE | UFFDIO_CONTINUE_MODE_WP;

/// Errors returned by Linux `userfaultfd` WP/minor validation helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UffdWpMinorError {
    /// Unknown or unsupported feature or mode bits (`EINVAL`).
    InvalidBits,
    /// Zero-length, unaligned, non-power-of-two, or overflowing range (`EINVAL`).
    InvalidRange,
    /// Requested operation requires a feature that was not negotiated (`EINVAL`).
    FeatureNotNegotiated,
    /// Instance is already closed (`EBADF`).
    Closed,
    /// Features were already negotiated on this instance (`EINVAL`).
    AlreadyNegotiated,
}

/// Validates a `UFFDIO_WRITEPROTECT` request against negotiated features.
pub const fn validate_writeprotect_req(
    start: u64,
    len: u64,
    page_size: u64,
    mode: u64,
    negotiated_features: u64,
) -> Result<u64, UffdWpMinorError> {
    if (negotiated_features & UFFD_FEATURE_PAGEFAULT_FLAG_WP) == 0 {
        return Err(UffdWpMinorError::FeatureNotNegotiated);
    }
    if (mode & !UFFDIO_WRITEPROTECT_MODE_MASK) != 0 {
        return Err(UffdWpMinorError::InvalidBits);
    }
    validate_wp_minor_range(start, len, page_size)
}

/// Validates a `UFFDIO_CONTINUE` minor-fault resolution request.
pub const fn validate_continue_req(
    start: u64,
    len: u64,
    page_size: u64,
    mode: u64,
    negotiated_features: u64,
) -> Result<u64, UffdWpMinorError> {
    let minor_mask = UFFD_FEATURE_MINOR_SHMEM | UFFD_FEATURE_MINOR_HUGETLBFS;
    if (negotiated_features & minor_mask) == 0 {
        return Err(UffdWpMinorError::FeatureNotNegotiated);
    }
    if (mode & !UFFDIO_CONTINUE_MODE_MASK) != 0 {
        return Err(UffdWpMinorError::InvalidBits);
    }
    if (mode & UFFDIO_CONTINUE_MODE_WP) != 0
        && (negotiated_features & UFFD_FEATURE_PAGEFAULT_FLAG_WP) == 0
    {
        return Err(UffdWpMinorError::FeatureNotNegotiated);
    }
    validate_wp_minor_range(start, len, page_size)
}

/// Checks non-zero, power-of-two page alignment and overflow-free end address.
pub const fn validate_wp_minor_range(
    start: u64,
    len: u64,
    page_size: u64,
) -> Result<u64, UffdWpMinorError> {
    if page_size == 0 || !page_size.is_power_of_two() || len == 0 {
        return Err(UffdWpMinorError::InvalidRange);
    }
    let mask = page_size - 1;
    if (start & mask) != 0 || (len & mask) != 0 {
        return Err(UffdWpMinorError::InvalidRange);
    }
    match start.checked_add(len) {
        Some(end) => Ok(end),
        None => Err(UffdWpMinorError::InvalidRange),
    }
}

/// Negotiates `UFFDIO_API` WP/minor feature bits fail-closed.
pub const fn negotiate_wp_minor_features(requested: u64) -> Result<u64, UffdWpMinorError> {
    if (requested & !UFFD_WP_MINOR_FEATURE_MASK) != 0 {
        return Err(UffdWpMinorError::InvalidBits);
    }
    Ok(requested)
}

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

const LATCH_NEGOTIATED: u64 = 1 << 62;
const LATCH_CLOSED: u64 = 1 << 63;

/// Lock-free single-shot feature latch for `UFFDIO_API` WP/minor state.
///
/// Once `close()` sets `LATCH_CLOSED`, it dominates all future negotiations and
/// `active_features()` returns `None`.
pub struct AtomicUffdFeatureLatch {
    state: AtomicU64,
}

impl Default for AtomicUffdFeatureLatch {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicUffdFeatureLatch {
    /// Creates an unnegotiated, open feature latch.
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Creates an unnegotiated, open feature latch (Loom variant).
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    /// Installs validated feature bits once if still open.
    pub fn negotiate(&self, requested: u64) -> Result<u64, UffdWpMinorError> {
        let feat = negotiate_wp_minor_features(requested)?;
        let next = feat | LATCH_NEGOTIATED;
        match self
            .state
            .compare_exchange(0, next, Ordering::AcqRel, Ordering::Acquire)
        {
            Ok(_) => Ok(feat),
            Err(cur) if (cur & LATCH_CLOSED) != 0 => Err(UffdWpMinorError::Closed),
            Err(_) => Err(UffdWpMinorError::AlreadyNegotiated),
        }
    }

    /// Permanently closes the latch, absorbing any negotiated feature state.
    pub fn close(&self) {
        self.state.fetch_or(LATCH_CLOSED, Ordering::AcqRel);
    }

    /// Returns the negotiated feature mask if negotiated and still open.
    pub fn active_features(&self) -> Option<u64> {
        let cur = self.state.load(Ordering::Acquire);
        if (cur & LATCH_CLOSED) != 0 || (cur & LATCH_NEGOTIATED) == 0 {
            None
        } else {
            Some(cur & UFFD_WP_MINOR_FEATURE_MASK)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wp_and_minor_validation_enforces_features_and_bounds() {
        let feat = UFFD_FEATURE_PAGEFAULT_FLAG_WP | UFFD_FEATURE_MINOR_SHMEM;
        assert_eq!(
            validate_writeprotect_req(0x2000, 0x1000, 4096, UFFDIO_WRITEPROTECT_MODE_WP, feat),
            Ok(0x3000)
        );
        assert_eq!(
            validate_writeprotect_req(
                0x2000,
                0x1000,
                4096,
                UFFDIO_WRITEPROTECT_MODE_WP,
                UFFD_FEATURE_MINOR_SHMEM
            ),
            Err(UffdWpMinorError::FeatureNotNegotiated)
        );
        assert_eq!(
            validate_continue_req(
                0x2000,
                0x1000,
                4096,
                UFFDIO_CONTINUE_MODE_WP | UFFDIO_CONTINUE_MODE_DONTWAKE,
                feat
            ),
            Ok(0x3000)
        );
        assert_eq!(
            validate_continue_req(
                0x2000,
                0x1000,
                4096,
                UFFDIO_CONTINUE_MODE_WP,
                UFFD_FEATURE_MINOR_SHMEM
            ),
            Err(UffdWpMinorError::FeatureNotNegotiated)
        );
        assert_eq!(
            validate_wp_minor_range(u64::MAX - 0xfff, 0x2000, 4096),
            Err(UffdWpMinorError::InvalidRange)
        );
        assert_eq!(
            negotiate_wp_minor_features(1 << 40),
            Err(UffdWpMinorError::InvalidBits)
        );
    }

    #[test]
    fn feature_latch_single_shot_and_absorbing_close() {
        let latch = AtomicUffdFeatureLatch::new();
        assert_eq!(latch.active_features(), None);
        assert_eq!(
            latch.negotiate(UFFD_FEATURE_PAGEFAULT_FLAG_WP),
            Ok(UFFD_FEATURE_PAGEFAULT_FLAG_WP)
        );
        assert_eq!(
            latch.active_features(),
            Some(UFFD_FEATURE_PAGEFAULT_FLAG_WP)
        );
        assert_eq!(
            latch.negotiate(UFFD_FEATURE_MINOR_SHMEM),
            Err(UffdWpMinorError::AlreadyNegotiated)
        );
        latch.close();
        assert_eq!(latch.active_features(), None);
        assert_eq!(
            latch.negotiate(UFFD_FEATURE_MINOR_SHMEM),
            Err(UffdWpMinorError::Closed)
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_uffd_feature_latch_close_absorbs() {
        loom::model(|| {
            let latch = Arc::new(AtomicUffdFeatureLatch::new());
            let l1 = Arc::clone(&latch);
            let l2 = Arc::clone(&latch);
            let t1 = thread::spawn(move || {
                let _ = l1.negotiate(UFFD_FEATURE_PAGEFAULT_FLAG_WP);
            });
            let t2 = thread::spawn(move || {
                l2.close();
            });
            t1.join().unwrap();
            t2.join().unwrap();
            assert_eq!(latch.active_features(), None);
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_wp_range_and_mode_fail_closed() {
        let start: u64 = kani::any();
        let len: u64 = kani::any();
        let mode: u64 = kani::any();
        let negotiated: u64 = kani::any();
        if let Ok(end) = validate_writeprotect_req(start, len, 4096, mode, negotiated) {
            assert!((negotiated & UFFD_FEATURE_PAGEFAULT_FLAG_WP) != 0);
            assert!((mode & !UFFDIO_WRITEPROTECT_MODE_MASK) == 0);
            assert!(len > 0);
            assert!((start & 4095) == 0);
            assert!((len & 4095) == 0);
            assert!(end > start);
        }
    }
}
