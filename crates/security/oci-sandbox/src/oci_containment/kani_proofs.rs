//! Bounded Kani model-checking harnesses (zero `kani::assume`).

use super::caps::{
    CapabilityMask, ContainmentTier, FORBIDDEN_CONTAINMENT_CAPS, MechanismProfile,
    effective_capabilities,
};
use super::dataset::{DatasetPool, DatasetState, validate_dataset_name_bytes};
use super::edera::LicenseClass;
use super::subid::{IdRange, ranges_overlap, validate_pair_disjoint};

#[kani::proof]
fn kani_id_range_overlap_symmetric_and_no_host_root() {
    let a = IdRange {
        container_start: kani::any(),
        host_start: kani::any(),
        count: kani::any(),
    };
    let b = IdRange {
        container_start: kani::any(),
        host_start: kani::any(),
        count: kani::any(),
    };
    let max_host_id: u32 = kani::any();

    assert_eq!(
        ranges_overlap(a.host_start, a.count, b.host_start, b.count),
        ranges_overlap(b.host_start, b.count, a.host_start, a.count)
    );
    if validate_pair_disjoint(a, b, max_host_id) {
        assert!(a.host_start >= 1 && b.host_start >= 1);
        assert!(a.count >= 1 && b.count >= 1);
        assert!(!ranges_overlap(
            a.host_start,
            a.count,
            b.host_start,
            b.count
        ));
        assert!(!ranges_overlap(
            a.container_start,
            a.count,
            b.container_start,
            b.count
        ));
    }
}

#[kani::proof]
fn kani_capability_intersection_monotone_and_forbids_root() {
    let tier_sel: u8 = kani::any();
    let tier = match tier_sel % 3 {
        0 => ContainmentTier::Tier1UserNs,
        1 => ContainmentTier::Tier2LandlockSeccomp,
        _ => ContainmentTier::Tier3MicroVmZfs,
    };
    let profile = MechanismProfile {
        tier,
        requested: CapabilityMask(kani::any()),
        seccomp: CapabilityMask(kani::any()),
        landlock: CapabilityMask(kani::any()),
        capsicum: CapabilityMask(kani::any()),
        allow_tier2_network: kani::any(),
    };
    let eff = effective_capabilities(&profile);
    assert!(eff.is_subset_of(profile.requested));
    assert!(eff.is_subset_of(profile.seccomp));
    assert!(eff.is_subset_of(profile.landlock));
    assert!(eff.is_subset_of(profile.capsicum));
    assert!(eff.is_subset_of(tier.ceiling()));
    assert_eq!(eff.0 & FORBIDDEN_CONTAINMENT_CAPS, 0);
}

#[kani::proof]
#[kani::unwind(10)]
fn kani_validate_dataset_name_rejects_traversal_and_empty() {
    let raw: [u8; 6] = kani::any();
    let len: usize = kani::any();
    let clamped = len % 7;
    let mut buf = [b'a'; 6];
    let mut i = 0;
    while i < clamped {
        buf[i] = match raw[i] & 3 {
            0 => b'/',
            1 => b'.',
            2 => b' ',
            _ => b'p',
        };
        i += 1;
    }
    let slice = &buf[..clamped];
    if validate_dataset_name_bytes(slice) {
        assert!(slice.len() >= 3);
        assert!(slice[0] != b'/');
        assert!(slice[slice.len() - 1] != b'/');
    }
    assert!(!validate_dataset_name_bytes(b""));
    assert!(!validate_dataset_name_bytes(b"pool/../etc"));
    assert!(!validate_dataset_name_bytes(b"no_slash"));
}

#[kani::proof]
#[kani::unwind(3)]
fn kani_dataset_pool_lifecycle_no_leak() {
    let pool: DatasetPool<2> = DatasetPool::new();
    let idx: usize = kani::any();
    let mount: bool = kani::any();
    if idx >= 2 {
        assert!(!pool.acquire(idx));
        return;
    }
    assert!(pool.acquire(idx));
    assert!(!pool.acquire(idx));
    if mount {
        assert!(pool.mark_mounted(idx));
    }
    assert!(pool.begin_reap(idx));
    assert!(!pool.begin_reap(idx));
    assert!(pool.finish_reap(idx));
    assert!(pool.recycle(idx));
    assert_eq!(pool.state(idx), Some(DatasetState::Free));
    let s = pool.summary();
    assert_eq!(s.free, 2);
    assert_eq!(s.active(), 0);
    assert_eq!(s.total_reaped, 1);
}

#[kani::proof]
fn kani_license_allowlist_fail_closed() {
    let tag: u8 = kani::any();
    let class = match tag % 9 {
        0 => LicenseClass::Mit,
        1 => LicenseClass::Apache2,
        2 => LicenseClass::MitOrApache2,
        3 => LicenseClass::Bsd2,
        4 => LicenseClass::Bsd3,
        5 => LicenseClass::Isc,
        6 => LicenseClass::CopyleftGpl,
        7 => LicenseClass::Proprietary,
        _ => LicenseClass::Unknown,
    };
    let excluded = matches!(
        class,
        LicenseClass::CopyleftGpl | LicenseClass::Proprietary | LicenseClass::Unknown
    );
    assert_eq!(class.is_permissive_allowlisted(), !excluded);
}
