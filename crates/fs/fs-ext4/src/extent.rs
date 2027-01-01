//! ext4plus owns extent decoding. Check the physical byte range it passes to
//! the adapter before BlockBuffer computes the exclusive end with `+`.

pub(crate) fn fits(start: u64, len: u64, limit: u64) -> bool {
    start <= limit && len <= limit - start
}

#[cfg(kani)]
#[kani::proof]
fn extent_is_contained_without_wrap() {
    let start: u64 = kani::any();
    let len: u64 = kani::any();
    let limit: u64 = kani::any();
    let delta: u64 = kani::any();
    let ok = fits(start, len, limit);
    assert_eq!(ok, u128::from(start) + u128::from(len) <= u128::from(limit));
    if ok && delta < len {
        assert!(start + delta < limit);
        assert!(fits(start + delta, len - delta, limit));
    }
}

#[cfg(kani)]
#[kani::proof]
fn unused_inodes_arithmetic_never_underflows_or_overflows() {
    let ipg: u32 = kani::any();
    let unused: u32 = kani::any();
    let inode_num: u32 = kani::any();
    if ipg == 0 {
        return;
    }

    match ext4plus::checked_used_inode_prefix(ipg, unused) {
        None => {
            assert!(unused > ipg);
        }
        Some(used_prefix) => {
            assert!(used_prefix <= ipg);
            assert_eq!(u64::from(used_prefix) + u64::from(unused), u64::from(ipg));
            if inode_num < ipg {
                let next_unused = ext4plus::next_unused_inodes_count(ipg, used_prefix, inode_num)
                    .expect("valid inode_num must produce a value");
                assert!(next_unused <= unused);
                assert!(next_unused < ipg);
                assert!(u64::from(inode_num) + 1 + u64::from(next_unused) <= u64::from(ipg));
            } else {
                assert!(ext4plus::next_unused_inodes_count(ipg, used_prefix, inode_num).is_none());
            }
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn next_bg_id_is_bounded_and_bijective_over_window() {
    let bg_count = u32::from(kani::any::<u8>()) + 1;
    let start_bg = u32::from(kani::any::<u8>());
    let step1 = u32::from(kani::any::<u8>());
    let step2 = u32::from(kani::any::<u8>());
    if !(start_bg < bg_count && step1 < bg_count && step2 < bg_count) {
        return;
    }

    let id1 = ext4plus::next_bg_id(start_bg, step1, bg_count);
    let id2 = ext4plus::next_bg_id(start_bg, step2, bg_count);
    assert!(id1 < bg_count);
    assert!(id2 < bg_count);
    if step1 != step2 {
        assert_ne!(id1, id2);
    }
    if step1 == 0 {
        assert_eq!(id1, start_bg);
    }
    if step1 < bg_count - 1 {
        let next = ext4plus::next_bg_id(start_bg, step1 + 1, bg_count);
        let expected_next = if id1 == bg_count - 1 { 0 } else { id1 + 1 };
        assert_eq!(next, expected_next);
    }
}

#[cfg(kani)]
#[kani::proof]
fn dir_checksum_tail_only_matches_exact_end_record() {
    let has_csum: bool = kani::any();
    let block_size = 64usize;
    let mut buf = [0u8; 64];
    let off = usize::from(kani::any::<u8>());
    let rec_len = usize::from(kani::any::<u8>());
    let inode_b0: u8 = kani::any();
    let name_len: u8 = kani::any();
    let file_type: u8 = kani::any();

    if off + 12 <= block_size {
        buf[off] = inode_b0;
        buf[off + 6] = name_len;
        buf[off + 7] = file_type;
    }

    let matched = ext4plus::is_dir_checksum_tail(has_csum, &buf, off, rec_len, block_size);
    let expected = has_csum
        && rec_len == 12
        && off == block_size - 12
        && inode_b0 == 0
        && name_len == 0
        && file_type == 0xDE;
    assert_eq!(matched, expected);
}

#[cfg(kani)]
#[kani::proof]
fn bg_free_blocks_checked_math_never_underflows_or_exceeds_limit() {
    let free: u32 = kani::any();
    let limit: u32 = kani::any();
    let delta: u32 = kani::any();

    match ext4plus::checked_bg_free_blocks_sub(free, limit, delta) {
        None => {
            assert!(free > limit || delta > free);
        }
        Some(next) => {
            assert!(free <= limit);
            assert!(next <= free);
            assert!(next <= limit);
            assert_eq!(u64::from(next) + u64::from(delta), u64::from(free));
            assert_eq!(
                ext4plus::checked_bg_free_blocks_add(next, limit, delta),
                Some(free)
            );
        }
    }
    match ext4plus::checked_bg_free_blocks_add(free, limit, delta) {
        None => {
            assert!(free > limit || u64::from(free) + u64::from(delta) > u64::from(limit));
        }
        Some(next) => {
            assert!(free <= limit);
            assert!(next >= free);
            assert!(next <= limit);
            assert_eq!(u64::from(free) + u64::from(delta), u64::from(next));
            assert_eq!(
                ext4plus::checked_bg_free_blocks_sub(next, limit, delta),
                Some(free)
            );
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn bg_free_blocks_delta_atomic_and_reversible() {
    let bg_free: u32 = kani::any();
    let bg_limit: u32 = kani::any();
    let sb_free: u64 = kani::any();
    let sb_total: u64 = kani::any();
    let delta: u32 = kani::any();
    let is_alloc: bool = kani::any();

    let res = ext4plus::checked_bg_free_blocks_delta(
        bg_free, bg_limit, sb_free, sb_total, delta, is_alloc,
    );
    let sb_delta = u64::from(delta);
    if is_alloc {
        let valid =
            bg_free <= bg_limit && sb_free <= sb_total && delta <= bg_free && sb_delta <= sb_free;
        assert_eq!(res.is_some(), valid);
        if let Some((next_bg, next_sb)) = res {
            assert_eq!(next_bg, bg_free - delta);
            assert_eq!(next_sb, sb_free - sb_delta);
            assert_eq!(
                ext4plus::checked_bg_free_blocks_delta(
                    next_bg, bg_limit, next_sb, sb_total, delta, false
                ),
                Some((bg_free, sb_free))
            );
        }
    } else {
        let valid = bg_free <= bg_limit
            && sb_free <= sb_total
            && u64::from(bg_free) + sb_delta <= u64::from(bg_limit)
            && sb_free.checked_add(sb_delta).is_some_and(|n| n <= sb_total);
        assert_eq!(res.is_some(), valid);
        if let Some((next_bg, next_sb)) = res {
            assert_eq!(next_bg, bg_free + delta);
            assert_eq!(next_sb, sb_free + sb_delta);
            assert_eq!(
                ext4plus::checked_bg_free_blocks_delta(
                    next_bg, bg_limit, next_sb, sb_total, delta, true
                ),
                Some((bg_free, sb_free))
            );
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn xattr_hash_matches_spec_and_zero_entry_short_circuits() {
    let name: [u8; 4] = [kani::any(), kani::any(), kani::any(), kani::any()];
    let val: [u8; 5] = [
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
        kani::any(),
    ];
    let h1 = ext4plus::calc_xattr_entry_hash(&name, &val);
    let h2 = ext4plus::calc_xattr_entry_hash(&name, &val);
    assert_eq!(h1, h2);

    let e0: u32 = kani::any();
    let e1: u32 = kani::any();
    let bh = ext4plus::calc_xattr_block_hash(&[e0, e1]);
    if e0 == 0 || e1 == 0 {
        assert_eq!(bh, 0);
    } else {
        assert_eq!(bh, e0.rotate_left(16) ^ e1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn bg_free_blocks_guards_underflow_and_overflow() {
        let limit = 32_768u32;
        assert_eq!(
            ext4plus::checked_bg_free_blocks_sub(u32::MAX - 2, limit, 1),
            None
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_add(u32::MAX - 2, limit, 1),
            None
        );
        assert_eq!(ext4plus::checked_bg_free_blocks_sub(0, limit, 1), None);
        assert_eq!(ext4plus::checked_bg_free_blocks_sub(5, limit, 6), None);
        assert_eq!(ext4plus::checked_bg_free_blocks_sub(5, limit, 5), Some(0));
        assert_eq!(ext4plus::checked_bg_free_blocks_add(limit, limit, 1), None);
        assert_eq!(
            ext4plus::checked_bg_free_blocks_add(0, limit, limit),
            Some(limit)
        );
    }

    #[test]
    fn bg_free_blocks_delta_rejects_underflow_and_sb_desync() {
        let limit = 32_768u32;
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(4_294_967_271, limit, 500, 10_000, 1, true),
            None
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(4_294_967_271, limit, 500, 10_000, 1, false),
            None
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(0, limit, 500, 10_000, 1, true),
            None
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(20, limit, 5, 10_000, 6, true),
            None
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(20, limit, 10_000, 10_000, 1, false),
            None
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(20, limit, 10_001, 10_000, 1, true),
            None
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(20, limit, 100, 10_000, 5, true),
            Some((15, 95))
        );
        assert_eq!(
            ext4plus::checked_bg_free_blocks_delta(15, limit, 95, 10_000, 5, false),
            Some((20, 100))
        );
    }

    #[test]
    fn xattr_hash_matches_known_ext4_vectors() {
        let acl = [
            0x02u8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x06, 0x00, 0xff, 0xff, 0xff, 0xff, 0x04, 0x00,
            0x04, 0x00, 0xff, 0xff, 0xff, 0xff, 0x20, 0x00, 0x04, 0x00, 0xff, 0xff, 0xff, 0xff,
        ];
        let e_acl = ext4plus::calc_xattr_entry_hash(b"", &acl);
        assert_eq!(e_acl, 0xffda_fffb);
        assert_eq!(ext4plus::calc_xattr_block_hash(&[e_acl]), 0xffda_fffb);

        let e_demo = ext4plus::calc_xattr_entry_hash(b"demo", b"hello");
        assert_eq!(e_demo, 0x655b_f5cc);
        assert_eq!(
            ext4plus::calc_xattr_block_hash(&[e_demo, e_acl]),
            0x0a16_9aa0
        );
        assert_eq!(ext4plus::calc_xattr_block_hash(&[e_demo, 0, e_acl]), 0);
        assert_eq!(ext4plus::calc_xattr_block_hash(&[]), 0);
    }

    #[test]
    fn extent_end_is_exclusive() {
        assert!(fits(4096, 4096, 8192));
        assert!(!fits(4096, 4097, 8192));
        assert!(fits(8192, 0, 8192));
        assert!(!fits(8193, 0, 8192));
        assert!(fits(u64::MAX - 1, 1, u64::MAX));
        assert!(!fits(u64::MAX - 1, 2, u64::MAX));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            // File-backed seed replay requires getcwd, unavailable in isolated Miri.
            #[cfg(miri)]
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn extent_matches_widened_end(start: u64, len: u64, limit: u64) {
            let end = u128::from(start) + u128::from(len);
            prop_assert_eq!(fits(start, len, limit), end <= u128::from(limit));
        }
    }
}

#[cfg(kani)]
#[kani::proof]
fn deleted_dtime_is_always_nonzero() {
    let ctime: u64 = kani::any();
    let mtime: u64 = kani::any();
    let dtime = ext4plus::checked_deleted_dtime(ctime, mtime);
    assert!(dtime != 0);
    if ctime != 0 {
        assert_eq!(dtime, u32::try_from(ctime).unwrap_or(u32::MAX));
    } else if mtime != 0 {
        assert_eq!(dtime, u32::try_from(mtime).unwrap_or(u32::MAX));
    } else {
        assert_eq!(dtime, 1);
    }
}

#[cfg(kani)]
#[kani::proof]
fn orphan_next_bounds_exact() {
    let next: u32 = kani::any();
    let count: u32 = kani::any();
    match ext4plus::checked_orphan_next(next, count) {
        Some(v) => assert!(v == next && v <= count),
        None => assert!(next > count),
    }
}
