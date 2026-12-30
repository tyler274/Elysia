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

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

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
