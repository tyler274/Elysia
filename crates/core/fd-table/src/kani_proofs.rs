//! Non-vacuous Kani formal verification harnesses for `FdTable` bitmap
//! allocation, word-boundary masking, and `open_count` invariants (zero
//! `kani::assume`).

use super::*;

/// Proves universally that `find_free_in_words` across a two-word (128-slot)
/// bitmap returns the exact lowest clear bit in `[start_idx, limit.min(128))`
/// (or `None` iff every bit in that range is set). Uses a symbolic witness `j`
/// instead of a 128-step loop so CBMC solves in < 1s with zero `kani::assume`.
#[kani::proof]
#[kani::unwind(4)]
fn kani_fd_table_bitmap_matches_linear_scan() {
    let words: [u64; 2] = [kani::any(), kani::any()];
    let start_idx: usize = (kani::any::<u8>() as usize) % 129;
    let limit: usize = (kani::any::<u8>() as usize) % 129;
    let j: usize = (kani::any::<u8>() as usize) % 128;

    let got = FdTable::<u8>::find_free_in_words(&words, start_idx, limit);

    let upper = if limit < 128 { limit } else { 128 };
    let bit_set = |idx: usize| (words[idx >> 6] & (1u64 << (idx & 63))) != 0;

    match got {
        Some(idx) => {
            assert!(start_idx <= idx && idx < upper);
            assert!(!bit_set(idx));
            if start_idx <= j && j < idx {
                assert!(bit_set(j));
            }
        }
        None => {
            if start_idx <= j && j < upper {
                assert!(bit_set(j));
            }
        }
    }
}

/// Proves `open_count`, `used_bits`, and `is_free` stay exact across
/// `insert_with_flags_and_rights`, `remove`, and `insert_above` (zero
/// `kani::assume`).
#[kani::proof]
#[kani::unwind(5)]
fn kani_fd_table_open_count_and_used_bits_exact() {
    let mut tbl = FdTable::<u16>::new();
    tbl.set_nofile_limit(4);

    let fd0 = tbl
        .insert_with_flags_and_rights(1, FdFlags::empty(), FdRights::UNLIMITED)
        .unwrap();
    let fd1 = tbl
        .insert_with_flags_and_rights(2, FdFlags::empty(), FdRights::UNLIMITED)
        .unwrap();
    assert_eq!(fd0, 0);
    assert_eq!(fd1, 1);
    assert_eq!(tbl.len(), 2);
    assert!(!tbl.is_free(0) && !tbl.is_free(1));

    if kani::any() {
        assert_eq!(tbl.remove(0), Some(1));
        assert_eq!(tbl.len(), 1);
        assert!(tbl.is_free(0));
        let re = tbl.insert_above(0, 9, FdRights::UNLIMITED).unwrap();
        assert_eq!(re, 0);
        assert_eq!(tbl.len(), 2);
        assert!(!tbl.is_free(0));
    } else {
        let fd2 = tbl.insert_above(1, 5, FdRights::UNLIMITED).unwrap();
        assert_eq!(fd2, 2);
        assert_eq!(tbl.len(), 3);
        assert!(!tbl.is_free(2));
    }
}

/// Proves `reserve` marks `used_bits` without changing `open_count`, rejects
/// `try_insert_at` with `InUse`, and `clone` clears the reservation bit cleanly.
#[kani::proof]
#[kani::unwind(4)]
fn kani_fd_table_reserve_and_clone_clear_bit() {
    let mut tbl = FdTable::<u16>::new();
    tbl.set_nofile_limit(4);

    let tok = tbl.reserve().unwrap();
    assert_eq!(tok.idx(), 0);
    assert_eq!(tbl.len(), 0);
    assert!(!tbl.is_free(0));
    let slot = FdSlot {
        file: 7,
        flags: FdFlags::empty(),
        rights: FdRights::UNLIMITED,
    };
    assert_eq!(tbl.try_insert_at(0, slot).err(), Some(FdTableError::InUse));

    let cloned = tbl.clone();
    assert!(cloned.is_free(0));
    assert_eq!(cloned.len(), 0);

    if kani::any() {
        assert!(tbl.install_reserved(tok, 5, FdFlags::empty()).is_ok());
        assert_eq!(tbl.len(), 1);
        assert!(!tbl.is_free(0));
    } else {
        tbl.unreserve(tok);
        assert_eq!(tbl.len(), 0);
        assert!(tbl.is_free(0));
    }
}
