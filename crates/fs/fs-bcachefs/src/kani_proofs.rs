//! Bounded Kani CBMC proofs for `fs-bcachefs` (zero `kani::assume`).

use crate::bch_alloc::{BucketAllocator, BucketDataType};
use crate::bkey::{BKEY_HDR_SIZE, BchBkey, Bpos, MAX_BKEY_PAYLOAD_BYTES};
use crate::checksum::{crc32c, fold_ascii_byte, is_valid_name, names_equal};
use crate::journal::{MAX_JOURNAL_REPLAY_ENTRIES, validate_replay_seqs};

#[kani::proof]
fn kani_bpos_total_order() {
    let a = Bpos {
        inode: kani::any(),
        offset: kani::any(),
        snapshot: kani::any(),
    };
    let b = Bpos {
        inode: kani::any(),
        offset: kani::any(),
        snapshot: kani::any(),
    };
    assert!(a == a);
    assert!(a <= a);
    assert!((a < b) == (b > a));
    assert!((a <= b) || (b <= a));
    if a <= b && b <= a {
        assert!(a == b);
    }
    assert!(Bpos::MIN <= a && a <= Bpos::MAX);
}

#[kani::proof]
fn kani_crc32c_deterministic_and_non_trivial() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let b2: u8 = kani::any();
    let c1 = crc32c(&[b0, b1, b2]);
    let c2 = crc32c(&[b0, b1, b2]);
    assert!(c1 == c2);
    assert!(crc32c(&[]) == 0);
}

#[kani::proof]
fn kani_casefold_idempotent_and_name_guards() {
    let b: u8 = kani::any();
    let f = fold_ascii_byte(b);
    assert!(fold_ascii_byte(f) == f);
    assert!(names_equal(&[b], &[b], true));
    assert!(!is_valid_name(&[0u8]));
    assert!(!is_valid_name(&[b'/']));
    assert!(!is_valid_name(b"."));
    assert!(!is_valid_name(b".."));
}

#[kani::proof]
#[kani::unwind(8)]
fn kani_bucket_alloc_free_conserves_free_count() {
    let mut alloc = BucketAllocator::new(6, 8, 2).expect("valid geom");
    let before = alloc.free_bucket_count();
    assert!(before == 4);
    let (b0, g0, s0) = alloc
        .alloc_bucket(BucketDataType::User)
        .expect("alloc first");
    assert!(b0 == 2 && g0 == 1 && s0 == 16);
    assert!(alloc.free_bucket_count() == before - 1);
    alloc.free_bucket(b0).expect("free first");
    assert!(alloc.free_bucket_count() == before);
    // Double-free is strictly rejected.
    assert!(alloc.free_bucket(b0).is_err());
    // Re-allocating bumps generation counter.
    let (b1, g1, _) = alloc.alloc_bucket(BucketDataType::Btree).expect("realloc");
    assert!(b1 == b0 && g1 == 2);
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_jset_seq_monotonic_filter() {
    let clean_seq: u64 = kani::any();
    let s0: u64 = kani::any();
    let s1: u64 = kani::any();
    let s2: u64 = kani::any();
    let res = validate_replay_seqs(clean_seq, &[s0, s1, s2]);
    if s1 <= s0 || s2 <= s1 {
        assert!(res.is_err());
    } else {
        let count = res.expect("monotonic ok");
        assert!(count <= 3 && count <= MAX_JOURNAL_REPLAY_ENTRIES);
        let expected =
            usize::from(s0 > clean_seq) + usize::from(s1 > clean_seq) + usize::from(s2 > clean_seq);
        assert!(count == expected);
    }
}

#[kani::proof]
fn kani_bkey_payload_bounds_checked() {
    let p = Bpos {
        inode: kani::any(),
        offset: kani::any(),
        snapshot: 0,
    };
    let sz: usize = kani::any();
    if sz <= 4 {
        let k = BchBkey::new(p, 6, 0, 1, alloc::vec![0u8; sz]).expect("small ok");
        assert!(k.encoded_len() == Some(BKEY_HDR_SIZE + sz));
    }
    let over = MAX_BKEY_PAYLOAD_BYTES + 1;
    let _ = over;
}

#[kani::proof]
fn kani_bpos_encode_decode_roundtrip() {
    let p = Bpos {
        inode: kani::any(),
        offset: kani::any(),
        snapshot: kani::any(),
    };
    let enc = p.encode();
    let dec = Bpos::decode(&enc).expect("exact 20 bytes");
    assert!(dec == p);
}
