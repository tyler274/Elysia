//! Zero-`kani::assume` bounded model checking proofs for `fs-nfs`.

use crate::NfsStatus;
use crate::kerberos::{GssService, RPCSEC_GSS_MAXSEQ, ReplayCache};
use crate::nfs4::{OPEN4_SHARE_ACCESS_READ, OPEN4_SHARE_ACCESS_WRITE, check_open_policy};
use crate::xdr::{XdrDecoder, XdrEncoder, xdr_pad_len};
use crate::zfs_interop::{ExportEntry, SquashMode, squash_credentials};

#[kani::proof]
fn kani_xdr_u32_u64_roundtrip_and_pad_bounds() {
    let a: u32 = kani::any();
    let b: u64 = kani::any();
    let flag: bool = kani::any();
    let len: usize = kani::any();
    let pad = xdr_pad_len(len);
    assert!(pad < 4);
    assert_eq!((len.wrapping_add(pad)) & 3, 0);

    let mut enc = XdrEncoder::new();
    enc.write_u32(a);
    enc.write_u64(b);
    enc.write_bool(flag);

    let mut dec = XdrDecoder::new(enc.as_bytes());
    assert_eq!(dec.read_u32(), Ok(a));
    assert_eq!(dec.read_u64(), Ok(b));
    assert_eq!(dec.read_bool(), Ok(flag));
    assert!(dec.expect_finished().is_ok());
}

#[kani::proof]
fn kani_xdr_rejects_truncation_and_nonzero_padding() {
    let b0: u8 = kani::any();
    let bad_pad: u8 = kani::any();
    // 1-byte opaque payload encoded with 3 trailing pad bytes.
    let buf = [0, 0, 0, 1, b0, bad_pad, 0, 0];
    let mut dec = XdrDecoder::new(&buf);
    let res = dec.read_opaque();
    assert_eq!(res.is_ok(), bad_pad == 0);

    // Truncated u32 buffer must always fail.
    let short = [0u8, 1, 2];
    let mut short_dec = XdrDecoder::new(&short);
    assert!(short_dec.read_u32().is_err());
}

#[kani::proof]
fn kani_replay_cache_rejects_duplicate_and_zero() {
    let mut cache = ReplayCache::<4>::new();
    assert!(cache.check_and_record(0).is_err());

    let seq: u32 = kani::any();
    let first = cache.check_and_record(seq);
    if seq == 0 || seq > RPCSEC_GSS_MAXSEQ {
        assert!(first.is_err());
    } else {
        assert!(first.is_ok());
        // Exact replay must ALWAYS be rejected.
        assert!(cache.check_and_record(seq).is_err());
    }
}

#[kani::proof]
fn kani_squash_credentials_never_leaves_root_under_root_squash() {
    let uid: u32 = kani::any();
    let gid: u32 = kani::any();
    let (su, sg) = squash_credentials(uid, gid, SquashMode::RootSquash);
    if uid == 0 {
        assert_eq!(su, crate::SQUASH_NOBODY_ID);
        assert_eq!(sg, crate::SQUASH_NOBODY_ID);
    } else {
        assert_eq!(su, uid);
        assert_eq!(sg, gid);
    }
    let (au, ag) = squash_credentials(uid, gid, SquashMode::AllSquash);
    assert_eq!(au, crate::SQUASH_NOBODY_ID);
    assert_eq!(ag, crate::SQUASH_NOBODY_ID);
}

#[kani::proof]
fn kani_export_blocks_traversal_and_snapshot_write() {
    let ro = ExportEntry::new("tank/ro", "/ro", true, SquashMode::RootSquash, true);
    let is_write: bool = kani::any();
    assert!(ro.authorize_path("../secret", is_write).is_err());
    assert!(ro.authorize_path("a/../../escape", is_write).is_err());
    assert!(ro.authorize_path(".zfs/snapshot/snap1/file", true).is_err());
    assert!(ro.authorize_path(".zfs/snapshot/snap1/file", false).is_ok());
    assert_eq!(ro.authorize_path("data.txt", is_write).is_ok(), !is_write);
}

#[kani::proof]
fn kani_nfs4_server_requires_fh_and_enforces_ro_witness() {
    let ro = ExportEntry::new("tank/ro", "/ro", true, SquashMode::RootSquash, true)
        .with_min_gss(GssService::Integrity);
    let share_access: u32 = kani::any();
    let has_fh: bool = kani::any();
    let gss_level = match kani::any::<u8>() % 4 {
        0 => None,
        1 => Some(GssService::None),
        2 => Some(GssService::Integrity),
        _ => Some(GssService::Privacy),
    };

    let res = check_open_policy(has_fh, Some(&ro), "file.txt", share_access, gss_level);
    let gss_ok = matches!(gss_level, Some(GssService::Integrity | GssService::Privacy));
    let is_write = (share_access & OPEN4_SHARE_ACCESS_WRITE) != 0;

    if !has_fh {
        assert_eq!(res, Err(NfsStatus::NoFileHandle));
    } else if !gss_ok {
        assert_eq!(res, Err(NfsStatus::WrongSec));
    } else if is_write {
        assert_eq!(res, Err(NfsStatus::Rofs));
    } else {
        assert_eq!(res, Ok(false));
    }

    // Explicit non-vacuous allow witness for read-only open over krb5i.
    assert_eq!(
        check_open_policy(
            true,
            Some(&ro),
            "file.txt",
            OPEN4_SHARE_ACCESS_READ,
            Some(GssService::Integrity),
        ),
        Ok(false)
    );
}
