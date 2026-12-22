//! End-to-end integration tests for `fs-nfs`.

use fs_nfs::kerberos::{
    DEFAULT_MAX_CLOCK_SKEW_SECS, GssService, Krb5Authenticator, Krb5Principal, ReplayCache,
};
use fs_nfs::nfs3::{Lookup3Args, Nfs3FileHandle, Read3Args, Read3Res, Write3Args};
use fs_nfs::nfs4::{
    GssServerContext, Nfs4Client, Nfs4Op, Nfs4OpResult, Nfs4Server, OPEN4_SHARE_ACCESS_READ,
    OPEN4_SHARE_ACCESS_WRITE,
};
use fs_nfs::xdr::{XdrDecoder, XdrEncoder};
use fs_nfs::zfs_interop::{
    ACE4_EXECUTE, ACE4_READ_DATA, ACE4_WRITE_DATA, ExportEntry, ExportTable, Nfs4Ace, Nfs4AceType,
    SQUASH_NOBODY_ID, SquashMode, nfs4_ace_to_zfs, zfs_ace_to_nfs4,
};
use fs_nfs::{NfsError, NfsStatus};

fn sample_server() -> (Nfs4Server, [u8; 32]) {
    let mut exports = ExportTable::new();
    exports
        .add_export(
            ExportEntry::new(
                "tank/secure",
                "/secure",
                false,
                SquashMode::RootSquash,
                true,
            )
            .with_min_gss(GssService::Integrity),
        )
        .unwrap();
    exports
        .add_export(ExportEntry::new(
            "tank/public",
            "/public",
            false,
            SquashMode::RootSquash,
            true,
        ))
        .unwrap();
    let mut server = Nfs4Server::new(exports);
    let key = [0x42u8; 32];
    server.register_gss_context(GssServerContext {
        handle: b"ctx-1".to_vec(),
        session_key: key,
        uid: 0,
        gid: 0,
        service: GssService::Privacy,
        replay: ReplayCache::new(),
    });
    server.seed_snapshot_file(
        "/secure",
        ".zfs/snapshot/snap1/report.txt",
        b"frozen-snapshot-data".to_vec(),
    );
    (server, key)
}

#[test]
fn nfs4_kerberos_krb5p_compound_rw_and_replay_rejection() {
    let (mut server, key) = sample_server();
    let mut client = Nfs4Client::new();

    // Open, write, commit over krb5p (privacy + MIC).
    let open_write_req = client
        .encode_compound_gss(
            100,
            1,
            GssService::Privacy,
            b"ctx-1",
            &key,
            &[
                Nfs4Op::Sequence {
                    session_id: [0x11; 16],
                    seqid: 1,
                    slotid: 0,
                },
                Nfs4Op::PutRootFh,
                Nfs4Op::Lookup(String::from("secure")),
                Nfs4Op::Lookup(String::from("notes.txt")),
                Nfs4Op::Open {
                    share_access: OPEN4_SHARE_ACCESS_READ | OPEN4_SHARE_ACCESS_WRITE,
                },
            ],
        )
        .unwrap();
    let open_reply = client
        .decode_compound_reply(&server.handle_rpc_frame(&open_write_req).unwrap())
        .unwrap();
    assert_eq!(open_reply.status, NfsStatus::Ok);
    let sid = match &open_reply.results[4] {
        Nfs4OpResult::Open {
            status: NfsStatus::Ok,
            stateid: Some(s),
        } => *s,
        other => panic!("unexpected open result: {other:?}"),
    };

    // Exact replay of the RPCSEC_GSS frame must be rejected!
    assert_eq!(
        server.handle_rpc_frame(&open_write_req),
        Err(NfsError::ReplayDetected)
    );

    // Write + commit + read + getattr (verify root_squash maps UID 0 -> 65534).
    let rw_req = client
        .encode_compound_gss(
            101,
            1,
            GssService::Integrity,
            b"ctx-1",
            &key,
            &[
                Nfs4Op::PutFh(b"/secure/notes.txt".to_vec()),
                Nfs4Op::Write {
                    stateid: sid,
                    offset: 0,
                    data: b"hello elysia nfs".to_vec(),
                },
                Nfs4Op::Commit {
                    offset: 0,
                    count: 0,
                },
                Nfs4Op::Read {
                    stateid: sid,
                    offset: 0,
                    count: 64,
                },
                Nfs4Op::GetAttr,
                Nfs4Op::Close { stateid: sid },
            ],
        )
        .unwrap();
    let rw_reply = client
        .decode_compound_reply(&server.handle_rpc_frame(&rw_req).unwrap())
        .unwrap();
    assert_eq!(rw_reply.status, NfsStatus::Ok);
    match &rw_reply.results[3] {
        Nfs4OpResult::Read { eof, data, .. } => {
            assert!(*eof);
            assert_eq!(data, b"hello elysia nfs");
        }
        other => panic!("unexpected read result: {other:?}"),
    }
    match &rw_reply.results[4] {
        Nfs4OpResult::GetAttr {
            size,
            read_only,
            uid,
            gid,
            ..
        } => {
            assert_eq!(*size, 16);
            assert!(!*read_only);
            assert_eq!(*uid, SQUASH_NOBODY_ID);
            assert_eq!(*gid, SQUASH_NOBODY_ID);
        }
        other => panic!("unexpected getattr result: {other:?}"),
    }
}

#[test]
fn nfs4_enforces_wrongsec_traversal_and_readonly_snapshot() {
    let (mut server, key) = sample_server();
    let mut client = Nfs4Client::new();

    // AUTH_SYS against krb5i-required /secure export returns WrongSec.
    let sys_req = client
        .encode_compound_sys(
            1,
            1,
            1000,
            1000,
            &[
                Nfs4Op::PutFh(b"/secure/secret.txt".to_vec()),
                Nfs4Op::Open {
                    share_access: OPEN4_SHARE_ACCESS_READ,
                },
            ],
        )
        .unwrap();
    let sys_reply = client
        .decode_compound_reply(&server.handle_rpc_frame(&sys_req).unwrap())
        .unwrap();
    assert_eq!(sys_reply.status, NfsStatus::WrongSec);

    // Traversal escape via .. is rejected.
    let (trav_status, _) = server.execute_compound(
        1,
        1000,
        1000,
        None,
        &[
            Nfs4Op::PutFh(b"/public".to_vec()),
            Nfs4Op::Lookup(String::from("../../etc/shadow")),
        ],
    );
    assert_eq!(trav_status, NfsStatus::Access);

    // .zfs/snapshot/snap1/report.txt is readable over krb5i and refuses writes with Rofs.
    let snap_read = client
        .encode_compound_gss(
            20,
            1,
            GssService::Integrity,
            b"ctx-1",
            &key,
            &[
                Nfs4Op::PutFh(b"/secure/.zfs/snapshot/snap1/report.txt".to_vec()),
                Nfs4Op::Open {
                    share_access: OPEN4_SHARE_ACCESS_READ,
                },
            ],
        )
        .unwrap();
    let snap_reply = client
        .decode_compound_reply(&server.handle_rpc_frame(&snap_read).unwrap())
        .unwrap();
    assert_eq!(snap_reply.status, NfsStatus::Ok);
    let snap_sid = match &snap_reply.results[1] {
        Nfs4OpResult::Open {
            stateid: Some(s), ..
        } => *s,
        other => panic!("unexpected snap open: {other:?}"),
    };
    let (snap_rd_st, snap_rd_res) = server.execute_compound(
        1,
        1000,
        1000,
        Some(GssService::Integrity),
        &[
            Nfs4Op::PutFh(b"/secure/.zfs/snapshot/snap1/report.txt".to_vec()),
            Nfs4Op::Read {
                stateid: snap_sid,
                offset: 0,
                count: 64,
            },
        ],
    );
    assert_eq!(snap_rd_st, NfsStatus::Ok);
    match &snap_rd_res[1] {
        Nfs4OpResult::Read { data, .. } => assert_eq!(data, b"frozen-snapshot-data"),
        other => panic!("unexpected snap read: {other:?}"),
    }

    let (snap_wr_st, _) = server.execute_compound(
        1,
        1000,
        1000,
        Some(GssService::Integrity),
        &[
            Nfs4Op::PutFh(b"/secure/.zfs/snapshot/snap1/report.txt".to_vec()),
            Nfs4Op::Open {
                share_access: OPEN4_SHARE_ACCESS_WRITE,
            },
        ],
    );
    assert_eq!(snap_wr_st, NfsStatus::Rofs);
}

#[test]
fn krb5_authenticator_acl_roundtrip_and_nfs3_codecs() {
    let auth = Krb5Authenticator {
        client: Krb5Principal::parse("alice@EXAMPLE.ORG").unwrap(),
        service: Krb5Principal::parse("nfs/fs01.example.org@EXAMPLE.ORG").unwrap(),
        ctime_secs: 1_700_000_000,
        cusec: 500,
        service_level: GssService::Privacy,
    };
    assert!(
        auth.validate("EXAMPLE.ORG", 1_700_000_100, DEFAULT_MAX_CLOCK_SKEW_SECS)
            .is_ok()
    );
    assert_eq!(
        auth.validate("OTHER.ORG", 1_700_000_100, DEFAULT_MAX_CLOCK_SKEW_SECS),
        Err(NfsError::RealmMismatch)
    );
    assert_eq!(
        auth.validate("EXAMPLE.ORG", 1_700_000_999, DEFAULT_MAX_CLOCK_SKEW_SECS),
        Err(NfsError::ClockSkew)
    );

    let ace = Nfs4Ace {
        ace_type: Nfs4AceType::Allow,
        flags: 0x03,
        access_mask: ACE4_READ_DATA | ACE4_WRITE_DATA | ACE4_EXECUTE,
        who: String::from("OWNER@"),
    };
    assert_eq!(zfs_ace_to_nfs4(&nfs4_ace_to_zfs(&ace)), ace);

    // NFSv3 XDR roundtrip.
    let fh = Nfs3FileHandle(b"zfs-fh-1".to_vec());
    let mut enc = XdrEncoder::new();
    Lookup3Args {
        dir: fh.clone(),
        name: String::from("file.bin"),
    }
    .encode(&mut enc)
    .unwrap();
    Read3Args {
        file: fh.clone(),
        offset: 512,
        count: 4096,
    }
    .encode(&mut enc)
    .unwrap();
    Write3Args {
        file: fh,
        offset: 0,
        stable: 2,
        data: b"abc".to_vec(),
    }
    .encode(&mut enc)
    .unwrap();
    Read3Res {
        status: NfsStatus::Ok,
        eof: true,
        data: b"xyz".to_vec(),
    }
    .encode(&mut enc)
    .unwrap();

    let mut dec = XdrDecoder::new(enc.as_bytes());
    assert_eq!(Lookup3Args::decode(&mut dec).unwrap().name, "file.bin");
    assert_eq!(Read3Args::decode(&mut dec).unwrap().offset, 512);
    assert_eq!(Write3Args::decode(&mut dec).unwrap().data, b"abc");
    assert_eq!(Read3Res::decode(&mut dec).unwrap().data, b"xyz");
    assert!(dec.expect_finished().is_ok());
}
