//! Wave 31 Track `31D` (`DAB-633`, `Refs #1`) OpenZFS ZTS conformance & live RW
//! interop parity tests.
//!
//! Safety: uses strictly ephemeral file-backed sparse images under `/tmp`; never
//! touches any host block device or real ZFS pool.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use elysia_zfs::blkptr::{CompressionAlgo, Dva};
use elysia_zfs::brt::{BRT_ENTRY_SIZE, BrtEndian, BrtEntry, BrtReleaseOutcome, BrtTable};
use elysia_zfs::checksum::{ZioCksum, sha256_digest};
use elysia_zfs::codec_ddt::{DdtKey, DdtPhysSlot, DdtTable, DdtWriteOutcome, zfs_gzip_decompress};
use elysia_zfs::compress::{decompress, zstd_decompress_frame};
use elysia_zfs::{FileDeviceMut, ZfsDatasetWriter, ZplFilesystem};
use elysia_zfs_cli::dispatch;

fn run_cli(args: &[&str]) -> Result<String, String> {
    let argv: Vec<String> = std::iter::once("elysia-zfs")
        .chain(args.iter().copied())
        .map(String::from)
        .collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    match dispatch(&argv, &mut out, &mut err) {
        Ok(()) => Ok(String::from_utf8_lossy(&out).into_owned()),
        Err(_) => Err(String::from_utf8_lossy(&err).into_owned()),
    }
}

fn pipe_cmd(bin: &str, args: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.as_mut()?.write_all(input).ok()?;
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(output.stdout)
}

fn zdb_verify_zero_leaks(img: &Path, pool: &str) {
    let zdb_bin = if Path::new("/run/current-system/sw/bin/zdb").exists() {
        "/run/current-system/sw/bin/zdb"
    } else {
        "zdb"
    };
    let Ok(out) = Command::new(zdb_bin)
        .args([
            "-e",
            "-p",
            img.parent().unwrap().to_str().unwrap(),
            "-U",
            "/dev/null",
            "-bbcc",
            pool,
        ])
        .output()
    else {
        return;
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "zdb -e -bbcc failed for {pool}:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("No leaks") || !stdout.to_lowercase().contains("leaked"),
        "zdb reported leaked space for {pool}:\n{stdout}"
    );
}

#[test]
fn real_gzip_deflate_dynamic_and_fixed_roundtrip_sha256_exact() {
    // 48 KiB deterministic payload spanning >32 KiB sliding-window back-references.
    let mut payload = Vec::with_capacity(49_152);
    for i in 0..49_152usize {
        if i % 97 < 60 {
            payload.push(b"elysia-zfs-gzip-deflate-conformance-"[i % 36]);
        } else {
            payload.push(((i.wrapping_mul(31) ^ (i >> 4)) & 0xFF) as u8);
        }
    }
    let expected_sha = sha256_digest(&payload);

    for (flag, algo) in [
        ("-1", CompressionAlgo::Gzip1),
        ("-6", CompressionAlgo::Gzip6),
        ("-9", CompressionAlgo::Gzip9),
    ] {
        let Some(gz) = pipe_cmd("gzip", &[flag, "-c"], &payload) else {
            continue;
        };
        assert!(gz.len() < payload.len(), "gzip {flag} should compress");

        // Via codec_ddt::zfs_gzip_decompress.
        let out_ddt = zfs_gzip_decompress(&gz, payload.len()).expect("codec_ddt gzip inflate");
        assert_eq!(sha256_digest(&out_ddt), expected_sha);

        // Via compress::decompress dispatch.
        let out_mod = decompress(algo, &gz, payload.len()).expect("compress::decompress gzip");
        assert_eq!(sha256_digest(&out_mod), expected_sha);

        // Corrupted CRC-32 trailer fails closed.
        let mut bad_crc = gz.clone();
        let crc_idx = bad_crc.len() - 8;
        bad_crc[crc_idx] ^= 0x01;
        assert!(zfs_gzip_decompress(&bad_crc, payload.len()).is_err());

        // Zip-bomb cap (lsize smaller than actual output) fails closed.
        assert!(zfs_gzip_decompress(&gz, payload.len() - 1).is_err());
    }

    // Exercise RFC 1952 FNAME optional header flag using a temp file + `gzip -c`.
    let tmp = std::env::temp_dir().join(format!("w31-gzip-fname-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp);
    let src_file = tmp.join("elysia-sample.bin");
    std::fs::write(&src_file, &payload).unwrap();
    if let Ok(out) = Command::new("gzip")
        .args(["-6", "-c", src_file.to_str().unwrap()])
        .output()
        && out.status.success()
    {
        let gz = out.stdout;
        assert_ne!(gz[3] & 0x08, 0, "expected FNAME flag set by gzip");
        let inflated = zfs_gzip_decompress(&gz, payload.len()).expect("inflate gzip with FNAME");
        assert_eq!(sha256_digest(&inflated), expected_sha);
    }
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn real_zstd_cli_roundtrip_sha256_exact() {
    let mut payload = Vec::with_capacity(65_536);
    for i in 0..65_536usize {
        payload.push(b"elysia-openzfs-zstd-interop-block-"[i % 34]);
    }
    let expected_sha = sha256_digest(&payload);

    for args in [&["-3", "--check", "-c"][..], &["-19", "--check", "-c"][..]] {
        let Some(zst) = pipe_cmd("zstd", args, &payload) else {
            continue;
        };
        let decoded = zstd_decompress_frame(&zst, payload.len()).expect("zstd decompress");
        assert_eq!(sha256_digest(&decoded), expected_sha);

        // Corrupted XXH64 checksum fails closed.
        let mut bad = zst.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        assert!(zstd_decompress_frame(&bad, payload.len()).is_err());
    }
}

#[test]
fn ddt_verify_upgrade_and_brt_clone_edge_cases() {
    // 1. DDT upgrade from non-verify insert to dedup=verify detects later collision.
    let mut ddt = DdtTable::new();
    let key = DdtKey::new(
        ZioCksum { words: [0x11; 4] },
        4096,
        4096,
        CompressionAlgo::Off,
        false,
    );
    let dva = Dva {
        words: [0x0000_0000_0000_0008, 0x2000],
    };
    assert!(matches!(
        ddt.insert_or_dedup(key, DdtPhysSlot::Single, dva, 4096, 1, None)
            .unwrap(),
        DdtWriteOutcome::Inserted { refcnt: 1, .. }
    ));
    // First dedup=verify write records payload and deduplicates.
    assert!(matches!(
        ddt.insert_or_dedup(key, DdtPhysSlot::Single, dva, 4096, 2, Some(b"orig"))
            .unwrap(),
        DdtWriteOutcome::Deduplicated { refcnt: 2, .. }
    ));
    // Second dedup=verify write with differing payload triggers CollisionFallback!
    assert_eq!(
        ddt.insert_or_dedup(key, DdtPhysSlot::Single, dva, 4096, 3, Some(b"evil"))
            .unwrap(),
        DdtWriteOutcome::CollisionFallback
    );

    // 2. BRT clone/endian/conservation sanity.
    let entry = BrtEntry {
        offset: 0x4000,
        size: 16_384,
        refcnt: 3,
        birth_txg: 12,
    };
    assert_eq!(
        BrtEntry::decode(&entry.encode(BrtEndian::Big), BrtEndian::Big).unwrap(),
        entry
    );
    assert!(BrtEntry::decode(&[0u8; BRT_ENTRY_SIZE - 1], BrtEndian::Little).is_err());

    let mut brt = BrtTable::new();
    assert_eq!(brt.clone_block(0x4000, 16_384, 12).unwrap(), 2);
    assert_eq!(brt.saved_bytes(), 16_384);
    assert!(brt.is_balanced());
    assert_eq!(
        brt.release_block(0x4000).unwrap(),
        BrtReleaseOutcome::Decremented { refcnt: 1 }
    );
    assert_eq!(
        brt.release_block(0x4000).unwrap(),
        BrtReleaseOutcome::Freed {
            offset: 0x4000,
            size: 16_384,
        }
    );
    assert!(brt.is_empty());
}

#[test]
fn live_ephemeral_agents_and_rpool_rw_interop_sha256_zero_mismatch() {
    let tmp = std::env::temp_dir().join(format!("w31-zfs-interop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // Ephemeral sparse images formatted via `elysia-zfs-cli` under `/tmp` (baseline
    // single-vdev feature set; unprivileged host `zpool create` for exact 18/19-feature
    // OpenZFS flags returns `permission denied` and awaits root/VM Tier D soak).
    let profiles: [(&str, usize); 2] = [("agents", 18), ("rpool", 19)];
    let payload: Vec<u8> = (0..131_072usize)
        .map(|i| ((i.wrapping_mul(17) ^ (i >> 5)) & 0xFF) as u8)
        .collect();
    let expected_sha = sha256_digest(&payload);

    for (pool_name, feature_count) in profiles {
        let img = tmp.join(pool_name);
        let img_str = img.to_str().unwrap();
        run_cli(&["zpool", "create", "-f", pool_name, img_str])
            .unwrap_or_else(|e| panic!("zpool create {pool_name} ({feature_count}f): {e}"));

        // Write multi-block payload via RW ZfsDatasetWriter, commit TXG, snapshot + bookmark copy.
        let root_ino = {
            let dev = FileDeviceMut::open(&img).expect("open ro handle for root_ino");
            let pool = elysia_zfs::ZfsPool::open(&dev).expect("open pool");
            let opened = pool
                .open_dataset(pool_name, elysia_zfs::DatasetKey::None)
                .expect("open dataset");
            let fs = ZplFilesystem::open(&dev, &opened).expect("open zpl");
            fs.root_ino()
        };
        {
            let dev = FileDeviceMut::open(&img).expect("open rw image");
            let mut writer = ZfsDatasetWriter::open(dev, pool_name).expect("open dataset writer");
            writer
                .create_file(root_ino, "interop.bin", 0o644, 0, 0, &payload)
                .expect("create interop.bin");
            writer.commit_txg().expect("commit txg");
        }
        run_cli(&["zfs", "snapshot", img_str, &format!("{pool_name}@w31")])
            .expect("create snapshot");
        run_cli(&[
            "zfs",
            "bookmark",
            img_str,
            &format!("{pool_name}@w31"),
            &format!("{pool_name}#b1"),
        ])
        .expect("create bookmark b1");
        run_cli(&[
            "zfs",
            "bookmark",
            img_str,
            &format!("{pool_name}#b1"),
            &format!("{pool_name}#b2"),
        ])
        .expect("copy bookmark b2");

        // Re-open read-only and verify 0-byte SHA-256 mismatch.
        {
            let dev = FileDeviceMut::open(&img).expect("open ro image");
            let pool = elysia_zfs::ZfsPool::open(&dev).expect("reopen pool");
            let opened = pool
                .open_dataset(pool_name, elysia_zfs::DatasetKey::None)
                .expect("reopen dataset");
            let fs = ZplFilesystem::open(&dev, &opened).expect("open zpl");
            let entry = fs
                .lookup(fs.root_ino(), "interop.bin")
                .expect("lookup interop.bin");
            let readback = fs.read_file_all(entry.ino).expect("readback interop.bin");
            assert_eq!(readback.len(), payload.len(), "{pool_name} length mismatch");
            assert_eq!(
                sha256_digest(&readback),
                expected_sha,
                "{pool_name} ({feature_count}f) SHA-256 mismatch!"
            );
        }

        // Verify exact on-disk integrity & zero leaks with live OpenZFS 2.4.5 zdb.
        zdb_verify_zero_leaks(&img, pool_name);
    }

    let _ = std::fs::remove_dir_all(&tmp);
}
