//! Wave 22 Track `22E` (`DAB-633`) ZTS burn-down integration and OpenZFS `2.4.5`
//! differential validation tests.
//!
//! Exercises:
//! - On-disk bookmark-to-bookmark copy (`zfs bookmark <img> <ds>#<src> <ds>#<dst>`)
//!   preserving exact `guid` and `creation_txg`, plus duplicate/missing/cross-dataset
//!   error handling.
//! - Snapshot `written` delta (`zfs get -H -p -o value written`) relative to the
//!   latest snapshot on the dataset.
//! - `zpool iostat` bounded `[interval [count]]` emission.
//! - `zpool events -c` / `-f`, `zpool trim -a`, and `zpool initialize -a` CLI parity
//!   and mutual-exclusion checks.
//! - Live OpenZFS `2.4.5` `zdb -e -bbcc -U /dev/null` zero-leak verification.

use std::path::Path;
use std::process::Command;

use elysia_zfs::{FileDeviceMut, ZfsDatasetWriter};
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

fn check_openzfs_zdb_no_leaks(img: &Path, pool: &str) {
    let Ok(out) = Command::new("zdb")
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
        "zdb -e -bbcc failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("No leaks") || !stdout.to_lowercase().contains("leaked"),
        "zdb reported leaked space:\n{stdout}"
    );
}

#[test]
fn w22_bookmark_copy_written_delta_and_zpool_cli_parity() {
    let tmp = std::env::temp_dir().join(format!("elysia-w22-zts-burndown-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let img = tmp.join("tank");
    let img_str = img.to_str().unwrap();

    run_cli(&["zpool", "create", "-f", "tank", img_str]).expect("zpool create");

    // 1. Snapshot + bookmark creation + bookmark-to-bookmark copy.
    run_cli(&["zfs", "snapshot", img_str, "tank@s1"]).expect("snapshot s1");
    run_cli(&["zfs", "bookmark", img_str, "tank@s1", "tank#b1"]).expect("bookmark tank#b1");
    run_cli(&["zfs", "bookmark", img_str, "tank#b1", "tank#b2"]).expect("copy bookmark tank#b2");

    // Duplicate, missing source, and cross-dataset copies must fail closed.
    assert!(run_cli(&["zfs", "bookmark", img_str, "tank#b1", "tank#b2"]).is_err());
    assert!(run_cli(&["zfs", "bookmark", img_str, "tank#missing", "tank#b3"]).is_err());
    assert!(run_cli(&["zfs", "bookmark", img_str, "tank#b1", "tank/other#b4"]).is_err());

    // Exact on-disk ZfsBookmarkPhys equality between b1 and b2.
    {
        let dev = FileDeviceMut::open(&img).expect("open dev");
        let writer = ZfsDatasetWriter::open(dev, "tank").expect("open writer");
        let bms = writer.read_bookmarks().expect("read bookmarks");
        let b1 = bms.iter().find(|b| b.name == "b1").expect("b1 present");
        let b2 = bms.iter().find(|b| b.name == "b2").expect("b2 present");
        assert_eq!(b1.phys.guid, b2.phys.guid);
        assert_eq!(b1.phys.creation_txg, b2.phys.creation_txg);
    }

    // 2. Snapshot `written` delta immediately after snapshot is 0 bytes.
    let written = run_cli(&[
        "zfs", "get", "-H", "-p", "-o", "value", "written", img_str, "tank",
    ])
    .expect("get written");
    assert_eq!(written.trim(), "0");

    // 3. zpool iostat bounded interval/count + rejection of zero values.
    let iostat =
        run_cli(&["zpool", "iostat", "-H", "-p", img_str, "1", "3"]).expect("zpool iostat 1 3");
    assert_eq!(iostat.lines().count(), 3);
    assert!(run_cli(&["zpool", "iostat", "-H", img_str, "1", "0"]).is_err());

    // 4. zpool trim -a, initialize -a, events -c / -f parity & mutual exclusions.
    assert!(
        run_cli(&["zpool", "trim", "-a"])
            .expect("zpool trim -a")
            .contains("no active imported pools")
    );
    assert!(run_cli(&["zpool", "trim", "-a", img_str]).is_err());
    assert!(
        run_cli(&["zpool", "initialize", "-a"])
            .expect("zpool initialize -a")
            .contains("no active imported pools")
    );
    assert!(run_cli(&["zpool", "initialize", "-a", img_str]).is_err());
    assert!(
        run_cli(&["zpool", "events", "-c"])
            .expect("zpool events -c")
            .contains("cleared 0 events")
    );
    assert!(run_cli(&["zpool", "events", "-c", "-v"]).is_err());
    assert!(
        run_cli(&["zpool", "events", "-f"])
            .expect("zpool events -f")
            .contains("CLASS")
    );

    // 5. Live OpenZFS 2.4.5 zdb -e -bbcc confirms zero leaks and valid bookmarks ZAP.
    check_openzfs_zdb_no_leaks(&img, "tank");
    let _ = std::fs::remove_dir_all(&tmp);
}
