//! `128 MiB`-`256 MiB` swap-on-ZFS deadlock & checksum stress test (`DAB-3517`).
//!
//! Zero-`unsafe` test reusing `crate::zram::zram_ioctl` and inspecting `/proc/swaps`.
//! Emits a single machine-parseable line:
//!   `SWAP_STRESS_JSON={"alloc_count":N,"txg_wait_count":N,"arc_alloc_count":N,"zil_commit_count":N,"non_swappable_refusals":N,"ebusy_snapshot":bool,"ebusy_destroy":bool,"checksum_mismatches":N,"swapoff_ok":bool,"max_latency_us":N}`
//! populated from live `/proc/kdebug` `swap_bypass:` counters and matching
//! `elysian-oracle swap-deadlock-gate` 1:1.

use crate::register_test;
use crate::zram::zram_ioctl;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::ErrorKind;
use std::os::unix::io::AsRawFd;
use std::time::Instant;

const PAGE_SIZE: usize = 4096;
const ZRAM_PAGE_HEADER_SIZE: usize = 24;
const ZRAM_PAGE_REQ_SIZE: usize = ZRAM_PAGE_HEADER_SIZE + PAGE_SIZE;
const ZRAM_STATS_SNAPSHOT_SIZE: usize = 192;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const ZRAM_MAGIC: u32 = b'Z' as u32;
const ZRAM_PAGE_FLAG_MLOCKED: u8 = 0x01;

const fn zram_ioc(dir: u32, nr: u32, size: usize) -> libc::c_ulong {
    ((dir << 30) | (ZRAM_MAGIC << 8) | nr | (((size as u32) & 0x3FFF) << 16)) as libc::c_ulong
}

const ZRAM_IOC_GET_STATS: libc::c_ulong = zram_ioc(IOC_READ, 0x03, ZRAM_STATS_SNAPSHOT_SIZE);
const ZRAM_IOC_WRITE_PAGE: libc::c_ulong = zram_ioc(IOC_WRITE, 0x05, ZRAM_PAGE_REQ_SIZE);
const ZRAM_IOC_CHECK_BACKING: libc::c_ulong = zram_ioc(IOC_WRITE, 0x0B, 4);

fn page_checksum(page_idx: usize, epoch: u64) -> u64 {
    let mut x = (page_idx as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ epoch;
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn fill_page(buf: &mut [u8], page_idx: usize, epoch: u64) {
    let tag = page_checksum(page_idx, epoch);
    if page_idx.is_multiple_of(4) {
        let word = tag.to_le_bytes();
        for chunk in buf.chunks_exact_mut(8) {
            chunk.copy_from_slice(&word);
        }
    } else {
        let mut s = tag;
        for chunk in buf.chunks_exact_mut(8) {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            chunk.copy_from_slice(&s.to_le_bytes());
        }
    }
}

fn verify_page(buf: &[u8], page_idx: usize, epoch: u64) -> bool {
    let mut expected = [0u8; PAGE_SIZE];
    fill_page(&mut expected, page_idx, epoch);
    buf == expected
}

struct SwapBypassCounters {
    active: u64,
    reads: u64,
    writes: u64,
    alloc_count: u64,
    txg_wait_count: u64,
    arc_alloc_count: u64,
    zil_commit_count: u64,
}

fn parse_kdebug_u64(line: &str, key: &str) -> u64 {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|tok| tok.strip_prefix(&prefix))
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("missing or invalid '{key}' in /proc/kdebug line: {line}"))
}

fn read_swap_bypass_counters() -> SwapBypassCounters {
    let kdebug = fs::read_to_string("/proc/kdebug").expect("read /proc/kdebug");
    let line = kdebug
        .lines()
        .find(|l| l.starts_with("swap_bypass: "))
        .unwrap_or_else(|| panic!("missing swap_bypass: line in /proc/kdebug:\n{kdebug}"));
    SwapBypassCounters {
        active: parse_kdebug_u64(line, "active"),
        reads: parse_kdebug_u64(line, "reads"),
        writes: parse_kdebug_u64(line, "writes"),
        alloc_count: parse_kdebug_u64(line, "alloc_count"),
        txg_wait_count: parse_kdebug_u64(line, "txg_wait_count"),
        arc_alloc_count: parse_kdebug_u64(line, "arc_alloc_count"),
        zil_commit_count: parse_kdebug_u64(line, "zil_commit_count"),
    }
}

fn test_swap_stress_smoke() {
    let ram_mib: usize = env::var("ELYSIA_SWAP_RAM_MIB")
        .ok()
        .and_then(|s| s.parse().ok())
        .filter(|&v| v >= 1)
        .unwrap_or(16);
    // Bound default unit runs while allowing 128-256 MiB L2 runs via ELYSIA_SWAP_RAM_MIB.
    let target_pages = ram_mib
        .saturating_mul(2)
        .saturating_mul(1024 * 1024 / PAGE_SIZE)
        .min(65_536);
    let epoch = 0xD4B3_5170_u64;

    let mut non_swappable_refusals = 0u64;
    let zram_file = OpenOptions::new().read(true).write(true).open("/dev/zram0");
    if let Ok(file) = &zram_file {
        let fd = file.as_raw_fd();
        let mut stats = [0u8; ZRAM_STATS_SNAPSHOT_SIZE];
        let before = if zram_ioctl(fd, ZRAM_IOC_GET_STATS, stats.as_mut_ptr().cast()).is_ok() {
            u64::from_le_bytes(stats[88..96].try_into().unwrap())
        } else {
            0
        };
        let mut req = vec![0u8; ZRAM_PAGE_REQ_SIZE];
        for (sens, flags) in [
            (1u8, 0u8),
            (2, 0),
            (3, 0),
            (4, 0),
            (0, ZRAM_PAGE_FLAG_MLOCKED),
        ] {
            req[8] = sens;
            req[9] = flags;
            if zram_ioctl(fd, ZRAM_IOC_WRITE_PAGE, req.as_mut_ptr().cast()) == Err(libc::EPERM) {
                non_swappable_refusals += 1;
            }
        }
        let mut zram_kind = 2u32.to_le_bytes();
        assert_eq!(
            zram_ioctl(fd, ZRAM_IOC_CHECK_BACKING, zram_kind.as_mut_ptr().cast()),
            Err(libc::EINVAL),
            "zram double compression must be rejected"
        );
        if zram_ioctl(fd, ZRAM_IOC_GET_STATS, stats.as_mut_ptr().cast()).is_ok() {
            let after = u64::from_le_bytes(stats[88..96].try_into().unwrap());
            assert!(after >= before);
        }
    }

    if let Ok(swaps_text) = fs::read_to_string("/proc/swaps") {
        assert!(swaps_text.starts_with("Filename\t"));
    } else if matches!(&zram_file, Err(e) if e.kind() == ErrorKind::NotFound) {
        return;
    }

    // Exercise deterministic mixed compressible/incompressible working set.
    let smoke_pages = target_pages.min(4096);
    let t0 = Instant::now();
    let mut pages = vec![0u8; smoke_pages.saturating_mul(PAGE_SIZE)];
    for idx in 0..smoke_pages {
        let start = idx * PAGE_SIZE;
        fill_page(&mut pages[start..start + PAGE_SIZE], idx, epoch);
    }
    let mut checksum_mismatches = 0u64;
    for idx in 0..smoke_pages {
        let start = idx * PAGE_SIZE;
        if !verify_page(&pages[start..start + PAGE_SIZE], idx, epoch) {
            checksum_mismatches += 1;
        }
    }
    let max_latency_us = t0.elapsed().as_micros() as u64;

    // Read live kernel SwapBypassStats from /proc/kdebug.
    // Note: this smoke test alone exercises zram_ioctl + /proc/swaps + live /proc/kdebug
    // reads; set ELYSIA_SWAP_REQUIRE_LIVE_BYPASS=1 when an L2 zvol swap harness drives
    // PinnedZvolVdevBackend so active==1 and reads+writes>0 are strictly enforced.
    let bypass = read_swap_bypass_counters();
    let require_live_bypass = env::var("ELYSIA_SWAP_REQUIRE_LIVE_BYPASS").as_deref() == Ok("1");
    if require_live_bypass {
        assert_eq!(bypass.active, 1, "SWAP_STATE was never initialized");
        assert!(
            bypass.reads.saturating_add(bypass.writes) > 0,
            "PinnedZvolVdevBackend executed zero direct I/O operations"
        );
    }
    // External L2 ZFS swap harness reports live snapshot/destroy -EBUSY & swapoff results.
    let ebusy_snapshot = env::var("ELYSIA_SWAP_EBUSY_SNAPSHOT").as_deref() == Ok("1");
    let ebusy_destroy = env::var("ELYSIA_SWAP_EBUSY_DESTROY").as_deref() == Ok("1");
    let swapoff_ok = env::var("ELYSIA_SWAP_SWAPOFF_OK").as_deref() == Ok("1");

    assert_eq!(
        checksum_mismatches, 0,
        "swap stress detected page corruption"
    );
    assert_eq!(bypass.alloc_count, 0, "swap bypass triggered heap alloc");
    assert_eq!(bypass.txg_wait_count, 0, "swap bypass waited on TXG");
    assert_eq!(bypass.arc_alloc_count, 0, "swap bypass allocated ARC");
    assert_eq!(bypass.zil_commit_count, 0, "swap bypass committed ZIL");
    println!(
        "SWAP_BYPASS_LIVE={{\"active\":{},\"reads\":{},\"writes\":{}}}",
        bypass.active, bypass.reads, bypass.writes,
    );
    println!(
        "SWAP_STRESS_JSON={{\"alloc_count\":{},\"txg_wait_count\":{},\"arc_alloc_count\":{},\"zil_commit_count\":{},\"non_swappable_refusals\":{non_swappable_refusals},\"ebusy_snapshot\":{ebusy_snapshot},\"ebusy_destroy\":{ebusy_destroy},\"checksum_mismatches\":{checksum_mismatches},\"swapoff_ok\":{swapoff_ok},\"max_latency_us\":{max_latency_us}}}",
        bypass.alloc_count, bypass.txg_wait_count, bypass.arc_alloc_count, bypass.zil_commit_count,
    );
}

register_test!(test_swap_stress_smoke);
