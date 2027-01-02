// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 52 Track 52A (DAB-3716, DAB-3707).
//! Native XLOG validation, foreign-UUID CRC rejection, cache invalidation sync,
//! and disjoint write-range checks.

use fs_xfs::{
    XfsError,
    block_dev::{CachedDevice, MemBlockDevice, XfsBlockDevice},
    crc32c::{crc32c, xfs_write_crc},
    disk_fs::{DiskXfs, RootVolume},
    extent::ranges_overlap,
};

const BS: usize = 4096;
const LOG: usize = 16 * BS;

struct Trace {
    dev: MemBlockDevice,
    writes: Vec<(u64, usize)>,
}

impl XfsBlockDevice for &mut Trace {
    fn size_bytes(&self) -> u64 {
        self.dev.size_bytes()
    }
    fn read_bytes(&self, off: u64, bytes: &mut [u8]) -> Result<(), XfsError> {
        self.dev.read_bytes(off, bytes)
    }
    fn write_bytes(&mut self, off: u64, bytes: &[u8]) -> Result<(), XfsError> {
        self.dev.write_bytes(off, bytes)?;
        self.writes.push((off, bytes.len()));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), XfsError> {
        Ok(())
    }
}

fn native_image() -> Vec<u8> {
    let fs = DiskXfs::format(MemBlockDevice::new(BS * 128), 4096, 512, 1, 128, 32).unwrap();
    let mut img = fs.into_device().into_inner();
    let uuid = [0x33u8; 16];
    img[32..48].copy_from_slice(&uuid);
    img[248..264].copy_from_slice(&uuid);
    xfs_write_crc(&mut img[..512], 224);
    img
}

fn write_log_record(img: &mut [u8], uuid: [u8; 16], op_flags: u8, payload: &[u8]) {
    let mut body = Vec::new();
    body.extend_from_slice(&7u32.to_be_bytes());
    body.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    body.extend_from_slice(&[0x69, op_flags, 0, 0]);
    body.extend_from_slice(payload);
    body.resize(512, 0);

    img[LOG..LOG + 32 * BS].fill(0);
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(&0xfeed_babeu32.to_be_bytes());
    for (p, n) in [
        (4, 1u32),
        (8, 2),
        (12, 512),
        (16, 1),
        (24, 1),
        (40, 1),
        (300, 1),
        (320, 32768),
    ] {
        h[p..p + 4].copy_from_slice(&n.to_be_bytes());
    }
    h[304..320].copy_from_slice(&uuid);
    h[44..48].copy_from_slice(&body[..4]);
    body[..4].copy_from_slice(&1u32.to_be_bytes());
    let crc = crc32c(&[&h[..328], &body].concat());
    h[32..36].copy_from_slice(&crc.to_le_bytes());
    img[LOG..LOG + 512].copy_from_slice(&h);
    img[LOG + 512..LOG + 1024].copy_from_slice(&body);
}

#[test]
fn matching_uuid_alone_is_not_a_clean_unmount() {
    let mut img = native_image();
    // Valid UUID in header, but non-unmount log record without commit marker.
    write_log_record(&mut img, [0x33u8; 16], 0x01, &[]);
    let mut dev = Trace {
        dev: MemBlockDevice::from_vec(img),
        writes: Vec::new(),
    };
    assert!(RootVolume::mount(&mut dev).is_err());
    assert!(dev.writes.is_empty());
}

#[test]
fn checksum_valid_foreign_uuid_log_record_is_rejected_with_no_writes() {
    let mut img = native_image();
    let foreign_uuid = [0x99u8; 16];
    // Header CRC32C is valid, but h_fs_uuid does not match superblock UUID.
    write_log_record(&mut img, foreign_uuid, 0x20, &[]);
    let mut dev = Trace {
        dev: MemBlockDevice::from_vec(img),
        writes: Vec::new(),
    };
    assert_eq!(
        RootVolume::mount(&mut dev).err(),
        Some(XfsError::InvalidLogRecord)
    );
    assert!(dev.writes.is_empty());
}

#[cfg(feature = "std")]
#[test]
fn cache_invalidation_synchronized_reader_sees_new_bytes_only() {
    use std::sync::{Arc, Barrier, Mutex, mpsc};
    use std::time::Duration;

    let backing = MemBlockDevice::new(8 * BS);
    let mut cache = CachedDevice::new(backing, 4).unwrap();
    cache.write_bytes(0, &[0x11; BS]).unwrap();
    let shared = Arc::new(Mutex::new(cache));
    let primed = Arc::new(Barrier::new(2));
    let written = Arc::new(Barrier::new(2));
    let (done_tx, done_rx) = mpsc::channel();

    let reader_dev = Arc::clone(&shared);
    let r_primed = Arc::clone(&primed);
    let r_written = Arc::clone(&written);
    let reader = std::thread::spawn(move || {
        // 1. Prime cache with old bytes (0x11).
        let mut old_buf = [0u8; 64];
        reader_dev
            .lock()
            .unwrap()
            .read_bytes(0, &mut old_buf)
            .unwrap();
        assert!(old_buf.iter().all(|&b| b == 0x11));
        r_primed.wait();
        // 2. After writer commits 0x22, reader must observe ONLY new bytes.
        r_written.wait();
        let mut new_buf = [0u8; 64];
        reader_dev
            .lock()
            .unwrap()
            .read_bytes(0, &mut new_buf)
            .unwrap();
        done_tx.send(new_buf).unwrap();
    });

    primed.wait();
    shared.lock().unwrap().write_bytes(0, &[0x22; BS]).unwrap();
    written.wait();

    let observed = done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("cache reader timed out");
    assert!(observed.iter().all(|&b| b == 0x22));
    reader.join().unwrap();
}

#[test]
fn staged_ranges_in_deterministic_replay_are_disjoint() {
    let ranges: [(u64, u64); 6] = [
        (0, 4096),
        (4096, 4096),
        (16384, 8192),
        (32768, 4096),
        (49152, 4096),
        (65536, 4096),
    ];
    let mut order = ranges.to_vec();
    let mut seed = 0xcafe_beef_9876_5432u64;
    for i in (1..order.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let j = (seed as usize) % (i + 1);
        order.swap(i, j);
    }
    let mut dev = MemBlockDevice::new(128 * 1024);
    for (idx, &(off, len)) in order.iter().enumerate() {
        let fill = vec![(idx + 1) as u8; len as usize];
        dev.write_bytes(off, &fill).unwrap();
    }
    for (i, &(s1, l1)) in order.iter().enumerate() {
        for &(s2, l2) in &order[i + 1..] {
            assert!(!ranges_overlap(s1, l1, s2, l2));
        }
    }
    let mut check = [0u8; 4096];
    for (idx, &(off, len)) in order.iter().enumerate() {
        let expected = (idx + 1) as u8;
        let mut pos = 0u64;
        while pos < len {
            dev.read_bytes(off + pos, &mut check).unwrap();
            assert!(check.iter().all(|&b| b == expected));
            pos += 4096;
        }
    }
}
