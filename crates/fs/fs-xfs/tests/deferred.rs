// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 52 Track 52A (DAB-3716, DAB-3707).
//! Verify deferred XLOG intent refusal submits zero device writes.

use fs_xfs::{
    XfsError,
    block_dev::{MemBlockDevice, XfsBlockDevice},
    crc32c::{crc32c, xfs_write_crc},
    disk_fs::{DiskXfs, RootVolume},
    extent::Extent,
};

const BS: usize = 4096;
const LOG: usize = 16 * BS;

struct Trace {
    dev: MemBlockDevice,
    writes: Vec<(usize, Vec<u8>)>,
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
        self.writes.push((off as usize, bytes.to_vec()));
        Ok(())
    }
    fn flush(&mut self) -> Result<(), XfsError> {
        Ok(())
    }
}

fn trace(image: &[u8]) -> Trace {
    Trace {
        dev: MemBlockDevice::from_vec(image.to_vec()),
        writes: Vec::new(),
    }
}

fn record(image: &mut [u8], items: &[Vec<u8>]) {
    let mut body = Vec::new();
    let mut op = |flags: u8, data: &[u8]| {
        body.extend_from_slice(&7u32.to_be_bytes());
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(&[0x69, flags, 0, 0]);
        body.extend_from_slice(data);
    };
    op(1, &[]);
    let mut header = [0u8; 16];
    header[..4].copy_from_slice(&0x5452_414eu32.to_le_bytes());
    header[12] = items.len() as u8;
    op(0, &header);
    for item in items {
        op(0, item);
    }
    op(2, &[]);
    assert!(body.len() <= 512);
    body.resize(512, 0);
    image[LOG..LOG + 32 * BS].fill(0);
    let mut h = [0u8; 512];
    h[..4].copy_from_slice(&0xfeed_babeu32.to_be_bytes());
    for (p, n) in [
        (4, 1u32),
        (8, 2),
        (12, 512),
        (16, 1),
        (24, 1),
        (40, 3 + items.len() as u32),
        (300, 1),
        (320, 32768),
    ] {
        h[p..p + 4].copy_from_slice(&n.to_be_bytes());
    }
    h[304..320].copy_from_slice(&image[32..48]);
    h[44..48].copy_from_slice(&body[..4]);
    body[..4].copy_from_slice(&1u32.to_be_bytes());
    let crc = crc32c(&[&h[..328], &body].concat());
    h[32..36].copy_from_slice(&crc.to_le_bytes());
    image[LOG..LOG + 512].copy_from_slice(&h);
    image[LOG + 512..LOG + 1024].copy_from_slice(&body);
}

fn intent(magic: u16, start: u64, count: u32) -> Vec<u8> {
    let mut bytes = vec![0u8; 16];
    bytes[..2].copy_from_slice(&magic.to_le_bytes());
    bytes[2] = 1;
    bytes[4] = 1;
    bytes[8] = 42;
    bytes.extend_from_slice(&start.to_le_bytes());
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes
}

fn fixture_native() -> (Vec<u8>, u64, u64) {
    let mut fs = DiskXfs::format(MemBlockDevice::new(BS * 128), 4096, 512, 1, 128, 32).unwrap();
    let i = fs.create(fs.superblock().rootino, "a", 0o600).unwrap();
    fs.write(i, 0, b"hello").unwrap();
    fs.fsync().unwrap();
    let mut image = fs.into_device().into_inner();
    // Switch superblock and metadata UUIDs to a non-private native UUID.
    let native_uuid = [0x42u8; 16];
    image[32..48].copy_from_slice(&native_uuid);
    image[248..264].copy_from_slice(&native_uuid);
    xfs_write_crc(&mut image[..512], 224);
    let p = i as usize * 512 + 176;
    let raw: [u8; 16] = image[p..p + 16].try_into().unwrap();
    let extent = Extent::decode(raw).unwrap();
    (image, i, extent.start_block)
}

#[test]
fn root_volume_refuses_private_image_without_writes() {
    let fs = DiskXfs::format(MemBlockDevice::new(BS * 128), 4096, 512, 1, 128, 32).unwrap();
    let raw = fs.into_device().into_inner();
    let mut dev = trace(&raw);
    assert_eq!(
        RootVolume::mount(&mut dev).err(),
        Some(XfsError::UnsupportedVersion)
    );
    assert!(dev.writes.is_empty());
}

#[test]
fn malformed_or_overflowing_deferred_intents_submit_no_writes() {
    let (mut image, _i, block) = fixture_native();
    for work in [
        vec![intent(0x1236, 0, 1)],
        vec![intent(0x1236, block, 0)],
        vec![intent(0x1236, u64::MAX, 1)],
        vec![intent(0x1236, block, 1)],
        vec![intent(0x1236, 127, 2)],
        vec![intent(0x1236, 128, 1)],
    ] {
        record(&mut image, &work);
        let mut dev = trace(&image);
        assert!(
            RootVolume::mount(&mut dev).is_err(),
            "unexpectedly mounted with deferred intent {work:?}"
        );
        assert!(dev.writes.is_empty());
    }
}
