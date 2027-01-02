// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 52 Track 52A (DAB-3716, DAB-3707).
//! Exercise exact device boundaries, cache invalidation, and open modes.

use fs_xfs::{
    XfsError,
    block_dev::{CachedDevice, MemBlockDevice, XfsBlockDevice},
};
use std::cell::RefCell;

struct Probe<'a>(MemBlockDevice, &'a RefCell<Vec<(u64, usize)>>);

impl XfsBlockDevice for Probe<'_> {
    fn size_bytes(&self) -> u64 {
        self.0.size_bytes()
    }
    fn read_bytes(&self, off: u64, buf: &mut [u8]) -> Result<(), XfsError> {
        self.1.borrow_mut().push((off, buf.len()));
        self.0.read_bytes(off, buf)
    }
    fn write_bytes(&mut self, off: u64, buf: &[u8]) -> Result<(), XfsError> {
        self.0.write_bytes(off, buf)
    }
    fn flush(&mut self) -> Result<(), XfsError> {
        self.0.flush()
    }
}

#[cfg(feature = "std")]
struct PrivateTempDir {
    path: std::path::PathBuf,
}

#[cfg(feature = "std")]
impl PrivateTempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let base = std::env::temp_dir();
        let pid = std::process::id();
        let time_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        for attempt in 0u64..128 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("elysia-{label}-{pid}-{time_ns:x}-{seq}-{attempt}"));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&candidate) {
                Ok(()) => {
                    let meta = std::fs::symlink_metadata(&candidate).unwrap();
                    assert!(meta.is_dir() && !meta.file_type().is_symlink());
                    return Self { path: candidate };
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("failed to create private tempdir: {e}"),
            }
        }
        panic!("exhausted attempts creating private tempdir");
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

#[cfg(feature = "std")]
impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[test]
fn partial_final_page_and_exact_invalidation() {
    let mut bytes: Vec<_> = (0..8229).map(|i| (i % 251) as u8).collect();
    assert_eq!(MemBlockDevice::from_vec(bytes.clone()).flush_count(), 0);
    let reads = RefCell::default();
    let mut d =
        CachedDevice::new(Probe(MemBlockDevice::from_vec(bytes.clone()), &reads), 3).unwrap();
    let mut buf = vec![0; bytes.len() - 4087];
    d.read_bytes(4087, &mut buf).unwrap();
    assert_eq!(buf, &bytes[4087..]);
    assert_eq!(reads.take(), [(0, 4096), (4096, 4096), (8192, 37)]);
    d.write_bytes(0, &[]).unwrap();
    d.write_bytes(4095, &[8]).unwrap();
    bytes[4095] = 8;
    d.read_bytes(4087, &mut buf).unwrap();
    assert_eq!(buf, &bytes[4087..]);
    assert_eq!(reads.take(), [(0, 4096)]);
    d.write_bytes(4095, &[11; 4098]).unwrap();
    bytes[4095..8193].fill(11);
    d.read_bytes(4087, &mut buf).unwrap();
    assert_eq!(buf, &bytes[4087..]);
    assert_eq!(reads.take(), [(0, 4096), (4096, 4096), (8192, 37)]);
    assert_eq!(d.read_bytes(8229, &mut [0]), Err(XfsError::InvalidGeometry));
    assert_eq!(d.write_bytes(u64::MAX, &[3]), Err(XfsError::Overflow));
    let mut direct = CachedDevice::new(MemBlockDevice::new(32), 0).unwrap();
    direct.write_bytes(31, b"z").unwrap();
    direct.read_bytes(31, &mut buf[..1]).unwrap();
    assert_eq!(buf[0], b'z');
    assert_eq!(direct.into_inner().flush_count(), 0);
}

#[cfg(feature = "std")]
#[test]
fn file_access_mode_is_enforced_by_device() {
    use fs_xfs::block_dev::FileBlockDevice;

    let tmp = PrivateTempDir::new("xfs-dev");
    let path = tmp.path().join("image.bin");
    assert!(FileBlockDevice::open_read_only(&path).is_err());

    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    f.set_len(4).unwrap();
    drop(f);

    let mut rw = FileBlockDevice::open(&path).unwrap();
    rw.write_bytes(0, b"test").unwrap();
    rw.flush().unwrap();

    let mut ro = FileBlockDevice::open_read_only(&path).unwrap();
    assert_eq!(ro.size_bytes(), 4);
    assert!(ro.write_bytes(0, b"bad").is_err());
    let mut buf = [0u8; 4];
    ro.read_bytes(0, &mut buf).unwrap();
    assert_eq!(&buf, b"test");
}
