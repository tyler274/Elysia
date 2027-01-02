// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 52 Track 52A (DAB-3716, DAB-3707).
//! Verify `DeviceSet`, realtime superblock checks, and `mount_lazy` bounds safety.

use fs_xfs::{
    XfsError,
    block_dev::{DeviceSet, MemBlockDevice, XfsBlockDevice},
    crc32c::xfs_write_crc,
    disk_fs::{DiskXfs, RootVolume},
};

const BS: usize = 4096;

#[test]
fn device_set_routes_and_flushes_aux_devices() {
    let mut set = DeviceSet {
        data: MemBlockDevice::new(4 * BS),
        log: Some(MemBlockDevice::new(4 * BS)),
        realtime: Some(MemBlockDevice::new(4 * BS)),
    };
    assert!(set.external_log().is_some());
    assert!(set.realtime().is_some());
    set.write_bytes(0, &[0x11; 16]).unwrap();
    set.write_external_log(0, &[0x22; 16]).unwrap();
    set.write_realtime(0, &[0x33; 16]).unwrap();
    set.flush().unwrap();
    assert_eq!(set.data.flush_count(), 1);
    assert_eq!(set.log.as_ref().unwrap().flush_count(), 1);
    assert_eq!(set.realtime.as_ref().unwrap().flush_count(), 1);

    let mut no_aux = DeviceSet {
        data: MemBlockDevice::new(BS),
        log: None,
        realtime: None,
    };
    assert_eq!(
        no_aux.write_external_log(0, b"x"),
        Err(XfsError::UnsupportedVersion)
    );
    assert_eq!(
        no_aux.write_realtime(0, b"x"),
        Err(XfsError::UnsupportedVersion)
    );
}

#[test]
fn mount_lazy_never_panics_on_empty_ags() {
    let dev = MemBlockDevice::new(BS * 2 * 128);
    let formatted = DiskXfs::format(dev, 4096, 512, 2, 128, 32).unwrap();
    let rootino = formatted.superblock().rootino;
    let mut lazy = DiskXfs::mount_lazy(formatted.into_device()).unwrap();
    assert!(lazy.is_read_only());
    assert_eq!(lazy.getattr(rootino), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.lookup(rootino, "a"), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.readdir(rootino), Err(XfsError::InvalidGeometry));
    assert_eq!(lazy.read(rootino, 0, 16), Err(XfsError::InvalidGeometry));
    assert_eq!(
        lazy.getxattr(rootino, "user.k"),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(lazy.listxattr(rootino), Err(XfsError::InvalidGeometry));
    assert_eq!(
        lazy.create(rootino, "nope", 0o644),
        Err(XfsError::UnsupportedVersion)
    );
}

#[test]
fn mount_refuses_inconsistent_or_partial_realtime_geometry() {
    let fs = DiskXfs::format(MemBlockDevice::new(BS * 128), 4096, 512, 1, 128, 32).unwrap();
    let base = fs.into_device().into_inner();
    // Claim 17 rblocks with width 2 (trailing partial extent), 8 rextents, 1 rbmblock.
    let mut img = base.clone();
    let uuid = [0x55u8; 16];
    img[32..48].copy_from_slice(&uuid);
    img[248..264].copy_from_slice(&uuid);
    img[16..24].copy_from_slice(&17u64.to_be_bytes());
    img[24..32].copy_from_slice(&8u64.to_be_bytes());
    img[80..84].copy_from_slice(&2u32.to_be_bytes());
    img[92..96].copy_from_slice(&1u32.to_be_bytes());
    img[125] = 3;
    xfs_write_crc(&mut img[..512], 224);

    let set = DeviceSet {
        data: MemBlockDevice::from_vec(img),
        log: None,
        realtime: Some(MemBlockDevice::new(17 * BS)),
    };
    assert!(RootVolume::mount(set).is_err());

    // Claim realtime blocks with no realtime device attached.
    let mut no_rt_img = base;
    no_rt_img[32..48].copy_from_slice(&uuid);
    no_rt_img[248..264].copy_from_slice(&uuid);
    no_rt_img[16..24].copy_from_slice(&16u64.to_be_bytes());
    no_rt_img[24..32].copy_from_slice(&8u64.to_be_bytes());
    no_rt_img[80..84].copy_from_slice(&2u32.to_be_bytes());
    no_rt_img[92..96].copy_from_slice(&1u32.to_be_bytes());
    no_rt_img[125] = 3;
    xfs_write_crc(&mut no_rt_img[..512], 224);
    assert!(RootVolume::mount(MemBlockDevice::from_vec(no_rt_img)).is_err());
}
