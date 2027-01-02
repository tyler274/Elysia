use super::*;
use crate::{block_dev::MemBlockDevice, xlog::XLOG_NATIVE_HEADER_MAGIC};

fn cursor() -> Cursor {
    Cursor {
        previous: 0,
        cycle: 1,
        block: 2,
        capacity: 32,
    }
}

#[test]
fn wrap_skips_the_header_magic_and_refuses_overflow() {
    let mut pos = Cursor {
        cycle: XLOG_NATIVE_HEADER_MAGIC - 1,
        ..cursor()
    };
    pos.advance(29).unwrap();
    assert_eq!(pos.block, 31);
    assert_eq!(pos.previous, 2);
    pos.advance(1).unwrap();
    assert_eq!(pos.block, 0);
    assert_eq!(pos.previous, 31);
    assert_eq!(pos.cycle, XLOG_NATIVE_HEADER_MAGIC + 1);
    pos.cycle = u32::MAX;
    assert_eq!(pos.next_cycle(), Err(XfsError::Overflow));
    assert_eq!(pos.advance(32), Err(XfsError::InvalidGeometry));
}

#[test]
fn buffer_types_preserve_linux_metadata_namespaces() {
    let mut b = [0; BB];
    for (magic, kind) in [
        (b"AB3B", 4),
        (b"AB3C", 4),
        (b"IAB3", 4),
        (b"FIB3", 4),
        (b"BMA3", 4),
        (b"RMB3", 4),
        (b"R3FC", 4),
        (b"XAGF", 5),
        (b"XAFL", 6),
        (b"XAGI", 7),
        (b"INxx", 8),
        (b"XDB3", 10),
        (b"XDD3", 11),
        (b"XDF3", 12),
        (b"XFSB", 18),
    ] {
        b[..4].copy_from_slice(magic);
        assert_eq!(buffer_type(&b), Ok(kind));
    }
    b[..4].fill(0);
    for (magic, kind) in [(0x3df1u16, 13), (0x3dff, 14), (0x3ebe, 15), (0x3bee, 16)] {
        b[8..10].copy_from_slice(&magic.to_be_bytes());
        assert_eq!(buffer_type(&b), Ok(kind));
    }
    b[8..10].fill(0);
    assert_eq!(buffer_type(&b), Err(XfsError::UnsupportedVersion));
}

#[test]
fn repeated_edits_charge_once_and_reject_cross_type_or_journal_aliases() {
    let dev = MemBlockDevice::new(65536);
    let mut batch = Batch::resume(16384, [0; 16], cursor());
    batch.limit = 4096;
    batch.stage(&dev, 0, b"IN", true).unwrap();
    batch.stage(&dev, 4094, b"ok", true).unwrap();
    let mut out = [1; 4096];
    batch.patch(0, &mut out);
    assert_eq!(&out[..2], b"IN");
    assert_eq!(&out[4094..], b"ok");
    assert!(out[2..4094].iter().all(|&b| b == 0));
    assert_eq!(
        batch.stage(&dev, 4096, b"new", true),
        Err(XfsError::NoSpace)
    );
    assert_eq!(
        batch.stage(&dev, 0, &out, false),
        Err(XfsError::ExtentOverlap)
    );
    assert_eq!(
        batch.stage(&dev, 512, &[0; 512], false),
        Err(XfsError::ExtentOverlap)
    );
    assert_eq!(
        batch.stage(&dev, 4095, b"ok", true),
        Err(XfsError::InvalidGeometry)
    );
    assert_eq!(
        batch.stage(&dev, 4097, &[0; 512], false),
        Err(XfsError::InvalidGeometry)
    );
    for position in [16384, 32768 - 512] {
        assert_eq!(
            batch.stage(&dev, position, &[0; 512], false),
            Err(XfsError::InvalidGeometry)
        );
    }
    batch.limit += 1024;
    for position in [16384 - 512, 32768] {
        batch.stage(&dev, position, &[0; 512], false).unwrap();
    }
}

#[test]
fn realtime_staging_charges_the_entire_extent_and_refuses_zero_or_second_allocation() {
    let mut batch = Batch::resume(0, [0; 16], cursor());
    batch.limit = 2 * 4096;
    assert_eq!(batch.stage_rt(0, b"x", 0), Err(XfsError::InvalidGeometry));
    assert_eq!(batch.stage_rt(0, b"x", 3 * 4096), Err(XfsError::NoSpace));
    batch.stage_rt(4096, b"data", 2 * 4096).unwrap();
    batch.limit *= 2;
    assert_eq!(
        batch.stage_rt(16384, b"other", 4096),
        Err(XfsError::NoSpace)
    );
    let (off, bytes) = batch.rt.unwrap();
    assert_eq!(off, 4096);
    assert_eq!(&bytes[..4], b"data");
    assert_eq!(bytes.len(), 8192);
    assert!(bytes[4..].iter().all(|&b| b == 0));
}

#[test]
fn prepare_growth_rejects_metadata_straddling_old_end() {
    let mut batch = Batch::resume(0, [0; 16], cursor());
    batch.meta.insert(0, vec![0; 4096]);
    assert_eq!(batch.prepare_growth(2048), Err(XfsError::ExtentOverlap));
    batch.prepare_growth(4096).unwrap();
    assert_eq!(batch.meta.len(), 1);
    assert!(batch.data.is_empty());
}
