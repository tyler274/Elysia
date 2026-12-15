//! Integration and real OpenZFS differential oracle tests for `moss-zfs`.
#![cfg(feature = "std")]

use std::path::PathBuf;

use moss_zfs::{
    Blkptr, BlockDevice, ChecksumAlgorithm, CompressionAlgo, Endianness, FileDevice, NvList,
    NvValue, SliceDevice, Uberblock, ZfsError, compute_block_checksum, probe_vdev, read_vdev_label,
    vdev_label_offset,
};

fn oracle_dir() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("MOSS_ZFS_ORACLE_DIR") {
        let pb = PathBuf::from(p);
        if pb.is_dir() {
            return Some(pb);
        }
    }
    let default = PathBuf::from("/tmp/curie-zfs-oracle-fixtures");
    if default.is_dir() {
        Some(default)
    } else {
        None
    }
}

/// Extract a simple `"key": <u64>` or `"key": "<str>"` field from a JSON slice.
/// Keeps `moss-zfs` zero-dependency (no `serde_json` needed).
fn json_extract_u64_after(haystack: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let pos = haystack.find(&needle)?;
    let rest = haystack[pos + needle.len()..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    rest[..end].parse::<u64>().ok()
}

fn json_extract_str_after<'a>(haystack: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\":");
    let pos = haystack.find(&needle)?;
    let rest = haystack[pos + needle.len()..].trim_start();
    let rest = rest.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(&rest[..end])
}

#[test]
fn oracle_real_openzfs_pools_and_negative_fixtures() {
    let Some(dir) = oracle_dir() else {
        // Fixtures are generated locally via `curie-zfs-oracle generate --out /tmp/curie-zfs-oracle-fixtures`.
        return;
    };

    let manifest_path = dir.join("manifest.json");
    let manifest = std::fs::read_to_string(&manifest_path)
        .expect("manifest.json must be readable in oracle fixture directory");

    for pool_name in ["plain", "compressed", "encraw", "encpass"] {
        let img_path = dir.join(format!("{pool_name}.img"));
        let dev = FileDevice::open(&img_path)
            .unwrap_or_else(|e| panic!("failed to open {}: {e}", img_path.display()));
        let probe = probe_vdev(&dev)
            .unwrap_or_else(|e| panic!("probe_vdev failed on {}: {e}", img_path.display()));

        assert_eq!(
            probe.valid_label_count(),
            4,
            "{pool_name}: all 4 labels must verify"
        );
        assert_eq!(probe.ashift, 12, "{pool_name}: expected ashift=12");

        let cfg = &probe.best_label().config;
        assert_eq!(cfg.name, pool_name);
        assert_eq!(cfg.version, 5000);
        assert_eq!(cfg.ashift(), Some(12));

        // Cross-check against OpenZFS `zdb -lu` ground truth recorded in manifest.json.
        let pool_marker = format!("\"pool_name\": \"{pool_name}\"");
        let section_start = manifest
            .find(&pool_marker)
            .unwrap_or_else(|| panic!("pool {pool_name} missing from manifest.json"));
        let section = &manifest[section_start..];
        let expected_pool_guid = json_extract_u64_after(section, "pool_guid").unwrap();
        let expected_vdev_guid = json_extract_u64_after(section, "vdev_guid").unwrap();
        let expected_label_txg = json_extract_u64_after(section, "label_txg").unwrap();
        let expected_ub_count = json_extract_u64_after(section, "uberblock_count").unwrap();
        let active_idx = section.find("\"active_uberblock\"").unwrap();
        let active_sec = &section[active_idx..];
        let expected_slot = json_extract_u64_after(active_sec, "slot").unwrap();
        let expected_txg = json_extract_u64_after(active_sec, "txg").unwrap();
        let expected_guid_sum = json_extract_u64_after(active_sec, "guid_sum").unwrap();
        let expected_timestamp = json_extract_u64_after(active_sec, "timestamp").unwrap();
        let expected_rootbp_str = json_extract_str_after(active_sec, "rootbp").unwrap();

        assert_eq!(cfg.pool_guid, expected_pool_guid, "{pool_name}: pool_guid");
        assert_eq!(cfg.guid, expected_vdev_guid, "{pool_name}: vdev_guid");
        assert_eq!(cfg.txg, expected_label_txg, "{pool_name}: label_txg");
        assert_eq!(
            probe.scan_stats.valid_uberblocks,
            (expected_ub_count as usize) * 4,
            "{pool_name}: valid uberblocks across L0..L3"
        );

        let ub = &probe.active_uberblock;
        assert_eq!(ub.slot_index as u64, expected_slot, "{pool_name}: ub slot");
        assert_eq!(ub.uberblock.txg, expected_txg, "{pool_name}: ub_txg");
        assert_eq!(
            ub.uberblock.guid_sum, expected_guid_sum,
            "{pool_name}: ub_guid_sum"
        );
        assert_eq!(
            ub.uberblock.timestamp, expected_timestamp,
            "{pool_name}: ub_timestamp"
        );

        // Verify rootbp checksum hex string matches zdb -lu verbatim.
        let bp = &ub.uberblock.rootbp;
        let cksum_hex = format!(
            "cksum={:016x}:{:016x}:{:016x}:{:016x}",
            bp.cksum.words[0], bp.cksum.words[1], bp.cksum.words[2], bp.cksum.words[3]
        );
        assert!(
            expected_rootbp_str.contains(&cksum_hex),
            "{pool_name}: rootbp cksum mismatch: ours={cksum_hex}, zdb={expected_rootbp_str}"
        );

        // Read all valid DVA copies of the MOS objset_phys_t from disk and verify their checksum!
        let psize = bp.psize() as usize;
        assert!(psize > 0 && psize <= 128 * 1024);
        let algo = bp
            .checksum()
            .expect("rootbp checksum algorithm must be known");
        for (dva_idx, dva) in bp.dva.iter().enumerate() {
            if !dva.is_valid() {
                continue;
            }
            let phys = dva
                .physical_offset()
                .expect("rootbp DVA physical offset must not overflow");
            let mut block = vec![0u8; psize];
            dev.read_at(phys, &mut block).unwrap_or_else(|e| {
                panic!("{pool_name}: failed reading rootbp DVA[{dva_idx}]: {e}")
            });
            let computed = compute_block_checksum(algo, bp.byte_order(), &block, None)
                .unwrap_or_else(|e| panic!("{pool_name}: checksum error: {e}"));
            assert_eq!(
                computed, bp.cksum,
                "{pool_name}: MOS objset_phys_t DVA[{dva_idx}] checksum mismatch against OpenZFS"
            );
        }
    }

    // Negative fixture 1: corrupt-label0.img -> L0 rejected, L1..L3 valid, pool still readable!
    {
        let dev = FileDevice::open(dir.join("corrupt-label0.img")).unwrap();
        assert!(matches!(
            read_vdev_label(&dev, 0),
            Err(ZfsError::ChecksumMismatch { .. })
        ));
        let probe = probe_vdev(&dev).unwrap();
        assert_eq!(probe.valid_label_count(), 3);
        assert_eq!(probe.best_label().config.name, "plain");
        assert_eq!(
            probe.active_uberblock.uberblock.txg,
            probe.best_label().config.txg
        );
    }

    // Negative fixture 2: corrupt-uberblock.img -> active slot flipped in all 4 labels,
    // cleanly rejected and rolls back to previous valid TXG!
    {
        let clean_probe = probe_vdev(&FileDevice::open(dir.join("plain.img")).unwrap()).unwrap();
        let corrupt_dev = FileDevice::open(dir.join("corrupt-uberblock.img")).unwrap();
        let corrupt_probe = probe_vdev(&corrupt_dev).unwrap();
        assert_eq!(corrupt_probe.valid_label_count(), 4);
        assert!(
            corrupt_probe.active_uberblock.uberblock.txg
                < clean_probe.active_uberblock.uberblock.txg,
            "corrupted active uberblock must be rejected in favor of an earlier valid TXG"
        );
        assert_eq!(
            corrupt_probe.scan_stats.corrupted_slots,
            clean_probe.scan_stats.corrupted_slots + 4
        );
    }

    // Negative fixture 3: corrupt-all-labels.img -> all 4 labels flipped, must fail with NoValidLabel!
    {
        let dev = FileDevice::open(dir.join("corrupt-all-labels.img")).unwrap();
        assert_eq!(probe_vdev(&dev), Err(ZfsError::NoValidLabel));
    }
}

#[test]
fn big_endian_synthetic_vdev_cross_endian_probe() {
    // Prove moss-zfs decodes big-endian OpenZFS labels & uberblocks seamlessly on LE hosts.
    let dev_size = 2 * 1024 * 1024usize;
    let mut img = vec![0u8; dev_size];

    let mut vdev_tree = NvList::new();
    vdev_tree.insert("type", NvValue::String("disk".into()));
    vdev_tree.insert("id", NvValue::Uint64(0));
    vdev_tree.insert("guid", NvValue::Uint64(0xfeed_face_cafe_babe));
    vdev_tree.insert("ashift", NvValue::Uint64(10)); // 1 KiB uberblock slots (128/label)

    let mut cfg = NvList::new();
    cfg.insert("version", NvValue::Uint64(5000));
    cfg.insert("name", NvValue::String("be_pool".into()));
    cfg.insert("state", NvValue::Uint64(0));
    cfg.insert("txg", NvValue::Uint64(7));
    cfg.insert("pool_guid", NvValue::Uint64(0x0123_4567_89ab_cdef));
    cfg.insert("top_guid", NvValue::Uint64(0xfeed_face_cafe_babe));
    cfg.insert("guid", NvValue::Uint64(0xfeed_face_cafe_babe));
    cfg.insert("vdev_tree", NvValue::NvList(vdev_tree));

    let mut rootbp = Blkptr::zero();
    rootbp.prop = Blkptr::pack_prop(
        4096,
        4096,
        CompressionAlgo::Lz4,
        ChecksumAlgorithm::Sha256,
        11,
        0,
        false,
        false,
        Endianness::Big,
    );
    rootbp.birth_word = [0, 7];

    let ub = Uberblock {
        magic: moss_zfs::UBERBLOCK_MAGIC,
        version: moss_zfs::SPA_VERSION_FEATURES,
        txg: 7,
        guid_sum: 0xfeed_face_cafe_babe,
        timestamp: 1_797_372_000,
        rootbp,
        software_version: moss_zfs::SPA_VERSION_FEATURES,
        mmp_magic: 0,
        mmp_delay: 0,
        mmp_config: 0,
        checkpoint_txg: 0,
        raidz_reflow_info: 0,
    };

    for l in 0..4 {
        let phys_off =
            vdev_label_offset(dev_size as u64, l, moss_zfs::label::VDEV_PHYS_OFFSET as u64)
                .unwrap();
        let phys = moss_zfs::label::format_vdev_phys(&cfg, phys_off, Endianness::Big).unwrap();
        img[phys_off as usize..phys_off as usize + phys.len()].copy_from_slice(&phys);

        let slot_off = vdev_label_offset(
            dev_size as u64,
            l,
            (moss_zfs::label::VDEV_UBERBLOCK_RING_OFFSET + 7 * 1024) as u64,
        )
        .unwrap();
        let mut slot = vec![0u8; 1024];
        ub.write_slot(&mut slot, slot_off, Endianness::Big).unwrap();
        img[slot_off as usize..slot_off as usize + 1024].copy_from_slice(&slot);
    }

    let probe = probe_vdev(&SliceDevice::new(&img)).unwrap();
    assert_eq!(probe.valid_label_count(), 4);
    assert_eq!(probe.best_label().endian, Endianness::Big);
    assert_eq!(probe.best_label().config.name, "be_pool");
    assert_eq!(probe.ashift, 10);
    assert_eq!(probe.scan_stats.slots_per_label, 128);
    assert_eq!(probe.active_uberblock.endian, Endianness::Big);
    assert_eq!(probe.active_uberblock.uberblock.txg, 7);
    assert_eq!(
        probe.active_uberblock.uberblock.rootbp.byte_order(),
        Endianness::Big
    );
}
