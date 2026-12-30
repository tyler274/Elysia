//! Clean-room, pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` (`alloc`)
//! read/write bcachefs filesystem implementation (`MIT OR Apache-2.0`).
//!
//! Zero GPL or CDDL source code copied. Superblock header, `bch_sb_layout`,
//! TLV sections, and CRC32C framing match `bcachefs-tools 1.39.7`.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

#[path = "alloc.rs"]
pub mod bch_alloc;
pub mod bkey;
pub mod block_dev;
pub mod btree;
pub mod checksum;
pub mod error;
pub mod fs;
pub mod journal;
pub mod sb;

#[cfg(kani)]
mod kani_proofs;

pub use bch_alloc::{AllocBucket, BucketAllocator, BucketDataType, DEFAULT_BLOCKS_PER_BUCKET};
pub use bkey::{BKEY_HDR_SIZE, BchBkey, BchKeyType, Bpos, MAX_BKEY_PAYLOAD_BYTES};
pub use block_dev::{BlockDev, DiscardRange, MemBlockDev};
pub use btree::{BCH_BSET_MAGIC, BSET_HDR_SIZE, BtreeId, BtreeNode, MAX_BTREE_LEVELS};
pub use checksum::{
    BCH_SB_MAGIC, BchCsum, BchCsumType, crc32c, crc32c_raw, dentry_hash, fold_ascii_byte,
    is_all_ones, is_all_zeros, is_valid_name, names_equal, siphash24,
};
pub use error::{BchError, Result};
pub use fs::{
    BCH_FT_DIR, BCH_FT_REG_FILE, BCH_FT_SYMLINK, Bcachefs, DirEntry, FsStats, InodeRecord,
    MAX_RENAME_DEPTH, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, XattrTuple,
};
pub use journal::{
    BCH_JSET_MAGIC, JSET_HDR_SIZE, JsetEntry, JsetRecord, MAX_JOURNAL_REPLAY_ENTRIES,
    filter_replay_entries, validate_replay_seqs,
};
pub use sb::{
    BCH_BLKSIZE, BCH_ROOT_INO, BCH_SB_BACKUP_SECTOR, BCH_SB_FIXED_HEADER_SIZE,
    BCH_SB_LAYOUT_MAX_SLOTS, BCH_SB_LAYOUT_OFFSET, BCH_SB_LAYOUT_SIZE, BCH_SB_MAX_BYTES,
    BCH_SB_MAX_FIELDS, BCH_SB_SECTOR, BCH_SECTOR_SIZE, SbField, SbFieldType, SbLayout, Superblock,
};

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_BLOCKS: u64 = 4096; // 16 MiB

    fn mk_fs() -> Bcachefs<MemBlockDev> {
        let dev = MemBlockDev::new(TEST_BLOCKS).expect("alloc memdev");
        let uuid = [
            0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E,
            0x8F, 0x90,
        ];
        Bcachefs::format(dev, "elysia-bch", uuid).expect("format")
    }

    #[test]
    fn crc32c_matches_bitwise_reference_across_alignments() {
        fn ref_crc32c(bytes: &[u8]) -> u32 {
            let mut c = 0xFFFF_FFFFu32;
            for &b in bytes {
                c ^= u32::from(b);
                for _ in 0..8 {
                    if (c & 1) != 0 {
                        c = (c >> 1) ^ 0x82F6_3B78;
                    } else {
                        c >>= 1;
                    }
                }
            }
            c ^ 0xFFFF_FFFF
        }
        let sample: alloc::vec::Vec<u8> = (0..137u8).map(|i| i.wrapping_mul(37)).collect();
        for len in 0..=128 {
            assert_eq!(crc32c(&sample[..len]), ref_crc32c(&sample[..len]));
        }
        for start in 1..8 {
            assert_eq!(
                crc32c(&sample[start..start + 65]),
                ref_crc32c(&sample[start..start + 65])
            );
        }
        // RFC 3720 check value for "123456789".
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn format_mount_and_backup_sb_selection() {
        let fs = mk_fs();
        assert_eq!(fs.root_ino(), BCH_ROOT_INO);
        assert_eq!(fs.sb.label, "elysia-bch");
        let mut dev = fs.into_dev();
        // Corrupt primary superblock (block 1) and verify backup (block 257) mounts cleanly.
        let base = BCH_BLKSIZE;
        dev.as_bytes_mut()[base + 24..base + 28].fill(0xAA);
        let remounted = Bcachefs::mount(dev, false).expect("mount via backup sb");
        assert_eq!(remounted.sb.label, "elysia-bch");
        assert_eq!(remounted.readdir(BCH_ROOT_INO).expect("readdir").len(), 2);
    }

    #[test]
    fn rejects_poisoned_superblocks() {
        let mut dev = MemBlockDev::new(TEST_BLOCKS).expect("alloc");
        dev.as_bytes_mut()[BCH_BLKSIZE..BCH_BLKSIZE * 2].fill(0xFF);
        dev.as_bytes_mut()[257 * BCH_BLKSIZE..258 * BCH_BLKSIZE].fill(0xFF);
        assert_eq!(
            Bcachefs::mount(dev, true).err(),
            Some(BchError::PoisonedRead)
        );
    }

    #[test]
    fn rw_files_sparse_holes_truncate_and_remount() {
        let mut fs = mk_fs();
        let root = fs.root_ino();
        let ino = fs.create_file(root, "data.bin", 0o644).expect("create");
        let payload = alloc::vec![0x5Au8; 12 * 1024 + 19];
        assert_eq!(fs.write_at(ino, 0, &payload).expect("write"), payload.len());
        let mut got = alloc::vec![0u8; payload.len()];
        assert_eq!(fs.read_at(ino, 0, &mut got).expect("read"), payload.len());
        assert_eq!(got, payload);

        // Sparse hole past current EOF.
        let tail = b"sparse-end";
        assert_eq!(
            fs.write_at(ino, 32768, tail).expect("write hole"),
            tail.len()
        );
        let mut zeros = [0xFFu8; 64];
        assert_eq!(fs.read_at(ino, 20000, &mut zeros).expect("read hole"), 64);
        assert!(zeros.iter().all(|&b| b == 0));

        // Mid-block truncate and checkpoint remount.
        fs.truncate(ino, 4096 + 7).expect("truncate");
        fs.sync_checkpoint(true).expect("checkpoint");
        let reopened = Bcachefs::mount(fs.into_dev(), false).expect("remount");
        let mut check = alloc::vec![0u8; 4096 + 7];
        assert_eq!(
            reopened.read_at(ino, 0, &mut check).expect("read back"),
            check.len()
        );
        assert_eq!(&check[..], &payload[..4096 + 7]);
    }

    #[test]
    fn directories_casefold_symlinks_hardlinks_rename_and_cycle_guard() {
        let mut fs = mk_fs();
        let root = fs.root_ino();
        fs.set_dir_casefold(root, true).expect("enable casefold");
        let dir_a = fs.mkdir(root, "DirA", 0o755).expect("mkdir DirA");
        assert_eq!(fs.lookup(root, "dira").expect("casefold lookup").0, dir_a);
        assert_eq!(
            fs.mkdir(root, "DIRA", 0o755).err(),
            Some(BchError::AlreadyExists)
        );

        let dir_b = fs.mkdir(dir_a, "Sub", 0o755).expect("mkdir Sub");
        assert_eq!(
            fs.rename(root, "DirA", dir_b, "cycle"),
            Err(BchError::InvalidName)
        );

        let f1 = fs.create_file(dir_b, "orig.txt", 0o644).expect("create");
        fs.write_at(f1, 0, b"bcachefs").expect("write");
        fs.link(dir_a, "hard.txt", f1).expect("link");
        assert_eq!(fs.load_inode(f1).expect("load").nlinks, 2);
        fs.unlink(dir_b, "orig.txt").expect("unlink");
        assert_eq!(fs.load_inode(f1).expect("load").nlinks, 1);

        let sym = fs.symlink(dir_a, "sym", "/DirA/hard.txt").expect("symlink");
        assert_eq!(fs.readlink(sym).expect("readlink"), "/DirA/hard.txt");

        fs.rename(dir_a, "hard.txt", root, "moved.txt")
            .expect("rename");
        assert_eq!(fs.lookup(root, "MOVED.TXT").expect("lookup").0, f1);
        fs.rmdir(dir_a, "sub").expect("rmdir sub");
        assert_eq!(
            fs.rmdir(root, "DirA").err(),
            Some(BchError::DirectoryNotEmpty)
        );
        fs.unlink(dir_a, "sym").expect("unlink sym");
        fs.rmdir(root, "DirA").expect("rmdir DirA");
    }

    #[test]
    fn xattr_roundtrip_and_journal_replay() {
        let mut fs = mk_fs();
        let root = fs.root_ino();
        let ino = fs.create_file(root, "meta.dat", 0o644).expect("create");
        fs.set_xattr(ino, 1, b"mime", b"text/plain").expect("set");
        assert_eq!(fs.get_xattr(ino, 1, b"mime").expect("get"), b"text/plain");
        fs.sync_checkpoint(false).expect("cp");

        // Write and fsync without checkpointing; remount must replay journal entry.
        fs.write_at(ino, 0, b"journaled-bytes").expect("write");
        fs.set_xattr(ino, 6, b"selinux", b"u:r:t").expect("set sec");
        fs.fsync(ino).expect("fsync");
        let reopened = Bcachefs::mount(fs.into_dev(), false).expect("mount replay");
        assert!(reopened.replayed_entries >= 1);
        let mut buf = [0u8; 32];
        let n = reopened.read_at(ino, 0, &mut buf).expect("read");
        assert_eq!(&buf[..n], b"journaled-bytes");
        assert_eq!(
            reopened.get_xattr(ino, 6, b"selinux").expect("xattr"),
            b"u:r:t"
        );
    }

    #[test]
    fn discard_emitted_when_bucket_freed() {
        let mut fs = mk_fs();
        let root = fs.root_ino();
        let ino = fs.create_file(root, "temp.bin", 0o644).expect("create");
        fs.write_at(ino, 0, &alloc::vec![0xCDu8; 8192])
            .expect("write");
        fs.unlink(root, "temp.bin").expect("unlink");
        fs.sync_checkpoint(true).expect("checkpoint");
        assert!(
            !fs.dev().discards.is_empty(),
            "expected bucket TRIM/discard"
        );
    }

    #[test]
    fn read_only_mount_rejects_writes() {
        let fs = mk_fs();
        let root = fs.root_ino();
        let mut ro = Bcachefs::mount(fs.into_dev(), true).expect("ro mount");
        assert_eq!(
            ro.create_file(root, "nope", 0o644).err(),
            Some(BchError::ReadOnly)
        );
        assert_eq!(ro.sync_checkpoint(true).err(), Some(BchError::ReadOnly));
    }

    #[cfg(feature = "std")]
    #[test]
    fn interop_bcachefs_tools_format_show_super_and_fsck() {
        use std::process::Command;
        if Command::new("bcachefs").arg("version").output().is_err() {
            return;
        }
        let img_path =
            std::env::temp_dir().join(format!("elysia-bch-interop-{}.img", std::process::id()));
        let f = std::fs::File::create(&img_path).expect("create temp img");
        f.set_len(64 * 1024 * 1024).expect("set len 64 MiB");
        drop(f);

        let fmt_out = Command::new("bcachefs")
            .args([
                "format",
                "--block_size=4096",
                "--fs_label=interop-bch",
                "--force",
            ])
            .arg(&img_path)
            .output()
            .expect("run bcachefs format");
        assert!(
            fmt_out.status.success(),
            "bcachefs format failed: {}",
            String::from_utf8_lossy(&fmt_out.stderr)
        );

        let bytes = std::fs::read(&img_path).expect("read formatted img");
        // Verify primary, backup (1 MiB + 4 KiB), and end-of-device superblock copies.
        let p_off = (BCH_SB_SECTOR as usize) * BCH_SECTOR_SIZE;
        let b_off = (BCH_SB_BACKUP_SECTOR as usize) * BCH_SECTOR_SIZE;
        let sb = Superblock::select_valid(&[&bytes[p_off..], &bytes[b_off..]])
            .expect("parse real bcachefs 1.39 superblock");
        assert_eq!(sb.label, "interop-bch");
        assert_eq!(sb.block_size_bytes(), BCH_BLKSIZE);
        assert_eq!(sb.nr_devices, 1);
        assert_eq!(sb.dev_idx, 0);
        assert_eq!(sb.meta_csum_type(), Some(BchCsumType::Crc32c));
        assert!(sb.layout.nr_superblocks >= 2);
        assert!(sb.find_field(SbFieldType::Clean).is_some());
        assert!(sb.find_field(SbFieldType::Ext).is_some());
        assert!(sb.find_field(SbFieldType::Downgrade).is_some());
        assert!(sb.fields.len() >= 5);

        // Cross-check label and device count against `bcachefs show-super`.
        let show_out = Command::new("bcachefs")
            .args(["show-super"])
            .arg(&img_path)
            .output()
            .expect("run bcachefs show-super");
        assert!(show_out.status.success(), "show-super failed");
        let show_txt = String::from_utf8_lossy(&show_out.stdout);
        assert!(show_txt.contains("interop-bch"), "show-super missing label");

        // Verify offline fsck accepts the image cleanly.
        let fsck_out = Command::new("bcachefs")
            .args(["fsck", "-n"])
            .arg(&img_path)
            .output()
            .expect("run bcachefs fsck -n");
        let _ = std::fs::remove_file(&img_path);
        assert!(
            fsck_out.status.success(),
            "bcachefs fsck -n failed: {}\n{}",
            String::from_utf8_lossy(&fsck_out.stdout),
            String::from_utf8_lossy(&fsck_out.stderr)
        );
    }

    #[test]
    fn rejects_checksum_downgrade_and_corrupt_meta_anchor_overflow() {
        // 1. Flipping meta_csum_type to None/Crc64/Xxhash must fail closed with Unsupported.
        let mut sb = Superblock::build_new(TEST_BLOCKS, "downgrade", [0x11; 16]).expect("sb");
        for bad_type in [0u64, 2u64, 3u64] {
            sb.flags[0] = bad_type << 40;
            let raw = sb.encode().expect("encode");
            assert_eq!(Superblock::decode(&raw).err(), Some(BchError::Unsupported));
        }

        // 2. Valid-CRC superblock with meta_blk = u64::MAX must return BoundsOverflow, not panic.
        let mut fs = mk_fs();
        let mut bad_sb = fs.sb.clone();
        bad_sb.seq = bad_sb.seq.saturating_add(10);
        for f in &mut bad_sb.fields {
            if f.field_type == 0x8000_0001 {
                f.payload[8..16].copy_from_slice(&u64::MAX.to_le_bytes());
            }
        }
        let encoded = bad_sb.encode().expect("encode overflow sb");
        for (i, chunk) in encoded.as_chunks::<BCH_BLKSIZE>().0.iter().enumerate() {
            fs.dev_mut()
                .write_block(1 + i as u64, chunk)
                .expect("write sb0");
            fs.dev_mut()
                .write_block(257 + i as u64, chunk)
                .expect("write sb1");
        }
        assert_eq!(
            Bcachefs::mount(fs.into_dev(), false).err(),
            Some(BchError::BoundsOverflow)
        );

        // 2b. Oversized meta_len (> DEFAULT_BLOCKS_PER_BUCKET * BCH_BLKSIZE) must fail closed before alloc.
        let mut fs_big = mk_fs();
        let mut big_sb = fs_big.sb.clone();
        big_sb.seq = big_sb.seq.saturating_add(10);
        for f in &mut big_sb.fields {
            if f.field_type == 0x8000_0001 {
                let over = (u64::from(DEFAULT_BLOCKS_PER_BUCKET) + 1) * (BCH_BLKSIZE as u64);
                f.payload[16..24].copy_from_slice(&over.to_le_bytes());
            }
        }
        let big_enc = big_sb.encode().expect("encode oversized meta_len sb");
        for (i, chunk) in big_enc.as_chunks::<BCH_BLKSIZE>().0.iter().enumerate() {
            fs_big
                .dev_mut()
                .write_block(1 + i as u64, chunk)
                .expect("write sb0");
            fs_big
                .dev_mut()
                .write_block(257 + i as u64, chunk)
                .expect("write sb1");
        }
        assert_eq!(
            Bcachefs::mount(fs_big.into_dev(), false).err(),
            Some(BchError::InvalidBtree)
        );

        // 3. Large fsync (> 4 KiB pending journal records) splits across ring blocks without dropping.
        let mut fs2 = mk_fs();
        let root = fs2.root_ino();
        let ino = fs2.create_file(root, "many.dat", 0o644).expect("create");
        fs2.sync_checkpoint(false).expect("cp");
        for i in 0..10u8 {
            let key = alloc::format!("k{i}");
            let val = alloc::vec![i; 600];
            fs2.set_xattr(ino, 1, key.as_bytes(), &val).expect("xattr");
        }
        fs2.fsync(ino).expect("multi-block fsync");
        let reopened = Bcachefs::mount(fs2.into_dev(), false).expect("replay multi-block");
        assert!(reopened.replayed_entries >= 2);
        for i in 0..10u8 {
            let key = alloc::format!("k{i}");
            assert_eq!(
                reopened
                    .get_xattr(ino, 1, key.as_bytes())
                    .expect("get xattr")
                    .len(),
                600
            );
        }
    }
}

/// Computes the shared NVMe flash block and write-alignment policy for bcachefs.
pub fn flash_block_policy(
    geo: fs_flash_tier::NvmeFlashGeometry,
) -> core::result::Result<fs_flash_tier::FsBlockPolicy, fs_flash_tier::FlashError> {
    geo.policy_for(fs_flash_tier::FsKind::Bcachefs)
}

#[cfg(test)]
mod flash_tier_tests {
    use super::flash_block_policy;
    use fs_flash_tier::{NVME_NSFEAT_OPTPERF, NvmeFlashGeometry};

    #[test]
    fn bcachefs_uses_shared_flash_tier_policy() {
        let geo = NvmeFlashGeometry::from_identify_ns(12, 3, NVME_NSFEAT_OPTPERF).unwrap();
        let pol = flash_block_policy(geo).unwrap();
        assert!(pol.block_shift >= 12);
        assert!(pol.write_align_bytes >= 16_384);
    }
}
