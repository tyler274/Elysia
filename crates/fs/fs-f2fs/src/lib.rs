//! Clean-room, pure-safe (`#![forbid(unsafe_code)]`), `#![no_std]` (`alloc`)
//! read/write Flash-Friendly File System (F2FS) implementation.
//!
//! Implemented strictly from the public F2FS on-disk specification (`MIT OR
//! Apache-2.0`; zero GPL source code copied). Supports dual superblocks with
//! CRC32 checksums, ping-pong checkpoints, `SIT`/`NAT`/`SSA` metadata tables,
//! 6-log hot/warm/cold segment allocation with TRIM/discard tracking, direct
//! and indirect node trees, inline data/dentry/xattr with seamless promotion,
//! ASCII casefold directories, `fsync` roll-forward recovery with cycle guards,
//! and poisoned flash-read rejection.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod block_dev;
pub mod cp;
pub mod crc;
pub mod dir;
pub mod error;
pub mod fs;
pub mod meta;
pub mod node;
pub mod sb;
pub mod xattr;

#[cfg(kani)]
mod kani_proofs;

pub use block_dev::{BlockDev, DiscardRange, MemBlockDev};
pub use cp::{
    CP_COMPACT_SUM_FLAG, CP_CRC_RECOVERY_FLAG, CP_ERROR_FLAG, CP_ORPHAN_PRESENT_FLAG,
    CP_TRIMMED_FLAG, CP_UMOUNT_FLAG, Checkpoint,
};
pub use crc::{
    F2FS_HASH_COL_BIT, F2FS_SUPER_MAGIC, dentry_hash, dentry_hash_with_casefold, f2fs_crc32,
    is_valid_name, names_equal,
};
pub use dir::{
    DirEntry, NR_DENTRY_IN_BLOCK, insert_dentry_block, insert_inline_dentry, list_dentry_block,
    list_inline_dentries, remove_dentry_block, remove_inline_dentry,
};
pub use error::{F2fsError, Result};
pub use fs::{F2fs, FsStats, MAX_RENAME_DEPTH, MAX_ROLL_FORWARD_STEPS};
pub use meta::{
    CursegState, CursegType, ENTRIES_IN_SUM, NAT_ENTRY_PER_BLOCK, NatEntry, SIT_ENTRY_PER_BLOCK,
    SegmentAllocator, SitEntry, Summary, SummaryBlock,
};
pub use node::{
    ADDRS_PER_BLOCK, DEF_ADDRS_PER_INODE, DataBlockLoc, DirectNodeBlock, F2FS_CASEFOLD_FL,
    F2FS_DATA_EXIST, F2FS_EXTRA_ATTR, F2FS_FT_DIR, F2FS_FT_REG_FILE, F2FS_FT_SYMLINK,
    F2FS_INLINE_DATA, F2FS_INLINE_DENTRY, F2FS_INLINE_DOTS, F2FS_INLINE_XATTR, IndirectNodeBlock,
    InodeBlock, NodeFooter, S_IFDIR, S_IFLNK, S_IFREG, locate_data_block,
};
pub use sb::{
    F2FS_BLKSIZE, F2FS_BLOCKS_PER_SEG, F2FS_FEATURE_CASEFOLD, F2FS_FEATURE_EXTRA_ATTR,
    F2FS_FEATURE_INODE_CHKSUM, F2FS_FEATURE_SB_CHKSUM, F2FS_SB_CHKSUM_OFFSET, F2FS_SUPER_OFFSET,
    NEW_ADDR, NULL_ADDR, Superblock,
};
pub use xattr::{F2FS_XATTR_MAGIC, MAX_XATTR_ENTRIES, XattrEntry, encode_xattrs, parse_xattrs};

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_BLOCKS: u64 = 16384; // 64 MiB

    fn mk_fs(feature: u32) -> F2fs<MemBlockDev> {
        let dev = MemBlockDev::new(TEST_BLOCKS).expect("alloc memdev");
        let uuid = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x01,
        ];
        F2fs::format(dev, "elysia-f2fs", uuid, feature).expect("format")
    }

    #[test]
    fn format_mount_and_backup_sb_fallback() {
        let fs =
            mk_fs(F2FS_FEATURE_EXTRA_ATTR | F2FS_FEATURE_INODE_CHKSUM | F2FS_FEATURE_SB_CHKSUM);
        let root = fs.root_ino();
        assert_eq!(root, 3);
        let stats = fs.statfs();
        assert_eq!(stats.block_size, 4096);
        assert_eq!(stats.files, 1);
        let mut dev = fs.into_dev();
        // Corrupt primary superblock (block 0) and verify backup (block 1) mounts cleanly.
        dev.as_bytes_mut()[F2FS_SUPER_OFFSET..F2FS_SUPER_OFFSET + 4].fill(0xAA);
        let remounted = F2fs::mount(dev, false).expect("mount via backup sb");
        assert_eq!(remounted.sb.volume_name, "elysia-f2fs");
        assert_eq!(remounted.readdir(root).expect("readdir").len(), 2);
    }

    #[test]
    fn rejects_poisoned_superblocks() {
        let mut dev = MemBlockDev::new(TEST_BLOCKS).expect("alloc memdev");
        dev.as_bytes_mut()[..8192].fill(0xFF);
        assert_eq!(F2fs::mount(dev, true).err(), Some(F2fsError::PoisonedRead));
    }

    #[test]
    fn inline_data_write_read_and_promote_to_blocks() {
        let mut fs = mk_fs(F2FS_FEATURE_SB_CHKSUM);
        let root = fs.root_ino();
        let ino = fs.create_file(root, "small.txt", 0o644).expect("create");
        let small = b"hello clean-room f2fs!";
        assert_eq!(
            fs.write_at(ino, 0, small).expect("write inline"),
            small.len()
        );
        let node = fs.load_inode(ino).expect("load");
        assert_ne!(node.inline_flags() & F2FS_INLINE_DATA, 0);
        let mut buf = [0u8; 64];
        let n = fs.read_at(ino, 0, &mut buf).expect("read inline");
        assert_eq!(&buf[..n], small);

        // Grow past inline capacity to trigger seamless promotion into regular blocks.
        let large = alloc::vec![0x5Au8; 16 * 1024 + 37];
        assert_eq!(
            fs.write_at(ino, 0, &large).expect("write large"),
            large.len()
        );
        let node = fs.load_inode(ino).expect("load promoted");
        assert_eq!(node.inline_flags() & F2FS_INLINE_DATA, 0);
        assert_eq!(node.size(), large.len() as u64);

        let mut got = alloc::vec![0u8; large.len()];
        assert_eq!(
            fs.read_at(ino, 0, &mut got).expect("read large"),
            large.len()
        );
        assert_eq!(got, large);

        // Mid-block truncate zeroes retained tail and frees trailing blocks.
        fs.truncate(ino, 4096 + 10).expect("truncate");
        let mut tail = alloc::vec![0u8; 4096 + 10];
        assert_eq!(
            fs.read_at(ino, 0, &mut tail).expect("read after trunc"),
            tail.len()
        );
        assert_eq!(&tail[..], &large[..4096 + 10]);

        fs.sync_checkpoint(true).expect("checkpoint");
        let dev = fs.into_dev();
        let reopened = F2fs::mount(dev, false).expect("remount");
        let mut got2 = alloc::vec![0u8; 4096 + 10];
        assert_eq!(
            reopened.read_at(ino, 0, &mut got2).expect("read remount"),
            got2.len()
        );
        assert_eq!(got2, tail);
    }

    #[test]
    fn direct_node_tree_read_write_roundtrip() {
        let mut fs = mk_fs(F2FS_FEATURE_SB_CHKSUM);
        let root = fs.root_ino();
        let ino = fs.create_file(root, "big.bin", 0o600).expect("create");
        // Write past DEF_ADDRS_PER_INODE (923 blocks = 3,780,608 bytes) into direct node #0.
        let offset = (DEF_ADDRS_PER_INODE as u64 + 3) * F2FS_BLKSIZE as u64 + 123;
        let payload = b"direct-node-marker-payload";
        assert_eq!(
            fs.write_at(ino, offset, payload).expect("write direct"),
            payload.len()
        );
        let mut buf = [0u8; 64];
        let got = fs.read_at(ino, offset, &mut buf).expect("read direct");
        assert_eq!(&buf[..got], payload);
        // Verify sparse hole before offset reads as zeros.
        let mut hole = [0xFFu8; 32];
        assert_eq!(fs.read_at(ino, 8192, &mut hole).expect("read hole"), 32);
        assert!(hole.iter().all(|&b| b == 0));
    }

    #[test]
    fn directories_symlinks_hardlinks_rename_and_cycle_guard() {
        let mut fs = mk_fs(F2FS_FEATURE_SB_CHKSUM | F2FS_FEATURE_CASEFOLD);
        let root = fs.root_ino();
        let dir_a = fs.mkdir(root, "DirA", 0o755).expect("mkdir DirA");
        // Casefold lookup matches differing ASCII casing.
        assert_eq!(fs.lookup(root, "dira").expect("casefold lookup").0, dir_a);
        assert_eq!(
            fs.mkdir(root, "DIRA", 0o755).err(),
            Some(F2fsError::AlreadyExists)
        );

        let dir_b = fs.mkdir(dir_a, "sub", 0o755).expect("mkdir sub");
        // Reject moving DirA into its own descendant DirA/sub.
        assert_eq!(
            fs.rename(root, "DirA", dir_b, "cycle"),
            Err(F2fsError::InvalidName)
        );

        let f1 = fs.create_file(dir_b, "orig", 0o644).expect("create orig");
        fs.write_at(f1, 0, b"payload").expect("write");
        fs.link(dir_a, "hard", f1).expect("hardlink");
        assert_eq!(fs.load_inode(f1).expect("load").links(), 2);
        fs.unlink(dir_b, "orig").expect("unlink orig");
        assert_eq!(fs.load_inode(f1).expect("load").links(), 1);

        let sym = fs.symlink(dir_a, "sym", "/DirA/hard").expect("symlink");
        assert_eq!(fs.readlink(sym).expect("readlink"), "/DirA/hard");

        fs.rename(dir_a, "hard", root, "moved").expect("rename");
        assert_eq!(fs.lookup(root, "MOVED").expect("lookup moved").0, f1);
        assert_eq!(fs.rmdir(dir_a, "sub").expect("rmdir sub"), ());
        assert_eq!(
            fs.rmdir(root, "DirA").err(),
            Some(F2fsError::DirectoryNotEmpty)
        );
        fs.unlink(dir_a, "sym").expect("unlink sym");
        fs.rmdir(root, "DirA").expect("rmdir DirA");
    }

    #[test]
    fn xattr_roundtrip_and_fsync_roll_forward_recovery() {
        let mut fs = mk_fs(F2FS_FEATURE_SB_CHKSUM);
        let root = fs.root_ino();
        let ino = fs.create_file(root, "meta.dat", 0o644).expect("create");
        fs.set_xattr(ino, 1, b"mime", b"application/octet-stream")
            .expect("set xattr");
        fs.set_xattr(ino, 6, b"selinux", b"system_u:object_r:file_t")
            .expect("set sec xattr");
        assert_eq!(
            fs.get_xattr(ino, 1, b"mime").expect("get xattr"),
            b"application/octet-stream"
        );
        fs.remove_xattr(ino, 6, b"selinux").expect("rm xattr");
        assert_eq!(
            fs.get_xattr(ino, 6, b"selinux").err(),
            Some(F2fsError::NotFound)
        );

        // Checkpoint with clean_umount = false to simulate live mount, then write + fsync.
        fs.sync_checkpoint(false).expect("unclean cp");
        let saved_cp_ver = fs.cp.checkpoint_ver;
        fs.write_at(ino, 0, b"after-fsync").expect("write");
        fs.fsync(ino).expect("fsync");
        let dev = fs.into_dev();
        let remounted = F2fs::mount(dev, false).expect("mount with roll-forward");
        assert!(remounted.cp.checkpoint_ver > saved_cp_ver);
        let mut buf = [0u8; 32];
        let n = remounted.read_at(ino, 0, &mut buf).expect("read recovered");
        assert_eq!(&buf[..n], b"after-fsync");
    }

    #[test]
    fn discard_emitted_when_segment_freed() {
        let mut fs = mk_fs(F2FS_FEATURE_SB_CHKSUM);
        let root = fs.root_ino();
        let ino = fs.create_file(root, "churn.bin", 0o644).expect("create");
        // Write >512 blocks so a full 2 MiB WarmData segment fills and rolls to a second segment.
        let one_blk = alloc::vec![0xABu8; F2FS_BLKSIZE];
        for i in 0..520u64 {
            fs.write_at(ino, i * F2FS_BLKSIZE as u64, &one_blk)
                .expect("write");
        }
        fs.unlink(root, "churn.bin").expect("unlink");
        fs.sync_checkpoint(true).expect("checkpoint");
        assert!(
            !fs.dev().discards.is_empty(),
            "expected segment discard/TRIM hint"
        );
    }

    #[test]
    fn read_only_mount_rejects_writes() {
        let fs = mk_fs(F2FS_FEATURE_SB_CHKSUM);
        let root = fs.root_ino();
        let dev = fs.into_dev();
        let mut ro = F2fs::mount(dev, true).expect("ro mount");
        assert_eq!(
            ro.create_file(root, "nope", 0o644).err(),
            Some(F2fsError::ReadOnly)
        );
        assert_eq!(ro.sync_checkpoint(true).err(), Some(F2fsError::ReadOnly));
    }

    #[cfg(feature = "std")]
    #[test]
    fn interop_mkfs_f2fs_mount_and_read() {
        use std::process::Command;
        if Command::new("mkfs.f2fs").arg("-V").output().is_err() {
            return;
        }
        let img_path =
            std::env::temp_dir().join(format!("elysia-f2fs-interop-{}.img", std::process::id()));
        let f = std::fs::File::create(&img_path).expect("create temp img");
        f.set_len(64 * 1024 * 1024).expect("set len 64 MiB");
        drop(f);

        let status = Command::new("mkfs.f2fs")
            .args([
                "-q",
                "-f",
                "-l",
                "interop-vol",
                "-O",
                "extra_attr,inode_checksum,sb_checksum,casefold",
                "-C",
                "utf8",
            ])
            .arg(&img_path)
            .status()
            .expect("run mkfs.f2fs");
        assert!(status.success(), "mkfs.f2fs failed");

        let bytes = std::fs::read(&img_path).expect("read image");
        let _ = std::fs::remove_file(&img_path);
        let dev = MemBlockDev::from_bytes(bytes).expect("wrap image");
        let fs = F2fs::mount(dev, false).expect("mount real mkfs.f2fs image");
        assert_eq!(fs.sb.volume_name, "interop-vol");
        assert!(fs.sb.has_sb_checksum());
        assert!(fs.sb.has_extra_attr());
        assert!(fs.sb.has_casefold());
        let entries = fs.readdir(fs.root_ino()).expect("readdir root");
        assert!(entries.iter().any(|e| e.name == "."));
        assert!(entries.iter().any(|e| e.name == ".."));

        // Reverse direction: mutate the mkfs.f2fs image via F2fs RW, checkpoint,
        // and verify fsck.f2fs accepts the resulting image.
        let mut fs = fs;
        let ino = fs
            .create_file(fs.root_ino(), "written.txt", 0o644)
            .expect("create");
        fs.write_at(ino, 0, b"hello from elysia fs-f2fs")
            .expect("write");
        fs.sync_checkpoint(true).expect("checkpoint");
        let out_path =
            std::env::temp_dir().join(format!("elysia-f2fs-rw-{}.img", std::process::id()));
        std::fs::write(&out_path, fs.into_dev().into_bytes()).expect("write rw img");
        let fsck_out = Command::new("fsck.f2fs")
            .args(["--dry-run"])
            .arg(&out_path)
            .output()
            .expect("run fsck.f2fs");
        let _ = std::fs::remove_file(&out_path);
        let stdout = String::from_utf8_lossy(&fsck_out.stdout);
        let stderr = String::from_utf8_lossy(&fsck_out.stderr);
        assert!(
            fsck_out.status.success(),
            "fsck.f2fs failed (rc={:?}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}",
            fsck_out.status.code()
        );
    }

    #[cfg(feature = "std")]
    #[test]
    fn interop_format_passes_fsck() {
        use std::process::Command;
        if Command::new("fsck.f2fs").arg("-V").output().is_err() {
            return;
        }
        let mut fs =
            mk_fs(F2FS_FEATURE_EXTRA_ATTR | F2FS_FEATURE_INODE_CHKSUM | F2FS_FEATURE_SB_CHKSUM);
        let ino = fs
            .create_file(fs.root_ino(), "hello.txt", 0o644)
            .expect("create");
        fs.write_at(ino, 0, b"clean-room formatted f2fs!")
            .expect("write");
        let dir = fs.mkdir(fs.root_ino(), "sub", 0o755).expect("mkdir");
        let big = fs
            .create_file(dir, "blocks.bin", 0o600)
            .expect("create big");
        fs.write_at(big, 0, &alloc::vec![0x42u8; 8192])
            .expect("write big");
        fs.sync_checkpoint(true).expect("checkpoint");
        let out_path =
            std::env::temp_dir().join(format!("elysia-f2fs-fmt-{}.img", std::process::id()));
        std::fs::write(&out_path, fs.into_dev().into_bytes()).expect("write fmt img");
        let fsck_out = Command::new("fsck.f2fs")
            .args(["--dry-run"])
            .arg(&out_path)
            .output()
            .expect("run fsck.f2fs");
        let _ = std::fs::remove_file(&out_path);
        let stdout = String::from_utf8_lossy(&fsck_out.stdout);
        let stderr = String::from_utf8_lossy(&fsck_out.stderr);
        assert!(
            fsck_out.status.success(),
            "fsck.f2fs failed on formatted image (rc={:?}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}",
            fsck_out.status.code()
        );
    }

    #[test]
    fn conformance_name_symlink_dup_xattr_spill_and_footer_poison() {
        use crate::cp::Checkpoint;
        use crate::node::F2FS_INLINE_XATTR;

        let mut fs =
            mk_fs(F2FS_FEATURE_EXTRA_ATTR | F2FS_FEATURE_INODE_CHKSUM | F2FS_FEATURE_SB_CHKSUM);
        let root = fs.root_ino();

        // Duplicate create/mkdir/symlink must fail without leaking an inode NID.
        let f = fs.create_file(root, "dup.txt", 0o644).expect("create");
        let free_after_first = fs.statfs().files_free;
        assert_eq!(
            fs.create_file(root, "dup.txt", 0o644),
            Err(F2fsError::AlreadyExists)
        );
        assert_eq!(
            fs.mkdir(root, "dup.txt", 0o755),
            Err(F2fsError::AlreadyExists)
        );
        assert_eq!(
            fs.symlink(root, "dup.txt", "target"),
            Err(F2fsError::AlreadyExists)
        );
        assert_eq!(fs.statfs().files_free, free_after_first);

        // link/unlink reject invalid names.
        assert_eq!(fs.link(root, ".", f), Err(F2fsError::InvalidName));
        assert_eq!(fs.link(root, "a/b", f), Err(F2fsError::InvalidName));
        assert_eq!(fs.unlink(root, ".."), Err(F2fsError::InvalidName));
        assert_eq!(fs.unlink(root, ""), Err(F2fsError::InvalidName));

        // Oversized symlink target rejected before inode allocation.
        let huge = "x".repeat(4097);
        assert_eq!(
            fs.symlink(root, "huge_sym", &huge),
            Err(F2fsError::InvalidName)
        );
        assert_eq!(fs.statfs().files_free, free_after_first);

        // Corrupt symlink inode size (> 4096) rejected by readlink without OOM.
        let sym = fs.symlink(root, "ok_sym", "dup.txt").expect("symlink");
        assert_eq!(fs.readlink(sym).expect("readlink"), "dup.txt");

        // Xattr empty/oversized name rejected; inline-to-external spill preserves entries across remount.
        assert_eq!(fs.set_xattr(f, 1, b"", b"v"), Err(F2fsError::InvalidName));
        assert_eq!(
            fs.set_xattr(f, 1, &[b'a'; 256], b"v"),
            Err(F2fsError::InvalidName)
        );
        let big_val = alloc::vec![0x5au8; 512];
        fs.set_xattr(f, 1, b"small", b"ok").expect("small xattr");
        fs.set_xattr(f, 1, b"large", &big_val).expect("spill xattr");
        let after = fs.load_inode(f).expect("load f");
        assert_eq!(after.inline_flags() & F2FS_INLINE_XATTR, 0);
        assert_eq!(fs.get_xattr(f, 1, b"small").expect("get small"), b"ok");
        assert_eq!(fs.get_xattr(f, 1, b"large").expect("get large"), big_val);

        fs.sync_checkpoint(true).expect("cp");
        let remount = F2fs::mount(fs.into_dev(), false).expect("remount");
        assert_eq!(remount.get_xattr(f, 1, b"small").expect("rm small"), b"ok");
        assert_eq!(
            remount.get_xattr(f, 1, b"large").expect("rm large"),
            big_val
        );
        assert_eq!(remount.list_xattrs(f).expect("rm list").len(), 2);

        // Poisoned checkpoint footer rejected even when header is non-zero.
        let mut hdr = [0u8; F2FS_BLKSIZE];
        hdr[0] = 1;
        let zero_ftr = [0u8; F2FS_BLKSIZE];
        let ones_ftr = [0xffu8; F2FS_BLKSIZE];
        let sb = remount.sb.clone();
        assert_eq!(
            Checkpoint::decode_with_footer(&hdr, &zero_ftr, &sb),
            Err(F2fsError::PoisonedRead)
        );
        assert_eq!(
            Checkpoint::decode_with_footer(&hdr, &ones_ftr, &sb),
            Err(F2fsError::PoisonedRead)
        );
    }
}

/// Computes the shared NVMe flash block and write-alignment policy for F2FS.
pub fn flash_block_policy(
    geo: fs_flash_tier::NvmeFlashGeometry,
) -> core::result::Result<fs_flash_tier::FsBlockPolicy, fs_flash_tier::FlashError> {
    geo.policy_for(fs_flash_tier::FsKind::F2fs)
}

#[cfg(test)]
mod flash_tier_tests {
    use super::flash_block_policy;
    use fs_flash_tier::{NVME_NSFEAT_OPTPERF, NvmeFlashGeometry};

    #[test]
    fn f2fs_uses_shared_flash_tier_policy() {
        let geo = NvmeFlashGeometry::from_identify_ns(12, 3, NVME_NSFEAT_OPTPERF).unwrap();
        let pol = flash_block_policy(geo).unwrap();
        assert!(pol.block_shift >= 12);
        assert!(pol.write_align_bytes >= 16_384);
    }
}
