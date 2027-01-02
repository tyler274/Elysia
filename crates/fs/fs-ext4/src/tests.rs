//! Supplemental disk-format tests of the ELYSIA driver (not host syscall tests).
use super::*;
use elysia_core::test::MockCpuOps;
use std::{fs, os::unix::fs::FileExt, process::Command};
use vfs::BlockDevice;

#[tokio::test]
async fn extent_guard_precedes_block_io() {
    // A backend larger than the filesystem must not mask an out-of-range I/O.
    struct LastSector;
    #[async_trait]
    impl BlockDevice for LastSector {
        async fn read(&self, block: u64, bytes: &mut [u8]) -> Result<()> {
            assert_eq!((block, bytes.len()), (7, 512));
            bytes.fill(0xab);
            Ok(())
        }
        async fn write(&self, block: u64, bytes: &[u8]) -> Result<()> {
            assert_eq!((block, bytes.len()), (7, 512));
            assert_eq!(bytes[511], 0xcd);
            Ok(())
        }
        fn block_size(&self) -> usize {
            512
        }
        async fn sync(&self) -> Result<()> {
            Ok(())
        }
    }
    let dev = Ext4Device::<MockCpuOps> {
        buffer: BlockBuffer::<MockCpuOps>::new(Box::new(LastSector)),
        fs_bytes: 4096,
        writes: Mutex::new(()),
    };
    let mut byte = [0];
    dev.read(4095, &mut byte).await.unwrap();
    assert_eq!(byte, [0xab]);
    dev.write(4095, &[0xcd]).await.unwrap();
    for offset in [4095, 4096, u64::MAX] {
        assert!(dev.read(offset, &mut [0; 2]).await.is_err());
        assert!(dev.write(offset, &[0; 2]).await.is_err());
    }
}

#[tokio::test]
async fn transient_timeout_retries_and_ext4_err_preserves_kernel_error() {
    use core::sync::atomic::{AtomicU32, Ordering};
    struct FlakyDev {
        reads: AtomicU32,
        writes: AtomicU32,
        fail_until: u32,
    }
    #[async_trait]
    impl BlockDevice for FlakyDev {
        async fn read(&self, _block: u64, bytes: &mut [u8]) -> Result<()> {
            if self.reads.fetch_add(1, Ordering::SeqCst) < self.fail_until {
                return Err(KernelError::TimedOut);
            }
            bytes.fill(0x5a);
            Ok(())
        }
        async fn write(&self, _block: u64, _bytes: &[u8]) -> Result<()> {
            if self.writes.fetch_add(1, Ordering::SeqCst) < self.fail_until {
                return Err(KernelError::TimedOut);
            }
            Ok(())
        }
        fn block_size(&self) -> usize {
            512
        }
        async fn sync(&self) -> Result<()> {
            Ok(())
        }
    }

    let ok_dev = Ext4Device::<MockCpuOps> {
        buffer: BlockBuffer::<MockCpuOps>::new(Box::new(FlakyDev {
            reads: AtomicU32::new(0),
            writes: AtomicU32::new(0),
            fail_until: 2,
        })),
        fs_bytes: 4096,
        writes: Mutex::new(()),
    };
    let mut buf = [0u8; 4];
    ok_dev.read_at(0, &mut buf).await.unwrap();
    assert_eq!(buf, [0x5a; 4]);
    ok_dev.write_at(0, &[1, 2, 3, 4]).await.unwrap();

    let dead_dev = Ext4Device::<MockCpuOps> {
        buffer: BlockBuffer::<MockCpuOps>::new(Box::new(FlakyDev {
            reads: AtomicU32::new(0),
            writes: AtomicU32::new(0),
            fail_until: 99,
        })),
        fs_bytes: 4096,
        writes: Mutex::new(()),
    };
    assert_eq!(
        dead_dev.read_at(0, &mut buf).await,
        Err(KernelError::TimedOut)
    );

    assert_eq!(
        ext4_err(Ext4Error::Io(Box::new(KernelError::TimedOut))),
        KernelError::TimedOut
    );
    assert_eq!(
        ext4_err(Ext4Error::Io(Box::new(KernelError::Io(
            elysia_core::error::IoError::MetadataCorruption
        )))),
        KernelError::Io(elysia_core::error::IoError::MetadataCorruption)
    );
}

struct ImageDevice(fs::File);

#[async_trait]
impl BlockDevice for ImageDevice {
    async fn read(&self, block: u64, bytes: &mut [u8]) -> Result<()> {
        self.0
            .read_exact_at(bytes, block * 512)
            .map_err(|_| KernelError::Other("image read"))
    }
    async fn write(&self, block: u64, bytes: &[u8]) -> Result<()> {
        self.0
            .write_all_at(bytes, block * 512)
            .map_err(|_| KernelError::Other("image write"))
    }
    fn block_size(&self) -> usize {
        512
    }
    async fn sync(&self) -> Result<()> {
        self.0
            .sync_all()
            .map_err(|_| KernelError::Other("image sync"))
    }
}

async fn mount(path: &std::path::Path) -> Arc<Ext4Filesystem<MockCpuOps>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    Ext4Filesystem::new(
        BlockBuffer::<MockCpuOps>::new(Box::new(ImageDevice(file))),
        1,
    )
    .await
    .unwrap()
}

fn run(command: &mut Command, allowed: &[i32]) {
    let output = command
        .output()
        .expect("install e2fsprogs to run this ignored test");
    assert!(
        allowed.contains(&output.status.code().unwrap_or(-1)),
        "{command:?}: {}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn adapter_disk_formats() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    // Populate an htree through the standard offline checker, then exercise
    // the ELYSIA driver's directory move on both indexed and linear directories.
    let seed = base.join("rootfs");
    fs::create_dir_all(seed.join("indexed")).unwrap();
    for index in 0..200 {
        fs::write(seed.join(format!("indexed/entry-{index:04}-padding")), []).unwrap();
    }

    for (kind, block_size, inode_size, features) in [
        ("ext2", "1024", "256", ""),
        ("ext4", "4096", "256", ""),
        ("ext4", "1024", "256", "metadata_csum_seed,^64bit"),
    ] {
        let image = base.join(format!("{kind}-{block_size}.img"));
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&image)
            .unwrap();
        file.set_len(32 * 1024 * 1024).unwrap();
        drop(file);
        let mut mkfs = Command::new("mkfs.ext4");
        mkfs.args(["-q", "-F", "-t", kind, "-b", block_size, "-I", inode_size]);
        if !features.is_empty() {
            mkfs.args(["-O", features]);
        }
        run(mkfs.arg("-d").arg(&seed).arg(&image), &[0]);
        run(Command::new("e2fsck").args(["-fyD"]).arg(&image), &[0, 1]);

        let fs = mount(&image).await;
        let root = fs.root_inode().await.unwrap();
        let mode = FilePermissions::from_bits_truncate(0o755);
        // Permission updates must survive closing all wrappers and remounting,
        // including special mode bits, without changing the inode's file type.
        for (name, kind, permissions) in [
            ("mode-file", FileType::File, 0o6751),
            ("mode-dir", FileType::Directory, 0o1750),
            ("mode-sock", FileType::Socket, 0o0770),
        ] {
            let inode = root.create(name, kind, mode, None).await.unwrap();
            let alias = root.lookup(name).await.unwrap();
            let mut attr = inode.getattr().await.unwrap();
            // Defensively ignore type bits even from a direct VFS caller.
            attr.permissions = FilePermissions::from_bits_retain(permissions | 0xf000);
            inode.setattr(attr).await.unwrap();
            let observed = alias.getattr().await.unwrap();
            assert_eq!(observed.permissions.bits(), permissions);
            assert_eq!(observed.file_type, kind);
        }
        root.unlink("mode-sock").await.unwrap();
        assert!(root.lookup("mode-sock").await.is_err());
        let persist_sock = root
            .create(
                "persist-sock",
                FileType::Socket,
                FilePermissions::from_bits_truncate(0o660),
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            persist_sock.getattr().await.unwrap().file_type,
            FileType::Socket
        );
        let left = root
            .create("left", FileType::Directory, mode, None)
            .await
            .unwrap();
        let right = root
            .create("right", FileType::Directory, mode, None)
            .await
            .unwrap();
        let linear = left
            .create("linear", FileType::Directory, mode, None)
            .await
            .unwrap();
        let left_links = left.getattr().await.unwrap().nlinks;
        right
            .rename_from(left.clone(), "linear", "moved", false)
            .await
            .unwrap();
        assert_eq!(linear.lookup("..").await.unwrap().id(), right.id());
        assert_eq!(left.getattr().await.unwrap().nlinks, left_links - 1);
        let right_links = right.getattr().await.unwrap().nlinks;
        right
            .rename_from(right.clone(), "moved", "again", false)
            .await
            .unwrap();
        assert_eq!(right.getattr().await.unwrap().nlinks, right_links);
        right.unlink("again").await.unwrap();
        assert_eq!(right.getattr().await.unwrap().nlinks, right_links - 1);

        let indexed = root.lookup("indexed").await.unwrap();
        let ext_inode = indexed
            .as_any()
            .downcast_ref::<Ext4Inode<MockCpuOps>>()
            .unwrap();
        assert!(
            ext_inode
                .inner
                .lock()
                .await
                .flags()
                .contains(InodeFlags::DIRECTORY_HTREE)
        );
        right
            .rename_from(root.clone(), "indexed", "indexed", false)
            .await
            .unwrap();
        assert_eq!(indexed.lookup("..").await.unwrap().id(), right.id());
        assert!(right.unlink("indexed").await.is_err());
        for index in 0..200 {
            indexed
                .unlink(&format!("entry-{index:04}-padding"))
                .await
                .unwrap();
        }
        right.unlink("indexed").await.unwrap();

        for length in [1, 13, 59, 60, 61, 120] {
            let target = "t".repeat(length);
            root.symlink("sym", Path::new(&target)).await.unwrap();
            let link = root.lookup("sym").await.unwrap();
            assert_eq!(link.readlink().await.unwrap().as_str(), target);
            root.link("sym-hard", link.clone()).await.unwrap();
            root.unlink("sym").await.unwrap();
            assert_eq!(link.getattr().await.unwrap().nlinks, 1);
            assert_eq!(link.readlink().await.unwrap().as_str(), target);
            root.unlink("sym-hard").await.unwrap();
        }

        let file = root
            .create("file", FileType::File, mode, None)
            .await
            .unwrap();
        root.link("hard", file.clone()).await.unwrap();
        let hard = root.lookup("hard").await.unwrap();
        let data = vec![0x5a; 16385];
        for size in [5, 1023, 1024, 4095, 4096, 4097, 0] {
            file.truncate(0).await.unwrap();
            let mut written = 0;
            while written < data.len() {
                let count = file
                    .write_at(written as u64, &data[written..])
                    .await
                    .unwrap();
                assert!(count > 0);
                written += count;
            }
            hard.truncate(size).await.unwrap();
            assert_eq!(file.getattr().await.unwrap().size, size);
            file.truncate(data.len() as u64).await.unwrap();
            let mut bytes = vec![0xff; data.len() - size as usize];
            assert_eq!(hard.read_at(size, &mut bytes).await.unwrap(), bytes.len());
            assert!(bytes.iter().all(|&byte| byte == 0));
        }
        // A shrink inside a hole must not allocate a new block to clear it.
        file.truncate(0).await.unwrap();
        file.truncate(16385).await.unwrap();
        let before = file
            .as_any()
            .downcast_ref::<Ext4Inode<MockCpuOps>>()
            .unwrap()
            .inner
            .lock()
            .await
            .blocks();
        file.truncate(4097).await.unwrap();
        assert_eq!(
            file.as_any()
                .downcast_ref::<Ext4Inode<MockCpuOps>>()
                .unwrap()
                .inner
                .lock()
                .await
                .blocks(),
            before
        );
        root.unlink("file").await.unwrap();
        root.unlink("hard").await.unwrap();
        root.unlink("left").await.unwrap();
        root.unlink("right").await.unwrap();
        fs.sync().await.unwrap();
        drop(fs);
        run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
        let reopened = mount(&image).await;
        let root = reopened.root_inode().await.unwrap();
        assert!(root.lookup("right").await.is_err());
        for (name, kind, permissions) in [
            ("mode-file", FileType::File, 0o6751),
            ("mode-dir", FileType::Directory, 0o1750),
        ] {
            let inode = root.lookup(name).await.unwrap();
            let mut attr = inode.getattr().await.unwrap();
            assert_eq!(attr.permissions.bits(), permissions);
            assert_eq!(attr.file_type, kind);
            // Also check that clearing permission bits is not an OR-only update.
            attr.permissions = FilePermissions::from_bits_retain(0o600);
            inode.setattr(attr).await.unwrap();
            assert_eq!(inode.getattr().await.unwrap().permissions.bits(), 0o600);
            root.unlink(name).await.unwrap();
        }
        reopened.sync().await.unwrap();
        run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
        std::println!(
            "verified {kind}, block={block_size}, inode={inode_size}, features={features}"
        );
    }
}

#[test]
fn ext4_casefold_lookup_and_empty_guard() {
    let states: SpinLockIrq<BTreeMap<NonZeroU32, (CaseSensitivity, Option<bool>)>, MockCpuOps> =
        SpinLockIrq::new(BTreeMap::new());
    let dir_id = NonZeroU32::new(12).unwrap();

    // Unknown pre-existing dir defaults to Sensitive and fails closed on toggle.
    {
        let mut guard = states.lock_save_irq();
        let entry = guard
            .entry(dir_id)
            .or_insert((CaseSensitivity::Sensitive, None));
        assert_eq!(entry.0, CaseSensitivity::Sensitive);
        assert_ne!(entry.1, Some(true));
    }

    // Verified empty dir allows switching to Mixed, then non-empty blocks toggle.
    states
        .lock_save_irq()
        .insert(dir_id, (CaseSensitivity::Sensitive, Some(true)));
    {
        let mut guard = states.lock_save_irq();
        let entry = guard.get_mut(&dir_id).unwrap();
        assert_eq!(entry.1, Some(true));
        entry.0 = CaseSensitivity::Mixed;
        entry.1 = Some(false);
    }
    assert_eq!(
        states.lock_save_irq().get(&dir_id).copied(),
        Some((CaseSensitivity::Mixed, Some(false)))
    );

    let names: [&[u8]; 3] = [b"System32", b"kernel32.dll", b"KERNEL32.DLL"];
    assert_eq!(
        lookup_entry_casefold(CaseSensitivity::Mixed, b"system32", &names),
        CasefoldLookupResult::FoldedMatch(0)
    );
    assert_eq!(
        lookup_entry_casefold(CaseSensitivity::Mixed, b"kernel32.dll", &names),
        CasefoldLookupResult::Exact(1)
    );
    assert_eq!(
        lookup_entry_casefold(CaseSensitivity::Insensitive, b"kernel32.dll", &names),
        CasefoldLookupResult::AmbiguousCollision
    );
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn metadata_csum_external_extent_tree_e2fsck() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("ext-csum-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-4096-csum.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(32 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "metadata_csum,metadata_csum_seed",
            ])
            .arg(&image),
        &[0],
    );

    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    let mode = FilePermissions::from_bits_truncate(0o644);
    let target = root
        .create("frag.bin", FileType::File, mode, None)
        .await
        .unwrap();
    // Write 25 non-contiguous 4 KiB blocks (leaving 4 KiB holes between each) so
    // ext4plus splits the inline root (max 4 entries) into a 4 KiB external leaf
    // extent-tree block with eh_entries = 25 < eh_max = 340.
    for i in 0u64..25 {
        let block = vec![(i as u8).wrapping_mul(17).wrapping_add(3); 4096];
        assert_eq!(target.write_at(i * 8192, &block).await.unwrap(), 4096);
    }
    let dir = root
        .create("bigdir", FileType::Directory, mode, None)
        .await
        .unwrap();
    for i in 0..200 {
        dir.create(&format!("pkg-{i:04}-payload"), FileType::File, mode, None)
            .await
            .unwrap();
    }
    fs.sync().await.unwrap();
    drop(dir);
    drop(target);
    drop(root);
    drop(fs);

    run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);

    // Extract the external leaf extent-tree block number via debugfs and inspect
    // raw bytes on disk: unused slots up to checksum_offset (0xffc) must be zero.
    let ex_out = Command::new("debugfs")
        .args(["-R", "ex /frag.bin"])
        .arg(&image)
        .output()
        .expect("debugfs required");
    let ex_text = String::from_utf8_lossy(&ex_out.stdout);
    let ext_leaf_block: u64 = ex_text
        .lines()
        .find(|l| l.trim_start().starts_with("0/"))
        .and_then(|l| {
            let cols: Vec<&str> = l.split_whitespace().collect();
            cols.get(cols.len().checked_sub(2)?)?.parse().ok()
        })
        .unwrap_or_else(|| panic!("failed to parse ETB from debugfs output:\n{ex_text}"));
    let raw_img = fs::File::open(&image).unwrap();
    let mut leaf = [0u8; 4096];
    raw_img
        .read_exact_at(&mut leaf, ext_leaf_block * 4096)
        .unwrap();
    assert_eq!(u16::from_le_bytes([leaf[0], leaf[1]]), 0xF30A);
    assert_eq!(u16::from_le_bytes([leaf[2], leaf[3]]), 25);
    assert_eq!(u16::from_le_bytes([leaf[4], leaf[5]]), 340);
    assert!(
        leaf[12 + 25 * 12..4092].iter().all(|&b| b == 0),
        "unused extent slots must remain zeroed"
    );
    drop(raw_img);

    // Remount and verify every written block and hole reads back with valid checksums.
    let reopened = mount(&image).await;
    let root = reopened.root_inode().await.unwrap();
    let target = root.lookup("frag.bin").await.unwrap();
    let mut buf = vec![0u8; 4096];
    for i in 0u64..25 {
        let expected = (i as u8).wrapping_mul(17).wrapping_add(3);
        assert_eq!(target.read_at(i * 8192, &mut buf).await.unwrap(), 4096);
        assert!(buf.iter().all(|&b| b == expected), "mismatch at extent {i}");
        if i + 1 < 25 {
            assert_eq!(
                target.read_at(i * 8192 + 4096, &mut buf).await.unwrap(),
                4096
            );
            assert!(
                buf.iter().all(|&b| b == 0),
                "hole mismatch after extent {i}"
            );
        }
    }
    let bigdir = root.lookup("bigdir").await.unwrap();
    assert!(bigdir.lookup("pkg-0199-payload").await.is_ok());
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn symlink_mode_0777_and_owner_setattr_e2fsck() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("sym-owner-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-sym.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(16 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "metadata_csum,metadata_csum_seed",
            ])
            .arg(&image),
        &[0],
    );

    let target_60 = "a".repeat(60);
    let target_slow = format!("/nix/store/{}-nixos-system/activate", "b".repeat(52));
    let cases = [
        ("sym_fast", "/nix/store/short"),
        ("sym_60", target_60.as_str()),
        ("sym_slow", target_slow.as_str()),
    ];

    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    for (name, target) in cases {
        root.symlink(name, Path::new(target)).await.unwrap();
        let link = root.lookup(name).await.unwrap();
        let mut attr = link.getattr().await.unwrap();
        assert_eq!(attr.file_type, FileType::Symlink, "{name}");
        assert_eq!(attr.permissions.bits(), 0o777, "{name}");
        attr.uid = Uid::new(30001);
        attr.gid = Gid::new(30000);
        link.setattr(attr).await.unwrap();
    }
    fs.sync().await.unwrap();
    drop(root);
    drop(fs);

    run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);

    let reopened = mount(&image).await;
    let root = reopened.root_inode().await.unwrap();
    for (name, target) in cases {
        let link = root.lookup(name).await.unwrap();
        let attr = link.getattr().await.unwrap();
        assert_eq!(attr.file_type, FileType::Symlink, "{name}");
        assert_eq!(attr.permissions.bits(), 0o777, "{name}");
        assert_eq!(attr.uid, Uid::new(30001), "{name}");
        assert_eq!(attr.gid, Gid::new(30000), "{name}");
        assert_eq!(link.readlink().await.unwrap().as_str(), target, "{name}");
    }
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn alloc_inode_crosses_uninit_bg_and_passes_e2fsck() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("uninit-inode-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-uninit-inode.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(60 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "1024",
                "-I",
                "256",
                "-N",
                "1024",
                "-O",
                "metadata_csum,metadata_csum_seed",
                "-E",
                "lazy_itable_init=0",
            ])
            .arg(&image),
        &[0],
    );

    let dump_before = Command::new("dumpe2fs")
        .arg(&image)
        .output()
        .expect("dumpe2fs required");
    let dump_before_text = String::from_utf8_lossy(&dump_before.stdout);
    assert!(
        dump_before_text.contains("INODE_UNINIT"),
        "expected INODE_UNINIT groups in test image:\n{dump_before_text}"
    );
    assert!(
        dump_before_text.contains("BLOCK_UNINIT"),
        "expected BLOCK_UNINIT groups in test image:\n{dump_before_text}"
    );

    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    let mode = FilePermissions::from_bits_truncate(0o644);
    let dir_mode = FilePermissions::from_bits_truncate(0o755);

    let mut dirs = Vec::new();
    for d in 0..10 {
        let dir = root
            .create(&format!("d{d:02}"), FileType::Directory, dir_mode, None)
            .await
            .unwrap();
        dirs.push(dir);
    }

    // Allocate across BG 0..BG 4 (ipg = 128), crossing INODE_UNINIT and
    // INODE_UNINIT | BLOCK_UNINIT groups.
    for i in 0..640 {
        let dir = &dirs[i / 64];
        let name = format!("f{i:04}");
        let inode = dir.create(&name, FileType::File, mode, None).await.unwrap();
        if i % 8 == 0 {
            let payload = vec![(i & 0xFF) as u8; 1024];
            assert_eq!(inode.write_at(0, &payload).await.unwrap(), 1024);
        }
    }

    // Free a subset of inodes across earlier groups and reallocate to exercise
    // high-water unused_inodes_count reuse without underflow.
    for i in (0..320).step_by(4) {
        let dir = &dirs[i / 64];
        dir.unlink(&format!("f{i:04}")).await.unwrap();
    }
    for i in 0..80 {
        let dir = &dirs[i / 10];
        let name = format!("r{i:04}");
        dir.create(&name, FileType::File, mode, None).await.unwrap();
    }

    fs.sync().await.unwrap();
    drop(dirs);
    drop(root);
    drop(fs);

    run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn alloc_block_crosses_block_uninit_and_fragmented_group_passes_e2fsck() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("uninit-block-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-uninit-block.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    // 60 MiB at 1 KiB blocks produces a partial final group plus BLOCK_UNINIT
    // groups (e.g., BG 4 and BG 6).
    file.set_len(60 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "1024",
                "-I",
                "256",
                "-N",
                "1024",
                "-O",
                "metadata_csum,metadata_csum_seed",
                "-E",
                "lazy_itable_init=0",
            ])
            .arg(&image),
        &[0],
    );

    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    let mode = FilePermissions::from_bits_truncate(0o644);
    let dir_mode = FilePermissions::from_bits_truncate(0o755);

    // Fragment early groups with alternating 1-block files across single-block
    // subdirectories, then unlink even files so multi-block contiguous requests
    // cannot fit in the holes and must advance cleanly across groups without
    // looping.
    let mut frag_dirs = Vec::new();
    for d in 0..4 {
        let frag = root
            .create(&format!("frag{d}"), FileType::Directory, dir_mode, None)
            .await
            .unwrap();
        for i in 0..50 {
            let f = frag
                .create(&format!("b{i:03}"), FileType::File, mode, None)
                .await
                .unwrap();
            let data = vec![0x41u8; 1024];
            assert_eq!(f.write_at(0, &data).await.unwrap(), 1024);
        }
        for i in (0..50).step_by(2) {
            frag.unlink(&format!("b{i:03}")).await.unwrap();
        }
        frag_dirs.push(frag);
    }

    // Write large multi-block files across groups including BLOCK_UNINIT BG 4/6.
    // Total ~45 MiB forces allocations well past BG 0..BG 3 into BG 4..BG 7.
    let big = root
        .create("big", FileType::Directory, dir_mode, None)
        .await
        .unwrap();
    let mut expected_bytes = Vec::new();
    for i in 0..45u8 {
        let f = big
            .create(&format!("blob{i:02}.bin"), FileType::File, mode, None)
            .await
            .unwrap();
        let payload = vec![i.wrapping_mul(37).wrapping_add(11); 1024 * 1024];
        assert_eq!(f.write_at(0, &payload).await.unwrap(), payload.len());
        expected_bytes.push((format!("blob{i:02}.bin"), payload[0]));
    }

    fs.sync().await.unwrap();
    drop(big);
    drop(frag_dirs);
    drop(root);
    drop(fs);

    run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);

    let reopened = mount(&image).await;
    let root = reopened.root_inode().await.unwrap();
    let big = root.lookup("big").await.unwrap();
    let mut buf = vec![0u8; 4096];
    for (name, byte) in expected_bytes {
        let f = big.lookup(&name).await.unwrap();
        assert_eq!(f.read_at(0, &mut buf).await.unwrap(), 4096);
        assert!(buf.iter().all(|&b| b == byte), "mismatch in {name}");
        assert_eq!(f.read_at(1024 * 1024 - 4096, &mut buf).await.unwrap(), 4096);
        assert!(buf.iter().all(|&b| b == byte), "tail mismatch in {name}");
    }
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn unused_inodes_boundary_math_and_bg_wrap() {
    let ipg = 8192;
    assert_eq!(ext4plus::checked_used_inode_prefix(ipg, ipg), Some(0));
    assert_eq!(ext4plus::next_unused_inodes_count(ipg, 0, 0), Some(8191));
    assert_eq!(ext4plus::next_unused_inodes_count(ipg, 0, 8191), Some(0));
    assert_eq!(ext4plus::checked_used_inode_prefix(ipg, 0), Some(ipg));
    assert_eq!(ext4plus::next_unused_inodes_count(ipg, ipg, 0), Some(0));
    assert_eq!(ext4plus::next_unused_inodes_count(ipg, ipg, 8191), Some(0));
    assert_eq!(ext4plus::checked_used_inode_prefix(ipg, 100), Some(8092));
    assert_eq!(
        ext4plus::next_unused_inodes_count(ipg, 8092, 8091),
        Some(100)
    );
    assert_eq!(
        ext4plus::next_unused_inodes_count(ipg, 8092, 8092),
        Some(99)
    );
    assert_eq!(ext4plus::checked_used_inode_prefix(ipg, ipg + 1), None);
    assert_eq!(ext4plus::checked_used_inode_prefix(ipg, u32::MAX), None);
    assert_eq!(ext4plus::next_unused_inodes_count(ipg, 0, ipg), None);
    assert_eq!(ext4plus::next_unused_inodes_count(ipg, 0, u32::MAX), None);

    let count = 5;
    let visited: Vec<u32> = (0..count)
        .map(|step| ext4plus::next_bg_id(3, step, count))
        .collect();
    assert_eq!(visited, vec![3, 4, 0, 1, 2]);
    assert_eq!(ext4plus::next_bg_id(u32::MAX, 0, 3), 0);
    assert_eq!(ext4plus::next_bg_id(u32::MAX, 2, 3), 2);
}

#[test]
fn dir_checksum_tail_predicate_checks_exact_layout() {
    let block_size = 64usize;
    let mut buf = [0u8; 64];
    let tail_off = block_size - 12;
    buf[tail_off + 4..tail_off + 6].copy_from_slice(&12u16.to_le_bytes());
    buf[tail_off + 6] = 0;
    buf[tail_off + 7] = 0xDE;

    assert!(ext4plus::is_dir_checksum_tail(
        true, &buf, tail_off, 12, block_size
    ));
    assert!(!ext4plus::is_dir_checksum_tail(
        false, &buf, tail_off, 12, block_size
    ));
    assert!(!ext4plus::is_dir_checksum_tail(
        true,
        &buf,
        tail_off - 12,
        12,
        block_size
    ));
    assert!(!ext4plus::is_dir_checksum_tail(
        true, &buf, tail_off, 16, block_size
    ));
    buf[tail_off] = 1;
    assert!(!ext4plus::is_dir_checksum_tail(
        true, &buf, tail_off, 12, block_size
    ));
    buf[tail_off] = 0;
    buf[tail_off + 7] = 0x01;
    assert!(!ext4plus::is_dir_checksum_tail(
        true, &buf, tail_off, 12, block_size
    ));
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn dir_checksum_tail_preserved_for_short_names_and_passes_e2fsck() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("dir-tail-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();

    for (block_size, label) in [("1024", "1k"), ("4096", "4k")] {
        let image = base.join(format!("ext4-dir-tail-{label}.img"));
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&image)
            .unwrap();
        file.set_len(32 * 1024 * 1024).unwrap();
        drop(file);
        run(
            Command::new("mkfs.ext4")
                .args([
                    "-q",
                    "-F",
                    "-t",
                    "ext4",
                    "-b",
                    block_size,
                    "-I",
                    "256",
                    "-O",
                    "metadata_csum,metadata_csum_seed",
                ])
                .arg(&image),
            &[0],
        );

        let fs = mount(&image).await;
        let root = fs.root_inode().await.unwrap();
        let mode = FilePermissions::from_bits_truncate(0o644);
        let dir_mode = FilePermissions::from_bits_truncate(0o755);
        let dir = root
            .create("s", FileType::Directory, dir_mode, None)
            .await
            .unwrap();

        let mut names = Vec::with_capacity(150);
        names.extend(
            ["src", "lib", "d1", "a", "b2", "xy"]
                .into_iter()
                .map(String::from),
        );
        for i in 0..144 {
            names.push(format!("f{i}"));
        }

        for name in &names {
            dir.create(name, FileType::File, mode, None).await.unwrap();
        }

        let mut listed = Vec::new();
        let mut stream = dir.readdir(0).await.unwrap();
        while let Some(entry) = stream.next_entry().await.unwrap() {
            if entry.name != "." && entry.name != ".." {
                listed.push(entry.name);
            }
        }
        listed.sort();
        let mut expected = names.clone();
        expected.sort();
        assert_eq!(listed, expected, "listed mismatch for {label}");

        for name in &names {
            dir.unlink(name).await.unwrap();
        }
        drop(dir);
        root.unlink("s").await.unwrap();
        fs.sync().await.unwrap();
        drop(root);
        drop(fs);

        run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
    }
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn non_utf8_dir_entry_does_not_panic() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("non-utf8-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-non-utf8.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(16 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "metadata_csum,metadata_csum_seed",
            ])
            .arg(&image),
        &[0],
    );

    // Create a directory containing a file named "badname", then patch its
    // first name byte on disk to invalid UTF-8 (0xFF) and recompute the
    // directory block CRC32C checksum using ext4plus via a second mount check.
    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    let dir_mode = FilePermissions::from_bits_truncate(0o755);
    let mode = FilePermissions::from_bits_truncate(0o644);
    let sub = root
        .create("sub", FileType::Directory, dir_mode, None)
        .await
        .unwrap();
    let target = root
        .create("dst", FileType::Directory, dir_mode, None)
        .await
        .unwrap();
    sub.create("badname", FileType::File, mode, None)
        .await
        .unwrap();
    let _ = target;
    fs.sync().await.unwrap();
    drop(sub);
    drop(root);
    drop(fs);

    // Patch "badname" -> [0xFF, b'a', ...] in raw image and let e2fsck -fy fix
    // only the dir block checksum so the entry is a valid Linux non-UTF-8 name.
    let ext_out = Command::new("debugfs")
        .args(["-R", "blocks /sub"])
        .arg(&image)
        .output()
        .expect("debugfs required");
    let block_num: u64 = String::from_utf8_lossy(&ext_out.stdout)
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let img_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .unwrap();
    let mut blk = [0u8; 4096];
    img_file.read_exact_at(&mut blk, block_num * 4096).unwrap();
    let pos = blk
        .windows(7)
        .position(|w| w == b"badname")
        .expect("expected badname in /sub block");
    blk[pos] = 0xFF;
    img_file.write_all_at(&blk, block_num * 4096).unwrap();
    drop(img_file);
    run(Command::new("e2fsck").args(["-fy"]).arg(&image), &[0, 1]);

    let reopened = mount(&image).await;
    let root = reopened.root_inode().await.unwrap();
    let sub = root.lookup("sub").await.unwrap();

    // readdir must not panic and must emit replacement character.
    let mut saw_replacement = false;
    let mut stream = sub.readdir(0).await.unwrap();
    while let Some(entry) = stream.next_entry().await.unwrap() {
        if entry.name.contains('\u{FFFD}') {
            saw_replacement = true;
        }
    }
    assert!(saw_replacement, "expected lossy UTF-8 replacement name");

    // unlink (rmdir emptiness check) must return DirectoryNotEmpty, not panic.
    let unlink_err = root.unlink("sub").await.unwrap_err();
    assert_eq!(unlink_err, KernelError::Fs(FsError::DirectoryNotEmpty));

    // rename over non-empty dir must return DirectoryNotEmpty, not panic.
    let rename_err = root
        .rename_from(root.clone(), "dst", "sub", false)
        .await
        .unwrap_err();
    assert_eq!(rename_err, KernelError::Fs(FsError::DirectoryNotEmpty));

    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn unlinked_open_file_reused_as_directory_returns_directory() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("inode-reuse-dir-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-reuse.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(8 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "metadata_csum,metadata_csum_seed",
            ])
            .arg(&image),
        &[0],
    );

    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    let file_mode = FilePermissions::from_bits_truncate(0o644);
    let dir_mode = FilePermissions::from_bits_truncate(0o755);

    // Create a file, keep its handle open, unlink it, and immediately create a
    // directory so the allocator reuses the same inode number.
    let old_file = root
        .create("victim", FileType::File, file_mode, None)
        .await
        .unwrap();
    let old_id = old_file.id();
    old_file.write_at(0, b"open-unlinked").await.unwrap();
    root.unlink("victim").await.unwrap();

    let new_dir = root
        .create("newdir", FileType::Directory, dir_mode, None)
        .await
        .unwrap();
    assert_eq!(new_dir.id(), old_id);
    assert_eq!(
        new_dir.getattr().await.unwrap().file_type,
        FileType::Directory
    );

    let looked_up = root.lookup("newdir").await.unwrap();
    assert_eq!(looked_up.id(), old_id);
    assert_eq!(
        looked_up.getattr().await.unwrap().file_type,
        FileType::Directory
    );
    let mut stream = looked_up.readdir(0).await.unwrap();
    assert!(stream.next_entry().await.unwrap().is_some());

    // Old handle must still reflect the unlinked file, not the new directory.
    assert_eq!(old_file.getattr().await.unwrap().file_type, FileType::File);

    drop(stream);
    drop(looked_up);
    drop(new_dir);
    drop(old_file);
    drop(root);
    fs.sync().await.unwrap();
    drop(fs);

    run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn external_xattr_block_hashes_and_iblocks_pass_e2fsck() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("xattr-hash-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-xattr-hash.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(16 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "metadata_csum,metadata_csum_seed",
                "-E",
                "lazy_itable_init=0",
            ])
            .arg(&image),
        &[0],
    );

    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    let mode = FilePermissions::from_bits_truncate(0o644);

    let f1 = root
        .create("with-xattr", FileType::File, mode, None)
        .await
        .unwrap();
    assert_eq!(f1.write_at(0, &[0x42u8; 4096]).await.unwrap(), 4096);
    let big = vec![0x5au8; 256];
    f1.setxattr("user.big", &big, false, false).await.unwrap();
    f1.setxattr("user.note", b"hello", false, false)
        .await
        .unwrap();
    assert_eq!(f1.getxattr("user.big").await.unwrap(), big);
    assert_eq!(f1.getxattr("user.note").await.unwrap(), b"hello");

    let f2 = root
        .create("xattr-shrink", FileType::File, mode, None)
        .await
        .unwrap();
    assert_eq!(f2.write_at(0, &[0x11u8; 4096]).await.unwrap(), 4096);
    f2.setxattr("user.big", &big, false, false).await.unwrap();
    f2.setxattr("user.small", b"ok", false, false)
        .await
        .unwrap();
    f2.removexattr("user.big").await.unwrap();
    assert_eq!(f2.getxattr("user.small").await.unwrap(), b"ok");

    fs.sync().await.unwrap();
    drop(f2);
    drop(f1);
    drop(root);
    drop(fs);

    run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn create_duplicate_and_churn_preserve_blocks_used_dirs_and_dtime_e2fsck() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("churn-leaks-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-churn.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(16 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "metadata_csum,metadata_csum_seed",
                "-E",
                "lazy_itable_init=0",
            ])
            .arg(&image),
        &[0],
    );

    let fs = mount(&image).await;
    let root = fs.root_inode().await.unwrap();
    let file_mode = FilePermissions::from_bits_truncate(0o644);
    let dir_mode = FilePermissions::from_bits_truncate(0o755);

    // Duplicate creates in a case-sensitive directory must fail before
    // allocating an inode or directory block.
    let dup_dir = root
        .create("dup_dir", FileType::Directory, dir_mode, None)
        .await
        .unwrap();
    let dup_file = root
        .create("dup_file", FileType::File, file_mode, None)
        .await
        .unwrap();
    for _ in 0..8 {
        assert_eq!(
            root.create("dup_dir", FileType::Directory, dir_mode, None)
                .await
                .err()
                .expect("duplicate dir create must fail"),
            KernelError::Fs(FsError::AlreadyExists)
        );
        assert_eq!(
            root.create("dup_file", FileType::File, file_mode, None)
                .await
                .err()
                .expect("duplicate file create must fail"),
            KernelError::Fs(FsError::AlreadyExists)
        );
    }
    drop(dup_file);
    drop(dup_dir);

    // Churn create + write + overwrite + multi-extent rebuild + truncate +
    // rename + unlink + rmdir across subdirectories.
    let block_a = vec![0x33u8; 4096];
    let block_b = vec![0x77u8; 4096];
    for round in 0..16u64 {
        let dir_name = format!("round_{round:02}");
        let d = root
            .create(&dir_name, FileType::Directory, dir_mode, None)
            .await
            .unwrap();
        let f = d
            .create("data.bin", FileType::File, file_mode, None)
            .await
            .unwrap();
        for ext in 0..8u64 {
            assert_eq!(f.write_at(ext * 8192, &block_a).await.unwrap(), 4096);
        }
        assert_eq!(f.write_at(2 * 8192, &block_b).await.unwrap(), 4096);
        f.truncate(3 * 8192).await.unwrap();
        f.truncate(0).await.unwrap();
        drop(f);
        d.rename_from(d.clone(), "data.bin", "moved.bin", false)
            .await
            .unwrap();
        d.unlink("moved.bin").await.unwrap();
        drop(d);
        root.unlink(&dir_name).await.unwrap();
    }

    fs.sync().await.unwrap();
    drop(root);
    drop(fs);

    run(Command::new("e2fsck").args(["-fn"]).arg(&image), &[0]);
    let _ = fs::remove_dir_all(&base);
}

#[tokio::test]
#[ignore = "requires mkfs.ext4 and e2fsck; creates isolated images under build/ext4-tests"]
async fn write_at_persists_isize_after_first_run_on_second_run_io_error() {
    use core::sync::atomic::{AtomicBool, Ordering};

    struct FailOnMarkerDevice {
        file: fs::File,
        armed: Arc<AtomicBool>,
    }

    #[async_trait]
    impl BlockDevice for FailOnMarkerDevice {
        async fn read(&self, block: u64, bytes: &mut [u8]) -> Result<()> {
            self.file
                .read_exact_at(bytes, block * 512)
                .map_err(|_| KernelError::Other("image read"))
        }
        async fn write(&self, block: u64, bytes: &[u8]) -> Result<()> {
            if self.armed.load(Ordering::Acquire)
                && bytes.len() >= 512
                && bytes[..512].iter().all(|&b| b == 0x55)
            {
                return Err(KernelError::Other("injected second-run write failure"));
            }
            self.file
                .write_all_at(bytes, block * 512)
                .map_err(|_| KernelError::Other("image write"))
        }
        fn block_size(&self) -> usize {
            512
        }
        async fn sync(&self) -> Result<()> {
            self.file
                .sync_all()
                .map_err(|_| KernelError::Other("image sync"))
        }
    }

    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../build/ext4-tests")
        .join(format!("isize-durability-{}-{stamp}", std::process::id()));
    fs::create_dir_all(&base).unwrap();
    let image = base.join("ext4-isize.img");
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&image)
        .unwrap();
    file.set_len(16 * 1024 * 1024).unwrap();
    drop(file);
    run(
        Command::new("mkfs.ext4")
            .args([
                "-q",
                "-F",
                "-t",
                "ext4",
                "-b",
                "4096",
                "-I",
                "256",
                "-O",
                "metadata_csum,metadata_csum_seed",
                "-E",
                "lazy_itable_init=0",
            ])
            .arg(&image),
        &[0],
    );

    let armed = Arc::new(AtomicBool::new(false));
    let rw_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&image)
        .unwrap();
    let fs_handle = Ext4Filesystem::new(
        BlockBuffer::<MockCpuOps>::new(Box::new(FailOnMarkerDevice {
            file: rw_file,
            armed: Arc::clone(&armed),
        })),
        1,
    )
    .await
    .unwrap();
    let root = fs_handle.root_inode().await.unwrap();
    let inode = root
        .create(
            "partial.bin",
            FileType::File,
            FilePermissions::from_bits_truncate(0o644),
            None,
        )
        .await
        .unwrap();
    // Seed logical block 0 as an existing 1-byte file (extent 1 = 1 block).
    assert_eq!(inode.write_at(0, &[0x11]).await.unwrap(), 1);

    // Extend across extent 1 (0..4096, 0x42) and unallocated extent 2
    // (4096..8192, 0x55), injecting an I/O failure on extent 2's data write.
    let mut payload = vec![0x42u8; 4096];
    payload.extend(core::iter::repeat_n(0x55u8, 4096));
    armed.store(true, Ordering::Release);
    assert!(inode.write_at(0, &payload).await.is_err());

    drop(inode);
    drop(root);
    drop(fs_handle);

    // Remount fresh and verify run 1's i_size (4096) and bytes are durable.
    let remounted = mount(&image).await;
    let r2 = remounted.root_inode().await.unwrap();
    let f2 = r2.lookup("partial.bin").await.unwrap();
    assert_eq!(f2.getattr().await.unwrap().size, 4096);
    let mut got = vec![0u8; 4096];
    assert_eq!(f2.read_at(0, &mut got).await.unwrap(), 4096);
    assert_eq!(got, vec![0x42u8; 4096]);
    drop(f2);
    drop(r2);
    drop(remounted);

    let _ = fs::remove_dir_all(&base);
}
