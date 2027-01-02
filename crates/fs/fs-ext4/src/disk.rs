//! The small set of on-disk edits not exposed by ext4plus's public API.
//!
//! Allocation, inode freeing, block mapping and directory indexing remain in
//! ext4plus. All offsets below describe the ext4 disk format, never Rust object
//! layout. See <https://docs.kernel.org/filesystems/ext4/ondisk/index.html>.

use super::*;
use ext4plus::prelude::read_at;

pub(super) struct DiskLayout {
    pub block_size: u64,
    inode_size: usize,
    inodes_per_group: u32,
    inodes_count: u32,
    descriptor_size: usize,
    descriptor_start: u64,
    pub fs_bytes: u64,
    checksum_seed: Option<u32>,
}

pub(super) struct SavedInode {
    offset: u64,
    bytes: Vec<u8>,
}

impl SavedInode {
    pub async fn restore<CPU: CpuOps>(&self, dev: &Ext4Device<CPU>) -> Result<()> {
        dev.write_at(self.offset, &self.bytes).await
    }
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

pub(super) fn parse_statfs_sb(
    sb: &[u8; 1024],
    block_size: u64,
) -> Result<vfs::stats::FilesystemStats> {
    if u16_at(sb, 0x38) != 0xef53 {
        return Err(FsError::InvalidFs.into());
    }
    let is_64bit = u32_at(sb, 0x60) & 0x80 != 0;
    let hi = |off| {
        if is_64bit {
            u64::from(u32_at(sb, off)) << 32
        } else {
            0
        }
    };
    let blocks = u64::from(u32_at(sb, 0x04)) | hi(0x150);
    let reserved = u64::from(u32_at(sb, 0x08)) | hi(0x154);
    let free_blocks = u64::from(u32_at(sb, 0x0c)) | hi(0x158);
    let id = u64::from(u32_at(sb, 0x68)) | (u64::from(u32_at(sb, 0x6c)) << 32);
    Ok(vfs::stats::FilesystemStats {
        magic: 0xef53,
        block_size,
        blocks,
        blocks_free: free_blocks,
        blocks_available: free_blocks.saturating_sub(reserved),
        files: u64::from(u32_at(sb, 0x00)),
        files_free: u64::from(u32_at(sb, 0x10)),
        id,
        name_length: 255,
        fragment_size: block_size,
        flags: vfs::stats::ST_VALID,
    })
}

// Compile-time reflected Castagnoli CRC32C slicing-by-8 tables (polynomial 0x82f6_3b78).
const CRC32C_TABLES: [[u32; 256]; 8] = {
    let mut tables = [[0u32; 256]; 8];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }
    let mut k = 1usize;
    while k < 8 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[k - 1][j];
            tables[k][j] = (prev >> 8) ^ tables[0][(prev & 0xff) as usize];
            j += 1;
        }
        k += 1;
    }
    tables
};

// ext4 uses the reflected Castagnoli CRC without the final complement.
pub(crate) fn crc32c(mut crc: u32, bytes: &[u8]) -> u32 {
    let (chunks, remainder) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let lo = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]) ^ crc;
        let hi = u32::from_le_bytes([chunk[4], chunk[5], chunk[6], chunk[7]]);
        crc = CRC32C_TABLES[7][(lo & 0xff) as usize]
            ^ CRC32C_TABLES[6][((lo >> 8) & 0xff) as usize]
            ^ CRC32C_TABLES[5][((lo >> 16) & 0xff) as usize]
            ^ CRC32C_TABLES[4][((lo >> 24) & 0xff) as usize]
            ^ CRC32C_TABLES[3][(hi & 0xff) as usize]
            ^ CRC32C_TABLES[2][((hi >> 8) & 0xff) as usize]
            ^ CRC32C_TABLES[1][((hi >> 16) & 0xff) as usize]
            ^ CRC32C_TABLES[0][((hi >> 24) & 0xff) as usize];
    }
    for &byte in remainder {
        let idx = ((crc ^ u32::from(byte)) & 0xff) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLES[0][idx];
    }
    crc
}

impl DiskLayout {
    pub async fn load<CPU: CpuOps>(dev: &BlockBuffer<CPU>) -> Result<Self> {
        let mut sb = [0; 1024];
        dev.read_at(1024, &mut sb).await?;
        let log_block_size = u32_at(&sb, 0x18);
        let incompatible = u32_at(&sb, 0x60);
        if u16_at(&sb, 0x38) != 0xef53 || log_block_size > 6 {
            return Err(FsError::InvalidFs.into());
        }
        // META_BG relocates descriptor tables. ext4plus does not support it
        // either; do not guess inode locations on such a filesystem.
        if incompatible & 0x10 != 0 {
            return Err(KernelError::NotSupported);
        }
        let block_size = 1024u64 << log_block_size;
        let is_64bit = incompatible & 0x80 != 0;
        let descriptor_size = if is_64bit {
            usize::from(u16_at(&sb, 0xfe))
        } else {
            32
        };
        let inode_size = if u32_at(&sb, 0x4c) == 0 {
            128
        } else {
            usize::from(u16_at(&sb, 0x58))
        };
        let inodes_per_group = u32_at(&sb, 0x28);
        if !matches!(descriptor_size, 32 | 64)
            || (is_64bit && descriptor_size != 64)
            || inode_size < 128
            || !inode_size.is_power_of_two()
            || inode_size as u64 > block_size
            || inodes_per_group == 0
        {
            return Err(FsError::InvalidFs.into());
        }
        let blocks_count = u64::from(u32_at(&sb, 4))
            | if is_64bit {
                u64::from(u32_at(&sb, 0x150)) << 32
            } else {
                0
            };
        let checksum_seed = (u32_at(&sb, 0x64) & 0x400 != 0).then(|| {
            if incompatible & 0x2000 != 0 {
                u32_at(&sb, 0x270)
            } else {
                crc32c(!0, &sb[0x68..0x78])
            }
        });
        Ok(Self {
            block_size,
            inode_size,
            inodes_per_group,
            inodes_count: u32_at(&sb, 0),
            descriptor_size,
            descriptor_start: (u64::from(u32_at(&sb, 0x14)) + 1) * block_size,
            fs_bytes: blocks_count
                .checked_mul(block_size)
                .filter(|&size| size >= 2048)
                .ok_or(FsError::InvalidFs)?,
            checksum_seed,
        })
    }

    pub async fn read_statfs<CPU: CpuOps>(
        &self,
        dev: &BlockBuffer<CPU>,
    ) -> Result<vfs::stats::FilesystemStats> {
        let mut sb = [0u8; 1024];
        dev.read_at(1024, &mut sb).await?;
        parse_statfs_sb(&sb, self.block_size)
    }

    async fn read_inode<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        id: NonZeroU32,
    ) -> Result<(u64, Vec<u8>)> {
        if id.get() > self.inodes_count {
            return Err(FsError::InvalidFs.into());
        }
        let index = id.get() - 1;
        let group = index / self.inodes_per_group;
        let slot = index % self.inodes_per_group;
        let mut descriptor = vec![0; self.descriptor_size];
        dev.read_at(
            self.descriptor_start + u64::from(group) * self.descriptor_size as u64,
            &mut descriptor,
        )
        .await?;
        let table = u64::from(u32_at(&descriptor, 8))
            | if self.descriptor_size == 64 {
                u64::from(u32_at(&descriptor, 0x28)) << 32
            } else {
                0
            };
        let offset = table
            .checked_mul(self.block_size)
            .and_then(|start| start.checked_add(u64::from(slot) * self.inode_size as u64))
            .ok_or(FsError::InvalidFs)?;
        if table == 0 {
            return Err(FsError::InvalidFs.into());
        }
        let mut bytes = vec![0; self.inode_size];
        dev.read_at(offset, &mut bytes).await?;
        Ok((offset, bytes))
    }

    fn inode_seed(&self, id: NonZeroU32, bytes: &[u8]) -> Option<u32> {
        self.checksum_seed
            .map(|seed| crc32c(crc32c(seed, &id.get().to_le_bytes()), &bytes[0x64..0x68]))
    }

    fn checksum_inode(&self, id: NonZeroU32, bytes: &mut [u8]) {
        if let Some(seed) = self.inode_seed(id, bytes) {
            let high = bytes.len() >= 132 && u16_at(bytes, 0x80) >= 4;
            bytes[0x7c..0x7e].fill(0);
            if high {
                bytes[0x82..0x84].fill(0);
            }
            let crc = crc32c(seed, bytes).to_le_bytes();
            bytes[0x7c..0x7e].copy_from_slice(&crc[..2]);
            if high {
                bytes[0x82..0x84].copy_from_slice(&crc[2..]);
            }
        }
    }

    /// Clear the inline target before passing the last unlink to the library,
    /// whose generic block-map freeing otherwise treats target bytes as blocks.
    /// Caller holds the namespace and inode locks and has flushed the inode.
    pub async fn clear_inline_target<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        id: NonZeroU32,
    ) -> Result<SavedInode> {
        let (offset, mut bytes) = self.read_inode(dev, id).await?;
        if u16_at(&bytes, 0) & 0xf000 != 0xa000
            || u16_at(&bytes, 0x1a) != 1
            || u32_at(&bytes, 0x20) & 0x80000 != 0
            || !(1..60).contains(&u32_at(&bytes, 4))
            || u32_at(&bytes, 0x6c) != 0
            || u32_at(&bytes, 0x1c) != 0
            || u16_at(&bytes, 0x74) != 0
        {
            return Err(FsError::InvalidFs.into());
        }
        let saved = SavedInode {
            offset,
            bytes: bytes.clone(),
        };
        bytes[0x28..0x64].fill(0);
        self.checksum_inode(id, &mut bytes);
        if let Err(error) = dev.write_at(offset, &bytes).await {
            saved.restore(dev).await?;
            return Err(error);
        }
        Ok(saved)
    }

    /// Clear `EXT4_EXTENTS_FL` and zero `i_block` on a freshly created socket
    /// inode so `e2fsck` and Linux accept it as a valid `S_IFSOCK` inode.
    pub async fn clear_socket_extents<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        id: NonZeroU32,
    ) -> Result<()> {
        let (offset, mut bytes) = self.read_inode(dev, id).await?;
        if u16_at(&bytes, 0) & 0xf000 != 0xc000 {
            return Err(FsError::InvalidFs.into());
        }
        let flags = u32_at(&bytes, 0x20) & !0x80000;
        bytes[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
        bytes[0x28..0x64].fill(0);
        self.checksum_inode(id, &mut bytes);
        dev.write_at(offset, &bytes).await
    }

    /// Reads a 60-byte Linux fast symlink stored inline in `i_block[0..15]`.
    ///
    /// `ext4plus` treats `size <= 59` as inline and `size >= 60` as block-backed,
    /// so valid 60-byte fast symlinks created by Linux or `mkfs.ext4` fail in
    /// `ext4plus::Inode::symlink_target`.
    pub async fn read_fast_symlink_60<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        id: NonZeroU32,
    ) -> Result<Option<PathBuf>> {
        let (_, bytes) = self.read_inode(dev, id).await?;
        if u16_at(&bytes, 0) & 0xf000 != 0xa000
            || u32_at(&bytes, 0x20) & 0x80000 != 0
            || u32_at(&bytes, 4) != 60
            || u32_at(&bytes, 0x6c) != 0
            || u32_at(&bytes, 0x1c) != 0
            || u16_at(&bytes, 0x74) != 0
        {
            return Ok(None);
        }
        let target = &bytes[0x28..0x64];
        if target.contains(&0) {
            return Err(FsError::InvalidInput.into());
        }
        let target_str = core::str::from_utf8(target).map_err(|_| KernelError::InvalidValue)?;
        Ok(Some(PathBuf::from(target_str)))
    }

    /// Change only the existing ".." record, preserving a directory's htree.
    pub async fn reparent<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        fs: &Ext4,
        inode: &mut ExtInode,
        old: NonZeroU32,
        new: NonZeroU32,
    ) -> Result<()> {
        let mut block = vec![0; self.block_size as usize];
        if read_at(fs, inode, &mut block, 0).await.map_err(ext4_err)? != block.len()
            || u32_at(&block, 0) != inode.index.get()
            || u16_at(&block, 4) != 12
            || block[6] != 1
            || block[8] != b'.'
            || u32_at(&block, 12) != old.get()
            || u16_at(&block, 16) < 12
            || usize::from(u16_at(&block, 16)) > block.len() - 12
            || block[18] != 2
            || &block[20..22] != b".."
        {
            return Err(FsError::InvalidFs.into());
        }
        let (_, bytes) = self.read_inode(dev, inode.index).await?;
        let seed = self.inode_seed(inode.index, &bytes);
        let checksum = |block: &[u8]| -> Result<Option<u32>> {
            let Some(seed) = seed else { return Ok(None) };
            let len = block.len();
            if inode.flags().contains(InodeFlags::DIRECTORY_HTREE) {
                let count = usize::from(u16_at(block, 0x22));
                let limit = usize::from(u16_at(block, 0x20));
                if block[0x1d] != 8 || count == 0 || count > limit || 32 + limit * 8 != len - 8 {
                    return Err(FsError::InvalidFs.into());
                }
                Ok(Some(crc32c(
                    crc32c(
                        crc32c(seed, &block[..32 + count * 8]),
                        &block[len - 8..len - 4],
                    ),
                    &[0; 4],
                )))
            } else {
                if block[len - 12..len - 4] != [0, 0, 0, 0, 12, 0, 0, 0xde] {
                    return Err(FsError::InvalidFs.into());
                }
                Ok(Some(crc32c(seed, &block[..len - 12])))
            }
        };
        let end = block.len() - 4;
        if let Some(expected) = checksum(&block)?
            && u32_at(&block, end) != expected
        {
            return Err(FsError::InvalidFs.into());
        }
        block[12..16].copy_from_slice(&new.get().to_le_bytes());
        if let Some(crc) = checksum(&block)? {
            block[end..].copy_from_slice(&crc.to_le_bytes());
        }
        if write_at(fs, inode, &block, 0).await.map_err(ext4_err)? != block.len() {
            return Err(KernelError::Other("short directory write"));
        }
        Ok(())
    }

    /// Reads the current superblock `s_last_orphan` head inode number.
    pub async fn read_last_orphan<CPU: CpuOps>(&self, dev: &Ext4Device<CPU>) -> Result<u32> {
        let mut sb = [0u8; 1024];
        dev.read_at(1024, &mut sb).await?;
        if !orphan::superblock_magic_ok(&sb) {
            return Err(FsError::InvalidFs.into());
        }
        Ok(orphan::read_sb_last_orphan(&sb))
    }

    /// Reads the authoritative on-disk `i_dtime` value for `id`.
    pub async fn read_inode_dtime<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        id: NonZeroU32,
    ) -> Result<u32> {
        let (_, bytes) = self.read_inode(dev, id).await?;
        Ok(u32_at(&bytes, orphan::INODE_DTIME_OFFSET))
    }

    /// Returns the orphan predecessor whose `i_dtime` links to `target`, if any.
    pub async fn find_orphan_predecessor<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        target: NonZeroU32,
    ) -> Result<Option<NonZeroU32>> {
        let head = self.read_last_orphan(dev).await?;
        if head == 0 || head > self.inodes_count || head == target.get() {
            return Ok(None);
        }
        let mut seen = Vec::new();
        let mut cur = head;
        for _ in 0..orphan::MAX_ORPHAN_LIST_WALK {
            if cur == 0 || cur > self.inodes_count || seen.contains(&cur) {
                break;
            }
            seen.push(cur);
            let Some(cur_id) = NonZeroU32::new(cur) else {
                break;
            };
            let next = self.read_inode_dtime(dev, cur_id).await?;
            if next == target.get() {
                return Ok(Some(cur_id));
            }
            cur = next;
        }
        Ok(None)
    }

    /// Returns `Some(on_disk_dtime)` when `target` is currently reachable on `s_last_orphan`.
    pub async fn lookup_orphan_dtime<CPU: CpuOps>(
        &self,
        dev: &Ext4Device<CPU>,
        target: NonZeroU32,
    ) -> Result<Option<u32>> {
        let head = self.read_last_orphan(dev).await?;
        if head == 0 || head > self.inodes_count {
            return Ok(None);
        }
        let mut seen = Vec::new();
        let mut cur = head;
        for _ in 0..orphan::MAX_ORPHAN_LIST_WALK {
            if cur == 0 || cur > self.inodes_count || seen.contains(&cur) {
                break;
            }
            seen.push(cur);
            let Some(cur_id) = NonZeroU32::new(cur) else {
                break;
            };
            let next = self.read_inode_dtime(dev, cur_id).await?;
            if cur == target.get() {
                return Ok(Some(next));
            }
            cur = next;
        }
        Ok(None)
    }

    /// Validates and repairs any corrupted `s_last_orphan` chain strictly before
    /// `ext4plus` loads `s_last_orphan` into memory.
    ///
    /// Fast-paths with zero writes when `s_last_orphan == 0` or when
    /// `EXT4_FEATURE_INCOMPAT_RECOVER` indicates journal recovery is pending.
    pub async fn sanitize_orphan_list<CPU: CpuOps>(&self, dev: &Ext4Device<CPU>) -> Result<usize> {
        let mut sb = [0u8; 1024];
        dev.read_at(1024, &mut sb).await?;
        if !orphan::superblock_magic_ok(&sb) || orphan::superblock_has_incompat_recover(&sb) {
            return Ok(0);
        }
        let head = orphan::read_sb_last_orphan(&sb);
        if head == 0 {
            return Ok(0);
        }
        let mut snapshots = Vec::new();
        let mut seen = Vec::new();
        let mut cur = head;
        for _ in 0..orphan::MAX_ORPHAN_LIST_WALK {
            if cur == 0 || cur > self.inodes_count || seen.contains(&cur) {
                break;
            }
            seen.push(cur);
            let Some(cur_id) = NonZeroU32::new(cur) else {
                break;
            };
            let Ok((_, bytes)) = self.read_inode(dev, cur_id).await else {
                break;
            };
            let mode = u16_at(&bytes, orphan::INODE_MODE_OFFSET);
            let links_count = u16_at(&bytes, orphan::INODE_LINKS_OFFSET);
            let dtime = u32_at(&bytes, orphan::INODE_DTIME_OFFSET);
            snapshots.push(orphan::OrphanNodeSnapshot {
                ino: cur,
                mode,
                links_count,
                dtime,
            });
            cur = dtime;
        }
        let plan = orphan::plan_orphan_repair(head, self.inodes_count, &snapshots);
        let mut touched = 0usize;
        // Persist inode dtime updates before updating s_last_orphan so a crash
        // mid-repair never exposes a cycle or dangling link from the new head.
        for (ino, new_dtime) in plan.updates {
            let Some(id) = NonZeroU32::new(ino) else {
                continue;
            };
            let (offset, mut bytes) = self.read_inode(dev, id).await?;
            bytes[orphan::INODE_DTIME_OFFSET..orphan::INODE_DTIME_OFFSET + 4]
                .copy_from_slice(&new_dtime.to_le_bytes());
            self.checksum_inode(id, &mut bytes);
            dev.write_at(offset, &bytes).await?;
            touched += 1;
        }
        if plan.new_head != head {
            orphan::write_sb_last_orphan(&mut sb, plan.new_head);
            dev.write_at(1024, &sb).await?;
            touched += 1;
        }
        Ok(touched)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_ext4_convention_and_incremental_seed() {
        assert_eq!(crc32c(!0, b"123456789"), !0xe3069283);
        assert_eq!(
            crc32c(crc32c(!0, b"1234"), b"56789"),
            crc32c(!0, b"123456789")
        );
        // Cross-check table implementation against bit-by-bit reference across sizes.
        fn crc32c_ref(mut crc: u32, bytes: &[u8]) -> u32 {
            for &byte in bytes {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = (crc >> 1) ^ (0x82f6_3b78 & 0u32.wrapping_sub(crc & 1));
                }
            }
            crc
        }
        let sample: Vec<u8> = (0..4096usize)
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect();
        for len in [0, 1, 7, 15, 16, 128, 1024, 4096] {
            assert_eq!(crc32c(!0, &sample[..len]), crc32c_ref(!0, &sample[..len]));
        }
    }

    #[test]
    #[ignore]
    fn bench_ext4_crc32c_and_extent() {
        extern crate std;
        let data = vec![0x5au8; 4 * 1024 * 1024];
        let t0 = std::time::Instant::now();
        let mut acc = 0u32;
        for i in 0..10u32 {
            acc ^= crc32c(!0 ^ i, &data);
        }
        let crc_us = t0.elapsed().as_micros();
        let t1 = std::time::Instant::now();
        let mut ok_count = 0u64;
        for i in 0..1_000_000u64 {
            if super::super::extent::fits(i.wrapping_mul(4096), 4096, 1 << 40) {
                ok_count += 1;
            }
        }
        let ext_us = t1.elapsed().as_micros();
        std::println!(
            "BENCH ext4_crc32c_4m_x10_us={crc_us} ext4_extent_fits_x1m_us={ext_us} acc={acc} ok={ok_count}"
        );
    }

    #[test]
    fn statfs_parses_32bit_64bit_and_rejects_bad_magic() {
        let mut sb = [0u8; 1024];
        assert!(parse_statfs_sb(&sb, 4096).is_err());
        sb[0x38..0x3a].copy_from_slice(&0xef53u16.to_le_bytes());
        sb[0x00..0x04].copy_from_slice(&1000u32.to_le_bytes());
        sb[0x04..0x08].copy_from_slice(&2000u32.to_le_bytes());
        sb[0x08..0x0c].copy_from_slice(&50u32.to_le_bytes());
        sb[0x0c..0x10].copy_from_slice(&400u32.to_le_bytes());
        sb[0x10..0x14].copy_from_slice(&900u32.to_le_bytes());
        let st32 = parse_statfs_sb(&sb, 4096).expect("32-bit sb");
        assert_eq!(st32.magic, 0xef53);
        assert_eq!(st32.blocks, 2000);
        assert_eq!(st32.blocks_free, 400);
        assert_eq!(st32.blocks_available, 350);
        assert_eq!(st32.files, 1000);
        assert_eq!(st32.files_free, 900);
        assert_eq!(st32.flags, vfs::stats::ST_VALID);

        sb[0x60..0x64].copy_from_slice(&0x80u32.to_le_bytes());
        sb[0x150..0x154].copy_from_slice(&2u32.to_le_bytes());
        sb[0x158..0x15c].copy_from_slice(&1u32.to_le_bytes());
        let st64 = parse_statfs_sb(&sb, 4096).expect("64-bit sb");
        assert_eq!(st64.blocks, (2u64 << 32) | 2000);
        assert_eq!(st64.blocks_free, (1u64 << 32) | 400);
    }
}
