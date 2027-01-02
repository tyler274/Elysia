// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 49 Track 49B (DAB-3712, DAB-3707).
//! Balanced v5 `bmbt` extent-tree rebuilding and `dir3` multi-block layout
//! helpers with checked arithmetic and bounded iteration.
//!
//! Reuses validated blocks belonging to the same inode before allocating new
//! blocks and returns any excess blocks to the AG free-extent tree.

use alloc::vec::Vec;
use core::ops::Range;

use super::*;
use crate::dir2::{dir_entry_aligned_len, encode_dir3_data_block, xfs_da_hashname};

type Result<T> = core::result::Result<T, XfsError>;

const LAYOUT_BS: usize = 4096;
const BMBT_HDR_BYTES: usize = 72;
const BMBT_SLOTS: usize = (LAYOUT_BS - BMBT_HDR_BYTES) / 16;
const MAX_MAP_LEVEL_BLOCKS: usize = 4096;
const DIR3_LEAF_BLOCK: u32 = (crate::dir2::XFS_DIR2_LEAF_OFFSET / LAYOUT_BS as u64) as u32;
const DIR3_MAX_LEAF_ENTRIES: usize = (LAYOUT_BS - 64) / 8;

/// Writes `(key, child_fsbno)` pairs into a `bmbt` root or internal payload buffer.
pub(super) fn write_bmbt_pointers(buf: &mut [u8], children: &[(u64, u64)]) -> Result<()> {
    let slots = buf.len() / 16;
    if children.len() > slots {
        return Err(XfsError::NoSpace);
    }
    for (i, &(key, addr)) in children.iter().enumerate() {
        let k_off = i.checked_mul(8).ok_or(XfsError::Overflow)?;
        let k_end = k_off.checked_add(8).ok_or(XfsError::Overflow)?;
        let p_idx = slots.checked_add(i).ok_or(XfsError::Overflow)?;
        let p_off = p_idx.checked_mul(8).ok_or(XfsError::Overflow)?;
        let p_end = p_off.checked_add(8).ok_or(XfsError::Overflow)?;
        buf.get_mut(k_off..k_end)
            .ok_or(XfsError::BufferTooShort)?
            .copy_from_slice(&key.to_be_bytes());
        buf.get_mut(p_off..p_end)
            .ok_or(XfsError::BufferTooShort)?
            .copy_from_slice(&addr.to_be_bytes());
    }
    Ok(())
}

enum MapLevel<'a> {
    Leaves(&'a [Extent]),
    Branches(u16, &'a [(u64, u64)]),
}

impl MapLevel<'_> {
    fn len(&self) -> usize {
        match self {
            Self::Leaves(extents) => extents.len(),
            Self::Branches(_, children) => children.len(),
        }
    }

    fn encode(
        &self,
        range: Range<usize>,
        offset: u64,
        uuid: [u8; 16],
        ino: u64,
    ) -> Result<(u64, Vec<u8>)> {
        let make_hdr =
            |records: &[Extent]| encode_bmbt_leaf(LAYOUT_BS, offset / 512, 0, uuid, ino, records);
        match self {
            Self::Leaves(extents) => {
                let part = extents.get(range).ok_or(XfsError::InvalidGeometry)?;
                let first = part.first().ok_or(XfsError::InvalidGeometry)?;
                Ok((first.start_off, make_hdr(part)?))
            }
            Self::Branches(level, children) => {
                let part = children.get(range).ok_or(XfsError::InvalidGeometry)?;
                let first = part.first().ok_or(XfsError::InvalidGeometry)?;
                let mut buf = make_hdr(&[])?;
                let numrecs = u16::try_from(part.len()).map_err(|_| XfsError::Overflow)?;
                buf[4..6].copy_from_slice(&level.to_be_bytes());
                buf[6..8].copy_from_slice(&numrecs.to_be_bytes());
                write_bmbt_pointers(&mut buf[BMBT_HDR_BYTES..], part)?;
                Ok((first.0, buf))
            }
        }
    }
}

fn attr_blocks_checked(di: &RawDinode) -> Result<u64> {
    match di.aformat {
        0 | 1 => Ok(0),
        _ => Err(XfsError::UnsupportedVersion),
    }
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    /// Collects all physical `bmbt` metadata blocks belonging to `di`.
    pub(super) fn map_blocks(&self, di: &RawDinode) -> Result<Vec<u64>> {
        if di.format != 3 {
            return Ok(Vec::new());
        }
        let (_, blocks) = crate::btree::walk_bmbt(
            &self.dev,
            &self.sb,
            self.agblklog,
            &di.dfork,
            di.ino,
            &self.meta_uuid,
            di.nextents,
        )?;
        Ok(blocks)
    }

    /// Releases all `bmbt` metadata blocks currently owned by `di`.
    pub(super) fn drop_maps(&mut self, di: &RawDinode) -> Result<()> {
        let blocks = self.map_blocks(di)?;
        self.release_metadata_blocks(blocks)
    }

    fn release_metadata_blocks(&mut self, blocks: impl IntoIterator<Item = u64>) -> Result<()> {
        for block in blocks {
            self.free_blocks_fsbno(block, 1)?;
        }
        Ok(())
    }

    fn layout_media_offset(&self, block: u64) -> Result<u64> {
        fsbno_to_byte(block, self.agblklog, self.sb.agblocks, LAYOUT_BS as u64)
    }

    fn map_level_blocks(
        &mut self,
        preferred: usize,
        available: &mut Vec<u64>,
        n: usize,
    ) -> Result<Vec<u64>> {
        let mut blocks = Vec::new();
        blocks.try_reserve(n).map_err(|_| XfsError::NoSpace)?;
        for _ in 0..n {
            let blk = match available.pop() {
                Some(b) => b,
                None => self.alloc_blocks_any_ag(preferred, 1)?.0,
            };
            blocks.push(blk);
        }
        Ok(blocks)
    }

    fn write_map_level(
        &mut self,
        ino: u64,
        level: MapLevel<'_>,
        blocks: &[u64],
    ) -> Result<Vec<(u64, u64)>> {
        let n = blocks.len();
        if n == 0 {
            return Err(XfsError::InvalidGeometry);
        }
        let count = level.len();
        let mut next = Vec::new();
        next.try_reserve(n).map_err(|_| XfsError::NoSpace)?;
        for (i, &block) in blocks.iter().enumerate() {
            let start = count.checked_mul(i).ok_or(XfsError::Overflow)? / n;
            let next_i = i.checked_add(1).ok_or(XfsError::Overflow)?;
            let end = count.checked_mul(next_i).ok_or(XfsError::Overflow)? / n;
            let off = self.layout_media_offset(block)?;
            let (key, mut buf) = level.encode(start..end, off, self.meta_uuid, ino)?;
            if i > 0 {
                buf[8..16].copy_from_slice(&blocks[i - 1].to_be_bytes());
            }
            if next_i < n {
                buf[16..24].copy_from_slice(&blocks[next_i].to_be_bytes());
            }
            if !xfs_write_crc(&mut buf, 64) {
                return Err(XfsError::InvalidGeometry);
            }
            self.dev.write_bytes(off, &buf)?;
            next.push((key, block));
        }
        Ok(next)
    }

    fn build_map_tree(
        &mut self,
        di: &mut RawDinode,
        exts: &[Extent],
        size: usize,
        available: &mut Vec<u64>,
    ) -> Result<u64> {
        let capacity = size.saturating_sub(4) / 16;
        if capacity == 0 {
            return Err(XfsError::NoSpace);
        }
        let preferred = self.ino_to_ag(di.ino)?;
        let mut allocated = 0u64;
        let mut children = Vec::new();
        for level in 0..crate::btree::XFS_BTREE_MAXLEVELS - 1 {
            let records = if level == 0 {
                MapLevel::Leaves(exts)
            } else {
                MapLevel::Branches(level, &children)
            };
            let n = records.len().div_ceil(BMBT_SLOTS);
            if n == 0 || n > MAX_MAP_LEVEL_BLOCKS {
                return Err(XfsError::NoSpace);
            }
            let blocks = self.map_level_blocks(preferred, available, n)?;
            children = self.write_map_level(di.ino, records, &blocks)?;
            allocated = allocated
                .checked_add(u64::try_from(n).map_err(|_| XfsError::Overflow)?)
                .ok_or(XfsError::Overflow)?;
            if n <= capacity {
                let root_level = level.checked_add(1).ok_or(XfsError::Overflow)?;
                let root_count = u16::try_from(n).map_err(|_| XfsError::Overflow)?;
                let mut root = alloc::vec![0u8; size];
                root[..2].copy_from_slice(&root_level.to_be_bytes());
                root[2..4].copy_from_slice(&root_count.to_be_bytes());
                write_bmbt_pointers(&mut root[4..], &children)?;
                di.format = 3;
                di.dfork = root;
                return Ok(allocated);
            }
        }
        Err(XfsError::NoSpace)
    }

    /// Rebuilds `di`'s extent map as inline `format = 2` or balanced `bmbt` `format = 3`.
    pub(super) fn rebuild_maps(&mut self, di: &mut RawDinode, exts: &[Extent]) -> Result<()> {
        if self.sb.blocksize as usize != LAYOUT_BS {
            return Err(XfsError::UnsupportedVersion);
        }
        let mut available = self.map_blocks(di)?;
        let size = di.max_dfork_len(usize::from(self.sb.inodesize));
        let allocated = if exts.len() <= size / 16 {
            let mut dfork = Vec::new();
            let byte_len = exts.len().checked_mul(16).ok_or(XfsError::Overflow)?;
            dfork.try_reserve(byte_len).map_err(|_| XfsError::NoSpace)?;
            for e in exts {
                dfork.extend_from_slice(&e.encode()?);
            }
            di.format = 2;
            di.dfork = dfork;
            0
        } else {
            self.build_map_tree(di, exts, size, &mut available)?
        };
        self.release_metadata_blocks(available)?;
        let data_blocks = exts.iter().try_fold(0u64, |acc, e| {
            acc.checked_add(u64::from(e.block_count))
                .ok_or(XfsError::Overflow)
        })?;
        let attr_blocks = attr_blocks_checked(di)?;
        di.nextents = u32::try_from(exts.len()).map_err(|_| XfsError::Overflow)?;
        di.nblocks = data_blocks
            .checked_add(allocated)
            .and_then(|v| v.checked_add(attr_blocks))
            .ok_or(XfsError::Overflow)?;
        Ok(())
    }

    /// Produces a deterministic `dir3` block layout (single `XDB3` or multi-block
    /// `XDD3` + leaf/node/free index blocks) with checked arithmetic.
    pub(super) fn layout_dir_blocks(
        &self,
        di: &RawDinode,
        parent: u64,
        entries: &[DirEntry],
    ) -> Result<Vec<(u32, Vec<u8>)>> {
        if self.sb.blocksize as usize != LAYOUT_BS {
            return Err(XfsError::UnsupportedVersion);
        }
        directory_layout(di, parent, entries, self.meta_uuid)
    }
}

fn index_block(magic: u16, owner: u64, uuid: [u8; 16], entries: &[(u32, u32)]) -> Result<Vec<u8>> {
    let end = 64usize
        .checked_add(entries.len().checked_mul(8).ok_or(XfsError::Overflow)?)
        .ok_or(XfsError::Overflow)?;
    if end > LAYOUT_BS {
        return Err(XfsError::NoSpace);
    }
    let mut b = alloc::vec![0u8; LAYOUT_BS];
    b[8..10].copy_from_slice(&magic.to_be_bytes());
    b[32..48].copy_from_slice(&uuid);
    b[48..56].copy_from_slice(&owner.to_be_bytes());
    let count = u16::try_from(entries.len()).map_err(|_| XfsError::Overflow)?;
    b[56..58].copy_from_slice(&count.to_be_bytes());
    for (i, (hash, addr)) in entries.iter().enumerate() {
        let o = 64usize
            .checked_add(i.checked_mul(8).ok_or(XfsError::Overflow)?)
            .ok_or(XfsError::Overflow)?;
        b[o..o + 4].copy_from_slice(&hash.to_be_bytes());
        b[o + 4..o + 8].copy_from_slice(&addr.to_be_bytes());
    }
    Ok(b)
}

fn index_page(entries: &[DirEntry], db: u32, index: &mut Vec<(u32, u32)>) -> Result<usize> {
    let mut offset = 64usize;
    let before = index.len();
    for entry in entries {
        let size = dir_entry_aligned_len(entry.name.len());
        let next = offset.checked_add(size).ok_or(XfsError::Overflow)?;
        if next > LAYOUT_BS {
            break;
        }
        let byte_pos = db
            .checked_mul(LAYOUT_BS as u32)
            .and_then(|v| v.checked_add(u32::try_from(offset).ok()?))
            .ok_or(XfsError::Overflow)?;
        index.push((xfs_da_hashname(entry.name.as_bytes()), byte_pos / 8));
        offset = next;
    }
    Ok(index.len() - before)
}

fn directory_layout(
    di: &RawDinode,
    parent: u64,
    entries: &[DirEntry],
    uuid: [u8; 16],
) -> Result<Vec<(u32, Vec<u8>)>> {
    match encode_dir3_block(LAYOUT_BS, 0, 0, uuid, di.ino, parent, entries) {
        Ok(block) => return Ok(alloc::vec![(0, block)]),
        Err(XfsError::NoSpace) => {}
        Err(e) => return Err(e),
    }
    let mut blocks = Vec::new();
    let mut index = Vec::new();
    let mut best = Vec::new();
    let mut all = alloc::vec![
        DirEntry {
            ino: di.ino,
            name: ".".into(),
            ftype: FileType::Directory,
        },
        DirEntry {
            ino: parent,
            name: "..".into(),
            ftype: FileType::Directory,
        },
    ];
    all.extend_from_slice(entries);
    let mut start = 0usize;
    while start < all.len() {
        let db = u32::try_from(blocks.len()).map_err(|_| XfsError::NoSpace)?;
        let count = index_page(&all[start..], db, &mut index)?;
        let end = start.checked_add(count).ok_or(XfsError::Overflow)?;
        if end == start || best.len().checked_add(2).ok_or(XfsError::Overflow)? > LAYOUT_BS - 64 {
            return Err(XfsError::NoSpace);
        }
        let data = encode_dir3_data_block(LAYOUT_BS, 0, 0, uuid, di.ino, &all[start..end])?;
        best.extend_from_slice(&data[50..52]);
        blocks.push((db, data));
        start = end;
    }
    index.sort_unstable();
    append_index(&mut blocks, &index, &best, di.ino, uuid)?;
    Ok(blocks)
}

fn append_index(
    blocks: &mut Vec<(u32, Vec<u8>)>,
    index: &[(u32, u32)],
    best: &[u8],
    owner: u64,
    uuid: [u8; 16],
) -> Result<()> {
    let dbs = u32::try_from(blocks.len()).map_err(|_| XfsError::NoSpace)?;
    let leaf_bytes = index
        .len()
        .checked_mul(8)
        .and_then(|v| v.checked_add(64))
        .and_then(|v| v.checked_add(best.len()))
        .and_then(|v| v.checked_add(4))
        .ok_or(XfsError::Overflow)?;
    if leaf_bytes <= LAYOUT_BS {
        let mut leaf = index_block(0x3df1, owner, uuid, index)?;
        let best_start = LAYOUT_BS - 4 - best.len();
        leaf[best_start..LAYOUT_BS - 4].copy_from_slice(best);
        leaf[LAYOUT_BS - 4..].copy_from_slice(&dbs.to_be_bytes());
        blocks.push((DIR3_LEAF_BLOCK, leaf));
    } else {
        let n = index.len().div_ceil(DIR3_MAX_LEAF_ENTRIES).max(2);
        if n > DIR3_MAX_LEAF_ENTRIES {
            return Err(XfsError::NoSpace);
        }
        let mut keys = Vec::new();
        keys.try_reserve(n).map_err(|_| XfsError::NoSpace)?;
        for i in 0..n {
            let addr = DIR3_LEAF_BLOCK
                .checked_add(1)
                .and_then(|v| v.checked_add(u32::try_from(i).ok()?))
                .ok_or(XfsError::Overflow)?;
            let start = i.checked_mul(index.len()).ok_or(XfsError::Overflow)? / n;
            let next_i = i.checked_add(1).ok_or(XfsError::Overflow)?;
            let end = next_i.checked_mul(index.len()).ok_or(XfsError::Overflow)? / n;
            let chunk = index.get(start..end).ok_or(XfsError::InvalidGeometry)?;
            let mut leaf = index_block(0x3dff, owner, uuid, chunk)?;
            if next_i < n {
                let next_addr = addr.checked_add(1).ok_or(XfsError::Overflow)?;
                leaf[..4].copy_from_slice(&next_addr.to_be_bytes());
            }
            if i != 0 {
                let prev_addr = addr.checked_sub(1).ok_or(XfsError::Overflow)?;
                leaf[4..8].copy_from_slice(&prev_addr.to_be_bytes());
            }
            blocks.push((addr, leaf));
            let last = chunk.last().ok_or(XfsError::InvalidGeometry)?;
            keys.push((last.0, addr));
        }
        let mut node = index_block(0x3ebe, owner, uuid, &keys)?;
        node[58..60].copy_from_slice(&1u16.to_be_bytes());
        blocks.push((DIR3_LEAF_BLOCK, node));
        let free_blk = DIR3_LEAF_BLOCK.checked_mul(2).ok_or(XfsError::Overflow)?;
        let mut free = alloc::vec![0u8; LAYOUT_BS];
        free[..4].copy_from_slice(b"XDF3");
        free[24..40].copy_from_slice(&uuid);
        free[40..48].copy_from_slice(&owner.to_be_bytes());
        free[52..56].copy_from_slice(&dbs.to_be_bytes());
        free[56..60].copy_from_slice(&dbs.to_be_bytes());
        let free_end = 64usize.checked_add(best.len()).ok_or(XfsError::Overflow)?;
        if free_end > LAYOUT_BS {
            return Err(XfsError::NoSpace);
        }
        free[64..free_end].copy_from_slice(best);
        blocks.push((free_blk, free));
        blocks.sort_unstable_by_key(|(addr, _)| *addr);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_dev::MemBlockDevice;

    #[test]
    fn write_bmbt_pointers_rejects_overflow_slots() {
        let mut buf = [0u8; 32];
        assert_eq!(write_bmbt_pointers(&mut buf, &[(1, 10), (2, 20)]), Ok(()));
        assert_eq!(
            write_bmbt_pointers(&mut buf, &[(1, 10), (2, 20), (3, 30)]),
            Err(XfsError::NoSpace)
        );
    }

    #[test]
    fn narrow_inode_fork_spills_to_two_levels_and_reclaims_the_tree() {
        let mut fs =
            DiskXfs::format(MemBlockDevice::new(512 * LAYOUT_BS), 4096, 512, 1, 512, 0).unwrap();
        let ino = fs.create(fs.sb.rootino, "narrow", 0o600).unwrap();
        let mut di = fs.read_inode(ino).unwrap();
        // A three-unit (24-byte) data fork fits one inline extent or one root pointer.
        di.forkoff = 3;
        let (start, _) = fs.alloc_blocks_any_ag(0, 252).unwrap();
        let extents: Vec<_> = (0..252)
            .map(|i| Extent {
                start_block: start + i,
                start_off: 2 * i,
                block_count: 1,
                state: ExtentState::Normal,
            })
            .collect();
        let free = fs.statfs().fdblocks;
        fs.rebuild_maps(&mut di, &extents).unwrap();
        assert_eq!(di.format, 3);
        assert_eq!(read_be_u16(&di.dfork, 0), 2);
        assert_eq!(di.nblocks, 255);
        assert_eq!(fs.statfs().fdblocks, free - 3);
        let walked = crate::btree::walk_bmbt(
            &fs.dev,
            &fs.sb,
            fs.agblklog,
            &di.dfork,
            di.ino,
            &fs.meta_uuid,
            di.nextents,
        )
        .unwrap()
        .0;
        assert_eq!(walked, extents);
        let blocks = fs.map_blocks(&di).unwrap();
        fs.rebuild_maps(&mut di, &extents).unwrap();
        assert_eq!(fs.map_blocks(&di).unwrap(), blocks);
        fs.rebuild_maps(&mut di, &extents[..251]).unwrap();
        assert_eq!(read_be_u16(&di.dfork, 0), 1);
        assert_eq!(fs.statfs().fdblocks, free - 1);
        fs.rebuild_maps(&mut di, &extents[..1]).unwrap();
        assert_eq!(di.format, 2);
        assert_eq!(di.nblocks, 1);
        assert_eq!(fs.statfs().fdblocks, free);
        di.forkoff = 2;
        assert_eq!(
            fs.rebuild_maps(&mut di, &extents[..2]),
            Err(XfsError::NoSpace)
        );
    }

    #[test]
    fn dir3_layout_handles_single_and_multi_block_directories() {
        let fs = DiskXfs::format(MemBlockDevice::new(64 * LAYOUT_BS), 4096, 512, 1, 64, 0).unwrap();
        let di = fs.read_inode(fs.sb.rootino).unwrap();
        let small = alloc::vec![DirEntry {
            ino: fs.sb.rootino + 1,
            name: "hello.txt".into(),
            ftype: FileType::Regular,
        }];
        let single = fs.layout_dir_blocks(&di, fs.sb.rootino, &small).unwrap();
        assert_eq!(single.len(), 1);
        assert_eq!(single[0].0, 0);

        let large: Vec<DirEntry> = (0..180u64)
            .map(|i| DirEntry {
                ino: fs.sb.rootino + 1 + i,
                name: alloc::format!("long-entry-name-{i:04}"),
                ftype: FileType::Regular,
            })
            .collect();
        let multi = fs.layout_dir_blocks(&di, fs.sb.rootino, &large).unwrap();
        assert!(multi.len() >= 3);
        assert!(multi.iter().any(|(addr, _)| *addr == DIR3_LEAF_BLOCK));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_layout_pointer_bounds_checked() {
        let count: usize = kani::any();
        let mut buf = [0u8; 64]; // 4 slots max
        let children = [(1u64, 2u64); 5];
        if count <= 5 {
            let res = write_bmbt_pointers(&mut buf, &children[..count]);
            if count <= 4 {
                assert!(res.is_ok());
            } else {
                assert_eq!(res, Err(XfsError::NoSpace));
            }
        }
    }
}
