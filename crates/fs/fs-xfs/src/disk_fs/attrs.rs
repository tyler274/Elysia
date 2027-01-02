// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 51 Track 51B (DAB-3714, DAB-3707).
//! Native 4 KiB v5 extended attributes. One optional DA3 node indexes linked leaves.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use super::*;
use crate::dir2::xfs_da_hashname;
use crate::xattr::{
    XFS_ATTR_MAX_NAME_LEN, XFS_ATTR_ROOT, XFS_ATTR_SECURE, decode_attr_sf, encode_attr_sf,
    format_xattr_name,
};

type Result<T> = core::result::Result<T, XfsError>;
type Attrs = BTreeMap<String, Vec<u8>>;

const BS: usize = 4096;
const REMOTE_HDR: usize = 56;
const REMOTE: usize = BS - REMOTE_HDR;
const NODE: u16 = 0x3ebe;
const LEAF: u16 = 0x3bee;
const LEAF_HDR: usize = 80;
const MAX_LEAVES: usize = (BS - 64) / 8;
const MAX_BLOCKS: u32 = 4096;
const MAX_VALUE_LEN: usize = 65_536;
const MAX_ATTR_ENTRIES: usize = 4096;
/// Aggregate decoded key+value cap across one attribute tree (16 MiB).
/// Fits a full 4096-block extent (240 * 65536 + 13 * 4040 = 15,781,160 bytes)
/// while bounding total heap allocation.
const MAX_TOTAL_ATTR_BYTES: usize = 16 * 1024 * 1024;
const ATTR_LOCAL: u8 = 0x01;
const ATTR_NS_MASK: u8 = XFS_ATTR_ROOT | XFS_ATTR_SECURE;
const ATTR_FLAGS_MASK: u8 = ATTR_LOCAL | ATTR_NS_MASK;

fn align4(len: usize) -> Result<usize> {
    len.checked_add(3).map(|n| n & !3).ok_or(XfsError::Overflow)
}

fn align_forkoff(len: usize) -> Result<usize> {
    let unit = FORKOFF_UNIT - 1;
    len.checked_add(unit)
        .map(|n| n & !unit)
        .ok_or(XfsError::Overflow)
}

fn try_vec_with_capacity<T>(cap: usize) -> Result<Vec<T>> {
    let mut v = Vec::new();
    v.try_reserve_exact(cap).map_err(|_| XfsError::NoSpace)?;
    Ok(v)
}

fn try_zeroed_vec(len: usize) -> Result<Vec<u8>> {
    let mut v = try_vec_with_capacity(len)?;
    v.resize(len, 0);
    Ok(v)
}

fn try_clone_slice(src: &[u8]) -> Result<Vec<u8>> {
    let mut v = try_vec_with_capacity(src.len())?;
    v.extend_from_slice(src);
    Ok(v)
}

fn blank_block() -> Result<Vec<u8>> {
    try_zeroed_vec(BS)
}

const fn validate_attr_flags(flags: u8) -> Result<bool> {
    if (flags & !ATTR_FLAGS_MASK) != 0 {
        return Err(XfsError::UnsupportedVersion);
    }
    if (flags & ATTR_NS_MASK) == ATTR_NS_MASK {
        return Err(XfsError::InvalidName);
    }
    Ok((flags & ATTR_LOCAL) != 0)
}

/// Byte-granularity occupancy mask for a 4 KiB attribute leaf block.
///
/// Tracks header/index bytes and every claimed entry header/payload so
/// overlapping local payloads or aliased entry headers are rejected.
struct LeafByteMask {
    words: [u64; BS / 64],
}

impl LeafByteMask {
    const fn new() -> Self {
        Self {
            words: [0; BS / 64],
        }
    }

    const fn word_mask(
        word: usize,
        first_word: usize,
        last_word: usize,
        start: usize,
        end: usize,
    ) -> u64 {
        let lo = if word == first_word { start & 63 } else { 0 };
        let hi = if word == last_word {
            (end - 1) & 63
        } else {
            63
        };
        let width = hi - lo + 1;
        if width == 64 {
            u64::MAX
        } else {
            ((1u64 << width) - 1) << lo
        }
    }

    /// Claims `[start, start + len)` if in bounds and completely unclaimed.
    fn claim(&mut self, start: usize, len: usize) -> Result<()> {
        if start > BS {
            return Err(XfsError::InvalidGeometry);
        }
        if len == 0 {
            return Ok(());
        }
        let end = start.checked_add(len).ok_or(XfsError::Overflow)?;
        if end > BS {
            return Err(XfsError::InvalidGeometry);
        }
        let first_word = start >> 6;
        let last_word = (end - 1) >> 6;
        for (word, slot) in self
            .words
            .iter()
            .enumerate()
            .take(last_word + 1)
            .skip(first_word)
        {
            if (slot & Self::word_mask(word, first_word, last_word, start, end)) != 0 {
                return Err(XfsError::InvalidGeometry);
            }
        }
        for (word, slot) in self
            .words
            .iter_mut()
            .enumerate()
            .take(last_word + 1)
            .skip(first_word)
        {
            *slot |= Self::word_mask(word, first_word, last_word, start, end);
        }
        Ok(())
    }
}

/// Tracks aggregate decoded entry count and payload bytes across one attr tree.
struct AttrBudget {
    entries: usize,
    bytes: usize,
}

impl AttrBudget {
    const fn new() -> Self {
        Self {
            entries: 0,
            bytes: 0,
        }
    }

    fn charge(&mut self, add_entries: usize, add_bytes: usize) -> Result<()> {
        let next_entries = self
            .entries
            .checked_add(add_entries)
            .ok_or(XfsError::Overflow)?;
        let next_bytes = self
            .bytes
            .checked_add(add_bytes)
            .ok_or(XfsError::Overflow)?;
        if next_entries > MAX_ATTR_ENTRIES || next_bytes > MAX_TOTAL_ATTR_BYTES {
            return Err(XfsError::NoSpace);
        }
        self.entries = next_entries;
        self.bytes = next_bytes;
        Ok(())
    }
}

fn check_header(b: &[u8], uuid: [u8; 16], ino: u64, off: u64) -> Result<()> {
    if b.len() != BS
        || !xfs_check_crc(b, 12)
        || b[32..48] != uuid
        || read_be_u64(b, 16) != off / 512
        || read_be_u64(b, 48) != ino
    {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(())
}

fn header(b: &mut [u8], magic: u16, uuid: [u8; 16], ino: u64, off: u64) {
    b[8..10].copy_from_slice(&magic.to_be_bytes());
    b[16..24].copy_from_slice(&(off / 512).to_be_bytes());
    b[32..48].copy_from_slice(&uuid);
    b[48..56].copy_from_slice(&ino.to_be_bytes());
    xfs_write_crc(b, 12);
}

// Payload length includes the legacy on-disk alignment of remote entries.
fn entry_len(name: &[u8], value: &[u8]) -> Result<(bool, usize)> {
    let len = 3usize
        .checked_add(name.len())
        .and_then(|n| n.checked_add(value.len()))
        .ok_or(XfsError::Overflow)?;
    if len < BS * 3 / 4 {
        Ok((true, len))
    } else {
        let remote_len = 11usize.checked_add(name.len()).ok_or(XfsError::Overflow)?;
        Ok((false, remote_len))
    }
}

type Entry<'a> = (u32, u8, &'a [u8], &'a Vec<u8>);

fn split_leaves(entries: &[Entry<'_>]) -> Result<Vec<Range<usize>>> {
    let mut groups = Vec::new();
    let mut start = 0usize;
    let mut used = LEAF_HDR;
    for (i, (_, _, name, value)) in entries.iter().enumerate() {
        let (_, raw_len) = entry_len(name, value)?;
        let aligned = align4(raw_len)?;
        let bytes = 8usize.checked_add(aligned).ok_or(XfsError::Overflow)?;
        if bytes > BS - LEAF_HDR {
            return Err(XfsError::NoSpace);
        }
        let next_used = used.checked_add(bytes).ok_or(XfsError::Overflow)?;
        if next_used > BS {
            groups.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
            groups.push(start..i);
            if groups.len() >= MAX_LEAVES {
                return Err(XfsError::NoSpace);
            }
            start = i;
            used = LEAF_HDR;
        }
        used = used.checked_add(bytes).ok_or(XfsError::Overflow)?;
    }
    groups.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
    groups.push(start..entries.len());
    Ok(groups)
}

impl RawDinode {
    pub(super) fn attr_mapping(&self) -> Result<Option<Extent>> {
        if self.anextents == 0 {
            return Ok(None);
        }
        if self.anextents != 1 || self.aformat != 2 || self.afork.len() < 16 {
            return Err(XfsError::UnsupportedVersion);
        }
        let raw: [u8; 16] = self
            .afork
            .get(..16)
            .and_then(|s| s.first_chunk().copied())
            .ok_or(XfsError::BufferTooShort)?;
        let e = Extent::decode(raw)?;
        if e.state != ExtentState::Normal || e.start_off != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(Some(e))
    }

    pub(super) fn attr_blocks(&self) -> Result<u64> {
        Ok(self.attr_mapping()?.map_or(0, |e| u64::from(e.block_count)))
    }
}

// The index grows upwards from the leaf header, the payloads downwards
// from the end of the block. The two regions can touch but never overlap.
fn leaf_entry_offset(count: usize) -> Result<usize> {
    count
        .checked_mul(8)
        .and_then(|n| n.checked_add(LEAF_HDR))
        .ok_or(XfsError::Overflow)
}

struct AttrReader<'a, D: XfsBlockDevice> {
    fs: &'a DiskXfs<D>,
    ino: u64,
    ext: Extent,
    used: BTreeSet<u32>,
    last_hash: Option<u32>,
    budget: AttrBudget,
    attrs: Attrs,
}

impl<D: XfsBlockDevice> AttrReader<'_, D> {
    // All blocks in the fork, including the root and remote chunks, have
    // disjoint roles. Claim each once before doing any I/O to its address.
    fn read_block(&mut self, n: u32, buf: &mut [u8]) -> Result<u64> {
        if n >= self.ext.block_count || !self.used.insert(n) {
            return Err(XfsError::InvalidGeometry);
        }
        let fsbno = self
            .ext
            .start_block
            .checked_add(u64::from(n))
            .ok_or(XfsError::Overflow)?;
        let off = fsbno_to_byte(fsbno, self.fs.agblklog, self.fs.sb.agblocks, BS as u64)?;
        self.fs.dev.read_bytes(off, buf)?;
        Ok(off)
    }

    fn read_da(&mut self, n: u32, buf: &mut [u8]) -> Result<()> {
        let off = self.read_block(n, buf)?;
        check_header(buf, self.fs.meta_uuid, self.ino, off)
    }

    fn read_tree(mut self) -> Result<Attrs> {
        let mut root = blank_block()?;
        self.read_da(0, &mut root)?;
        if read_be_u64(&root, 0) != 0 {
            return Err(XfsError::InvalidGeometry);
        }
        match read_be_u16(&root, 8) {
            LEAF => {
                self.decode_leaf(&root)?;
            }
            NODE if read_be_u16(&root, 58) == 1 => self.decode_node(&root)?,
            _ => return Err(XfsError::UnsupportedVersion),
        }
        if self.used.len() != self.ext.block_count as usize {
            return Err(XfsError::UnsupportedVersion);
        }
        Ok(self.attrs)
    }

    fn decode_node(&mut self, root: &[u8]) -> Result<()> {
        let count = usize::from(read_be_u16(root, 56));
        if !(1..=MAX_LEAVES).contains(&count) {
            return Err(XfsError::InvalidGeometry);
        }
        let rec_end = count
            .checked_mul(8)
            .and_then(|n| n.checked_add(64))
            .ok_or(XfsError::Overflow)?;
        let rec_bytes = root.get(64..rec_end).ok_or(XfsError::InvalidGeometry)?;
        let (records, _) = rec_bytes.as_chunks::<8>();
        let mut records = records.iter().peekable();
        let mut prev = 0;
        let mut leaf = blank_block()?;
        while let Some(record) = records.next() {
            let child = read_be_u32(record, 4);
            let next = records.peek().map_or(0, |r| read_be_u32(*r, 4));
            self.read_da(child, &mut leaf)?;
            if read_be_u16(&leaf, 8) != LEAF
                || read_be_u32(&leaf, 0) != next
                || read_be_u32(&leaf, 4) != prev
            {
                return Err(XfsError::InvalidGeometry);
            }
            if self.decode_leaf(&leaf)? != Some(read_be_u32(record, 0)) {
                return Err(XfsError::InvalidGeometry);
            }
            prev = child;
        }
        Ok(())
    }

    fn decode_leaf(&mut self, b: &[u8]) -> Result<Option<u32>> {
        if b.len() != BS {
            return Err(XfsError::InvalidGeometry);
        }
        let end = leaf_entry_offset(usize::from(read_be_u16(b, 56)))?;
        let index = b.get(LEAF_HDR..end).ok_or(XfsError::InvalidGeometry)?;
        let mut mask = LeafByteMask::new();
        mask.claim(0, end)?;
        let mut high = None;
        let (slots, _) = index.as_chunks::<8>();
        for slot in slots {
            let hash = read_be_u32(slot, 0);
            if self.last_hash.is_some_and(|h| h > hash) {
                return Err(XfsError::InvalidGeometry);
            }
            let (key, val) = self.decode_entry(b, slot, hash, end, &mut mask)?;
            if self.attrs.insert(key, val).is_some() {
                return Err(XfsError::InvalidName);
            }
            self.last_hash = Some(hash);
            high = Some(hash);
        }
        Ok(high)
    }

    fn decode_entry(
        &mut self,
        b: &[u8],
        slot: &[u8],
        hash: u32,
        end: usize,
        mask: &mut LeafByteMask,
    ) -> Result<(String, Vec<u8>)> {
        let at = usize::from(read_be_u16(slot, 4));
        let flags = slot[6];
        let local = validate_attr_flags(flags)?;
        if at < end {
            return Err(XfsError::UnsupportedVersion);
        }
        let hdr_len = if local { 3usize } else { 9usize };
        let payload = at.checked_add(hdr_len).ok_or(XfsError::Overflow)?;
        let size = usize::from(*b.get(payload - 1).ok_or(XfsError::InvalidGeometry)?);
        let (name, data) = b
            .get(payload..)
            .ok_or(XfsError::InvalidGeometry)?
            .split_at_checked(size)
            .ok_or(XfsError::InvalidName)?;
        let key = decode_key(flags, hash, name)?;
        if self.attrs.contains_key(&key) {
            return Err(XfsError::InvalidName);
        }
        let value = if local {
            let len = usize::from(read_be_u16(b, at));
            let total_len = hdr_len
                .checked_add(size)
                .and_then(|n| n.checked_add(len))
                .ok_or(XfsError::Overflow)?;
            mask.claim(at, total_len)?;
            let charged = key.len().checked_add(len).ok_or(XfsError::Overflow)?;
            self.budget.charge(1, charged)?;
            let slice = data.get(..len).ok_or(XfsError::InvalidGeometry)?;
            try_clone_slice(slice)?
        } else {
            let total_len = hdr_len.checked_add(size).ok_or(XfsError::Overflow)?;
            mask.claim(at, total_len)?;
            let first = read_be_u32(b, at);
            let len = read_be_u32(b, at + 4) as usize;
            if !(1..=MAX_VALUE_LEN).contains(&len) {
                return Err(XfsError::InvalidGeometry);
            }
            let charged = key.len().checked_add(len).ok_or(XfsError::Overflow)?;
            self.budget.charge(1, charged)?;
            self.read_remote(first, len)?
        };
        Ok((key, value))
    }

    fn read_remote(&mut self, first: u32, len: usize) -> Result<Vec<u8>> {
        if !(1..=MAX_VALUE_LEN).contains(&len) {
            return Err(XfsError::InvalidGeometry);
        }
        let mut value = try_vec_with_capacity(len)?;
        let mut raw = blank_block()?;
        for i in 0..len.div_ceil(REMOTE) {
            let idx = u32::try_from(i).map_err(|_| XfsError::Overflow)?;
            let index = first.checked_add(idx).ok_or(XfsError::Overflow)?;
            let pos = self.read_block(index, &mut raw)?;
            let remaining = len.checked_sub(value.len()).ok_or(XfsError::Overflow)?;
            let bytes = REMOTE.min(remaining);
            self.check_remote_header(&raw, pos, value.len(), bytes)?;
            let data = raw
                .get(REMOTE_HDR..REMOTE_HDR + bytes)
                .ok_or(XfsError::InvalidGeometry)?;
            value.extend_from_slice(data);
        }
        Ok(value)
    }

    fn check_remote_header(&self, raw: &[u8], pos: u64, offset: usize, bytes: usize) -> Result<()> {
        if raw.len() != BS
            || &raw[..4] != b"XARM"
            || !xfs_check_crc(raw, 12)
            || raw[16..32] != self.fs.meta_uuid
            || read_be_u64(raw, 32) != self.ino
            || read_be_u64(raw, 40) != pos / 512
            || read_be_u32(raw, 4) as usize != offset
            || read_be_u32(raw, 8) as usize != bytes
        {
            return Err(XfsError::InvalidGeometry);
        }
        Ok(())
    }
}

fn decode_key(flags: u8, hash: u32, name: &[u8]) -> Result<String> {
    let _ = validate_attr_flags(flags)?;
    if name.is_empty()
        || name.len() > XFS_ATTR_MAX_NAME_LEN
        || name.contains(&0)
        || xfs_da_hashname(name) != hash
    {
        return Err(XfsError::InvalidName);
    }
    let bare = core::str::from_utf8(name).map_err(|_| XfsError::InvalidName)?;
    Ok(format_xattr_name(flags & ATTR_NS_MASK, bare))
}

impl<D: XfsBlockDevice> DiskXfs<D> {
    pub(super) fn read_attrs(&self, di: &RawDinode) -> Result<Attrs> {
        if di.forkoff == 0 {
            return Ok(Attrs::new());
        }
        if di.aformat == 1 {
            return decode_attr_sf(&di.afork);
        }
        let Some(ext) = di.attr_mapping()? else {
            return Ok(Attrs::new());
        };
        if self.sb.blocksize != BS as u32 || ext.block_count > MAX_BLOCKS {
            return Err(XfsError::UnsupportedVersion);
        }
        AttrReader {
            fs: self,
            ino: di.ino,
            ext,
            used: BTreeSet::new(),
            last_hash: None,
            budget: AttrBudget::new(),
            attrs: Attrs::new(),
        }
        .read_tree()
    }

    pub(super) fn release_attr_mapping(&mut self, di: &mut RawDinode) -> Result<()> {
        if let Some(old) = di.attr_mapping()? {
            self.free_blocks_fsbno(old.start_block, u64::from(old.block_count))?;
            di.nblocks = di
                .nblocks
                .checked_sub(u64::from(old.block_count))
                .ok_or(XfsError::ConservationViolation)?;
        }
        di.anextents = 0;
        Ok(())
    }

    pub(super) fn store_attrs(&mut self, di: &mut RawDinode, map: &Attrs) -> Result<()> {
        self.release_attr_mapping(di)?;
        if di.try_inline_attrs(map)? {
            return Ok(());
        }
        let attrs = sorted_entries(map)?;
        let ext = self.write_attr_blocks(di.ino, PackedAttrs::pack(&attrs)?)?;
        di.nblocks = di
            .nblocks
            .checked_add(u64::from(ext.block_count))
            .ok_or(XfsError::Overflow)?;
        di.aformat = 2;
        di.anextents = 1;
        di.afork = ext.encode()?.to_vec();
        Ok(())
    }

    fn write_attr_blocks(&mut self, ino: u64, packed: PackedAttrs<'_>) -> Result<Extent> {
        let total = packed.block_count()?;
        let (block, _) = self.alloc_blocks_any_ag(self.ino_to_ag(ino)?, total)?;
        let base = fsbno_to_byte(block, self.agblklog, self.sb.agblocks, BS as u64)?;
        let meta_blocks = packed.blocks.len();
        for (i, (part, chunk)) in packed.remote.into_iter().enumerate() {
            let blk_off = i.checked_add(meta_blocks).ok_or(XfsError::Overflow)?;
            let byte_off = (blk_off as u64)
                .checked_mul(BS as u64)
                .ok_or(XfsError::Overflow)?;
            let off = base.checked_add(byte_off).ok_or(XfsError::Overflow)?;
            let chunk_off = part.checked_mul(REMOTE).ok_or(XfsError::Overflow)?;
            let chunk_off_u32 = u32::try_from(chunk_off).map_err(|_| XfsError::Overflow)?;
            let chunk_len_u32 = u32::try_from(chunk.len()).map_err(|_| XfsError::Overflow)?;
            let mut raw = blank_block()?;
            raw[..4].copy_from_slice(b"XARM");
            raw[4..8].copy_from_slice(&chunk_off_u32.to_be_bytes());
            raw[8..12].copy_from_slice(&chunk_len_u32.to_be_bytes());
            raw[16..32].copy_from_slice(&self.meta_uuid);
            raw[32..40].copy_from_slice(&ino.to_be_bytes());
            raw[40..48].copy_from_slice(&(off / 512).to_be_bytes());
            raw[48..REMOTE_HDR].fill(255);
            raw[REMOTE_HDR..REMOTE_HDR + chunk.len()].copy_from_slice(chunk);
            xfs_write_crc(&mut raw, 12);
            self.dev.write_bytes(off, &raw)?;
        }
        for (i, (magic, mut bytes)) in packed.blocks.into_iter().enumerate() {
            let byte_off = (i as u64)
                .checked_mul(BS as u64)
                .ok_or(XfsError::Overflow)?;
            let off = base.checked_add(byte_off).ok_or(XfsError::Overflow)?;
            header(&mut bytes, magic, self.meta_uuid, ino, off);
            self.dev.write_bytes(off, &bytes)?;
        }
        let block_count = u32::try_from(total).map_err(|_| XfsError::Overflow)?;
        Ok(Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block: block,
            block_count,
        })
    }
}

impl RawDinode {
    fn reserve_attr_fork(&mut self) -> Result<usize> {
        let data = if self.forkoff != 0 {
            usize::from(self.forkoff)
                .checked_mul(FORKOFF_UNIT)
                .ok_or(XfsError::Overflow)?
        } else {
            if self.format == 3 {
                return Err(XfsError::NoSpace);
            }
            align_forkoff(used_dfork_len(self).max(64))?
        };
        // Always leave room for a single extent record if shortform overflows.
        if data > DINODE_V3_LITERAL_SIZE - 16 {
            return Err(XfsError::NoSpace);
        }
        self.forkoff = u8::try_from(data / FORKOFF_UNIT).map_err(|_| XfsError::Overflow)?;
        self.dfork.truncate(data);
        DINODE_V3_LITERAL_SIZE
            .checked_sub(data)
            .ok_or(XfsError::NoSpace)
    }

    fn try_inline_attrs(&mut self, map: &Attrs) -> Result<bool> {
        if map.is_empty() {
            if self.format == 3 {
                // Growing a btree data fork would change the root pointer layout.
                self.reserve_attr_fork()?;
            } else {
                self.forkoff = 0;
            }
            self.aformat = 2;
            self.afork.clear();
            return Ok(true);
        }
        let capacity = self.reserve_attr_fork()?;
        if let Ok(sf) = encode_attr_sf(map, capacity) {
            self.afork = sf;
            self.aformat = 1;
            return Ok(true);
        }
        Ok(false)
    }
}

fn sorted_entries(map: &Attrs) -> Result<Vec<Entry<'_>>> {
    let mut attrs = try_vec_with_capacity(map.len())?;
    let mut budget = AttrBudget::new();
    for (key, value) in map {
        let (flags, bare) = split_xattr_name(key)?;
        let _ = validate_attr_flags(flags)?;
        if value.len() > MAX_VALUE_LEN {
            return Err(XfsError::NoSpace);
        }
        let charged = key
            .len()
            .checked_add(value.len())
            .ok_or(XfsError::Overflow)?;
        budget.charge(1, charged)?;
        attrs.push((
            xfs_da_hashname(bare.as_bytes()),
            flags,
            bare.as_bytes(),
            value,
        ));
    }
    attrs.sort_by_key(|e| e.0);
    Ok(attrs)
}

struct PackedAttrs<'a> {
    blocks: Vec<(u16, Vec<u8>)>,
    remote: Vec<(usize, &'a [u8])>,
}

impl<'a> PackedAttrs<'a> {
    fn pack(attrs: &[Entry<'a>]) -> Result<Self> {
        let groups = split_leaves(attrs)?;
        let indexed = groups.len() > 1;
        let metadata = groups
            .len()
            .checked_add(usize::from(indexed))
            .ok_or(XfsError::Overflow)?;
        let mut blocks = try_vec_with_capacity(metadata)?;
        if indexed {
            let mut node = blank_block()?;
            let group_count = u16::try_from(groups.len()).map_err(|_| XfsError::NoSpace)?;
            node[56..58].copy_from_slice(&group_count.to_be_bytes());
            node[58..60].copy_from_slice(&1u16.to_be_bytes());
            for (i, range) in groups.iter().enumerate() {
                let at = i
                    .checked_mul(8)
                    .and_then(|n| n.checked_add(64))
                    .ok_or(XfsError::Overflow)?;
                let child = u32::try_from(i.checked_add(1).ok_or(XfsError::Overflow)?)
                    .map_err(|_| XfsError::NoSpace)?;
                node[at..at + 4].copy_from_slice(&attrs[range.end - 1].0.to_be_bytes());
                node[at + 4..at + 8].copy_from_slice(&child.to_be_bytes());
            }
            blocks.push((NODE, node));
        }
        let mut remote = Vec::new();
        for range in groups {
            let n = blocks.len();
            let mut leaf = pack_leaf(&attrs[range], metadata, &mut remote)?;
            if n > 0 {
                let next_idx = n.checked_add(1).ok_or(XfsError::Overflow)?;
                let next = if next_idx < metadata {
                    u32::try_from(next_idx).map_err(|_| XfsError::NoSpace)?
                } else {
                    0
                };
                let prev = u32::try_from(n - 1).map_err(|_| XfsError::NoSpace)?;
                leaf[..4].copy_from_slice(&next.to_be_bytes());
                leaf[4..8].copy_from_slice(&prev.to_be_bytes());
            }
            blocks.push((LEAF, leaf));
        }
        Ok(Self { blocks, remote })
    }

    fn block_count(&self) -> Result<u64> {
        let total = self
            .blocks
            .len()
            .checked_add(self.remote.len())
            .ok_or(XfsError::Overflow)? as u64;
        if total > u64::from(MAX_BLOCKS) {
            return Err(XfsError::NoSpace);
        }
        Ok(total)
    }
}

fn pack_leaf<'a>(
    attrs: &[Entry<'a>],
    metadata: usize,
    remote: &mut Vec<(usize, &'a [u8])>,
) -> Result<Vec<u8>> {
    let mut b = blank_block()?;
    let index_end = leaf_entry_offset(attrs.len())?;
    let mut end = BS;
    for (n, (hash, flags, name, value)) in attrs.iter().enumerate() {
        let (local, len) = entry_len(name, value)?;
        let aligned = align4(len)?;
        end = end
            .checked_sub(aligned)
            .filter(|&v| v >= index_end)
            .ok_or(XfsError::NoSpace)?;
        let pos = leaf_entry_offset(n)?;
        let end_u16 = u16::try_from(end).map_err(|_| XfsError::NoSpace)?;
        let name_u8 = u8::try_from(name.len()).map_err(|_| XfsError::InvalidName)?;
        b[pos..pos + 4].copy_from_slice(&hash.to_be_bytes());
        b[pos + 4..pos + 6].copy_from_slice(&end_u16.to_be_bytes());
        b[pos + 6] = flags | u8::from(local);
        if local {
            let val_u16 = u16::try_from(value.len()).map_err(|_| XfsError::NoSpace)?;
            b[end..end + 2].copy_from_slice(&val_u16.to_be_bytes());
            b[end + 2] = name_u8;
            b[end + 3..end + 3 + name.len()].copy_from_slice(name);
            b[end + 3 + name.len()..end + len].copy_from_slice(value);
        } else {
            let first = u32::try_from(
                remote
                    .len()
                    .checked_add(metadata)
                    .ok_or(XfsError::Overflow)?,
            )
            .map_err(|_| XfsError::NoSpace)?;
            let val_u32 = u32::try_from(value.len()).map_err(|_| XfsError::NoSpace)?;
            b[end..end + 4].copy_from_slice(&first.to_be_bytes());
            b[end + 4..end + 8].copy_from_slice(&val_u32.to_be_bytes());
            b[end + 8] = name_u8;
            b[end + 9..end + 9 + name.len()].copy_from_slice(name);
            let chunk_count = value.len().div_ceil(REMOTE);
            remote
                .try_reserve(chunk_count)
                .map_err(|_| XfsError::NoSpace)?;
            remote.extend(value.chunks(REMOTE).enumerate());
        }
    }
    for (off, n) in [
        (56, attrs.len()),
        (58, BS - end),
        (60, end),
        (64, index_end),
        (66, end - index_end),
    ] {
        let val = u16::try_from(n).map_err(|_| XfsError::NoSpace)?;
        b[off..off + 2].copy_from_slice(&val.to_be_bytes());
    }
    Ok(b)
}

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_leaf_byte_mask_rejects_overlap() {
        let mut mask = LeafByteMask::new();
        let s1: u16 = kani::any();
        let l1: u16 = kani::any();
        let s2: u16 = kani::any();
        let l2: u16 = kani::any();
        let start1 = usize::from(s1 & 4095);
        let len1 = usize::from(l1 & 127);
        let start2 = usize::from(s2 & 4095);
        let len2 = usize::from(l2 & 127);
        if mask.claim(start1, len1).is_ok() && mask.claim(start2, len2).is_ok() {
            let end1 = start1 + len1;
            let end2 = start2 + len2;
            assert!(end1 <= BS);
            assert!(end2 <= BS);
            assert!(len1 == 0 || len2 == 0 || end1 <= start2 || end2 <= start1);
        }
    }

    #[kani::proof]
    fn kani_validate_attr_flags_exclusive_namespace() {
        let flags: u8 = kani::any();
        match validate_attr_flags(flags) {
            Ok(local) => {
                assert_eq!(flags & !ATTR_FLAGS_MASK, 0);
                assert_ne!(flags & ATTR_NS_MASK, ATTR_NS_MASK);
                assert_eq!(local, (flags & ATTR_LOCAL) != 0);
            }
            Err(XfsError::UnsupportedVersion) => assert_ne!(flags & !ATTR_FLAGS_MASK, 0),
            Err(XfsError::InvalidName) => {
                assert_eq!(flags & !ATTR_FLAGS_MASK, 0);
                assert_eq!(flags & ATTR_NS_MASK, ATTR_NS_MASK);
            }
            Err(_) => panic!("unexpected error variant"),
        }
    }

    #[kani::proof]
    fn kani_attr_budget_never_exceeds_caps() {
        let mut b = AttrBudget {
            entries: kani::any(),
            bytes: kani::any(),
        };
        let init_e = b.entries;
        let init_b = b.bytes;
        let add_e: usize = kani::any();
        let add_b: usize = kani::any();
        if b.charge(add_e, add_b).is_ok() {
            assert!(b.entries <= MAX_ATTR_ENTRIES);
            assert!(b.bytes <= MAX_TOTAL_ATTR_BYTES);
            assert_eq!(b.entries.checked_sub(add_e), Some(init_e));
            assert_eq!(b.bytes.checked_sub(add_b), Some(init_b));
        }
    }
}
