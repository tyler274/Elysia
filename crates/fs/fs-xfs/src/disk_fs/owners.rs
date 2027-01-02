//! Pure-safe extent ownership, refcount, and reverse-map ledger for XFS v5.
//!
//! This module implements the standalone interval, exclusivity, release,
//! refcount, reserved-block, and reverse-mapping math. `DiskXfs` and deferred
//! recovery integration wire into this ledger in Slice 8 (`DAB-3716`).

use super::{AgState, XFS_FIBT_CRC_MAGIC, XFS_IBT_CRC_MAGIC, XfsError};
use crate::btree::InobtRec;
use crate::extent::{Extent, ExtentState};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

mod deferred;

type Result<T> = core::result::Result<T, XfsError>;

/// On-disk `refcntbt` CRC magic (`"R3FC"`).
pub(super) const REF: u32 = 0x5233_4643;
/// On-disk `rmapbt` CRC magic (`"RMB3"`).
pub(super) const RMAP: u32 = 0x524d_4233;
/// Reverse-map synthetic owner for inode chunks (`XFS_RMAP_OWN_INODES`).
pub(super) const OWN_INODES: u64 = u64::MAX - 6;
/// Reverse-map synthetic owner for AG headers (`XFS_RMAP_OWN_FS`).
const OWN_FS: u64 = u64::MAX - 2;
/// Reverse-map synthetic owner for the internal log (`XFS_RMAP_OWN_LOG`).
const OWN_LOG: u64 = u64::MAX - 3;
/// Reverse-map synthetic owner for AG btrees and AGFL (`XFS_RMAP_OWN_AG`).
const OWN_AG: u64 = u64::MAX - 4;
/// Reverse-map synthetic owner for inode btrees (`XFS_RMAP_OWN_INOBT`).
const OWN_INOBT: u64 = u64::MAX - 5;
/// Reverse-map synthetic owner for the refcount btree (`XFS_RMAP_OWN_REFC`).
const OWN_REFC: u64 = u64::MAX - 7;

/// Reverse-map offset flag marking unwritten data extents.
pub(super) const UNWRITTEN: u64 = 1 << 61;
/// Reverse-map offset flag marking extent-map (`bmbt`) blocks.
pub(super) const BMBT: u64 = 1 << 62;
/// Reverse-map offset flag marking attribute-fork extents.
pub(super) const ATTR: u64 = 1 << 63;
/// Bitmask of all offset flag bits reserved in reverse-map records.
const OFFSET_FLAGS_MASK: u64 = UNWRITTEN | BMBT | ATTR;

/// Maximum AG count accepted by [`Owners::with_ag_count`].
pub(super) const MAX_AGS: usize = 4_096;
/// Maximum tracked mappings permitted per allocation group.
pub(super) const MAX_MAPPINGS_PER_AG: usize = 65_536;
/// Maximum boundary entries tracked in `Owners::changes`.
pub(super) const MAX_CHANGES_PER_OWNERS: usize = 131_072;
/// Maximum unique (unshared) ranges tracked in `Owners::unique`.
pub(super) const MAX_UNIQUE_PER_OWNERS: usize = 131_072;
/// Maximum reserved intervals accepted in [`Owners::check_reserved`].
const MAX_RESERVED_INTERVALS: usize = 131_072;
/// Maximum AG block bit shift (`Mapping::start`/`len` are `u32`).
pub(super) const MAX_SHIFT: u8 = 32;

/// One AG-local reverse-mapping record before coalescing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Mapping {
    pub(super) start: u32,
    pub(super) len: u32,
    pub(super) owner: u64,
    pub(super) offset: u64,
}

/// Sweep-line boundary delta combining shared, private, and released runs.
#[derive(Default, Clone, Copy, Debug, Eq, PartialEq)]
struct Delta {
    shared: i64,
    private: i64,
    removed: i64,
}

/// Per-filesystem ownership ledger across all allocation groups.
#[derive(Default)]
pub(super) struct Owners {
    changes: BTreeMap<u64, i64>,
    unique: Vec<(u64, u64)>,
    maps: Vec<Vec<Mapping>>,
}

impl Mapping {
    fn continues(&self, next: &Self) -> bool {
        if self.owner != next.owner || self.start.checked_add(self.len) != Some(next.start) {
            return false;
        }
        if (self.owner >> 63) != 0 || (self.offset & BMBT) != 0 {
            self.offset == next.offset
        } else {
            (self.offset & OFFSET_FLAGS_MASK) == (next.offset & OFFSET_FLAGS_MASK)
                && (self.offset & !OFFSET_FLAGS_MASK)
                    .checked_add(u64::from(self.len))
                    .is_some_and(|off| {
                        (off & OFFSET_FLAGS_MASK) == 0 && off == (next.offset & !OFFSET_FLAGS_MASK)
                    })
        }
    }
}

fn validate_shift(shift: u8) -> Result<u64> {
    if shift == 0 || shift > MAX_SHIFT {
        return Err(XfsError::InvalidGeometry);
    }
    Ok(1u64 << shift)
}

fn validate_add_extent(
    shift: u8,
    ag_count: usize,
    e: Extent,
    flags: u64,
) -> Result<(usize, u32, u64)> {
    if e.block_count == 0 {
        return Err(XfsError::InvalidGeometry);
    }
    if (flags & !OFFSET_FLAGS_MASK) != 0 || (e.start_off & OFFSET_FLAGS_MASK) != 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let count_u64 = u64::from(e.block_count);
    let last_off = e
        .start_off
        .checked_add(count_u64 - 1)
        .ok_or(XfsError::Overflow)?;
    if (last_off & OFFSET_FLAGS_MASK) != 0 {
        return Err(XfsError::InvalidGeometry);
    }
    let ag_len = validate_shift(shift)?;
    let ag = usize::try_from(e.start_block >> shift).map_err(|_| XfsError::InvalidGeometry)?;
    if ag >= ag_count {
        return Err(XfsError::InvalidGeometry);
    }
    let start = e.start_block & (ag_len - 1);
    let end = e
        .start_block
        .checked_add(count_u64)
        .ok_or(XfsError::Overflow)?;
    let rel_end = start.checked_add(count_u64).ok_or(XfsError::Overflow)?;
    if rel_end > ag_len {
        return Err(XfsError::InvalidGeometry);
    }
    let start_u32 = u32::try_from(start).map_err(|_| XfsError::InvalidGeometry)?;
    Ok((ag, start_u32, end))
}

fn encode_reverse_record(out: &mut Vec<u8>, r: Mapping) {
    out.extend_from_slice(&r.start.to_be_bytes());
    out.extend_from_slice(&r.len.to_be_bytes());
    out.extend_from_slice(&r.owner.to_be_bytes());
    out.extend_from_slice(&r.offset.to_be_bytes());
}

impl Owners {
    /// Allocate an empty ownership ledger bounded to `ag_count` allocation groups.
    pub(super) fn with_ag_count(ag_count: usize) -> Result<Self> {
        if ag_count == 0 || ag_count > MAX_AGS {
            return Err(XfsError::InvalidGeometry);
        }
        let mut maps = Vec::new();
        maps.try_reserve_exact(ag_count)
            .map_err(|_| XfsError::NoSpace)?;
        for _ in 0..ag_count {
            maps.push(Vec::new());
        }
        Ok(Self {
            changes: BTreeMap::new(),
            unique: Vec::new(),
            maps,
        })
    }

    /// Record one extent mapping with checked arithmetic and per-AG budgets.
    pub(super) fn add(
        &mut self,
        shift: u8,
        e: Extent,
        owner: u64,
        flags: u64,
        shared: bool,
    ) -> Result<()> {
        let (ag, start_u32, end) = validate_add_extent(shift, self.maps.len(), e, flags)?;
        let map = self.maps.get_mut(ag).ok_or(XfsError::InvalidGeometry)?;
        if map.len() >= MAX_MAPPINGS_PER_AG {
            return Err(XfsError::NoSpace);
        }
        if shared {
            let new_keys = usize::from(!self.changes.contains_key(&e.start_block))
                + usize::from(end != e.start_block && !self.changes.contains_key(&end));
            let next_len = self
                .changes
                .len()
                .checked_add(new_keys)
                .ok_or(XfsError::Overflow)?;
            if next_len > MAX_CHANGES_PER_OWNERS {
                return Err(XfsError::NoSpace);
            }
            let start_next = self
                .changes
                .get(&e.start_block)
                .copied()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or(XfsError::Overflow)?;
            let end_next = self
                .changes
                .get(&end)
                .copied()
                .unwrap_or(0)
                .checked_sub(1)
                .ok_or(XfsError::Overflow)?;
            map.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
            self.changes.insert(e.start_block, start_next);
            self.changes.insert(end, end_next);
        } else {
            if self.unique.len() >= MAX_UNIQUE_PER_OWNERS {
                return Err(XfsError::NoSpace);
            }
            map.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
            self.unique.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
            self.unique.push((e.start_block, end));
        }
        map.push(Mapping {
            start: start_u32,
            len: e.block_count,
            owner,
            offset: flags | e.start_off,
        });
        Ok(())
    }

    /// Record a metadata block run (always unshared).
    pub(super) fn add_metadata(
        &mut self,
        shift: u8,
        start_block: u64,
        block_count: u32,
        owner: u64,
        flags: u64,
    ) -> Result<()> {
        let extent = Extent {
            state: ExtentState::Normal,
            start_off: 0,
            start_block,
            block_count,
        };
        self.add(shift, extent, owner, flags, false)
    }

    /// Record the allocated halves of one 64-inode chunk from `inobt`.
    ///
    /// Expects classic 4 KiB block / 512 B inode geometry (`8` inodes per block,
    /// `4` blocks per 32-inode half).
    pub(super) fn add_chunk(&mut self, shift: u8, base: u64, chunk: InobtRec) -> Result<()> {
        self.add_chunk_for_geometry(shift, base, chunk, 4096, 512)
    }

    /// Record the allocated halves of one 64-inode chunk after explicitly
    /// validating `(blocksize, inodesize)` geometry (`#8710`).
    pub(super) fn add_chunk_for_geometry(
        &mut self,
        shift: u8,
        base: u64,
        chunk: InobtRec,
        blocksize: u32,
        inodesize: u16,
    ) -> Result<()> {
        if blocksize != 4096 || inodesize != 512 {
            return Err(XfsError::UnsupportedVersion);
        }
        let _ = validate_shift(shift)?;
        let chunk_off = u64::from(chunk.startino / 8);
        for half in 0u64..2 {
            match (chunk.holemask >> (half * 8)) & 0xff {
                0 => {
                    let start = base
                        .checked_add(chunk_off)
                        .and_then(|v| v.checked_add(half * 4))
                        .ok_or(XfsError::Overflow)?;
                    self.add_metadata(shift, start, 4, OWN_INODES, 0)?;
                }
                0xff => {}
                _ => return Err(XfsError::UnsupportedVersion),
            }
        }
        Ok(())
    }

    fn boundaries(&self) -> Result<BTreeMap<u64, Delta>> {
        let mut events = BTreeMap::<u64, Delta>::new();
        for (&p, &delta) in &self.changes {
            events.entry(p).or_default().shared = delta;
        }
        for &(start, end) in &self.unique {
            let s = events.entry(start).or_default();
            s.private = s.private.checked_add(1).ok_or(XfsError::Overflow)?;
            let e = events.entry(end).or_default();
            e.private = e.private.checked_sub(1).ok_or(XfsError::Overflow)?;
        }
        Ok(events)
    }

    /// Keep surviving references allocated even when several names disappear
    /// in the same transaction; never decrement storage more than once.
    pub(super) fn released(&self, freed: Vec<(u64, u64)>) -> Result<Vec<(u64, u64)>> {
        let mut events = self.boundaries()?;
        for (start, n) in freed {
            if n == 0 {
                return Err(XfsError::InvalidGeometry);
            }
            let end = start.checked_add(n).ok_or(XfsError::Overflow)?;
            let s = events.entry(start).or_default();
            s.removed = s.removed.checked_add(1).ok_or(XfsError::Overflow)?;
            let e = events.entry(end).or_default();
            e.removed = e.removed.checked_sub(1).ok_or(XfsError::Overflow)?;
        }
        let (mut active, mut removed, mut prev) = (0i64, 0i64, 0u64);
        let mut out = Vec::new();
        for (p, delta) in events {
            if removed > 0 && active == 0 && p > prev {
                let len = p.checked_sub(prev).ok_or(XfsError::Overflow)?;
                out.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
                out.push((prev, len));
            }
            active = active
                .checked_add(delta.shared)
                .and_then(|v| v.checked_add(delta.private))
                .ok_or(XfsError::Overflow)?;
            removed = removed
                .checked_add(delta.removed)
                .ok_or(XfsError::Overflow)?;
            prev = p;
        }
        Ok(out)
    }

    /// Encode big-endian `refcntbt` leaf records (`start`, `len`, `count > 1`)
    /// for allocation group `ag`.
    pub(super) fn refcounts(&self, shift: u8, ag: &AgState) -> Result<Vec<u8>> {
        let ag_len = validate_shift(shift)?;
        if u64::from(ag.length) > ag_len {
            return Err(XfsError::InvalidGeometry);
        }
        let base = u64::from(ag.seqno)
            .checked_shl(u32::from(shift))
            .ok_or(XfsError::Overflow)?;
        let last = base
            .checked_add(u64::from(ag.length))
            .ok_or(XfsError::Overflow)?;
        let mut records = Vec::new();
        let mut n = 0i64;
        let mut prev = base;
        for (&p, &d) in self
            .changes
            .range(..last)
            .chain(core::iter::once((&last, &0)))
        {
            if p < base {
                n = n.checked_add(d).ok_or(XfsError::Overflow)?;
                continue;
            }
            if d == 0 && p != last {
                continue;
            }
            if n > 1 && p > prev {
                let start = u32::try_from(prev.checked_sub(base).ok_or(XfsError::Overflow)?)
                    .map_err(|_| XfsError::Overflow)?;
                let len = u32::try_from(p.checked_sub(prev).ok_or(XfsError::Overflow)?)
                    .map_err(|_| XfsError::Overflow)?;
                let count = u32::try_from(n).map_err(|_| XfsError::Overflow)?;
                records.try_reserve(12).map_err(|_| XfsError::NoSpace)?;
                records.extend_from_slice(&start.to_be_bytes());
                records.extend_from_slice(&len.to_be_bytes());
                records.extend_from_slice(&count.to_be_bytes());
            }
            n = n.checked_add(d).ok_or(XfsError::Overflow)?;
            prev = p;
        }
        Ok(records)
    }

    /// Reject any unshared mapping overlapping another unshared or shared run.
    pub(super) fn check_exclusive(&self) -> Result<()> {
        let (mut shared, mut private) = (0i64, 0i64);
        for delta in self.boundaries()?.into_values() {
            shared = shared.checked_add(delta.shared).ok_or(XfsError::Overflow)?;
            private = private
                .checked_add(delta.private)
                .ok_or(XfsError::Overflow)?;
            if private > 1 || (private > 0 && shared > 0) {
                return Err(XfsError::ExtentOverlap);
            }
        }
        Ok(())
    }

    /// Reject metadata, free-space, and journal blocks claimed by any inode.
    /// Verifies disjointness of reserved intervals before binary search.
    pub(super) fn check_reserved(
        &self,
        ag: &AgState,
        log: Option<(u32, u32)>,
        nodes: &BTreeSet<u32>,
    ) -> Result<()> {
        let maps = self
            .maps
            .get(ag.seqno as usize)
            .ok_or(XfsError::InvalidGeometry)?;
        let free_runs = ag.free_tree.runs();
        let cap = free_runs
            .len()
            .checked_add(1)
            .and_then(|v| v.checked_add(nodes.len()))
            .and_then(|v| v.checked_add(ag.fl_blocks.len()))
            .and_then(|v| v.checked_add(usize::from(log.is_some())))
            .ok_or(XfsError::Overflow)?;
        if cap > MAX_RESERVED_INTERVALS {
            return Err(XfsError::NoSpace);
        }
        let mut reserved = Vec::new();
        reserved
            .try_reserve_exact(cap)
            .map_err(|_| XfsError::NoSpace)?;
        for &(b, n) in free_runs {
            if n == 0 {
                return Err(XfsError::InvalidGeometry);
            }
            reserved.push((b, n));
        }
        reserved.push((0, 1));
        reserved.extend(
            nodes
                .iter()
                .chain(&ag.fl_blocks)
                .map(|&b| (u64::from(b), 1)),
        );
        if let Some((b, n)) = log {
            if n == 0 {
                return Err(XfsError::InvalidGeometry);
            }
            reserved.push((u64::from(b), u64::from(n)));
        }
        reserved.sort_unstable();
        let ag_len = u64::from(ag.length);
        let mut end = 0u64;
        for &(start, n) in &reserved {
            let stop = start.checked_add(n).ok_or(XfsError::Overflow)?;
            if start < end || stop > ag_len {
                return Err(XfsError::ExtentOverlap);
            }
            end = stop;
        }
        for r in maps {
            let start = u64::from(r.start);
            let stop = start
                .checked_add(u64::from(r.len))
                .ok_or(XfsError::Overflow)?;
            let idx = reserved.partition_point(|&(b, n)| b.saturating_add(n) <= start);
            if stop > ag_len || reserved.get(idx).is_some_and(|&(b, _)| b < stop) {
                return Err(XfsError::ExtentOverlap);
            }
        }
        Ok(())
    }

    /// Build coalesced 24-byte big-endian `rmapbt` leaf records for `ag`.
    pub(super) fn reverse(
        &self,
        ag: &AgState,
        log: Option<(u32, u32)>,
        nodes: &[(u32, u32)],
    ) -> Result<Vec<u8>> {
        let maps = self
            .maps
            .get(ag.seqno as usize)
            .ok_or(XfsError::InvalidGeometry)?;
        let cap = maps
            .len()
            .checked_add(1)
            .and_then(|v| v.checked_add(usize::from(log.is_some())))
            .and_then(|v| v.checked_add(ag.fl_blocks.len()))
            .and_then(|v| v.checked_add(nodes.len()))
            .ok_or(XfsError::Overflow)?;
        if cap > MAX_RESERVED_INTERVALS {
            return Err(XfsError::NoSpace);
        }
        let mut list = Vec::new();
        list.try_reserve_exact(cap).map_err(|_| XfsError::NoSpace)?;
        list.extend_from_slice(maps);
        list.push(Mapping {
            start: 0,
            len: 1,
            owner: OWN_FS,
            offset: 0,
        });
        if let Some((start, n)) = log {
            if n == 0 {
                return Err(XfsError::InvalidGeometry);
            }
            list.push(Mapping {
                start,
                len: n,
                owner: OWN_LOG,
                offset: 0,
            });
        }
        for &b in &ag.fl_blocks {
            list.push(Mapping {
                start: b,
                len: 1,
                owner: OWN_AG,
                offset: 0,
            });
        }
        for &(b, kind) in nodes {
            let owner = match kind {
                XFS_IBT_CRC_MAGIC | XFS_FIBT_CRC_MAGIC => OWN_INOBT,
                REF => OWN_REFC,
                _ => OWN_AG,
            };
            list.push(Mapping {
                start: b,
                len: 1,
                owner,
                offset: 0,
            });
        }
        Self::encode_reverse(list)
    }

    fn encode_reverse(mut list: Vec<Mapping>) -> Result<Vec<u8>> {
        for r in &list {
            if r.len == 0 {
                return Err(XfsError::InvalidGeometry);
            }
            let _ = r.start.checked_add(r.len).ok_or(XfsError::Overflow)?;
        }
        list.sort_unstable_by_key(|r| (r.owner, r.offset & OFFSET_FLAGS_MASK, r.start, r.offset));
        let mut merged = Vec::<Mapping>::new();
        merged
            .try_reserve_exact(list.len())
            .map_err(|_| XfsError::NoSpace)?;
        for r in list {
            if let Some(last) = merged.last_mut()
                && last.continues(&r)
            {
                last.len = last.len.checked_add(r.len).ok_or(XfsError::Overflow)?;
            } else {
                merged.push(r);
            }
        }
        merged.sort_unstable_by_key(|r| (r.start, r.owner, r.offset & !UNWRITTEN));
        let byte_len = merged.len().checked_mul(24).ok_or(XfsError::Overflow)?;
        let mut out = Vec::new();
        out.try_reserve_exact(byte_len)
            .map_err(|_| XfsError::NoSpace)?;
        for r in merged {
            encode_reverse_record(&mut out, r);
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(super) fn tests_helper_ag(seqno: u32, length: u32) -> AgState {
    AgState {
        seqno,
        length,
        bnoroot: 0,
        cntroot: 0,
        bnolevel: 0,
        cntlevel: 0,
        flfirst: 0,
        fllast: 0,
        flcount: 0,
        fl_blocks: Vec::new(),
        free_tree: crate::extent::FreeExtentTree::new(0, 0),
        inobt_root: 0,
        inobt_level: 0,
        finobt_root: 0,
        finobt_level: 0,
        inobt_recs: Vec::new(),
        icount: 0,
        ifree: 0,
        newino: 0,
        dirino: 0,
        btreeblks: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::extent::FreeExtentTree;

    fn test_ag(seqno: u32, length: u32) -> AgState {
        AgState {
            seqno,
            length,
            bnoroot: 0,
            cntroot: 0,
            bnolevel: 0,
            cntlevel: 0,
            flfirst: 0,
            fllast: 0,
            flcount: 0,
            fl_blocks: Vec::new(),
            free_tree: FreeExtentTree::new(0, 0),
            inobt_root: 0,
            inobt_level: 0,
            finobt_root: 0,
            finobt_level: 0,
            inobt_recs: Vec::new(),
            icount: 0,
            ifree: 0,
            newino: 0,
            dirino: 0,
            btreeblks: 0,
        }
    }

    fn ext(start_block: u64, block_count: u32, start_off: u64) -> Extent {
        Extent {
            state: ExtentState::Normal,
            start_off,
            start_block,
            block_count,
        }
    }

    #[test]
    fn add_rejects_zero_count_bad_shift_cross_ag_and_overflow() {
        assert_eq!(
            Owners::with_ag_count(0).err(),
            Some(XfsError::InvalidGeometry)
        );
        assert_eq!(
            Owners::with_ag_count(MAX_AGS + 1).err(),
            Some(XfsError::InvalidGeometry)
        );
        let mut o = Owners::with_ag_count(2).unwrap();
        assert_eq!(
            o.add(8, ext(10, 0, 0), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            o.add(0, ext(1, 1, 0), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            o.add(33, ext(1, 1, 0), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            o.add(8, ext(250, 10, 0), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            o.add(8, ext(u64::MAX, 2, 0), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            o.add(8, ext(10, 1, ATTR), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
        // Logical offset range crossing into reserved offset flag bits.
        assert_eq!(
            o.add(8, ext(10, 2, UNWRITTEN - 1), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            o.add(8, ext(10, 1, 0), 128, 1, false),
            Err(XfsError::InvalidGeometry)
        );
        // Out-of-range AG index.
        assert_eq!(
            o.add(8, ext(512, 1, 0), 128, 0, false),
            Err(XfsError::InvalidGeometry)
        );
    }

    #[test]
    fn exclusivity_and_refcounts_and_released() {
        let mut o = Owners::with_ag_count(1).unwrap();
        o.add(8, ext(10, 6, 0), 128, 0, true).unwrap();
        o.add(8, ext(12, 4, 0), 129, 0, true).unwrap();
        o.add(8, ext(20, 3, 0), 130, 0, false).unwrap();
        o.check_exclusive().unwrap();

        let ag = test_ag(0, 64);
        let rc = o.refcounts(8, &ag).unwrap();
        assert_eq!(rc.len(), 12);
        assert_eq!(u32::from_be_bytes([rc[0], rc[1], rc[2], rc[3]]), 12);
        assert_eq!(u32::from_be_bytes([rc[4], rc[5], rc[6], rc[7]]), 4);
        assert_eq!(u32::from_be_bytes([rc[8], rc[9], rc[10], rc[11]]), 2);

        // Surviving shared blocks stay allocated; unreferenced range released once.
        let freed = o.released(alloc::vec![(12, 4), (30, 2), (30, 2)]).unwrap();
        assert_eq!(freed, alloc::vec![(30, 2)]);
        assert_eq!(
            o.released(alloc::vec![(30, 0)]),
            Err(XfsError::InvalidGeometry)
        );
        assert_eq!(
            o.released(alloc::vec![(u64::MAX, 2)]),
            Err(XfsError::Overflow)
        );

        // Private overlapping shared is rejected.
        o.add(8, ext(11, 2, 0), 131, 0, false).unwrap();
        assert_eq!(o.check_exclusive(), Err(XfsError::ExtentOverlap));
    }

    #[test]
    fn refcounts_closes_run_ending_at_ag_length() {
        let mut o = Owners::with_ag_count(1).unwrap();
        o.add(8, ext(60, 4, 0), 128, 0, true).unwrap();
        o.add(8, ext(60, 4, 0), 129, 0, true).unwrap();
        let ag = test_ag(0, 64);
        let rc = o.refcounts(8, &ag).unwrap();
        assert_eq!(rc.len(), 12);
        assert_eq!(u32::from_be_bytes([rc[0], rc[1], rc[2], rc[3]]), 60);
        assert_eq!(u32::from_be_bytes([rc[4], rc[5], rc[6], rc[7]]), 4);
        assert_eq!(u32::from_be_bytes([rc[8], rc[9], rc[10], rc[11]]), 2);
    }

    #[test]
    fn check_reserved_and_reverse_coalescing() {
        let mut ag = test_ag(0, 64);
        ag.fl_blocks = alloc::vec![4];
        ag.free_tree = FreeExtentTree::new(40, 8);
        let mut nodes = BTreeSet::new();
        nodes.insert(5);

        let mut o = Owners::with_ag_count(1).unwrap();
        o.add(8, ext(10, 2, 0), 128, 0, false).unwrap();
        o.add(8, ext(12, 3, 2), 128, 0, false).unwrap();
        o.check_reserved(&ag, Some((20, 4)), &nodes).unwrap();
        assert_eq!(
            o.check_reserved(&ag, Some((20, 0)), &nodes),
            Err(XfsError::InvalidGeometry)
        );
        // Out-of-bounds AG seqno fails closed.
        let bad_ag = test_ag(1, 64);
        assert_eq!(
            o.check_reserved(&bad_ag, None, &nodes),
            Err(XfsError::InvalidGeometry)
        );

        let rmap = o
            .reverse(&ag, Some((20, 4)), &[(5, XFS_IBT_CRC_MAGIC), (6, REF)])
            .unwrap();
        // Records: (0,1,FS), (4,1,AG), (5,1,INOBT), (6,1,REFC), (10,5,128), (20,4,LOG).
        assert_eq!(REF, u32::from_be_bytes(*b"R3FC"));
        assert_eq!(RMAP, u32::from_be_bytes(*b"RMB3"));
        assert_eq!(rmap.len(), 6 * 24);
        let rec4 = &rmap[4 * 24..5 * 24];
        assert_eq!(u32::from_be_bytes([rec4[0], rec4[1], rec4[2], rec4[3]]), 10);
        assert_eq!(u32::from_be_bytes([rec4[4], rec4[5], rec4[6], rec4[7]]), 5);

        // Claiming a free block must fail with ExtentOverlap.
        o.add(8, ext(42, 1, 0), 129, 0, false).unwrap();
        assert_eq!(
            o.check_reserved(&ag, Some((20, 4)), &nodes),
            Err(XfsError::ExtentOverlap)
        );
    }

    #[test]
    fn add_chunk_maps_full_halves_and_rejects_partial_holemask() {
        let mut o = Owners::with_ag_count(1).unwrap();
        let rec = InobtRec {
            startino: 64,
            holemask: 0xff00,
            count: 32,
            freecount: 32,
            free_bitmap: u64::MAX,
        };
        o.add_chunk(8, 0, rec).unwrap();
        assert_eq!(o.maps[0].len(), 1);
        assert_eq!(o.maps[0][0].start, 8);
        assert_eq!(o.maps[0][0].len, 4);
        assert_eq!(o.maps[0][0].owner, OWN_INODES);

        let sparse = InobtRec {
            holemask: 0x0f00,
            ..rec
        };
        assert_eq!(o.add_chunk(8, 0, sparse), Err(XfsError::UnsupportedVersion));
    }

    #[cfg(not(miri))]
    #[test]
    fn add_enforces_per_ag_mapping_budget() {
        let mut o = Owners::with_ag_count(1).unwrap();
        for i in 0..MAX_MAPPINGS_PER_AG {
            o.add_metadata(20, i as u64, 1, 100 + i as u64, 0).unwrap();
        }
        assert_eq!(
            o.add_metadata(20, MAX_MAPPINGS_PER_AG as u64, 1, 999_999, 0),
            Err(XfsError::NoSpace)
        );
    }

    #[test]
    fn add_chunk_for_geometry_rejects_non_classic_sizes() {
        let mut o = Owners::with_ag_count(1).unwrap();
        let rec = InobtRec {
            startino: 64,
            holemask: 0,
            count: 64,
            freecount: 64,
            free_bitmap: u64::MAX,
        };
        assert_eq!(
            o.add_chunk_for_geometry(8, 0, rec, 8192, 512),
            Err(XfsError::UnsupportedVersion)
        );
        assert_eq!(
            o.add_chunk_for_geometry(8, 0, rec, 4096, 256),
            Err(XfsError::UnsupportedVersion)
        );
        assert_eq!(o.add_chunk_for_geometry(8, 0, rec, 4096, 512), Ok(()));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_owners_add_rejects_zero_count_and_overflow() {
        let shift: u8 = kani::any();
        let start_block: u64 = kani::any();
        let block_count: u32 = kani::any();
        let start_off: u64 = kani::any();
        let flags: u64 = kani::any();
        let res = validate_add_extent(
            shift,
            2,
            Extent {
                state: ExtentState::Normal,
                start_off,
                start_block,
                block_count,
            },
            flags,
        );
        let max_off_ok = block_count != 0
            && start_off
                .checked_add(u64::from(block_count - 1))
                .is_some_and(|last| (last & OFFSET_FLAGS_MASK) == 0);
        if block_count == 0
            || (flags & !OFFSET_FLAGS_MASK) != 0
            || (start_off & OFFSET_FLAGS_MASK) != 0
            || !max_off_ok
            || shift == 0
            || shift > MAX_SHIFT
            || (start_block >> shift) >= 2
        {
            assert_eq!(res, Err(XfsError::InvalidGeometry));
        } else if let Ok((ag, start_u32, end)) = res {
            let ag_len = 1u64 << shift;
            assert!(ag < 2);
            assert!(u64::from(start_u32) + u64::from(block_count) <= ag_len);
            assert_eq!(end, start_block + u64::from(block_count));
        } else if start_block.checked_add(u64::from(block_count)).is_none() {
            assert_eq!(res, Err(XfsError::Overflow));
        }
    }

    #[kani::proof]
    fn kani_mapping_continues_no_overflow() {
        let a = Mapping {
            start: kani::any(),
            len: kani::any(),
            owner: kani::any(),
            offset: kani::any(),
        };
        let b = Mapping {
            start: kani::any(),
            len: kani::any(),
            owner: kani::any(),
            offset: kani::any(),
        };
        if a.continues(&b) {
            assert_eq!(a.owner, b.owner);
            assert_eq!(a.start.checked_add(a.len), Some(b.start));
            if (a.owner >> 63) != 0 || (a.offset & BMBT) != 0 {
                assert_eq!(a.offset, b.offset);
            } else {
                assert_eq!(a.offset & OFFSET_FLAGS_MASK, b.offset & OFFSET_FLAGS_MASK);
                assert_eq!(
                    (a.offset & !OFFSET_FLAGS_MASK).checked_add(u64::from(a.len)),
                    Some(b.offset & !OFFSET_FLAGS_MASK)
                );
                assert_eq!(
                    ((a.offset & !OFFSET_FLAGS_MASK) + u64::from(a.len)) & OFFSET_FLAGS_MASK,
                    0
                );
            }
        }
    }
}
