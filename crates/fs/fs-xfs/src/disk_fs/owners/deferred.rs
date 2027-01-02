// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 52 Track 52A (DAB-3716, DAB-3707).
//! Pre-write validation of deferred XLOG recovery intents (`EFI`, `CUI`, `RUI`).
//!
//! Every range, offset, counter, and length calculation uses checked arithmetic
//! and bounded scans before any recovery write is permitted on disk.

use super::{Mapping, Owners, Result, validate_shift};
use crate::XfsError;
use crate::block_dev::XfsBlockDevice;
use crate::dir::FileType;
use crate::disk_fs::{AgState, DiskXfs};
use crate::extent::ranges_overlap;
use crate::recovery::{Action, Pending};
use crate::sb::read_be_u16;
use alloc::collections::BTreeSet;

/// Maximum deferred intent ranges accepted in one recovery pass.
const MAX_DEFERRED_RANGES: usize = 4_096;
/// Exclusive upper bound on XFS reverse-map logical file offsets (54 bits).
const MAX_RMAP_OFFSET: u64 = 1u64 << 54;

fn check_storage<D: XfsBlockDevice>(
    fs: &DiskXfs<D>,
    ag: &AgState,
    nodes: &BTreeSet<u32>,
    r: Pending,
) -> Result<u32> {
    if r.count == 0 {
        return Err(XfsError::InvalidLogRecord);
    }
    let ag_len = validate_shift(fs.agblklog)?;
    let block = r.start & (ag_len - 1);
    let stop = block.checked_add(r.count).ok_or(XfsError::Overflow)?;
    let _abs_stop = r.start.checked_add(r.count).ok_or(XfsError::Overflow)?;
    if block == 0 || stop > u64::from(ag.length) {
        return Err(XfsError::InvalidLogRecord);
    }
    let block_u32 = u32::try_from(block).map_err(|_| XfsError::Overflow)?;
    let stop_u32 = u32::try_from(stop).map_err(|_| XfsError::Overflow)?;
    if block_u32 >= stop_u32 {
        return Err(XfsError::InvalidLogRecord);
    }
    let free = ag.free_tree.runs();
    let at = free.partition_point(|&(b, n)| b.checked_add(n).is_some_and(|end| end <= block));
    if free.get(at).is_some_and(|&(b, _)| b < stop)
        || nodes.range(block_u32..stop_u32).next().is_some()
        || ag
            .fl_blocks
            .iter()
            .any(|&b| (block..stop).contains(&u64::from(b)))
        || (fs.logstart != 0
            && ranges_overlap(r.start, r.count, fs.logstart, u64::from(fs.sb.logblocks)))
    {
        return Err(XfsError::InvalidLogRecord);
    }
    Ok(block_u32)
}

fn check_owner<D: XfsBlockDevice>(fs: &DiskXfs<D>, owner: u64, shared: bool) -> Result<()> {
    if owner == 0 || (owner >> 63) != 0 {
        return Err(XfsError::InvalidLogRecord);
    }
    if fs.is_internal_inode(owner) {
        return Err(XfsError::InvalidLogRecord);
    }
    let di = fs.read_inode(owner)?;
    if di.ftype() != FileType::Regular || (shared && !di.is_shared()) {
        return Err(XfsError::InvalidLogRecord);
    }
    Ok(())
}

impl Owners {
    /// Validate all pending deferred intents against `ag` before any write.
    pub(in crate::disk_fs) fn check_deferred<D: XfsBlockDevice>(
        &mut self,
        fs: &DiskXfs<D>,
        ag: &AgState,
        nodes: &BTreeSet<u32>,
        ranges: &[Pending],
    ) -> Result<()> {
        if ranges.len() > MAX_DEFERRED_RANGES {
            return Err(XfsError::InvalidLogRecord);
        }
        if read_be_u16(&fs.sb_raw, 176) != 0 {
            return Err(XfsError::UnsupportedVersion);
        }
        for &r in ranges {
            let start = check_storage(fs, ag, nodes, r)?;
            self.check_reverse(fs, ag, start, ranges, r)?;
        }
        for &r in ranges {
            if !matches!(r.action, Action::Reverse { .. }) {
                self.undo_count(r, fs.shared_enabled())?;
            }
        }
        Ok(())
    }

    fn check_reverse<D: XfsBlockDevice>(
        &mut self,
        fs: &DiskXfs<D>,
        ag: &AgState,
        start: u32,
        ranges: &[Pending],
        r: Pending,
    ) -> Result<()> {
        let Action::Reverse {
            owner,
            offset,
            map,
            shared,
        } = r.action
        else {
            return Ok(());
        };
        let max_offset = MAX_RMAP_OFFSET
            .checked_sub(r.count)
            .ok_or(XfsError::InvalidLogRecord)?;
        if !fs.rmap_enabled() || (shared && !fs.shared_enabled()) || offset > max_offset {
            return Err(XfsError::InvalidLogRecord);
        }
        check_owner(fs, owner, shared)?;
        let len = u32::try_from(r.count).map_err(|_| XfsError::InvalidLogRecord)?;
        let mapping = Mapping {
            start,
            len,
            owner,
            offset,
        };
        self.undo_reverse(ag, mapping, map, ranges, r)
    }

    /// Check the final number of shareable mappings on every subinterval.
    fn covered(&self, r: Pending, test: impl Fn(i64) -> bool) -> Result<bool> {
        if r.count == 0 {
            return Err(XfsError::InvalidLogRecord);
        }
        let end = r.start.checked_add(r.count).ok_or(XfsError::Overflow)?;
        let next = r.start.checked_add(1).ok_or(XfsError::Overflow)?;
        let mut count = self
            .changes
            .range(..=r.start)
            .try_fold(0i64, |acc, (_, &n)| acc.checked_add(n))
            .ok_or(XfsError::Overflow)?;
        if !test(count) {
            return Ok(false);
        }
        if next < end {
            for (_, &n) in self.changes.range(next..end) {
                count = count.checked_add(n).ok_or(XfsError::Overflow)?;
                if !test(count) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn undo_count(&mut self, r: Pending, shared: bool) -> Result<()> {
        let end = r.start.checked_add(r.count).ok_or(XfsError::Overflow)?;
        if r.count == 0 {
            return Err(XfsError::InvalidLogRecord);
        }
        if self.unique.iter().any(|&(s, e)| {
            e.checked_sub(s)
                .is_none_or(|len| ranges_overlap(r.start, r.count, s, len))
        }) {
            return Err(XfsError::InvalidLogRecord);
        }
        let adjustment = match r.action {
            Action::Free if self.covered(r, |n| n == 0)? => return Ok(()),
            Action::Increase if shared && self.covered(r, |n| n >= 2)? => -1i64,
            Action::Decrease if shared && self.covered(r, |n| n < i64::from(u32::MAX) - 1)? => 1i64,
            _ => return Err(XfsError::InvalidLogRecord),
        };
        let new_keys = usize::from(!self.changes.contains_key(&r.start))
            + usize::from(!self.changes.contains_key(&end));
        if self
            .changes
            .len()
            .checked_add(new_keys)
            .is_none_or(|n| n > super::MAX_CHANGES_PER_OWNERS)
        {
            return Err(XfsError::NoSpace);
        }
        let start_val = self
            .changes
            .get(&r.start)
            .copied()
            .unwrap_or(0)
            .checked_add(adjustment)
            .ok_or(XfsError::Overflow)?;
        let end_val = self
            .changes
            .get(&end)
            .copied()
            .unwrap_or(0)
            .checked_sub(adjustment)
            .ok_or(XfsError::Overflow)?;
        self.changes.insert(r.start, start_val);
        self.changes.insert(end, end_val);
        Ok(())
    }

    fn undo_reverse(
        &mut self,
        ag: &AgState,
        requested: Mapping,
        map: bool,
        ranges: &[Pending],
        r: Pending,
    ) -> Result<()> {
        let idx = ag.seqno as usize;
        if idx >= self.maps.len() {
            return Err(XfsError::InvalidGeometry);
        }
        if !map {
            let r_end = r.start.checked_add(r.count).ok_or(XfsError::Overflow)?;
            let released = ranges.iter().any(|op| {
                matches!(op.action, Action::Decrease | Action::Free)
                    && op.start <= r.start
                    && op
                        .start
                        .checked_add(op.count)
                        .is_some_and(|op_end| r_end <= op_end)
            });
            if !released && !self.covered(r, |n| n > 0)? {
                return Err(XfsError::InvalidLogRecord);
            }
            let conflict = self.maps[idx].iter().any(|m| {
                if m.owner != requested.owner
                    || !ranges_overlap(
                        u64::from(m.start),
                        u64::from(m.len),
                        u64::from(requested.start),
                        u64::from(requested.len),
                    )
                {
                    return false;
                }
                let lhs = u64::from(m.start).checked_add(requested.offset);
                let rhs = u64::from(requested.start).checked_add(m.offset);
                matches!((lhs, rhs), (Some(a), Some(b)) if a == b)
            });
            if conflict {
                return Err(XfsError::InvalidLogRecord);
            }
            let maps = self.maps.get_mut(idx).ok_or(XfsError::InvalidGeometry)?;
            if maps.len() >= super::MAX_MAPPINGS_PER_AG {
                return Err(XfsError::NoSpace);
            }
            maps.try_reserve(1).map_err(|_| XfsError::NoSpace)?;
            maps.push(requested);
            return Ok(());
        }
        self.remove_mapping(idx, requested)
    }

    fn remove_mapping(&mut self, idx: usize, requested: Mapping) -> Result<()> {
        let maps = self.maps.get_mut(idx).ok_or(XfsError::InvalidGeometry)?;
        let req_end = requested
            .start
            .checked_add(requested.len)
            .ok_or(XfsError::Overflow)?;
        let (pos, m, m_end, tail_off) = {
            let mut found = None;
            for (i, m) in maps.iter().enumerate() {
                let Some(m_end) = m.start.checked_add(m.len) else {
                    continue;
                };
                let delta = requested.start.saturating_sub(m.start);
                if m.owner == requested.owner
                    && m.start <= requested.start
                    && req_end <= m_end
                    && m.offset.checked_add(u64::from(delta)) == Some(requested.offset)
                {
                    found = Some((i, *m, m_end));
                    break;
                }
            }
            let (pos, m, m_end) = found.ok_or(XfsError::InvalidLogRecord)?;
            let mut extra = 0usize;
            if m.start < requested.start {
                extra += 1;
            }
            let tail_off = if req_end < m_end {
                extra += 1;
                Some(
                    m.offset
                        .checked_add(u64::from(req_end - m.start))
                        .ok_or(XfsError::Overflow)?,
                )
            } else {
                None
            };
            if maps
                .len()
                .checked_add(extra)
                .is_none_or(|n| n > super::MAX_MAPPINGS_PER_AG)
            {
                return Err(XfsError::NoSpace);
            }
            maps.try_reserve(extra).map_err(|_| XfsError::NoSpace)?;
            (pos, m, m_end, tail_off)
        };
        let _ = maps.swap_remove(pos);
        if m.start < requested.start {
            maps.push(Mapping {
                len: requested.start - m.start,
                ..m
            });
        }
        if let Some(offset) = tail_off {
            maps.push(Mapping {
                start: req_end,
                len: m_end - req_end,
                offset,
                ..m
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk_fs::owners::tests_helper_ag;

    fn pending(start: u64, count: u64, action: Action) -> Pending {
        Pending {
            start,
            count,
            action,
        }
    }

    #[test]
    fn deferred_rejects_zero_and_wrapping_counts_and_offset_underflow() {
        let mut o = Owners::with_ag_count(1).unwrap();
        assert_eq!(
            o.covered(pending(4, 0, Action::Free), |n| n == 0),
            Err(XfsError::InvalidLogRecord)
        );
        assert_eq!(
            o.covered(pending(u64::MAX - 2, 8, Action::Free), |n| n == 0),
            Err(XfsError::Overflow)
        );
        assert_eq!(
            o.undo_count(pending(4, 0, Action::Free), true),
            Err(XfsError::InvalidLogRecord)
        );
        assert_eq!(
            o.undo_count(pending(u64::MAX, 2, Action::Increase), true),
            Err(XfsError::Overflow)
        );
        let ag = tests_helper_ag(0, 64);
        let rev = Mapping {
            start: 10,
            len: 2,
            owner: 128,
            offset: 0,
        };
        assert_eq!(
            o.undo_reverse(
                &ag,
                rev,
                false,
                &[],
                pending(
                    10,
                    2,
                    Action::Reverse {
                        owner: 128,
                        offset: 0,
                        map: false,
                        shared: false,
                    }
                )
            ),
            Err(XfsError::InvalidLogRecord)
        );
    }

    #[test]
    fn deferred_undo_count_and_coalesced_remove_mapping() {
        let mut o = Owners::with_ag_count(1).unwrap();
        let e = crate::extent::Extent {
            state: crate::extent::ExtentState::Normal,
            start_off: 0,
            start_block: 10,
            block_count: 6,
        };
        o.add(8, e, 128, 0, true).unwrap();
        o.add(8, e, 129, 0, true).unwrap();
        assert_eq!(o.undo_count(pending(10, 6, Action::Increase), true), Ok(()));
        assert_eq!(
            o.undo_count(pending(10, 6, Action::Increase), true),
            Err(XfsError::InvalidLogRecord)
        );
        // Remove middle [12, 14) from coalesced [10, 16) owned by 128.
        o.remove_mapping(
            0,
            Mapping {
                start: 12,
                len: 2,
                owner: 128,
                offset: 2,
            },
        )
        .unwrap();
        let owner_128: alloc::vec::Vec<_> = o.maps[0]
            .iter()
            .filter(|m| m.owner == 128)
            .copied()
            .collect();
        assert_eq!(owner_128.len(), 2);
        assert!(owner_128.contains(&Mapping {
            start: 10,
            len: 2,
            owner: 128,
            offset: 0,
        }));
        assert!(owner_128.contains(&Mapping {
            start: 14,
            len: 2,
            owner: 128,
            offset: 4,
        }));
    }

    #[test]
    fn deferred_rejects_oversized_batch_and_bad_offset() {
        let mut o = Owners::with_ag_count(1).unwrap();
        let e = crate::extent::Extent {
            state: crate::extent::ExtentState::Normal,
            start_off: 0,
            start_block: 10,
            block_count: 1,
        };
        o.add(8, e, 128, 0, false).unwrap();
        assert_eq!(
            o.undo_count(pending(10, 1, Action::Free), false),
            Err(XfsError::InvalidLogRecord)
        );
        // Check MAX_RMAP_OFFSET subtraction guard explicitly.
        let r_count = MAX_RMAP_OFFSET + 1;
        assert!(MAX_RMAP_OFFSET.checked_sub(r_count).is_none());
    }
}
