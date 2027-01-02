// SPDX-License-Identifier: MIT
// Adapted from lamxfs f7b48b88d46bafb9cf07a3c54fe398fd21c6de2b (src/log.rs).
// Copyright (c) 2025-2026 Lamco Development LLC. See LICENSE-MIT.
//! The internal log as the volume left it: where its head and tail are, and the
//! records between them.
//!
//! Every 512-byte basic block of the log carries the cycle (pass over the ring)
//! it was written in, so the head is where the cycle number steps back. The last
//! record header before the head says where the tail is: the oldest record whose
//! changes may not have reached their home blocks. A log whose last record is a
//! lone unmount record ending at the head is clean and needs nothing replayed;
//! anything else is dirty, and [`super::replay`] applies the records from the
//! tail to the head in memory.
//!
//! A crash can tear the last records Linux was writing. As Linux does, a CRC
//! mismatch or a missing header among the last eight records before the head
//! cuts the log there, and the same fault further back refuses the volume.

use alloc::vec::Vec;

use super::{BlockRead, Result, Superblock, be, crc};
use crate::XfsError as Error;

/// Log basic block: the unit of log addressing and of cycle stamping.
const BBSIZE: usize = 512;
const BBSHIFT: u32 = 9;
/// Word 0 of a record header block. Data blocks carry their cycle number in
/// word 0 instead, so a block starting with this value is a header.
const HEADER_MAGIC: u32 = 0xFEED_BABE;
/// `h_version` bit for v2 logs, whose large records need extra header blocks.
const VERSION_2: u32 = 2;
/// Bytes of record data whose cycle words one header block can hold.
const HEADER_CYCLE_SIZE: u32 = 32 * 1024;
/// `oh_flags` bit on the single operation of an unmount record.
const UNMOUNT_TRANS: u8 = 0x20;
/// The largest record: 256 KiB of data (stripe padding included in `h_len`)
/// plus its eight header blocks. A header further back than this from the head
/// can't belong to the last record.
const MAX_RECORD_BBS: u64 = (256 * 1024 / BBSIZE as u64) + 8;
const MAX_RECORD_DATA: u32 = 256 * 1024;
/// The most live log replay takes on. Every record between the tail and the
/// head is held in memory, so a larger span refuses the volume rather than
/// exhausting memory.
const MAX_LIVE_LOG_BYTES: u64 = 128 * 1024 * 1024;
/// How many records before the head Linux checks for a torn write.
const TORN_WINDOW: usize = 8;
/// Bytes of the record header the CRC covers (the rest of its block is zero).
const HEADER_CRC_BYTES: usize = 328;
/// Bytes of an extension header block the CRC covers: its cycle and the 64
/// cycle words it holds.
const EXT_HEADER_CRC_BYTES: usize = 260;
/// Body blocks whose cycle words one header block holds.
const CYCLE_WORDS_PER_HEADER: u64 = 64;
/// `h_fmt` of a log written by a little-endian host, whose host-order items
/// replay reads as little-endian.
pub(super) const FMT_LINUX_LE: u32 = 1;

// xlog_rec_header field offsets.
mod rec {
    pub(super) const MAGICNO: usize = 0;
    pub(super) const CYCLE: usize = 4;
    pub(super) const VERSION: usize = 8;
    pub(super) const LEN: usize = 12;
    pub(super) const LSN: usize = 16;
    pub(super) const TAIL_LSN: usize = 24;
    pub(super) const CRC: usize = 32;
    pub(super) const NUM_LOGOPS: usize = 40;
    pub(super) const CYCLE_DATA: usize = 44;
    pub(super) const FMT: usize = 300;
    pub(super) const FS_UUID: usize = 304;
    pub(super) const SIZE: usize = 320;
}

// xlog_op_header field offset.
const OP_FLAGS: usize = 9;

fn next_cycle_value(cycle: u32) -> Result<u32> {
    let mut next = cycle.checked_add(1).ok_or_else(refuse)?;
    if next == HEADER_MAGIC {
        next = next.checked_add(1).ok_or_else(refuse)?;
    }
    Ok(next)
}

/// The internal log as a ring of basic blocks.
pub(super) struct Log {
    base: u64,
    pub(super) bbnum: u64,
}

impl Log {
    pub(super) fn new(sb: &Superblock) -> Result<Self> {
        let blocklog = u32::from(sb.blocklog);
        if blocklog < BBSHIFT || blocklog > 16 {
            return Err(Error::InvalidGeometry);
        }
        let shift = blocklog - BBSHIFT;
        let bbnum = u64::from(sb.logblocks)
            .checked_shl(shift)
            .ok_or(Error::InvalidGeometry)?;
        if bbnum < 2 {
            return Err(Error::InvalidGeometry);
        }
        let len_bytes = bbnum.checked_shl(BBSHIFT).ok_or(Error::Overflow)?;
        if len_bytes > super::MAX_SCAN_LOG_BYTES {
            return Err(Error::InvalidGeometry);
        }
        // A log start outside the AGs maps to u64::MAX, so this refuses it.
        let base = sb.fsblock_byte_offset(sb.logstart);
        base.checked_add(len_bytes).ok_or(Error::InvalidGeometry)?;
        Ok(Log { base, bbnum })
    }

    fn read_bb<R: BlockRead>(&self, reader: &mut R, blk: u64) -> Result<[u8; BBSIZE]> {
        let offset = self
            .base
            .checked_add(blk << BBSHIFT)
            .ok_or(Error::InvalidGeometry)?;
        let mut bb = [0u8; BBSIZE];
        reader
            .read_at(offset, &mut bb)
            .map_err(|_| Error::InvalidGeometry)?;
        Ok(bb)
    }

    /// The cycle a block was written in. A header block keeps its cycle in
    /// `h_cycle`, since word 0 holds the magic (`xlog_get_cycle`).
    fn block_cycle(bb: &[u8; BBSIZE]) -> u32 {
        let word0 = be::u32_at(bb, rec::MAGICNO).unwrap_or(0);
        if word0 == HEADER_MAGIC {
            be::u32_at(bb, rec::CYCLE).unwrap_or(0)
        } else {
            word0
        }
    }

    fn cycle<R: BlockRead>(&self, reader: &mut R, blk: u64) -> Result<u32> {
        Ok(Self::block_cycle(&self.read_bb(reader, blk)?))
    }

    fn wrap(&self, blk: u64) -> u64 {
        blk % self.bbnum
    }

    /// Blocks from `from` forward to `to` around the ring.
    fn distance(&self, from: u64, to: u64) -> u64 {
        (to + self.bbnum - from) % self.bbnum
    }

    /// The first block in `first..=last` written in `cycle`, given that `last`
    /// was and `first` wasn't (`xlog_find_cycle_start`).
    fn cycle_start<R: BlockRead>(
        &self,
        reader: &mut R,
        mut first: u64,
        mut last: u64,
        cycle: u32,
    ) -> Result<u64> {
        let mut mid = first + (last - first) / 2;
        while mid != first && mid != last {
            if self.cycle(reader, mid)? == cycle {
                last = mid;
            } else {
                first = mid;
            }
            mid = first + (last - first) / 2;
        }
        Ok(last)
    }

    /// The block the next log write would go to, or `None` for a log that was
    /// never written (all zero), which the kernel also treats as clean.
    fn head<R: BlockRead>(&self, reader: &mut R) -> Result<Option<Head>> {
        let last_blk = self.bbnum - 1;
        let first_block = self.read_bb(reader, 0)?;
        let first = Self::block_cycle(&first_block);
        if first == 0 {
            if first_block != [0; BBSIZE] {
                return Err(refuse());
            }
            // Verify every remaining block is also zero so a partially zeroed
            // dirty log cannot mount silently as clean.
            for blk in 1..self.bbnum {
                if self.read_bb(reader, blk)? != [0; BBSIZE] {
                    return Err(refuse());
                }
            }
            return Ok(None);
        }
        let last = self.cycle(reader, last_blk)?;
        if first == last {
            // The whole log is one cycle, so the head sits at block 0.
            return Ok(Some(Head::At(0)));
        }
        // On the first pass, the head is the first block still zero. After
        // wrapping, the previous cycle must immediately precede the current one.
        if last != 0 && !successive_cycles(last, first) {
            return Ok(Some(Head::Inconsistent));
        }
        let head = self.cycle_start(reader, 0, last_blk, last)?;
        Ok(Some(Head::At(head)))
    }

    /// The record whose header is at `blk`, with the cycle-stamped first word
    /// of each body block restored, or `None` when `blk` holds no header.
    pub(super) fn record<R: BlockRead>(
        &self,
        reader: &mut R,
        blk: u64,
        sb: &Superblock,
    ) -> Result<Option<Record>> {
        let header = self.read_bb(reader, blk)?;
        let field = |off| be::u32_at(&header, off).unwrap_or(0);
        if field(rec::MAGICNO) != HEADER_MAGIC {
            return Ok(None);
        }
        let layout = RecordLayout::decode(&header, blk, self.bbnum, &sb.uuid)?;
        let (body, computed, cycle_ok) = self.read_body(reader, &layout, &header)?;
        let stored = u32::from_le_bytes(be::bytes(&header, rec::CRC).ok_or_else(refuse)?);
        let mut record = Record {
            lsn: be::u64_at(&header, rec::LSN).unwrap_or(0),
            tail_lsn: be::u64_at(&header, rec::TAIL_LSN).unwrap_or(0),
            num_ops: field(rec::NUM_LOGOPS),
            fmt: field(rec::FMT),
            body,
            crc_ok: computed == stored && cycle_ok,
            start: blk,
            next: self.wrap(blk + layout.headers + layout.blocks),
        };
        // mkfs writes the first unmount without a checksum.
        if cycle_ok && stored == 0 && record.lsn == 1 << 32 && record.is_unmount() {
            record.crc_ok = true;
        }
        Ok(Some(record))
    }

    fn expected_stamp_cycle(&self, start: u64, start_cycle: u32, blk_idx: u64) -> Result<u32> {
        if blk_idx < start {
            next_cycle_value(start_cycle)
        } else {
            Ok(start_cycle)
        }
    }

    fn read_body<R: BlockRead>(
        &self,
        reader: &mut R,
        layout: &RecordLayout,
        header: &[u8; BBSIZE],
    ) -> Result<(Vec<u8>, u32, bool)> {
        let mut digest = crc::digest();
        digest.update(&header[..rec::CRC]);
        digest.update(&[0u8; 4]);
        digest.update(&header[rec::CRC + 4..HEADER_CRC_BYTES]);
        let mut cycle_ok = true;
        // Only the extension headers needed by the body participate in the CRC.
        let covered = layout.blocks.div_ceil(CYCLE_WORDS_PER_HEADER);
        let mut words = header[rec::CYCLE_DATA..rec::FMT].to_vec();
        for j in 1..layout.headers {
            let ext_blk = self.wrap(layout.start + j);
            let ext = self.read_bb(reader, ext_blk)?;
            let expected = self.expected_stamp_cycle(layout.start, layout.cycle, ext_blk)?;
            if be::u32_at(&ext, 0) != Some(expected) {
                cycle_ok = false;
            }
            if j < covered {
                digest.update(&ext[..EXT_HEADER_CRC_BYTES]);
            }
            words.extend_from_slice(&ext[4..EXT_HEADER_CRC_BYTES]);
        }
        let body_len = (layout.blocks as usize)
            .checked_mul(BBSIZE)
            .ok_or_else(refuse)?;
        let mut body = Vec::new();
        body.try_reserve_exact(body_len)
            .map_err(|_| Error::NoSpace)?;
        body.resize(body_len, 0);
        let first = layout.start + layout.headers;
        for (i, chunk) in body.as_chunks_mut::<BBSIZE>().0.iter_mut().enumerate() {
            let body_blk = self.wrap(first + i as u64);
            *chunk = self.read_bb(reader, body_blk)?;
            let expected = self.expected_stamp_cycle(layout.start, layout.cycle, body_blk)?;
            if be::u32_at(chunk, 0) != Some(expected) {
                cycle_ok = false;
            }
        }
        // Validate the stamped bytes before restoring each original first word.
        digest.update(&body[..layout.len]);
        let mut words = words.as_chunks::<4>().0.iter();
        for chunk in body.as_chunks_mut::<BBSIZE>().0 {
            chunk[..4].copy_from_slice(words.next().ok_or_else(refuse)?);
        }
        body.truncate(layout.len);
        Ok((body, digest.finalize(), cycle_ok))
    }
}

fn successive_cycles(previous: u32, current: u32) -> bool {
    previous.wrapping_add(1) == current
        || (previous == HEADER_MAGIC - 1 && current == HEADER_MAGIC + 1)
}

struct RecordLayout {
    start: u64,
    cycle: u32,
    headers: u64,
    blocks: u64,
    len: usize,
}

impl RecordLayout {
    fn decode(header: &[u8; BBSIZE], start: u64, capacity: u64, uuid: &[u8; 16]) -> Result<Self> {
        let field = |off| be::u32_at(header, off).unwrap_or(0);
        let cycle = field(rec::CYCLE);
        if cycle == 0
            || field(rec::LSN) != cycle
            || u64::from(field(rec::LSN + 4)) != start
            || header[rec::FS_UUID..rec::FS_UUID + 16] != *uuid
        {
            return Err(refuse());
        }
        let (version, len, size) = (field(rec::VERSION), field(rec::LEN), field(rec::SIZE));
        if version != VERSION_2 || !(1..=MAX_RECORD_DATA).contains(&len) || size > MAX_RECORD_DATA {
            return Err(refuse());
        }
        let headers = header_blocks(version, size);
        let blocks = u64::from(len).div_ceil(BBSIZE as u64);
        if headers + blocks >= capacity {
            return Err(refuse());
        }
        Ok(Self {
            start,
            cycle,
            headers,
            blocks,
            len: len as usize,
        })
    }
}

/// Header blocks of a record: one, or for a v2 log whose in-core buffers are
/// larger than 32 KiB, one per 32 KiB of record data.
fn header_blocks(version: u32, size: u32) -> u64 {
    if version & VERSION_2 != 0 && size > HEADER_CYCLE_SIZE {
        u64::from(size.div_ceil(HEADER_CYCLE_SIZE))
    } else {
        1
    }
}

enum Head {
    At(u64),
    Inconsistent,
}

/// One log record, its body restored to the bytes Linux wrote.
pub(super) struct Record {
    pub(super) lsn: u64,
    pub(super) tail_lsn: u64,
    pub(super) num_ops: u32,
    /// The byte order of the host that wrote the record's items.
    pub(super) fmt: u32,
    pub(super) body: Vec<u8>,
    crc_ok: bool,
    /// Where the header is, and the block after the record.
    start: u64,
    next: u64,
}

impl Record {
    /// A lone unmount operation: what a clean unmount writes last.
    pub(super) fn is_unmount(&self) -> bool {
        self.num_ops == 1
            && self.body.len() >= 20
            && self.body[8] == 0xaa
            && self.body[OP_FLAGS] == UNMOUNT_TRANS
            && matches!(be::u32_at(&self.body, 4), Some(0 | 8))
            && matches!(&self.body[12..14], [0x6e, 0x55] | [0x55, 0x6e])
    }
}

/// What the log needs before the volume can be read.
pub(super) enum LogState {
    /// Nothing to replay.
    Clean,
    /// Replay these records, tail first.
    Dirty(Vec<Record>),
}

/// Only discard a torn last record if the replacement checkpoint covers
/// it completely and the scanner found exactly the same cut. Earlier damage
/// or a larger torn record requires a separate recovery tool.
pub(super) fn cursor<R: BlockRead>(
    reader: &mut R,
    sb: &Superblock,
) -> Result<(super::write::Cursor, bool, super::replay::Deferred)> {
    let log = Log::new(sb)?;
    let Some(Head::At(mut head)) = log.head(reader)? else {
        return Err(refuse());
    };
    let (last, cut) = log.checkpoint_record(reader, sb, &mut head)?;
    let position = log.resume_position(&last, head, cut)?;
    let work = if last.is_unmount() {
        super::replay::Deferred::default()
    } else {
        log.pending_work(reader, sb, last.tail_lsn, head)?
    };
    Ok((position, last.is_unmount() && cut.is_none(), work))
}

impl Log {
    fn checkpoint_record<R: BlockRead>(
        &self,
        reader: &mut R,
        sb: &Superblock,
        head: &mut u64,
    ) -> Result<(Record, Option<u64>)> {
        let last = self.last_before(reader, *head, sb)?;
        if last.crc_ok || last.next != *head || self.distance(last.start, *head) != 2 {
            return Ok((last, None));
        }
        if self.read_range(reader, sb, last.tail_lsn, *head)?.err() != Some(last.start) {
            return Err(refuse());
        }
        *head = last.start;
        Ok((self.last_before(reader, *head, sb)?, Some(last.lsn)))
    }

    fn resume_position(
        &self,
        last: &Record,
        head: u64,
        cut: Option<u64>,
    ) -> Result<super::write::Cursor> {
        if last.next != head || !last.crc_ok || (last.fmt != FMT_LINUX_LE && !last.is_unmount()) {
            return Err(refuse());
        }
        let cycle = last.next_cycle(head)?;
        if cut.is_some_and(|lsn| lsn != ((u64::from(cycle) << 32) | head)) {
            return Err(refuse());
        }
        Ok(super::write::Cursor {
            previous: last.start as u32,
            cycle,
            block: head as u32,
            capacity: u32::try_from(self.bbnum).map_err(|_| refuse())?,
        })
    }

    fn pending_work<R: BlockRead>(
        &self,
        reader: &mut R,
        sb: &Superblock,
        tail: u64,
        head: u64,
    ) -> Result<super::replay::Deferred> {
        let records = self
            .read_range(reader, sb, tail, head)?
            .map_err(|_| refuse())?;
        if records.first().map(|r| r.lsn) != Some(tail) {
            return Err(refuse());
        }
        let mut work = super::replay::deferred(&records)?;
        work.tail = tail;
        work.live = self.distance(tail & 0xffff_ffff, head);
        if work.live + 2 >= self.bbnum {
            return Err(refuse());
        }
        Ok(work)
    }
}

impl Record {
    fn next_cycle(&self, head: u64) -> Result<u32> {
        let cycle = (self.lsn >> 32) as u32;
        if head <= self.start {
            next_cycle_value(cycle)
        } else {
            Ok(cycle)
        }
    }

    fn clean_at(&self, head: u64) -> bool {
        self.next == head && self.is_unmount() && self.crc_ok
    }
}

/// Find the head and tail and read the records between them.
pub(super) fn state<R: BlockRead>(reader: &mut R, sb: &Superblock) -> Result<LogState> {
    let log = Log::new(sb)?;
    match log.head(reader)? {
        None => Ok(LogState::Clean),
        Some(Head::Inconsistent) => Err(refuse()),
        Some(Head::At(head)) => log.scan(reader, sb, head),
    }
}

impl Log {
    fn scan<R: BlockRead>(
        &self,
        reader: &mut R,
        sb: &Superblock,
        mut head: u64,
    ) -> Result<LogState> {
        // A torn write moves the head back to the bad record, and the tail then
        // comes from the last good record before it, so each cut starts over.
        for _ in 0..=TORN_WINDOW {
            let last = self.last_before(reader, head, sb)?;
            if last.clean_at(head) {
                return Ok(LogState::Clean);
            }
            match self.read_range(reader, sb, last.tail_lsn, head)? {
                Ok(records) => return Ok(LogState::Dirty(records)),
                Err(new_head) if new_head != head => head = new_head,
                Err(_) => return Err(refuse()),
            }
        }
        Err(refuse())
    }
}

fn refuse() -> Error {
    Error::InvalidLogRecord
}

impl Log {
    /// The last record whose header lies before `head`.
    fn last_before<R: BlockRead>(
        &self,
        reader: &mut R,
        head: u64,
        sb: &Superblock,
    ) -> Result<Record> {
        for back in 1..=MAX_RECORD_BBS.min(self.bbnum) {
            let blk = self.wrap(head + self.bbnum - back);
            if let Some(record) = self.record(reader, blk, sb)? {
                return Ok(record);
            }
        }
        Err(refuse())
    }

    /// Confirms that a missing/invalid record at `blk` affects at most
    /// `TORN_WINDOW` total records up to `head` (including `blk` itself),
    /// rather than relying solely on the 4,160-sector upper bound.
    fn suffix_within_torn_window<R: BlockRead>(
        &self,
        reader: &mut R,
        blk: u64,
        head: u64,
    ) -> Result<bool> {
        let remaining = self.distance(blk, head);
        if remaining == 0 || remaining > TORN_WINDOW as u64 * MAX_RECORD_BBS {
            return Ok(false);
        }
        let mut headers_after = 0usize;
        for step in 1..remaining {
            let probe = self.wrap(blk + step);
            let block = self.read_bb(reader, probe)?;
            if be::u32_at(&block, rec::MAGICNO) == Some(HEADER_MAGIC) {
                headers_after += 1;
                if headers_after >= TORN_WINDOW {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    /// The records from the tail to `head`, or the block a torn write near the
    /// head says the log really ends at: a missing header, a record running
    /// past the head, or a bad CRC among the last records. The same fault
    /// further back or a mixed-generation chain refuses the volume.
    fn read_range<R: BlockRead>(
        &self,
        reader: &mut R,
        sb: &Superblock,
        tail_lsn: u64,
        head: u64,
    ) -> Result<core::result::Result<Vec<Record>, u64>> {
        let tail_cycle = (tail_lsn >> 32) as u32;
        let tail = tail_lsn & 0xFFFF_FFFF;
        if tail_cycle == 0 || tail >= self.bbnum || tail == head {
            return Err(refuse());
        }
        let span = self.distance(tail, head);
        if span << BBSHIFT > MAX_LIVE_LOG_BYTES {
            return Err(refuse());
        }
        let mut records: Vec<Record> = Vec::new();
        let mut blk = tail;
        let mut expected_cycle = tail_cycle;
        let mut prev_start = tail;
        let mut first = true;
        while blk != head {
            // Each record must end past where it starts, measured from the
            // tail. A chain that wraps back over blocks it has read would
            // otherwise keep every revisit in memory, since the span test
            // alone passes for any end inside it.
            let from = self.distance(tail, blk);
            let record = self.record(reader, blk, sb)?.filter(|r| {
                let end = self.distance(tail, r.next);
                end > from && end <= span
            });
            let Some(record) = record else {
                if self.suffix_within_torn_window(reader, blk, head)? {
                    return Ok(Err(blk));
                }
                return Err(refuse());
            };
            if first {
                if record.lsn != tail_lsn {
                    return Err(refuse());
                }
                first = false;
            } else {
                if record.start < prev_start {
                    expected_cycle = next_cycle_value(expected_cycle)?;
                }
                if (record.lsn >> 32) as u32 != expected_cycle {
                    return Err(refuse());
                }
            }
            prev_start = record.start;
            blk = record.next;
            records.try_reserve(1).map_err(|_| Error::NoSpace)?;
            records.push(record);
            if records.len() as u64 > self.bbnum {
                return Err(refuse());
            }
        }
        Self::checked_records(records)
    }

    fn checked_records(records: Vec<Record>) -> Result<core::result::Result<Vec<Record>, u64>> {
        match records.iter().position(|r| !r.crc_ok) {
            None => Ok(Ok(records)),
            Some(bad) if records.len() - bad <= TORN_WINDOW => Ok(Err(records[bad].start)),
            Some(_) => Err(refuse()),
        }
    }
}

/// Whether the internal log needs no replay.
#[cfg(test)]
pub(super) fn is_clean<R: BlockRead>(reader: &mut R, sb: &Superblock) -> Result<bool> {
    match state(reader, sb) {
        Ok(LogState::Clean) => Ok(true),
        Ok(LogState::Dirty(_)) | Err(Error::InvalidLogRecord) => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    const LOG_BBS: u64 = 64;
    // One 4 KiB fs-block per AG offset keeps the arithmetic simple: the log
    // starts at fs-block 1, so at byte 4096.
    const LOG_BASE: usize = 4096;

    struct Mem(Vec<u8>);

    impl BlockRead for Mem {
        type Error = ();
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()> {
            let off = usize::try_from(off).map_err(|_| ())?;
            let end = off.checked_add(buf.len()).ok_or(())?;
            buf.copy_from_slice(self.0.get(off..end).ok_or(())?);
            Ok(())
        }
    }

    fn sb() -> Superblock {
        Superblock::for_log_tests(1, (LOG_BBS / 8) as u32)
    }

    fn volume() -> Vec<u8> {
        vec![0u8; LOG_BASE + LOG_BBS as usize * BBSIZE]
    }

    fn bb(vol: &mut [u8], blk: u64) -> &mut [u8] {
        let at = LOG_BASE + blk as usize * BBSIZE;
        &mut vol[at..at + BBSIZE]
    }

    /// Stamp `blk..blk+n` (wrapping) as data blocks of `cycle`.
    fn stamp(vol: &mut [u8], blk: u64, n: u64, cycle: u32) {
        for i in 0..n {
            bb(vol, (blk + i) % LOG_BBS)[..4].copy_from_slice(&cycle.to_be_bytes());
        }
    }

    /// Write a one-block record at `blk` with `ops` operations, the first of
    /// which carries `flags`, naming itself as the tail.
    fn record(vol: &mut [u8], blk: u64, cycle: u32, ops: u32, flags: u8) {
        record_tail(vol, blk, cycle, ops, flags, blk);
    }

    /// The same, naming the record at `tail` as the tail.
    fn record_tail(vol: &mut [u8], blk: u64, cycle: u32, ops: u32, flags: u8, tail: u64) {
        let h = bb(vol, blk);
        h[0..4].copy_from_slice(&HEADER_MAGIC.to_be_bytes());
        h[4..8].copy_from_slice(&cycle.to_be_bytes());
        h[8..12].copy_from_slice(&VERSION_2.to_be_bytes());
        h[12..16].copy_from_slice(&(BBSIZE as u32).to_be_bytes());
        h[40..44].copy_from_slice(&ops.to_be_bytes());
        h[320..324].copy_from_slice(&HEADER_CYCLE_SIZE.to_be_bytes());
        let lsn = u64::from(cycle) << 32 | blk;
        h[16..24].copy_from_slice(&lsn.to_be_bytes());
        h[24..32].copy_from_slice(&(u64::from(cycle) << 32 | tail).to_be_bytes());
        let d = bb(vol, (blk + 1) % LOG_BBS);
        d[..4].copy_from_slice(&cycle.to_be_bytes());
        d[OP_FLAGS] = flags;
        if flags == UNMOUNT_TRANS {
            d[7] = 8;
            d[8] = 0xaa;
            d[12..14].copy_from_slice(&[0x6e, 0x55]);
        }
        seal(vol, blk);
    }

    /// Set the CRC of the one-block record at `blk` over its blocks as they
    /// now stand, which is what Linux checks.
    fn seal(vol: &mut [u8], blk: u64) {
        let body: Vec<u8> = bb(vol, (blk + 1) % LOG_BBS).to_vec();
        let h = bb(vol, blk);
        h[rec::CRC..rec::CRC + 4].fill(0);
        let mut digest = crc::digest();
        digest.update(&h[..HEADER_CRC_BYTES]);
        digest.update(&body);
        let sum = digest.finalize();
        h[rec::CRC..rec::CRC + 4].copy_from_slice(&sum.to_le_bytes());
    }

    fn clean(vol: Vec<u8>) -> bool {
        is_clean(&mut Mem(vol), &sb()).unwrap()
    }

    /// The records left to replay, or `None` for a clean log.
    fn live(vol: Vec<u8>) -> Result<Option<usize>> {
        match state(&mut Mem(vol), &sb())? {
            LogState::Clean => Ok(None),
            LogState::Dirty(records) => Ok(Some(records.len())),
        }
    }

    /// Spoil the CRC of the record at `blk` by changing a body byte.
    fn tear(vol: &mut [u8], blk: u64) {
        bb(vol, (blk + 1) % LOG_BBS)[100] ^= 0xFF;
    }

    #[test]
    fn records_from_tail_to_head_are_live() {
        let mut vol = volume();
        for blk in [0, 2, 4] {
            record_tail(&mut vol, blk, 1, 2, 0x01, 0);
        }
        assert_eq!(live(vol).unwrap(), Some(3));
    }

    #[test]
    fn torn_last_record_is_cut() {
        let mut vol = volume();
        for blk in [0, 2, 4] {
            record_tail(&mut vol, blk, 1, 2, 0x01, 0);
        }
        tear(&mut vol, 4);
        assert_eq!(live(vol).unwrap(), Some(2));
    }

    #[test]
    fn earliest_bad_record_in_the_window_wins() {
        let mut vol = volume();
        for blk in (0..12).step_by(2) {
            record_tail(&mut vol, blk, 1, 2, 0x01, 0);
        }
        tear(&mut vol, 6);
        tear(&mut vol, 10);
        assert_eq!(live(vol).unwrap(), Some(3));
    }

    #[test]
    fn bad_record_before_the_window_refuses() {
        let mut vol = volume();
        for blk in (0..20).step_by(2) {
            record_tail(&mut vol, blk, 1, 2, 0x01, 0);
        }
        tear(&mut vol, 0);
        assert!(matches!(live(vol), Err(Error::InvalidLogRecord)));
    }

    #[test]
    fn missing_header_with_too_many_following_records_refuses() {
        let mut vol = volume();
        // Zero out block 0 (missing header) followed by 9 valid records.
        for blk in (2..20).step_by(2) {
            record_tail(&mut vol, blk, 1, 2, 0x01, 0);
        }
        assert!(matches!(live(vol), Err(Error::InvalidLogRecord)));
    }

    #[test]
    fn mixed_generation_record_chain_refuses() {
        let mut vol = volume();
        record_tail(&mut vol, 0, 1, 2, 0x01, 0);
        record_tail(&mut vol, 2, 2, 2, 0x01, 0);
        bb(&mut vol, 2)[24..32].copy_from_slice(&(1u64 << 32).to_be_bytes());
        seal(&mut vol, 2);
        let log = Log::new(&sb()).unwrap();
        assert!(matches!(
            log.read_range(&mut Mem(vol), &sb(), 1u64 << 32, 4),
            Err(Error::InvalidLogRecord)
        ));
    }

    #[test]
    fn zeroed_block_zero_with_nonzero_tail_refuses() {
        let mut vol = volume();
        bb(&mut vol, 1)[0] = 1;
        assert!(matches!(live(vol), Err(Error::InvalidLogRecord)));
    }

    #[test]
    fn torn_unmount_record_leaves_the_records_before_it() {
        let mut vol = volume();
        record_tail(&mut vol, 0, 1, 2, 0x01, 0);
        record_tail(&mut vol, 2, 1, 1, UNMOUNT_TRANS, 0);
        tear(&mut vol, 2);
        assert_eq!(live(vol).unwrap(), Some(1));
    }

    #[test]
    fn foreign_uuid_refuses() {
        let mut vol = volume();
        record(&mut vol, 0, 1, 2, 0x01);
        bb(&mut vol, 0)[rec::FS_UUID] = 1;
        assert!(live(vol).is_err());
    }

    #[test]
    fn fresh_mkfs_log_is_clean() {
        let mut vol = volume();
        record(&mut vol, 0, 1, 1, UNMOUNT_TRANS);
        assert!(clean(vol));
    }

    #[test]
    fn zeroed_log_is_clean() {
        assert!(clean(volume()));
    }

    #[test]
    fn transaction_after_unmount_record_is_dirty() {
        let mut vol = volume();
        record(&mut vol, 0, 1, 1, UNMOUNT_TRANS);
        record(&mut vol, 2, 1, 3, 0x01);
        assert!(!clean(vol));
    }

    #[test]
    fn unmount_record_with_more_ops_is_dirty() {
        let mut vol = volume();
        record(&mut vol, 0, 1, 2, UNMOUNT_TRANS);
        assert!(!clean(vol));
    }

    #[test]
    fn wrapped_log_head_mid_ring_is_clean() {
        let mut vol = volume();
        stamp(&mut vol, 0, LOG_BBS, 2);
        stamp(&mut vol, 0, 20, 3);
        record(&mut vol, 20, 3, 1, UNMOUNT_TRANS);
        assert!(clean(vol));
    }

    #[test]
    fn wrapped_log_dirty_record_at_head_is_dirty() {
        let mut vol = volume();
        stamp(&mut vol, 0, LOG_BBS, 2);
        stamp(&mut vol, 0, 20, 3);
        record(&mut vol, 20, 3, 4, 0x02);
        assert!(!clean(vol));
    }

    #[test]
    fn unmount_record_at_end_of_ring_is_clean() {
        let mut vol = volume();
        stamp(&mut vol, 0, LOG_BBS, 4);
        record(&mut vol, LOG_BBS - 2, 4, 1, UNMOUNT_TRANS);
        assert!(clean(vol));
    }

    #[test]
    fn unmount_record_split_across_the_wrap_is_clean() {
        let mut vol = volume();
        stamp(&mut vol, 0, LOG_BBS, 4);
        record(&mut vol, LOG_BBS - 1, 4, 1, UNMOUNT_TRANS);
        stamp(&mut vol, 0, 1, 5);
        seal(&mut vol, LOG_BBS - 1);
        assert!(clean(vol));
    }

    #[test]
    fn cycles_more_than_one_pass_apart_are_dirty() {
        let mut vol = volume();
        stamp(&mut vol, 0, LOG_BBS, 2);
        stamp(&mut vol, 0, 10, 7);
        assert!(!clean(vol));
    }

    #[test]
    fn missing_header_is_dirty() {
        let mut vol = volume();
        stamp(&mut vol, 0, 10, 1);
        assert!(!clean(vol));
    }

    #[test]
    fn log_past_device_end_is_an_io_error() {
        let mut vol = vec![0u8; LOG_BASE + BBSIZE];
        vol[LOG_BASE..LOG_BASE + 4].copy_from_slice(&1u32.to_be_bytes());
        assert!(is_clean(&mut Mem(vol), &sb()).is_err());
    }

    /// A reader that counts the basic blocks it serves.
    struct Counting {
        vol: Vec<u8>,
        reads: usize,
    }

    impl BlockRead for Counting {
        type Error = ();
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> core::result::Result<(), ()> {
            self.reads += 1;
            let off = usize::try_from(off).map_err(|_| ())?;
            let end = off.checked_add(buf.len()).ok_or(())?;
            buf.copy_from_slice(self.vol.get(off..end).ok_or(())?);
            Ok(())
        }
    }

    #[test]
    fn record_chain_that_jumps_back_is_cut_where_it_jumps() {
        let mut vol = volume();
        for blk in (0..=18).step_by(2) {
            record_tail(&mut vol, blk, 1, 2, 0x01, 0);
        }
        record_tail(&mut vol, 20, 1, 2, 0x01, 0);
        bb(&mut vol, 20)[rec::LEN..rec::LEN + 4]
            .copy_from_slice(&(59 * BBSIZE as u32).to_be_bytes());

        let mut reader = Counting { vol, reads: 0 };
        let log = Log::new(&sb()).unwrap();
        let found = log.read_range(&mut reader, &sb(), 1u64 << 32, 40).unwrap();
        assert_eq!(found.err(), Some(20));
        assert!(
            reader.reads <= 2 * LOG_BBS as usize,
            "read {} blocks of a {LOG_BBS}-block log",
            reader.reads
        );
    }

    #[test]
    fn log_start_outside_the_ags_is_rejected() {
        let mut sb = sb();
        sb.logstart = u64::MAX;
        assert!(is_clean(&mut Mem(volume()), &sb).is_err());
    }

    #[test]
    fn cursor_wraps_past_reserved_header_cycle() {
        let mut vol = volume();
        stamp(&mut vol, 0, LOG_BBS, HEADER_MAGIC - 1);
        record(&mut vol, LOG_BBS - 2, HEADER_MAGIC - 1, 1, UNMOUNT_TRANS);
        let (pos, clean, work) = cursor(&mut Mem(vol), &sb()).unwrap();
        assert!(clean && work.is_empty());
        assert_eq!(
            (pos.previous, pos.block, pos.cycle),
            (62, 0, HEADER_MAGIC + 1)
        );
    }

    #[test]
    fn checkpoint_can_only_cover_the_last_torn_record() {
        let mut vol = volume();
        record(&mut vol, 0, 1, 1, UNMOUNT_TRANS);
        record_tail(&mut vol, 2, 1, 1, UNMOUNT_TRANS, 0);
        tear(&mut vol, 2);
        let (pos, clean, _) = cursor(&mut Mem(vol.clone()), &sb()).unwrap();
        assert!(!clean);
        assert_eq!((pos.previous, pos.block, pos.cycle), (0, 2, 1));
        tear(&mut vol, 0);
        assert!(matches!(
            cursor(&mut Mem(vol), &sb()),
            Err(Error::InvalidLogRecord)
        ));
    }

    #[test]
    fn header_checks_cycle_location_and_body_limits_before_reading_data() {
        let mut vol = volume();
        record(&mut vol, 0, 1, 1, UNMOUNT_TRANS);
        let log = Log::new(&sb()).unwrap();
        for (off, value) in [
            (rec::VERSION, 1),
            (rec::CYCLE, 0),
            (rec::LSN, 2),
            (rec::LSN + 4, 1),
            (rec::LEN, 0),
            (rec::LEN, 63 * 512),
            (rec::SIZE, MAX_RECORD_DATA + 1),
            (rec::LEN, MAX_RECORD_DATA + 1),
        ] {
            let mut reader = Counting {
                vol: vol.clone(),
                reads: 0,
            };
            bb(&mut reader.vol, 0)[off..off + 4].copy_from_slice(&value.to_be_bytes());
            assert!(matches!(
                log.record(&mut reader, 0, &sb()),
                Err(Error::InvalidLogRecord)
            ));
            assert_eq!(reader.reads, 1);
        }
        // mkfs may omit the CRC on the initial unmount only.
        bb(&mut vol, 0)[rec::CRC..rec::CRC + 4].fill(0);
        assert!(clean(vol));
    }

    #[test]
    fn extension_header_covers_the_sixty_fifth_cycle_word() {
        let sb = Superblock::for_log_tests(1, 16);
        let log = Log::new(&sb).unwrap();
        let mut vol = vec![0; LOG_BASE + 128 * BBSIZE];
        record(&mut vol, 0, 1, 2, 0);
        let h = bb(&mut vol, 0);
        h[12..16].copy_from_slice(&32773u32.to_be_bytes());
        h[320..324].copy_from_slice(&65536u32.to_be_bytes());
        h[32..36].fill(0);
        h[44..48].copy_from_slice(b"head");
        bb(&mut vol, 1)[4..8].copy_from_slice(b"tail");
        for i in 0..65u64 {
            let blk_off = LOG_BASE + (2 + i as usize) * BBSIZE;
            vol[blk_off..blk_off + 4].copy_from_slice(&1u32.to_be_bytes());
        }
        let body = LOG_BASE + 2 * BBSIZE;
        vol[body + 32772] = 9;
        let mut digest = crc::digest();
        digest.update(&bb(&mut vol, 0)[..328]);
        digest.update(&bb(&mut vol, 1)[..260]);
        digest.update(&vol[body..body + 32773]);
        bb(&mut vol, 0)[32..36].copy_from_slice(&digest.finalize().to_le_bytes());
        let mut reader = Mem(vol);
        let rec = log.record(&mut reader, 0, &sb).unwrap().unwrap();
        assert!(rec.crc_ok);
        assert_eq!(rec.next, 67);
        assert_eq!(&rec.body[..4], b"head");
        assert_eq!(&rec.body[32768..], b"tail\x09");
        bb(&mut reader.0, 1)[4] ^= 1;
        assert!(!log.record(&mut reader, 0, &sb).unwrap().unwrap().crc_ok);
    }

    #[test]
    fn only_a_complete_unmount_may_use_the_log_client() {
        let mut vol = volume();
        record(&mut vol, 0, 1, 1, UNMOUNT_TRANS);
        let mut last = Log::new(&sb())
            .unwrap()
            .record(&mut Mem(vol), 0, &sb())
            .unwrap()
            .unwrap();
        let defer = |rec: &Record| super::super::replay::deferred(core::slice::from_ref(rec));
        assert!(defer(&last).unwrap().is_empty());
        last.body[OP_FLAGS] = 0;
        assert!(matches!(defer(&last), Err(Error::InvalidLogRecord)));
        last.body[8] = 0xff;
        assert!(matches!(defer(&last), Err(Error::InvalidLogRecord)));
        last.body.truncate(11);
        assert!(matches!(defer(&last), Err(Error::InvalidLogRecord)));
    }
}
