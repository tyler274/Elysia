//! `.elysiatrace` (`ELYSTRC1`) & `elysia-wire` loader, Pernosco `WriteIndex`
//! queries, and deterministic forward/reverse replay cursor (`M7.7b`).

use std::fmt;
use std::fs;
use std::io;
use std::path::Path;
use ttd::gdb_rsp::WatchKind;
use ttd::trace::{
    MemWriteEntry, RegWriteEntry, TRACE_MAGIC, TRACE_RECORD_LEN, TraceError, TraceEventKind,
    TraceRecord, WriteIndex,
};
use ttd::wire::{MAX_RAW_FRAME_LEN, WireChannel, WireError, WireStreamDecoder};

/// `BranchCheckpoint` flag indicating a recorded 64-bit memory write (`arg0=addr`, `arg1=val`).
pub const CHECKPOINT_FLAG_MEM_WRITE: u8 = 1;
/// `BranchCheckpoint` flag indicating a recorded 64-bit register write (`arg0=reg`, `arg1=val`).
pub const CHECKPOINT_FLAG_REG_WRITE: u8 = 2;
/// Maximum `.elysiatrace` file size accepted by [`TraceStream::from_file`] (64 MiB, `CWE-770`).
pub const MAX_TRACE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of `.elysiatrace` records loaded into memory (`CWE-770`).
pub const MAX_TRACE_RECORDS: usize = 1_000_000;
/// Maximum total payload bytes retained by [`demux_wire_bytes`] (64 MiB, `CWE-400`).
pub const MAX_DEMUX_STREAM_BYTES: usize = 64 * 1024 * 1024;
/// Maximum concurrent watchpoints installed on a [`ReplayCursor`] (`CWE-400`).
pub const MAX_WATCHPOINTS: usize = 1_024;

/// Errors returned by `elysia-ttd` trace loading, demuxing, or replay.
#[derive(Debug)]
pub enum TtdError {
    /// Underlying I/O error.
    Io(io::Error),
    /// Missing or invalid `ELYSTRC1` magic header or unaligned record payload.
    InvalidTraceFormat(&'static str),
    /// Record-level trace error.
    Trace(TraceError),
    /// `elysia-wire` framing error.
    Wire(WireError),
    /// Trace contains zero records.
    EmptyTrace,
    /// Invalid CLI or query argument.
    InvalidArgument(String),
}

impl fmt::Display for TtdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::InvalidTraceFormat(msg) => write!(f, "invalid trace format: {msg}"),
            Self::Trace(e) => write!(f, "trace error: {e:?}"),
            Self::Wire(e) => write!(f, "wire error: {e:?}"),
            Self::EmptyTrace => write!(f, "trace contains no records"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
        }
    }
}

impl std::error::Error for TtdError {}

impl From<io::Error> for TtdError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<TraceError> for TtdError {
    fn from(e: TraceError) -> Self {
        Self::Trace(e)
    }
}

impl From<WireError> for TtdError {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}

/// Demultiplexed `elysia-wire` channel payloads extracted from a serial capture.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MuxedWireStreams {
    /// `Ch0`: console bytes.
    pub console: Vec<u8>,
    /// `Ch1`: `.elysiatrace` / telemetry bytes.
    pub telemetry: Vec<u8>,
    /// `Ch2`: GDB RSP reverse / trace bytes.
    pub gdb_rsp: Vec<u8>,
    /// `Ch3`: `elysia-dev-mcp` RPC bytes.
    pub mcp_rpc: Vec<u8>,
    /// Number of valid frames decoded.
    pub frames_decoded: usize,
    /// Number of corrupted/malformed frames skipped.
    pub bad_frames: usize,
}

/// Demultiplexes a raw `COBS`-framed `elysia-wire` byte stream into `Ch0..Ch3`.
///
/// Caps total retained payload bytes at [`MAX_DEMUX_STREAM_BYTES`] (`CWE-400`).
pub fn demux_wire_bytes(raw: &[u8]) -> MuxedWireStreams {
    let mut decoder = WireStreamDecoder::new();
    let mut scratch = [0u8; MAX_RAW_FRAME_LEN];
    let mut out = MuxedWireStreams::default();
    let mut retained_bytes = 0usize;

    for &b in raw {
        if let Some(res) = decoder.push_byte(b, &mut scratch) {
            match res {
                Ok(frame) => {
                    let next_total = retained_bytes.saturating_add(frame.payload.len());
                    if next_total > MAX_DEMUX_STREAM_BYTES {
                        out.bad_frames = out.bad_frames.saturating_add(1);
                        break;
                    }
                    retained_bytes = next_total;
                    out.frames_decoded = out.frames_decoded.saturating_add(1);
                    match frame.header.channel {
                        WireChannel::Console => out.console.extend_from_slice(frame.payload),
                        WireChannel::Telemetry => out.telemetry.extend_from_slice(frame.payload),
                        WireChannel::GdbRsp => out.gdb_rsp.extend_from_slice(frame.payload),
                        WireChannel::McpRpc => out.mcp_rpc.extend_from_slice(frame.payload),
                    }
                }
                Err(_) => out.bad_frames = out.bad_frames.saturating_add(1),
            }
        }
    }
    out
}

/// Execution checkpoint captured at a trace sequence number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequenceCheckpoint {
    /// Trace sequence number.
    pub seq: u64,
    /// Timestamp in nanoseconds.
    pub timestamp_ns: u64,
    /// Logical CPU.
    pub cpu: u16,
    /// Task/PID.
    pub pid: u32,
    /// Instruction pointer (`arg0`).
    pub rip: u64,
    /// Stack pointer (`arg1`).
    pub sp: u64,
}

/// Loaded `.elysiatrace` stream with Pernosco-style `WriteIndex` and checkpoints.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceStream {
    records: Vec<TraceRecord>,
    mem_entries: Vec<MemWriteEntry>,
    reg_entries: Vec<RegWriteEntry>,
    checkpoints: Vec<SequenceCheckpoint>,
    write_index: WriteIndex,
}

impl TraceStream {
    /// Parses a `ELYSTRC1` `.elysiatrace` byte buffer into a [`TraceStream`].
    pub fn from_elysiatrace_bytes(bytes: &[u8]) -> Result<Self, TtdError> {
        if bytes.len() < TRACE_MAGIC.len() || !bytes.starts_with(&TRACE_MAGIC) {
            return Err(TtdError::InvalidTraceFormat("missing ELYSTRC1 magic"));
        }
        let body = &bytes[TRACE_MAGIC.len()..];
        if !body.len().is_multiple_of(TRACE_RECORD_LEN) {
            return Err(TtdError::InvalidTraceFormat(
                "record payload is not a multiple of 40 bytes",
            ));
        }

        if bytes.len() as u64 > MAX_TRACE_FILE_BYTES {
            return Err(TtdError::InvalidTraceFormat(
                "trace exceeds MAX_TRACE_FILE_BYTES",
            ));
        }
        let record_count = body.len() / TRACE_RECORD_LEN;
        if record_count > MAX_TRACE_RECORDS {
            return Err(TtdError::InvalidTraceFormat(
                "trace exceeds MAX_TRACE_RECORDS",
            ));
        }

        let mut records = Vec::with_capacity(record_count);
        let mut mem_writes = Vec::new();
        let mut reg_writes = Vec::new();

        for chunk in body.as_chunks::<TRACE_RECORD_LEN>().0 {
            let rec = TraceRecord::decode_le(chunk)?;
            if rec.kind == TraceEventKind::BranchCheckpoint {
                if rec.flags == CHECKPOINT_FLAG_MEM_WRITE {
                    mem_writes.push(MemWriteEntry {
                        addr: rec.arg0,
                        seq: rec.seq,
                        val: rec.arg1,
                        size: 8,
                        cpu: rec.cpu,
                    });
                } else if rec.flags == CHECKPOINT_FLAG_REG_WRITE {
                    // Reject oversized register indices rather than truncating (CWE-681).
                    let reg = u16::try_from(rec.arg0).map_err(|_| {
                        TtdError::InvalidTraceFormat("register write index exceeds u16::MAX")
                    })?;
                    reg_writes.push(RegWriteEntry {
                        cpu: rec.cpu,
                        reg,
                        seq: rec.seq,
                        val: rec.arg1,
                    });
                }
            }
            records.push(rec);
        }

        Self::from_records_and_writes(records, mem_writes, reg_writes)
    }

    /// Loads a `.elysiatrace` file from disk after enforcing [`MAX_TRACE_FILE_BYTES`].
    pub fn from_file(path: &Path) -> Result<Self, TtdError> {
        let meta = fs::metadata(path)?;
        if meta.len() > MAX_TRACE_FILE_BYTES {
            return Err(TtdError::InvalidTraceFormat(
                "trace file exceeds MAX_TRACE_FILE_BYTES",
            ));
        }
        let bytes = fs::read(path)?;
        Self::from_elysiatrace_bytes(&bytes)
    }

    /// Encodes a [`TraceStream`] back into `ELYSTRC1` `.elysiatrace` bytes.
    pub fn encode_elysiatrace(records: &[TraceRecord]) -> Vec<u8> {
        let cap = records
            .len()
            .checked_mul(TRACE_RECORD_LEN)
            .and_then(|n| n.checked_add(TRACE_MAGIC.len()))
            .unwrap_or(TRACE_MAGIC.len());
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&TRACE_MAGIC);
        let mut buf = [0u8; TRACE_RECORD_LEN];
        for rec in records {
            rec.encode_le(&mut buf);
            out.extend_from_slice(&buf);
        }
        out
    }

    /// Constructs a [`TraceStream`] from decoded records and explicit write events.
    pub fn from_records_and_writes(
        mut records: Vec<TraceRecord>,
        mem_writes: Vec<MemWriteEntry>,
        reg_writes: Vec<RegWriteEntry>,
    ) -> Result<Self, TtdError> {
        records.sort_by_key(|r| r.seq);

        let mut write_index = WriteIndex::new();
        let mut mem_entries = Vec::with_capacity(mem_writes.len());
        for entry in mem_writes {
            write_index.record_mem_write(entry)?;
            mem_entries.push(entry);
        }
        mem_entries.sort_by_key(|e| (e.addr, e.seq));

        let mut reg_entries = Vec::with_capacity(reg_writes.len());
        for entry in reg_writes {
            write_index.record_reg_write(entry)?;
            reg_entries.push(entry);
        }
        reg_entries.sort_by_key(|e| (e.cpu, e.reg, e.seq));

        let checkpoints = records
            .iter()
            .filter(|r| r.kind == TraceEventKind::BranchCheckpoint && r.flags == 0)
            .map(|r| SequenceCheckpoint {
                seq: r.seq,
                timestamp_ns: r.timestamp_ns,
                cpu: r.cpu,
                pid: r.pid,
                rip: r.arg0,
                sp: r.arg1,
            })
            .collect();

        Ok(Self {
            records,
            mem_entries,
            reg_entries,
            checkpoints,
            write_index,
        })
    }

    /// Returns all trace records in sequence order.
    pub fn records(&self) -> &[TraceRecord] {
        &self.records
    }

    /// Returns all execution checkpoints in sequence order.
    pub fn checkpoints(&self) -> &[SequenceCheckpoint] {
        &self.checkpoints
    }

    /// Returns the underlying `WriteIndex`.
    pub fn write_index(&self) -> &WriteIndex {
        &self.write_index
    }

    /// Pernosco query: returns all recorded writes to `addr` in ascending `seq` order.
    pub fn history_of_addr(&self, addr: u64) -> Vec<&MemWriteEntry> {
        let start = self.mem_entries.partition_point(|e| e.addr < addr);
        let end = self.mem_entries.partition_point(|e| e.addr <= addr);
        self.mem_entries[start..end].iter().collect()
    }

    /// Pernosco query: returns the last write to `addr` at or before `seq`.
    pub fn last_writer_before(&self, addr: u64, seq: u64) -> Option<&MemWriteEntry> {
        self.write_index.last_mem_write(addr, seq)
    }

    /// Returns the last write to `(cpu, reg)` at or before `seq`.
    pub fn last_reg_before(&self, cpu: u16, reg: u16, seq: u64) -> Option<&RegWriteEntry> {
        self.write_index.last_reg_write(cpu, reg, seq)
    }
}

/// Reason a forward or reverse execution step/continue stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// Stepped or reached a normal trace point.
    TracePoint {
        /// Sequence number stopped at.
        seq: u64,
    },
    /// Hit an active memory watchpoint (`Z2`..`Z4`).
    WatchpointHit {
        /// Watchpoint address.
        addr: u64,
        /// Sequence number of the write.
        seq: u64,
    },
    /// Reached the start of the recorded trace during reverse execution.
    BeginningOfTrace {
        /// Earliest sequence number.
        seq: u64,
    },
    /// Reached the end of the recorded trace during forward execution.
    EndOfTrace {
        /// Latest sequence number.
        seq: u64,
    },
}

/// Stateful forward/reverse replay cursor over a [`TraceStream`].
#[derive(Clone, Debug)]
pub struct ReplayCursor {
    stream: TraceStream,
    pos: usize,
    watchpoints: Vec<(WatchKind, u64, u32)>,
}

impl ReplayCursor {
    /// Creates a new replay cursor positioned at the end of `stream` (ready for
    /// reverse debugging), or at `0` if empty.
    pub fn new_at_end(stream: TraceStream) -> Self {
        let pos = stream.records().len().saturating_sub(1);
        Self {
            stream,
            pos,
            watchpoints: Vec::new(),
        }
    }

    /// Creates a new replay cursor positioned at the beginning of `stream`.
    pub fn new_at_start(stream: TraceStream) -> Self {
        Self {
            stream,
            pos: 0,
            watchpoints: Vec::new(),
        }
    }

    /// Returns the underlying [`TraceStream`].
    pub fn stream(&self) -> &TraceStream {
        &self.stream
    }

    /// Returns the current trace record index.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Returns the current [`TraceRecord`], if the trace is non-empty.
    pub fn current_record(&self) -> Option<&TraceRecord> {
        self.stream.records().get(self.pos)
    }

    /// Returns the current sequence number (`0` if empty).
    pub fn current_seq(&self) -> u64 {
        self.current_record().map_or(0, |r| r.seq)
    }

    /// Installs a breakpoint or watchpoint if below [`MAX_WATCHPOINTS`].
    ///
    /// Returns `true` if installed or already present, `false` if the cap is reached (`CWE-400`).
    pub fn insert_watchpoint(&mut self, kind: WatchKind, addr: u64, len: u32) -> bool {
        if self.watchpoints.contains(&(kind, addr, len)) {
            return true;
        }
        if self.watchpoints.len() >= MAX_WATCHPOINTS {
            return false;
        }
        self.watchpoints.push((kind, addr, len));
        true
    }

    /// Removes a breakpoint or watchpoint.
    pub fn remove_watchpoint(&mut self, kind: WatchKind, addr: u64, len: u32) {
        self.watchpoints.retain(|w| *w != (kind, addr, len));
    }

    /// Reads the value of `addr` as of `self.current_seq()` from `WriteIndex`.
    pub fn read_mem_u64(&self, addr: u64) -> Option<u64> {
        self.stream
            .last_writer_before(addr, self.current_seq())
            .map(|e| e.val)
    }

    /// Reads the value of `(cpu, reg)` as of `self.current_seq()` from `WriteIndex`.
    pub fn read_reg(&self, cpu: u16, reg: u16) -> Option<u64> {
        self.stream
            .last_reg_before(cpu, reg, self.current_seq())
            .map(|e| e.val)
    }

    /// Steps forward by one record (`s`).
    pub fn step_forward(&mut self) -> StopReason {
        let recs = self.stream.records();
        if recs.is_empty() {
            return StopReason::EndOfTrace { seq: 0 };
        }
        if self.pos + 1 >= recs.len() {
            return StopReason::EndOfTrace {
                seq: recs[self.pos].seq,
            };
        }
        self.pos += 1;
        StopReason::TracePoint {
            seq: recs[self.pos].seq,
        }
    }

    /// Steps backward by one record (`bs`).
    pub fn step_backward(&mut self) -> StopReason {
        let recs = self.stream.records();
        if recs.is_empty() {
            return StopReason::BeginningOfTrace { seq: 0 };
        }
        if self.pos == 0 {
            return StopReason::BeginningOfTrace { seq: recs[0].seq };
        }
        self.pos -= 1;
        StopReason::TracePoint {
            seq: recs[self.pos].seq,
        }
    }

    fn matches_write_watch(&self, rec: &TraceRecord) -> Option<u64> {
        if rec.kind != TraceEventKind::BranchCheckpoint || rec.flags != CHECKPOINT_FLAG_MEM_WRITE {
            return None;
        }
        let write_addr = rec.arg0;
        let write_end = write_addr.saturating_add(8);
        for &(kind, waddr, wlen) in &self.watchpoints {
            if matches!(kind, WatchKind::WriteWatch | WatchKind::AccessWatch) {
                let end = waddr.saturating_add(u64::from(wlen.max(1)));
                if write_addr < end && write_end > waddr {
                    return Some(waddr);
                }
            }
        }
        None
    }

    /// Continues backward (`bc`) until a write watchpoint hit or beginning of trace.
    pub fn continue_backward(&mut self) -> StopReason {
        let recs = self.stream.records();
        if recs.is_empty() {
            return StopReason::BeginningOfTrace { seq: 0 };
        }
        while self.pos > 0 {
            self.pos -= 1;
            let rec = &recs[self.pos];
            if let Some(addr) = self.matches_write_watch(rec) {
                return StopReason::WatchpointHit { addr, seq: rec.seq };
            }
        }
        StopReason::BeginningOfTrace { seq: recs[0].seq }
    }

    /// Continues forward (`c`) until a write watchpoint hit or end of trace.
    pub fn continue_forward(&mut self) -> StopReason {
        let recs = self.stream.records();
        if recs.is_empty() {
            return StopReason::EndOfTrace { seq: 0 };
        }
        while self.pos + 1 < recs.len() {
            self.pos += 1;
            let rec = &recs[self.pos];
            if let Some(addr) = self.matches_write_watch(rec) {
                return StopReason::WatchpointHit { addr, seq: rec.seq };
            }
        }
        StopReason::EndOfTrace {
            seq: recs[self.pos].seq,
        }
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn rejects_oversized_reg_index_and_caps_watchpoints() {
        // CWE-681: reg index > u16::MAX must fail closed rather than truncating to 0.
        let bad_reg = vec![TraceRecord {
            seq: 1,
            timestamp_ns: 100,
            cpu: 0,
            kind: TraceEventKind::BranchCheckpoint,
            flags: CHECKPOINT_FLAG_REG_WRITE,
            pid: 1,
            arg0: u64::from(u16::MAX) + 1,
            arg1: 0xDEAD,
        }];
        let bytes = TraceStream::encode_elysiatrace(&bad_reg);
        assert!(matches!(
            TraceStream::from_elysiatrace_bytes(&bytes),
            Err(TtdError::InvalidTraceFormat(_))
        ));

        // CWE-400: ReplayCursor watchpoints are hard-capped at MAX_WATCHPOINTS.
        let ok_trace = TraceStream::from_records_and_writes(Vec::new(), Vec::new(), Vec::new())
            .expect("empty trace");
        let mut cursor = ReplayCursor::new_at_start(ok_trace);
        for i in 0..MAX_WATCHPOINTS {
            assert!(cursor.insert_watchpoint(WatchKind::WriteWatch, i as u64 * 8, 8));
        }
        assert!(cursor.insert_watchpoint(WatchKind::WriteWatch, 0, 8));
        assert!(!cursor.insert_watchpoint(WatchKind::WriteWatch, 0xDEAD_0000, 8));
    }
}
