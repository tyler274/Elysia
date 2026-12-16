//! Fixed major-frame time-partition schedule validation and INTEGRITY IPC
//! capability ACL matrix (`RT-M2` / `RT-M3`).

use crate::RtError;

/// Maximum number of distinct partitions tracked in the ACL matrix.
pub const MAX_PARTITIONS: usize = 32;

/// Maximum number of time windows in a [`MajorFrameSchedule`].
pub const MAX_WINDOWS: usize = 64;

/// Opaque partition identifier (`0..MAX_PARTITIONS` for ACL-indexed partitions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartitionId(pub u16);

impl PartitionId {
    /// Creates a validated `PartitionId` within `0..MAX_PARTITIONS`.
    #[inline]
    pub const fn new(raw: u16) -> Result<Self, RtError> {
        if (raw as usize) >= MAX_PARTITIONS {
            Err(RtError::CapacityExceeded)
        } else {
            Ok(Self(raw))
        }
    }

    /// Returns the raw numeric partition identifier.
    #[inline]
    pub const fn raw(self) -> u16 {
        self.0
    }
}

/// A half-open time-partition execution window `[start_ns, end_ns)` within a major frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeWindow {
    /// Partition owning this time slice.
    pub partition: PartitionId,
    /// Inclusive window start offset in nanoseconds from major-frame start.
    pub start_ns: u64,
    /// Exclusive window end offset in nanoseconds from major-frame start.
    pub end_ns: u64,
}

/// Validated static major-frame time-partition schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MajorFrameSchedule {
    major_frame_ns: u64,
    windows: [TimeWindow; MAX_WINDOWS],
    count: usize,
}

impl MajorFrameSchedule {
    /// Validates and constructs a [`MajorFrameSchedule`] from strictly monotonic,
    /// non-overlapping windows with distinct [`PartitionId`]s.
    pub fn new(major_frame_ns: u64, input: &[TimeWindow]) -> Result<Self, RtError> {
        if major_frame_ns == 0 || input.is_empty() {
            return Err(RtError::InvalidSchedule);
        }
        if input.len() > MAX_WINDOWS {
            return Err(RtError::CapacityExceeded);
        }

        let mut windows = [TimeWindow {
            partition: PartitionId(0),
            start_ns: 0,
            end_ns: 0,
        }; MAX_WINDOWS];

        let mut prev_end = 0u64;
        let mut idx = 0usize;
        while idx < input.len() {
            let w = input[idx];
            if w.start_ns >= w.end_ns {
                return Err(RtError::ZeroDurationWindow);
            }
            if w.end_ns > major_frame_ns {
                return Err(RtError::WindowExceedsMajorFrame);
            }
            if idx > 0 && w.start_ns < prev_end {
                return Err(RtError::OverlappingWindow);
            }
            let mut j = 0usize;
            while j < idx {
                if windows[j].partition == w.partition {
                    return Err(RtError::DuplicatePartitionId);
                }
                j += 1;
            }
            windows[idx] = w;
            prev_end = w.end_ns;
            idx += 1;
        }

        Ok(Self {
            major_frame_ns,
            windows,
            count: input.len(),
        })
    }

    /// Returns the total major-frame period in nanoseconds.
    #[inline]
    pub const fn major_frame_ns(&self) -> u64 {
        self.major_frame_ns
    }

    /// Returns the validated slice of time windows.
    #[inline]
    pub fn windows(&self) -> &[TimeWindow] {
        &self.windows[..self.count]
    }

    /// Looks up the partition scheduled at `frame_offset_ns` (`0..major_frame_ns`).
    pub fn active_partition_at(&self, frame_offset_ns: u64) -> Option<PartitionId> {
        if frame_offset_ns >= self.major_frame_ns {
            return None;
        }
        let mut idx = 0usize;
        while idx < self.count {
            let w = self.windows[idx];
            if frame_offset_ns >= w.start_ns && frame_offset_ns < w.end_ns {
                return Some(w.partition);
            }
            idx += 1;
        }
        None
    }
}

/// Fail-closed INTEGRITY resource/IPC capability ACL matrix across partitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionAclMatrix {
    allow_bits: [u32; MAX_PARTITIONS],
}

impl Default for PartitionAclMatrix {
    fn default() -> Self {
        Self::deny_all()
    }
}

impl PartitionAclMatrix {
    /// Creates an ACL matrix denying all cross-partition IPC by default.
    #[inline]
    pub const fn deny_all() -> Self {
        Self {
            allow_bits: [0u32; MAX_PARTITIONS],
        }
    }

    /// Explicitly authorizes `src` to send IPC/capabilities to `dst`.
    pub fn authorize(&mut self, src: PartitionId, dst: PartitionId) -> Result<(), RtError> {
        let s = src.0 as usize;
        let d = dst.0 as usize;
        if s >= MAX_PARTITIONS || d >= MAX_PARTITIONS {
            return Err(RtError::CapacityExceeded);
        }
        self.allow_bits[s] |= 1u32 << d;
        Ok(())
    }

    /// Revokes IPC authorization from `src` to `dst`.
    pub fn revoke(&mut self, src: PartitionId, dst: PartitionId) -> Result<(), RtError> {
        let s = src.0 as usize;
        let d = dst.0 as usize;
        if s >= MAX_PARTITIONS || d >= MAX_PARTITIONS {
            return Err(RtError::CapacityExceeded);
        }
        self.allow_bits[s] &= !(1u32 << d);
        Ok(())
    }

    /// Returns `true` iff `src` is permitted to IPC `dst` (fail-closed on
    /// out-of-range IDs or unauthorized cross-partition pairs).
    #[inline]
    pub const fn can_ipc(&self, src: PartitionId, dst: PartitionId) -> bool {
        let s = src.0 as usize;
        let d = dst.0 as usize;
        if s >= MAX_PARTITIONS || d >= MAX_PARTITIONS {
            return false;
        }
        if s == d {
            return true;
        }
        (self.allow_bits[s] & (1u32 << d)) != 0
    }

    /// Checked wrapper returning `Err(CrossPartitionDenied)` when `!can_ipc(src, dst)`.
    #[inline]
    pub const fn check_ipc(&self, src: PartitionId, dst: PartitionId) -> Result<(), RtError> {
        if self.can_ipc(src, dst) {
            Ok(())
        } else {
            Err(RtError::CrossPartitionDenied)
        }
    }
}
