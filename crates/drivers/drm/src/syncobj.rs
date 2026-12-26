//! Binary and timeline DRM `syncobj` matching Linux `v7.4` `include/uapi/drm/drm.h`.

use core::mem::{align_of, size_of};

/// `DRM_IOCTL_SYNCOBJ_CREATE` (`DRM_IOWR(0xBF, struct drm_syncobj_create)`).
pub const DRM_IOCTL_SYNCOBJ_CREATE: u32 = 0xC008_64BF;
/// `DRM_IOCTL_SYNCOBJ_DESTROY` (`DRM_IOWR(0xC0, struct drm_syncobj_destroy)`).
pub const DRM_IOCTL_SYNCOBJ_DESTROY: u32 = 0xC008_64C0;
/// `DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD` (`DRM_IOWR(0xC1, struct drm_syncobj_handle)`).
pub const DRM_IOCTL_SYNCOBJ_HANDLE_TO_FD: u32 = 0xC018_64C1;
/// `DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE` (`DRM_IOWR(0xC2, struct drm_syncobj_handle)`).
pub const DRM_IOCTL_SYNCOBJ_FD_TO_HANDLE: u32 = 0xC018_64C2;
/// `DRM_IOCTL_SYNCOBJ_WAIT` (`DRM_IOWR(0xC3, struct drm_syncobj_wait)`).
pub const DRM_IOCTL_SYNCOBJ_WAIT: u32 = 0xC028_64C3;
/// `DRM_IOCTL_SYNCOBJ_RESET` (`DRM_IOWR(0xC4, struct drm_syncobj_array)`).
pub const DRM_IOCTL_SYNCOBJ_RESET: u32 = 0xC010_64C4;
/// `DRM_IOCTL_SYNCOBJ_SIGNAL` (`DRM_IOWR(0xC5, struct drm_syncobj_array)`).
pub const DRM_IOCTL_SYNCOBJ_SIGNAL: u32 = 0xC010_64C5;
/// `DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT` (`DRM_IOWR(0xCA, struct drm_syncobj_timeline_wait)`).
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT: u32 = 0xC030_64CA;
/// `DRM_IOCTL_SYNCOBJ_QUERY` (`DRM_IOWR(0xCB, struct drm_syncobj_timeline_array)`).
pub const DRM_IOCTL_SYNCOBJ_QUERY: u32 = 0xC018_64CB;
/// `DRM_IOCTL_SYNCOBJ_TRANSFER` (`DRM_IOWR(0xCC, struct drm_syncobj_transfer)`).
pub const DRM_IOCTL_SYNCOBJ_TRANSFER: u32 = 0xC020_64CC;
/// `DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL` (`DRM_IOWR(0xCD, struct drm_syncobj_timeline_array)`).
pub const DRM_IOCTL_SYNCOBJ_TIMELINE_SIGNAL: u32 = 0xC018_64CD;
/// `DRM_IOCTL_SYNCOBJ_EVENTFD` (`DRM_IOWR(0xCF, struct drm_syncobj_eventfd)`).
pub const DRM_IOCTL_SYNCOBJ_EVENTFD: u32 = 0xC018_64CF;

/// `DRM_SYNCOBJ_CREATE_SIGNALED`.
pub const DRM_SYNCOBJ_CREATE_SIGNALED: u32 = 1 << 0;
/// `DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE`.
pub const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_IMPORT_SYNC_FILE: u32 = 1 << 0;
/// `DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_TIMELINE`.
pub const DRM_SYNCOBJ_FD_TO_HANDLE_FLAGS_TIMELINE: u32 = 1 << 1;
/// `DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE`.
pub const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE: u32 = 1 << 0;
/// `DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE`.
pub const DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE: u32 = 1 << 1;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL`.
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL: u32 = 1 << 0;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT`.
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT: u32 = 1 << 1;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE`.
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE: u32 = 1 << 2;
/// `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE`.
pub const DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE: u32 = 1 << 3;
/// `DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED`.
pub const DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED: u32 = 1 << 0;

/// Valid mask for `DRM_IOCTL_SYNCOBJ_WAIT` / `TIMELINE_WAIT`.
pub const SYNCOBJ_WAIT_VALID_FLAGS: u32 = DRM_SYNCOBJ_WAIT_FLAGS_WAIT_ALL
    | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_FOR_SUBMIT
    | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE
    | DRM_SYNCOBJ_WAIT_FLAGS_WAIT_DEADLINE;

/// Mirror of `struct drm_syncobj_create` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjCreate {
    /// Output handle.
    pub handle: u32,
    /// `DRM_SYNCOBJ_CREATE_*`.
    pub flags: u32,
}

/// Mirror of `struct drm_syncobj_destroy` (8 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjDestroy {
    /// Handle to destroy.
    pub handle: u32,
    /// Must be zero.
    pub pad: u32,
}

/// Mirror of `struct drm_syncobj_handle` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjHandle {
    /// Syncobj handle.
    pub handle: u32,
    /// `DRM_SYNCOBJ_{HANDLE_TO_FD,FD_TO_HANDLE}_FLAGS_*`.
    pub flags: u32,
    /// Exported or imported fd.
    pub fd: i32,
    /// Must be zero.
    pub pad: u32,
    /// Timeline point (`0` for binary).
    pub point: u64,
}

/// Mirror of `struct drm_syncobj_transfer` (32 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjTransfer {
    /// Source syncobj handle.
    pub src_handle: u32,
    /// Destination syncobj handle.
    pub dst_handle: u32,
    /// Source timeline point (`0` for binary).
    pub src_point: u64,
    /// Destination timeline point (`0` for binary).
    pub dst_point: u64,
    /// Transfer flags.
    pub flags: u32,
    /// Must be zero.
    pub pad: u32,
}

/// Mirror of `struct drm_syncobj_wait` (40 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjWait {
    /// Pointer to handle array.
    pub handles: u64,
    /// Absolute `CLOCK_MONOTONIC` timeout in nanoseconds.
    pub timeout_nsec: i64,
    /// Number of handles.
    pub count_handles: u32,
    /// `DRM_SYNCOBJ_WAIT_FLAGS_*`.
    pub flags: u32,
    /// First signaled index when not `WAIT_ALL`.
    pub first_signaled: u32,
    /// Must be zero.
    pub pad: u32,
    /// Optional fence deadline hint in `CLOCK_MONOTONIC` ns.
    pub deadline_nsec: u64,
}

/// Mirror of `struct drm_syncobj_timeline_wait` (48 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjTimelineWait {
    /// Pointer to handle array.
    pub handles: u64,
    /// Pointer to target point array.
    pub points: u64,
    /// Absolute `CLOCK_MONOTONIC` timeout in nanoseconds.
    pub timeout_nsec: i64,
    /// Number of handles/points.
    pub count_handles: u32,
    /// `DRM_SYNCOBJ_WAIT_FLAGS_*`.
    pub flags: u32,
    /// First signaled index when not `WAIT_ALL`.
    pub first_signaled: u32,
    /// Must be zero.
    pub pad: u32,
    /// Optional fence deadline hint in `CLOCK_MONOTONIC` ns.
    pub deadline_nsec: u64,
}

/// Mirror of `struct drm_syncobj_eventfd` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjEventfd {
    /// Target syncobj handle.
    pub handle: u32,
    /// `0` or `DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE`.
    pub flags: u32,
    /// Target timeline point (`0` for binary).
    pub point: u64,
    /// Existing `eventfd` descriptor.
    pub fd: i32,
    /// Must be zero.
    pub pad: u32,
}

/// Mirror of `struct drm_syncobj_array` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjArray {
    /// Pointer to handle array.
    pub handles: u64,
    /// Number of handles.
    pub count_handles: u32,
    /// Must be zero.
    pub pad: u32,
}

/// Mirror of `struct drm_syncobj_timeline_array` (24 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DrmSyncobjTimelineArray {
    /// Pointer to handle array.
    pub handles: u64,
    /// Pointer to point array.
    pub points: u64,
    /// Number of handles/points.
    pub count_handles: u32,
    /// `DRM_SYNCOBJ_QUERY_FLAGS_*` or `0`.
    pub flags: u32,
}

const _: () = {
    assert!(size_of::<DrmSyncobjCreate>() == 8);
    assert!(size_of::<DrmSyncobjDestroy>() == 8);
    assert!(size_of::<DrmSyncobjHandle>() == 24);
    assert!(align_of::<DrmSyncobjHandle>() == 8);
    assert!(size_of::<DrmSyncobjTransfer>() == 32);
    assert!(size_of::<DrmSyncobjWait>() == 40);
    assert!(size_of::<DrmSyncobjTimelineWait>() == 48);
    assert!(size_of::<DrmSyncobjEventfd>() == 24);
    assert!(size_of::<DrmSyncobjArray>() == 16);
    assert!(size_of::<DrmSyncobjTimelineArray>() == 24);
};

/// Errors returned by [`TimelineSyncobj`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncobjError {
    /// Unknown flags, non-zero pad, or negative timeout where prohibited.
    InvalidArgument,
    /// Timeline waiter table full.
    TableFull,
    /// Monotonic wait deadline expired (`ETIMEDOUT`).
    TimedOut,
    /// Requested `eventfd` was not registered.
    NotFound,
}

/// Outcome of evaluating a syncobj wait request against a monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitStatus {
    /// Target timeline point is satisfied.
    Ready,
    /// Still waiting before the deadline expires.
    Pending,
}

/// Registered `eventfd` waiter entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventfdWaiter {
    /// Target `eventfd` descriptor.
    pub fd: i32,
    /// Target timeline point.
    pub point: u64,
    /// Wait for submission (`WAIT_AVAILABLE`) instead of signal.
    pub wait_available: bool,
}

/// Validates `HANDLE_TO_FD` / `FD_TO_HANDLE` flag combinations.
pub const fn validate_handle_fd_flags(flags: u32, point: u64) -> Result<(), SyncobjError> {
    let allowed =
        DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE | DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE;
    if (flags & !allowed) != 0 {
        return Err(SyncobjError::InvalidArgument);
    }
    if (flags & DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE) != 0
        && (flags & DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE) == 0
    {
        return Err(SyncobjError::InvalidArgument);
    }
    if (flags & DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE) == 0 && point != 0 {
        return Err(SyncobjError::InvalidArgument);
    }
    Ok(())
}

/// Pure-safe binary + timeline syncobj state with monotonic points and `eventfd` waiters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimelineSyncobj<const MAX_EVENTFDS: usize> {
    signaled_point: u64,
    submitted_point: u64,
    eventfds: [Option<EventfdWaiter>; MAX_EVENTFDS],
}

impl<const MAX_EVENTFDS: usize> TimelineSyncobj<MAX_EVENTFDS> {
    /// Creates a new syncobj (signaled at point `0` when `initially_signaled` is set).
    #[must_use]
    pub const fn new(initially_signaled: bool) -> Self {
        let initial = if initially_signaled { 1 } else { 0 };
        Self {
            signaled_point: initial,
            submitted_point: initial,
            eventfds: [None; MAX_EVENTFDS],
        }
    }

    /// Queries either `last_submitted` or `signaled` timeline point.
    pub const fn query(&self, flags: u32) -> Result<u64, SyncobjError> {
        if (flags & !DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED) != 0 {
            return Err(SyncobjError::InvalidArgument);
        }
        if (flags & DRM_SYNCOBJ_QUERY_FLAGS_LAST_SUBMITTED) != 0 {
            Ok(self.submitted_point)
        } else {
            Ok(self.signaled_point)
        }
    }

    /// Records fence submission up to `point` monotonically.
    pub fn submit(&mut self, point: u64) -> usize {
        if point > self.submitted_point {
            self.submitted_point = point;
        }
        self.drain_ready_eventfds()
    }

    /// Signals timeline up to `point` monotonically and drains triggered `eventfd`s.
    pub fn signal(&mut self, point: u64) -> usize {
        let target = if point == 0 {
            self.signaled_point.max(1)
        } else {
            point
        };
        if target > self.signaled_point {
            self.signaled_point = target;
        }
        if target > self.submitted_point {
            self.submitted_point = target;
        }
        self.drain_ready_eventfds()
    }

    /// Resets binary syncobj state and cancels all pending `eventfd` registrations.
    pub fn reset(&mut self) {
        self.signaled_point = 0;
        self.submitted_point = 0;
        let mut i = 0;
        while i < MAX_EVENTFDS {
            self.eventfds[i] = None;
            i += 1;
        }
    }

    /// Registers an `eventfd` waiter; returns `Ok(true)` if already satisfied
    /// (signaled immediately without queuing) or `Ok(false)` if queued.
    pub fn register_eventfd(&mut self, waiter: EventfdWaiter) -> Result<bool, SyncobjError> {
        if waiter.fd < 0 {
            return Err(SyncobjError::InvalidArgument);
        }
        if self.is_waiter_ready(waiter) {
            return Ok(true);
        }
        let mut i = 0;
        while i < MAX_EVENTFDS {
            if self.eventfds[i].is_none() {
                self.eventfds[i] = Some(waiter);
                return Ok(false);
            }
            i += 1;
        }
        Err(SyncobjError::TableFull)
    }

    /// Cancels a pending `eventfd` registration on timeout/close.
    pub fn cancel_eventfd(&mut self, fd: i32) -> Result<(), SyncobjError> {
        let mut i = 0;
        while i < MAX_EVENTFDS {
            if let Some(w) = self.eventfds[i]
                && w.fd == fd
            {
                self.eventfds[i] = None;
                return Ok(());
            }
            i += 1;
        }
        Err(SyncobjError::NotFound)
    }

    /// Number of pending `eventfd` waiters.
    #[must_use]
    pub fn pending_eventfds(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < MAX_EVENTFDS {
            if self.eventfds[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Transfers fence availability/signal state from `src_point` on `self` to
    /// `dst_point` on `dst`, matching `DRM_IOCTL_SYNCOBJ_TRANSFER`.
    pub fn transfer_to(
        &self,
        dst: &mut Self,
        src_point: u64,
        dst_point: u64,
    ) -> Result<usize, SyncobjError> {
        let src_req = if src_point == 0 { 1 } else { src_point };
        if self.signaled_point >= src_req {
            Ok(dst.signal(dst_point))
        } else if self.submitted_point >= src_req {
            Ok(dst.submit(if dst_point == 0 { 1 } else { dst_point }))
        } else {
            Ok(0)
        }
    }

    /// Evaluates a monotonic timeline wait request against `now_nsec`.
    /// Negative `timeout_nsec` is treated as immediate non-blocking poll (`0`).
    pub const fn check_wait_deadline(
        &self,
        target_point: u64,
        flags: u32,
        timeout_nsec: i64,
        now_nsec: u64,
    ) -> Result<WaitStatus, SyncobjError> {
        if (flags & !SYNCOBJ_WAIT_VALID_FLAGS) != 0 {
            return Err(SyncobjError::InvalidArgument);
        }
        let req = if target_point == 0 { 1 } else { target_point };
        let ready = if (flags & DRM_SYNCOBJ_WAIT_FLAGS_WAIT_AVAILABLE) != 0 {
            self.submitted_point >= req
        } else {
            self.signaled_point >= req
        };
        if ready {
            return Ok(WaitStatus::Ready);
        }
        if timeout_nsec <= 0 {
            return Err(SyncobjError::TimedOut);
        }
        let deadline = timeout_nsec as u64;
        if now_nsec >= deadline {
            return Err(SyncobjError::TimedOut);
        }
        Ok(WaitStatus::Pending)
    }

    const fn is_waiter_ready(&self, waiter: EventfdWaiter) -> bool {
        let req = if waiter.point == 0 { 1 } else { waiter.point };
        if waiter.wait_available {
            self.submitted_point >= req
        } else {
            self.signaled_point >= req
        }
    }

    fn drain_ready_eventfds(&mut self) -> usize {
        let mut fired = 0;
        let mut i = 0;
        while i < MAX_EVENTFDS {
            if let Some(w) = self.eventfds[i]
                && self.is_waiter_ready(w)
            {
                self.eventfds[i] = None;
                fired += 1;
            }
            i += 1;
        }
        fired
    }
}

/// Validates a `DRM_IOCTL_SYNCOBJ_TRANSFER` timeline request fail-closed.
pub const fn validate_timeline_transfer_req(
    src_point: u64,
    dst_point: u64,
    flags: u32,
) -> Result<(), SyncobjError> {
    if flags != 0 || src_point == 0 || dst_point == 0 {
        return Err(SyncobjError::InvalidArgument);
    }
    Ok(())
}

impl<const MAX_EVENTFDS: usize> TimelineSyncobj<MAX_EVENTFDS> {
    /// Signals `point` strictly monotonically, rejecting `0` or non-advancing
    /// points (`<= current signaled_point`) fail-closed.
    pub fn signal_monotonic_checked(&mut self, point: u64) -> Result<usize, SyncobjError> {
        if point == 0 || point <= self.signaled_point {
            return Err(SyncobjError::InvalidArgument);
        }
        Ok(self.signal(point))
    }

    /// Validates and monotonically transfers a signaled timeline point from
    /// `self` (`src_point`) to `dst` (`dst_point`), rejecting regressions.
    pub fn transfer_monotonic_checked(
        &self,
        dst: &mut Self,
        src_point: u64,
        dst_point: u64,
    ) -> Result<usize, SyncobjError> {
        validate_timeline_transfer_req(src_point, dst_point, 0)?;
        if self.signaled_point < src_point || dst_point <= dst.signaled_point {
            return Err(SyncobjError::InvalidArgument);
        }
        Ok(dst.signal(dst_point))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeline_signal_transfer_eventfd_and_timeout() {
        let mut src: TimelineSyncobj<4> = TimelineSyncobj::new(false);
        let mut dst: TimelineSyncobj<4> = TimelineSyncobj::new(false);
        assert_eq!(src.query(0), Ok(0));
        assert_eq!(
            src.register_eventfd(EventfdWaiter {
                fd: 5,
                point: 3,
                wait_available: false
            }),
            Ok(false)
        );
        assert_eq!(src.pending_eventfds(), 1);
        assert_eq!(
            src.check_wait_deadline(3, 0, 1000, 500),
            Ok(WaitStatus::Pending)
        );
        assert_eq!(
            src.check_wait_deadline(3, 0, 1000, 1000),
            Err(SyncobjError::TimedOut)
        );
        assert_eq!(src.signal(2), 0);
        assert_eq!(src.signal(1), 0);
        // Never regresses.
        assert_eq!(src.query(0), Ok(2));
        assert_eq!(src.signal(5), 1);
        assert_eq!(src.pending_eventfds(), 0);
        assert_eq!(
            src.check_wait_deadline(3, 0, 1000, 1000),
            Ok(WaitStatus::Ready)
        );
        src.transfer_to(&mut dst, 5, 7).unwrap();
        assert_eq!(dst.query(0), Ok(7));
        assert_eq!(
            validate_handle_fd_flags(
                DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_EXPORT_SYNC_FILE
                    | DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE,
                4
            ),
            Ok(())
        );
        assert_eq!(
            validate_handle_fd_flags(DRM_SYNCOBJ_HANDLE_TO_FD_FLAGS_TIMELINE, 4),
            Err(SyncobjError::InvalidArgument)
        );
    }

    #[test]
    fn monotonic_checked_signal_and_transfer_reject_regressions() {
        let mut src: TimelineSyncobj<4> = TimelineSyncobj::new(false);
        let mut dst: TimelineSyncobj<4> = TimelineSyncobj::new(false);
        assert_eq!(
            src.signal_monotonic_checked(0),
            Err(SyncobjError::InvalidArgument)
        );
        assert_eq!(src.signal_monotonic_checked(4), Ok(0));
        assert_eq!(
            src.signal_monotonic_checked(4),
            Err(SyncobjError::InvalidArgument)
        );
        assert_eq!(
            src.signal_monotonic_checked(2),
            Err(SyncobjError::InvalidArgument)
        );
        assert_eq!(
            validate_timeline_transfer_req(4, 0, 0),
            Err(SyncobjError::InvalidArgument)
        );
        assert_eq!(
            validate_timeline_transfer_req(4, 6, 1),
            Err(SyncobjError::InvalidArgument)
        );
        assert_eq!(src.transfer_monotonic_checked(&mut dst, 4, 6), Ok(0));
        assert_eq!(dst.query(0), Ok(6));
        assert_eq!(
            src.transfer_monotonic_checked(&mut dst, 4, 3),
            Err(SyncobjError::InvalidArgument)
        );
    }
}
