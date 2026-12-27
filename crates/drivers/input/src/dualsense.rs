//! Clean-room RT `hidraw` DualSense bounded input/output report queue (`DAB-1716`).

extern crate alloc;
use alloc::collections::VecDeque;

/// Fixed DualSense USB input report size (bytes).
pub const DUALSENSE_INPUT_REPORT_BYTES: usize = 64;
/// Fixed DualSense USB output report size (bytes).
pub const DUALSENSE_OUTPUT_REPORT_BYTES: usize = 48;
/// Maximum queued RT `hidraw` reports before backpressure drop-new.
pub const MAX_DUALSENSE_QUEUE_DEPTH: usize = 64;

/// Bounded RT DualSense `hidraw` output command (rumble + adaptive triggers).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DualSenseOutputReport {
    /// Right motor rumble intensity (`0..=255`).
    pub rumble_right: u8,
    /// Left motor rumble intensity (`0..=255`).
    pub rumble_left: u8,
    /// Left adaptive trigger mode (`0` = off, `1..=6` = bounded resistance modes).
    pub trigger_left_mode: u8,
    /// Right adaptive trigger mode (`0` = off, `1..=6` = bounded resistance modes).
    pub trigger_right_mode: u8,
}

/// Errors returned by DualSense queue validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DualSenseError {
    /// Invalid report byte length.
    InvalidReportLen,
    /// Unsupported adaptive trigger mode (`> 6`).
    InvalidTriggerMode,
    /// RT report queue is full.
    QueueFull,
}

/// Validates a raw DualSense input report length.
#[must_use]
pub const fn is_valid_dualsense_input_len(len: usize) -> bool {
    len == DUALSENSE_INPUT_REPORT_BYTES
}

/// Bounded RT DualSense output report ring.
#[derive(Clone, Debug, Default)]
pub struct DualSenseQueue {
    reports: VecDeque<DualSenseOutputReport>,
}

impl DualSenseQueue {
    /// Creates an empty RT DualSense queue.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enqueues a validated DualSense output report.
    pub fn push(&mut self, report: DualSenseOutputReport) -> Result<(), DualSenseError> {
        if report.trigger_left_mode > 6 || report.trigger_right_mode > 6 {
            return Err(DualSenseError::InvalidTriggerMode);
        }
        if self.reports.len() >= MAX_DUALSENSE_QUEUE_DEPTH {
            return Err(DualSenseError::QueueFull);
        }
        self.reports.push_back(report);
        Ok(())
    }

    /// Dequeues the oldest output report in FIFO order.
    pub fn pop(&mut self) -> Option<DualSenseOutputReport> {
        self.reports.pop_front()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dualsense_queue_validates_modes_and_lengths() {
        assert!(is_valid_dualsense_input_len(DUALSENSE_INPUT_REPORT_BYTES));
        assert!(!is_valid_dualsense_input_len(12));
        let mut q = DualSenseQueue::new();
        assert_eq!(
            q.push(DualSenseOutputReport {
                rumble_right: 100,
                rumble_left: 50,
                trigger_left_mode: 7,
                trigger_right_mode: 0,
            }),
            Err(DualSenseError::InvalidTriggerMode)
        );
        assert!(
            q.push(DualSenseOutputReport {
                rumble_right: 100,
                rumble_left: 50,
                trigger_left_mode: 2,
                trigger_right_mode: 3,
            })
            .is_ok()
        );
        assert_eq!(q.pop().unwrap().trigger_right_mode, 3);
    }
}
