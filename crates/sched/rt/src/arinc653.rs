//! ARINC-653 Major/Minor Frame (`MAF`/`MIF`) deterministic partition
//! dispatcher and cross-core MIF release barrier (`DAB-278`).
//!
//! Composes directly with [`MultiCoreSchedule`] and [`MifBarrier`] without
//! duplicating schedule validation or barrier atomics.

use crate::RtError;
use crate::multicore::{BarrierArrival, CoreMask, MifBarrier, MultiCoreSchedule};
use crate::partition::PartitionId;

/// ARINC-653 module operating mode with fail-closed forward transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arinc653Mode {
    /// Initial cold-start configuration mode (no partition execution).
    ColdStart,
    /// Warm-start recovery mode (no partition execution).
    WarmStart,
    /// Normal cyclic MAF/MIF partition execution mode.
    Normal,
    /// Safe idle mode (all partition slots suppressed).
    Idle,
}

impl Arinc653Mode {
    /// Returns `true` iff transitioning from `self` to `next` is permitted by
    /// the ARINC-653 lifecycle state machine.
    #[inline]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::ColdStart, Self::WarmStart)
                | (Self::ColdStart, Self::Normal)
                | (Self::ColdStart, Self::Idle)
                | (Self::WarmStart, Self::Normal)
                | (Self::WarmStart, Self::Idle)
                | (Self::Normal, Self::Idle)
        )
    }
}

/// Dispatch decision returned by [`Arinc653Dispatcher::dispatch_at`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arinc653Slot {
    /// Module is not in `Normal` mode or `core` has no active window.
    Idle,
    /// `partition` owns `core` for `remaining_ns` before window end.
    PartitionActive {
        /// Partition scheduled to execute on `core`.
        partition: PartitionId,
        /// Minor-frame index containing the queried offset.
        mif_index: usize,
        /// Remaining nanoseconds until the active window ends.
        remaining_ns: u64,
    },
}

/// Pure remaining-window duration helper extracted for zero-`kani::assume`
/// Kani proofs.
#[inline]
pub const fn slot_remaining_ns(offset_ns: u64, window_end_ns: u64) -> Option<u64> {
    if offset_ns < window_end_ns {
        Some(window_end_ns - offset_ns)
    } else {
        None
    }
}

/// ARINC-653 deterministic partition dispatcher combining a validated
/// [`MultiCoreSchedule`], operating [`Arinc653Mode`], and cross-core
/// [`MifBarrier`].
pub struct Arinc653Dispatcher {
    schedule: MultiCoreSchedule,
    barrier: MifBarrier,
    mode: Arinc653Mode,
}

impl Arinc653Dispatcher {
    /// Creates a new dispatcher in [`Arinc653Mode::ColdStart`] covering all
    /// cores participating in `schedule`.
    pub fn new(schedule: MultiCoreSchedule) -> Result<Self, RtError> {
        let participants = CoreMask::first(schedule.num_cores());
        let barrier = MifBarrier::new(participants)?;
        Ok(Self {
            schedule,
            barrier,
            mode: Arinc653Mode::ColdStart,
        })
    }

    /// Current operating mode.
    #[inline]
    pub const fn mode(&self) -> Arinc653Mode {
        self.mode
    }

    /// Current global cross-core MIF release barrier generation.
    #[inline]
    pub fn barrier_generation(&self) -> u32 {
        self.barrier.generation()
    }

    /// Reference to the validated underlying MAF/MIF schedule.
    #[inline]
    pub const fn schedule(&self) -> &MultiCoreSchedule {
        &self.schedule
    }

    /// Transitions the module mode monotonically according to
    /// [`Arinc653Mode::can_transition_to`].
    pub fn set_mode(&mut self, next: Arinc653Mode) -> Result<(), RtError> {
        if !self.mode.can_transition_to(next) {
            return Err(RtError::InvalidSchedule);
        }
        self.mode = next;
        Ok(())
    }

    /// Computes the deterministic partition slot for `core` at
    /// `frame_offset_ns` inside the major frame.
    ///
    /// Returns [`Arinc653Slot::Idle`] whenever the module is not in
    /// [`Arinc653Mode::Normal`] or no validated window covers `(core, offset)`.
    pub fn dispatch_at(&self, core: usize, frame_offset_ns: u64) -> Arinc653Slot {
        if self.mode != Arinc653Mode::Normal {
            return Arinc653Slot::Idle;
        }
        if core >= self.schedule.num_cores() || frame_offset_ns >= self.schedule.major_frame_ns() {
            return Arinc653Slot::Idle;
        }
        let Some(window) = self.schedule.windows().iter().find(|w| {
            w.cores.contains(core) && w.start_ns <= frame_offset_ns && frame_offset_ns < w.end_ns
        }) else {
            return Arinc653Slot::Idle;
        };
        let Some(remaining_ns) = slot_remaining_ns(frame_offset_ns, window.end_ns) else {
            return Arinc653Slot::Idle;
        };
        let mif_index = self.schedule.minor_frame_at(frame_offset_ns);
        Arinc653Slot::PartitionActive {
            partition: window.partition,
            mif_index,
            remaining_ns,
        }
    }

    /// Arrives at the cross-core MIF release barrier for `generation`.
    ///
    /// The final arriving core returns [`BarrierArrival::Released`] and
    /// advances the generation counter atomically so every core starts the
    /// next minor frame together.
    #[inline]
    pub fn arrive_mif_barrier(&self, core: usize, generation: u32) -> BarrierArrival {
        self.barrier.arrive(core, generation)
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::multicore::{CoreBinding, CoreWindow};

    fn sample_schedule() -> MultiCoreSchedule {
        MultiCoreSchedule::new(
            1000,
            2,
            &[0, 500],
            &[
                CoreWindow {
                    partition: PartitionId(1),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(0).unwrap(),
                    start_ns: 0,
                    end_ns: 400,
                },
                CoreWindow {
                    partition: PartitionId(2),
                    binding: CoreBinding::Amp,
                    cores: CoreMask::single(1).unwrap(),
                    start_ns: 500,
                    end_ns: 900,
                },
            ],
        )
        .unwrap()
    }

    #[test]
    fn arinc653_mode_and_dispatch_enforce_boundaries() {
        let mut disp = Arinc653Dispatcher::new(sample_schedule()).unwrap();
        assert_eq!(disp.dispatch_at(0, 100), Arinc653Slot::Idle);
        disp.set_mode(Arinc653Mode::Normal).unwrap();
        assert_eq!(
            disp.set_mode(Arinc653Mode::ColdStart),
            Err(RtError::InvalidSchedule)
        );

        assert_eq!(
            disp.dispatch_at(0, 100),
            Arinc653Slot::PartitionActive {
                partition: PartitionId(1),
                mif_index: 0,
                remaining_ns: 300,
            }
        );
        assert_eq!(disp.dispatch_at(0, 400), Arinc653Slot::Idle);
        assert_eq!(
            disp.dispatch_at(1, 600),
            Arinc653Slot::PartitionActive {
                partition: PartitionId(2),
                mif_index: 1,
                remaining_ns: 300,
            }
        );
        assert_eq!(disp.dispatch_at(2, 100), Arinc653Slot::Idle);

        disp.set_mode(Arinc653Mode::Idle).unwrap();
        assert_eq!(disp.dispatch_at(0, 100), Arinc653Slot::Idle);
    }

    #[test]
    fn arinc653_barrier_releases_once_per_mif() {
        let disp = Arinc653Dispatcher::new(sample_schedule()).unwrap();
        assert_eq!(disp.arrive_mif_barrier(0, 0), BarrierArrival::Waiting);
        assert_eq!(disp.arrive_mif_barrier(1, 0), BarrierArrival::Released);
        assert_eq!(disp.barrier_generation(), 1);
    }
}
