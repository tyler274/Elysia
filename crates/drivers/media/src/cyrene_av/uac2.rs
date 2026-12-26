//! UAC2 clock-domain and lock-free SPSC isochronous ring models for Focusrite
//! Scarlett 4i4 Gen 4 (`1235:821a`) and Cyrene ALC408x (`26ce:0a0b`).

use crate::cyrene_av::sync::{AtomicUsize, Ordering};

/// Focusrite Scarlett 4i4 Gen 4 USB vendor ID.
pub const SCARLETT_4I4_GEN4_VID: u16 = 0x1235;
/// Focusrite Scarlett 4i4 Gen 4 USB product ID (`1235:821a`).
pub const SCARLETT_4I4_GEN4_PID: u16 = 0x821a;

/// Cyrene ALC408x (ASRock USB Audio) vendor ID (`26ce:0a0b`).
pub const ALC408X_VID: u16 = 0x26ce;
/// Cyrene ALC408x product ID (`26ce:0a0b`).
pub const ALC408X_PID: u16 = 0x0a0b;

/// Sentinel value returned by faulty/unplugged UAC2 clock queries (`DAB-1213`).
pub const UAC2_CLOCK_POISON_U32: u32 = 0xFFFF_FFFF;
/// Maximum architectural clock-selector input pin count validated here.
pub const UAC2_MAX_CLOCK_SELECTOR_PINS: u8 = 8;
/// USB 2.0 High-Speed maximum isochronous payload size per microframe in bytes.
pub const UAC2_MAX_ISOCH_PACKET_BYTES: usize = 1024;

/// Recognized Cyrene USB Audio Class 2.0 device families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uac2DeviceProfile {
    /// Focusrite Scarlett 4i4 Gen 4 (`1235:821a`).
    Scarlett4i4Gen4,
    /// Realtek/Cyrene ALC408x motherboard USB codec (`26ce:0a0b`).
    RealtekAlc408x,
}

impl Uac2DeviceProfile {
    /// Identify a supported Cyrene UAC2 device from USB VID/PID.
    #[must_use]
    pub const fn from_usb_id(vid: u16, pid: u16) -> Option<Self> {
        match (vid, pid) {
            (SCARLETT_4I4_GEN4_VID, SCARLETT_4I4_GEN4_PID) => Some(Self::Scarlett4i4Gen4),
            (ALC408X_VID, ALC408X_PID) | (0x0bda, 0x4080..=0x408f) => Some(Self::RealtekAlc408x),
            _ => None,
        }
    }

    /// Maximum supported sample rate in Hz.
    #[must_use]
    pub const fn max_sample_rate_hz(self) -> u32 {
        match self {
            Self::Scarlett4i4Gen4 => 192_000,
            Self::RealtekAlc408x => 384_000,
        }
    }

    /// Maximum supported PCM channel count per stream direction.
    #[must_use]
    pub const fn max_channels(self) -> u8 {
        match self {
            Self::Scarlett4i4Gen4 => 6,
            Self::RealtekAlc408x => 8,
        }
    }
}

/// UAC2 clock-domain and stream format configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uac2ClockDomain {
    /// Hardware profile.
    pub profile: Uac2DeviceProfile,
    /// Sample rate in Hz.
    pub sample_rate_hz: u32,
    /// Bits per sample (`16`, `24`, or `32`).
    pub bit_depth: u8,
    /// Active channel count.
    pub channels: u8,
}

/// Errors returned when validating a UAC2 clock domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uac2Error {
    /// Sample rate unsupported or exceeds hardware maximum.
    UnsupportedSampleRate,
    /// Bit depth not in `{16, 24, 32}`.
    UnsupportedBitDepth,
    /// Channel count is zero or exceeds device cap.
    InvalidChannels,
    /// Clock selector pin count or 1-based selected pin was out of bounds.
    InvalidClockSelector,
    /// Isochronous packet byte size was zero, overflowed, or exceeded USB HS ceiling.
    PacketOverflow,
}

/// Validates a 1-based UAC2 clock-selector pin against `num_pins`.
pub const fn validate_clock_selector(num_pins: u8, selected_pin: u8) -> Result<u8, Uac2Error> {
    if num_pins == 0
        || num_pins > UAC2_MAX_CLOCK_SELECTOR_PINS
        || selected_pin == 0
        || selected_pin > num_pins
    {
        return Err(Uac2Error::InvalidClockSelector);
    }
    Ok(selected_pin)
}

impl Uac2ClockDomain {
    /// Validate sample rate, bit depth, and channel bounds against `profile`.
    pub const fn validate(self) -> Result<(), Uac2Error> {
        let rate_ok = matches!(
            self.sample_rate_hz,
            44_100 | 48_000 | 88_200 | 96_000 | 176_400 | 192_000 | 384_000
        );
        if !rate_ok || self.sample_rate_hz > self.profile.max_sample_rate_hz() {
            return Err(Uac2Error::UnsupportedSampleRate);
        }
        if !matches!(self.bit_depth, 16 | 24 | 32) {
            return Err(Uac2Error::UnsupportedBitDepth);
        }
        if self.channels == 0 || self.channels > self.profile.max_channels() {
            return Err(Uac2Error::InvalidChannels);
        }
        Ok(())
    }

    /// Bytes occupied by one interleaved PCM frame (`channels * bytes_per_sample`).
    #[must_use]
    pub const fn frame_bytes(self) -> usize {
        let bps = match self.bit_depth {
            16 => 2usize,
            24 => 3usize,
            32 => 4usize,
            _ => 0usize,
        };
        (self.channels as usize) * bps
    }

    /// Computes checked byte size for `frames` PCM frames in one isochronous packet,
    /// enforcing domain validity and [`UAC2_MAX_ISOCH_PACKET_BYTES`].
    pub const fn checked_isoch_packet_bytes(self, frames: usize) -> Result<usize, Uac2Error> {
        if let Err(err) = self.validate() {
            return Err(err);
        }
        if frames == 0 {
            return Err(Uac2Error::PacketOverflow);
        }
        let Some(total) = self.frame_bytes().checked_mul(frames) else {
            return Err(Uac2Error::PacketOverflow);
        };
        if total == 0 || total > UAC2_MAX_ISOCH_PACKET_BYTES {
            return Err(Uac2Error::PacketOverflow);
        }
        Ok(total)
    }
}

/// Lock-free bounded SPSC isochronous frame ring (`N >= 2`, usable `N - 1`).
pub struct IsochRing<const N: usize> {
    head: AtomicUsize,
    tail: AtomicUsize,
}

impl<const N: usize> Default for IsochRing<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> IsochRing<N> {
    /// Construct an empty isochronous ring index tracker (`N >= 2`).
    #[must_use]
    pub fn new() -> Self {
        assert!(N >= 2, "IsochRing capacity must be >= 2");
        Self {
            head: AtomicUsize::new(0),
            tail: AtomicUsize::new(0),
        }
    }

    /// Usable slots (`N - 1`).
    #[must_use]
    pub const fn usable_capacity(&self) -> usize {
        N - 1
    }

    /// Reserve one producer slot, returning its index or `None` when full.
    pub fn try_produce(&self) -> Option<usize> {
        let head = self.head.load(Ordering::Relaxed);
        let next = if head + 1 >= N { 0 } else { head + 1 };
        let tail = self.tail.load(Ordering::Acquire);
        if next == tail {
            return None;
        }
        self.head.store(next, Ordering::Release);
        Some(head)
    }

    /// Release one consumer slot, returning its index or `None` when empty.
    pub fn try_consume(&self) -> Option<usize> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        if tail == head {
            return None;
        }
        let next = if tail + 1 >= N { 0 } else { tail + 1 };
        self.tail.store(next, Ordering::Release);
        Some(tail)
    }

    /// Snapshot of queued slots (`0..=N - 1`).
    #[must_use]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Acquire);
        let tail = self.tail.load(Ordering::Acquire);
        if head >= tail {
            head - tail
        } else {
            N - (tail - head)
        }
    }

    /// Returns `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(all(test, not(target_os = "none"), not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn uac2_profiles_and_ring_bounds() {
        assert_eq!(
            Uac2DeviceProfile::from_usb_id(SCARLETT_4I4_GEN4_VID, SCARLETT_4I4_GEN4_PID),
            Some(Uac2DeviceProfile::Scarlett4i4Gen4)
        );
        assert_eq!(
            Uac2DeviceProfile::from_usb_id(ALC408X_VID, ALC408X_PID),
            Some(Uac2DeviceProfile::RealtekAlc408x)
        );
        assert_eq!(Uac2DeviceProfile::from_usb_id(0x1235, 0x8219), None);
        assert_eq!(Uac2DeviceProfile::from_usb_id(0xffff, 0x0001), None);

        let scarlett_ok = Uac2ClockDomain {
            profile: Uac2DeviceProfile::Scarlett4i4Gen4,
            sample_rate_hz: 192_000,
            bit_depth: 24,
            channels: 4,
        };
        assert_eq!(scarlett_ok.validate(), Ok(()));
        assert_eq!(scarlett_ok.frame_bytes(), 12);

        let scarlett_too_fast = Uac2ClockDomain {
            sample_rate_hz: 384_000,
            ..scarlett_ok
        };
        assert_eq!(
            scarlett_too_fast.validate(),
            Err(Uac2Error::UnsupportedSampleRate)
        );

        let ring = IsochRing::<4>::new();
        assert_eq!(ring.usable_capacity(), 3);
        assert_eq!(ring.try_consume(), None);
        assert_eq!(ring.try_produce(), Some(0));
        assert_eq!(ring.try_produce(), Some(1));
        assert_eq!(ring.try_produce(), Some(2));
        assert_eq!(ring.try_produce(), None);
        assert_eq!(ring.try_consume(), Some(0));
        assert_eq!(ring.len(), 2);

        // Clock selector and checked isochronous packet bounds.
        assert_eq!(validate_clock_selector(2, 1), Ok(1));
        assert_eq!(
            validate_clock_selector(2, 0),
            Err(Uac2Error::InvalidClockSelector)
        );
        assert_eq!(
            validate_clock_selector(2, 3),
            Err(Uac2Error::InvalidClockSelector)
        );
        assert_eq!(
            validate_clock_selector(0, 1),
            Err(Uac2Error::InvalidClockSelector)
        );
        assert_eq!(scarlett_ok.checked_isoch_packet_bytes(48), Ok(576));
        assert_eq!(
            scarlett_ok.checked_isoch_packet_bytes(0),
            Err(Uac2Error::PacketOverflow)
        );
        assert_eq!(
            scarlett_ok.checked_isoch_packet_bytes(100),
            Err(Uac2Error::PacketOverflow)
        );
        assert_eq!(
            scarlett_ok.checked_isoch_packet_bytes(usize::MAX),
            Err(Uac2Error::PacketOverflow)
        );
        assert_eq!(
            (Uac2ClockDomain {
                sample_rate_hz: UAC2_CLOCK_POISON_U32,
                ..scarlett_ok
            })
            .validate(),
            Err(Uac2Error::UnsupportedSampleRate)
        );
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_isoch_ring_preserves_order_and_bounds() {
        loom::model(|| {
            let ring = Arc::new(IsochRing::<3>::new());
            let prod = Arc::clone(&ring);
            let t1 = thread::spawn(move || {
                let mut produced = 0usize;
                for _ in 0..2 {
                    if prod.try_produce().is_some() {
                        produced += 1;
                    }
                }
                produced
            });
            let mut consumed = 0usize;
            for _ in 0..2 {
                if ring.try_consume().is_some() {
                    consumed += 1;
                }
            }
            let produced = t1.join().unwrap();
            assert!(consumed <= produced);
            assert!(ring.len() <= ring.usable_capacity());
            assert_eq!(produced - consumed, ring.len());
        });
    }
}
