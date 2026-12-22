//! USB4 / ASM4242 tunnel bandwidth accounting and UAC2 isochronous audio
//! ring / clock-domain bounds for Cyrene peripherals (Focusrite Scarlett 4i4
//! and Realtek `ALC4080`/`ALC4082`).

/// Isochronous USB frame/microframe wrap modulus (2048 microframes = 256 ms).
pub const ISO_FRAME_MOD: u16 = 2048;
/// Supported USB4 dual-lane link capacity per direction in Mbps (40 Gbps).
pub const USB4_GEN3_X2_CAPACITY_MBPS: u32 = 40_000;
/// Maximum UAC2 channels supported per isochronous stream.
pub const UAC2_MAX_CHANNELS: u8 = 32;

/// Focusrite USB vendor ID.
pub const FOCUSRITE_USB_VENDOR: u16 = 0x1235;
/// Focusrite Scarlett 4i4 3rd Gen USB product ID.
pub const SCARLETT_4I4_GEN3_PID: u16 = 0x8212;
/// Focusrite Scarlett 4i4 4th Gen USB product ID.
pub const SCARLETT_4I4_GEN4_PID: u16 = 0x8219;
/// Realtek USB vendor ID (`ALC408x` codecs).
pub const REALTEK_USB_VENDOR: u16 = 0x0bda;
/// MSI/ASRock/Realtek `ALC4080` USB audio product ID marker.
pub const ALC4080_USB_PID: u16 = 0x4080;
/// Realtek `ALC4082` USB audio product ID marker.
pub const ALC4082_USB_PID: u16 = 0x4082;

/// Errors returned by USB4 tunnel and UAC2 bounds validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Usb4AudioError {
    /// Requested tunnel bandwidth exceeds remaining capacity.
    InsufficientBandwidth,
    /// Allocation ID or release request exceeded tracked allocation.
    InvalidBandwidthRelease,
    /// Unsupported sample rate, bit depth, or channel count.
    InvalidAudioFormat,
    /// Isochronous ring capacity invalid (must be power of two >= 2).
    InvalidRingCapacity,
    /// Isochronous ring full.
    RingFull,
}

/// Known Cyrene UAC2 audio hardware profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uac2DeviceKind {
    /// Focusrite Scarlett 4i4 (3rd or 4th Gen) USB audio interface.
    Scarlett4i4,
    /// Realtek `ALC4080` / `ALC4082` onboard USB Audio Class 2.0 codec.
    RealtekAlc408x,
}

/// Looks up a known Cyrene UAC2 audio device by USB `(vendor, product)`.
#[must_use]
pub const fn lookup_cyrene_uac2(vendor: u16, product: u16) -> Option<Uac2DeviceKind> {
    if vendor == FOCUSRITE_USB_VENDOR
        && (product == SCARLETT_4I4_GEN3_PID || product == SCARLETT_4I4_GEN4_PID)
    {
        return Some(Uac2DeviceKind::Scarlett4i4);
    }
    if vendor == REALTEK_USB_VENDOR && (product == ALC4080_USB_PID || product == ALC4082_USB_PID) {
        return Some(Uac2DeviceKind::RealtekAlc408x);
    }
    None
}

/// USB4 / ASM4242 tunneled bandwidth allocator enforcing conservation:
/// `allocated_mbps + available_mbps() == capacity_mbps`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usb4TunnelBandwidth {
    capacity_mbps: u32,
    allocated_mbps: u32,
    dp_mbps: u32,
    pcie_mbps: u32,
    usb3_mbps: u32,
}

impl Usb4TunnelBandwidth {
    /// Creates a new bandwidth budget for a USB4 link of `capacity_mbps`.
    #[must_use]
    pub const fn new(capacity_mbps: u32) -> Self {
        Self {
            capacity_mbps,
            allocated_mbps: 0,
            dp_mbps: 0,
            pcie_mbps: 0,
            usb3_mbps: 0,
        }
    }

    /// Total link capacity in Mbps.
    #[must_use]
    pub const fn capacity_mbps(&self) -> u32 {
        self.capacity_mbps
    }

    /// Currently reserved Mbps across DP, PCIe, and USB3 tunnels.
    #[must_use]
    pub const fn allocated_mbps(&self) -> u32 {
        self.allocated_mbps
    }

    /// Remaining unallocated Mbps.
    #[must_use]
    pub const fn available_mbps(&self) -> u32 {
        self.capacity_mbps - self.allocated_mbps
    }

    /// Reserves `mbps` for DisplayPort tunneling.
    pub fn alloc_dp(&mut self, mbps: u32) -> Result<(), Usb4AudioError> {
        self.reserve(mbps, 0)
    }

    /// Reserves `mbps` for PCIe tunneling.
    pub fn alloc_pcie(&mut self, mbps: u32) -> Result<(), Usb4AudioError> {
        self.reserve(mbps, 1)
    }

    /// Reserves `mbps` for USB3 tunneling.
    pub fn alloc_usb3(&mut self, mbps: u32) -> Result<(), Usb4AudioError> {
        self.reserve(mbps, 2)
    }

    /// Releases `mbps` from the DisplayPort tunnel budget.
    pub fn release_dp(&mut self, mbps: u32) -> Result<(), Usb4AudioError> {
        self.release(mbps, 0)
    }

    /// Releases `mbps` from the PCIe tunnel budget.
    pub fn release_pcie(&mut self, mbps: u32) -> Result<(), Usb4AudioError> {
        self.release(mbps, 1)
    }

    /// Releases `mbps` from the USB3 tunnel budget.
    pub fn release_usb3(&mut self, mbps: u32) -> Result<(), Usb4AudioError> {
        self.release(mbps, 2)
    }

    /// Checks total tunnel sum and capacity conservation.
    #[must_use]
    pub const fn conservation_holds(&self) -> bool {
        let sum = self
            .dp_mbps
            .saturating_add(self.pcie_mbps)
            .saturating_add(self.usb3_mbps);
        sum == self.allocated_mbps && self.allocated_mbps <= self.capacity_mbps
    }

    fn reserve(&mut self, mbps: u32, kind: u8) -> Result<(), Usb4AudioError> {
        if mbps == 0 || mbps > self.available_mbps() {
            return Err(Usb4AudioError::InsufficientBandwidth);
        }
        let next_total = self
            .allocated_mbps
            .checked_add(mbps)
            .ok_or(Usb4AudioError::InsufficientBandwidth)?;
        match kind {
            0 => {
                self.dp_mbps = self
                    .dp_mbps
                    .checked_add(mbps)
                    .ok_or(Usb4AudioError::InsufficientBandwidth)?;
            }
            1 => {
                self.pcie_mbps = self
                    .pcie_mbps
                    .checked_add(mbps)
                    .ok_or(Usb4AudioError::InsufficientBandwidth)?;
            }
            _ => {
                self.usb3_mbps = self
                    .usb3_mbps
                    .checked_add(mbps)
                    .ok_or(Usb4AudioError::InsufficientBandwidth)?;
            }
        }
        self.allocated_mbps = next_total;
        Ok(())
    }

    fn release(&mut self, mbps: u32, kind: u8) -> Result<(), Usb4AudioError> {
        let bucket = match kind {
            0 => &mut self.dp_mbps,
            1 => &mut self.pcie_mbps,
            _ => &mut self.usb3_mbps,
        };
        if mbps > *bucket || mbps > self.allocated_mbps {
            return Err(Usb4AudioError::InvalidBandwidthRelease);
        }
        *bucket -= mbps;
        self.allocated_mbps -= mbps;
        Ok(())
    }
}

/// Validated UAC2 clock domain and PCM stream parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uac2ClockDomain {
    /// Sample rate in Hz (`44100`, `48000`, `88200`, `96000`, `176400`, or `192000`).
    pub sample_rate_hz: u32,
    /// Slot width in bits (`16`, `24`, or `32`).
    pub bit_depth: u8,
    /// Active channel count (`1..=UAC2_MAX_CHANNELS`).
    pub channels: u8,
}

impl Uac2ClockDomain {
    /// Validates clock rate, bit depth, and channel count.
    pub const fn new(
        sample_rate_hz: u32,
        bit_depth: u8,
        channels: u8,
    ) -> Result<Self, Usb4AudioError> {
        let valid_rate = matches!(
            sample_rate_hz,
            44_100 | 48_000 | 88_200 | 96_000 | 176_400 | 192_000
        );
        let valid_depth = matches!(bit_depth, 16 | 24 | 32);
        if !valid_rate || !valid_depth || channels == 0 || channels > UAC2_MAX_CHANNELS {
            return Err(Usb4AudioError::InvalidAudioFormat);
        }
        Ok(Self {
            sample_rate_hz,
            bit_depth,
            channels,
        })
    }

    /// Bytes per audio sample frame across all channels.
    #[must_use]
    pub const fn bytes_per_frame(self) -> u32 {
        (self.bit_depth as u32 / 8) * (self.channels as u32)
    }

    /// Upper-bound bytes per 125 us USB High-Speed/SuperSpeed microframe (rounded up).
    #[must_use]
    pub const fn max_bytes_per_microframe(self) -> u32 {
        let samples_per_uf = self.sample_rate_hz.div_ceil(8000);
        samples_per_uf * self.bytes_per_frame()
    }
}

/// Bounded power-of-two UAC2 isochronous packet ring with wrap/conservation invariants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Uac2IsoRing<const N: usize> {
    prod: usize,
    cons: usize,
    pending: usize,
    next_frame: u16,
    total_enqueued: u64,
    total_drained: u64,
    overruns: u64,
    underruns: u64,
}

impl<const N: usize> Uac2IsoRing<N> {
    /// Creates an empty isochronous ring; `N` must be a power of two `>= 2`.
    pub const fn new() -> Result<Self, Usb4AudioError> {
        if N < 2 || !N.is_power_of_two() {
            return Err(Usb4AudioError::InvalidRingCapacity);
        }
        Ok(Self {
            prod: 0,
            cons: 0,
            pending: 0,
            next_frame: 0,
            total_enqueued: 0,
            total_drained: 0,
            overruns: 0,
            underruns: 0,
        })
    }

    /// Pending isochronous packets queued for hardware.
    #[must_use]
    pub const fn pending(&self) -> usize {
        self.pending
    }

    /// Current scheduled USB microframe index (`0..ISO_FRAME_MOD`).
    #[must_use]
    pub const fn next_frame(&self) -> u16 {
        self.next_frame
    }

    /// Count of rejected enqueue attempts due to ring full.
    #[must_use]
    pub const fn overruns(&self) -> u64 {
        self.overruns
    }

    /// Count of empty drain attempts.
    #[must_use]
    pub const fn underruns(&self) -> u64 {
        self.underruns
    }

    /// Schedules one isochronous packet and returns its modulo-2048 microframe index.
    pub fn enqueue(&mut self) -> Result<u16, Usb4AudioError> {
        if self.pending >= N {
            self.overruns = self.overruns.saturating_add(1);
            return Err(Usb4AudioError::RingFull);
        }
        let frame = self.next_frame;
        self.next_frame = (self.next_frame + 1) & (ISO_FRAME_MOD - 1);
        self.prod = (self.prod + 1) & (N - 1);
        self.pending += 1;
        self.total_enqueued = self.total_enqueued.saturating_add(1);
        Ok(frame)
    }

    /// Retires one completed isochronous packet; records an underrun if empty.
    pub fn drain_one(&mut self) -> bool {
        if self.pending == 0 {
            self.underruns = self.underruns.saturating_add(1);
            return false;
        }
        self.cons = (self.cons + 1) & (N - 1);
        self.pending -= 1;
        self.total_drained = self.total_drained.saturating_add(1);
        true
    }

    /// Returns `true` when indices, microframe bound, and counts are consistent.
    #[must_use]
    pub const fn conservation_holds(&self) -> bool {
        self.prod < N
            && self.cons < N
            && self.pending <= N
            && self.next_frame < ISO_FRAME_MOD
            && self.total_enqueued >= self.total_drained
            && (self.total_enqueued - self.total_drained) == (self.pending as u64)
    }
}
