//! Pure-safe `#![no_std]` Atomic KMS multi-CRTC, connector hotplug, and
//! mixed-scale display state machine.
//!
//! Guarantees:
//! - All-or-nothing atomic [`KmsState::commit`]: validation runs on a staged
//!   snapshot, so any error leaves live CRTCs, connectors, planes, and FB
//!   refcounts completely unchanged.
//! - `TEST_ONLY` dry-run commits run the exact same validator with zero state
//!   mutation.
//! - Single-owner CRTC-to-connector exclusivity and plane-to-CRTC exclusivity.
//! - Safe connector hotplug: unplugging an active secondary connector detaches
//!   its CRTC and planes and releases every attached FB reference without
//!   disturbing other active CRTCs.
//! - Checked integer arithmetic for mixed-resolution layout and fractional
//!   scale factors (`500..=4000` permille, e.g. `1000` = 1.0x, `1250` = 1.25x,
//!   `1500` = 1.5x, `2000` = 2.0x).

/// Maximum number of CRTCs supported by [`KmsState`].
pub const MAX_CRTCS: usize = 8;

/// Maximum number of connectors supported by [`KmsState`].
pub const MAX_CONNECTORS: usize = 8;

/// Maximum number of planes supported by [`KmsState`].
pub const MAX_PLANES: usize = 16;

/// Maximum number of registered framebuffers tracked for refcounting.
pub const MAX_FBS: usize = 32;

/// Minimum allowed fractional scale factor in permille (`0.5x`).
pub const MIN_SCALE_PERMILLE: u16 = 500;

/// Unit (unscaled) factor in permille (`1.0x`).
pub const UNIT_SCALE_PERMILLE: u16 = 1_000;

/// Maximum allowed fractional scale factor in permille (`4.0x`).
pub const MAX_SCALE_PERMILLE: u16 = 4_000;

/// Maximum permitted framebuffer dimension along either axis in pixels.
pub const MAX_FB_DIMENSION: u32 = 16_384;

/// DPMS power state for a CRTC output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DpmsState {
    /// Active signal output.
    On,
    /// Standby low-power state.
    Standby,
    /// Suspend low-power state.
    Suspend,
    /// Output powered off.
    Off,
}

/// Physical connection state of a display connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorStatus {
    /// Display sink is connected and ready for modeset.
    Connected,
    /// No display sink is currently attached.
    Disconnected,
}

/// Hardware plane role.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaneType {
    /// Scanout primary plane backing the CRTC.
    Primary,
    /// Composite overlay plane.
    Overlay,
    /// Hardware cursor plane.
    Cursor,
}

/// Display timing mode description.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisplayMode {
    /// Horizontal active pixels (`>= 1`).
    pub width: u32,
    /// Vertical active pixels (`>= 1`).
    pub height: u32,
    /// Refresh rate in millihertz (e.g. `60_000` for 60 Hz, `>= 1`).
    pub refresh_mhz: u32,
}

impl DisplayMode {
    /// Returns `true` if dimensions and refresh rate are nonzero and bounded.
    pub const fn is_valid(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.refresh_mhz > 0
            && self.width <= 16_384
            && self.height <= 16_384
    }

    /// Returns total logical pixel area computed with overflow checking.
    pub const fn checked_area(&self) -> Option<u64> {
        (self.width as u64).checked_mul(self.height as u64)
    }
}

/// Axis-aligned pixel rectangle used for framebuffer source and CRTC destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    /// Left coordinate in pixels.
    pub x: u32,
    /// Top coordinate in pixels.
    pub y: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
}

impl Rect {
    /// Zero-sized origin rectangle.
    pub const ZERO: Self = Self {
        x: 0,
        y: 0,
        width: 0,
        height: 0,
    };

    /// Returns `true` if the rectangle has nonzero area and does not overflow `u32`.
    pub const fn is_valid(&self) -> bool {
        self.width > 0
            && self.height > 0
            && self.x.checked_add(self.width).is_some()
            && self.y.checked_add(self.height).is_some()
    }

    /// Returns `true` if this rectangle lies completely inside `0..max_w x 0..max_h`.
    pub const fn fits_within(&self, max_w: u32, max_h: u32) -> bool {
        if !self.is_valid() {
            return false;
        }
        let Some(right) = self.x.checked_add(self.width) else {
            return false;
        };
        let Some(bottom) = self.y.checked_add(self.height) else {
            return false;
        };
        right <= max_w && bottom <= max_h
    }

    /// Returns `true` if two valid rectangles overlap with nonzero area.
    pub const fn overlaps(&self, other: &Self) -> bool {
        if !self.is_valid() || !other.is_valid() {
            return false;
        }
        let Some(a_r) = self.x.checked_add(self.width) else {
            return false;
        };
        let Some(a_b) = self.y.checked_add(self.height) else {
            return false;
        };
        let Some(b_r) = other.x.checked_add(other.width) else {
            return false;
        };
        let Some(b_b) = other.y.checked_add(other.height) else {
            return false;
        };
        self.x < b_r && other.x < a_r && self.y < b_b && other.y < a_b
    }
}

/// Validates a fractional/integer scale factor in permille (`500..=4000`).
pub const fn is_valid_scale_permille(scale_permille: u16) -> bool {
    scale_permille >= MIN_SCALE_PERMILLE && scale_permille <= MAX_SCALE_PERMILLE
}

/// Computes logical extent for a physical mode size and permille scale factor
/// (rounded up with checked arithmetic so fractional scales never clip).
pub const fn logical_extent_for_scale(physical_px: u32, scale_permille: u16) -> Option<u32> {
    if physical_px == 0 || !is_valid_scale_permille(scale_permille) {
        return None;
    }
    let Some(numerator) = (physical_px as u64).checked_mul(UNIT_SCALE_PERMILLE as u64) else {
        return None;
    };
    let scale = scale_permille as u64;
    let Some(sum) = numerator.checked_add(scale - 1) else {
        return None;
    };
    let rounded = sum / scale;
    if rounded == 0 || rounded > u32::MAX as u64 {
        return None;
    }
    Some(rounded as u32)
}

/// Registered scanout framebuffer metadata and active reference count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferInfo {
    /// Unique nonzero framebuffer identifier.
    pub fb_id: u32,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Row stride in bytes.
    pub pitch_bytes: u32,
    /// Number of active plane attachments referencing this framebuffer.
    pub refcount: u32,
}

/// Live state for a single CRTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrtcState {
    /// Whether this CRTC is actively scanning out.
    pub enabled: bool,
    /// Active display mode when enabled.
    pub mode: Option<DisplayMode>,
    /// Power state for the CRTC output.
    pub dpms: DpmsState,
    /// Scale factor in permille (`MIN_SCALE_PERMILLE..=MAX_SCALE_PERMILLE`).
    pub scale_permille: u16,
    /// Exclusively bound connector index, if any.
    pub connector_id: Option<u8>,
    /// Logical desktop X origin in pixels.
    pub layout_x: u32,
    /// Logical desktop Y origin in pixels.
    pub layout_y: u32,
}

impl CrtcState {
    /// Disabled default CRTC state.
    pub const fn disabled() -> Self {
        Self {
            enabled: false,
            mode: None,
            dpms: DpmsState::Off,
            scale_permille: UNIT_SCALE_PERMILLE,
            connector_id: None,
            layout_x: 0,
            layout_y: 0,
        }
    }

    /// Returns the logical desktop rectangle occupied by this active CRTC.
    pub const fn logical_rect(&self) -> Option<Rect> {
        if !self.enabled {
            return None;
        }
        let Some(mode) = self.mode else {
            return None;
        };
        let Some(w) = logical_extent_for_scale(mode.width, self.scale_permille) else {
            return None;
        };
        let Some(h) = logical_extent_for_scale(mode.height, self.scale_permille) else {
            return None;
        };
        let rect = Rect {
            x: self.layout_x,
            y: self.layout_y,
            width: w,
            height: h,
        };
        if rect.is_valid() { Some(rect) } else { None }
    }
}

/// Live state for a display connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorState {
    /// Physical connection status.
    pub status: ConnectorStatus,
    /// Preferred mode reported by the sink when connected.
    pub preferred_mode: Option<DisplayMode>,
    /// CRTC currently driving this connector, if any.
    pub crtc_id: Option<u8>,
    /// Monotonic counter incremented on every plug/unplug transition.
    pub hotplug_epoch: u64,
    /// Linux DRM/KMS `Content Protection` connector property.
    pub content_protection: crate::hdcp::ContentProtection,
    /// Linux DRM/KMS `HDCP Content Type` connector property.
    pub hdcp_content_type: crate::hdcp::HdcpContentType,
}

impl ConnectorState {
    /// Disconnected default connector state.
    pub const fn disconnected() -> Self {
        Self {
            status: ConnectorStatus::Disconnected,
            preferred_mode: None,
            crtc_id: None,
            hotplug_epoch: 0,
            content_protection: crate::hdcp::ContentProtection::Undesired,
            hdcp_content_type: crate::hdcp::HdcpContentType::Type0,
        }
    }
}

/// Live state for a hardware display plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneState {
    /// Plane role (primary, overlay, or cursor).
    pub kind: PlaneType,
    /// Owning CRTC index when enabled.
    pub crtc_id: Option<u8>,
    /// Attached framebuffer ID when enabled.
    pub fb_id: Option<u32>,
    /// Source crop rectangle inside the framebuffer.
    pub src_rect: Rect,
    /// Destination rectangle inside the CRTC active mode.
    pub dst_rect: Rect,
    /// Stacking z-order (higher renders on top).
    pub zpos: u8,
}

impl PlaneState {
    /// Disabled plane with the given role.
    pub const fn disabled(kind: PlaneType) -> Self {
        Self {
            kind,
            crtc_id: None,
            fb_id: None,
            src_rect: Rect::ZERO,
            dst_rect: Rect::ZERO,
            zpos: 0,
        }
    }
}

/// Desired update for one CRTC within an atomic commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CrtcUpdate {
    /// Desired enabled state.
    pub enabled: bool,
    /// Desired display mode when enabling.
    pub mode: Option<DisplayMode>,
    /// Desired DPMS power state.
    pub dpms: DpmsState,
    /// Desired scale factor in permille.
    pub scale_permille: u16,
    /// Connector index to drive exclusively when enabled.
    pub connector_id: Option<u8>,
    /// Logical desktop X origin in pixels.
    pub layout_x: u32,
    /// Logical desktop Y origin in pixels.
    pub layout_y: u32,
}

/// Desired update for one plane within an atomic commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneUpdate {
    /// Target CRTC index (`None` disables the plane).
    pub crtc_id: Option<u8>,
    /// Framebuffer ID (`None` disables the plane).
    pub fb_id: Option<u32>,
    /// Source crop rectangle inside the framebuffer.
    pub src_rect: Rect,
    /// Destination rectangle inside the CRTC active mode.
    pub dst_rect: Rect,
    /// Stacking z-order.
    pub zpos: u8,
}

/// All-or-nothing atomic KMS commit request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AtomicCommitRequest<const NC: usize = MAX_CRTCS, const NP: usize = MAX_PLANES> {
    /// Optional per-CRTC state updates.
    pub crtcs: [Option<CrtcUpdate>; NC],
    /// Optional per-plane state updates.
    pub planes: [Option<PlaneUpdate>; NP],
    /// When `true`, validate identically without mutating live state.
    pub test_only: bool,
    /// Must be `true` to enable/disable CRTCs or change mode/connector bindings.
    pub allow_modeset: bool,
    /// When `true`, reject overlapping logical CRTC rectangles in extended layout.
    pub reject_overlapping_crtcs: bool,
}

impl<const NC: usize, const NP: usize> AtomicCommitRequest<NC, NP> {
    /// Empty no-op commit request.
    pub const fn empty(test_only: bool, allow_modeset: bool) -> Self {
        Self {
            crtcs: [None; NC],
            planes: [None; NP],
            test_only,
            allow_modeset,
            reject_overlapping_crtcs: true,
        }
    }
}

/// Summary returned after a successful atomic commit (or `TEST_ONLY` check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommitSummary {
    /// Whether this was a non-mutating `TEST_ONLY` validation.
    pub test_only: bool,
    /// Number of active CRTCs in the resulting state.
    pub active_crtcs: usize,
    /// Number of active planes in the resulting state.
    pub active_planes: usize,
    /// Number of CRTCs that underwent a modeset or connector change.
    pub modesets: usize,
    /// Number of framebuffer references acquired by this commit.
    pub refs_acquired: u32,
    /// Number of framebuffer references released by this commit.
    pub refs_released: u32,
}

/// Result of a connector hotplug event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotplugReport {
    /// Connector that transitioned.
    pub connector_id: u8,
    /// New connection status.
    pub status: ConnectorStatus,
    /// CRTC automatically detached during unplug, if any.
    pub detached_crtc: Option<u8>,
    /// Number of planes detached during unplug.
    pub detached_planes: usize,
    /// Number of framebuffer references released during unplug.
    pub refs_released: u32,
    /// Updated monotonic hotplug epoch for this connector.
    pub hotplug_epoch: u64,
}

/// Errors returned by Atomic KMS operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KmsError {
    /// CRTC, connector, or plane index is out of range.
    InvalidId,
    /// Display mode dimensions or refresh rate are invalid.
    InvalidMode,
    /// Scale factor lies outside `MIN_SCALE_PERMILLE..=MAX_SCALE_PERMILLE` or overflows.
    InvalidScale,
    /// Source or destination rectangle is zero-sized, overflows, or exceeds bounds.
    InvalidRect,
    /// Referenced framebuffer ID is invalid or unregistered.
    UnknownFramebuffer,
    /// Framebuffer table is full.
    FramebufferTableFull,
    /// Framebuffer already registered with the same ID.
    DuplicateFramebuffer,
    /// Cannot unregister a framebuffer still referenced by an active plane.
    FramebufferInUse,
    /// Attempted to bind a CRTC to a disconnected connector.
    ConnectorDisconnected,
    /// Two active CRTCs attempted to drive the same connector.
    ConnectorAlreadyBound,
    /// Enabled CRTC is missing a connector binding or mode.
    InvalidCrtcConfig,
    /// Disabled CRTC must use `DpmsState::Off`.
    InvalidDpmsState,
    /// Plane update targets a disabled or invalid CRTC.
    PlaneOnDisabledCrtc,
    /// Plane update partially specifies `crtc_id` or `fb_id`.
    IncompletePlaneBinding,
    /// CRTC or connector mode change requested without `allow_modeset = true`.
    ModesetRequired,
    /// Two active CRTCs overlap in extended desktop layout.
    OverlappingCrtcLayout,
    /// Framebuffer refcount overflowed `u32`.
    RefcountOverflow,
    /// Framebuffer refcount underflowed below `0`.
    RefcountUnderflow,
    /// Framebuffer dimensions or stride exceed bounds, are inconsistent, or overflow `u32`.
    InvalidFramebuffer,
}

/// Default-sized Atomic KMS device state (`8` CRTCs, `8` connectors, `16` planes, `32` FBs).
pub type KmsState = KmsTable<MAX_CRTCS, MAX_CONNECTORS, MAX_PLANES, MAX_FBS>;

/// Complete fixed-capacity Atomic KMS device state parameterized by table bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KmsTable<const NC: usize, const NCONN: usize, const NP: usize, const NFB: usize> {
    crtcs: [CrtcState; NC],
    connectors: [ConnectorState; NCONN],
    planes: [PlaneState; NP],
    fbs: [Option<FramebufferInfo>; NFB],
    commit_seq: u64,
}

impl<const NC: usize, const NCONN: usize, const NP: usize, const NFB: usize> Default
    for KmsTable<NC, NCONN, NP, NFB>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<const NC: usize, const NCONN: usize, const NP: usize, const NFB: usize>
    KmsTable<NC, NCONN, NP, NFB>
{
    /// Creates a clean KMS state with all CRTCs disabled, connectors
    /// disconnected, and planes partitioned evenly (primary + overlay/cursor).
    pub const fn new() -> Self {
        let mut planes = [PlaneState::disabled(PlaneType::Overlay); NP];
        let mut i = 0;
        let primary_count = if NC < NP { NC } else { NP };
        while i < primary_count {
            planes[i] = PlaneState::disabled(PlaneType::Primary);
            i += 1;
        }
        Self {
            crtcs: [CrtcState::disabled(); NC],
            connectors: [ConnectorState::disconnected(); NCONN],
            planes,
            fbs: [None; NFB],
            commit_seq: 0,
        }
    }

    /// Monotonic counter of committed (non-`TEST_ONLY`) atomic commits.
    pub const fn commit_seq(&self) -> u64 {
        self.commit_seq
    }

    /// Reads the state of a CRTC.
    pub const fn crtc(&self, id: usize) -> Option<CrtcState> {
        if id < NC { Some(self.crtcs[id]) } else { None }
    }

    /// Reads the state of a connector.
    pub const fn connector(&self, id: usize) -> Option<ConnectorState> {
        if id < NCONN {
            Some(self.connectors[id])
        } else {
            None
        }
    }

    /// Reads the state of a plane.
    pub const fn plane(&self, id: usize) -> Option<PlaneState> {
        if id < NP { Some(self.planes[id]) } else { None }
    }

    /// Reads registered framebuffer metadata by ID.
    pub fn framebuffer(&self, fb_id: u32) -> Option<FramebufferInfo> {
        self.fbs
            .iter()
            .flatten()
            .copied()
            .find(|fb| fb.fb_id == fb_id)
    }

    /// Validates framebuffer dimensions and byte stride, returning total byte size
    /// on success without integer overflow (`CWE-190`).
    pub const fn validate_framebuffer_dims(
        width: u32,
        height: u32,
        pitch_bytes: u32,
    ) -> Result<u32, KmsError> {
        if width == 0
            || height == 0
            || pitch_bytes == 0
            || width > MAX_FB_DIMENSION
            || height > MAX_FB_DIMENSION
            || pitch_bytes < width
        {
            return Err(KmsError::InvalidFramebuffer);
        }
        match pitch_bytes.checked_mul(height) {
            Some(total) => Ok(total),
            None => Err(KmsError::InvalidFramebuffer),
        }
    }

    /// Validates framebuffer dimensions against an explicit byte-aligned `bpp`
    /// (`8..=64`, multiple of 8), ensuring `pitch_bytes >= width * (bpp / 8)`.
    pub const fn validate_framebuffer_dims_for_bpp(
        width: u32,
        height: u32,
        bpp: u32,
        pitch_bytes: u32,
    ) -> Result<u32, KmsError> {
        if bpp == 0 || bpp > 64 || (bpp & 7) != 0 {
            return Err(KmsError::InvalidFramebuffer);
        }
        let Some(min_pitch) = width.checked_mul(bpp >> 3) else {
            return Err(KmsError::InvalidFramebuffer);
        };
        if pitch_bytes < min_pitch {
            return Err(KmsError::InvalidFramebuffer);
        }
        Self::validate_framebuffer_dims(width, height, pitch_bytes)
    }

    /// Registers a new scanout framebuffer with initial `refcount = 0`.
    pub fn register_fb(
        &mut self,
        fb_id: u32,
        width: u32,
        height: u32,
        pitch_bytes: u32,
    ) -> Result<(), KmsError> {
        if fb_id == 0 {
            return Err(KmsError::UnknownFramebuffer);
        }
        let _total_bytes = Self::validate_framebuffer_dims(width, height, pitch_bytes)?;
        if self.find_fb_idx(fb_id).is_some() {
            return Err(KmsError::DuplicateFramebuffer);
        }
        let slot = self
            .fbs
            .iter_mut()
            .find(|s| s.is_none())
            .ok_or(KmsError::FramebufferTableFull)?;
        *slot = Some(FramebufferInfo {
            fb_id,
            width,
            height,
            pitch_bytes,
            refcount: 0,
        });
        Ok(())
    }

    /// Unregisters a framebuffer only when no active plane references it.
    pub fn unregister_fb(&mut self, fb_id: u32) -> Result<(), KmsError> {
        let idx = self
            .find_fb_idx(fb_id)
            .ok_or(KmsError::UnknownFramebuffer)?;
        let fb = self.fbs[idx].ok_or(KmsError::UnknownFramebuffer)?;
        if fb.refcount != 0 {
            return Err(KmsError::FramebufferInUse);
        }
        self.fbs[idx] = None;
        Ok(())
    }

    /// Handles a connector hotplug-connect event without disturbing active CRTCs.
    pub fn hotplug_connect(
        &mut self,
        connector_id: usize,
        preferred_mode: DisplayMode,
    ) -> Result<HotplugReport, KmsError> {
        if connector_id >= NCONN {
            return Err(KmsError::InvalidId);
        }
        if !preferred_mode.is_valid() {
            return Err(KmsError::InvalidMode);
        }
        let conn = &mut self.connectors[connector_id];
        conn.status = ConnectorStatus::Connected;
        conn.preferred_mode = Some(preferred_mode);
        conn.hotplug_epoch = conn.hotplug_epoch.saturating_add(1);
        Ok(HotplugReport {
            connector_id: connector_id as u8,
            status: ConnectorStatus::Connected,
            detached_crtc: None,
            detached_planes: 0,
            refs_released: 0,
            hotplug_epoch: conn.hotplug_epoch,
        })
    }

    /// Handles a connector hotplug-disconnect event: cleanly detaches any
    /// bound CRTC and all of its planes, releasing every attached FB ref
    /// without disturbing any other active CRTC.
    pub fn hotplug_disconnect(&mut self, connector_id: usize) -> Result<HotplugReport, KmsError> {
        if connector_id >= NCONN {
            return Err(KmsError::InvalidId);
        }
        let detached_crtc = self.connectors[connector_id].crtc_id;
        let mut detached_planes = 0usize;
        let mut refs_released = 0u32;

        if let Some(crtc_u8) = detached_crtc {
            let crtc_idx = crtc_u8 as usize;
            if crtc_idx < NC {
                for p_idx in 0..NP {
                    if self.planes[p_idx].crtc_id == Some(crtc_u8) {
                        if let Some(fb_id) = self.planes[p_idx].fb_id {
                            self.dec_fb_ref(fb_id)?;
                            refs_released = refs_released.saturating_add(1);
                        }
                        self.planes[p_idx].crtc_id = None;
                        self.planes[p_idx].fb_id = None;
                        self.planes[p_idx].src_rect = Rect::ZERO;
                        self.planes[p_idx].dst_rect = Rect::ZERO;
                        detached_planes += 1;
                    }
                }
                self.crtcs[crtc_idx] = CrtcState::disabled();
            }
        }

        let conn = &mut self.connectors[connector_id];
        conn.status = ConnectorStatus::Disconnected;
        conn.preferred_mode = None;
        conn.crtc_id = None;
        conn.content_protection = crate::hdcp::ContentProtection::Undesired;
        conn.hotplug_epoch = conn.hotplug_epoch.saturating_add(1);

        Ok(HotplugReport {
            connector_id: connector_id as u8,
            status: ConnectorStatus::Disconnected,
            detached_crtc,
            detached_planes,
            refs_released,
            hotplug_epoch: conn.hotplug_epoch,
        })
    }

    /// Validates and (unless `req.test_only`) atomically commits CRTC and plane updates.
    ///
    /// Validation runs against a complete staged copy so any failure guarantees
    /// all-or-nothing rollback with zero side effects.
    pub fn commit(&mut self, req: &AtomicCommitRequest<NC, NP>) -> Result<CommitSummary, KmsError> {
        let mut staged = *self;
        let mut modesets = 0usize;
        let mut refs_acquired = 0u32;
        let mut refs_released = 0u32;

        // Track connector ownership changes cleanly.
        for conn in &mut staged.connectors {
            conn.crtc_id = None;
        }

        // Apply staged CRTC updates and check modeset flag.
        for (i, maybe_upd) in req.crtcs.iter().enumerate() {
            if let Some(upd) = *maybe_upd {
                let old = self.crtcs[i];
                let is_modeset = old.enabled != upd.enabled
                    || old.mode != upd.mode
                    || old.connector_id != upd.connector_id;
                if is_modeset && !req.allow_modeset {
                    return Err(KmsError::ModesetRequired);
                }
                if is_modeset {
                    modesets += 1;
                }
                staged.crtcs[i] = CrtcState {
                    enabled: upd.enabled,
                    mode: upd.mode,
                    dpms: upd.dpms,
                    scale_permille: upd.scale_permille,
                    connector_id: upd.connector_id,
                    layout_x: upd.layout_x,
                    layout_y: upd.layout_y,
                };
            }
        }

        // Validate CRTCs and rebuild exclusive connector bindings.
        let mut active_crtcs = 0usize;
        for i in 0..NC {
            let crtc = staged.crtcs[i];
            if !crtc.enabled {
                if crtc.connector_id.is_some() || crtc.mode.is_some() {
                    return Err(KmsError::InvalidCrtcConfig);
                }
                if crtc.dpms != DpmsState::Off {
                    return Err(KmsError::InvalidDpmsState);
                }
                continue;
            }
            active_crtcs += 1;
            let mode = crtc.mode.ok_or(KmsError::InvalidCrtcConfig)?;
            if !mode.is_valid() {
                return Err(KmsError::InvalidMode);
            }
            if logical_extent_for_scale(mode.width, crtc.scale_permille).is_none()
                || logical_extent_for_scale(mode.height, crtc.scale_permille).is_none()
            {
                return Err(KmsError::InvalidScale);
            }
            let conn_id = crtc.connector_id.ok_or(KmsError::InvalidCrtcConfig)? as usize;
            if conn_id >= NCONN {
                return Err(KmsError::InvalidId);
            }
            let conn = &mut staged.connectors[conn_id];
            if conn.status != ConnectorStatus::Connected {
                return Err(KmsError::ConnectorDisconnected);
            }
            if conn.crtc_id.is_some() {
                return Err(KmsError::ConnectorAlreadyBound);
            }
            conn.crtc_id = Some(i as u8);
        }

        // Optionally reject overlapping logical rectangles across active CRTCs.
        if req.reject_overlapping_crtcs {
            for a in 0..NC {
                let Some(ra) = staged.crtcs[a].logical_rect() else {
                    continue;
                };
                for crtc_b in staged.crtcs.iter().skip(a + 1) {
                    let Some(rb) = crtc_b.logical_rect() else {
                        continue;
                    };
                    if ra.overlaps(&rb) {
                        return Err(KmsError::OverlappingCrtcLayout);
                    }
                }
            }
        }

        // Apply staged plane updates while tracking FB refcount deltas.
        for (p_idx, maybe_upd) in req.planes.iter().enumerate() {
            if let Some(upd) = *maybe_upd {
                let old_fb = staged.planes[p_idx].fb_id;
                match (upd.crtc_id, upd.fb_id) {
                    (None, None) => {
                        if let Some(prev_fb) = old_fb {
                            staged.dec_fb_ref(prev_fb)?;
                            refs_released = refs_released.saturating_add(1);
                        }
                        staged.planes[p_idx].crtc_id = None;
                        staged.planes[p_idx].fb_id = None;
                        staged.planes[p_idx].src_rect = Rect::ZERO;
                        staged.planes[p_idx].dst_rect = Rect::ZERO;
                        staged.planes[p_idx].zpos = upd.zpos;
                    }
                    (Some(crtc_u8), Some(fb_id)) => {
                        if old_fb != Some(fb_id) {
                            if let Some(prev_fb) = old_fb {
                                staged.dec_fb_ref(prev_fb)?;
                                refs_released = refs_released.saturating_add(1);
                            }
                            staged.inc_fb_ref(fb_id)?;
                            refs_acquired = refs_acquired.saturating_add(1);
                        }
                        staged.planes[p_idx].crtc_id = Some(crtc_u8);
                        staged.planes[p_idx].fb_id = Some(fb_id);
                        staged.planes[p_idx].src_rect = upd.src_rect;
                        staged.planes[p_idx].dst_rect = upd.dst_rect;
                        staged.planes[p_idx].zpos = upd.zpos;
                    }
                    _ => return Err(KmsError::IncompletePlaneBinding),
                }
            }
        }

        // Validate EVERY plane (updated or retained) against final CRTC and FB bounds.
        let mut active_planes = 0usize;
        for plane in &staged.planes {
            match (plane.crtc_id, plane.fb_id) {
                (None, None) => {}
                (Some(crtc_u8), Some(fb_id)) => {
                    let crtc_idx = crtc_u8 as usize;
                    if crtc_idx >= NC {
                        return Err(KmsError::InvalidId);
                    }
                    let crtc = staged.crtcs[crtc_idx];
                    if !crtc.enabled {
                        return Err(KmsError::PlaneOnDisabledCrtc);
                    }
                    let mode = crtc.mode.ok_or(KmsError::PlaneOnDisabledCrtc)?;
                    let fb = staged
                        .framebuffer(fb_id)
                        .ok_or(KmsError::UnknownFramebuffer)?;
                    if !plane.src_rect.fits_within(fb.width, fb.height)
                        || !plane.dst_rect.fits_within(mode.width, mode.height)
                    {
                        return Err(KmsError::InvalidRect);
                    }
                    active_planes += 1;
                }
                _ => return Err(KmsError::IncompletePlaneBinding),
            }
        }

        // Commit atomically unless dry-run.
        if !req.test_only {
            staged.commit_seq = self.commit_seq.saturating_add(1);
            *self = staged;
        }

        Ok(CommitSummary {
            test_only: req.test_only,
            active_crtcs,
            active_planes,
            modesets,
            refs_acquired,
            refs_released,
        })
    }

    /// Verifies every structural invariant across CRTCs, connectors, planes, and FBs.
    pub fn check_invariants(&self) -> bool {
        // 1. CRTC <-> Connector bijection.
        let mut seen_conn = [false; NCONN];
        for (c_idx, crtc) in self.crtcs.iter().enumerate() {
            if crtc.enabled {
                let Some(mode) = crtc.mode else {
                    return false;
                };
                if !mode.is_valid() || !is_valid_scale_permille(crtc.scale_permille) {
                    return false;
                }
                let Some(conn_u8) = crtc.connector_id else {
                    return false;
                };
                let conn_idx = conn_u8 as usize;
                if conn_idx >= NCONN || seen_conn[conn_idx] {
                    return false;
                }
                seen_conn[conn_idx] = true;
                let conn = self.connectors[conn_idx];
                if conn.status != ConnectorStatus::Connected || conn.crtc_id != Some(c_idx as u8) {
                    return false;
                }
            } else if crtc.connector_id.is_some()
                || crtc.mode.is_some()
                || crtc.dpms != DpmsState::Off
            {
                return false;
            }
        }
        for (conn_idx, conn) in self.connectors.iter().enumerate() {
            if let Some(crtc_u8) = conn.crtc_id {
                let crtc_idx = crtc_u8 as usize;
                if crtc_idx >= NC
                    || conn.status != ConnectorStatus::Connected
                    || !self.crtcs[crtc_idx].enabled
                    || self.crtcs[crtc_idx].connector_id != Some(conn_idx as u8)
                {
                    return false;
                }
            }
        }

        // 2. Plane bindings and exact FB refcount conservation.
        let mut computed_refs = [0u32; NFB];
        for plane in &self.planes {
            match (plane.crtc_id, plane.fb_id) {
                (None, None) => {}
                (Some(crtc_u8), Some(fb_id)) => {
                    let crtc_idx = crtc_u8 as usize;
                    if crtc_idx >= NC || !self.crtcs[crtc_idx].enabled {
                        return false;
                    }
                    let Some(mode) = self.crtcs[crtc_idx].mode else {
                        return false;
                    };
                    let Some(fb_idx) = self.find_fb_idx(fb_id) else {
                        return false;
                    };
                    let Some(fb) = self.fbs[fb_idx] else {
                        return false;
                    };
                    if !plane.src_rect.fits_within(fb.width, fb.height)
                        || !plane.dst_rect.fits_within(mode.width, mode.height)
                    {
                        return false;
                    }
                    computed_refs[fb_idx] = computed_refs[fb_idx].saturating_add(1);
                }
                _ => return false,
            }
        }
        for (idx, slot) in self.fbs.iter().enumerate() {
            if let Some(fb) = slot {
                if fb.refcount != computed_refs[idx] {
                    return false;
                }
            } else if computed_refs[idx] != 0 {
                return false;
            }
        }
        true
    }

    fn find_fb_idx(&self, fb_id: u32) -> Option<usize> {
        self.fbs
            .iter()
            .position(|slot| slot.is_some_and(|fb| fb.fb_id == fb_id))
    }

    fn inc_fb_ref(&mut self, fb_id: u32) -> Result<(), KmsError> {
        let idx = self
            .find_fb_idx(fb_id)
            .ok_or(KmsError::UnknownFramebuffer)?;
        let fb = self.fbs[idx].as_mut().ok_or(KmsError::UnknownFramebuffer)?;
        fb.refcount = fb
            .refcount
            .checked_add(1)
            .ok_or(KmsError::RefcountOverflow)?;
        Ok(())
    }

    fn dec_fb_ref(&mut self, fb_id: u32) -> Result<(), KmsError> {
        let idx = self
            .find_fb_idx(fb_id)
            .ok_or(KmsError::UnknownFramebuffer)?;
        let fb = self.fbs[idx].as_mut().ok_or(KmsError::UnknownFramebuffer)?;
        fb.refcount = fb
            .refcount
            .checked_sub(1)
            .ok_or(KmsError::RefcountUnderflow)?;
        Ok(())
    }
}

/// Maximum supported panel refresh rate (Hz) for VRR validation.
pub const MAX_VRR_REFRESH_HZ: u16 = 1_000;
/// Maximum CTA-861.3 normalized CIE chromaticity coordinate (`1.0` = `50_000`).
pub const MAX_HDR_PRIMARY_COORD: u16 = 50_000;
/// Maximum CTA-861.3 display mastering luminance (`10_000` nits).
pub const MAX_HDR_LUMINANCE_NITS: u16 = 10_000;

/// Supported Variable Refresh Rate (`VRR_ENABLED`) frequency bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VrrRange {
    /// Minimum supported panel refresh rate in Hz (`>= 1`).
    pub min_refresh_hz: u16,
    /// Maximum supported panel refresh rate in Hz (`>= min_refresh_hz`).
    pub max_refresh_hz: u16,
}

/// Per-CRTC `VRR_ENABLED` configuration request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VrrConfig {
    /// True when adaptive sync / VRR is enabled.
    pub enabled: bool,
    /// Requested target refresh rate in Hz (ignored when `enabled == false`).
    pub target_refresh_hz: u16,
}

/// Electro-Optical Transfer Function values aligned with CTA-861.3 / DRM `HDR_OUTPUT_METADATA`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdrEotf {
    /// Traditional gamma SDR (`0`).
    TraditionalGammaSdr = 0,
    /// Traditional gamma HDR (`1`).
    TraditionalGammaHdr = 1,
    /// SMPTE ST 2084 PQ (`2`).
    Smpte2084Pq = 2,
    /// Hybrid Log-Gamma / BT.2100 HLG (`3`).
    Hlg = 3,
}

/// Validated `HDR_OUTPUT_METADATA` static metadata type-1 descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdrOutputMetadata {
    /// Transfer function (`EOTF`).
    pub eotf: HdrEotf,
    /// Display mastering peak luminance in nits (`0..=10_000`).
    pub max_display_mastering_luminance_nits: u16,
    /// Display mastering minimum luminance in 0.001 nits (millinits).
    pub min_display_mastering_luminance_millinits: u32,
    /// Maximum Content Light Level (`MaxCLL`) in nits.
    pub max_cll_nits: u16,
    /// Maximum Frame-Average Light Level (`MaxFALL`) in nits.
    pub max_fall_nits: u16,
    /// Largest CIE chromaticity primary coordinate (must be `<= 50_000`).
    pub max_primary_coord: u16,
}

/// Validates a `VRR_ENABLED` configuration against panel `range` fail-closed.
pub const fn validate_vrr_config(cfg: VrrConfig, range: VrrRange) -> Result<(), KmsError> {
    if range.min_refresh_hz == 0
        || range.max_refresh_hz < range.min_refresh_hz
        || range.max_refresh_hz > MAX_VRR_REFRESH_HZ
    {
        return Err(KmsError::InvalidMode);
    }
    if cfg.enabled
        && (cfg.target_refresh_hz < range.min_refresh_hz
            || cfg.target_refresh_hz > range.max_refresh_hz)
    {
        return Err(KmsError::InvalidMode);
    }
    Ok(())
}

/// Validates `HDR_OUTPUT_METADATA` static metadata type-1 bounds fail-closed.
pub const fn validate_hdr_output_metadata(meta: &HdrOutputMetadata) -> Result<(), KmsError> {
    if meta.max_primary_coord > MAX_HDR_PRIMARY_COORD {
        return Err(KmsError::InvalidMode);
    }
    if meta.max_display_mastering_luminance_nits == 0
        || meta.max_display_mastering_luminance_nits > MAX_HDR_LUMINANCE_NITS
    {
        return Err(KmsError::InvalidMode);
    }
    let max_millinits = (meta.max_display_mastering_luminance_nits as u32) * 1_000;
    if meta.min_display_mastering_luminance_millinits > max_millinits {
        return Err(KmsError::InvalidMode);
    }
    if meta.max_cll_nits > meta.max_display_mastering_luminance_nits {
        return Err(KmsError::InvalidMode);
    }
    if meta.max_fall_nits > meta.max_cll_nits {
        return Err(KmsError::InvalidMode);
    }
    Ok(())
}

/// Validates a staged atomic modesetting commit together with optional VRR and
/// HDR metadata constraints without mutating `kms`.
pub fn validate_atomic_vrr_hdr_commit<const NC: usize, const NP: usize>(
    kms: &KmsTable<NC, MAX_CONNECTORS, NP, MAX_FBS>,
    req: &AtomicCommitRequest<NC, NP>,
    vrr: Option<(VrrConfig, VrrRange)>,
    hdr: Option<&HdrOutputMetadata>,
) -> Result<CommitSummary, KmsError> {
    if let Some((cfg, range)) = vrr {
        validate_vrr_config(cfg, range)?;
    }
    if let Some(meta) = hdr {
        validate_hdr_output_metadata(meta)?;
    }
    let mut staged = *req;
    staged.test_only = true;
    let mut shadow = *kms;
    shadow.commit(&staged)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODE_1280X800: DisplayMode = DisplayMode {
        width: 1280,
        height: 800,
        refresh_mhz: 60_000,
    };

    const MODE_1920X1080: DisplayMode = DisplayMode {
        width: 1920,
        height: 1080,
        refresh_mhz: 60_000,
    };

    #[test]
    fn dual_head_mixed_scale_commit_and_hotplug_isolation() {
        let mut kms = KmsState::new();
        assert!(kms.check_invariants());
        kms.register_fb(1, 1280, 800, 1280 * 4).unwrap();
        kms.register_fb(2, 1920, 1080, 1920 * 4).unwrap();
        kms.hotplug_connect(0, MODE_1280X800).unwrap();
        kms.hotplug_connect(1, MODE_1920X1080).unwrap();

        // Commit extended dual-head desktop: head 0 at (0,0) 1.0x, head 1 at (1280,0) 1.25x.
        let mut req = AtomicCommitRequest::empty(false, true);
        req.crtcs[0] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1280X800),
            dpms: DpmsState::On,
            scale_permille: 1_000,
            connector_id: Some(0),
            layout_x: 0,
            layout_y: 0,
        });
        req.crtcs[1] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1920X1080),
            dpms: DpmsState::On,
            scale_permille: 1_250,
            connector_id: Some(1),
            layout_x: 1280,
            layout_y: 0,
        });
        req.planes[0] = Some(PlaneUpdate {
            crtc_id: Some(0),
            fb_id: Some(1),
            src_rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            dst_rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            zpos: 0,
        });
        req.planes[1] = Some(PlaneUpdate {
            crtc_id: Some(1),
            fb_id: Some(2),
            src_rect: Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
            dst_rect: Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            },
            zpos: 0,
        });

        // TEST_ONLY must validate without mutating state or FB refs.
        let mut dry = req;
        dry.test_only = true;
        let dry_res = kms.commit(&dry).unwrap();
        assert!(dry_res.test_only);
        assert_eq!(dry_res.active_crtcs, 2);
        assert_eq!(dry_res.active_planes, 2);
        assert_eq!(kms.commit_seq(), 0);
        assert_eq!(kms.framebuffer(1).unwrap().refcount, 0);
        assert!(kms.check_invariants());

        // Real commit applies atomically.
        let res = kms.commit(&req).unwrap();
        assert!(!res.test_only);
        assert_eq!(res.modesets, 2);
        assert_eq!(res.refs_acquired, 2);
        assert_eq!(kms.commit_seq(), 1);
        assert_eq!(kms.framebuffer(1).unwrap().refcount, 1);
        assert_eq!(kms.framebuffer(2).unwrap().refcount, 1);
        assert!(kms.check_invariants());

        // Unplugging secondary connector detaches CRTC 1 + plane 1 + FB 2 cleanly,
        // leaving primary CRTC 0 + plane 0 + FB 1 untouched.
        let unplug = kms.hotplug_disconnect(1).unwrap();
        assert_eq!(unplug.detached_crtc, Some(1));
        assert_eq!(unplug.detached_planes, 1);
        assert_eq!(unplug.refs_released, 1);
        assert_eq!(kms.framebuffer(1).unwrap().refcount, 1);
        assert_eq!(kms.framebuffer(2).unwrap().refcount, 0);
        kms.unregister_fb(2).unwrap();
        assert_eq!(kms.unregister_fb(1), Err(KmsError::FramebufferInUse));
        assert!(kms.crtc(0).unwrap().enabled);
        assert!(!kms.crtc(1).unwrap().enabled);
        assert!(kms.check_invariants());

        // Re-plugging connector 1 restores Connected state ready for a new commit.
        let replug = kms.hotplug_connect(1, MODE_1920X1080).unwrap();
        assert_eq!(replug.status, ConnectorStatus::Connected);
        assert!(replug.hotplug_epoch > unplug.hotplug_epoch);
        assert!(kms.check_invariants());
    }

    #[test]
    fn failed_atomic_commit_rolls_back_all_changes() {
        let mut kms = KmsState::new();
        kms.register_fb(10, 1280, 800, 1280 * 4).unwrap();
        kms.register_fb(11, 1280, 800, 1280 * 4).unwrap();
        kms.hotplug_connect(0, MODE_1280X800).unwrap();
        kms.hotplug_connect(1, MODE_1280X800).unwrap();

        let mut init = AtomicCommitRequest::empty(false, true);
        init.crtcs[0] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1280X800),
            dpms: DpmsState::On,
            scale_permille: 1_000,
            connector_id: Some(0),
            layout_x: 0,
            layout_y: 0,
        });
        init.planes[0] = Some(PlaneUpdate {
            crtc_id: Some(0),
            fb_id: Some(10),
            src_rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            dst_rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            zpos: 0,
        });
        kms.commit(&init).unwrap();
        let before = kms;

        // Conflict 1: two CRTCs claim connector 0.
        let mut bad_conn = AtomicCommitRequest::empty(false, true);
        bad_conn.crtcs[1] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1280X800),
            dpms: DpmsState::On,
            scale_permille: 1_000,
            connector_id: Some(0),
            layout_x: 1280,
            layout_y: 0,
        });
        assert_eq!(kms.commit(&bad_conn), Err(KmsError::ConnectorAlreadyBound));
        assert_eq!(kms, before);

        // Conflict 2: overlapping logical CRTC layout.
        let mut overlap = AtomicCommitRequest::empty(false, true);
        overlap.crtcs[1] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1280X800),
            dpms: DpmsState::On,
            scale_permille: 1_000,
            connector_id: Some(1),
            layout_x: 1000,
            layout_y: 0,
        });
        assert_eq!(kms.commit(&overlap), Err(KmsError::OverlappingCrtcLayout));
        assert_eq!(kms, before);

        // Conflict 3: out-of-bounds plane destination rect.
        let mut bad_rect = AtomicCommitRequest::empty(false, false);
        bad_rect.planes[0] = Some(PlaneUpdate {
            crtc_id: Some(0),
            fb_id: Some(11),
            src_rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            dst_rect: Rect {
                x: 1,
                y: 0,
                width: 1280,
                height: 800,
            },
            zpos: 0,
        });
        assert_eq!(kms.commit(&bad_rect), Err(KmsError::InvalidRect));
        assert_eq!(kms, before);
        assert!(kms.check_invariants());
    }

    #[test]
    fn scale_and_modeset_guards_reject_invalid_requests() {
        assert_eq!(logical_extent_for_scale(1920, 1_250), Some(1536));
        assert_eq!(logical_extent_for_scale(1920, 1_500), Some(1280));
        assert_eq!(logical_extent_for_scale(1920, 499), None);
        assert_eq!(logical_extent_for_scale(1920, 4_001), None);

        let mut kms = KmsState::new();
        kms.hotplug_connect(0, MODE_1280X800).unwrap();
        let mut no_modeset = AtomicCommitRequest::empty(false, false);
        no_modeset.crtcs[0] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1280X800),
            dpms: DpmsState::On,
            scale_permille: 1_000,
            connector_id: Some(0),
            layout_x: 0,
            layout_y: 0,
        });
        assert_eq!(kms.commit(&no_modeset), Err(KmsError::ModesetRequired));
        assert!(kms.check_invariants());
    }

    #[test]
    fn register_fb_rejects_overflow_and_invalid_stride() {
        let mut kms = KmsState::new();
        // Zero dimensions or stride.
        assert_eq!(
            kms.register_fb(1, 0, 100, 400),
            Err(KmsError::InvalidFramebuffer)
        );
        assert_eq!(
            kms.register_fb(1, 100, 0, 400),
            Err(KmsError::InvalidFramebuffer)
        );
        assert_eq!(
            kms.register_fb(1, 100, 100, 0),
            Err(KmsError::InvalidFramebuffer)
        );
        // Pitch smaller than width.
        assert_eq!(
            kms.register_fb(1, 1280, 720, 1279),
            Err(KmsError::InvalidFramebuffer)
        );
        // Dimensions beyond MAX_FB_DIMENSION.
        assert_eq!(
            kms.register_fb(1, MAX_FB_DIMENSION + 1, 10, (MAX_FB_DIMENSION + 1) * 4),
            Err(KmsError::InvalidFramebuffer)
        );
        assert_eq!(
            kms.register_fb(1, 10, MAX_FB_DIMENSION + 1, 40),
            Err(KmsError::InvalidFramebuffer)
        );
        // pitch * height overflow (CWE-190).
        assert_eq!(
            kms.register_fb(1, 16_384, 16_384, u32::MAX),
            Err(KmsError::InvalidFramebuffer)
        );
        assert_eq!(
            kms.register_fb(1, 16_384, 16_384, 262_144),
            Err(KmsError::InvalidFramebuffer)
        );
        // Exact boundary acceptance: 16384 x 16384 x 4 = 1 GiB.
        assert_eq!(
            kms.register_fb(1, MAX_FB_DIMENSION, MAX_FB_DIMENSION, MAX_FB_DIMENSION * 4),
            Ok(())
        );
        assert!(kms.check_invariants());
    }

    #[test]
    fn vrr_and_hdr_metadata_validation_and_atomic_commit() {
        let range = VrrRange {
            min_refresh_hz: 48,
            max_refresh_hz: 240,
        };
        assert_eq!(
            validate_vrr_config(
                VrrConfig {
                    enabled: true,
                    target_refresh_hz: 120,
                },
                range,
            ),
            Ok(())
        );
        assert!(
            validate_vrr_config(
                VrrConfig {
                    enabled: true,
                    target_refresh_hz: 30,
                },
                range,
            )
            .is_err()
        );
        assert!(
            validate_vrr_config(
                VrrConfig {
                    enabled: true,
                    target_refresh_hz: 300,
                },
                range,
            )
            .is_err()
        );
        assert!(
            validate_vrr_config(
                VrrConfig {
                    enabled: true,
                    target_refresh_hz: 120,
                },
                VrrRange {
                    min_refresh_hz: 144,
                    max_refresh_hz: 60,
                },
            )
            .is_err()
        );

        let valid_hdr = HdrOutputMetadata {
            eotf: HdrEotf::Smpte2084Pq,
            max_display_mastering_luminance_nits: 1000,
            min_display_mastering_luminance_millinits: 50,
            max_cll_nits: 1000,
            max_fall_nits: 400,
            max_primary_coord: 35_400,
        };
        assert_eq!(validate_hdr_output_metadata(&valid_hdr), Ok(()));
        assert!(
            validate_hdr_output_metadata(&HdrOutputMetadata {
                max_fall_nits: 1200,
                ..valid_hdr
            })
            .is_err()
        );
        assert!(
            validate_hdr_output_metadata(&HdrOutputMetadata {
                max_cll_nits: 2000,
                ..valid_hdr
            })
            .is_err()
        );
        assert!(
            validate_hdr_output_metadata(&HdrOutputMetadata {
                max_primary_coord: 60_000,
                ..valid_hdr
            })
            .is_err()
        );

        let mut kms = KmsState::new();
        kms.hotplug_connect(0, MODE_1280X800).unwrap();
        let mut req = AtomicCommitRequest::empty(false, true);
        req.crtcs[0] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1280X800),
            dpms: DpmsState::On,
            scale_permille: 1_000,
            connector_id: Some(0),
            layout_x: 0,
            layout_y: 0,
        });
        assert!(
            validate_atomic_vrr_hdr_commit(
                &kms,
                &req,
                Some((
                    VrrConfig {
                        enabled: true,
                        target_refresh_hz: 120,
                    },
                    range,
                )),
                Some(&valid_hdr),
            )
            .is_ok()
        );
        assert!(
            validate_atomic_vrr_hdr_commit(
                &kms,
                &req,
                Some((
                    VrrConfig {
                        enabled: true,
                        target_refresh_hz: 10,
                    },
                    range,
                )),
                Some(&valid_hdr),
            )
            .is_err()
        );
    }

    #[test]
    fn bpp_pitch_check_and_failed_commit_rollback() {
        assert_eq!(
            KmsTable::<2, 2, 4, 4>::validate_framebuffer_dims_for_bpp(1280, 720, 32, 1280),
            Err(KmsError::InvalidFramebuffer)
        );
        assert_eq!(
            KmsTable::<2, 2, 4, 4>::validate_framebuffer_dims_for_bpp(1280, 720, 32, 5120),
            Ok(1280 * 720 * 4)
        );
        assert_eq!(
            KmsTable::<2, 2, 4, 4>::validate_framebuffer_dims_for_bpp(64, 64, 12, 256),
            Err(KmsError::InvalidFramebuffer)
        );

        let mut kms: KmsTable<2, 2, 4, 4> = KmsTable::new();
        kms.register_fb(1, 1280, 800, 1280 * 4).unwrap();
        kms.hotplug_connect(0, MODE_1280X800).unwrap();
        let mut bad_req = AtomicCommitRequest::empty(false, true);
        bad_req.crtcs[0] = Some(CrtcUpdate {
            enabled: true,
            mode: Some(MODE_1280X800),
            dpms: DpmsState::On,
            scale_permille: 1_000,
            connector_id: Some(0),
            layout_x: 0,
            layout_y: 0,
        });
        bad_req.planes[0] = Some(PlaneUpdate {
            crtc_id: Some(0),
            fb_id: Some(99),
            src_rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            dst_rect: Rect {
                x: 0,
                y: 0,
                width: 1280,
                height: 800,
            },
            zpos: 0,
        });
        assert_eq!(kms.commit(&bad_req), Err(KmsError::UnknownFramebuffer));
        assert_eq!(kms.commit_seq(), 0);
        assert_eq!(kms.framebuffer(1).unwrap().refcount, 0);
        assert!(kms.check_invariants());
    }
}
