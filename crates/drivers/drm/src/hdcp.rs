//! Pure-safe `#![no_std]` Linux DRM/KMS HDCP 1.4 / 2.2 / 2.3 state machine.
//!
//! Covers:
//! - Standard DRM/KMS connector properties: `Content Protection`
//!   (`Undesired = 0`, `Desired = 1`, `Enabled = 2`) and `HDCP Content Type`
//!   (`Type0 = 0`, `Type1 = 1`).
//! - HDMI DDC (`0x74`) and DisplayPort AUX DPCD (`0x68000` HDCP 1.4,
//!   `0x69000` HDCP 2.2/2.3, `CP_IRQ`, and MST stream type) link descriptors.
//! - 40-bit `ReceiverID` SRM revocation list check (fail-closed).
//! - `20 ms` Locality Check (LC) RTT deadline (`HDCP_LC_MAX_RTT_NS`).
//! - Bounded repeater topology (`depth <= 4`, `device_count <= 31`).
//! - Automatic hotplug / `CP_IRQ` teardown (`Enabled -> Desired` + uevent).
//! - Vendor-neutral [`HdcpBackend`] trait.

/// HDMI DDC I2C 7-bit address for HDCP registers.
pub const HDMI_HDCP_DDC_ADDR: u8 = 0x74;
/// DisplayPort AUX DPCD base offset for HDCP 1.4 registers.
pub const DP_HDCP14_AUX_BASE: u32 = 0x68000;
/// DisplayPort AUX DPCD base offset for HDCP 2.2/2.3 registers.
pub const DP_HDCP22_AUX_BASE: u32 = 0x69000;
/// Maximum permitted HDCP 2.2/2.3 Locality Check round-trip latency (20 ms).
pub const HDCP_LC_MAX_RTT_NS: u64 = 20_000_000;
/// Maximum supported HDCP repeater cascade depth.
pub const HDCP_MAX_REPEATER_DEPTH: u8 = 4;
/// Maximum supported downstream device count across an HDCP repeater tree.
pub const HDCP_MAX_REPEATER_DEVICES: u8 = 31;

/// Linux DRM/KMS `Content Protection` connector property values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ContentProtection {
    /// Content protection is not requested.
    Undesired = 0,
    /// Userspace requested protection; link authentication pending or revoked.
    Desired = 1,
    /// Link is authenticated and encrypted at the requested content type.
    Enabled = 2,
}

/// Linux DRM/KMS `HDCP Content Type` connector property values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HdcpContentType {
    /// Type 0 content (HDCP 1.4 or HDCP 2.2/2.3 permitted).
    Type0 = 0,
    /// Type 1 content (strictly requires HDCP 2.2 or HDCP 2.3).
    Type1 = 1,
}

/// Negotiated or requested HDCP protocol version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpVersion {
    /// HDCP 1.4 (Type 0 only; never satisfies Type 1).
    Hdcp14,
    /// HDCP 2.2 (satisfies Type 0 and Type 1).
    Hdcp22,
    /// HDCP 2.3 (satisfies Type 0 and Type 1).
    Hdcp23,
}

impl HdcpVersion {
    /// Returns `true` when this version satisfies `content_type` without downgrade.
    #[must_use]
    pub const fn satisfies(self, content_type: HdcpContentType) -> bool {
        match content_type {
            HdcpContentType::Type0 => true,
            HdcpContentType::Type1 => matches!(self, Self::Hdcp22 | Self::Hdcp23),
        }
    }

    /// Returns the DPCD AUX base address corresponding to this version.
    #[must_use]
    pub const fn dp_aux_base(self) -> u32 {
        match self {
            Self::Hdcp14 => DP_HDCP14_AUX_BASE,
            Self::Hdcp22 | Self::Hdcp23 => DP_HDCP22_AUX_BASE,
        }
    }
}

/// Physical transport carrying HDCP handshake traffic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpLinkKind {
    /// HDMI DDC I2C channel at [`HDMI_HDCP_DDC_ADDR`].
    HdmiDdc,
    /// DisplayPort SST AUX DPCD channel.
    DpAux,
    /// DisplayPort MST AUX DPCD channel carrying stream type metadata.
    DpMst {
        /// Virtual channel payload / stream index.
        stream_id: u8,
    },
}

/// 40-bit HDCP `ReceiverID` (5 bytes, big-endian).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReceiverId(pub [u8; 5]);

/// Fixed-capacity System Renewability Message (SRM) revocation list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SrmList<const N: usize> {
    ids: [Option<ReceiverId>; N],
    len: usize,
}

impl<const N: usize> Default for SrmList<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> SrmList<N> {
    /// Creates an empty revocation list.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ids: [None; N],
            len: 0,
        }
    }

    /// Adds a revoked 40-bit `ReceiverID` if capacity remains.
    pub fn revoke(&mut self, id: ReceiverId) -> bool {
        if self.is_revoked(id) {
            return true;
        }
        if self.len >= N {
            return false;
        }
        self.ids[self.len] = Some(id);
        self.len += 1;
        true
    }

    /// Returns `true` if `id` appears in this SRM revocation list.
    #[must_use]
    pub fn is_revoked(&self, id: ReceiverId) -> bool {
        let mut i = 0;
        while i < self.len {
            if let Some(entry) = self.ids[i]
                && entry.0 == id.0
            {
                return true;
            }
            i += 1;
        }
        false
    }

    /// Number of revoked IDs stored.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when zero IDs are revoked.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Downstream HDCP repeater topology summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RepeaterTopology {
    /// Repeater cascade depth (`0` for direct sink, max [`HDCP_MAX_REPEATER_DEPTH`]).
    pub depth: u8,
    /// Downstream device count (max [`HDCP_MAX_REPEATER_DEVICES`]).
    pub device_count: u8,
    /// Sink signaled `MAX_CASCADE_EXCEEDED`.
    pub cascade_exceeded: bool,
    /// Sink signaled `MAX_DEVS_EXCEEDED`.
    pub max_devs_exceeded: bool,
}

impl RepeaterTopology {
    /// Direct non-repeater sink topology.
    pub const DIRECT_SINK: Self = Self {
        depth: 0,
        device_count: 1,
        cascade_exceeded: false,
        max_devs_exceeded: false,
    };

    /// Validates bounded repeater topology invariants.
    pub const fn validate(&self) -> Result<(), HdcpError> {
        if self.cascade_exceeded
            || self.max_devs_exceeded
            || self.depth > HDCP_MAX_REPEATER_DEPTH
            || self.device_count > HDCP_MAX_REPEATER_DEVICES
        {
            Err(HdcpError::InvalidTopology)
        } else {
            Ok(())
        }
    }
}

/// Failure reasons returned by HDCP authentication and transition checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpError {
    /// Requested `Type1` content cannot run on `Hdcp14`.
    DowngradeForbidden,
    /// Receiver 40-bit ID is revoked by the active SRM list.
    ReceiverRevoked,
    /// HDCP 2.2/2.3 Locality Check exceeded [`HDCP_LC_MAX_RTT_NS`].
    LcRttExceeded,
    /// Repeater topology violated depth or downstream device limits.
    InvalidTopology,
    /// Underlying hardware driver backend rejected authentication.
    BackendFailed,
    /// Connector is disconnected.
    NotConnected,
    /// Transition is not valid in the current state.
    InvalidTransition,
}

/// Uevent emitted on DRM/KMS `Content Protection` state transitions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HdcpUevent {
    /// No uevent generated.
    None,
    /// Connector `Content Protection` property changed.
    ContentProtectionChanged {
        /// Connector index.
        connector_id: u8,
        /// New property value.
        state: ContentProtection,
    },
}

/// Vendor-neutral hardware backend trait for HDCP authentication.
pub trait HdcpBackend {
    /// Executes HDCP 1.4 authentication over the specified transport.
    fn auth_hdcp14(&mut self, link: HdcpLinkKind, receiver: ReceiverId) -> Result<(), HdcpError>;
    /// Executes HDCP 2.2/2.3 authentication and returns observed LC RTT in nanoseconds.
    fn auth_hdcp22(
        &mut self,
        link: HdcpLinkKind,
        version: HdcpVersion,
        content_type: HdcpContentType,
        receiver: ReceiverId,
    ) -> Result<u64, HdcpError>;
    /// Disables HDCP encryption immediately on the link.
    fn disable_hdcp(&mut self, link: HdcpLinkKind);
}

/// Parameters for one HDCP authentication attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdcpAuthRequest {
    /// Target HDCP protocol version.
    pub version: HdcpVersion,
    /// Requested DRM/KMS content type.
    pub content_type: HdcpContentType,
    /// Peer 40-bit `ReceiverID`.
    pub receiver_id: ReceiverId,
    /// Downstream repeater topology.
    pub topology: RepeaterTopology,
    /// Observed Locality Check RTT in nanoseconds (checked for HDCP 2.2/2.3).
    pub lc_rtt_ns: u64,
}

/// Per-connector HDCP state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HdcpConnectorState {
    /// Connector index for uevent reporting.
    pub connector_id: u8,
    /// Link transport descriptor.
    pub link: HdcpLinkKind,
    /// Physical connection status.
    pub connected: bool,
    /// Current DRM/KMS `Content Protection` property value.
    pub protection: ContentProtection,
    /// Current DRM/KMS `HDCP Content Type` property value.
    pub content_type: HdcpContentType,
    /// Authenticated version when `protection == Enabled`.
    pub active_version: Option<HdcpVersion>,
}

impl HdcpConnectorState {
    /// Creates a new disconnected connector in `Undesired` / `Type0`.
    #[must_use]
    pub const fn new(connector_id: u8, link: HdcpLinkKind) -> Self {
        Self {
            connector_id,
            link,
            connected: false,
            protection: ContentProtection::Undesired,
            content_type: HdcpContentType::Type0,
            active_version: None,
        }
    }

    /// Updates DRM/KMS `Content Protection` and `HDCP Content Type` requests.
    /// Moving back to `Undesired` tears down active encryption.
    pub fn set_desired(
        &mut self,
        protection: ContentProtection,
        content_type: HdcpContentType,
    ) -> Result<HdcpUevent, HdcpError> {
        match protection {
            ContentProtection::Enabled => Err(HdcpError::InvalidTransition),
            ContentProtection::Undesired => {
                let changed = self.protection != ContentProtection::Undesired;
                self.protection = ContentProtection::Undesired;
                self.content_type = content_type;
                self.active_version = None;
                Ok(if changed {
                    HdcpUevent::ContentProtectionChanged {
                        connector_id: self.connector_id,
                        state: ContentProtection::Undesired,
                    }
                } else {
                    HdcpUevent::None
                })
            }
            ContentProtection::Desired => {
                // Escalating content type while Enabled drops back to Desired pending re-auth.
                let must_reauth = self.protection == ContentProtection::Enabled
                    && self.content_type != content_type;
                if must_reauth || self.protection != ContentProtection::Enabled {
                    self.protection = ContentProtection::Desired;
                    self.active_version = None;
                }
                self.content_type = content_type;
                Ok(if must_reauth {
                    HdcpUevent::ContentProtectionChanged {
                        connector_id: self.connector_id,
                        state: ContentProtection::Desired,
                    }
                } else {
                    HdcpUevent::None
                })
            }
        }
    }

    /// Validates all HDCP invariants fail-closed without calling a backend.
    pub fn validate_auth<const N: usize>(
        &self,
        req: &HdcpAuthRequest,
        srm: &SrmList<N>,
    ) -> Result<(), HdcpError> {
        if !self.connected {
            return Err(HdcpError::NotConnected);
        }
        if !req.version.satisfies(req.content_type) {
            return Err(HdcpError::DowngradeForbidden);
        }
        if srm.is_revoked(req.receiver_id) {
            return Err(HdcpError::ReceiverRevoked);
        }
        req.topology.validate()?;
        if matches!(req.version, HdcpVersion::Hdcp22 | HdcpVersion::Hdcp23)
            && req.lc_rtt_ns > HDCP_LC_MAX_RTT_NS
        {
            return Err(HdcpError::LcRttExceeded);
        }
        Ok(())
    }

    /// Runs validation and backend authentication fail-closed.
    pub fn authenticate<const N: usize, B: HdcpBackend>(
        &mut self,
        req: &HdcpAuthRequest,
        srm: &SrmList<N>,
        backend: &mut B,
    ) -> Result<HdcpUevent, HdcpError> {
        if self.protection == ContentProtection::Undesired {
            return Err(HdcpError::InvalidTransition);
        }
        if let Err(err) = self.validate_auth(req, srm) {
            self.protection = ContentProtection::Desired;
            self.active_version = None;
            backend.disable_hdcp(self.link);
            return Err(err);
        }
        let res = match req.version {
            HdcpVersion::Hdcp14 => backend.auth_hdcp14(self.link, req.receiver_id),
            HdcpVersion::Hdcp22 | HdcpVersion::Hdcp23 => {
                match backend.auth_hdcp22(self.link, req.version, req.content_type, req.receiver_id)
                {
                    Ok(rtt_ns) if rtt_ns <= HDCP_LC_MAX_RTT_NS => Ok(()),
                    Ok(_) => Err(HdcpError::LcRttExceeded),
                    Err(e) => Err(e),
                }
            }
        };
        if let Err(err) = res {
            self.protection = ContentProtection::Desired;
            self.active_version = None;
            backend.disable_hdcp(self.link);
            return Err(err);
        }
        self.protection = ContentProtection::Enabled;
        self.content_type = req.content_type;
        self.active_version = Some(req.version);
        Ok(HdcpUevent::ContentProtectionChanged {
            connector_id: self.connector_id,
            state: ContentProtection::Enabled,
        })
    }

    /// Fail-closed teardown on `CP_IRQ` link-integrity loss.
    pub fn on_cp_irq<B: HdcpBackend>(&mut self, backend: &mut B) -> HdcpUevent {
        let was_enabled =
            self.protection == ContentProtection::Enabled || self.active_version.is_some();
        self.active_version = None;
        if was_enabled {
            backend.disable_hdcp(self.link);
            self.protection = if self.connected {
                ContentProtection::Desired
            } else {
                ContentProtection::Undesired
            };
            HdcpUevent::ContentProtectionChanged {
                connector_id: self.connector_id,
                state: self.protection,
            }
        } else {
            HdcpUevent::None
        }
    }

    /// Handles physical hotplug connect/disconnect transitions fail-closed.
    pub fn on_hotplug<B: HdcpBackend>(&mut self, connected: bool, backend: &mut B) -> HdcpUevent {
        self.connected = connected;
        if connected {
            HdcpUevent::None
        } else {
            self.on_cp_irq(backend)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockBackend {
        rtt_ns: u64,
        disables: u32,
        fail: bool,
    }

    impl HdcpBackend for MockBackend {
        fn auth_hdcp14(
            &mut self,
            _link: HdcpLinkKind,
            _receiver: ReceiverId,
        ) -> Result<(), HdcpError> {
            if self.fail {
                Err(HdcpError::BackendFailed)
            } else {
                Ok(())
            }
        }
        fn auth_hdcp22(
            &mut self,
            _link: HdcpLinkKind,
            _version: HdcpVersion,
            _content_type: HdcpContentType,
            _receiver: ReceiverId,
        ) -> Result<u64, HdcpError> {
            if self.fail {
                Err(HdcpError::BackendFailed)
            } else {
                Ok(self.rtt_ns)
            }
        }
        fn disable_hdcp(&mut self, _link: HdcpLinkKind) {
            self.disables += 1;
        }
    }

    #[test]
    fn hdcp_enforces_type1_srm_rtt_topology_and_cp_irq_teardown() {
        let mut srm: SrmList<4> = SrmList::new();
        let good_id = ReceiverId([0x10, 0x20, 0x30, 0x40, 0x50]);
        let bad_id = ReceiverId([0xDE, 0xAD, 0xBE, 0xEF, 0x01]);
        assert!(srm.revoke(bad_id));

        let mut backend = MockBackend {
            rtt_ns: 5_000_000,
            disables: 0,
            fail: false,
        };
        let mut st = HdcpConnectorState::new(0, HdcpLinkKind::DpMst { stream_id: 1 });
        st.on_hotplug(true, &mut backend);
        st.set_desired(ContentProtection::Desired, HdcpContentType::Type1)
            .unwrap();

        // Type1 on HDCP 1.4 MUST be rejected.
        let downgrade = HdcpAuthRequest {
            version: HdcpVersion::Hdcp14,
            content_type: HdcpContentType::Type1,
            receiver_id: good_id,
            topology: RepeaterTopology::DIRECT_SINK,
            lc_rtt_ns: 0,
        };
        assert_eq!(
            st.authenticate(&downgrade, &srm, &mut backend),
            Err(HdcpError::DowngradeForbidden)
        );
        assert_eq!(st.protection, ContentProtection::Desired);

        // Revoked ID MUST be rejected.
        let revoked = HdcpAuthRequest {
            version: HdcpVersion::Hdcp22,
            content_type: HdcpContentType::Type1,
            receiver_id: bad_id,
            topology: RepeaterTopology::DIRECT_SINK,
            lc_rtt_ns: 1_000_000,
        };
        assert_eq!(
            st.authenticate(&revoked, &srm, &mut backend),
            Err(HdcpError::ReceiverRevoked)
        );

        // LC RTT > 20 ms MUST be rejected.
        let slow = HdcpAuthRequest {
            version: HdcpVersion::Hdcp22,
            content_type: HdcpContentType::Type1,
            receiver_id: good_id,
            topology: RepeaterTopology::DIRECT_SINK,
            lc_rtt_ns: HDCP_LC_MAX_RTT_NS + 1,
        };
        assert_eq!(
            st.authenticate(&slow, &srm, &mut backend),
            Err(HdcpError::LcRttExceeded)
        );

        // Repeater depth > 4 MUST be rejected.
        let deep = HdcpAuthRequest {
            version: HdcpVersion::Hdcp23,
            content_type: HdcpContentType::Type1,
            receiver_id: good_id,
            topology: RepeaterTopology {
                depth: 5,
                device_count: 1,
                cascade_exceeded: false,
                max_devs_exceeded: false,
            },
            lc_rtt_ns: 1_000_000,
        };
        assert_eq!(
            st.authenticate(&deep, &srm, &mut backend),
            Err(HdcpError::InvalidTopology)
        );

        // Valid HDCP 2.3 Type1 succeeds and emits Enabled uevent.
        let valid = HdcpAuthRequest {
            version: HdcpVersion::Hdcp23,
            content_type: HdcpContentType::Type1,
            receiver_id: good_id,
            topology: RepeaterTopology::DIRECT_SINK,
            lc_rtt_ns: HDCP_LC_MAX_RTT_NS,
        };
        assert_eq!(
            st.authenticate(&valid, &srm, &mut backend),
            Ok(HdcpUevent::ContentProtectionChanged {
                connector_id: 0,
                state: ContentProtection::Enabled,
            })
        );
        assert_eq!(st.active_version, Some(HdcpVersion::Hdcp23));

        // CP_IRQ tears down Enabled -> Desired and emits uevent.
        assert_eq!(
            st.on_cp_irq(&mut backend),
            HdcpUevent::ContentProtectionChanged {
                connector_id: 0,
                state: ContentProtection::Desired,
            }
        );
        assert_eq!(st.protection, ContentProtection::Desired);
        assert_eq!(st.active_version, None);
        assert_eq!(HdcpVersion::Hdcp14.dp_aux_base(), DP_HDCP14_AUX_BASE);
        assert_eq!(HdcpVersion::Hdcp22.dp_aux_base(), DP_HDCP22_AUX_BASE);
        assert_eq!(HDMI_HDCP_DDC_ADDR, 0x74);
    }
}
