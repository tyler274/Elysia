//! Typed NVIDIA GSP-RM HDCP 1.4 / 2.2 / 2.3 control RPC bridge.
//!
//! Propagates DRM/KMS content type (`Type0` / `Type1`) and bounded 40-bit
//! `ReceiverID` SRM revocation lists through [`GspRpcRing`] while enforcing
//! fail-closed downgrade prevention (`Type1` cannot run on HDCP 1.4).

use crate::gsp_rpc::{GspRpcError, GspRpcOpcode, GspRpcRing};

/// Maximum number of revoked 40-bit `ReceiverID` entries propagated per RPC chunk.
pub const MAX_SRM_CHUNK_IDS: usize = 32;
/// NVIDIA GSP-RM HDCP init control command identifier.
pub const NV_HDCP_CTRL_CMD_INIT: u32 = 0x2080_3001;
/// NVIDIA GSP-RM HDCP authenticate control command identifier.
pub const NV_HDCP_CTRL_CMD_AUTH: u32 = 0x2080_3002;
/// NVIDIA GSP-RM HDCP SRM revocation list update command identifier.
pub const NV_HDCP_CTRL_CMD_SET_SRM: u32 = 0x2080_3003;
/// NVIDIA GSP-RM HDCP disable control command identifier.
pub const NV_HDCP_CTRL_CMD_DISABLE: u32 = 0x2080_3004;

/// HDCP protocol version requested over GSP-RM control RPC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NvHdcpVersion {
    /// HDCP 1.4 (Type 0 only).
    V14 = 1,
    /// HDCP 2.2 (Type 0 and Type 1).
    V22 = 2,
    /// HDCP 2.3 (Type 0 and Type 1).
    V23 = 3,
}

/// HDCP content type matching DRM/KMS `HDCP Content Type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NvHdcpContentType {
    /// Type 0 stream.
    Type0 = 0,
    /// Type 1 stream (strictly requires HDCP 2.2 or 2.3).
    Type1 = 1,
}

/// Errors produced by [`NvHdcpGspBridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvHdcpError {
    /// `Type1` content cannot be authenticated via HDCP 1.4.
    DowngradeForbidden,
    /// SRM chunk exceeded [`MAX_SRM_CHUNK_IDS`].
    SrmChunkTooLarge,
    /// Underlying GSP-RM RPC ring returned an error.
    Rpc(GspRpcError),
}

/// Typed GSP-RM HDCP authentication request payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvHdcpAuthRequest {
    /// Target display head index.
    pub head_id: u8,
    /// Requested HDCP protocol version.
    pub version: NvHdcpVersion,
    /// Requested stream content type.
    pub content_type: NvHdcpContentType,
    /// 40-bit `ReceiverID` of the downstream sink.
    pub receiver_id: [u8; 5],
}

/// Pure-safe NVIDIA GSP-RM HDCP control bridge over [`GspRpcRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvHdcpGspBridge<const N: usize> {
    active_version: Option<NvHdcpVersion>,
    active_type: NvHdcpContentType,
    last_srm_count: usize,
    pending_cmd: Option<u32>,
    ring: GspRpcRing<N>,
}

impl<const N: usize> NvHdcpGspBridge<N> {
    /// Creates a new idle bridge backed by a [`GspRpcRing`] of slot size `max_slot_bytes`.
    #[must_use]
    pub const fn new(max_slot_bytes: u32) -> Self {
        Self {
            active_version: None,
            active_type: NvHdcpContentType::Type0,
            last_srm_count: 0,
            pending_cmd: None,
            ring: GspRpcRing::new(max_slot_bytes),
        }
    }

    /// Currently active authenticated version, if any.
    #[must_use]
    pub const fn active_version(&self) -> Option<NvHdcpVersion> {
        self.active_version
    }

    /// Currently active content type.
    #[must_use]
    pub const fn active_type(&self) -> NvHdcpContentType {
        self.active_type
    }

    /// Last propagated SRM chunk entry count.
    #[must_use]
    pub const fn last_srm_count(&self) -> usize {
        self.last_srm_count
    }

    /// Submits an HDCP authentication control RPC after fail-closed policy checks.
    pub fn submit_auth(&mut self, req: &NvHdcpAuthRequest) -> Result<u32, NvHdcpError> {
        if req.content_type == NvHdcpContentType::Type1 && req.version == NvHdcpVersion::V14 {
            return Err(NvHdcpError::DowngradeForbidden);
        }
        // Payload: 4B cmd + 4B head/ver/type + 8B aligned receiver_id = 16B.
        let seq = self
            .ring
            .submit(GspRpcOpcode::RmControl, 16)
            .map_err(NvHdcpError::Rpc)?;
        self.active_version = Some(req.version);
        self.active_type = req.content_type;
        self.pending_cmd = Some(NV_HDCP_CTRL_CMD_AUTH);
        Ok(seq)
    }

    /// Propagates a bounded chunk of revoked 40-bit `ReceiverID` values to GSP-RM.
    pub fn submit_srm_chunk(&mut self, ids: &[[u8; 5]]) -> Result<u32, NvHdcpError> {
        if ids.len() > MAX_SRM_CHUNK_IDS {
            return Err(NvHdcpError::SrmChunkTooLarge);
        }
        // Payload: 4B cmd + 4B count + 8B per padded ReceiverID.
        let payload = 8u32.saturating_add((ids.len() as u32).saturating_mul(8));
        let seq = self
            .ring
            .submit(GspRpcOpcode::RmControl, payload)
            .map_err(NvHdcpError::Rpc)?;
        self.last_srm_count = ids.len();
        self.pending_cmd = Some(NV_HDCP_CTRL_CMD_SET_SRM);
        Ok(seq)
    }

    /// Submits an immediate HDCP disable RPC and clears active protection state.
    pub fn submit_disable(&mut self) -> Result<u32, NvHdcpError> {
        self.active_version = None;
        self.active_type = NvHdcpContentType::Type0;
        let seq = self
            .ring
            .submit(GspRpcOpcode::RmControl, 8)
            .map_err(NvHdcpError::Rpc)?;
        self.pending_cmd = Some(NV_HDCP_CTRL_CMD_DISABLE);
        Ok(seq)
    }

    /// Completes the oldest in-flight HDCP control RPC; non-zero result clears state.
    pub fn complete_rpc(&mut self, seq: u32, rpc_result: u32) -> Result<(), NvHdcpError> {
        self.ring
            .complete(seq, rpc_result)
            .map_err(NvHdcpError::Rpc)?;
        if rpc_result != 0 {
            self.active_version = None;
            self.active_type = NvHdcpContentType::Type0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gsp_hdcp_bridge_blocks_type1_downgrade_and_propagates_srm() {
        let mut bridge: NvHdcpGspBridge<4> = NvHdcpGspBridge::new(512);
        let bad_req = NvHdcpAuthRequest {
            head_id: 0,
            version: NvHdcpVersion::V14,
            content_type: NvHdcpContentType::Type1,
            receiver_id: [1, 2, 3, 4, 5],
        };
        assert_eq!(
            bridge.submit_auth(&bad_req),
            Err(NvHdcpError::DowngradeForbidden)
        );

        let srm = [[0xDE, 0xAD, 0xBE, 0xEF, 0x01]; 2];
        let s1 = bridge.submit_srm_chunk(&srm).unwrap();
        assert_eq!(bridge.last_srm_count(), 2);
        bridge.complete_rpc(s1, 0).unwrap();

        let good_req = NvHdcpAuthRequest {
            head_id: 0,
            version: NvHdcpVersion::V23,
            content_type: NvHdcpContentType::Type1,
            receiver_id: [1, 2, 3, 4, 5],
        };
        let s2 = bridge.submit_auth(&good_req).unwrap();
        assert_eq!(bridge.active_version(), Some(NvHdcpVersion::V23));
        bridge.complete_rpc(s2, 0).unwrap();

        let s3 = bridge.submit_disable().unwrap();
        assert_eq!(bridge.active_version(), None);
        bridge.complete_rpc(s3, 0).unwrap();
    }
}
