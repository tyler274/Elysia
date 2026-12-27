//! Zero-`assume` Kani bounded model-checking proofs for `elysia-vgsp`.

use crate::allowlist::{DeniedCategory, RpcDecision, classify_rpc_command, is_rpc_command_allowed};
use crate::latch::{VGSP_EPOCH_MASK, pack_vgsp_latch, unpack_vgsp_latch};
use crate::rpc::{MAX_RPC_PAYLOAD_BYTES, RpcHeader, validate_rpc_header};

#[kani::proof]
fn kani_default_deny_allowlist_blocks_privileged() {
    let function_id: u32 = kani::any();
    let allowed = is_rpc_command_allowed(function_id);
    if allowed {
        assert!(function_id >= 0x0001 && function_id <= 0x000A);
    }
    if function_id >= 0x1000 && function_id <= 0x5FFF {
        assert!(!allowed);
        assert!(matches!(
            classify_rpc_command(function_id),
            RpcDecision::Deny(_)
        ));
    }
    if function_id >= 0x1000 && function_id <= 0x1FFF {
        assert_eq!(
            classify_rpc_command(function_id),
            RpcDecision::Deny(DeniedCategory::VbiosAccess)
        );
    }
    if function_id >= 0x5000 && function_id <= 0x5FFF {
        assert_eq!(
            classify_rpc_command(function_id),
            RpcDecision::Deny(DeniedCategory::HostPhysicalDma)
        );
    }
}

#[kani::proof]
fn kani_rpc_header_bounds_sound() {
    let hdr = RpcHeader {
        version: kani::any(),
        flags: kani::any(),
        function_id: kani::any(),
        sequence_id: kani::any(),
        payload_len: kani::any(),
        status: kani::any(),
    };
    if validate_rpc_header(hdr).is_ok() {
        assert_eq!(hdr.version, 1);
        assert_eq!(hdr.flags.count_ones(), 1);
        assert!((hdr.payload_len as usize) <= MAX_RPC_PAYLOAD_BYTES);
    }
}

#[kani::proof]
fn kani_vgsp_latch_roundtrip_and_absorbing_fault() {
    let epoch: u32 = kani::any();
    let active: u32 = kani::any();
    let faulted: bool = kani::any();
    let raw = pack_vgsp_latch(epoch, active, faulted);
    let (e2, a2, f2) = unpack_vgsp_latch(raw);
    assert_eq!(e2, epoch & VGSP_EPOCH_MASK);
    assert_eq!(a2, active);
    assert_eq!(f2, faulted);
    let latched = pack_vgsp_latch(epoch, active, true);
    let (_, _, f3) = unpack_vgsp_latch(latched);
    assert!(f3);
}
