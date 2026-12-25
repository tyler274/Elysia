//! Zero-`kani::assume` bounded model-checking proofs for `oci-sandbox`.

use crate::containment::{
    ContainmentTier, HardwareFeatures, SandboxInstance, SandboxState, TierPolicy,
};
use crate::nested_containment::{
    GuestQuota, MAX_GUEST_MEM_MIB, MAX_GUEST_VCPUS, MAX_NESTED_DEPTH, MIN_GUEST_VSOCK_CID,
    NptFrameRange, VMADDR_CID_ANY, VMADDR_CID_HOST, VsockCidBinding, authorize_vsock_route,
    upgrade_nested_tier, validate_l1_l2_npt_disjoint,
};
use crate::pod_sock::{
    POD_SOCK_HEADER_LEN, POD_SOCK_MAGIC, POD_SOCK_MAX_FRAME_BYTES, POD_SOCK_VERSION, PeerCred,
    PidfdCred, PodSockHeader, PodSockMsgKind, PodSockOptions, PodSockPathPolicy, authenticate_peer,
};
use crate::subid::{
    INVALID_ID, IdMap, IdMapEntry, MIN_SUBID_START, SubIdGrant, SubIdKind, SubIdRange,
};

#[kani::proof]
fn kani_subid_range_overflow_and_overlap_symmetric() {
    let s1: u32 = kani::any();
    let c1: u32 = kani::any();
    let s2: u32 = kani::any();
    let c2: u32 = kani::any();

    if let (Ok(r1), Ok(r2)) = (SubIdRange::new(s1, c1), SubIdRange::new(s2, c2)) {
        assert_eq!(r1.overlaps(r2), r2.overlaps(r1));
        assert!(r1.overlaps(r1));
        assert!(r1.contains_range(r1));
        assert!(r1.end_exclusive().unwrap() <= INVALID_ID as u64);
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn kani_id_map_zero_suid_and_bijection() {
    let owner_uid: u32 = kani::any();
    let outside: u32 = kani::any();
    let start: u32 = kani::any();
    let count: u32 = kani::any();

    let range = match SubIdRange::new(start, count) {
        Ok(r) => r,
        Err(_) => return,
    };
    let grant =
        match SubIdGrant::new_unprivileged(owner_uid, owner_uid, SubIdKind::Uid, range, 1, true) {
            Ok(g) => g,
            Err(_) => return,
        };
    assert!(grant.owner_uid != 0 && grant.range.start >= MIN_SUBID_START);
    assert!(!grant.range.contains(owner_uid));

    let mut map = IdMap::<2>::new(SubIdKind::Uid);
    let entry = IdMapEntry {
        inside_id: 1,
        outside_id: outside,
        length: 1,
    };
    if map
        .push_entry_checked(entry, owner_uid, owner_uid, &[grant])
        .is_ok()
    {
        assert!(outside != 0 && outside != INVALID_ID);
        assert_eq!(map.translate_to_host(1), Some(outside));
        assert_eq!(map.translate_to_container(outside), Some(1));
        assert!(map.is_zero_suid_valid(owner_uid, owner_uid, &[grant]));
    }
}

#[kani::proof]
fn kani_pod_sock_header_roundtrip_and_rejects_bad_magic() {
    let raw_kind: u16 = kani::any();
    let payload_len: u32 = kani::any();
    let seq: u32 = kani::any();
    let peer_gen: u32 = kani::any();

    let kind = match PodSockMsgKind::from_u16(raw_kind) {
        Ok(k) => k,
        Err(_) => return,
    };
    let hdr = PodSockHeader {
        magic: POD_SOCK_MAGIC,
        version: POD_SOCK_VERSION,
        kind,
        flags: 0,
        payload_len,
        seq,
        peer_generation: u64::from(peer_gen),
    };
    let mut enc = hdr.encode_le();
    assert_eq!(enc.len(), POD_SOCK_HEADER_LEN);

    let decoded = PodSockHeader::decode_le(&enc, POD_SOCK_MAX_FRAME_BYTES);
    if payload_len <= POD_SOCK_MAX_FRAME_BYTES {
        assert_eq!(decoded, Ok(hdr));
    } else {
        assert!(decoded.is_err());
    }

    // Flipping a magic byte always fails closed.
    enc[0] ^= 0xFF;
    assert!(PodSockHeader::decode_le(&enc, POD_SOCK_MAX_FRAME_BYTES).is_err());
}

#[kani::proof]
fn kani_pod_sock_peer_auth_anti_toctou_and_owner_only() {
    let owner_uid: u32 = kani::any();
    let peer_uid: u32 = kani::any();
    let pid: u32 = kani::any();
    let tgid: u32 = kani::any();
    let start_expected: u64 = kani::any();
    let start_actual: u64 = kani::any();
    let is_thread_scoped: bool = kani::any();
    let alive: bool = kani::any();

    let policy = PodSockPathPolicy {
        owner_uid,
        owner_gid: owner_uid,
        dir_uid: owner_uid,
        dir_mode: 0o700,
        sock_uid: owner_uid,
        sock_mode: 0o600,
        is_symlink: false,
    };
    let opts = PodSockOptions::hardened();
    let cred = PeerCred {
        pid,
        uid: peer_uid,
        gid: peer_uid,
    };
    let pfd = PidfdCred {
        pidfd_id: 1,
        tgid,
        tid: pid,
        start_time_ns: start_actual,
        is_thread_scoped,
        alive,
    };

    let res = authenticate_peer(&policy, &opts, &cred, Some(&pfd), start_expected, 1);
    if let Ok(auth) = res {
        assert!(auth.uid != 0 && auth.uid == owner_uid && auth.uid == peer_uid);
        assert!(pid != 0 && tgid == pid);
        assert!(alive && is_thread_scoped && start_actual == start_expected);
    }
}

#[kani::proof]
fn kani_containment_no_downgrade_and_fail_closed_hw() {
    let t1_raw: u8 = kani::any();
    let t2_raw: u8 = kani::any();
    let t1 = match t1_raw % 3 {
        0 => ContainmentTier::ElysianNs,
        1 => ContainmentTier::ElysianMicroVm,
        _ => ContainmentTier::ElysianVtl1,
    };
    let t2 = match t2_raw % 3 {
        0 => ContainmentTier::ElysianNs,
        1 => ContainmentTier::ElysianMicroVm,
        _ => ContainmentTier::ElysianVtl1,
    };
    let hw = HardwareFeatures {
        has_userns: kani::any(),
        has_seccomp: kani::any(),
        has_landlock: kani::any(),
        has_kvm_hw_virt: kani::any(),
        has_vbs_vtl1: kani::any(),
        has_tpm_attestation: kani::any(),
    };
    assert!(!t1.can_fallback_to(t2));

    let p1 = TierPolicy::default_for(t1);
    let p2 = TierPolicy::default_for(t2);
    if let Ok(mut sb) = SandboxInstance::new(1000, 1, p1, &hw) {
        assert!(sb.policy.no_new_privs && !sb.policy.allow_suid);
        let res = sb.upgrade_tier(p2, &hw);
        if (t2 as u8) <= (t1 as u8) {
            assert!(res.is_err());
        } else if res.is_ok() {
            assert_eq!(sb.policy.tier, t2);
            assert_eq!(sb.state, SandboxState::Created);
            assert!(t2.check_hardware(&hw).is_ok());
        }
    }
}

#[kani::proof]
fn kani_nested_depth_and_quota_soundness() {
    let p_mem: u64 = kani::any();
    let p_cpu: u16 = kani::any();
    let p_depth: u8 = kani::any();
    let c_mem: u64 = kani::any();
    let c_cpu: u16 = kani::any();
    let c_depth: u8 = kani::any();

    if let (Ok(parent), Ok(child)) = (
        GuestQuota::new(p_mem, p_cpu, p_depth),
        GuestQuota::new(c_mem, c_cpu, c_depth),
    ) {
        if child.validate_child_of(&parent).is_ok() {
            assert!(parent.nested_depth < MAX_NESTED_DEPTH);
            assert!(child.nested_depth == parent.nested_depth + 1);
            assert!(child.nested_depth <= MAX_NESTED_DEPTH);
            assert!(child.memory_mib >= 1 && child.memory_mib <= parent.memory_mib);
            assert!(parent.memory_mib <= MAX_GUEST_MEM_MIB);
            assert!(child.vcpus >= 1 && child.vcpus <= parent.vcpus);
            assert!(parent.vcpus <= MAX_GUEST_VCPUS);
        }
    }
}

#[kani::proof]
fn kani_nested_npt_frame_disjointness_sound() {
    let b1: u64 = kani::any();
    let c1: u64 = kani::any();
    let b2: u64 = kani::any();
    let c2: u64 = kani::any();

    let (Ok(r1), Ok(r2)) = (NptFrameRange::new(b1, c1, 1), NptFrameRange::new(b2, c2, 2)) else {
        return;
    };
    let e1 = r1.end_exclusive().unwrap();
    let e2 = r2.end_exclusive().unwrap();
    assert!(
        e1.checked_mul(crate::nested_containment::NPT_FRAME_SIZE)
            .is_some()
    );
    assert!(
        e2.checked_mul(crate::nested_containment::NPT_FRAME_SIZE)
            .is_some()
    );
    assert_eq!(r1.overlaps(&r2).unwrap(), r2.overlaps(&r1).unwrap());
    if validate_l1_l2_npt_disjoint(&[r1], &[r2]).is_ok() {
        assert!(e1 <= b2 || e2 <= b1);
    }
}

#[kani::proof]
fn kani_nested_vsock_cid_isolation_no_spoof_no_g2g() {
    let bound_cid: u32 = kani::any();
    let owner_uid: u32 = kani::any();
    let sandbox_id: u64 = kani::any();
    let level: u8 = kani::any();
    let src_cid: u32 = kani::any();
    let dst_cid: u32 = kani::any();
    let from_guest: bool = kani::any();

    let Ok(binding) = VsockCidBinding::new(bound_cid, owner_uid, sandbox_id, level) else {
        return;
    };
    assert!(bound_cid >= MIN_GUEST_VSOCK_CID && bound_cid != VMADDR_CID_ANY);
    assert!(owner_uid != 0 && owner_uid != u32::MAX && sandbox_id != 0);
    assert!(level >= 1 && level <= MAX_NESTED_DEPTH);

    if authorize_vsock_route(&binding, src_cid, dst_cid, from_guest).is_ok() {
        if from_guest {
            assert_eq!(src_cid, bound_cid);
            assert_ne!(src_cid, VMADDR_CID_HOST);
            assert_eq!(dst_cid, VMADDR_CID_HOST);
        } else {
            assert_eq!(src_cid, VMADDR_CID_HOST);
            assert_eq!(dst_cid, bound_cid);
        }
    }
}

#[kani::proof]
fn kani_nested_tier_upgrade_strictly_monotonic() {
    let t1 = match kani::any::<u8>() % 3 {
        0 => ContainmentTier::ElysianNs,
        1 => ContainmentTier::ElysianMicroVm,
        _ => ContainmentTier::ElysianVtl1,
    };
    let t2 = match kani::any::<u8>() % 3 {
        0 => ContainmentTier::ElysianNs,
        1 => ContainmentTier::ElysianMicroVm,
        _ => ContainmentTier::ElysianVtl1,
    };
    let hw = HardwareFeatures {
        has_userns: kani::any(),
        has_seccomp: kani::any(),
        has_landlock: kani::any(),
        has_kvm_hw_virt: kani::any(),
        has_vbs_vtl1: kani::any(),
        has_tpm_attestation: kani::any(),
    };
    let mut cur = t1;
    let res = upgrade_nested_tier(&mut cur, t2, &hw);
    if res.is_ok() {
        assert!((t2 as u8) > (t1 as u8));
        assert_eq!(cur, t2);
        assert!(t2.check_hardware(&hw).is_ok());
    } else {
        assert_eq!(cur, t1);
    }
}
