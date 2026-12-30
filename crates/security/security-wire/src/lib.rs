//! Pure-safe `#![no_std]` dispatch adapters and runtime self-tests wiring the
//! Wave 21/22 pure-safe crates (`oci-sandbox`, `zfs-container-lease`,
//! `eac-lockdown`, `vmm-nested-multi`, and `cve-proofs`) behind lock-agnostic
//! state machines used by `prctl(2)` and process-exit auto-reap hooks
//! (`DAB-600`, `DAB-602`, `DAB-625`, `DAB-610`).

#![no_std]
#![forbid(unsafe_code)]

use core::fmt;

/// Error returned by pure-safe dispatch operations, mapped to `KernelError` by
/// the kernel shim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    InvalidValue,
    NotPermitted,
    AlreadyExists,
    NotFound,
    NoMemory,
}

pub type WireResult<T> = core::result::Result<T, WireError>;

/// Caller identity and privilege bit passed from `prctl(2)` into pure-safe
/// dispatchers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallerCreds {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
    pub is_cap_sys_admin: bool,
}

// ---------------------------------------------------------------------------
// 1. Rootless OCI Sandbox (`oci-sandbox`)
// ---------------------------------------------------------------------------

const OCI_OP_SELF_CHECK: u32 = 0;
const OCI_OP_ISSUE_GRANT: u32 = 1;
const OCI_OP_CREATE_SANDBOX: u32 = 2;
const OCI_OP_UPGRADE_TIER: u32 = 3;
const OCI_OP_QUERY_TIER: u32 = 4;

const MAX_SANDBOX_SLOTS: usize = 8;

/// Stateful registry backing `PR_ELYSIA_OCI_SANDBOX_OP`.
pub struct OciState {
    registry: oci_sandbox::SubIdRegistry<16>,
    sandboxes: [Option<oci_sandbox::SandboxInstance>; MAX_SANDBOX_SLOTS],
    sandbox_owners: [Option<u32>; MAX_SANDBOX_SLOTS],
    next_peer_gen: u64,
}

impl Default for OciState {
    fn default() -> Self {
        Self::new()
    }
}

impl OciState {
    pub const fn new() -> Self {
        Self {
            registry: oci_sandbox::SubIdRegistry::new(),
            sandboxes: [None; MAX_SANDBOX_SLOTS],
            sandbox_owners: [None; MAX_SANDBOX_SLOTS],
            next_peer_gen: 1,
        }
    }

    /// Drops rootless OCI sandbox instances created by `owner_pid` on process exit.
    pub fn reap_owner_sandboxes(&mut self, owner_pid: u32) -> usize {
        let mut reaped = 0usize;
        let mut idx = 0usize;
        while idx < MAX_SANDBOX_SLOTS {
            if self.sandbox_owners[idx] == Some(owner_pid) {
                self.sandboxes[idx] = None;
                self.sandbox_owners[idx] = None;
                reaped += 1;
            }
            idx += 1;
        }
        reaped
    }

    pub fn dispatch(
        &mut self,
        creds: CallerCreds,
        op: u32,
        arg2: u64,
        arg3: u64,
        arg4: u64,
    ) -> WireResult<usize> {
        let caller_uid = creds.uid;
        let caller_gid = creds.gid;
        let is_cap_sys_admin = creds.is_cap_sys_admin;
        match op {
            OCI_OP_SELF_CHECK => oci_self_check(caller_uid, caller_gid),
            OCI_OP_ISSUE_GRANT => {
                let start = u32::try_from(arg2).map_err(|_| WireError::InvalidValue)?;
                let count = u32::try_from(arg3).map_err(|_| WireError::InvalidValue)?;
                let range = oci_sandbox::SubIdRange::new(start, count)
                    .map_err(|_| WireError::InvalidValue)?;
                let owner_uid = if arg4 == 0 {
                    caller_uid
                } else {
                    u32::try_from(arg4).map_err(|_| WireError::InvalidValue)?
                };
                if owner_uid != caller_uid && !is_cap_sys_admin {
                    return Err(WireError::NotPermitted);
                }
                let grant = self
                    .registry
                    .issue_grant(
                        owner_uid,
                        caller_gid.max(1),
                        oci_sandbox::SubIdKind::Uid,
                        range,
                        true,
                    )
                    .map_err(|e| match e {
                        oci_sandbox::OciSandboxError::PrivilegedIdRejected
                        | oci_sandbox::OciSandboxError::ZeroSuidRequired => WireError::NotPermitted,
                        oci_sandbox::OciSandboxError::RangeOverlap => WireError::AlreadyExists,
                        _ => WireError::InvalidValue,
                    })?;
                Ok(grant.generation as usize)
            }
            OCI_OP_CREATE_SANDBOX => {
                let tier = decode_tier(arg2)?;
                let owner_uid = if arg3 == 0 {
                    caller_uid
                } else {
                    u32::try_from(arg3).map_err(|_| WireError::InvalidValue)?
                };
                if owner_uid != caller_uid && !is_cap_sys_admin {
                    return Err(WireError::NotPermitted);
                }
                let peer_gen = self.next_peer_gen;
                self.next_peer_gen = peer_gen.checked_add(1).ok_or(WireError::NoMemory)?;
                let sb = oci_sandbox::SandboxInstance::new(
                    owner_uid,
                    peer_gen,
                    oci_sandbox::TierPolicy::default_for(tier),
                    &emulated_hw_features(),
                )
                .map_err(|e| match e {
                    oci_sandbox::OciSandboxError::PrivilegedIdRejected
                    | oci_sandbox::OciSandboxError::ZeroSuidRequired
                    | oci_sandbox::OciSandboxError::HardwareRequirementMissing => {
                        WireError::NotPermitted
                    }
                    _ => WireError::InvalidValue,
                })?;
                let slot = self
                    .sandboxes
                    .iter()
                    .position(Option::is_none)
                    .ok_or(WireError::NoMemory)?;
                self.sandboxes[slot] = Some(sb);
                self.sandbox_owners[slot] = Some(creds.pid);
                Ok(slot)
            }
            OCI_OP_UPGRADE_TIER => {
                let slot = usize::try_from(arg2).map_err(|_| WireError::InvalidValue)?;
                let target = decode_tier(arg3)?;
                let sb = self
                    .sandboxes
                    .get_mut(slot)
                    .and_then(Option::as_mut)
                    .ok_or(WireError::NotFound)?;
                if sb.owner_uid != caller_uid && !is_cap_sys_admin {
                    return Err(WireError::NotPermitted);
                }
                sb.upgrade_tier(
                    oci_sandbox::TierPolicy::default_for(target),
                    &emulated_hw_features(),
                )
                .map_err(|e| match e {
                    oci_sandbox::OciSandboxError::TierDowngradeDenied
                    | oci_sandbox::OciSandboxError::HardwareRequirementMissing => {
                        WireError::NotPermitted
                    }
                    _ => WireError::InvalidValue,
                })?;
                Ok(sb.policy.tier as usize)
            }
            OCI_OP_QUERY_TIER => {
                let slot = usize::try_from(arg2).map_err(|_| WireError::InvalidValue)?;
                let sb = self
                    .sandboxes
                    .get(slot)
                    .and_then(Option::as_ref)
                    .ok_or(WireError::NotFound)?;
                if sb.owner_uid != caller_uid && !is_cap_sys_admin {
                    return Err(WireError::NotPermitted);
                }
                Ok(sb.policy.tier as usize)
            }
            _ => Err(WireError::InvalidValue),
        }
    }
}

fn decode_tier(raw: u64) -> WireResult<oci_sandbox::ContainmentTier> {
    match raw {
        0 => Ok(oci_sandbox::ContainmentTier::ElysianNs),
        1 => Ok(oci_sandbox::ContainmentTier::ElysianMicroVm),
        2 => Ok(oci_sandbox::ContainmentTier::ElysianVtl1),
        _ => Err(WireError::InvalidValue),
    }
}

const fn emulated_hw_features() -> oci_sandbox::HardwareFeatures {
    oci_sandbox::HardwareFeatures {
        has_userns: true,
        has_seccomp: true,
        has_landlock: true,
        has_kvm_hw_virt: true,
        has_vbs_vtl1: false,
        has_tpm_attestation: false,
    }
}

fn oci_self_check(caller_uid: u32, caller_gid: u32) -> WireResult<usize> {
    // Exercise zero-SUID grant, bijective IdMap, peer auth, and no-downgrade FSM.
    let eff_uid = if caller_uid == 0 { 1000 } else { caller_uid };
    let eff_gid = if caller_gid == 0 { 1000 } else { caller_gid };
    let range = oci_sandbox::SubIdRange::new(oci_sandbox::MIN_SUBID_START, 65_536)
        .map_err(|_| WireError::InvalidValue)?;
    let grant = oci_sandbox::SubIdGrant::new_unprivileged(
        eff_uid,
        eff_gid,
        oci_sandbox::SubIdKind::Uid,
        range,
        1,
        true,
    )
    .map_err(|_| WireError::NotPermitted)?;
    let mut id_map =
        oci_sandbox::IdMap::<{ oci_sandbox::MAX_ID_MAP_EXTENTS }>::new(oci_sandbox::SubIdKind::Uid);
    id_map
        .push_entry_checked(
            oci_sandbox::IdMapEntry {
                inside_id: 0,
                outside_id: eff_uid,
                length: 1,
            },
            eff_uid,
            eff_uid,
            &[grant],
        )
        .map_err(|_| WireError::NotPermitted)?;
    id_map
        .push_entry_checked(
            oci_sandbox::IdMapEntry {
                inside_id: 1,
                outside_id: oci_sandbox::MIN_SUBID_START,
                length: 65_536,
            },
            eff_uid,
            eff_uid,
            &[grant],
        )
        .map_err(|_| WireError::NotPermitted)?;
    if id_map.translate_to_host(1) != Some(oci_sandbox::MIN_SUBID_START)
        || !id_map.is_zero_suid_valid(eff_uid, eff_uid, &[grant])
    {
        return Err(WireError::InvalidValue);
    }
    let policy = oci_sandbox::PodSockPathPolicy {
        owner_uid: eff_uid,
        owner_gid: eff_gid,
        dir_uid: eff_uid,
        dir_mode: 0o700,
        sock_uid: eff_uid,
        sock_mode: 0o600,
        is_symlink: false,
    };
    let cred = oci_sandbox::PeerCred {
        pid: 42,
        uid: eff_uid,
        gid: eff_gid,
    };
    let pidfd = oci_sandbox::PidfdCred {
        pidfd_id: 7,
        tgid: 42,
        tid: 42,
        start_time_ns: 1234,
        is_thread_scoped: true,
        alive: true,
    };
    let _auth = oci_sandbox::authenticate_peer(
        &policy,
        &oci_sandbox::PodSockOptions::hardened(),
        &cred,
        Some(&pidfd),
        1234,
        1,
    )
    .map_err(|_| WireError::NotPermitted)?;
    let mut sb = oci_sandbox::SandboxInstance::new(
        eff_uid,
        1,
        oci_sandbox::TierPolicy::default_for(oci_sandbox::ContainmentTier::ElysianNs),
        &emulated_hw_features(),
    )
    .map_err(|_| WireError::InvalidValue)?;
    sb.upgrade_tier(
        oci_sandbox::TierPolicy::default_for(oci_sandbox::ContainmentTier::ElysianMicroVm),
        &emulated_hw_features(),
    )
    .map_err(|_| WireError::InvalidValue)?;
    if sb
        .upgrade_tier(
            oci_sandbox::TierPolicy::default_for(oci_sandbox::ContainmentTier::ElysianNs),
            &emulated_hw_features(),
        )
        .is_ok()
    {
        return Err(WireError::NotPermitted);
    }
    Ok(0x0F)
}

// ---------------------------------------------------------------------------
// 2. Delegated ZFS Container Lease Auto-Reaper (`zfs-container-lease`)
// ---------------------------------------------------------------------------

const LEASE_OP_ACQUIRE: u32 = 1;
const LEASE_OP_QUERY_STATE: u32 = 2;
const LEASE_OP_REAP_TOTAL: u32 = 3;
const LEASE_OP_RELEASE_DESTROY: u32 = 4;

const MAX_ZFS_LEASES: usize = 16;

/// Stateful lease table backing `PR_ELYSIA_ZFS_LEASE_OP` and exit auto-reap.
pub struct ZfsLeaseState {
    table: zfs_container_lease::DatasetLeaseTable<MAX_ZFS_LEASES>,
    owners: [Option<(zfs_container_lease::LeaseId, u32)>; MAX_ZFS_LEASES],
}

impl Default for ZfsLeaseState {
    fn default() -> Self {
        Self::new()
    }
}

impl ZfsLeaseState {
    pub const fn new() -> Self {
        Self {
            table: zfs_container_lease::DatasetLeaseTable::new(),
            owners: [None; MAX_ZFS_LEASES],
        }
    }

    pub fn reap_owner_leases(&mut self, owner_pid: u32) {
        let mut idx = 0usize;
        while idx < MAX_ZFS_LEASES {
            if let Some((id, pid)) = self.owners[idx]
                && pid == owner_pid
            {
                let _ = self.table.notify_owner_exit(id);
                let _ = self.table.release_ref(id);
                self.owners[idx] = None;
            }
            idx += 1;
        }
        let _ = self.table.reap_all();
    }

    pub fn reaped_total(&self) -> u64 {
        self.table.reaped_total()
    }

    pub fn dispatch(
        &mut self,
        creds: CallerCreds,
        op: u32,
        arg2: u64,
        arg3: u64,
        _arg4: u64,
    ) -> WireResult<usize> {
        let owner_pid = creds.pid;
        let owner_uid = creds.uid;
        let is_cap_sys_admin = creds.is_cap_sys_admin;
        match op {
            LEASE_OP_ACQUIRE => {
                let mode = match arg2 {
                    0 => zfs_container_lease::LeaseMode::Ephemeral,
                    1 => zfs_container_lease::LeaseMode::Persistent,
                    _ => return Err(WireError::InvalidValue),
                };
                let owner = zfs_container_lease::LeaseOwner {
                    uid: owner_uid,
                    pid: owner_pid,
                    pidfd_gen: 1,
                };
                let id = self
                    .table
                    .acquire_lease(owner, arg3, mode)
                    .map_err(|_| WireError::NoMemory)?;
                let packed = pack_lease_id(id)?;
                let slot_idx = usize::from(id.slot);
                if slot_idx < MAX_ZFS_LEASES {
                    self.owners[slot_idx] = Some((id, owner_pid));
                }
                Ok(packed)
            }
            LEASE_OP_QUERY_STATE => {
                let id = unpack_lease_id(arg2);
                let entry = self.table.get(id).ok_or(WireError::NotFound)?;
                if entry.owner.uid != owner_uid && !is_cap_sys_admin {
                    return Err(WireError::NotPermitted);
                }
                Ok(entry.state as usize)
            }
            LEASE_OP_REAP_TOTAL => Ok(self.table.reaped_total() as usize),
            LEASE_OP_RELEASE_DESTROY => {
                let id = unpack_lease_id(arg2);
                let _ = self
                    .table
                    .request_destroy(id, owner_uid)
                    .map_err(|_| WireError::NotPermitted)?;
                let _ = self.table.release_ref(id);
                let slot_idx = usize::from(id.slot);
                if slot_idx < MAX_ZFS_LEASES {
                    self.owners[slot_idx] = None;
                }
                Ok(self.table.reap_all())
            }
            _ => Err(WireError::InvalidValue),
        }
    }
}

const MAX_PACKED_LEASE_GEN: u64 = (isize::MAX as u64) >> 16;

const fn pack_lease_id(id: zfs_container_lease::LeaseId) -> WireResult<usize> {
    if id.generation > MAX_PACKED_LEASE_GEN {
        return Err(WireError::InvalidValue);
    }
    Ok(((id.generation as usize) << 16) | (id.slot as usize))
}

const fn unpack_lease_id(raw: u64) -> zfs_container_lease::LeaseId {
    zfs_container_lease::LeaseId {
        slot: (raw & 0xFFFF) as u16,
        generation: raw >> 16,
    }
}

// ---------------------------------------------------------------------------
// 3. `elysian-eac` Lockdown & BPF LSM Policy (`eac-lockdown`)
// ---------------------------------------------------------------------------

const EAC_OP_GET_MODE: u32 = 0;
const EAC_OP_TRANSITION: u32 = 1;
const EAC_OP_CHECK_LSM: u32 = 2;
const EAC_OP_VALIDATE_CMDLINE: u32 = 3;

/// Stateful lockdown and BPF LSM evaluator backing `PR_ELYSIA_EAC_LOCKDOWN_OP`.
pub struct EacState {
    lockdown: eac_lockdown::LockdownMode,
    lsm: eac_lockdown::BpfLsmPolicyState,
}

impl Default for EacState {
    fn default() -> Self {
        Self::new()
    }
}

impl EacState {
    pub const fn new() -> Self {
        let baseline = eac_lockdown::EacKernelBaseline::elysian_eac();
        Self {
            lockdown: eac_lockdown::LockdownMode::None,
            lsm: eac_lockdown::BpfLsmPolicyState::new(baseline),
        }
    }

    pub fn lockdown_mode(&self) -> u8 {
        self.lockdown as u8
    }

    /// Evaluates whether the engaged `eac-lockdown` BPF LSM permits `ptrace` attach.
    ///
    /// Returns `true` while lockdown is disengaged (`LockdownMode::None`) so normal
    /// debugging keeps working until lockdown is explicitly enabled via `prctl(2)`.
    /// Once engaged (`Integrity`/`Confidentiality`), unsigned callers fail closed.
    pub fn allows_ptrace(&mut self, caller_signed_eac: bool) -> bool {
        if !self.lsm.is_engaged() {
            return true;
        }
        let subject = if caller_signed_eac {
            eac_lockdown::ProcessClass::VerifiedAntiCheat
        } else {
            eac_lockdown::ProcessClass::Unprivileged
        };
        matches!(
            self.lsm.check(
                subject,
                eac_lockdown::ProcessClass::ProtectedGame,
                eac_lockdown::BpfLsmAccess::PtraceAttach,
                caller_signed_eac,
            ),
            eac_lockdown::BpfLsmDecision::Allow
        )
    }

    pub fn dispatch(
        &mut self,
        is_cap_sys_admin: bool,
        op: u32,
        arg2: u64,
        arg3: u64,
        _arg4: u64,
    ) -> WireResult<usize> {
        match op {
            EAC_OP_GET_MODE => Ok(self.lockdown as usize),
            EAC_OP_TRANSITION => {
                if !is_cap_sys_admin {
                    return Err(WireError::NotPermitted);
                }
                let req = match arg2 {
                    0 => eac_lockdown::LockdownMode::None,
                    1 => eac_lockdown::LockdownMode::Integrity,
                    2 => eac_lockdown::LockdownMode::Confidentiality,
                    _ => return Err(WireError::InvalidValue),
                };
                let next = eac_lockdown::monotonic_lockdown_transition(self.lockdown, req)
                    .map_err(|_| WireError::NotPermitted)?;
                self.lockdown = next;
                if next.is_at_least(eac_lockdown::LockdownMode::Integrity) && !self.lsm.is_engaged()
                {
                    let _ = self.lsm.engage();
                }
                Ok(next as usize)
            }
            EAC_OP_CHECK_LSM => {
                let access = match arg2 {
                    0 => eac_lockdown::BpfLsmAccess::PtraceAttach,
                    1 => eac_lockdown::BpfLsmAccess::DevMemAccess,
                    2 => eac_lockdown::BpfLsmAccess::UnsignedKernelModule,
                    3 => eac_lockdown::BpfLsmAccess::KexecLoad,
                    4 => eac_lockdown::BpfLsmAccess::UnsignedBpfLoad,
                    _ => return Err(WireError::InvalidValue),
                };
                let decision = self.lsm.check(
                    eac_lockdown::ProcessClass::Unprivileged,
                    eac_lockdown::ProcessClass::ProtectedGame,
                    access,
                    arg3 != 0,
                );
                Ok(usize::from(matches!(
                    decision,
                    eac_lockdown::BpfLsmDecision::Allow
                )))
            }
            EAC_OP_VALIDATE_CMDLINE => {
                let sample = "lockdown=integrity module.sig_enforce=1 kexec_load_disabled=1 iommu.passthrough=0";
                let ok = eac_lockdown::parse_and_validate_cmdline(sample).is_ok();
                let bad =
                    eac_lockdown::parse_and_validate_cmdline("lockdown=none iommu=pt").is_err();
                Ok(usize::from(ok && bad))
            }
            _ => Err(WireError::InvalidValue),
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Multi-Arch Nested Virtualization Probe (`vmm-nested-multi`)
// ---------------------------------------------------------------------------

/// Exercises `vmm-nested-multi` (`VMCS12`/`eVMCS`, ARM64 `NV2`, RISC-V `H`-ext,
/// and Hyper-V `hv_sock` GUID/ring wraparound) and returns a bitmask (`0x0F`).
pub fn vmm_nested_probe(op: u32, arg2: u64, _arg3: u64, _arg4: u64) -> WireResult<usize> {
    if op != 0 {
        return Err(WireError::InvalidValue);
    }
    let mut mask = 0usize;

    // 1. Intel VMCS12 / eVMCS v1 entry + EPT violation reflection.
    let hdr = vmm_nested_multi::EvmcsHeader {
        revision_id: vmm_nested_multi::EVMCS_VERSION_1,
        abort_indicator: 0,
        clean_fields: vmm_nested_multi::EVMCS_CLEAN_ALL,
    };
    if vmm_nested_multi::EvmcsHeader::decode(&hdr.encode()) == Ok(hdr) {
        let mut vmcs = vmm_nested_multi::Vmcs12State {
            revision_id: vmm_nested_multi::EVMCS_VERSION_1,
            enlightened: true,
            mode: vmm_nested_multi::VmxMode::VmxRoot,
            clean_fields: vmm_nested_multi::EVMCS_CLEAN_ALL,
            guest_cr0: vmm_nested_multi::CR0_PE | vmm_nested_multi::CR0_PG,
            guest_cr4: vmm_nested_multi::CR4_VMXE,
            guest_rip: 0x1000,
            guest_rsp: 0x4000,
            ept_pointer: 0x0020_0000 | (3 << 3) | 6,
            ept_enabled: true,
            exit_reason: None,
            exit_qualification: 0,
        };
        if vmm_nested_multi::enter_l2(
            &mut vmcs,
            vmm_nested_multi::CR0_PE,
            u64::MAX,
            vmm_nested_multi::CR4_VMXE,
            u64::MAX,
        )
        .is_ok()
            && vmm_nested_multi::reflect_vmexit(
                &mut vmcs,
                vmm_nested_multi::VmxExitReason::EptViolation,
                0x7,
                0x1004,
            )
            .is_ok()
        {
            mask |= 1 << 0;
        }
    }

    // 2. ARM64 HCR_EL2.NV2 + VNCR_EL2 redirection.
    let mut nv2 = vmm_nested_multi::Arm64Nv2State {
        hcr_el2: vmm_nested_multi::HCR_EL2_RW
            | vmm_nested_multi::HCR_EL2_NV
            | vmm_nested_multi::HCR_EL2_NV2
            | vmm_nested_multi::HCR_EL2_VM,
        vncr_el2: 0x8000_1000,
        vttbr_el2: 0x8000_2000,
        elr_el2: 0,
        spsr_el2: 0,
        guest_el: 2,
    };
    if vmm_nested_multi::enter_l2_nv2(&mut nv2).is_ok()
        && matches!(
            vmm_nested_multi::classify_vncr_redirect(
                nv2.hcr_el2,
                vmm_nested_multi::Nv2Sysreg::VttbrEl2
            ),
            vmm_nested_multi::Nv2AccessAction::VncrOffset(0x040)
        )
        && vmm_nested_multi::exit_l2_nv2(&mut nv2, 0xdead_0000, 0x05).is_ok()
    {
        mask |= 1 << 1;
    }

    // 3. RISC-V H-extension HGATP decode & VS trap reflection.
    let hgatp = (9u64 << vmm_nested_multi::HGATP64_MODE_SHIFT)
        | (42u64 << vmm_nested_multi::HGATP64_VMID_SHIFT)
        | 0x1000;
    let mut rvh = vmm_nested_multi::RiscvHState {
        hstatus: vmm_nested_multi::HSTATUS_SPV | vmm_nested_multi::HSTATUS_VTW,
        hgatp,
        vsstatus: 0,
        vsatp: 0,
        last_cause: None,
        last_fault_gpa: None,
        last_htinst: 0,
    };
    if vmm_nested_multi::validate_riscv_h_entry(&rvh).is_ok()
        && vmm_nested_multi::reflect_vs_trap(&mut rvh, 21, 0x1002, 0x2000_0000, 0x0)
            == Ok(0x8000_0002)
    {
        mask |= 1 << 2;
    }

    // 4. Hyper-V hv_sock GUID roundtrip + ring wraparound.
    let port = if arg2 == 0 {
        3389
    } else {
        u32::try_from(arg2).map_err(|_| WireError::InvalidValue)?
    };
    let guid = vmm_nested_multi::vsock_port_to_hvsock_guid(port);
    let ring = vmm_nested_multi::VmbusRingHeader {
        write_index: 16,
        read_index: 4080,
        interrupt_mask: 0,
        pending_send_sz: 0,
    };
    if vmm_nested_multi::hvsock_guid_to_vsock_port(&guid) == Ok(port)
        && ring.bytes_to_read(4096) == Ok(32)
    {
        mask |= 1 << 3;
    }

    Ok(mask)
}

// ---------------------------------------------------------------------------
// 5. CVE Regression Proofs (`cve-proofs`)
// ---------------------------------------------------------------------------

/// Runs non-destructive runtime assertions covering `cve-proofs` advisory
/// regression guards (`0x0F` when all 4 domains pass).
pub fn security_selftest(op: u32) -> WireResult<usize> {
    if op != 0 {
        return Err(WireError::InvalidValue);
    }
    let mut mask = 0usize;

    // Bit 0: ZFS advisories (CVE-2026-79619, SA-26:40, BRT cross-pool).
    let ns_root = cve_proofs::ZfsCallerCred {
        user_ns_level: 1,
        euid: 0,
        has_ns_admin_cap: true,
        has_dataset_delegation: true,
    };
    let host_root = cve_proofs::ZfsCallerCred {
        user_ns_level: 0,
        ..ns_root
    };
    let mut brt = cve_proofs::BrtBlockEntry::new(0x1111);
    if cve_proofs::check_zfs_admin_auth(ns_root, cve_proofs::ZfsAdminOp::PoolCreate).is_err()
        && cve_proofs::checked_userspace_many_alloc_bytes(1u64 << 32, 16).is_err()
        && cve_proofs::check_zfs_set_prop(host_root, cve_proofs::ZFS_INTERNAL_PROP_HASRECVD)
            .is_err()
        && brt.clone_ref(0x2222).is_err()
        && brt.clone_ref(0x1111) == Ok(2)
    {
        mask |= 1 << 0;
    }

    // Bit 1: VMM advisories (CVE-2026-101309/10/11, 89775, 99312).
    let mut svm = cve_proofs::NestedSvmInitState {
        in_guest_mode: true,
        has_cached_vmcb12: true,
        l2_mmu_active: true,
        tlb_flush_gen: 0,
    };
    svm.deliver_init();
    if cve_proofs::XhciEventRingSnapshot::capture(6, 0).is_err()
        && cve_proofs::validate_hda_bdl_entry(0x1000, 0, 0x10_0000).is_err()
        && cve_proofs::validate_arm64_vncr_walk_level(true, -1).is_err()
        && svm.invariant_holds()
    {
        mask |= 1 << 1;
    }

    // Bit 2: eBPF / Netfilter / io_uring SQE checks.
    if cve_proofs::bpf_checked_div_mod(42, 0, false) == 0
        && cve_proofs::bpf_check_bounds(100, 29, 128).is_err()
        && cve_proofs::nf_validate_chain_jumps(&[Some(1), Some(0)]).is_err()
        && cve_proofs::UringSqeSnapshot::capture(130, 64, 2, 4, 512, 512, 4096).is_ok()
    {
        mask |= 1 << 2;
    }

    // Bit 3: VMA W^X/mseal, RESOLVE_BENEATH, Capsicum attenuation.
    let mut vma = cve_proofs::VmaSealState::new(0x40_0000, cve_proofs::PAGE_SIZE, true, false)
        .map_err(|_| WireError::InvalidValue)?;
    let wx_err = vma.mprotect(true, true).is_err();
    vma.seal();
    if wx_err
        && vma.mprotect(false, false).is_err()
        && cve_proofs::resolve_beneath_depth("a/../../etc/passwd").is_err()
        && cve_proofs::cap_rights_attenuate(0b011, 0b111).is_err()
    {
        mask |= 1 << 3;
    }

    Ok(mask)
}

/// Formats a compact diagnostic status line for `/proc/kdebug`.
pub fn format_security_wire_report(
    w: &mut impl fmt::Write,
    eac_mode: u8,
    reaped: u64,
) -> fmt::Result {
    writeln!(
        w,
        "security_wire: eac_lockdown={eac_mode} leases_reaped={reaped}"
    )
}

// ---------------------------------------------------------------------------
// 6. Security Wire TLV Framing & Monotonic Nonce Guard
// ---------------------------------------------------------------------------

/// Fixed 4-byte little-endian TLV header (`type: u16`, `length: u16`).
pub const WIRE_TLV_HEADER_LEN: usize = 4;

/// Maximum permitted TLV payload length in bytes.
pub const WIRE_MAX_PAYLOAD_LEN: usize = 1024;

/// Encodes `(tlv_type, payload)` into `out`, returning total bytes written.
pub fn encode_tlv(tlv_type: u16, payload: &[u8], out: &mut [u8]) -> WireResult<usize> {
    if payload.len() > WIRE_MAX_PAYLOAD_LEN {
        return Err(WireError::InvalidValue);
    }
    let total = WIRE_TLV_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(WireError::InvalidValue)?;
    if out.len() < total {
        return Err(WireError::NoMemory);
    }
    let len_u16 = u16::try_from(payload.len()).map_err(|_| WireError::InvalidValue)?;
    out[0..2].copy_from_slice(&tlv_type.to_le_bytes());
    out[2..4].copy_from_slice(&len_u16.to_le_bytes());
    out[WIRE_TLV_HEADER_LEN..total].copy_from_slice(payload);
    Ok(total)
}

/// Decodes one TLV frame from `buf`, returning `(tlv_type, payload, rest)`.
///
/// Rejects truncated headers, payloads exceeding [`WIRE_MAX_PAYLOAD_LEN`], and
/// declared lengths past `buf.len()`.
pub fn decode_next_tlv(buf: &[u8]) -> WireResult<(u16, &[u8], &[u8])> {
    if buf.len() < WIRE_TLV_HEADER_LEN {
        return Err(WireError::InvalidValue);
    }
    let tlv_type = u16::from_le_bytes([buf[0], buf[1]]);
    let payload_len = usize::from(u16::from_le_bytes([buf[2], buf[3]]));
    if payload_len > WIRE_MAX_PAYLOAD_LEN {
        return Err(WireError::InvalidValue);
    }
    let end = WIRE_TLV_HEADER_LEN
        .checked_add(payload_len)
        .ok_or(WireError::InvalidValue)?;
    if end > buf.len() {
        return Err(WireError::InvalidValue);
    }
    Ok((tlv_type, &buf[WIRE_TLV_HEADER_LEN..end], &buf[end..]))
}

/// Strictly monotonic replay-resistant nonce tracker.
///
/// Rejects `0`, duplicate/regressed nonces, and refuses to accept anything
/// once `u64::MAX` has been consumed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct NonceTracker {
    last_nonce: u64,
}

impl NonceTracker {
    /// Creates an empty nonce tracker accepting any non-zero nonce.
    #[must_use]
    pub const fn new() -> Self {
        Self { last_nonce: 0 }
    }

    /// Returns the highest accepted nonce (`0` before any message).
    #[must_use]
    pub const fn last_nonce(&self) -> u64 {
        self.last_nonce
    }

    /// Validates and records `nonce` strictly monotonically.
    pub const fn accept(&mut self, nonce: u64) -> WireResult<()> {
        if nonce == 0 || self.last_nonce == u64::MAX || nonce <= self.last_nonce {
            return Err(WireError::NotPermitted);
        }
        self.last_nonce = nonce;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cred(pid: u32, uid: u32, gid: u32, is_cap_sys_admin: bool) -> CallerCreds {
        CallerCreds {
            pid,
            uid,
            gid,
            is_cap_sys_admin,
        }
    }

    #[test]
    fn oci_dispatch_enforces_overlap_and_no_downgrade() {
        let mut st = OciState::new();
        let u1000 = cred(10, 1000, 1000, false);
        let u1000_admin = cred(10, 1000, 1000, true);
        let u2000 = cred(20, 2000, 2000, false);
        let root = cred(1, 0, 0, true);
        assert_eq!(st.dispatch(u1000, OCI_OP_SELF_CHECK, 0, 0, 0), Ok(0x0F));
        assert!(
            st.dispatch(u1000, OCI_OP_ISSUE_GRANT, 200_000, 65_536, 1000)
                .is_ok()
        );
        // Unprivileged cross-UID grant and >u32::MAX truncation must be rejected.
        assert_eq!(
            st.dispatch(u1000, OCI_OP_ISSUE_GRANT, 300_000, 65_536, 1001),
            Err(WireError::NotPermitted)
        );
        assert_eq!(
            st.dispatch(
                u1000_admin,
                OCI_OP_ISSUE_GRANT,
                300_000,
                65_536,
                (1u64 << 32) | 1000
            ),
            Err(WireError::InvalidValue)
        );
        // Privileged cross-UID overlap still reports AlreadyExists.
        assert_eq!(
            st.dispatch(u1000_admin, OCI_OP_ISSUE_GRANT, 210_000, 1024, 1001),
            Err(WireError::AlreadyExists)
        );
        // Unprivileged cross-UID sandbox creation and >u32::MAX truncation rejected.
        assert_eq!(
            st.dispatch(u1000, OCI_OP_CREATE_SANDBOX, 0, 1001, 0),
            Err(WireError::NotPermitted)
        );
        assert_eq!(
            st.dispatch(
                u1000_admin,
                OCI_OP_CREATE_SANDBOX,
                0,
                (1u64 << 32) | 1000,
                0
            ),
            Err(WireError::InvalidValue)
        );
        let slot = st
            .dispatch(u1000, OCI_OP_CREATE_SANDBOX, 0, 1000, 0)
            .expect("create sandbox");
        // Cross-UID unprivileged upgrade and query denied; admin allowed to query.
        assert_eq!(
            st.dispatch(u2000, OCI_OP_UPGRADE_TIER, slot as u64, 1, 0),
            Err(WireError::NotPermitted)
        );
        assert_eq!(
            st.dispatch(u2000, OCI_OP_QUERY_TIER, slot as u64, 0, 0),
            Err(WireError::NotPermitted)
        );
        assert_eq!(
            st.dispatch(root, OCI_OP_QUERY_TIER, slot as u64, 0, 0),
            Ok(0)
        );
        assert_eq!(
            st.dispatch(u1000, OCI_OP_UPGRADE_TIER, slot as u64, 1, 0),
            Ok(1)
        );
        assert_eq!(
            st.dispatch(u1000, OCI_OP_UPGRADE_TIER, slot as u64, 0, 0),
            Err(WireError::NotPermitted)
        );
        assert_eq!(
            st.dispatch(u1000, OCI_OP_QUERY_TIER, slot as u64, 0, 0),
            Ok(1)
        );
    }

    #[test]
    fn zfs_lease_ephemeral_reaps_and_persistent_retains() {
        let mut st = ZfsLeaseState::new();
        let owner = cred(42, 1000, 1000, false);
        let other = cred(99, 2000, 2000, false);
        let root = cred(1, 0, 0, true);
        let eph = st
            .dispatch(owner, LEASE_OP_ACQUIRE, 0, 0x101, 0)
            .expect("acquire ephemeral") as u64;
        let per = st
            .dispatch(owner, LEASE_OP_ACQUIRE, 1, 0x102, 0)
            .expect("acquire persistent") as u64;
        // Cross-UID unprivileged query denied; admin allowed.
        assert_eq!(
            st.dispatch(other, LEASE_OP_QUERY_STATE, eph, 0, 0),
            Err(WireError::NotPermitted)
        );
        assert_eq!(
            st.dispatch(root, LEASE_OP_QUERY_STATE, eph, 0, 0),
            Ok(zfs_container_lease::LeaseState::Active as usize)
        );
        st.reap_owner_leases(42);
        assert_eq!(
            st.dispatch(owner, LEASE_OP_QUERY_STATE, eph, 0, 0),
            Ok(zfs_container_lease::LeaseState::Reaped as usize)
        );
        assert_eq!(
            st.dispatch(owner, LEASE_OP_QUERY_STATE, per, 0, 0),
            Ok(zfs_container_lease::LeaseState::Retained as usize)
        );
        assert_eq!(st.reaped_total(), 1);
        assert_eq!(
            pack_lease_id(zfs_container_lease::LeaseId {
                slot: 0,
                generation: MAX_PACKED_LEASE_GEN + 1,
            }),
            Err(WireError::InvalidValue)
        );
    }

    #[test]
    fn eac_lockdown_is_monotonic_and_requires_admin() {
        let mut st = EacState::new();
        assert_eq!(
            st.dispatch(false, EAC_OP_TRANSITION, 1, 0, 0),
            Err(WireError::NotPermitted)
        );
        assert_eq!(st.dispatch(true, EAC_OP_TRANSITION, 1, 0, 0), Ok(1));
        assert_eq!(
            st.dispatch(true, EAC_OP_TRANSITION, 0, 0, 0),
            Err(WireError::NotPermitted)
        );
        assert_eq!(st.dispatch(false, EAC_OP_CHECK_LSM, 0, 0, 0), Ok(0));
        assert_eq!(st.dispatch(false, EAC_OP_VALIDATE_CMDLINE, 0, 0, 0), Ok(1));
    }

    #[test]
    fn eac_allows_ptrace_and_oci_reap_owner() {
        let mut eac = EacState::new();
        assert!(eac.allows_ptrace(false));
        assert_eq!(eac.dispatch(true, EAC_OP_TRANSITION, 1, 0, 0), Ok(1));
        assert!(!eac.allows_ptrace(false));
        assert!(eac.allows_ptrace(true));
        assert_eq!(eac.lockdown_mode(), 1);

        let mut oci = OciState::new();
        let u1000 = cred(10, 1000, 1000, false);
        let u2000 = cred(20, 2000, 2000, false);
        let s0 = oci
            .dispatch(u1000, OCI_OP_CREATE_SANDBOX, 0, 1000, 0)
            .expect("slot 0");
        let s1 = oci
            .dispatch(u2000, OCI_OP_CREATE_SANDBOX, 0, 2000, 0)
            .expect("slot 1");
        assert_ne!(s0, s1);
        assert_eq!(oci.reap_owner_sandboxes(99), 0);
        assert_eq!(oci.reap_owner_sandboxes(10), 1);
        assert_eq!(
            oci.dispatch(u1000, OCI_OP_QUERY_TIER, s0 as u64, 0, 0),
            Err(WireError::NotFound)
        );
        assert_eq!(
            oci.dispatch(u2000, OCI_OP_QUERY_TIER, s1 as u64, 0, 0),
            Ok(0)
        );
        let reused = oci
            .dispatch(u1000, OCI_OP_CREATE_SANDBOX, 0, 1000, 0)
            .expect("reused slot");
        assert_eq!(reused, s0);
    }

    #[test]
    fn vmm_nested_and_cve_selftests_pass_all_bits() {
        assert_eq!(vmm_nested_probe(0, 0, 0, 0), Ok(0x0F));
        assert_eq!(
            vmm_nested_probe(0, (1u64 << 32) | 3389, 0, 0),
            Err(WireError::InvalidValue)
        );
        assert_eq!(security_selftest(0), Ok(0x0F));
        assert_eq!(vmm_nested_probe(1, 0, 0, 0), Err(WireError::InvalidValue));
        assert_eq!(security_selftest(1), Err(WireError::InvalidValue));
    }

    #[test]
    fn tlv_framing_and_nonce_monotonicity_fail_closed() {
        let mut buf = [0u8; 32];
        let n = encode_tlv(0x0102, b"elysian", &mut buf).unwrap();
        assert_eq!(n, WIRE_TLV_HEADER_LEN + 7);
        let (ty, payload, rest) = decode_next_tlv(&buf[..n]).unwrap();
        assert_eq!(ty, 0x0102);
        assert_eq!(payload, b"elysian");
        assert!(rest.is_empty());

        // Truncated header, truncated payload, and oversized length rejected.
        assert_eq!(decode_next_tlv(&buf[..3]), Err(WireError::InvalidValue));
        assert_eq!(decode_next_tlv(&buf[..n - 1]), Err(WireError::InvalidValue));
        let mut bad = [0u8; 8];
        bad[2..4].copy_from_slice(&((WIRE_MAX_PAYLOAD_LEN + 1) as u16).to_le_bytes());
        assert_eq!(decode_next_tlv(&bad), Err(WireError::InvalidValue));
        assert_eq!(
            encode_tlv(1, &[0u8; WIRE_MAX_PAYLOAD_LEN + 1], &mut [0u8; 2048]),
            Err(WireError::InvalidValue)
        );

        // Nonce tracker rejects 0, replays, regressions, and saturates at u64::MAX.
        let mut nt = NonceTracker::new();
        assert_eq!(nt.accept(0), Err(WireError::NotPermitted));
        assert_eq!(nt.accept(5), Ok(()));
        assert_eq!(nt.accept(5), Err(WireError::NotPermitted));
        assert_eq!(nt.accept(4), Err(WireError::NotPermitted));
        assert_eq!(nt.accept(u64::MAX), Ok(()));
        assert_eq!(nt.accept(u64::MAX), Err(WireError::NotPermitted));

        // OciState peer generation counter fails closed at u64::MAX.
        let mut st = OciState::new();
        st.next_peer_gen = u64::MAX;
        assert_eq!(
            st.dispatch(
                cred(1, 1000, 1000, false),
                OCI_OP_CREATE_SANDBOX,
                0,
                1000,
                0
            ),
            Err(WireError::NoMemory)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_tlv_decode_bounds_and_nonce_monotonic() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let b3: u8 = kani::any();
        let buf = [b0, b1, b2, b3, 0xAA, 0xBB];
        if let Ok((_ty, payload, rest)) = decode_next_tlv(&buf) {
            assert!(payload.len() <= WIRE_MAX_PAYLOAD_LEN);
            assert_eq!(WIRE_TLV_HEADER_LEN + payload.len() + rest.len(), buf.len());
        }

        let n1: u64 = kani::any();
        let n2: u64 = kani::any();
        let mut nt = NonceTracker::new();
        if nt.accept(n1).is_ok() {
            assert!(n1 > 0);
            if nt.accept(n2).is_ok() {
                assert!(n2 > n1);
            }
        }
    }
}
