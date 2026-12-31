//! Pure-safe `#![no_std]` BPF object registry, program decode/complexity/verify
//! pipeline, hook-profile checks, and bounded execution helpers shared between
//! the Elysia `sys_bpf(2)` syscall facade and host tests.

use alloc::{collections::BTreeMap, format, string::String, sync::Arc, vec::Vec};

use crate::{
    arena::ArenaMap,
    bpffs::BpffsTable,
    cgroup_attach::{
        BpfObjectRef, BpfRefTracker, CgroupBpfAttachTable, trace_hook_for_attach_type,
    },
    complexity::{ComplexityConfig, precheck_complexity},
    hooks::BpfHookProfile,
    interp::{ExecContext, ExecResult, NoopDispatcher, execute},
    isa::decode_program,
    maps::{BpfMap, QuotaAccount},
    stream::BpfStreamSet,
    uapi::{
        BPF_OBJ_NAME_LEN, BPF_PROG_TYPE_LSM, BPF_PROG_TYPE_STRUCT_OPS, BpfCommonAttr, BpfError,
        BpfProgLoadAttr, BpfProgTestRunAttr, MAX_SCX_SLICE_NS, ScxDispatchRequest,
        check_lsm_attach_policy, check_scx_rt_isolation,
    },
    verifier::{VerifiedProgram, VerifierConfig, verify},
};

/// Default per-subsystem BPF quota cap (64 MiB).
pub const DEFAULT_BPF_QUOTA_BYTES: usize = 64 * 1024 * 1024;
/// Default physical page cap for file-backed `BPF_MAP_TYPE_ARENA` (4096 pages = 16 MiB).
pub const DEFAULT_ARENA_MAX_PAGES: usize = 4096;
/// Active kernel hook profile (fail-closed `MinimalTrace`).
pub const ACTIVE_HOOK_PROFILE: BpfHookProfile = BpfHookProfile::MinimalTrace;
/// Default `sched_ext` dispatch slice budget (10 ms, within `MAX_SCX_SLICE_NS`).
pub const DEFAULT_SCX_SLICE_NS: u64 = if 10_000_000 < MAX_SCX_SLICE_NS {
    10_000_000
} else {
    MAX_SCX_SLICE_NS
};

/// Verified program record held in [`BpfObjectRegistry`].
pub struct BpfProgEntry {
    /// Linux `bpf_prog_type`.
    pub prog_type: u32,
    /// Expected attach type.
    pub expected_attach_type: u32,
    /// Program object name.
    pub prog_name: [u8; BPF_OBJ_NAME_LEN],
    /// Verified instruction sequence and metadata.
    pub verified: VerifiedProgram,
}

/// Delegated `BPF_TOKEN` record parameterized by caller policy type `P`.
pub struct BpfTokenEntry<P> {
    /// Monotonically derived token policy.
    pub policy: P,
    /// Optional lock-free gate slot assigned to this token.
    pub gate_slot: Option<usize>,
}

/// Active `BPF_LINK_CREATE` record held in [`BpfObjectRegistry`].
pub struct BpfLinkEntry {
    /// Linked program object ID.
    pub prog_id: u64,
    /// Target FD passed at link creation time.
    pub target_fd: u32,
    /// Attach type requested.
    pub attach_type: u32,
}

/// Pure-safe BPF object and FD reference registry parameterized over quota `Q`,
/// arena backing handle `B`, and token policy `P`.
pub struct BpfObjectRegistry<Q: QuotaAccount, B, P> {
    /// Live BPF maps keyed by object ID.
    pub maps: BTreeMap<u64, BpfMap<Q>>,
    /// Live sparse BPF arenas keyed by object ID.
    pub arenas: BTreeMap<u64, ArenaMap<Q>>,
    /// Creation flags stored per arena (`BPF_F_SEGV_ON_FAULT`, etc.).
    pub arena_flags: BTreeMap<u64, u32>,
    /// Lazily allocated shared backing handles per arena.
    pub arena_backings: BTreeMap<u64, B>,
    /// Live verified programs keyed by object ID.
    pub progs: BTreeMap<u64, BpfProgEntry>,
    /// Live delegated tokens keyed by object ID.
    pub tokens: BTreeMap<u64, BpfTokenEntry<P>>,
    /// Live links keyed by object ID.
    pub links: BTreeMap<u64, BpfLinkEntry>,
    /// Cgroup attachment table.
    pub cgroup_attaches: CgroupBpfAttachTable,
    /// Program stdout/stderr streams.
    pub streams: BTreeMap<u64, BpfStreamSet>,
    /// `/sys/fs/bpf` pin table.
    pub bpffs: BpffsTable,
    /// FD-to-object reference tracker.
    pub refs: BpfRefTracker,
    /// Optional shared quota account handle.
    pub quota: Option<Arc<Q>>,
}

impl<Q: QuotaAccount, B, P> Default for BpfObjectRegistry<Q, B, P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<Q: QuotaAccount, B, P> BpfObjectRegistry<Q, B, P> {
    /// Creates an empty registry.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            maps: BTreeMap::new(),
            arenas: BTreeMap::new(),
            arena_flags: BTreeMap::new(),
            arena_backings: BTreeMap::new(),
            progs: BTreeMap::new(),
            tokens: BTreeMap::new(),
            links: BTreeMap::new(),
            cgroup_attaches: CgroupBpfAttachTable::new(),
            streams: BTreeMap::new(),
            bpffs: BpffsTable::new(),
            refs: BpfRefTracker::new(),
            quota: None,
        }
    }

    /// Returns `true` if `obj` currently exists in its table.
    #[must_use]
    pub fn object_exists(&self, obj: BpfObjectRef) -> bool {
        match obj {
            BpfObjectRef::Map(id) => self.maps.contains_key(&id),
            BpfObjectRef::Arena(id) => self.arenas.contains_key(&id),
            BpfObjectRef::Prog(id) => self.progs.contains_key(&id),
            BpfObjectRef::Token(id) => self.tokens.contains_key(&id),
            BpfObjectRef::Link(id) => self.links.contains_key(&id),
        }
    }

    /// Drops one FD reference to `obj` and removes the underlying object once
    /// its reference count reaches zero.
    /// Removes `obj` when its last FD and pin references are dropped.
    ///
    /// Returns the dropped `BPF_TOKEN` gate slot (if any) so callers can
    /// permanently revoke the corresponding [`crate::token_cap::BpfAuthTokenGate`]
    /// slot (`TOKEN_ACTIVE -> TOKEN_REVOKED`) after releasing the registry lock.
    pub fn remove_object(&mut self, obj: BpfObjectRef, open_file_id: u64) -> Option<usize> {
        if !self.refs.release_fd(obj, open_file_id) {
            return None;
        }
        match obj {
            BpfObjectRef::Map(id) => {
                self.maps.remove(&id);
                None
            }
            BpfObjectRef::Arena(id) => {
                self.arenas.remove(&id);
                self.arena_flags.remove(&id);
                self.arena_backings.remove(&id);
                None
            }
            BpfObjectRef::Prog(id) => {
                self.progs.remove(&id);
                self.streams.remove(&id);
                self.cgroup_attaches.remove_by_prog(id);
                None
            }
            BpfObjectRef::Token(id) => self.tokens.remove(&id).and_then(|e| e.gate_slot),
            BpfObjectRef::Link(id) => {
                self.links.remove(&id);
                None
            }
        }
    }
}

/// Checks whether a `BPF_LINK_CREATE` attach type is allowed under `profile`.
/// Returns `Ok(true)` when trace attach rights are required, `Ok(false)` for net rights.
pub const fn check_link_attach_is_trace(
    attach_type: u32,
    profile: BpfHookProfile,
) -> Result<bool, BpfError> {
    if let Some(kind) = trace_hook_for_attach_type(attach_type) {
        match profile.check_hook_allowed(kind) {
            Ok(()) => Ok(true),
            Err(_) => Err(BpfError::Perm),
        }
    } else {
        Ok(false)
    }
}

/// Selects the effective verifier log buffer from per-attr or `common_attrs`.
#[must_use]
pub const fn resolve_prog_log_buf(attr: &BpfProgLoadAttr, common: BpfCommonAttr) -> (u64, u32) {
    if attr.log_buf != 0 {
        (attr.log_buf, attr.log_size)
    } else {
        (common.log_buf, common.log_size)
    }
}

/// Validates LSM / `sched_ext` `struct_ops` policy constraints for `BPF_PROG_LOAD`.
pub fn check_prog_load_policy(
    attr: &BpfProgLoadAttr,
    is_sys_admin: bool,
    profile: BpfHookProfile,
    rt_isolated_mask: u64,
    target_cpu_mask: u64,
) -> Result<(), BpfError> {
    if attr.prog_type != BPF_PROG_TYPE_LSM && attr.prog_type != BPF_PROG_TYPE_STRUCT_OPS {
        return Ok(());
    }
    if !is_sys_admin {
        return Err(BpfError::Perm);
    }
    if attr.prog_type == BPF_PROG_TYPE_LSM {
        check_lsm_attach_policy(attr.attach_btf_id, !matches!(profile, BpfHookProfile::Off))
    } else {
        check_scx_rt_isolation(ScxDispatchRequest {
            rt_isolated_mask,
            target_cpu_mask,
            slice_ns: DEFAULT_SCX_SLICE_NS,
            ops_flags: u64::from(attr.prog_flags),
        })
    }
}

/// Decodes raw eBPF bytecode and runs the complexity precheck.
pub fn decode_and_precheck_prog(insn_bytes: &[u8]) -> Result<Vec<crate::isa::BpfInsn>, String> {
    let insns = decode_program(insn_bytes).map_err(|err| format!("bpf decode error: {err:?}"))?;
    precheck_complexity(&insns, &ComplexityConfig::default())
        .map_err(|err| format!("bpf complexity precheck rejected: {err:?}"))?;
    Ok(insns)
}

/// Runs the abstract-interpretation verifier, returning a human-readable diagnostic on failure.
pub fn verify_prog_with_diag(
    insns: &[crate::isa::BpfInsn],
    vcfg: &VerifierConfig,
) -> Result<VerifiedProgram, String> {
    verify(insns, vcfg).map_err(|err| format!("bpf verify error at pc {}: {:?}", err.pc, err.kind))
}

/// Selects `(in_ptr, in_len, out_ptr, out_len)` buffers for `BPF_PROG_TEST_RUN`.
#[must_use]
pub const fn select_prog_run_buffers(attr: &BpfProgTestRunAttr) -> (u64, usize, u64, usize) {
    if attr.ctx_in != 0 {
        (
            attr.ctx_in,
            attr.ctx_size_in as usize,
            attr.ctx_out,
            attr.ctx_size_out as usize,
        )
    } else {
        (
            attr.data_in,
            attr.data_size_in as usize,
            attr.data_out,
            attr.data_size_out as usize,
        )
    }
}

/// Executes a verified program `repeat` times over `ctx_buf` using [`NoopDispatcher`].
pub fn run_prog_repeated(
    insns: &[crate::isa::BpfInsn],
    ctx_buf: &mut [u8],
    repeat: u32,
) -> Result<u32, BpfError> {
    let mut arena_buf = [0u8; 0];
    let mut last_retval = 0u32;
    for _ in 0..repeat {
        let mut env = ExecContext::new(ctx_buf, &mut arena_buf);
        match execute(insns, &mut env, &mut NoopDispatcher).map_err(|_| BpfError::InvalidArg)? {
            ExecResult::Returned(v) | ExecResult::Threw(v) => last_retval = v as u32,
        }
    }
    Ok(last_retval)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct DummyQuota;
    impl QuotaAccount for DummyQuota {
        fn try_charge(&self, _bytes: usize) -> bool {
            true
        }
        fn release(&self, _bytes: usize) {}
    }

    #[test]
    fn registry_tracks_and_removes_objects() {
        let mut reg: BpfObjectRegistry<DummyQuota, (), u64> = BpfObjectRegistry::new();
        reg.tokens.insert(
            7,
            BpfTokenEntry {
                policy: 42,
                gate_slot: None,
            },
        );
        let obj = BpfObjectRef::Token(7);
        reg.refs.bind_fd(1, obj);
        assert!(reg.object_exists(obj));
        assert_eq!(reg.remove_object(obj, 1), None);
        assert!(!reg.object_exists(obj));
    }

    #[test]
    fn registry_remove_object_returns_token_gate_slot_only_on_last_ref() {
        use crate::token_cap::{BpfAuthTokenGate, TOKEN_REVOKED};

        let gate: BpfAuthTokenGate<8> = BpfAuthTokenGate::new();
        assert!(gate.activate(5));
        assert!(gate.is_active(5));

        let mut reg: BpfObjectRegistry<DummyQuota, (), u64> = BpfObjectRegistry::new();
        reg.tokens.insert(
            9,
            BpfTokenEntry {
                policy: 77,
                gate_slot: Some(5),
            },
        );
        let obj = BpfObjectRef::Token(9);
        reg.refs.bind_fd(1, obj);
        reg.refs.bind_fd(2, obj);

        // First FD drop keeps the token live and must not revoke the gate slot.
        assert_eq!(reg.remove_object(obj, 1), None);
        assert!(reg.object_exists(obj));
        assert!(gate.is_active(5));

        // Final FD drop returns the gate slot so callers can permanently revoke it.
        let slot = reg.remove_object(obj, 2);
        assert_eq!(slot, Some(5));
        assert!(!reg.object_exists(obj));
        assert!(gate.revoke(slot.unwrap()));
        assert_eq!(gate.state(5), Some(TOKEN_REVOKED));
        assert!(!gate.is_active(5));
        assert!(!gate.revoke(5));

        // Repeated teardown returns None.
        assert_eq!(reg.remove_object(obj, 2), None);
    }

    #[test]
    fn decode_verify_and_run_return_imm() {
        // r0 = 123; exit
        let prog = [
            0xB7, 0x00, 0x00, 0x00, 123, 0x00, 0x00, 0x00, 0x95, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let insns = decode_and_precheck_prog(&prog).unwrap();
        let verified = verify_prog_with_diag(&insns, &VerifierConfig::default()).unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(run_prog_repeated(verified.insns(), &mut buf, 2), Ok(123));
    }
}
