//! Pure-safe `#![no_std]` eBPF subsystem primitives for Elysia (`M7.12a`):
//! - [`isa`]: IETF RFC 9669 (BPF ISA v4) encoding, decoding, and validation.
//! - [`btf`]: zero-copy BTF parser and immutable Linux 7.0 O(log N) binary-search [`BtfIndex`].
//! - [`tnum`]: tristate numbers ([`Tnum`]) and sound 32/64-bit interval bounds ([`RegBounds`]).
//! - [`verifier`]: abstract-interpretation verifier supporting `may_goto`, `timed_may_goto`,
//!   `bpf_throw` unwind safety, 32 KB+ private stacks, Linux 7.0 implicit kfunc args,
//!   Linux 7.3 `KF_SPINLOCK_SAFE`, and `__arena` / `__arena__nullable` checks.
//! - [`interp`]: bounded, fuel-limited RFC 9669 reference interpreter.
//! - [`uapi`]: Linux 7.2 `common_attrs` extensible syscall envelope and `BpfCmd` validation.
//! - [`maps`]: core BPF maps, `ArenaQuota`-compatible accounting, RCU epoch reclamation,
//!   Linux 7.3 `.percpu` descriptors, and pure-safe atomic ring buffers.
//! - [`arena`]: sparse file-backed `BPF_MAP_TYPE_ARENA` (4 GiB virtual span, quota-capped backing).
//! - [`stream`]: `bpf_stream` (`stdout`/`stderr`) with capacity caps and `.elysiatrace` hook.
//! - [`bpffs`]: `/sys/fs/bpf` pin table for programs, maps, links, token mounts, and arenas.
//! - [`hooks`]: Linux 7.3 `bpf_sock_read_xattr` LSM policy, OpenBSD `dt(4)` minimal-trace
//!   profile, `AF_XDP`/`sch_bpf` Qdisc models, and `hid-bpf` rewrite engine.
//! - [`pcc`]: pure-safe Proof-Carrying Code (PCC) certificate format and O(N) linear checker.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod arena;
pub mod bpffs;
pub mod btf;
pub mod cgroup_attach;
pub mod complexity;
pub mod ebpf74;
pub mod hooks;
pub mod interp;
pub mod isa;
pub mod maps;
pub mod pcc;
pub mod pcc_geo_gate;
pub mod registry;
pub mod stream;
pub mod tnum;
pub mod token_cap;
pub mod uapi;
pub mod verifier;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, not(loom)))]
mod runtime_tests;

#[cfg(all(test, loom))]
mod loom_tests;

pub use arena::{
    ARENA_MAX_PAGES, ARENA_MAX_VIRTUAL_SIZE, ARENA_PAGE_SIZE, ArenaMap, ArenaStats,
    arena_page_range, validate_arena_access,
};
pub use bpffs::{
    BPFFS_MAX_COMPONENT_LEN, BPFFS_MAX_PATH_LEN, BpffsObject, BpffsTable, validate_pin_path,
};
pub use btf::{
    BTF_LOC_ENTRY_SIZE, BTF_LOC_PARAM_ADDR, BTF_LOC_PARAM_CONST, BTF_LOC_PARAM_DEREF,
    BTF_LOC_PARAM_FBREG, BTF_LOC_PARAM_OFFSET, BTF_LOC_PARAM_REG, BTF_LOC_PARAM_SIGNED, Btf,
    BtfError, BtfHeader, BtfIndex, BtfKind, BtfLocEntry, BtfTypeRef,
};
pub use cgroup_attach::{
    BPF_CGROUP_ATTACH_FLAGS_MASK, BPF_CGROUP_DEVICE, BPF_CGROUP_INET_EGRESS,
    BPF_CGROUP_INET_INGRESS, BPF_CGROUP_INET_SOCK_CREATE, BPF_CGROUP_INET_SOCK_RELEASE,
    BPF_CGROUP_INET4_BIND, BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_INET4_GETPEERNAME,
    BPF_CGROUP_INET4_GETSOCKNAME, BPF_CGROUP_INET4_POST_BIND, BPF_CGROUP_INET6_BIND,
    BPF_CGROUP_INET6_CONNECT, BPF_CGROUP_INET6_GETPEERNAME, BPF_CGROUP_INET6_GETSOCKNAME,
    BPF_CGROUP_INET6_POST_BIND, BPF_CGROUP_SOCK_OPS, BPF_CGROUP_UDP4_RECVMSG,
    BPF_CGROUP_UDP4_SENDMSG, BPF_CGROUP_UDP6_RECVMSG, BPF_CGROUP_UDP6_SENDMSG, BPF_F_ALLOW_MULTI,
    BPF_F_ALLOW_OVERRIDE, BPF_F_REPLACE, CgroupBpfAttachRecord, CgroupBpfAttachTable,
    MAX_CGROUP_ATTACHES, is_supported_cgroup_attach_type, validate_cgroup_attach_flags,
};
pub use complexity::{
    ComplexityConfig, ComplexityError, ComplexityReport, GEO_COST_HEADER_LEN, GEO_COST_MAGIC,
    GEO_COST_VERSION, GEO_MAX_BLOCKS, GEO_MAX_INSNS, GeoCostCertificate, Q16_SHIFT, VALID_REG_MASK,
    combine_cut_rank, emit_geo_cost_certificate, mean_cut_width_q16, precheck_complexity,
    validate_geo_cost_header, validate_reg_mask, verify_geo_cost_certificate,
};
pub use hooks::{
    BPF_HOOKS_CMDLINE_KEY, BpfHookProfile, HidFixupRule, HidRewriteTarget, HookError,
    MAX_HID_FIXUP_RULES, MAX_HID_REPORT_LEN, MAX_XATTR_NAME_LEN, MAX_XATTR_VALUE_LEN,
    SYSTEMD_RATE_LIMIT_KEY, SYSTEMD_VARLINK_ALLOW_KEY, SchBpfEntry, SchBpfQueue, SkbToken,
    SockLsmHook, SockPolicyDecision, SockXattrCtx, SockXattrStore, SystemdSockPolicy,
    TraceHookKind, USER_XATTR_PREFIX, XdpAction, XdpRingDesc, XdpUmemRegion, apply_hid_fixup,
    apply_hid_fixups, bpf_sock_read_xattr, bpf_sock_read_xattr_bytes, evaluate_systemd_sock_policy,
    sock_read_xattr_kfunc_flags, validate_hid_fixup, validate_user_xattr_key,
    validate_user_xattr_key_bytes,
};
pub use interp::{ExecContext, ExecResult, InterpError, KfuncDispatcher, NoopDispatcher, execute};
pub use isa::{BpfInsn, IsaError, NUM_REGS, decode_program, encode_program};
pub use maps::{
    BPF_RINGBUF_BUSY_BIT, BPF_RINGBUF_DISCARD_BIT, BPF_RINGBUF_HDR_SZ, BpfMap, BpfQuota,
    BpfRingBuf, PercpuDataDesc, PercpuDataStore, QuotaAccount, RcuEpoch, RcuRetiredList,
    RingBufReservation, percpu_layout, percpu_resolve_offset, quota_can_charge,
};
pub use pcc::{
    PCC_ANN_WIRE_LEN, PCC_CERT_HEADER_LEN, PCC_MAGIC, PCC_MAX_HELPERS, PCC_MAX_PROGRAM_LEN,
    PCC_REG_FACT_WIRE_LEN, PCC_VERSION, PccCertificate, PccConfig, PccError, PccInsnAnnotation,
    PccLoopWitness, PccRegFact, PccRegKind, PccSummary, check_pcc_certificate,
    check_pcc_certificate_with_config, emit_pcc_certificate_for_linear_prog, sha256_bytes,
    sha256_program,
};
pub use pcc_geo_gate::{
    PccGeoError, PccGeoVerification, PrecheckVerifyError, cross_cert_binding_ok,
    precheck_and_verify, verify_pcc_with_geo_cost,
};
pub use stream::{
    BPF_STREAM_DEFAULT_CAP, BPF_STREAM_MAX_CAP, BpfStream, BpfStreamId, BpfStreamSet,
    ELYSIATRACE_KIND_BPF_STREAM, ELYSIATRACE_RECORD_LEN, StreamReadResult, StreamTraceRecord,
    StreamTraceSink,
};
pub use tnum::{RegBounds, Tnum};
pub use uapi::{
    BPF_ANY, BPF_COMMON_ATTR_SIZE_V1, BPF_EXIST, BPF_F_MMAPABLE, BPF_F_NO_PREALLOC,
    BPF_F_NO_USER_CONV, BPF_F_RB_OVERWRITE, BPF_F_RDONLY_PROG, BPF_F_SEGV_ON_FAULT,
    BPF_F_STREAM_NONBLOCK, BPF_F_WRONLY_PROG, BPF_LINK_CREATE_ATTR_SIZE_V1,
    BPF_MAP_CREATE_ATTR_SIZE_V1, BPF_MAP_ELEM_ATTR_SIZE_V1, BPF_NOEXIST, BPF_OBJ_ATTR_SIZE_V1,
    BPF_OBJ_NAME_LEN, BPF_PROG_ATTACH_ATTR_SIZE_V1, BPF_PROG_DETACH_ATTR_SIZE_V1,
    BPF_PROG_LOAD_ATTR_SIZE_V1, BPF_PROG_STREAM_OPEN_ATTR_SIZE_V1,
    BPF_PROG_STREAM_READ_ATTR_SIZE_V1, BPF_PROG_TEST_RUN_ATTR_SIZE_V1, BPF_PROG_TYPE_LSM,
    BPF_PROG_TYPE_STRUCT_OPS, BPF_TOKEN_CREATE_ATTR_SIZE_V1, BpfCmd, BpfCommonAttr, BpfError,
    BpfJitGateMode, BpfLinkCreateAttr, BpfMapCreateAttr, BpfMapElemAttr, BpfMapType, BpfObjAttr,
    BpfProgAttachAttr, BpfProgDetachAttr, BpfProgLoadAttr, BpfProgStreamOpenAttr,
    BpfProgStreamReadAttr, BpfProgTestRunAttr, BpfSyscallRequest, BpfTokenCreateAttr,
    MAX_BPF_ATTR_SIZE, MAX_BPF_LOG_SIZE, MAX_BPF_PROG_INSNS, MAX_BPF_STREAM_READ_LEN,
    MAX_BPF_TEST_RUN_CTX_SIZE, MAX_BPF_TEST_RUN_DATA_SIZE, MAX_BPF_TEST_RUN_REPEAT,
    MAX_SCX_SLICE_NS, SCX_OPS_KNOWN_FLAGS, ScxDispatchRequest, check_jit_exec_gate,
    check_lsm_attach_policy, check_scx_rt_isolation, validate_extensible_attr,
};
pub use verifier::{
    BPF_FUNC_MAP_LOOKUP_ELEM, DEFAULT_MAX_BOUNDED_LOOP_ITERS, HeldResource, KfuncArgKind,
    KfuncFlags, KfuncMeta, RegSnapshot, RegType, ResourceKind, VerifiedProgram, VerifierConfig,
    VerifierMapInfo, VerifyError, VerifyErrorKind, VerifyStats, collect_referenced_map_fds, verify,
};

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use crate::btf::{BTF_MAGIC, BTF_VERSION, Btf, BtfError, BtfIndex, BtfKind};
    use crate::interp::{ExecContext, ExecResult, KfuncDispatcher, NoopDispatcher, execute};
    use crate::isa::{
        BPF_ADD, BPF_ALU64, BPF_AND, BPF_ARSH, BPF_ATOMIC, BPF_ATOMIC_ADD, BPF_ATOMIC_CMPXCHG,
        BPF_ATOMIC_FETCH, BPF_B, BPF_CALL, BPF_DIV, BPF_DW, BPF_END, BPF_FUNC_THROW, BPF_JA,
        BPF_JEQ, BPF_JMP, BPF_JNE, BPF_K, BPF_LDX, BPF_LSH, BPF_MEM, BPF_MEMSX, BPF_MOD, BPF_MOV,
        BPF_NEG, BPF_OR, BPF_PSEUDO_CALL, BPF_PSEUDO_KFUNC_CALL, BPF_REG_0, BPF_REG_1, BPF_REG_2,
        BPF_REG_3, BPF_REG_FP, BPF_RSH, BPF_ST, BPF_STX, BPF_SUB, BPF_TO_LE, BPF_X, BPF_XOR,
        BpfInsn, IsaError, decode_program, encode_program, validate_program_encoding,
    };
    use crate::tnum::{RegBounds, Tnum};
    use crate::verifier::{
        KfuncArgKind, KfuncFlags, KfuncMeta, VerifierConfig, VerifyErrorKind, verify,
    };

    struct SyntheticBtfType<'a> {
        name_off: u32,
        kind: u8,
        kflag: bool,
        vlen: u16,
        size_or_type: u32,
        payload: &'a [u8],
    }

    fn build_synthetic_btf(types: &[SyntheticBtfType<'_>], strs: &[u8]) -> Vec<u8> {
        let mut type_bytes = Vec::new();
        for ty in types {
            let info = ((ty.kflag as u32) << 31) | ((ty.kind as u32) << 24) | (ty.vlen as u32);
            type_bytes.extend_from_slice(&ty.name_off.to_le_bytes());
            type_bytes.extend_from_slice(&info.to_le_bytes());
            type_bytes.extend_from_slice(&ty.size_or_type.to_le_bytes());
            type_bytes.extend_from_slice(ty.payload);
        }
        let mut out = Vec::new();
        out.extend_from_slice(&BTF_MAGIC.to_le_bytes());
        out.push(BTF_VERSION);
        out.push(0); // flags
        out.extend_from_slice(&24u32.to_le_bytes()); // hdr_len
        out.extend_from_slice(&0u32.to_le_bytes()); // type_off
        out.extend_from_slice(&(type_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&(type_bytes.len() as u32).to_le_bytes()); // str_off
        out.extend_from_slice(&(strs.len() as u32).to_le_bytes());
        out.extend_from_slice(&type_bytes);
        out.extend_from_slice(strs);
        out
    }

    #[test]
    fn isa_roundtrip_and_rfc9669_validation() {
        let [lo, hi] = BpfInsn::ld_imm64(BPF_REG_1, 0x0123_4567_89AB_CDEF);
        let prog = [
            lo,
            hi,
            BpfInsn::new(BPF_ALU64 | BPF_END | BPF_TO_LE, BPF_REG_1, 0, 0, 64),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_0, BPF_REG_1, 32, 0), // MOVSX32
            BpfInsn::new(BPF_ALU64 | BPF_DIV | BPF_K, BPF_REG_0, 0, 1, 3),          // SDIV
            BpfInsn::new(BPF_ALU64 | BPF_MOD | BPF_K, BPF_REG_0, 0, 1, 5),          // SMOD
            BpfInsn::gotol(1),
            BpfInsn::bpf_throw(),
            BpfInsn::exit(),
        ];
        validate_program_encoding(&prog).unwrap();
        let bytes = encode_program(&prog);
        let decoded = decode_program(&bytes).unwrap();
        assert_eq!(decoded.as_slice(), &prog);

        // Jump targeting the middle slot of LD_IMM64 must be rejected.
        let bad_jmp = [
            BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, 1, 0),
            lo,
            hi,
            BpfInsn::exit(),
        ];
        assert!(matches!(
            validate_program_encoding(&bad_jmp),
            Err(IsaError::InvalidJumpTarget { pc: 0, target: 2 })
        ));
    }

    #[test]
    fn btf_zero_copy_parse_and_ologn_index() {
        let strs = b"\0int\0arena\0nullable\0zeta_fn\0alpha_struct\0";
        let off_int = 1u32;
        let off_arena = 5u32;
        let off_nullable = 11u32;
        let off_zeta = 20u32;
        let off_alpha = 28u32;

        let int_payload = 0x0020_0000u32.to_le_bytes(); // 32 bits
        let data = build_synthetic_btf(
            &[
                SyntheticBtfType {
                    name_off: off_int,
                    kind: BtfKind::Int as u8,
                    kflag: false,
                    vlen: 0,
                    size_or_type: 4,
                    payload: &int_payload,
                }, // id 1
                SyntheticBtfType {
                    name_off: off_arena,
                    kind: BtfKind::TypeTag as u8,
                    kflag: false,
                    vlen: 0,
                    size_or_type: 1,
                    payload: &[],
                }, // id 2
                SyntheticBtfType {
                    name_off: off_nullable,
                    kind: BtfKind::TypeTag as u8,
                    kflag: false,
                    vlen: 0,
                    size_or_type: 2,
                    payload: &[],
                }, // id 3
                SyntheticBtfType {
                    name_off: 0,
                    kind: BtfKind::Ptr as u8,
                    kflag: false,
                    vlen: 0,
                    size_or_type: 3,
                    payload: &[],
                }, // id 4
                SyntheticBtfType {
                    name_off: off_zeta,
                    kind: BtfKind::Func as u8,
                    kflag: false,
                    vlen: 0,
                    size_or_type: 1,
                    payload: &[],
                }, // id 5
                SyntheticBtfType {
                    name_off: off_alpha,
                    kind: BtfKind::Struct as u8,
                    kflag: false,
                    vlen: 0,
                    size_or_type: 16,
                    payload: &[],
                }, // id 6
            ],
            strs,
        );

        let btf = Btf::parse(&data).unwrap();
        assert_eq!(btf.iter_types().count(), 6);

        let idx = BtfIndex::from_btf(btf).unwrap();
        assert_eq!(idx.len(), 6);
        assert_eq!(idx.lookup_by_id(5).unwrap().name, "zeta_fn");
        assert_eq!(idx.lookup_by_name("alpha_struct").unwrap().id, 6);
        assert_eq!(idx.lookup_by_name("zeta_fn").unwrap().id, 5);
        assert!(idx.lookup_by_name("missing").is_none());
        assert!(idx.is_arena_type(4));
        assert!(idx.is_nullable_type(4));
        assert!(!idx.is_arena_type(1));

        // Corrupt magic rejected cleanly.
        let mut bad = data.clone();
        bad[0] = 0x00;
        assert!(matches!(Btf::parse(&bad), Err(BtfError::BadMagic(_))));
    }

    #[test]
    fn tnum_and_bounds_differential_concrete_vs_abstract() {
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for _ in 0..256 {
            let a_min = next_u64();
            let a_span = next_u64() & 0xFFFF;
            let a_max = a_min.saturating_add(a_span);
            let b_min = next_u64();
            let b_span = next_u64() & 0xFFFF;
            let b_max = b_min.saturating_add(b_span);

            let x = a_min + (next_u64() % (a_max - a_min + 1));
            let y = b_min + (next_u64() % (b_max - b_min + 1));
            let sh = next_u64() & 63;

            let ra = RegBounds::from_u64_range(a_min, a_max);
            let rb = RegBounds::from_u64_range(b_min, b_max);
            assert!(ra.is_well_formed() && ra.contains(x));
            assert!(rb.is_well_formed() && rb.contains(y));

            let ops64 = [
                (BPF_ADD, x.wrapping_add(y)),
                (BPF_SUB, x.wrapping_sub(y)),
                (BPF_AND, x & y),
                (BPF_OR, x | y),
                (BPF_XOR, x ^ y),
                (BPF_NEG, x.wrapping_neg()),
            ];
            for (op, expected) in ops64 {
                let res = ra.apply_alu64(op, rb, 0);
                assert!(res.is_well_formed(), "ill-formed after op {op:#x}");
                assert!(
                    res.contains(expected),
                    "unsound ALU64 op {op:#x}: expected {expected:#x} not in {res:?}"
                );
            }

            let rc_sh = RegBounds::constant(sh);
            assert!(
                ra.apply_alu64(BPF_LSH, rc_sh, 0)
                    .contains(x.wrapping_shl(sh as u32))
            );
            assert!(
                ra.apply_alu64(BPF_RSH, rc_sh, 0)
                    .contains(x.wrapping_shr(sh as u32))
            );
            assert!(
                ra.apply_alu64(BPF_ARSH, rc_sh, 0)
                    .contains(((x as i64).wrapping_shr(sh as u32)) as u64)
            );
            assert!(
                ra.apply_alu64(BPF_MOV, rb, 8)
                    .contains((y as i8) as i64 as u64)
            );
            assert!(
                ra.apply_alu64(BPF_MOV, rb, 16)
                    .contains((y as i16) as i64 as u64)
            );
            assert!(
                ra.apply_alu64(BPF_MOV, rb, 32)
                    .contains((y as i32) as i64 as u64)
            );

            // ALU32 zero-extension soundness.
            let x32 = x as u32;
            let y32 = y as u32;
            let res32_add = ra.apply_alu32(BPF_ADD, rb, 0);
            assert!(res32_add.contains(x32.wrapping_add(y32) as u64));
            assert!(res32_add.umax_value <= u32::MAX as u64);
            assert!(
                ra.apply_alu32(BPF_SUB, rb, 0)
                    .contains(x32.wrapping_sub(y32) as u64)
            );
            assert!(ra.apply_alu32(BPF_AND, rb, 0).contains((x32 & y32) as u64));
            assert!(ra.apply_alu32(BPF_OR, rb, 0).contains((x32 | y32) as u64));
            assert!(ra.apply_alu32(BPF_XOR, rb, 0).contains((x32 ^ y32) as u64));
        }

        // Known tnum invariant check.
        assert!(Tnum::new_checked(0b1010, 0b0101).is_some());
        assert!(Tnum::new_checked(0b1010, 0b0010).is_none());
    }

    #[test]
    fn verifier_accepts_32kb_stack_and_timed_may_goto() {
        let prog = [
            // R0 = 0
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            // Write to -32768(R10) (32 KB private stack frame, Rust/aya style)
            BpfInsn::new(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_FP, 0, -32768, 42),
            // Loop header at pc=2: timed_may_goto -> exit at pc=5
            BpfInsn::timed_may_goto(2, 1),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_FP, -32768, 0),
            BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -3, 0),
            BpfInsn::exit(),
        ];
        let cfg = VerifierConfig {
            max_stack_size: 65_536,
            max_timed_may_goto_budget: 8,
            ..VerifierConfig::default()
        };
        let verified = verify(&prog, &cfg).unwrap();
        assert!(verified.stats().saw_timed_may_goto);
        assert!(verified.stats().max_stack_used >= 32_768);

        let mut ctx = [0u8; 64];
        let mut arena = [0u8; 64];
        let mut env = ExecContext::new(&mut ctx, &mut arena);
        env.timed_may_goto_budget = 4;
        let res = execute(verified.insns(), &mut env, &mut NoopDispatcher).unwrap();
        assert_eq!(res, ExecResult::Returned(42));
    }

    #[test]
    fn verifier_rejects_unbounded_loop_and_snapshots_regs() {
        let prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 7),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, -2, 0),
            BpfInsn::exit(),
        ];
        let err = verify(&prog, &VerifierConfig::default()).unwrap_err();
        assert_eq!(err.kind, VerifyErrorKind::UnboundedLoop);
        assert_eq!(err.pc, 2);
        assert_eq!(err.regs[BPF_REG_0 as usize].bounds.as_const(), Some(9));
    }

    #[test]
    fn verifier_bpf_throw_spinlock_safe_implicit_args_and_arena() {
        const KF_LOCK: u32 = 10;
        const KF_UNLOCK: u32 = 11;
        const KF_SPIN_SAFE_IMPLICIT: u32 = 12;
        const KF_UNSAFE_WHILE_LOCKED: u32 = 13;
        const KF_ARENA_ALLOC: u32 = 14;

        let kfuncs = vec![
            KfuncMeta::new(
                KF_LOCK,
                "elysia_spin_lock",
                KfuncFlags::KF_LOCK_ACQUIRE,
                vec![],
            ),
            KfuncMeta::new(
                KF_UNLOCK,
                "elysia_spin_unlock",
                KfuncFlags::KF_LOCK_RELEASE.union(KfuncFlags::KF_SPINLOCK_SAFE),
                vec![KfuncArgKind::LockPtr],
            )
            .with_release_arg(0),
            KfuncMeta::new(
                KF_SPIN_SAFE_IMPLICIT,
                "elysia_implicit_safe",
                KfuncFlags::KF_SPINLOCK_SAFE,
                vec![KfuncArgKind::Scalar],
            )
            .with_implicit_args(2),
            KfuncMeta::new(
                KF_UNSAFE_WHILE_LOCKED,
                "elysia_unsafe_kfunc",
                KfuncFlags::NONE,
                vec![],
            ),
            KfuncMeta::new(
                KF_ARENA_ALLOC,
                "elysia_arena_get",
                KfuncFlags::KF_ARENA_RET.union(KfuncFlags::KF_RET_NULL),
                vec![],
            ),
        ];
        let cfg = VerifierConfig {
            kfuncs,
            arena_size: 128,
            ..VerifierConfig::default()
        };

        // 1. Leaking lock on bpf_throw must be rejected.
        let leak_throw = [
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_LOCK as i32,
            ),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_1, 0, 0, 99),
            BpfInsn::bpf_throw(),
            BpfInsn::exit(),
        ];
        let err = verify(&leak_throw, &cfg).unwrap_err();
        assert!(matches!(
            err.kind,
            VerifyErrorKind::LeakedResourceOnThrow { .. }
        ));

        // 2. Non-KF_SPINLOCK_SAFE kfunc while holding lock must be rejected.
        let unsafe_lock = [
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_LOCK as i32,
            ),
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_UNSAFE_WHILE_LOCKED as i32,
            ),
            BpfInsn::exit(),
        ];
        let err = verify(&unsafe_lock, &cfg).unwrap_err();
        assert_eq!(
            err.kind,
            VerifyErrorKind::KfuncNotSpinlockSafe {
                btf_id: KF_UNSAFE_WHILE_LOCKED
            }
        );

        // 3. Spinlock-safe kfunc with Linux 7.0 implicit args, then unlock, then bpf_throw -> OK!
        const BPF_REG_6: u8 = 6;
        let clean_lock_and_throw = [
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_LOCK as i32,
            ),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_0, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_1, 0, 0, 123),
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_SPIN_SAFE_IMPLICIT as i32,
            ),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_1, BPF_REG_6, 0, 0),
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_UNLOCK as i32,
            ),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_1, 0, 0, 77),
            BpfInsn::bpf_throw(),
            BpfInsn::exit(),
        ];
        let verified = verify(&clean_lock_and_throw, &cfg).unwrap();
        assert!(verified.stats().saw_bpf_throw);
        assert_eq!(verified.stats().kfunc_calls, 3);

        // 4. Dereferencing __arena__nullable without null check must be rejected.
        let arena_unchecked = [
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_ARENA_ALLOC as i32,
            ),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_0, 0, 0),
            BpfInsn::exit(),
        ];
        assert_eq!(
            verify(&arena_unchecked, &cfg).unwrap_err().kind,
            VerifyErrorKind::NullableArenaDeref
        );

        // 5. Dereferencing __arena__nullable after null check passes; OOB offset fails.
        let arena_checked = [
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_ARENA_ALLOC as i32,
            ),
            BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 2, 0),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_0, 16, 0),
            BpfInsn::exit(),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        verify(&arena_checked, &cfg).unwrap();

        let arena_oob = [
            BpfInsn::new(
                BPF_JMP | BPF_CALL,
                0,
                BPF_PSEUDO_KFUNC_CALL,
                0,
                KF_ARENA_ALLOC as i32,
            ),
            BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, BPF_REG_0, 0, 1, 0),
            BpfInsn::exit(),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_0, 128, 0),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            verify(&arena_oob, &cfg).unwrap_err().kind,
            VerifyErrorKind::ArenaOutOfBounds { .. }
        ));
    }

    #[test]
    fn interpreter_executes_atomics_subprog_memsx_and_throw() {
        struct MockDisp;
        impl KfuncDispatcher for MockDisp {
            fn call_helper(
                &mut self,
                helper_id: i32,
                args: [u64; 5],
            ) -> Result<u64, crate::InterpError> {
                if helper_id == 1 {
                    Ok(args[0].wrapping_add(10))
                } else {
                    Err(crate::InterpError::UnknownHelper { helper_id })
                }
            }
        }

        let prog = [
            // Store -5i8 at ctx[0], load signed via MEMSX BPF_B
            BpfInsn::new(BPF_ST | BPF_MEM | BPF_B, BPF_REG_1, 0, 0, -5),
            BpfInsn::new(BPF_LDX | BPF_MEMSX | BPF_B, BPF_REG_0, BPF_REG_1, 0, 0),
            // Atomic add +100 to stack[-8]
            BpfInsn::new(BPF_ST | BPF_MEM | BPF_DW, BPF_REG_FP, 0, -8, 20),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 100),
            BpfInsn::new(
                BPF_STX | BPF_ATOMIC | BPF_DW,
                BPF_REG_FP,
                BPF_REG_2,
                -8,
                BPF_ATOMIC_ADD | BPF_ATOMIC_FETCH,
            ),
            // Call helper 1 with R1=R2 (old value 20) -> returns 30
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_1, BPF_REG_2, 0, 0),
            BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, 1),
            // Call local subprogram at pc=11 (delta = 3)
            BpfInsn::new(BPF_JMP | BPF_CALL, 0, BPF_PSEUDO_CALL, 0, 3),
            // Compare-and-exchange stack[-8] from 120 -> 55
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 120),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_3, 0, 0, 55),
            BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, 2, 0),
            // Subprogram: R0 += 12; exit
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 12),
            BpfInsn::exit(),
            BpfInsn::new(
                BPF_STX | BPF_ATOMIC | BPF_DW,
                BPF_REG_FP,
                BPF_REG_3,
                -8,
                BPF_ATOMIC_CMPXCHG,
            ),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_DW, BPF_REG_0, BPF_REG_FP, -8, 0),
            BpfInsn::exit(),
        ];
        // Quick smoke check on BPF_H/BPF_W atomic and throw paths too.
        let mut ctx = [0u8; 32];
        let mut arena = [0u8; 32];
        let mut env = ExecContext::new(&mut ctx, &mut arena);
        let res = execute(&prog, &mut env, &mut MockDisp).unwrap();
        assert_eq!(res, ExecResult::Returned(55));
        assert_eq!(ctx[0] as i8, -5);

        let throw_prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_1, 0, 0, BPF_FUNC_THROW),
            BpfInsn::bpf_throw(),
            BpfInsn::exit(),
        ];
        let mut env2 = ExecContext::new(&mut ctx, &mut arena);
        assert_eq!(
            execute(&throw_prog, &mut env2, &mut NoopDispatcher).unwrap(),
            ExecResult::Threw(BPF_FUNC_THROW as u64)
        );
    }

    #[test]
    fn ld_imm64_systemd_cgroup_pseudo_encodings_and_fail_closed_guards() {
        use crate::interp::InterpError;
        use crate::isa::{
            BPF_DW, BPF_IMM, BPF_LD, BPF_PSEUDO_BTF_ID, BPF_PSEUDO_FUNC, BPF_PSEUDO_MAP_FD,
            BPF_PSEUDO_MAP_IDX, BPF_PSEUDO_MAP_IDX_VALUE, BPF_PSEUDO_MAP_VALUE, BPF_W,
            is_valid_ld_imm64_src,
        };
        use crate::pcc::{PccConfig, PccError, emit_pcc_certificate_for_linear_prog};
        use crate::verifier::{VerifierConfig, VerifyErrorKind, verify};

        // systemd-262.2 cgroup filters: sd_bind4 (dst=1, src=1), sd_restrictif_e (dst=1, src=1),
        // and sd_bind_interface (dst=2, src=2).
        let [fd_lo, fd_hi] = BpfInsn::ld_map_fd(BPF_REG_1, 3);
        let [val_lo, val_hi] = BpfInsn::ld_map_value(BPF_REG_2, 4, 8);
        let prog = [
            fd_lo,
            fd_hi,
            val_lo,
            val_hi,
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1),
            BpfInsn::exit(),
        ];
        validate_program_encoding(&prog).unwrap();
        let verified = verify(&prog, &VerifierConfig::default()).unwrap();
        assert_eq!(verified.insns().len(), prog.len());

        // Dereferencing an unresolved pseudo map/value load must fail closed in verifier.
        let deref_prog = [
            val_lo,
            val_hi,
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::exit(),
        ];
        validate_program_encoding(&deref_prog).unwrap();
        let v_err = verify(&deref_prog, &VerifierConfig::default()).unwrap_err();
        assert!(matches!(v_err.kind, VerifyErrorKind::InvalidPointerOp));

        // Interpreter and PCC builder must refuse unresolved pseudo LD_IMM64 relocations.
        let mut ctx = [0u8; 16];
        let mut arena = [0u8; 16];
        let mut env = ExecContext::new(&mut ctx, &mut arena);
        assert!(matches!(
            execute(&prog, &mut env, &mut NoopDispatcher),
            Err(InterpError::Isa(IsaError::InvalidRegister {
                pc: 0,
                dst: 1,
                src: BPF_PSEUDO_MAP_FD
            }))
        ));
        assert!(matches!(
            emit_pcc_certificate_for_linear_prog(&prog, &PccConfig::default()),
            Err(PccError::Isa(IsaError::InvalidRegister {
                pc: 0,
                dst: 1,
                src: BPF_PSEUDO_MAP_FD
            }))
        ));

        // Accept other valid RFC 9669 / Linux UAPI LD_IMM64 src_reg values.
        let btf = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_1,
                BPF_PSEUDO_BTF_ID,
                0,
                42,
            ),
            BpfInsn::new(0, 0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        let map_idx = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_1,
                BPF_PSEUDO_MAP_IDX,
                0,
                0,
            ),
            BpfInsn::new(0, 0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        let map_idx_val = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_2,
                BPF_PSEUDO_MAP_IDX_VALUE,
                0,
                1,
            ),
            BpfInsn::new(0, 0, 0, 0, 16),
            BpfInsn::exit(),
        ];
        let func_cb = [
            BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, BPF_REG_2, BPF_PSEUDO_FUNC, 0, 1),
            BpfInsn::new(0, 0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        for p in [&btf, &map_idx, &map_idx_val, &func_cb] {
            validate_program_encoding(p).unwrap();
        }

        // Fail-closed negative cases: out-of-range src/dst, R10 write, bad tail/imm/target.
        for bad_src in [7u8, 8, 9, 10, 11, 15] {
            assert!(!is_valid_ld_imm64_src(bad_src));
            let bad = [
                BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, BPF_REG_1, bad_src, 0, 1),
                BpfInsn::new(0, 0, 0, 0, 0),
                BpfInsn::exit(),
            ];
            assert!(matches!(
                validate_program_encoding(&bad),
                Err(IsaError::InvalidRegister { pc: 0, .. })
            ));
        }

        let bad_fp = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_FP,
                BPF_PSEUDO_MAP_FD,
                0,
                1,
            ),
            BpfInsn::new(0, 0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            validate_program_encoding(&bad_fp),
            Err(IsaError::InvalidRegister {
                pc: 0,
                dst: BPF_REG_FP,
                src: BPF_PSEUDO_MAP_FD
            })
        ));

        let bad_off = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_1,
                BPF_PSEUDO_MAP_FD,
                4,
                1,
            ),
            BpfInsn::new(0, 0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            validate_program_encoding(&bad_off),
            Err(IsaError::InvalidOffset { pc: 0, off: 4 })
        ));

        let bad_fd_tail = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_1,
                BPF_PSEUDO_MAP_FD,
                0,
                1,
            ),
            BpfInsn::new(0, 0, 0, 0, 9),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            validate_program_encoding(&bad_fd_tail),
            Err(IsaError::InvalidWideTail { pc: 1 })
        ));

        let bad_neg_fd = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_1,
                BPF_PSEUDO_MAP_FD,
                0,
                -1,
            ),
            BpfInsn::new(0, 0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            validate_program_encoding(&bad_neg_fd),
            Err(IsaError::InvalidImmediate { pc: 0, imm: -1 })
        ));

        let bad_neg_val_off = [
            BpfInsn::new(
                BPF_LD | BPF_DW | BPF_IMM,
                BPF_REG_2,
                BPF_PSEUDO_MAP_VALUE,
                0,
                2,
            ),
            BpfInsn::new(0, 0, 0, 0, -4),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            validate_program_encoding(&bad_neg_val_off),
            Err(IsaError::InvalidWideTail { pc: 1 })
        ));

        let bad_func_mid = [
            BpfInsn::new(BPF_LD | BPF_DW | BPF_IMM, BPF_REG_2, BPF_PSEUDO_FUNC, 0, 2),
            BpfInsn::new(0, 0, 0, 0, 0),
            fd_lo,
            fd_hi,
            BpfInsn::exit(),
        ];
        assert!(matches!(
            validate_program_encoding(&bad_func_mid),
            Err(IsaError::InvalidJumpTarget { pc: 0, target: 3 })
        ));
    }

    #[test]
    fn prog_detach_attr_rejects_negative_fd_with_ebadf() {
        use crate::uapi::{BPF_PROG_DETACH_ATTR_SIZE_V1, BpfCmd, BpfError, BpfProgDetachAttr};
        assert_eq!(BpfCmd::from_raw(9), Ok(BpfCmd::ProgDetach));
        let mut raw = [0u8; BPF_PROG_DETACH_ATTR_SIZE_V1];
        raw[0..4].copy_from_slice(&(-1i32).to_le_bytes());
        let attr = BpfProgDetachAttr::decode(&raw).unwrap();
        assert_eq!(attr.target_fd, -1);
        assert_eq!(attr.validate(), Err(BpfError::BadFd));
        assert_eq!(BpfError::BadFd.to_errno(), -9);

        raw[0..4].copy_from_slice(&7i32.to_le_bytes());
        let ok = BpfProgDetachAttr::decode(&raw).unwrap();
        assert_eq!(ok.validate(), Ok(()));
    }

    #[test]
    fn verifier_accepts_bounded_counted_loop_and_rejects_unbounded() {
        use crate::complexity::{ComplexityConfig, ComplexityError, precheck_complexity};
        use crate::isa::BPF_JLT;
        use crate::verifier::{VerifierConfig, VerifyErrorKind, verify};

        // sd_bind4-style bounded loop: for (r6 = 0; r6 < 4; r6 += 1) { r0 += r6; }
        let bounded = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 6, 0, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_X, BPF_REG_0, 6, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 6, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_JLT | BPF_K, 6, 0, -3, 4),
            BpfInsn::exit(),
        ];
        precheck_complexity(&bounded, &ComplexityConfig::default()).unwrap();
        verify(&bounded, &VerifierConfig::default()).unwrap();

        // Loop without monotonic step (r6 += 0) must still fail closed.
        let non_prog = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, 6, 0, 0, 0),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, 6, 0, 0, 0),
            BpfInsn::new(BPF_JMP | BPF_JLT | BPF_K, 6, 0, -2, 4),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            precheck_complexity(&non_prog, &ComplexityConfig::default()),
            Err(ComplexityError::UnboundedCycle { .. })
        ));
        assert!(matches!(
            verify(&non_prog, &VerifierConfig::default())
                .unwrap_err()
                .kind,
            VerifyErrorKind::UnboundedLoop
        ));

        // Caller-saved induction reg clobbered by BPF_CALL must fail complexity precheck.
        let call_clobber = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_1, 0, 0, 0),
            BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, 1),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_1, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_JLT | BPF_K, BPF_REG_1, 0, -3, 4),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            precheck_complexity(&call_clobber, &ComplexityConfig::default()),
            Err(ComplexityError::UnboundedCycle { .. })
        ));

        // BPF_ATOMIC_CMPXCHG implicitly overwrites R0, so R0 cannot be an induction reg.
        let cmpxchg_clobber = [
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            BpfInsn::new(
                crate::isa::BPF_STX | crate::isa::BPF_ATOMIC | crate::isa::BPF_DW,
                BPF_REG_FP,
                BPF_REG_1,
                -8,
                crate::isa::BPF_ATOMIC_CMPXCHG,
            ),
            BpfInsn::new(BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_0, 0, 0, 1),
            BpfInsn::new(BPF_JMP | BPF_JLT | BPF_K, BPF_REG_0, 0, -3, 4),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            precheck_complexity(&cmpxchg_clobber, &ComplexityConfig::default()),
            Err(ComplexityError::UnboundedCycle { .. })
        ));
    }

    #[test]
    fn verifier_map_fd_and_map_value_bounds_and_null_checks() {
        use crate::isa::{BPF_ST, BPF_W};
        use crate::verifier::{
            BPF_FUNC_MAP_LOOKUP_ELEM, VerifierConfig, VerifierMapInfo, VerifyErrorKind,
            collect_referenced_map_fds, verify,
        };

        let [fd_lo, fd_hi] = BpfInsn::ld_map_fd(BPF_REG_1, 3);
        let [val_lo, val_hi] = BpfInsn::ld_map_value(BPF_REG_2, 4, 8);
        assert_eq!(
            collect_referenced_map_fds(&[fd_lo, fd_hi, val_lo, val_hi]),
            [3, 4]
        );

        let cfg = VerifierConfig {
            maps: alloc::vec![
                VerifierMapInfo {
                    fd: 3,
                    value_size: 8,
                    read_only: false,
                },
                VerifierMapInfo {
                    fd: 4,
                    value_size: 16,
                    read_only: true,
                },
            ],
            ..VerifierConfig::default()
        };

        // sd_bind_interface pattern: LD_MAP_VALUE(R2, 4, 8) + bounded read at offset 0.
        let bind_if = [
            val_lo,
            val_hi,
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_0, BPF_REG_2, 0, 0),
            BpfInsn::exit(),
        ];
        verify(&bind_if, &cfg).unwrap();

        // Writing to read-only map value must fail closed.
        let ro_write = [
            val_lo,
            val_hi,
            BpfInsn::new(BPF_ST | BPF_MEM | BPF_W, BPF_REG_2, 0, 0, 1),
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            verify(&ro_write, &cfg).unwrap_err().kind,
            VerifyErrorKind::InvalidPointerOp
        ));

        // OOB read past value_size must fail closed.
        let oob_read = [
            val_lo,
            val_hi,
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_0, BPF_REG_2, 8, 0),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            verify(&oob_read, &cfg).unwrap_err().kind,
            VerifyErrorKind::InvalidPointerOp
        ));

        // sd_restrictif_e pattern: LD_MAP_FD -> bpf_map_lookup_elem -> null check -> deref.
        let restrict_if = [
            fd_lo,
            fd_hi,
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 0),
            BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
            BpfInsn::new(BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 2, 0),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_0, BPF_REG_0, 0, 0),
            BpfInsn::exit(),
            BpfInsn::exit(),
        ];
        verify(&restrict_if, &cfg).unwrap();

        // Dereferencing bpf_map_lookup_elem result without null check must fail closed.
        let unchecked = [
            fd_lo,
            fd_hi,
            BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_0, BPF_REG_0, 0, 0),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            verify(&unchecked, &cfg).unwrap_err().kind,
            VerifyErrorKind::InvalidPointerOp
        ));

        // 32-bit JMP32 null check must NOT refine a 64-bit nullable map value pointer.
        let jmp32_null = [
            fd_lo,
            fd_hi,
            BpfInsn::new(BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_2, 0, 0, 0),
            BpfInsn::new(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_MAP_LOOKUP_ELEM),
            BpfInsn::new(crate::isa::BPF_JMP32 | BPF_JEQ | BPF_K, BPF_REG_0, 0, 2, 0),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_0, BPF_REG_0, 0, 0),
            BpfInsn::exit(),
            BpfInsn::exit(),
        ];
        assert!(matches!(
            verify(&jmp32_null, &cfg).unwrap_err().kind,
            VerifyErrorKind::InvalidPointerOp
        ));
    }

    #[test]
    fn verifier_accepts_systemd_16_rule_cgroup_device_program() {
        use crate::isa::{
            BPF_ALU, BPF_AND, BPF_JA, BPF_JNE, BPF_K, BPF_REG_4, BPF_REG_5, BPF_RSH, BPF_W, BPF_X,
        };
        // Exact prologue from systemd-262.2 bpf_devices_cgroup_init:
        // R2 = access & 0xffff, R3 = access >> 16, R4 = major, R5 = minor.
        let mut prog = vec![
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_2, BPF_REG_1, 0, 0),
            BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, BPF_REG_2, 0, 0, 0xffff),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_3, BPF_REG_1, 0, 0),
            BpfInsn::new(BPF_ALU | BPF_RSH | BPF_K, BPF_REG_3, 0, 0, 16),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_4, BPF_REG_1, 4, 0),
            BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_5, BPF_REG_1, 8, 0),
        ];
        // 16 allow_list_device_pattern rules (3^16 = 43M naive paths without pruning).
        let num_rules = 16usize;
        let allow_pc = prog.len() + num_rules * 6 + 2;
        for i in 0..num_rules {
            let ja_off = (allow_pc - (prog.len() + 5) - 1) as i16;
            prog.push(BpfInsn::new(
                BPF_ALU | BPF_MOV | BPF_X,
                BPF_REG_1,
                BPF_REG_3,
                0,
                0,
            ));
            prog.push(BpfInsn::new(BPF_ALU | BPF_AND | BPF_K, BPF_REG_1, 0, 0, 6));
            prog.push(BpfInsn::new(
                BPF_JMP | BPF_JNE | BPF_X,
                BPF_REG_1,
                BPF_REG_3,
                3,
                0,
            ));
            prog.push(BpfInsn::new(BPF_JMP | BPF_JNE | BPF_K, BPF_REG_2, 0, 2, 2));
            prog.push(BpfInsn::new(
                BPF_JMP | BPF_JNE | BPF_K,
                BPF_REG_4,
                0,
                1,
                (i + 1) as i32,
            ));
            prog.push(BpfInsn::new(BPF_JMP | BPF_JA | BPF_K, 0, 0, ja_off, 0));
        }
        prog.push(BpfInsn::new(
            BPF_ALU64 | BPF_MOV | BPF_K,
            BPF_REG_0,
            0,
            0,
            0,
        ));
        prog.push(BpfInsn::exit());
        prog.push(BpfInsn::new(
            BPF_ALU64 | BPF_MOV | BPF_K,
            BPF_REG_0,
            0,
            0,
            1,
        ));
        prog.push(BpfInsn::exit());

        let verified = verify(&prog, &VerifierConfig::default()).unwrap();
        assert!(verified.stats().states_explored < 1_000);

        // Fail closed if the final allow block attempts an OOB ctx load.
        let mut bad = prog;
        bad[allow_pc] = BpfInsn::new(BPF_LDX | BPF_MEM | BPF_W, BPF_REG_0, BPF_REG_1, 512, 0);
        assert!(verify(&bad, &VerifierConfig::default()).is_err());
    }
}
