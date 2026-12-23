//! Zero-`kani::assume` bounded model-checking harnesses for `elysian-asym-assurance`.

use crate::assurance_oracle::assurance::{
    AssuranceMetrics, evaluate_assurance_ratchet, validate_mcp_jsonrpc_frame,
};
use crate::assurance_oracle::topology::{
    CoreClass, CoreSpec, TaskClass, TaskRequest, evaluate_rt_dvfs_request, select_core,
};

/// Zero-`kani::assume` proof that non-RT tasks never land on RT-isolated cores
/// and Hard-RT tasks never land on non-isolated cores.
#[kani::proof]
fn kani_rt_isolation_never_violated() {
    let rt0: bool = kani::any();
    let rt1: bool = kani::any();
    let opp0: u16 = kani::any();
    let opp1: u16 = kani::any();
    let is_hard_rt: bool = kani::any();
    let req_opp: bool = kani::any();

    let cores = [
        CoreSpec {
            core_id: 0,
            cluster: 0,
            class: if rt0 {
                CoreClass::RtIsolated
            } else {
                CoreClass::VCache
            },
            ipc_score: 1200,
            max_freq_mhz: 5200,
            energy_cost: 100,
            fixed_opp_mhz: opp0,
            rt_isolated: rt0,
        },
        CoreSpec {
            core_id: 1,
            cluster: 1,
            class: if rt1 {
                CoreClass::RtIsolated
            } else {
                CoreClass::Frequency
            },
            ipc_score: 1100,
            max_freq_mhz: 5700,
            energy_cost: 120,
            fixed_opp_mhz: opp1,
            rt_isolated: rt1,
        },
    ];
    let task = TaskRequest {
        task_id: 1,
        class: if is_hard_rt {
            TaskClass::HardRt
        } else {
            TaskClass::CacheSensitive
        },
        preferred_cluster: Some(0),
        requires_fixed_opp: req_opp,
        min_ipc_score: 500,
    };
    if let Ok(d) = select_core(&cores, task) {
        let chosen = cores[d.core_id as usize];
        assert!(chosen.rt_isolated == is_hard_rt);
        if req_opp {
            assert!(chosen.fixed_opp_mhz > 0);
        }
    }
}

/// Zero-`kani::assume` proof of fail-closed fixed-OPP DVFS denial.
#[kani::proof]
fn kani_dvfs_fixed_opp_fail_closed() {
    let rt_isolated: bool = kani::any();
    let fixed_opp_mhz: u16 = kani::any();
    let requested_mhz: u16 = kani::any();
    let core = CoreSpec {
        core_id: 0,
        cluster: 0,
        class: CoreClass::RtIsolated,
        ipc_score: 1000,
        max_freq_mhz: 5000,
        energy_cost: 100,
        fixed_opp_mhz,
        rt_isolated,
    };
    let ok = evaluate_rt_dvfs_request(&core, requested_mhz).is_ok();
    if rt_isolated && fixed_opp_mhz > 0 && requested_mhz != fixed_opp_mhz {
        assert!(!ok);
    } else {
        assert!(ok);
    }
}

/// Zero-`kani::assume` proof of monotonic assurance ratchet evaluation.
#[kani::proof]
fn kani_assurance_ratchet_strict_monotonic() {
    let b = AssuranceMetrics {
        verus_proof_fns: kani::any(),
        verus_escapes: kani::any(),
        kani_harnesses: kani::any(),
        kani_assumes: kani::any(),
        loom_tests: kani::any(),
        miri_tests: kani::any(),
        lean_theorems: kani::any(),
        forbid_loc_permille: kani::any(),
    };
    let c = AssuranceMetrics {
        verus_proof_fns: kani::any(),
        verus_escapes: kani::any(),
        kani_harnesses: kani::any(),
        kani_assumes: kani::any(),
        loom_tests: kani::any(),
        miri_tests: kani::any(),
        lean_theorems: kani::any(),
        forbid_loc_permille: kani::any(),
    };
    if evaluate_assurance_ratchet(&b, &c).is_ok() {
        assert!(c.verus_proof_fns >= b.verus_proof_fns);
        assert!(c.verus_escapes <= b.verus_escapes);
        assert!(c.kani_harnesses >= b.kani_harnesses);
        assert!(c.kani_assumes <= b.kani_assumes);
        assert!(c.loom_tests >= b.loom_tests);
        assert!(c.miri_tests >= b.miri_tests);
        assert!(c.lean_theorems >= b.lean_theorems);
        assert!(c.forbid_loc_permille >= b.forbid_loc_permille);
    }
}

/// Zero-`kani::assume` proof rejecting malformed/control-byte MCP frames.
#[kani::proof]
fn kani_mcp_jsonrpc_control_char_rejected() {
    let b0: u8 = kani::any();
    let frame = [b'{', b0, b'}'];
    if b0 < 0x20 && b0 != b' ' && b0 != b'\t' && b0 != b'\n' && b0 != b'\r' {
        assert!(validate_mcp_jsonrpc_frame(&frame).is_err());
    }
}
