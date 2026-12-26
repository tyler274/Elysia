//! Zero-`kani::assume` Kani verification harnesses for `cpufreq-arm`.

use crate::amu::{
    AMU_POISON_COUNTER, AmuFieState, AmuSample, SCHED_CAPACITY_SCALE, wrap_safe_delta,
};
use crate::apple_dvfs::{APPLE_DVFS_CMD_SET, AppleDvfsProfile, AppleSocVariant};
use crate::cppc::{CppcFbCounters, CppcPccHeader, CppcPerfCaps, CppcPerfCtrls};
use crate::em_eas::{EM_PERF_DOMAIN_SKIP_INEFFICIENCIES, EmPerfDomain};
use crate::scmi::{
    SCMI_MAX_MSG_BYTES, SCMI_MSG_TYPE_MAX, SCMI_MSG_TYPE_RESERVED, SCMI_PROTOCOL_PERF,
    SCMI_TOKEN_MAX, SUPPORTS_SET_LIMITS, SUPPORTS_SET_PERF_LVL, ScmiDomainState, ScmiMsgHeader,
    ScmiOpp, ScmiStatus, decode_describe_levels, validate_scmi_frame,
};

#[kani::proof]
fn scmi_header_encode_decode_roundtrip() {
    let msg_id: u8 = kani::any();
    let msg_type: u8 = kani::any();
    let protocol_id: u8 = kani::any();
    let token: u16 = kani::any();
    let hdr = ScmiMsgHeader {
        msg_id,
        msg_type,
        protocol_id,
        token,
    };
    if msg_type <= SCMI_MSG_TYPE_MAX && token <= SCMI_TOKEN_MAX {
        let raw = hdr.encode().unwrap();
        assert_eq!(ScmiMsgHeader::decode(raw), hdr);
    } else {
        assert!(hdr.encode().is_none());
    }
}

#[kani::proof]
fn scmi_set_level_respects_limits_and_caps() {
    let req: u32 = kani::any();
    let opps = [
        ScmiOpp {
            perf_val: 1000,
            power: 100,
            ..ScmiOpp::default()
        },
        ScmiOpp {
            perf_val: 2000,
            power: 250,
            ..ScmiOpp::default()
        },
    ];
    let mut dom: ScmiDomainState<2> =
        ScmiDomainState::new(SUPPORTS_SET_LIMITS | SUPPORTS_SET_PERF_LVL, &opps).unwrap();
    let got = dom.set_level(req).unwrap();
    let (lo, hi) = dom.limits();
    assert!(got >= lo && got <= hi);
    assert_eq!(dom.current_level(), got);
}

#[kani::proof]
fn scmi_describe_levels_rejects_short_buffer() {
    let len: u8 = kani::any();
    let mut wire = [0u8; 24];
    wire[0] = 1; // num_returned = 1 (needs 24 bytes for v4)
    let mut opps = [ScmiOpp::default(); 1];
    if (len as usize) < 24 {
        assert!(decode_describe_levels(&wire[..len as usize], true, &mut opps).is_err());
    } else {
        assert!(decode_describe_levels(&wire[..24], true, &mut opps).is_ok());
    }
}

#[kani::proof]
fn cppc_perf_khz_conversion_no_overflow_and_bounded() {
    let khz: u32 = kani::any();
    let caps = CppcPerfCaps {
        guaranteed_perf: 100,
        highest_perf: 200,
        nominal_perf: 100,
        reference_perf: 100,
        lowest_perf: 40,
        lowest_nonlinear_perf: 60,
        lowest_freq_mhz: 800,
        nominal_freq_mhz: 2000,
    };
    if let Ok(perf) = caps.khz_to_perf(khz) {
        assert!(perf >= caps.lowest_perf && perf <= caps.highest_perf);
    }
    let ctrls = CppcPerfCtrls {
        min_perf: kani::any(),
        max_perf: kani::any(),
        desired_perf: kani::any(),
        energy_perf: 128,
        auto_sel: false,
        min_perf_valid: true,
    }
    .clamp_to(caps);
    assert!(ctrls.min_perf >= caps.lowest_perf);
    assert!(ctrls.max_perf <= caps.highest_perf);
    assert!(ctrls.min_perf <= ctrls.desired_perf && ctrls.desired_perf <= ctrls.max_perf);
}

#[kani::proof]
fn cppc_delivered_freq_wraparound_safe() {
    let r0: u64 = kani::any();
    let r1: u64 = kani::any();
    let d0: u64 = kani::any();
    let d1: u64 = kani::any();
    let prev = CppcFbCounters {
        reference: r0,
        delivered: d0,
    };
    let cur = CppcFbCounters {
        reference: r1,
        delivered: d1,
    };
    let res = CppcFbCounters::delivered_freq_khz(prev, cur, 100, 2_000_000);
    if r0 == r1 {
        assert!(res.is_none());
    }
}

#[kani::proof]
fn amu_fie_scale_always_bounded_by_capacity_scale() {
    let c0: u64 = kani::any();
    let r0: u64 = kani::any();
    let c1: u64 = kani::any();
    let r1: u64 = kani::any();
    let mut fie = AmuFieState::new(1_000_000, 3_000_000).unwrap();
    let _ = fie.update(AmuSample {
        core_cycles: c0,
        const_cycles: r0,
    });
    let scale = fie.update(AmuSample {
        core_cycles: c1,
        const_cycles: r1,
    });
    assert!(scale <= SCHED_CAPACITY_SCALE);
}

#[kani::proof]
fn em_cpu_energy_zero_util_and_clamped_cap() {
    let max_util: u64 = kani::any();
    let sum_util: u64 = kani::any();
    let dom: EmPerfDomain<2> = EmPerfDomain::new(
        0,
        512,
        EM_PERF_DOMAIN_SKIP_INEFFICIENCIES,
        &[(1_000_000, 100_000), (2_000_000, 300_000)],
    )
    .unwrap();
    if sum_util == 0 {
        assert_eq!(dom.compute_energy(max_util, sum_util, 512), 0);
    } else {
        let e1 = dom.compute_energy(max_util, sum_util, 512);
        let e2 = dom.compute_energy(512, sum_util, 512);
        if max_util >= 512 {
            assert_eq!(e1, e2);
        }
    }
}

#[kani::proof]
fn apple_dvfs_cmd_and_status_roundtrip() {
    let pstate: u64 = kani::any();
    let prof = AppleDvfsProfile::for_variant(AppleSocVariant::T8112);
    if pstate <= prof.max_pstate {
        let cmd = prof.encode_cmd(pstate).unwrap();
        assert_eq!(cmd & APPLE_DVFS_CMD_SET, APPLE_DVFS_CMD_SET);
        assert_eq!((cmd & prof.ps1_mask) >> prof.ps1_shift, pstate);
        let status = pstate << prof.cur_pstate_shift;
        assert_eq!(prof.decode_cur_pstate(status), Some(pstate));
    } else {
        assert!(prof.encode_cmd(pstate).is_none());
    }
}

#[kani::proof]
fn scmi_frame_bounds_and_poison_fail_closed() {
    let buf: [u8; 16] = kani::any();
    let len: u8 = kani::any();
    let max_payload: u16 = kani::any();
    let slice_len = (len as usize) % (buf.len() + 1);
    let res = validate_scmi_frame(&buf[..slice_len], max_payload as usize);
    if let Ok((hdr, payload)) = res {
        assert!((max_payload as usize) <= SCMI_MAX_MSG_BYTES);
        assert!(slice_len >= 4);
        assert!(payload.len() == slice_len - 4);
        assert!(payload.len() <= max_payload as usize);
        assert!(hdr.msg_type != SCMI_MSG_TYPE_RESERVED);
        assert!(hdr.protocol_id == SCMI_PROTOCOL_PERF);
    } else if slice_len >= 4 && (max_payload as usize) <= SCMI_MAX_MSG_BYTES {
        let raw_hdr = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if raw_hdr == u32::MAX && slice_len - 4 <= max_payload as usize {
            assert_eq!(res, Err(ScmiStatus::HardwareError));
        }
    }
}

#[kani::proof]
fn cppc_clamp_checked_and_pcc_poison_rejected() {
    let caps = CppcPerfCaps {
        guaranteed_perf: kani::any(),
        highest_perf: kani::any(),
        nominal_perf: kani::any(),
        reference_perf: kani::any(),
        lowest_perf: kani::any(),
        lowest_nonlinear_perf: kani::any(),
        lowest_freq_mhz: kani::any(),
        nominal_freq_mhz: kani::any(),
    };
    let ctrls = CppcPerfCtrls {
        min_perf: kani::any(),
        max_perf: kani::any(),
        desired_perf: kani::any(),
        energy_perf: kani::any(),
        auto_sel: kani::any(),
        min_perf_valid: kani::any(),
    };
    if let Ok(clamped) = ctrls.clamp_checked(caps) {
        assert!(caps.lowest_perf > 0);
        assert!(caps.lowest_perf <= clamped.min_perf);
        assert!(clamped.min_perf <= clamped.desired_perf);
        assert!(clamped.desired_perf <= clamped.max_perf);
        assert!(clamped.max_perf <= caps.highest_perf);
    }
    let raw_pcc: [u8; 8] = kani::any();
    if let Ok(hdr) = CppcPccHeader::decode(&raw_pcc) {
        assert!(hdr.signature != u32::MAX);
        assert!(hdr.status != u16::MAX);
    }
}

#[kani::proof]
fn amu_wrap_safe_delta_and_poison_rejected() {
    let prev: u64 = kani::any();
    let cur: u64 = kani::any();
    match wrap_safe_delta(prev, cur) {
        Some(delta) => {
            assert!(prev != AMU_POISON_COUNTER && cur != AMU_POISON_COUNTER);
            assert!(delta == cur.wrapping_sub(prev));
        }
        None => {
            assert!(prev == AMU_POISON_COUNTER || cur == AMU_POISON_COUNTER);
        }
    }
}

#[kani::proof]
fn em_eas_checked_energy_no_overflow() {
    let max_util: u64 = kani::any();
    let sum_util: u64 = kani::any();
    let dom: EmPerfDomain<2> = EmPerfDomain::new(
        0,
        512,
        EM_PERF_DOMAIN_SKIP_INEFFICIENCIES,
        &[(1_000_000, 100_000), (2_000_000, 300_000)],
    )
    .unwrap();
    if let Some(e) = dom.checked_energy(max_util, sum_util, 512) {
        assert_eq!(e, dom.compute_energy(max_util, sum_util, 512));
    }
}
