//! Zero-`kani::assume` bounded formal verification harnesses for `cpufreq-rv`.

use crate::dt_capacity::{CpuRawCapacity, SCHED_CAPACITY_SCALE, normalize_capacities};
use crate::rpmi::{RpmiError, RpmiHeader, decode_frame, encode_frame};
use crate::sstc_fie::SstcFieState;

#[kani::proof]
fn kani_rpmi_header_and_error_total() {
    let sg: u16 = kani::any();
    let sid: u8 = kani::any();
    let flags: u8 = kani::any();
    let token: u16 = kani::any();
    let payload: [u8; 4] = kani::any();

    let hdr = RpmiHeader {
        servicegroup_id: sg,
        service_id: sid,
        flags,
        datalen: 0,
        token,
    };
    let mut buf = [0u8; 16];
    let n = encode_frame(hdr, &payload, 8, &mut buf).unwrap();
    let (dec_hdr, dec_pay) = decode_frame(&buf[..n], 8).unwrap();
    assert!(dec_hdr.servicegroup_id == sg);
    assert!(dec_hdr.service_id == sid);
    assert!(dec_hdr.flags == flags);
    assert!(dec_hdr.datalen == 4);
    assert!(dec_hdr.token == token);
    assert!(dec_pay == payload);

    let raw_err: i32 = kani::any();
    let linux_err = RpmiError::raw_to_linux_errno(raw_err);
    assert!(linux_err <= 0);
    if let Some(e) = RpmiError::from_raw(raw_err) {
        assert!(e.to_linux_errno() == linux_err);
    }
}

#[kani::proof]
fn kani_dt_capacity_bounded_and_max_is_1024() {
    // Bounded to `u16` inputs to keep CBMC's symbolic `u128` divider fast
    // without `kani::assume`; extremal `(u32::MAX, u64::MAX)` overflow freedom
    // is checked directly below.
    let d0: u16 = kani::any();
    let d1: u16 = kani::any();
    let f0: u16 = kani::any();
    let f1: u16 = kani::any();
    let raw = [
        CpuRawCapacity {
            cpu_id: 0,
            dmips_mhz: u32::from(d0),
            freq_khz: u64::from(f0),
        },
        CpuRawCapacity {
            cpu_id: 1,
            dmips_mhz: u32::from(d1),
            freq_khz: u64::from(f1),
        },
    ];
    let mut out = [0u64; 2];
    match normalize_capacities(&raw, &mut out) {
        Ok(max_raw) => {
            assert!(d0 > 0 && d1 > 0);
            assert!(max_raw > 0);
            assert!(out[0] >= 1 && out[0] <= SCHED_CAPACITY_SCALE);
            assert!(out[1] >= 1 && out[1] <= SCHED_CAPACITY_SCALE);
            assert!(out[0] == SCHED_CAPACITY_SCALE || out[1] == SCHED_CAPACITY_SCALE);
        }
        Err(_) => {
            assert!(d0 == 0 || d1 == 0);
        }
    }

    // Extremal `u32::MAX * u64::MAX` overflow-freedom check.
    let max_in = [
        CpuRawCapacity {
            cpu_id: 0,
            dmips_mhz: u32::MAX,
            freq_khz: u64::MAX,
        },
        CpuRawCapacity {
            cpu_id: 1,
            dmips_mhz: 1,
            freq_khz: 1,
        },
    ];
    let mut max_out = [0u64; 2];
    assert!(normalize_capacities(&max_in, &mut max_out).is_ok());
    assert!(max_out[0] == SCHED_CAPACITY_SCALE);
    assert!(max_out[1] == 1);
}

#[kani::proof]
fn kani_sstc_fie_no_div0_and_bounded() {
    let tb: u64 = kani::any();
    let rf: u64 = kani::any();
    let mf: u64 = kani::any();
    if let Ok(mut fie) = SstcFieState::new(tb, rf, mf) {
        let c0: u64 = kani::any();
        let t0: u64 = kani::any();
        let c1: u64 = kani::any();
        let t1: u64 = kani::any();
        let util: u64 = kani::any();

        assert!(fie.update_sample(c0, t0).is_none());
        if let Some(s) = fie.update_sample(c1, t1) {
            assert!(s <= SCHED_CAPACITY_SCALE);
        }
        assert!(fie.current_scale() <= SCHED_CAPACITY_SCALE);
        assert!(fie.scale_util(util) <= util);
    }
}

#[kani::proof]
fn kani_rpmi_perf_and_power_bounds() {
    use crate::dt_capacity::effective_capacity;
    use crate::rpmi::{
        RpmiDevicePowerState, RpmiPerfDomainController, RpmiPerfGetLevelResp, RpmiPerfLevelDesc,
        RpmiPerfSetLevelReq, RpmiPowerGetStateResp, RpmiPowerSetStateReq,
    };

    let hw_min: u32 = kani::any();
    let hw_max: u32 = kani::any();
    let init: u32 = kani::any();
    let lim_lo: u32 = kani::any();
    let lim_hi: u32 = kani::any();
    let target: u32 = kani::any();

    if let Ok(mut ctl) = RpmiPerfDomainController::new(0, hw_min, hw_max, init) {
        if ctl.set_limits(lim_lo, lim_hi).is_ok() {
            let (lo, hi) = ctl.limits();
            assert!(lo >= hw_min && hi <= hw_max && lo <= hi);
            assert!(ctl.current_level() >= lo && ctl.current_level() <= hi);
        }
        if let Ok((_hdr, req)) = ctl.build_set_level(target) {
            let (lo, hi) = ctl.limits();
            assert!(req.level_index >= lo && req.level_index <= hi);
            assert!(ctl.current_level() == req.level_index);
            assert!(RpmiPerfSetLevelReq::decode(&req.to_bytes()) == Ok(req));
        }
    }

    let dom: u32 = kani::any();
    let st: u32 = kani::any();
    let preq = RpmiPowerSetStateReq {
        domain_id: dom,
        state: st,
    };
    assert!(RpmiPowerSetStateReq::decode(&preq.to_bytes()) == Ok(preq));
    if let Some(ds) = RpmiDevicePowerState::from_raw(st) {
        assert!((ds as u32) == st && st <= 1);
    }

    let pget = RpmiPowerGetStateResp {
        status: 0,
        state: st,
    };
    assert!(RpmiPowerGetStateResp::decode(&pget.to_bytes()) == Ok(pget));
    let lget = RpmiPerfGetLevelResp {
        status: 0,
        level_index: target,
    };
    assert!(RpmiPerfGetLevelResp::decode(&lget.to_bytes()) == Ok(lget));
    let desc = RpmiPerfLevelDesc {
        level_index: target,
        power_cost_mw: dom,
        transition_latency_us: st,
        freq_khz: kani::any(),
    };
    assert!(RpmiPerfLevelDesc::decode(&desc.to_bytes()) == Ok(desc));

    let norm_cap: u64 = kani::any();
    let fie_scale: u64 = kani::any();
    let eff = effective_capacity(norm_cap, fie_scale);
    let cap_clamped = if norm_cap > SCHED_CAPACITY_SCALE {
        SCHED_CAPACITY_SCALE
    } else {
        norm_cap
    };
    assert!(eff <= cap_clamped);
    if norm_cap == 0 || fie_scale == 0 {
        assert!(eff == 0);
    } else {
        assert!(eff >= 1);
    }
}

#[kani::proof]
fn kani_rv_poison_sentinels_fail_closed() {
    use crate::dt_capacity::normalize_capacities_checked;
    use crate::rpmi::RpmiPerfDomainController;
    use crate::sstc_fie::CSR_POISON_U64;

    let mut out = [0u64; 1];
    let bad_dmips = [CpuRawCapacity {
        cpu_id: 0,
        dmips_mhz: u32::MAX,
        freq_khz: 1_000_000,
    }];
    assert!(normalize_capacities_checked(&bad_dmips, &mut out).is_err());

    let bad_freq = [CpuRawCapacity {
        cpu_id: 0,
        dmips_mhz: 1024,
        freq_khz: u64::MAX,
    }];
    assert!(normalize_capacities_checked(&bad_freq, &mut out).is_err());

    assert!(RpmiPerfDomainController::new_checked(0, 0, u32::MAX, 0).is_err());

    let mut fie = SstcFieState::new(10_000_000, 1_000_000, 2_000_000).unwrap();
    assert!(fie.update_sample(CSR_POISON_U64, 100).is_none());
    assert!(fie.update_sample(100, CSR_POISON_U64).is_none());
}
