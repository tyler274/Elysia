// SPDX-License-Identifier: MIT
//! Zero-`kani::assume` Kani bounded model-checking proofs for `tt-sync`.

use crate::ptp::{
    PTP_HEADER_LEN, PTP_VERSION_2, PtpError, PtpHeader, PtpMessageType, compute_e2e_offset_delay,
};
use crate::tas::{
    BusGuardianPolicy, FaultState, GateReject, GclEntry, GuardianReject, TasSchedule,
};
use crate::tte::{PCF_FRAME_LEN, PcfFrame, PcfType, fault_tolerant_midpoint};

#[kani::proof]
fn kani_ptp_header_roundtrip_and_bounds() {
    let ts: u8 = kani::any::<u8>() & 0x0F;
    let domain: u8 = kani::any();
    let seq: u16 = kani::any();
    let msg_len: u16 = kani::any();
    let corr: i64 = kani::any();
    let hdr = PtpHeader {
        transport_specific: ts,
        message_type: PtpMessageType::Sync,
        version: PTP_VERSION_2,
        message_length: msg_len,
        domain_number: domain,
        flags: kani::any(),
        correction_field: corr,
        clock_identity: kani::any(),
        source_port_id: kani::any(),
        sequence_id: seq,
        control_field: kani::any(),
        log_message_interval: kani::any(),
    };
    let mut buf = [0u8; PTP_HEADER_LEN];
    assert_eq!(hdr.encode(&mut buf), Ok(PTP_HEADER_LEN));
    assert_eq!(PtpHeader::decode(&buf), Ok(hdr));
    let short_len: usize = kani::any::<u8>() as usize % PTP_HEADER_LEN;
    assert_eq!(
        PtpHeader::decode(&buf[..short_len]),
        Err(PtpError::BufferTooShort)
    );
}

#[kani::proof]
fn kani_ptp_e2e_offset_delay_exact() {
    // Symmetric path: delay = d, offset = theta, no overflow in bounded i64 range.
    let t1 = i128::from(kani::any::<i32>());
    let delay = i128::from(kani::any::<u16>());
    let theta = i128::from(kani::any::<i16>());
    let t3 = t1 + i128::from(kani::any::<u16>()) + 1;
    let t2 = t1 + delay + theta;
    let t4 = t3 + delay - theta;
    let m = compute_e2e_offset_delay(t1, t2, t3, t4, 0, 0, 0).unwrap();
    assert_eq!(m.mean_path_delay_ns, delay);
    assert_eq!(m.offset_ns, theta);
}

#[kani::proof]
fn kani_tas_gcl_guard_band_never_overruns() {
    let sched = TasSchedule::new(
        0,
        50,
        &[
            GclEntry {
                gate_mask: 0b0000_0001,
                interval_ns: 400,
            },
            GclEntry {
                gate_mask: 0b0000_0010,
                interval_ns: 600,
            },
        ],
    )
    .unwrap();
    let now_ns = u64::from(kani::any::<u16>());
    let frame_tx_ns = u64::from(kani::any::<u16>());
    match sched.admit_egress(0, now_ns, frame_tx_ns) {
        Ok(slack) => {
            let dec = sched.gate_state_at(now_ns).unwrap();
            assert_eq!(dec.entry_index, 0);
            assert!(frame_tx_ns + 50 + slack == dec.remaining_ns);
            assert!(dec.cycle_phase_ns + frame_tx_ns + 50 <= 400);
        }
        Err(
            GateReject::BeforeBaseTime
            | GateReject::ClosedGate
            | GateReject::GuardBand
            | GateReject::InvalidDuration
            | GateReject::InvalidTrafficClass,
        ) => {}
    }
}

#[kani::proof]
#[kani::unwind(6)]
fn kani_tte_ftm_byzantine_midpoint_bounded() {
    let h1: u16 = kani::any();
    let h2: u16 = kani::any();
    let h3: u16 = kani::any();
    let byz: u16 = kani::any();
    let mut samples = [u64::from(h1), u64::from(h2), u64::from(h3), u64::from(byz)];
    let honest_min = u64::from(h1.min(h2).min(h3));
    let honest_max = u64::from(h1.max(h2).max(h3));
    let (mid, spread) = fault_tolerant_midpoint(&mut samples, 1).unwrap();
    // Single Byzantine outlier can never pull FTM outside honest [min, max] hull.
    assert!(mid >= honest_min && mid <= honest_max);
    assert!(spread <= honest_max - honest_min);
}

#[kani::proof]
fn kani_pcf_roundtrip_and_guardian_fail_closed() {
    let frame = PcfFrame {
        integration_cycle: kani::any(),
        membership_new: kani::any(),
        sync_priority: kani::any(),
        sync_domain: kani::any(),
        frame_type: PcfType::Integration,
        transparent_clock_ns: kani::any(),
        compression_ns: kani::any(),
    };
    let mut buf = [0u8; PCF_FRAME_LEN];
    assert_eq!(frame.encode(&mut buf), Ok(PCF_FRAME_LEN));
    assert_eq!(PcfFrame::decode(&buf), Ok(frame));

    let sched = TasSchedule::new(
        0,
        10,
        &[GclEntry {
            gate_mask: 0b0000_0001,
            interval_ns: 100,
        }],
    )
    .unwrap();
    let mut g = BusGuardianPolicy::new(sched, 50, 1);
    // One violation immediately isolates; subsequent valid frame must stay rejected.
    let _ = g.admit_ingress(1, 10, 10);
    assert_eq!(g.state(), FaultState::Isolated);
    assert_eq!(
        g.admit_ingress(kani::any::<u8>(), kani::any::<u64>(), kani::any::<u64>()),
        Err(GuardianReject::Isolated)
    );
}
