#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};
use elysia_recover::{
    CowVmaRegion, ELYSIA_ALT_STACK_MIN_BYTES, ELYSIA_FLIGHT_RECORD_SIZE,
    ELYSIA_TRAMPOLINE_CONTRACT_SIZE, ELYSIA_TRAMPOLINE_RED_ZONE_BYTES, ELYSIA_TRAMPOLINE_SP_ALIGN,
    ElysiaFaultPolicy, FLIGHT_DISP_QUARANTINED, FLIGHT_DISP_RESUME_CHECKPOINT, FaultAccessFlags,
    FaultDisposition, FaultKind, FaultReport, FlightRecord, FlightRecorder, RecoverController,
    RecoverOutcome, RecoveryBudget, TrampolineContract, build_kernel_fault_report,
    catch_segv_with_cow,
};

#[test]
fn sdk_struct_sizes_and_constants_match_header() {
    assert_eq!(
        size_of::<TrampolineContract>(),
        ELYSIA_TRAMPOLINE_CONTRACT_SIZE
    );
    assert_eq!(align_of::<TrampolineContract>(), 8);
    assert_eq!(size_of::<FlightRecord>(), ELYSIA_FLIGHT_RECORD_SIZE);
    assert_eq!(align_of::<FlightRecord>(), 8);
    assert_eq!(ELYSIA_ALT_STACK_MIN_BYTES, 16_384);
    assert_eq!(ELYSIA_TRAMPOLINE_SP_ALIGN, 16);
    assert_eq!(ELYSIA_TRAMPOLINE_RED_ZONE_BYTES, 512);
}

#[test]
fn elysia_guard_supervisor_end_to_end_with_flight_recorder() {
    let mut region = CowVmaRegion::new(64, 4).expect("valid region");
    let baseline: Vec<u8> = (0u8..=255u8).collect();
    region.write_slice(0, &baseline).unwrap();

    let trampoline = TrampolineContract {
        alt_stack_base: 0x0020_0000,
        alt_stack_size: 32_768,
        resume_ip: 0x0040_5000,
        resume_sp: 0x0020_8000,
        min_headroom_bytes: 512,
    };

    let mut ctrl = RecoverController::new(
        ElysiaFaultPolicy::SafeResumeCheckpoint,
        RecoveryBudget::new(2, 10_000),
        false,
    );
    let recorder = FlightRecorder::<4>::new();

    // Attempt 1: fault recovers with CoW rollback + telemetry recorded.
    let fault1 = build_kernel_fault_report(
        ElysiaFaultPolicy::SafeResumeCheckpoint,
        0xCAFE_0010,
        0x0040_5100,
        0x7FFF_1000,
        (1 << 1) | (1 << 2),
        false,
        0,
        100,
    )
    .expect("valid fault1");
    assert_eq!(trampoline.validate(fault1.fault_sp, false), Ok(()));
    let out1: RecoverOutcome<()> = catch_segv_with_cow(&mut ctrl, &mut region, 10, 2, |r| {
        r.write_slice(0, &[0xFF; 16]).unwrap();
        Err(fault1)
    })
    .unwrap();
    match out1 {
        RecoverOutcome::Recovered {
            report,
            disposition,
            rollback: Some(stats),
        } => {
            assert_eq!(
                disposition,
                FaultDisposition::ResumeCheckpoint { attempt: 1 }
            );
            assert_eq!(stats.restored_pages, 1);
            let seq = recorder
                .record(&report, disposition, stats.restored_pages as u32)
                .unwrap();
            assert_eq!(seq, 1);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert_eq!(region.as_bytes(), baseline.as_slice());

    // Attempt 2: guard-page fault recovers cleanly on non-overlapping alt stack.
    let fault2 = build_kernel_fault_report(
        ElysiaFaultPolicy::SafeResumeCheckpoint,
        0x7FFF_0000,
        0x0040_5200,
        0x7FFF_0400,
        1 << 2,
        true,
        0,
        200,
    )
    .expect("valid fault2");
    assert_eq!(fault2.fault_kind, FaultKind::GuardPage as u32);
    assert_eq!(trampoline.validate(fault2.fault_sp, true), Ok(()));
    let out2: RecoverOutcome<()> = catch_segv_with_cow(&mut ctrl, &mut region, 11, 2, |r| {
        r.write_slice(64, &[0xEE; 16]).unwrap();
        Err(fault2)
    })
    .unwrap();
    match out2 {
        RecoverOutcome::Recovered {
            report,
            disposition,
            rollback: Some(stats),
        } => {
            let seq = recorder
                .record(&report, disposition, stats.restored_pages as u32)
                .unwrap();
            assert_eq!(seq, 2);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }

    // Attempt 3: budget exhausted -> permanent quarantine recorded in telemetry.
    let fault3 = FaultReport::new(
        FaultKind::NullDeref,
        ElysiaFaultPolicy::SafeResumeCheckpoint,
        0,
        0x0040_5300,
        0x7FFF_2000,
        FaultAccessFlags::from_bits(fault1.access_flags).unwrap(),
        0,
        300,
    );
    let out3: RecoverOutcome<()> = catch_segv_with_cow(&mut ctrl, &mut region, 12, 1, |r| {
        r.write_slice(128, &[0xDD; 8]).unwrap();
        Err(fault3)
    })
    .unwrap();
    match out3 {
        RecoverOutcome::Escalated {
            report,
            disposition,
            rollback: Some(stats),
        } => {
            assert_eq!(disposition, FaultDisposition::Quarantined);
            let seq = recorder
                .record(&report, disposition, stats.restored_pages as u32)
                .unwrap();
            assert_eq!(seq, 3);
        }
        other => panic!("unexpected outcome: {other:?}"),
    }
    assert!(ctrl.is_quarantined());
    assert_eq!(region.as_bytes(), baseline.as_slice());

    let r1 = recorder.read_slot(0).expect("slot 0");
    assert_eq!(r1.disposition_code, FLIGHT_DISP_RESUME_CHECKPOINT);
    let r3 = recorder.read_slot(2).expect("slot 2");
    assert_eq!(r3.disposition_code, FLIGHT_DISP_QUARANTINED);
}

#[test]
#[cfg(not(miri))]
fn c11_and_cpp17_header_layout_parity() {
    let header_dir = concat!(env!("CARGO_MANIFEST_DIR"), "/include");
    let src = r#"
#include <elysia/recover.h>
int main(void) {
    struct elysia_fault_info fi;
    struct elysia_trampoline_contract tc;
    struct elysia_flight_record fr;
    (void)fi; (void)tc; (void)fr;
    return (sizeof(fi) == ELYSIA_FAULT_INFO_SIZE &&
            sizeof(tc) == ELYSIA_TRAMPOLINE_CONTRACT_SIZE &&
            sizeof(fr) == ELYSIA_FLIGHT_RECORD_SIZE &&
            ELYSIA_ALT_STACK_MIN_BYTES == 16384ULL &&
            ELYSIA_TRAMPOLINE_SP_ALIGN == 16ULL &&
            ELYSIA_TRAMPOLINE_RED_ZONE_BYTES == 512ULL) ? 0 : 1;
}
"#;

    let tmp_base = std::env::temp_dir().join(format!("elysia_recover_hdr_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&tmp_base);
    let c_src = tmp_base.join("parity.c");
    let cpp_src = tmp_base.join("parity.cpp");
    let c_bin = tmp_base.join("parity_c");
    let cpp_bin = tmp_base.join("parity_cpp");
    std::fs::write(&c_src, src).unwrap();
    std::fs::write(&cpp_src, src).unwrap();

    for (compiler, std_flag, src_path, bin_path) in [
        ("gcc", "-std=c11", &c_src, &c_bin),
        ("g++", "-std=c++17", &cpp_src, &cpp_bin),
    ] {
        let probe = std::process::Command::new(compiler)
            .arg("--version")
            .output();
        if probe.is_err() {
            continue;
        }
        let status = std::process::Command::new(compiler)
            .args([std_flag, "-Wall", "-Wextra", "-Werror", "-I", header_dir])
            .arg(src_path)
            .arg("-o")
            .arg(bin_path)
            .status()
            .expect("invoke compiler");
        assert!(
            status.success(),
            "{compiler} {std_flag} failed to compile recover.h"
        );
        let run = std::process::Command::new(bin_path)
            .status()
            .expect("run parity binary");
        assert!(
            run.success(),
            "{compiler} {std_flag} parity assertions failed"
        );
    }
    let _ = std::fs::remove_dir_all(&tmp_base);
}
