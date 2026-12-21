//! Zero-`kani::assume` formal verification harnesses for `eac-lockdown`.

use crate::attestation::{AttestationQuoteCheck, PCR_BITMAP_REQUIRED, verify_attestation_gate};
use crate::bpf_lsm::{BpfLsmAccess, BpfLsmDecision, ProcessClass, evaluate_lsm_hook};
use crate::policy::{
    EacKernelBaseline, LockdownMode, evaluate_baseline, monotonic_lockdown_transition,
};

fn any_lockdown() -> LockdownMode {
    match kani::any::<u8>() % 3 {
        0 => LockdownMode::None,
        1 => LockdownMode::Integrity,
        _ => LockdownMode::Confidentiality,
    }
}

fn any_process_class() -> ProcessClass {
    match kani::any::<u8>() % 4 {
        0 => ProcessClass::Unprivileged,
        1 => ProcessClass::SystemDaemon,
        2 => ProcessClass::ProtectedGame,
        _ => ProcessClass::VerifiedAntiCheat,
    }
}

fn any_access() -> BpfLsmAccess {
    match kani::any::<u8>() % 10 {
        0 => BpfLsmAccess::PtraceAttach,
        1 => BpfLsmAccess::VmReadWrite,
        2 => BpfLsmAccess::DevMemAccess,
        3 => BpfLsmAccess::UnsignedKernelModule,
        4 => BpfLsmAccess::KexecLoad,
        5 => BpfLsmAccess::UnsignedBpfLoad,
        6 => BpfLsmAccess::RawBlockDeviceWrite,
        7 => BpfLsmAccess::SysrqTrigger,
        8 => BpfLsmAccess::HibernationImage,
        _ => BpfLsmAccess::DebugfsTrace,
    }
}

#[kani::proof]
fn kani_lockdown_monotonic_no_downgrade() {
    let cur = any_lockdown();
    let req = any_lockdown();
    match monotonic_lockdown_transition(cur, req) {
        Ok(next) => {
            assert!(next == req);
            assert!(next.is_at_least(cur));
        }
        Err(_) => {
            assert!((req as u8) < (cur as u8));
        }
    }
    let t = cur.tighten(req);
    assert!(t.is_at_least(cur) && t.is_at_least(req));
    assert!(t == req.tighten(cur));
}

#[kani::proof]
fn kani_baseline_eval_iff_all_flags_satisfied() {
    let observed = EacKernelBaseline {
        lockdown: any_lockdown(),
        module_sig_enforce: kani::any(),
        kexec_load_disabled: kani::any(),
        iommu_passthrough: kani::any(),
        secure_boot: kani::any(),
        tpm_present: kani::any(),
        debugfs_restricted: kani::any(),
        devmem_strict: kani::any(),
        unsigned_bpf_allowed: kani::any(),
    };
    let required = EacKernelBaseline::elysian_eac();
    let all_ok = observed.lockdown.is_at_least(LockdownMode::Integrity)
        && observed.module_sig_enforce
        && observed.kexec_load_disabled
        && !observed.iommu_passthrough
        && observed.secure_boot
        && observed.tpm_present
        && observed.debugfs_restricted
        && observed.devmem_strict
        && !observed.unsigned_bpf_allowed;
    assert!(evaluate_baseline(&observed, &required).is_ok() == all_ok);
}

#[kani::proof]
fn kani_bpf_lsm_protects_game_and_blocks_unsigned() {
    let baseline = EacKernelBaseline::elysian_eac();
    let subject = any_process_class();
    let target = any_process_class();
    let access = any_access();
    let signed = kani::any::<bool>();

    let decision = evaluate_lsm_hook(&baseline, subject, target, access, signed);
    match access {
        BpfLsmAccess::UnsignedKernelModule
        | BpfLsmAccess::KexecLoad
        | BpfLsmAccess::UnsignedBpfLoad
        | BpfLsmAccess::DevMemAccess
        | BpfLsmAccess::HibernationImage => {
            assert!(matches!(decision, BpfLsmDecision::Deny(_)));
        }
        BpfLsmAccess::PtraceAttach | BpfLsmAccess::VmReadWrite => {
            if matches!(target, ProcessClass::ProtectedGame)
                && !(matches!(subject, ProcessClass::VerifiedAntiCheat) && signed)
            {
                assert!(matches!(decision, BpfLsmDecision::Deny(_)));
            }
        }
        BpfLsmAccess::RawBlockDeviceWrite
        | BpfLsmAccess::SysrqTrigger
        | BpfLsmAccess::DebugfsTrace => {
            if matches!(
                subject,
                ProcessClass::Unprivileged | ProcessClass::ProtectedGame
            ) {
                assert!(matches!(decision, BpfLsmDecision::Deny(_)));
            }
        }
    }
}

#[kani::proof]
fn kani_attestation_quote_fail_closed() {
    let quote = AttestationQuoteCheck {
        secure_boot_enabled: kani::any(),
        pcr_mask: kani::any(),
        non_zero_pcr_digests: kani::any(),
        signature_verified: kani::any(),
        nonce_fresh: kani::any(),
        min_epoch: kani::any(),
        observed_epoch: kani::any(),
    };
    let expected_ok = quote.secure_boot_enabled
        && (quote.pcr_mask & PCR_BITMAP_REQUIRED) == PCR_BITMAP_REQUIRED
        && quote.non_zero_pcr_digests
        && quote.signature_verified
        && quote.nonce_fresh
        && quote.min_epoch > 0
        && quote.observed_epoch >= quote.min_epoch;
    assert!(verify_attestation_gate(&quote).is_ok() == expected_ok);
}
