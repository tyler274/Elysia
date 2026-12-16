//! Property-based tests for `libkernel-security` (`M7.8e`).

use crate::mitigations::{KptrRestrict, scrub_kptr};
use crate::ptrace::{CredSnapshot, DumpableState, PtraceMode, can_ptrace_or_vm_access};
use crate::seccomp::{
    AUDIT_ARCH_AARCH64, AUDIT_ARCH_X86_64, X32_SYSCALL_BIT, action_rank, stack_results,
    validate_abi_syscall,
};
use crate::toctou::CopyOnceSlice;
use crate::uaccess::{
    CANONICAL_USER_END, MAX_IOV_COUNT, MAX_IOV_TOTAL_BYTES, USER_VA_MAX, UserIovec,
    validate_user_iovecs, validate_user_slice,
};
use proptest::prelude::*;

fn addr_strategy() -> impl Strategy<Value = u64> {
    prop_oneof![
        Just(0u64),
        0x1000u64..0x1000_0000,
        (USER_VA_MAX - 64)..=(CANONICAL_USER_END + 64),
        0xFFFF_8000_0000_0000u64..=u64::MAX,
        any::<u64>(),
    ]
}

fn dumpable_strategy() -> impl Strategy<Value = DumpableState> {
    prop_oneof![
        Just(DumpableState::NotDumpable),
        Just(DumpableState::User),
        Just(DumpableState::Suidsafe),
    ]
}

proptest! {
    #[test]
    fn user_slice_validation_matches_canonical_spec(addr in addr_strategy(), len in any::<usize>()) {
        let got = validate_user_slice(addr, len);
        let expect_ok = addr > 0
            && addr < USER_VA_MAX
            && matches!(addr.checked_add(len as u64), Some(end) if end <= USER_VA_MAX);
        prop_assert_eq!(got.is_ok(), expect_ok);
        if let Ok(s) = got {
            prop_assert!(s.end() < CANONICAL_USER_END);
        }
    }

    #[test]
    fn user_iovecs_enforces_count_and_total_byte_caps(
        items in proptest::collection::vec((addr_strategy(), 0usize..(1 << 24)), 0..16),
    ) {
        let iovs: Vec<UserIovec> = items
            .iter()
            .map(|&(base, len)| UserIovec { base, len })
            .collect();
        let got = validate_user_iovecs(&iovs);
        let mut expected_total = 0usize;
        let mut expect_ok = iovs.len() <= MAX_IOV_COUNT;
        for &iov in &iovs {
            if (iov.len > 0 || iov.base != 0) && validate_user_slice(iov.base, iov.len).is_err() {
                expect_ok = false;
                break;
            }
            match expected_total.checked_add(iov.len) {
                Some(t) if t <= MAX_IOV_TOTAL_BYTES => expected_total = t,
                _ => {
                    expect_ok = false;
                    break;
                }
            }
        }
        prop_assert_eq!(got.is_ok(), expect_ok);
        if let Ok(t) = got {
            prop_assert_eq!(t, expected_total);
        }
    }

    #[test]
    fn ptrace_enforces_dumpable_partition_and_creds(
        uid0 in 0u32..4,
        uid1 in 0u32..4,
        gid0 in 0u32..4,
        gid1 in 0u32..4,
        part0 in 0u32..3,
        part1 in 0u32..3,
        cap in any::<bool>(),
        dumpable in dumpable_strategy(),
    ) {
        let mut caller = CredSnapshot::unprivileged(uid0, gid0, part0);
        caller.cap_sys_ptrace = cap;
        let target = CredSnapshot::unprivileged(uid1, gid1, part1);
        let got = can_ptrace_or_vm_access(&caller, &target, dumpable, PtraceMode::Attach);
        let expect_ok = cap || (part0 == part1 && dumpable == DumpableState::User && uid0 == uid1 && gid0 == gid1);
        prop_assert_eq!(got.is_ok(), expect_ok);
    }

    #[test]
    fn scrub_kptr_never_leaks_when_restricted(
        addr in any::<u64>(),
        level in prop_oneof![Just(KptrRestrict::Off), Just(KptrRestrict::CapSyslogOnly), Just(KptrRestrict::ZeroAlways)],
        has_cap in any::<bool>(),
    ) {
        let got = scrub_kptr(addr, level, has_cap);
        match level {
            KptrRestrict::Off => prop_assert_eq!(got, addr),
            KptrRestrict::CapSyslogOnly => prop_assert_eq!(got, if has_cap { addr } else { 0 }),
            KptrRestrict::ZeroAlways => prop_assert_eq!(got, 0),
        }
    }

    #[test]
    fn abi_syscall_rejects_mismatch_x32_and_upper_bits(
        expected in prop_oneof![Just(AUDIT_ARCH_X86_64), Just(AUDIT_ARCH_AARCH64)],
        raw_arch in any::<u32>(),
        raw_nr in any::<u64>(),
    ) {
        let got = validate_abi_syscall(expected, raw_arch, raw_nr);
        let expect_ok = raw_arch == expected
            && (raw_nr >> 32) == 0
            && (raw_nr & (X32_SYSCALL_BIT as u64)) == 0;
        prop_assert_eq!(got.is_ok(), expect_ok);
    }

    #[test]
    fn stack_results_is_monotone(a in any::<u32>(), b in any::<u32>(), c in any::<u32>()) {
        let ab = stack_results(a, b);
        prop_assert!(action_rank(ab) <= action_rank(a));
        prop_assert!(action_rank(ab) <= action_rank(b));
        let abc = stack_results(ab, c);
        prop_assert_eq!(action_rank(abc), action_rank(stack_results(a, stack_results(b, c))));
    }

    #[test]
    fn copy_once_slice_monotonic_cursor(
        buf in prop::collection::vec(any::<u8>(), 0..=64),
        take1 in 0usize..=70,
        take2 in 0usize..=70,
    ) {
        let total = buf.len();
        let mut slice = CopyOnceSlice::from_kernel_snapshot(&buf);
        let r1 = slice.take_bytes(take1);
        if take1 <= total {
            prop_assert_eq!(r1.unwrap().len(), take1);
            prop_assert_eq!(slice.remaining(), total - take1);
            let r2 = slice.take_bytes(take2);
            if take2 <= total - take1 {
                prop_assert_eq!(r2.unwrap().len(), take2);
                prop_assert_eq!(slice.remaining(), total - take1 - take2);
            } else {
                prop_assert!(r2.is_err());
            }
        } else {
            prop_assert!(r1.is_err());
            prop_assert_eq!(slice.remaining(), total);
        }
    }
}
