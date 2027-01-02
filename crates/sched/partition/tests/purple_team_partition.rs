// SPDX-License-Identifier: MIT
//! Independent purple-team tests and unconstrained Kani non-regression proofs
//! for `elysia-sched-partition` (Wave 56 Track 56D, DAB-3763).

#![forbid(unsafe_code)]

use partition::{
    MAX_PARTITIONS, PartitionRtErrorKind, PartitionTable, clamp_checkpoint_faults,
    clamp_restart_budget, is_valid_user_addr, pack_qos_ids, to_rt_partition_id, unpack_qos_ids,
};

#[test]
fn pt_to_rt_partition_id_rejects_boundary_and_aliasing_ids() {
    for valid in 0u32..32 {
        assert!(to_rt_partition_id(valid).is_ok());
    }
    for invalid in [
        32u32,
        33,
        100,
        u16::MAX as u32,
        (u16::MAX as u32) + 1,
        u32::MAX,
    ] {
        assert_eq!(
            to_rt_partition_id(invalid),
            Err(PartitionRtErrorKind::InvalidValue)
        );
    }
}

#[test]
fn pt_qos_pack_unpack_roundtrip_and_no_cross_field_bleed() {
    for (clos_id, rmid) in [
        (0u16, 0u16),
        (u16::MAX, 0),
        (0, u16::MAX),
        (u16::MAX, u16::MAX),
        (0x1234, 0xabcd),
    ] {
        assert_eq!(unpack_qos_ids(pack_qos_ids(clos_id, rmid)), (clos_id, rmid));
    }
}

#[test]
fn pt_user_addr_validation_rejects_null_boundary_and_kernel_addrs() {
    let limit = 0x0000_8000_0000_0000u64;
    assert!(!is_valid_user_addr(0, limit));
    assert!(is_valid_user_addr(1, limit));
    assert!(is_valid_user_addr(limit - 1, limit));
    assert!(!is_valid_user_addr(limit, limit));
    assert!(!is_valid_user_addr(limit + 1, limit));
    assert!(!is_valid_user_addr(u64::MAX, limit));
    assert!(!is_valid_user_addr(0, 0));
    assert!(!is_valid_user_addr(1, 0));
}

#[test]
fn pt_clamp_budgets_prevent_zero_and_u64_max_overflow() {
    assert_eq!(clamp_checkpoint_faults(0), 8);
    assert_eq!(clamp_checkpoint_faults(1), 1);
    assert_eq!(clamp_checkpoint_faults(1024), 1024);
    assert_eq!(clamp_checkpoint_faults(1025), 1024);
    assert_eq!(clamp_checkpoint_faults(u64::MAX), 1024);

    assert_eq!(clamp_restart_budget(0), 4);
    assert_eq!(clamp_restart_budget(1), 1);
    assert_eq!(clamp_restart_budget(256), 256);
    assert_eq!(clamp_restart_budget(257), 256);
    assert_eq!(clamp_restart_budget(u64::MAX), 256);
}

#[test]
fn pt_partition_table_preserves_root_and_tracks_full_cap() {
    let mut table: PartitionTable<bool> = PartitionTable::new();
    assert!(table.is_empty());
    assert!(!table.is_full());

    table.insert(0, false);
    for id in 1..=(MAX_PARTITIONS as u32) {
        table.insert(id, true);
    }
    assert!(table.is_full());
    assert_eq!(table.len(), MAX_PARTITIONS + 1);

    // Reaping dead entries must preserve root (id 0) and drop dead non-root entries.
    let mut mixed: PartitionTable<bool> = PartitionTable::new();
    mixed.insert(0, false);
    mixed.insert(1, false);
    mixed.insert(2, true);
    mixed.reap(|alive| *alive);
    assert_eq!(mixed.len(), 2);

    let allocated = mixed.alloc_id().expect("alloc non-root partition id");
    assert_ne!(allocated.raw(), 0);
}

#[cfg(kani)]
mod kani_purple_team {
    use super::*;

    #[kani::proof]
    fn kani_pt_partition_id_no_truncation_alias() {
        let raw: u32 = kani::any();
        match to_rt_partition_id(raw) {
            Ok(_) => assert!(raw < 32),
            Err(kind) => {
                assert_eq!(kind, PartitionRtErrorKind::InvalidValue);
                assert!(raw >= 32);
            }
        }
    }

    #[kani::proof]
    fn kani_pt_qos_pack_roundtrip() {
        let clos_id: u16 = kani::any();
        let rmid: u16 = kani::any();
        assert_eq!(unpack_qos_ids(pack_qos_ids(clos_id, rmid)), (clos_id, rmid));
    }

    #[kani::proof]
    fn kani_pt_clamp_bounds() {
        let raw: u64 = kani::any();
        let cp = clamp_checkpoint_faults(raw);
        let rs = clamp_restart_budget(raw);
        assert!((1..=1024).contains(&cp));
        assert!((1..=256).contains(&rs));
    }

    #[kani::proof]
    fn kani_pt_user_addr_bounds() {
        let addr: u64 = kani::any();
        let limit: u64 = kani::any();
        if is_valid_user_addr(addr, limit) {
            assert!(addr != 0 && addr < limit);
        }
    }
}
