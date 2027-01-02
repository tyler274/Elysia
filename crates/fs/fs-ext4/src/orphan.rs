//! Pure-safe ext4 orphan linked-list validation, repair planning, and model.
//!
//! All offsets follow the ext4 on-disk specification:
//! - Superblock `s_last_orphan` at byte `0xe8` (relative to the 1024-byte superblock).
//! - Superblock `s_feature_incompat` at byte `0x60` (`INCOMPAT_RECOVER = 0x0004`).
//! - Superblock `s_feature_ro_compat` at byte `0x64` (`METADATA_CSUM = 0x0400`).
//! - Superblock `s_checksum` at byte `0x3fc`.
//! - Inode `i_dtime` (next orphan link while on `s_last_orphan`) at byte `0x14`.

use alloc::vec::Vec;

use crate::disk::crc32c;

/// Maximum nodes walked along `s_last_orphan` to guarantee termination (`CWE-400`).
pub(crate) const MAX_ORPHAN_LIST_WALK: usize = 1024;
/// Byte offset of `s_last_orphan` inside the 1024-byte ext4 superblock.
pub(crate) const SB_LAST_ORPHAN_OFFSET: usize = 0xe8;
/// Byte offset of `s_feature_incompat` inside the 1024-byte ext4 superblock.
pub(crate) const SB_INCOMPAT_OFFSET: usize = 0x60;
/// Byte offset of `s_feature_ro_compat` inside the 1024-byte ext4 superblock.
pub(crate) const SB_RO_COMPAT_OFFSET: usize = 0x64;
/// Byte offset of `s_checksum` inside the 1024-byte ext4 superblock.
pub(crate) const SB_CHECKSUM_OFFSET: usize = 0x3fc;
/// `EXT4_FEATURE_INCOMPAT_RECOVER`: journal needs recovery.
pub(crate) const SB_INCOMPAT_RECOVER: u32 = 0x0004;
/// `EXT4_FEATURE_RO_COMPAT_METADATA_CSUM`: CRC32C checksums are active.
pub(crate) const SB_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
/// Byte offset of `i_mode` inside an ext4 inode.
pub(crate) const INODE_MODE_OFFSET: usize = 0x00;
/// Byte offset of `i_dtime` inside an ext4 inode.
pub(crate) const INODE_DTIME_OFFSET: usize = 0x14;
/// Byte offset of `i_links_count` inside an ext4 inode.
pub(crate) const INODE_LINKS_OFFSET: usize = 0x1a;

/// Reads a little-endian `u32` from a 1024-byte superblock buffer.
#[inline]
fn sb_u32(sb: &[u8; 1024], offset: usize) -> u32 {
    u32::from_le_bytes([sb[offset], sb[offset + 1], sb[offset + 2], sb[offset + 3]])
}

/// Returns `true` when the superblock carries the ext4 magic (`0xef53`).
#[inline]
pub(crate) fn superblock_magic_ok(sb: &[u8; 1024]) -> bool {
    u16::from_le_bytes([sb[0x38], sb[0x39]]) == 0xef53
}

/// Returns `true` when `EXT4_FEATURE_INCOMPAT_RECOVER` is set.
#[inline]
pub(crate) fn superblock_has_incompat_recover(sb: &[u8; 1024]) -> bool {
    sb_u32(sb, SB_INCOMPAT_OFFSET) & SB_INCOMPAT_RECOVER != 0
}

/// Returns `true` when `EXT4_FEATURE_RO_COMPAT_METADATA_CSUM` is set.
#[inline]
pub(crate) fn superblock_has_metadata_csum(sb: &[u8; 1024]) -> bool {
    sb_u32(sb, SB_RO_COMPAT_OFFSET) & SB_RO_COMPAT_METADATA_CSUM != 0
}

/// Reads `s_last_orphan` from a 1024-byte superblock buffer.
#[inline]
pub(crate) fn read_sb_last_orphan(sb: &[u8; 1024]) -> u32 {
    sb_u32(sb, SB_LAST_ORPHAN_OFFSET)
}

/// Writes `s_last_orphan` into a 1024-byte superblock buffer and refreshes
/// `s_checksum` when `METADATA_CSUM` is enabled.
pub(crate) fn write_sb_last_orphan(sb: &mut [u8; 1024], head: u32) {
    sb[SB_LAST_ORPHAN_OFFSET..SB_LAST_ORPHAN_OFFSET + 4].copy_from_slice(&head.to_le_bytes());
    if superblock_has_metadata_csum(sb) {
        let crc = crc32c(!0, &sb[..SB_CHECKSUM_OFFSET]);
        sb[SB_CHECKSUM_OFFSET..SB_CHECKSUM_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
    }
}

/// Returns `true` when `ino` is a valid orphan pointer (`0` tail or `1..=inodes_count`).
#[inline]
pub(crate) const fn validate_orphan_ptr(ino: u32, inodes_count: u32) -> bool {
    ino <= inodes_count
}

/// Ensures a deleted inode (`i_mode == 0`) always retains a non-zero `i_dtime`.
#[inline]
pub(crate) const fn deleted_dtime_or_one(existing_dtime: u32) -> u32 {
    if existing_dtime == 0 {
        1
    } else {
        existing_dtime
    }
}

/// Snapshot of one inode encountered while walking `s_last_orphan`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OrphanNodeSnapshot {
    pub ino: u32,
    pub mode: u16,
    pub links_count: u16,
    pub dtime: u32,
}

/// Deterministic repair plan emitted by [`plan_orphan_repair`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OrphanRepairPlan {
    /// Replacement superblock `s_last_orphan` head (`0` when empty).
    pub new_head: u32,
    /// Per-inode `(ino, new_dtime)` updates to apply before updating `s_last_orphan`.
    pub updates: Vec<(u32, u32)>,
}

/// Computes an acyclic orphan-list repair plan from a walk snapshot.
///
/// Nodes are retained on the orphan list only when they are in range, unique
/// (acyclic), allocated (`mode != 0`), and still unlinked (`links_count == 0`).
/// Already-deleted nodes (`mode == 0`) are removed with non-zero `i_dtime`, and
/// stale live linked nodes (`mode != 0 && links_count > 0`, e.g., interrupted
/// truncate entries) are removed with `i_dtime = 0`.
pub(crate) fn plan_orphan_repair(
    head: u32,
    inodes_count: u32,
    nodes: &[OrphanNodeSnapshot],
) -> OrphanRepairPlan {
    if head == 0 || head > inodes_count || nodes.is_empty() {
        return OrphanRepairPlan {
            new_head: 0,
            updates: Vec::new(),
        };
    }
    let mut updates = Vec::new();
    let mut survivors: Vec<(u32, u32)> = Vec::new();
    let mut seen: Vec<u32> = Vec::new();
    for node in nodes {
        if node.ino == 0 || node.ino > inodes_count || seen.contains(&node.ino) {
            break;
        }
        seen.push(node.ino);
        if node.mode == 0 {
            let fixed = deleted_dtime_or_one(node.dtime);
            if node.dtime != fixed {
                updates.push((node.ino, fixed));
            }
        } else if node.links_count > 0 {
            if node.dtime != 0 {
                updates.push((node.ino, 0));
            }
        } else {
            survivors.push((node.ino, node.dtime));
        }
    }
    let new_head = survivors.first().map(|&(ino, _)| ino).unwrap_or(0);
    for idx in 0..survivors.len() {
        let (ino, old_dtime) = survivors[idx];
        let want_dtime = if idx + 1 < survivors.len() {
            survivors[idx + 1].0
        } else {
            0
        };
        if old_dtime != want_dtime {
            updates.push((ino, want_dtime));
        }
    }
    OrphanRepairPlan { new_head, updates }
}

/// Fixed-capacity pure-safe model of the ext4 `s_last_orphan` singly linked list.
///
/// Used by unit tests and Kani proofs to verify acyclicity, duplicate prevention,
/// head consistency, and clean drain invariants in constant stack memory.
#[cfg(any(test, kani))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OrphanListModel<const N: usize> {
    head: usize,
    in_list: [bool; N],
    next: [usize; N],
}

#[cfg(any(test, kani))]
impl<const N: usize> OrphanListModel<N> {
    /// Creates an empty orphan list (`s_last_orphan = 0`).
    pub(crate) const fn new() -> Self {
        Self {
            head: 0,
            in_list: [false; N],
            next: [0; N],
        }
    }

    /// Returns the 1-based head inode number (`0` when empty).
    pub(crate) const fn head(&self) -> usize {
        self.head
    }

    /// Pushes a 1-based inode number onto the head of the orphan list.
    pub(crate) fn push(&mut self, ino: usize) -> bool {
        if ino == 0 || ino > N {
            return false;
        }
        let slot = ino - 1;
        if self.in_list[slot] {
            return false;
        }
        self.next[slot] = self.head;
        self.in_list[slot] = true;
        self.head = ino;
        true
    }

    /// Removes a 1-based inode number from the orphan list if present.
    pub(crate) fn remove(&mut self, ino: usize) -> bool {
        if ino == 0 || ino > N || !self.in_list[ino - 1] {
            return false;
        }
        let target_next = self.next[ino - 1];
        if self.head == ino {
            self.head = target_next;
        } else {
            let mut cur = self.head;
            let mut steps = 0usize;
            while cur != 0 && cur <= N && steps < N {
                let nxt = self.next[cur - 1];
                if nxt == ino {
                    self.next[cur - 1] = target_next;
                    break;
                }
                cur = nxt;
                steps += 1;
            }
        }
        self.next[ino - 1] = 0;
        self.in_list[ino - 1] = false;
        true
    }

    /// Pops and clears the head orphan node, returning its 1-based inode number.
    pub(crate) fn drain_one(&mut self) -> Option<usize> {
        let cur = self.head;
        if cur == 0 || cur > N {
            return None;
        }
        self.head = self.next[cur - 1];
        self.next[cur - 1] = 0;
        self.in_list[cur - 1] = false;
        Some(cur)
    }

    /// Checks acyclicity, valid bounds, membership parity, and zero-tail termination.
    pub(crate) fn is_valid_acyclic(&self) -> bool {
        let mut seen = [false; N];
        let mut cur = self.head;
        let mut walk_count = 0usize;
        while cur != 0 {
            if cur > N || walk_count >= N {
                return false;
            }
            let slot = cur - 1;
            if seen[slot] || !self.in_list[slot] {
                return false;
            }
            seen[slot] = true;
            cur = self.next[slot];
            walk_count += 1;
        }
        let mut idx = 0usize;
        while idx < N {
            if seen[idx] != self.in_list[idx] {
                return false;
            }
            if !self.in_list[idx] && self.next[idx] != 0 {
                return false;
            }
            idx += 1;
        }
        true
    }
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(6)]
fn orphan_push_remove_drain_preserves_acyclicity_and_sb_head() {
    let mut model = OrphanListModel::<4>::new();
    let a = usize::from(kani::any::<u8>() & 0x3) + 1;
    let b = usize::from(kani::any::<u8>() & 0x3) + 1;
    let c = usize::from(kani::any::<u8>() & 0x3) + 1;
    let r = usize::from(kani::any::<u8>() & 0x3) + 1;

    assert!(model.is_valid_acyclic());
    assert_eq!(model.head(), 0);

    let _ = model.push(a);
    assert!(model.is_valid_acyclic());
    let _ = model.push(b);
    assert!(model.is_valid_acyclic());
    let _ = model.push(c);
    assert!(model.is_valid_acyclic());

    let _ = model.remove(r);
    assert!(model.is_valid_acyclic());

    let mut popped = 0usize;
    while model.drain_one().is_some() {
        assert!(model.is_valid_acyclic());
        popped += 1;
    }
    assert!(popped <= 4);
    assert_eq!(model.head(), 0);
    assert!(model.is_valid_acyclic());
}

#[cfg(kani)]
#[kani::proof]
#[kani::unwind(5)]
fn orphan_ptr_and_dtime_invariants_exact() {
    let ptr: u32 = kani::any();
    let count: u32 = kani::any();
    assert_eq!(validate_orphan_ptr(ptr, count), ptr <= count);

    let existing: u32 = kani::any();
    let fixed = deleted_dtime_or_one(existing);
    assert!(fixed != 0);
    if existing != 0 {
        assert_eq!(fixed, existing);
    } else {
        assert_eq!(fixed, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn repair_removes_deleted_and_live_linked_and_breaks_cycles_and_oob() {
        // Two stale orphan entries matching the L1 e2fsck report (188 and 485720).
        let nodes = vec![
            OrphanNodeSnapshot {
                ino: 188,
                mode: 0,
                links_count: 0,
                dtime: 485_720,
            },
            OrphanNodeSnapshot {
                ino: 485_720,
                mode: 0o100644,
                links_count: 1,
                dtime: 0,
            },
        ];
        let plan = plan_orphan_repair(188, 8_372_224, &nodes);
        assert_eq!(plan.new_head, 0);
        assert!(plan.updates.is_empty());

        // Cycle 10 -> 20 -> 10 with node 10 deleted (dtime=0) and node 20 live unlinked.
        let cyclic = vec![
            OrphanNodeSnapshot {
                ino: 10,
                mode: 0,
                links_count: 0,
                dtime: 20,
            },
            OrphanNodeSnapshot {
                ino: 20,
                mode: 0o100644,
                links_count: 0,
                dtime: 10,
            },
            OrphanNodeSnapshot {
                ino: 10,
                mode: 0,
                links_count: 0,
                dtime: 20,
            },
        ];
        let plan = plan_orphan_repair(10, 1000, &cyclic);
        assert_eq!(plan.new_head, 20);
        assert_eq!(plan.updates, vec![(20, 0)]);

        // Deleted node with zero dtime gets stamped to 1; stale linked node gets dtime=0.
        let mixed = vec![
            OrphanNodeSnapshot {
                ino: 5,
                mode: 0,
                links_count: 0,
                dtime: 0,
            },
            OrphanNodeSnapshot {
                ino: 6,
                mode: 0o100644,
                links_count: 2,
                dtime: 7,
            },
            OrphanNodeSnapshot {
                ino: 7,
                mode: 0o100644,
                links_count: 0,
                dtime: 99_999,
            },
        ];
        let plan = plan_orphan_repair(5, 1000, &mixed);
        assert_eq!(plan.new_head, 7);
        assert_eq!(plan.updates, vec![(5, 1), (6, 0), (7, 0)]);

        // Out-of-range head resets to 0.
        let oob = plan_orphan_repair(5000, 1000, &[]);
        assert_eq!(oob.new_head, 0);
        assert!(oob.updates.is_empty());
    }

    #[test]
    fn superblock_last_orphan_update_refreshes_crc32c() {
        let mut sb = [0u8; 1024];
        sb[0x38..0x3a].copy_from_slice(&0xef53u16.to_le_bytes());
        sb[SB_RO_COMPAT_OFFSET..SB_RO_COMPAT_OFFSET + 4]
            .copy_from_slice(&SB_RO_COMPAT_METADATA_CSUM.to_le_bytes());
        assert!(superblock_magic_ok(&sb));
        assert!(superblock_has_metadata_csum(&sb));
        assert!(!superblock_has_incompat_recover(&sb));

        write_sb_last_orphan(&mut sb, 188);
        assert_eq!(read_sb_last_orphan(&sb), 188);
        let expected_crc = crc32c(!0, &sb[..SB_CHECKSUM_OFFSET]);
        let stored_crc = u32::from_le_bytes(
            sb[SB_CHECKSUM_OFFSET..SB_CHECKSUM_OFFSET + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(stored_crc, expected_crc);

        write_sb_last_orphan(&mut sb, 0);
        assert_eq!(read_sb_last_orphan(&sb), 0);
        let expected_crc0 = crc32c(!0, &sb[..SB_CHECKSUM_OFFSET]);
        let stored_crc0 = u32::from_le_bytes(
            sb[SB_CHECKSUM_OFFSET..SB_CHECKSUM_OFFSET + 4]
                .try_into()
                .unwrap(),
        );
        assert_eq!(stored_crc0, expected_crc0);
    }

    #[test]
    fn orphan_list_model_push_remove_drain_is_acyclic() {
        let mut m = OrphanListModel::<8>::new();
        assert!(m.push(1));
        assert!(!m.push(1));
        assert!(m.push(2));
        assert!(m.push(3));
        assert!(m.is_valid_acyclic());
        assert_eq!(m.head(), 3);

        assert!(m.remove(2));
        assert!(m.is_valid_acyclic());
        assert_eq!(m.drain_one(), Some(3));
        assert_eq!(m.drain_one(), Some(1));
        assert_eq!(m.drain_one(), None);
        assert_eq!(m.head(), 0);
        assert!(m.is_valid_acyclic());
    }
}
