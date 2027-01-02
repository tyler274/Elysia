// SPDX-License-Identifier: MIT OR Apache-2.0
// Adapted from Elysia#263 (Co-authored-by: Dmitry Galenko <h31337@gmail.com>)
// for Wave 51 Track 51C (DAB-3715, DAB-3707).
//! Checked v5 quota records, usage accounting, grace-period timers, and
//! project-inheritance authorization checks (`no_std`, zero `unsafe`).
//!
//! This module ships the standalone pure-safe quota core and validators.
//! Wiring into `DiskXfs`, `RootVolume`, and `Edit` stays in Slice 8
//! (`DAB-3716`) once the `disk_fs.rs` and `disk_fs/root.rs` core lands.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::XfsError;
use crate::crc32c::{xfs_check_crc, xfs_write_crc};
use crate::dir::FileType;
use crate::sb::{read_be_u16, read_be_u32, read_be_u64};

/// On-disk byte width of a single XFS v5 `xfs_disk_dquot` record.
pub(super) const DQSIZE: usize = 136;
/// Fixed block size expected for classic XFS v5 quota chunks.
pub(super) const QUOTA_BLOCK_SIZE: usize = 4096;
/// Number of `xfs_disk_dquot` records packed per 4096-byte quota block.
pub(super) const PER_BLOCK: u32 = (QUOTA_BLOCK_SIZE / DQSIZE) as u32;
/// Offset of the CRC32C field inside a 136-byte `xfs_disk_dquot` record.
const DQ_CRC_OFFSET: usize = 108;
/// Magic prefix and version byte (`"DQ\x01"`) of an XFS dquot record.
const DQ_MAGIC: &[u8; 3] = b"DQ\x01";
/// Flag bit marking bigtime 4-second grace timer resolution.
const DQ_FLAG_BIGTIME: u8 = 0x80;
/// Superblock offset of `sb_qflags` (`u16` big-endian).
const SB_QFLAGS_OFF: usize = 176;
/// Superblock `sb_features2` bit enabling 32-bit project IDs (`PROJID32BIT`).
const FEAT2_PROJID32BIT: u32 = 0x80;
/// Default grace-period duration (7 days in seconds).
const DEFAULT_GRACE_SECS: u64 = 7 * 86_400;
/// Maximum bigtime grace deadline in 4-second ticks.
pub(super) const MAX_BIGTIME_TICKS: u64 = 4_074_815_106;

/// Alias for `(blocks, inodes)` usage counters.
pub(super) type QuotaCounts = (u64, u64);
/// Alias for per-`(domain, id)` accumulated usage counters.
pub(super) type QuotaUsage = BTreeMap<(QuotaDomain, u32), QuotaCounts>;

/// Errors returned by standalone quota and project-inheritance checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum QuotaError {
    /// Underlying XFS format, bounds, CRC, or arithmetic error.
    Xfs(XfsError),
    /// Operation would cross a project-inheritance directory boundary.
    CrossProject,
    /// Caller lacks required privilege or ownership to mutate project state.
    PermissionDenied,
    /// Charge exceeds an enforced hard limit or expired soft grace timer.
    QuotaExceeded,
}

impl From<XfsError> for QuotaError {
    fn from(err: XfsError) -> Self {
        Self::Xfs(err)
    }
}

/// Quota accounting domain descriptor.
///
/// The superblock flags, dquot tags, and log buffer types are separate
/// namespaces in XFS (`xfs_format.h` and `xfs_log_format.h`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct QuotaDomain {
    pub(super) inode_field: usize,
    pub(super) account: u16,
    pub(super) enforce: u16,
    pub(super) checked: u16,
    pub(super) tag: u8,
    pub(super) log_type: u16,
}

/// User quota domain descriptor.
pub(super) const USER: QuotaDomain = QuotaDomain {
    inode_field: 160,
    account: 1,
    enforce: 2,
    checked: 4,
    tag: 1,
    log_type: 1,
};

/// Group quota domain descriptor.
pub(super) const GROUP: QuotaDomain = QuotaDomain {
    inode_field: 168,
    account: 0x40,
    enforce: 0x80,
    checked: 0x100,
    tag: 4,
    log_type: 3,
};

/// Project quota domain descriptor.
pub(super) const PROJECT: QuotaDomain = QuotaDomain {
    inode_field: 232,
    account: 8,
    enforce: 0x200,
    checked: 0x400,
    tag: 2,
    log_type: 2,
};

/// All supported XFS v5 quota domains.
pub(super) const DOMAINS: [QuotaDomain; 3] = [USER, GROUP, PROJECT];

/// Returns `true` if every enabled quota flag belongs to a checked domain.
pub(super) fn checked_domains(mut flags: u16) -> bool {
    for d in DOMAINS {
        if flags & d.account != 0 && flags & d.checked != 0 {
            flags &= !(d.account | d.enforce | d.checked);
        }
    }
    flags == 0
}

/// Reads `sb_qflags` from a raw superblock buffer with bounds checking.
pub(super) fn superblock_quota_flags(sb_raw: &[u8]) -> Result<u16, QuotaError> {
    if sb_raw.len() < SB_QFLAGS_OFF + 2 {
        return Err(XfsError::BufferTooShort.into());
    }
    Ok(read_be_u16(sb_raw, SB_QFLAGS_OFF))
}

/// Persisted group or project quota. Zero means no explicit limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quota {
    /// Numeric group or project ID.
    pub id: u32,
    /// Allocated filesystem blocks.
    pub blocks: u64,
    /// Number of allocated inodes.
    pub inodes: u64,
    /// Hard limit in filesystem blocks.
    pub block_limit: u64,
    /// Hard limit in inodes.
    pub inode_limit: u64,
}

/// Persisted values, in filesystem blocks and inodes. A zero limit is unset.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UserQuota {
    /// Inode owner's numeric user ID.
    pub uid: u32,
    /// Allocated filesystem blocks charged to this user.
    pub blocks: u64,
    /// Number of inodes charged to this user.
    pub inodes: u64,
    /// Hard block limit.
    pub block_limit: u64,
    /// Hard inode limit.
    pub inode_limit: u64,
}

/// Byte offset of `id` within its 4096-byte quota chunk block.
pub(super) fn record_offset(id: u32) -> Result<usize, QuotaError> {
    let slot = usize::try_from(id % PER_BLOCK).map_err(|_| XfsError::Overflow)?;
    slot.checked_mul(DQSIZE)
        .ok_or_else(|| XfsError::Overflow.into())
}

/// Constructs a freshly initialized, CRC32C-valid 4096-byte quota chunk.
pub(super) fn new_chunk(
    domain: QuotaDomain,
    id: u32,
    uuid: [u8; 16],
    bigtime: bool,
) -> Result<Vec<u8>, QuotaError> {
    let first = id.checked_sub(id % PER_BLOCK).ok_or(XfsError::Overflow)?;
    let mut buf = vec![0u8; QUOTA_BLOCK_SIZE];
    for (i, d) in buf.as_chunks_mut::<DQSIZE>().0.iter_mut().enumerate() {
        let i_u32 = u32::try_from(i).map_err(|_| XfsError::Overflow)?;
        let cur = first.checked_add(i_u32).ok_or(XfsError::Overflow)?;
        d[..3].copy_from_slice(DQ_MAGIC);
        d[3] = domain.tag
            | if cur != 0 && bigtime {
                DQ_FLAG_BIGTIME
            } else {
                0
            };
        d[4..8].copy_from_slice(&cur.to_be_bytes());
        d[120..136].copy_from_slice(&uuid);
        if !xfs_write_crc(d, DQ_CRC_OFFSET) {
            return Err(XfsError::InvalidGeometry.into());
        }
    }
    Ok(buf)
}

/// Verifies magic, domain tag, sequential IDs, metadata UUID, and CRC32C for
/// every dquot record in a 4096-byte quota chunk.
pub(super) fn verify_quota_chunk(
    domain: QuotaDomain,
    id: u32,
    uuid: &[u8; 16],
    buf: &[u8],
) -> Result<(), QuotaError> {
    if buf.len() != QUOTA_BLOCK_SIZE {
        return Err(XfsError::BufferTooShort.into());
    }
    let first = id.checked_sub(id % PER_BLOCK).ok_or(XfsError::Overflow)?;
    for (i, dq) in buf.as_chunks::<DQSIZE>().0.iter().enumerate() {
        let i_u32 = u32::try_from(i).map_err(|_| XfsError::Overflow)?;
        let expected_id = first.checked_add(i_u32).ok_or(XfsError::Overflow)?;
        if &dq[..3] != DQ_MAGIC
            || dq[3] & 0x7f != domain.tag
            || read_be_u32(dq, 4) != expected_id
            || dq[120..136] != uuid[..]
            || !xfs_check_crc(dq, DQ_CRC_OFFSET)
        {
            return Err(XfsError::InvalidGeometry.into());
        }
    }
    Ok(())
}

/// Validates a quota chunk and decodes the [`Quota`] entry for `id`.
pub(super) fn decode_quota(
    domain: QuotaDomain,
    id: u32,
    uuid: &[u8; 16],
    buf: &[u8],
) -> Result<Quota, QuotaError> {
    verify_quota_chunk(domain, id, uuid, buf)?;
    let pos = record_offset(id)?;
    let end = pos.checked_add(DQSIZE).ok_or(XfsError::Overflow)?;
    let d = buf.get(pos..end).ok_or(XfsError::BufferTooShort)?;
    Ok(Quota {
        id,
        blocks: read_be_u64(d, 40),
        inodes: read_be_u64(d, 48),
        block_limit: read_be_u64(d, 8),
        inode_limit: read_be_u64(d, 24),
    })
}

/// Computes an absolute grace-period expiration timestamp.
///
/// The root record stores durations in seconds. Other dquots hold absolute
/// expirations, rounded up to four-second ticks when `big` is set.
pub(super) fn expiry(now: u64, duration: u32, big: bool) -> Result<u32, QuotaError> {
    let interval = if duration == 0 {
        DEFAULT_GRACE_SECS
    } else {
        u64::from(duration)
    };
    let end = now.checked_add(interval).ok_or(XfsError::Overflow)?;
    if big {
        let ticks = end.div_ceil(4);
        if ticks > MAX_BIGTIME_TICKS {
            return Err(XfsError::Overflow.into());
        }
        u32::try_from(ticks).map_err(|_| XfsError::Overflow.into())
    } else {
        u32::try_from(end).map_err(|_| XfsError::Overflow.into())
    }
}

fn exceeds_limit(d: &[u8], defaults: &[u8], offset: usize, value: u64) -> bool {
    let limit = match read_be_u64(d, offset) {
        0 => read_be_u64(defaults, offset),
        v => v,
    };
    limit != 0 && value > limit
}

fn enforce_growth(
    hard: bool,
    soft: bool,
    deadline: u32,
    big: bool,
    clock: Option<u64>,
) -> Result<(), QuotaError> {
    if hard {
        return Err(QuotaError::QuotaExceeded);
    }
    if soft && deadline != 0 {
        let scale = if big { 4u64 } else { 1u64 };
        let until = u64::from(deadline)
            .checked_mul(scale)
            .ok_or(XfsError::Overflow)?;
        if clock.ok_or(XfsError::UnsupportedVersion)? > until {
            return Err(QuotaError::QuotaExceeded);
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct TimerSpec {
    hard_off: usize,
    soft_off: usize,
    timer_off: usize,
}

fn update_timer(
    d: &mut [u8],
    defaults: &[u8],
    spec: TimerSpec,
    value: u64,
    enforce: bool,
    clock: Option<u64>,
) -> Result<(), QuotaError> {
    let over_hard = exceeds_limit(d, defaults, spec.hard_off, value);
    let over_soft = exceeds_limit(d, defaults, spec.soft_off, value);
    let big = d[3] & DQ_FLAG_BIGTIME != 0;
    let mut deadline = read_be_u32(d, spec.timer_off);
    if enforce {
        enforce_growth(over_hard, over_soft, deadline, big, clock)?;
    }
    if !over_soft && !over_hard {
        deadline = 0;
    } else if deadline == 0 {
        deadline = expiry(
            clock.ok_or(XfsError::UnsupportedVersion)?,
            read_be_u32(defaults, spec.timer_off),
            big,
        )?;
    }
    d[spec.timer_off..spec.timer_off + 4].copy_from_slice(&deadline.to_be_bytes());
    Ok(())
}

/// Atomically applies a `(old_counts, new_counts)` charge delta to a single
/// 136-byte dquot record, leaving `d` unchanged on any error.
pub(super) fn charge(
    d: &mut [u8],
    defaults: &[u8],
    id: u32,
    enforce: bool,
    delta: (QuotaCounts, QuotaCounts),
    clock: Option<u64>,
) -> Result<(), QuotaError> {
    if d.len() != DQSIZE || defaults.len() != DQSIZE {
        return Err(XfsError::BufferTooShort.into());
    }
    let mut staged = [0u8; DQSIZE];
    staged.copy_from_slice(d);

    let ((prev_blocks, prev_files), (next_blocks, next_files)) = delta;
    let specs = [
        (
            prev_blocks,
            next_blocks,
            40,
            TimerSpec {
                hard_off: 8,
                soft_off: 16,
                timer_off: 60,
            },
        ),
        (
            prev_files,
            next_files,
            48,
            TimerSpec {
                hard_off: 24,
                soft_off: 32,
                timer_off: 56,
            },
        ),
    ];

    for (prev, next, count_off, spec) in specs {
        let stored = read_be_u64(&staged, count_off);
        let value = stored
            .checked_sub(prev)
            .and_then(|v| v.checked_add(next))
            .ok_or(XfsError::ConservationViolation)?;
        if id != 0 && value != stored {
            update_timer(
                &mut staged,
                defaults,
                spec,
                value,
                enforce && value > stored,
                clock,
            )?;
        }
        staged[count_off..count_off + 8].copy_from_slice(&value.to_be_bytes());
    }
    staged[112..120].fill(0);
    if !xfs_write_crc(&mut staged, DQ_CRC_OFFSET) {
        return Err(XfsError::InvalidGeometry.into());
    }
    d.copy_from_slice(&staged);
    Ok(())
}

/// Accumulates one non-realtime inode's block and file count across enabled
/// quota domains using checked addition.
pub(super) fn accumulate_usage(
    usage: &mut QuotaUsage,
    flags: u16,
    uid: u32,
    gid: u32,
    project: u32,
    nblocks: u64,
) -> Result<(), QuotaError> {
    for (domain, id) in [(USER, uid), (GROUP, gid), (PROJECT, project)] {
        if flags & domain.account != 0 {
            let entry = usage.entry((domain, id)).or_default();
            entry.0 = entry.0.checked_add(nblocks).ok_or(XfsError::Overflow)?;
            entry.1 = entry.1.checked_add(1).ok_or(XfsError::Overflow)?;
        }
    }
    Ok(())
}

/// Metadata snapshot of the target inode for project-inheritance checks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ProjectTarget {
    pub(super) ftype: FileType,
    pub(super) uid: u32,
    pub(super) nlink: u32,
    pub(super) project: u32,
    pub(super) inherit_project: bool,
    pub(super) dir_is_empty: bool,
}

/// Metadata snapshot of the containing parent directory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ProjectParent {
    pub(super) project: u32,
    pub(super) inherit_project: bool,
}

/// Caller credentials evaluated for project-ID and inheritance mutations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ProjectAuth {
    pub(super) euid: u32,
    pub(super) cap_sys_admin: bool,
    pub(super) cap_fowner: bool,
}

/// Requested project assignment update.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ProjectRequest {
    pub(super) new_project: u32,
    pub(super) new_inherit: bool,
}

/// Rejects cross-project entries inside a directory with `inherit_project`.
pub(super) fn check_project_inheritance(
    parent: ProjectParent,
    child_project: u32,
) -> Result<(), QuotaError> {
    if parent.inherit_project && parent.project != child_project {
        return Err(QuotaError::CrossProject);
    }
    Ok(())
}

/// Validates structural requirements for assigning project state to `target`.
pub(super) fn check_project_target(target: ProjectTarget, inherit: bool) -> Result<(), QuotaError> {
    if inherit {
        if target.ftype != FileType::Directory {
            return Err(XfsError::InvalidFileType.into());
        }
        if !target.dir_is_empty {
            return Err(XfsError::NotEmpty.into());
        }
    } else if target.ftype != FileType::Regular || target.nlink != 1 {
        return Err(XfsError::UnsupportedVersion.into());
    }
    Ok(())
}

/// Authorizes and validates a project-ID or `inherit_project` mutation.
///
/// Fails closed unless the caller owns the target inode or holds
/// `CAP_FOWNER`/`CAP_SYS_ADMIN`. Changing `project` to a different ID always
/// requires `CAP_SYS_ADMIN`, and a child inside an inheriting parent directory
/// cannot be moved to a different project ID.
pub(super) fn authorize_project_change(
    sb_qflags: u16,
    features2: u32,
    auth: ProjectAuth,
    target: ProjectTarget,
    parent: Option<ProjectParent>,
    req: ProjectRequest,
) -> Result<(), QuotaError> {
    if sb_qflags & PROJECT.account == 0
        || (req.new_project > u32::from(u16::MAX) && features2 & FEAT2_PROJID32BIT == 0)
    {
        return Err(XfsError::UnsupportedVersion.into());
    }
    let owner_or_cap = auth.cap_sys_admin || auth.cap_fowner || auth.euid == target.uid;
    if !owner_or_cap {
        return Err(QuotaError::PermissionDenied);
    }
    if req.new_project != target.project && !auth.cap_sys_admin {
        return Err(QuotaError::PermissionDenied);
    }
    if let Some(p) = parent {
        check_project_inheritance(p, req.new_project)?;
    }
    check_project_target(target, req.new_inherit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_checked_quota_domains() {
        for flags in [0, 5, 7, 0x140, 0x608, 0x7cf] {
            assert!(checked_domains(flags));
        }
        for flags in [1, 2, 4, 8, 0x1f, 0x7f, 0x200, 0xffff] {
            assert!(!checked_domains(flags));
        }
    }

    #[test]
    fn new_chunks_and_decode_match_linux_dquot_format() {
        for (domain, tag) in [(USER, 1), (GROUP, 4), (PROJECT, 2)] {
            let uuid = [0x6a; 16];
            let mut buf = new_chunk(domain, 91, uuid, true).unwrap();
            assert_eq!(buf.len(), QUOTA_BLOCK_SIZE);
            for (i, d) in buf.as_chunks::<DQSIZE>().0.iter().enumerate() {
                assert_eq!(&d[..3], DQ_MAGIC);
                assert_eq!(d[3], DQ_FLAG_BIGTIME | tag);
                assert_eq!(read_be_u32(d, 4), 90 + i as u32);
                assert_eq!(&d[120..136], &uuid);
                assert!(xfs_check_crc(d, DQ_CRC_OFFSET));
            }
            assert_eq!(decode_quota(domain, 91, &uuid, &buf).unwrap().id, 91);
            assert_eq!(new_chunk(domain, 0, uuid, true).unwrap()[3], tag);
            assert_eq!(
                new_chunk(domain, u32::MAX, uuid, false),
                Err(QuotaError::Xfs(XfsError::Overflow))
            );
            // Corrupting CRC in a neighbor slot invalidates the chunk.
            buf[DQ_CRC_OFFSET] ^= 0x01;
            assert_eq!(
                verify_quota_chunk(domain, 91, &uuid, &buf),
                Err(QuotaError::Xfs(XfsError::InvalidGeometry))
            );
            // Truncated buffer is rejected cleanly.
            assert_eq!(
                verify_quota_chunk(domain, 91, &uuid, &buf[..DQSIZE]),
                Err(QuotaError::Xfs(XfsError::BufferTooShort))
            );
        }
    }

    #[test]
    fn charge_is_atomic_and_enforces_hard_and_soft_limits() {
        let mut d = [0u8; DQSIZE];
        let mut defaults = [0u8; DQSIZE];
        d[..3].copy_from_slice(DQ_MAGIC);
        d[3] = USER.tag;
        defaults[8..16].copy_from_slice(&2_u64.to_be_bytes());
        assert!(xfs_write_crc(&mut d, DQ_CRC_OFFSET));
        let before = d;

        let delta = ((0, 0), (3, 1));
        assert_eq!(
            charge(&mut d, &defaults, 47, true, delta, None),
            Err(QuotaError::QuotaExceeded)
        );
        // Atomicity: failed charge leaves the record byte-for-byte unchanged.
        assert_eq!(d, before);

        assert!(charge(&mut d, &defaults, 47, false, delta, Some(100)).is_ok());
        assert_eq!(read_be_u64(&d, 40), 3);
        assert_eq!(read_be_u64(&d, 48), 1);
        assert!(xfs_check_crc(&d, DQ_CRC_OFFSET));

        // Partial failure (blocks ok, inodes exceeds hard limit) must roll back.
        let snapshot = d;
        defaults[8..16].copy_from_slice(&10_u64.to_be_bytes());
        defaults[24..32].copy_from_slice(&1_u64.to_be_bytes());
        assert_eq!(
            charge(&mut d, &defaults, 47, true, ((0, 0), (1, 1)), Some(100)),
            Err(QuotaError::QuotaExceeded)
        );
        assert_eq!(d, snapshot);
    }

    #[test]
    fn quota_expirations_round_up_and_cannot_be_extended_by_writes() {
        for big in [false, true] {
            for blocks in [true, false] {
                let mut d = [0u8; DQSIZE];
                let mut defaults = [0u8; DQSIZE];
                d[3] = if big { DQ_FLAG_BIGTIME | 1 } else { 1 };
                let (soft, timer) = if blocks { (16, 60) } else { (32, 56) };
                defaults[soft + 7] = 1;
                defaults[timer + 3] = 7;
                let amounts = |n| if blocks { (n, 0) } else { (0, n) };
                let mut change = |delta, clock| {
                    let result =
                        charge(&mut d, &defaults, 91, true, ((0, 0), amounts(delta)), clock);
                    (result, read_be_u32(&d, timer))
                };
                assert_eq!(change(1, None), (Ok(()), 0));
                assert_eq!(
                    change(1, None),
                    (Err(QuotaError::Xfs(XfsError::UnsupportedVersion)), 0)
                );
                let deadline = if big { 27 } else { 107 };
                let end = if big { 108 } else { 107 };
                assert_eq!(change(1, Some(100)), (Ok(()), deadline));
                assert_eq!(change(1, Some(end)), (Ok(()), deadline));
                assert_eq!(
                    change(1, Some(end + 1)),
                    (Err(QuotaError::QuotaExceeded), deadline)
                );
                charge(&mut d, &defaults, 91, true, (amounts(2), (0, 0)), None).unwrap();
                assert_eq!(read_be_u32(&d, timer), 0);
                assert!(xfs_check_crc(&d, DQ_CRC_OFFSET));
            }
        }
        assert_eq!(expiry(1, 0, false), Ok(604_801));
        assert_eq!(
            expiry(u64::MAX, 1, true),
            Err(QuotaError::Xfs(XfsError::Overflow))
        );
        assert_eq!(
            expiry(u64::from(u32::MAX), 1, false),
            Err(QuotaError::Xfs(XfsError::Overflow))
        );
        assert_eq!(
            expiry(MAX_BIGTIME_TICKS * 4, 1, true),
            Err(QuotaError::Xfs(XfsError::Overflow))
        );
    }

    #[test]
    fn accumulate_usage_checks_overflow() {
        let mut usage = QuotaUsage::new();
        accumulate_usage(&mut usage, USER.account | PROJECT.account, 10, 20, 30, 5).unwrap();
        assert_eq!(usage.get(&(USER, 10)), Some(&(5, 1)));
        assert_eq!(usage.get(&(GROUP, 20)), None);
        assert_eq!(usage.get(&(PROJECT, 30)), Some(&(5, 1)));
        assert_eq!(
            accumulate_usage(&mut usage, USER.account, 10, 20, 30, u64::MAX),
            Err(QuotaError::Xfs(XfsError::Overflow))
        );
        usage.insert((USER, 11), (0, u64::MAX));
        assert_eq!(
            accumulate_usage(&mut usage, USER.account, 11, 20, 30, 1),
            Err(QuotaError::Xfs(XfsError::Overflow))
        );
    }

    #[test]
    fn project_inheritance_authorization_fails_closed() {
        let empty_dir = ProjectTarget {
            ftype: FileType::Directory,
            uid: 1000,
            nlink: 2,
            project: 42,
            inherit_project: false,
            dir_is_empty: true,
        };
        let parent_inherit = Some(ProjectParent {
            project: 42,
            inherit_project: true,
        });
        let unpriv_other = ProjectAuth {
            euid: 2000,
            cap_sys_admin: false,
            cap_fowner: false,
        };
        let owner = ProjectAuth {
            euid: 1000,
            cap_sys_admin: false,
            cap_fowner: false,
        };
        let admin = ProjectAuth {
            euid: 0,
            cap_sys_admin: true,
            cap_fowner: true,
        };

        // Non-owner without capabilities is always denied (even for no-op).
        assert_eq!(
            authorize_project_change(
                PROJECT.account,
                FEAT2_PROJID32BIT,
                unpriv_other,
                empty_dir,
                parent_inherit,
                ProjectRequest {
                    new_project: 42,
                    new_inherit: false,
                },
            ),
            Err(QuotaError::PermissionDenied)
        );
        // Owner can enable inheritance within same project on an empty dir.
        assert_eq!(
            authorize_project_change(
                PROJECT.account,
                FEAT2_PROJID32BIT,
                owner,
                empty_dir,
                parent_inherit,
                ProjectRequest {
                    new_project: 42,
                    new_inherit: true,
                },
            ),
            Ok(())
        );
        // Owner without CAP_SYS_ADMIN cannot change project ID.
        assert_eq!(
            authorize_project_change(
                PROJECT.account,
                FEAT2_PROJID32BIT,
                owner,
                empty_dir,
                None,
                ProjectRequest {
                    new_project: 99,
                    new_inherit: true,
                },
            ),
            Err(QuotaError::PermissionDenied)
        );
        // Even admin cannot break an inheriting parent's project ID.
        assert_eq!(
            authorize_project_change(
                PROJECT.account,
                FEAT2_PROJID32BIT,
                admin,
                empty_dir,
                parent_inherit,
                ProjectRequest {
                    new_project: 99,
                    new_inherit: true,
                },
            ),
            Err(QuotaError::CrossProject)
        );
        // 32-bit project ID requires FEAT2_PROJID32BIT.
        assert_eq!(
            authorize_project_change(
                PROJECT.account,
                0,
                admin,
                empty_dir,
                None,
                ProjectRequest {
                    new_project: 0x1_0000,
                    new_inherit: true,
                },
            ),
            Err(QuotaError::Xfs(XfsError::UnsupportedVersion))
        );
        // Non-empty directory cannot enable inheritance.
        let non_empty = ProjectTarget {
            dir_is_empty: false,
            ..empty_dir
        };
        assert_eq!(
            authorize_project_change(
                PROJECT.account,
                FEAT2_PROJID32BIT,
                admin,
                non_empty,
                None,
                ProjectRequest {
                    new_project: 42,
                    new_inherit: true,
                },
            ),
            Err(QuotaError::Xfs(XfsError::NotEmpty))
        );
        // Hardlinked regular file cannot change project assignment.
        let linked = ProjectTarget {
            ftype: FileType::Regular,
            nlink: 2,
            ..empty_dir
        };
        assert_eq!(
            authorize_project_change(
                PROJECT.account,
                FEAT2_PROJID32BIT,
                admin,
                linked,
                None,
                ProjectRequest {
                    new_project: 99,
                    new_inherit: false,
                },
            ),
            Err(QuotaError::Xfs(XfsError::UnsupportedVersion))
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn proof_quota_charge_atomic_and_valid_crc() {
        let mut d = [0u8; DQSIZE];
        let mut defaults = [0u8; DQSIZE];
        d[..3].copy_from_slice(DQ_MAGIC);
        d[3] = USER.tag;

        let stored_b: u64 = kani::any();
        let prev_b: u64 = kani::any();
        let next_b: u64 = kani::any();
        let hard_b: u64 = kani::any();
        let id: u32 = kani::any();
        let enforce: bool = kani::any();

        d[40..48].copy_from_slice(&stored_b.to_be_bytes());
        defaults[8..16].copy_from_slice(&hard_b.to_be_bytes());
        let before = d;

        match charge(
            &mut d,
            &defaults,
            id,
            enforce,
            ((prev_b, 0), (next_b, 0)),
            Some(10),
        ) {
            Ok(()) => {
                let expected = stored_b
                    .checked_sub(prev_b)
                    .and_then(|v| v.checked_add(next_b));
                assert_eq!(expected, Some(read_be_u64(&d, 40)));
                if id != 0 && enforce && next_b > prev_b && hard_b != 0 {
                    assert!(read_be_u64(&d, 40) <= hard_b);
                }
                assert!(xfs_check_crc(&d, DQ_CRC_OFFSET));
            }
            Err(_) => {
                assert_eq!(d, before);
            }
        }
    }

    #[kani::proof]
    fn proof_quota_expiry_bounded() {
        let now: u64 = kani::any();
        let duration: u32 = kani::any();
        let big: bool = kani::any();
        if let Ok(ticks) = expiry(now, duration, big) {
            if big {
                assert!(u64::from(ticks) <= MAX_BIGTIME_TICKS);
            } else {
                let interval = if duration == 0 {
                    DEFAULT_GRACE_SECS
                } else {
                    u64::from(duration)
                };
                assert_eq!(now.checked_add(interval), Some(u64::from(ticks)));
            }
        }
    }

    #[kani::proof]
    fn proof_project_auth_fail_closed() {
        let sb_qflags: u16 = kani::any();
        let features2: u32 = kani::any();
        let auth = ProjectAuth {
            euid: kani::any(),
            cap_sys_admin: kani::any(),
            cap_fowner: kani::any(),
        };
        let ftype_tag: u8 = kani::any();
        let ftype = match ftype_tag % 3 {
            0 => FileType::Directory,
            1 => FileType::Symlink,
            _ => FileType::Regular,
        };
        let target = ProjectTarget {
            ftype,
            uid: kani::any(),
            nlink: kani::any(),
            project: kani::any(),
            inherit_project: kani::any(),
            dir_is_empty: kani::any(),
        };
        let has_parent: bool = kani::any();
        let parent = has_parent.then_some(ProjectParent {
            project: kani::any(),
            inherit_project: kani::any(),
        });
        let req = ProjectRequest {
            new_project: kani::any(),
            new_inherit: kani::any(),
        };

        if authorize_project_change(sb_qflags, features2, auth, target, parent, req).is_ok() {
            assert!(sb_qflags & PROJECT.account != 0);
            assert!(auth.cap_sys_admin || auth.cap_fowner || auth.euid == target.uid);
            if req.new_project != target.project {
                assert!(auth.cap_sys_admin);
            }
            if let Some(p) = parent {
                if p.inherit_project {
                    assert_eq!(p.project, req.new_project);
                }
            }
            if req.new_inherit {
                assert_eq!(target.ftype, FileType::Directory);
                assert!(target.dir_is_empty);
            } else {
                assert_eq!(target.ftype, FileType::Regular);
                assert_eq!(target.nlink, 1);
            }
        }
    }
}
