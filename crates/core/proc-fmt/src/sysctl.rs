//! Bounded atomic-backed numeric sysctl nodes under `/proc/sys/{fs,fs/inotify,vm}`.

use alloc::string::ToString;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::ProcMapError;

/// Default `/proc/sys/fs/file-max`.
pub const DEFAULT_FS_FILE_MAX: u64 = 1_048_576;
/// Default `/proc/sys/fs/nr_open`.
pub const DEFAULT_FS_NR_OPEN: u64 = 1_048_576;
/// Default `/proc/sys/fs/pipe-max-size`.
pub const DEFAULT_FS_PIPE_MAX_SIZE: u64 = 1_048_576;
/// Default `/proc/sys/fs/suid_dumpable`.
pub const DEFAULT_FS_SUID_DUMPABLE: u64 = 0;
/// Default `/proc/sys/fs/inotify/max_user_watches`.
pub const DEFAULT_INOTIFY_MAX_USER_WATCHES: u64 = 524_288;
/// Default `/proc/sys/fs/inotify/max_user_instances`.
pub const DEFAULT_INOTIFY_MAX_USER_INSTANCES: u64 = 512;
/// Default `/proc/sys/fs/inotify/max_user_queued_events`.
pub const DEFAULT_INOTIFY_MAX_USER_QUEUED_EVENTS: u64 = 16_384;
/// Default `/proc/sys/vm/max_map_count`.
pub const DEFAULT_VM_MAX_MAP_COUNT: u64 = 262_144;
/// Default `/proc/sys/vm/overcommit_memory`.
pub const DEFAULT_VM_OVERCOMMIT_MEMORY: u64 = 0;
/// Default `/proc/sys/vm/swappiness`.
pub const DEFAULT_VM_SWAPPINESS: u64 = 60;
/// Default `/proc/sys/vm/dirty_ratio`.
pub const DEFAULT_VM_DIRTY_RATIO: u64 = 20;
/// Default `/proc/sys/vm/dirty_background_ratio`.
pub const DEFAULT_VM_DIRTY_BACKGROUND_RATIO: u64 = 10;

/// Numeric read/write sysctl nodes backed by lock-free `AtomicU64` storage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum NumericSysctl {
    /// `/proc/sys/fs/file-max`.
    FsFileMax = 0,
    /// `/proc/sys/fs/nr_open`.
    FsNrOpen = 1,
    /// `/proc/sys/fs/pipe-max-size`.
    FsPipeMaxSize = 2,
    /// `/proc/sys/fs/suid_dumpable`.
    FsSuidDumpable = 3,
    /// `/proc/sys/fs/inotify/max_user_watches`.
    InotifyMaxUserWatches = 4,
    /// `/proc/sys/fs/inotify/max_user_instances`.
    InotifyMaxUserInstances = 5,
    /// `/proc/sys/fs/inotify/max_user_queued_events`.
    InotifyMaxUserQueuedEvents = 6,
    /// `/proc/sys/vm/max_map_count`.
    VmMaxMapCount = 7,
    /// `/proc/sys/vm/overcommit_memory`.
    VmOvercommitMemory = 8,
    /// `/proc/sys/vm/swappiness`.
    VmSwappiness = 9,
    /// `/proc/sys/vm/dirty_ratio`.
    VmDirtyRatio = 10,
    /// `/proc/sys/vm/dirty_background_ratio`.
    VmDirtyBackgroundRatio = 11,
}

/// Number of numeric sysctl entries in [`NUMERIC_SYSCTL_SLOTS`].
pub const NUMERIC_SYSCTL_COUNT: usize = 12;

static NUMERIC_SYSCTL_SLOTS: [AtomicU64; NUMERIC_SYSCTL_COUNT] = [
    AtomicU64::new(DEFAULT_FS_FILE_MAX),
    AtomicU64::new(DEFAULT_FS_NR_OPEN),
    AtomicU64::new(DEFAULT_FS_PIPE_MAX_SIZE),
    AtomicU64::new(DEFAULT_FS_SUID_DUMPABLE),
    AtomicU64::new(DEFAULT_INOTIFY_MAX_USER_WATCHES),
    AtomicU64::new(DEFAULT_INOTIFY_MAX_USER_INSTANCES),
    AtomicU64::new(DEFAULT_INOTIFY_MAX_USER_QUEUED_EVENTS),
    AtomicU64::new(DEFAULT_VM_MAX_MAP_COUNT),
    AtomicU64::new(DEFAULT_VM_OVERCOMMIT_MEMORY),
    AtomicU64::new(DEFAULT_VM_SWAPPINESS),
    AtomicU64::new(DEFAULT_VM_DIRTY_RATIO),
    AtomicU64::new(DEFAULT_VM_DIRTY_BACKGROUND_RATIO),
];

impl NumericSysctl {
    /// All numeric sysctl variants in table order.
    pub const ALL: [Self; NUMERIC_SYSCTL_COUNT] = [
        Self::FsFileMax,
        Self::FsNrOpen,
        Self::FsPipeMaxSize,
        Self::FsSuidDumpable,
        Self::InotifyMaxUserWatches,
        Self::InotifyMaxUserInstances,
        Self::InotifyMaxUserQueuedEvents,
        Self::VmMaxMapCount,
        Self::VmOvercommitMemory,
        Self::VmSwappiness,
        Self::VmDirtyRatio,
        Self::VmDirtyBackgroundRatio,
    ];

    /// Resolves a filename under `/proc/sys/fs`.
    #[must_use]
    pub fn from_fs_name(name: &str) -> Option<Self> {
        match name {
            "file-max" => Some(Self::FsFileMax),
            "nr_open" => Some(Self::FsNrOpen),
            "pipe-max-size" => Some(Self::FsPipeMaxSize),
            "suid_dumpable" => Some(Self::FsSuidDumpable),
            _ => None,
        }
    }

    /// Resolves a filename under `/proc/sys/fs/inotify`.
    #[must_use]
    pub fn from_inotify_name(name: &str) -> Option<Self> {
        match name {
            "max_user_watches" => Some(Self::InotifyMaxUserWatches),
            "max_user_instances" => Some(Self::InotifyMaxUserInstances),
            "max_user_queued_events" => Some(Self::InotifyMaxUserQueuedEvents),
            _ => None,
        }
    }

    /// Resolves a filename under `/proc/sys/vm`.
    #[must_use]
    pub fn from_vm_name(name: &str) -> Option<Self> {
        match name {
            "max_map_count" => Some(Self::VmMaxMapCount),
            "overcommit_memory" => Some(Self::VmOvercommitMemory),
            "swappiness" => Some(Self::VmSwappiness),
            "dirty_ratio" => Some(Self::VmDirtyRatio),
            "dirty_background_ratio" => Some(Self::VmDirtyBackgroundRatio),
            _ => None,
        }
    }

    /// Path segments relative to `/proc` for deterministic inode ID hashing.
    #[must_use]
    pub const fn segments(self) -> &'static [&'static str] {
        match self {
            Self::FsFileMax => &["sys", "fs", "file-max"],
            Self::FsNrOpen => &["sys", "fs", "nr_open"],
            Self::FsPipeMaxSize => &["sys", "fs", "pipe-max-size"],
            Self::FsSuidDumpable => &["sys", "fs", "suid_dumpable"],
            Self::InotifyMaxUserWatches => &["sys", "fs", "inotify", "max_user_watches"],
            Self::InotifyMaxUserInstances => &["sys", "fs", "inotify", "max_user_instances"],
            Self::InotifyMaxUserQueuedEvents => &["sys", "fs", "inotify", "max_user_queued_events"],
            Self::VmMaxMapCount => &["sys", "vm", "max_map_count"],
            Self::VmOvercommitMemory => &["sys", "vm", "overcommit_memory"],
            Self::VmSwappiness => &["sys", "vm", "swappiness"],
            Self::VmDirtyRatio => &["sys", "vm", "dirty_ratio"],
            Self::VmDirtyBackgroundRatio => &["sys", "vm", "dirty_background_ratio"],
        }
    }

    /// Inclusive `(min, max)` accepted range for this sysctl node.
    #[must_use]
    pub const fn bounds(self) -> (u64, u64) {
        match self {
            Self::FsFileMax | Self::FsNrOpen | Self::VmMaxMapCount => (1, 1_073_741_824),
            Self::FsPipeMaxSize => (4_096, 1_073_741_824),
            Self::FsSuidDumpable | Self::VmOvercommitMemory => (0, 2),
            Self::InotifyMaxUserWatches => (1, 1_073_741_824),
            Self::InotifyMaxUserInstances | Self::InotifyMaxUserQueuedEvents => (1, 1_048_576),
            Self::VmSwappiness => (0, 200),
            Self::VmDirtyRatio | Self::VmDirtyBackgroundRatio => (0, 100),
        }
    }

    /// Default boot-time value for this sysctl node.
    #[must_use]
    pub const fn default_value(self) -> u64 {
        match self {
            Self::FsFileMax => DEFAULT_FS_FILE_MAX,
            Self::FsNrOpen => DEFAULT_FS_NR_OPEN,
            Self::FsPipeMaxSize => DEFAULT_FS_PIPE_MAX_SIZE,
            Self::FsSuidDumpable => DEFAULT_FS_SUID_DUMPABLE,
            Self::InotifyMaxUserWatches => DEFAULT_INOTIFY_MAX_USER_WATCHES,
            Self::InotifyMaxUserInstances => DEFAULT_INOTIFY_MAX_USER_INSTANCES,
            Self::InotifyMaxUserQueuedEvents => DEFAULT_INOTIFY_MAX_USER_QUEUED_EVENTS,
            Self::VmMaxMapCount => DEFAULT_VM_MAX_MAP_COUNT,
            Self::VmOvercommitMemory => DEFAULT_VM_OVERCOMMIT_MEMORY,
            Self::VmSwappiness => DEFAULT_VM_SWAPPINESS,
            Self::VmDirtyRatio => DEFAULT_VM_DIRTY_RATIO,
            Self::VmDirtyBackgroundRatio => DEFAULT_VM_DIRTY_BACKGROUND_RATIO,
        }
    }

    /// Parses and bounds-checks a raw ASCII decimal sysctl write payload.
    pub fn parse_write(self, buf: &[u8]) -> Result<u64, ProcMapError> {
        let s = core::str::from_utf8(buf).map_err(|_| ProcMapError::InvalidValue)?;
        let trimmed = s.trim_matches(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n'));
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProcMapError::InvalidValue);
        }
        let val = trimmed
            .parse::<u64>()
            .map_err(|_| ProcMapError::InvalidValue)?;
        let (min, max) = self.bounds();
        if !(min..=max).contains(&val) {
            return Err(ProcMapError::InvalidValue);
        }
        Ok(val)
    }

    /// Reads the current atomic value of this sysctl node.
    #[must_use]
    pub fn load(self) -> u64 {
        NUMERIC_SYSCTL_SLOTS[self as usize].load(Ordering::Relaxed)
    }

    /// Validates and stores `val` into the atomic backing slot.
    pub fn store(self, val: u64) -> Result<(), ProcMapError> {
        let (min, max) = self.bounds();
        if !(min..=max).contains(&val) {
            return Err(ProcMapError::InvalidValue);
        }
        NUMERIC_SYSCTL_SLOTS[self as usize].store(val, Ordering::Relaxed);
        Ok(())
    }

    /// Formats the current atomic value as canonical ASCII decimal with trailing `\n`.
    #[must_use]
    pub fn read_bytes(self) -> Vec<u8> {
        let mut s = self.load().to_string();
        s.push('\n');
        s.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn defaults_are_within_bounds_and_round_trip() {
        for k in NumericSysctl::ALL {
            let (lo, hi) = k.bounds();
            let def = k.default_value();
            assert!((lo..=hi).contains(&def), "{k:?}: {def} not in {lo}..={hi}");
            assert_eq!(k.parse_write(format!("{lo}\n").as_bytes()), Ok(lo));
            assert_eq!(k.parse_write(format!("{hi}\n").as_bytes()), Ok(hi));
            if lo > 0 {
                assert!(k.parse_write(format!("{}\n", lo - 1).as_bytes()).is_err());
            }
            assert!(k.parse_write(format!("{}\n", hi + 1).as_bytes()).is_err());
            assert!(k.parse_write(b"-1\n").is_err());
            assert!(k.parse_write(b"abc\n").is_err());
            assert!(k.parse_write(b"\n").is_err());
        }
    }

    #[test]
    fn atomic_store_and_read_bytes() {
        let k = NumericSysctl::VmSwappiness;
        let orig = k.load();
        assert!(k.store(201).is_err());
        assert_eq!(k.store(42), Ok(()));
        assert_eq!(k.read_bytes(), b"42\n");
        assert_eq!(k.store(orig), Ok(()));
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_numeric_sysctl_store_enforces_bounds() {
        let idx: usize = kani::any();
        let val: u64 = kani::any();
        let k = NumericSysctl::ALL[idx % NumericSysctl::ALL.len()];
        let (lo, hi) = k.bounds();
        let ok = k.store(val).is_ok();
        assert_eq!(ok, (lo..=hi).contains(&val));
        if ok {
            let cur = k.load();
            assert!((lo..=hi).contains(&cur));
        }
    }
}
