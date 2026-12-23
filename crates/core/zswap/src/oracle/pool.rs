//! Compact zswap `pool_id` entry bounds, cold writeback gating, cold/hot
//! inversion checks, non-kswapd protection, and `memfd_secret`/RT opt-out.

/// Maximum valid compact 3-bit zswap `pool_id` (`0..=7`).
pub const MAX_POOL_ID: u8 = 7;

/// Maximum valid 29-bit zswap entry offset (`0..=0x1fff_ffff`).
pub const MAX_ENTRY_OFFSET: u32 = 0x1fff_ffff;

/// Shift placing the 3-bit `pool_id` in bits `29..=31` of a packed `u32`.
const POOL_ID_SHIFT: u32 = 29;

/// Error returned when a zswap/MGLRU invariant check fails closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleError {
    /// `pool_id` exceeded [`MAX_POOL_ID`].
    PoolIdOutOfRange,
    /// Entry offset exceeded [`MAX_ENTRY_OFFSET`].
    OffsetOutOfRange,
    /// `memfd_secret` folio is strictly non-swappable.
    SecretFolioOptOut,
    /// Real-time locked folio is strictly non-swappable.
    RtFolioOptOut,
    /// Hot folio cannot be written back (inversion guard).
    HotFolioInversion,
    /// Non-kswapd reclaim cannot evict warm or hot folios.
    NonKswapdProtected,
    /// Folio already has an in-flight writeback.
    WritebackAlreadyActive,
}

/// Temperature tier assigned to an MGLRU folio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FolioTemp {
    /// Reclaim-ineligible frozen folio.
    Frozen = 0,
    /// Coldest tier, eligible for zswap writeback and reclaim.
    Cold = 1,
    /// Warm tier, protected from non-kswapd direct reclaim.
    Warm = 2,
    /// Hottest working-set tier, never written back before cold folios.
    Hot = 3,
}

/// Initiator of a reclaim or writeback attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReclaimCaller {
    /// Background `kswapd` thread.
    Kswapd,
    /// Direct reclaim from a foreground task.
    DirectReclaim,
    /// Memory cgroup limit reclaim.
    MemcgLimit,
}

/// Compact metadata describing a single MGLRU/zswap candidate entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MglruEntry {
    /// Bit-packed `(pool_id << 29) | offset`.
    pub packed_id: u32,
    /// Generation age (higher = older, colder).
    pub gen_age: u8,
    /// Temperature classification.
    pub temp: FolioTemp,
    /// True if backed by `memfd_secret` (strictly non-swappable).
    pub is_secret: bool,
    /// True if pinned by a real-time task (strictly non-swappable).
    pub is_rt_locked: bool,
    /// True if writeback is currently in flight.
    pub in_writeback: bool,
}

/// Pack a 3-bit `pool_id` (`0..=7`) and 29-bit `offset` into one `u32`.
pub const fn pack_entry(pool_id: u8, offset: u32) -> Result<u32, OracleError> {
    if pool_id > MAX_POOL_ID {
        return Err(OracleError::PoolIdOutOfRange);
    }
    if offset > MAX_ENTRY_OFFSET {
        return Err(OracleError::OffsetOutOfRange);
    }
    Ok(((pool_id as u32) << POOL_ID_SHIFT) | offset)
}

/// Extract the compact 3-bit `pool_id` from a packed entry handle.
#[must_use]
pub const fn unpack_pool_id(packed: u32) -> u8 {
    (packed >> POOL_ID_SHIFT) as u8
}

/// Extract the 29-bit offset from a packed entry handle.
#[must_use]
pub const fn unpack_offset(packed: u32) -> u32 {
    packed & MAX_ENTRY_OFFSET
}

/// Decide whether `entry` may begin zswap writeback under `caller`.
pub const fn can_writeback(entry: MglruEntry, caller: ReclaimCaller) -> Result<(), OracleError> {
    if entry.is_secret {
        return Err(OracleError::SecretFolioOptOut);
    }
    if entry.is_rt_locked {
        return Err(OracleError::RtFolioOptOut);
    }
    if entry.in_writeback {
        return Err(OracleError::WritebackAlreadyActive);
    }
    if matches!(entry.temp, FolioTemp::Hot) {
        return Err(OracleError::HotFolioInversion);
    }
    if !matches!(caller, ReclaimCaller::Kswapd) && matches!(entry.temp, FolioTemp::Warm) {
        return Err(OracleError::NonKswapdProtected);
    }
    if matches!(entry.temp, FolioTemp::Frozen) {
        return Err(OracleError::NonKswapdProtected);
    }
    Ok(())
}

/// Returns `true` iff a folio may be freed after cold writeback.
#[must_use]
pub const fn can_free_after_writeback(
    entry: MglruEntry,
    writeback_done: bool,
    refcount: u32,
) -> bool {
    writeback_done && refcount == 0 && !entry.is_secret && !entry.is_rt_locked
}

/// Returns `true` iff evicting `evicted` while retaining `retained` preserves
/// strict cold-before-hot ordering without inversion.
#[must_use]
pub const fn check_no_cold_hot_inversion(
    evicted_gen_age: u8,
    retained_gen_age: u8,
    evicted_temp: FolioTemp,
    retained_temp: FolioTemp,
) -> bool {
    let e_t = evicted_temp as u8;
    let r_t = retained_temp as u8;
    if e_t > r_t {
        return false;
    }
    if e_t == r_t {
        return evicted_gen_age >= retained_gen_age;
    }
    true
}
