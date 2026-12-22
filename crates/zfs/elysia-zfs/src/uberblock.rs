//! OpenZFS uberblock decoding, validation, and highest-TXG election.
//!
//! Layout and comparison rules match OpenZFS 2.4.4 `include/sys/uberblock_impl.h`
//! and `module/zfs/vdev_label.c` (`vdev_uberblock_compare`).

use core::cmp::Ordering;
use core::mem::{offset_of, size_of};

use crate::blkptr::{BLKPTR_SIZE, Blkptr};
use crate::checksum::{Endianness, ZIO_ECK_SIZE, ZioEck, stamp_label_eck, verify_label_eck};
use crate::error::ZfsError;
use crate::label::VDEV_UBERBLOCK_RING;

/// `UBERBLOCK_MAGIC` (`0x00bab10c`, "oo-ba-bloc!").
pub const UBERBLOCK_MAGIC: u64 = 0x00ba_b10c;
/// `MMP_MAGIC` (`0xa11cea11`, "all-see-all").
pub const MMP_MAGIC: u64 = 0xa11c_ea11;
/// Minimum uberblock shift (`1 << 10` = 1 KiB).
pub const UBERBLOCK_MIN_SHIFT: u32 = 10;
/// Maximum uberblock shift (`1 << 13` = 8 KiB, `MAX_UBERBLOCK_SHIFT`).
pub const UBERBLOCK_MAX_SHIFT: u32 = 13;
/// OpenZFS SPA feature-flags version (`SPA_VERSION_FEATURES`).
pub const SPA_VERSION_FEATURES: u64 = 5000;
/// On-disk payload size of `struct uberblock` (excluding slot padding and trailing `zio_eck_t`).
pub const UBERBLOCK_PAYLOAD_SIZE: usize = 216;

const MMP_INTERVAL_VALID_BIT: u64 = 0x01;
const MMP_SEQ_VALID_BIT: u64 = 0x02;
const MMP_FAIL_INT_VALID_BIT: u64 = 0x04;
const MMP_INTERVAL_MASK: u64 = 0x0000_0000_ffff_ff00;
const MMP_SEQ_MASK: u64 = 0x0000_ffff_0000_0000;
const MMP_FAIL_INT_MASK: u64 = 0xffff_0000_0000_0000;

/// Compute OpenZFS `VDEV_UBERBLOCK_SHIFT(vd)` = `ashift.clamp(10, 13)`.
#[must_use]
pub const fn uberblock_shift_for_ashift(ashift: u64) -> u32 {
    if ashift < UBERBLOCK_MIN_SHIFT as u64 {
        UBERBLOCK_MIN_SHIFT
    } else if ashift > UBERBLOCK_MAX_SHIFT as u64 {
        UBERBLOCK_MAX_SHIFT
    } else {
        ashift as u32
    }
}

/// Size in bytes of each uberblock slot for a given `ashift` (`1 KiB`..=`8 KiB`).
#[must_use]
pub const fn uberblock_size_for_ashift(ashift: u64) -> usize {
    1usize << uberblock_shift_for_ashift(ashift)
}

/// Number of uberblock slots in the 128 KiB ring for a given `ashift` (`128`, `64`, `32`, or `16`).
#[must_use]
pub const fn uberblock_count_for_ashift(ashift: u64) -> usize {
    VDEV_UBERBLOCK_RING >> uberblock_shift_for_ashift(ashift)
}

/// Check whether `version` is a recognized OpenZFS SPA version (`1..=28` or `5000`).
#[must_use]
pub const fn is_valid_spa_version(version: u64) -> bool {
    (version >= 1 && version <= 28) || version == SPA_VERSION_FEATURES
}

/// OpenZFS on-disk `struct uberblock` (`include/sys/uberblock_impl.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uberblock {
    pub magic: u64,
    pub version: u64,
    pub txg: u64,
    pub guid_sum: u64,
    pub timestamp: u64,
    pub rootbp: Blkptr,
    pub software_version: u64,
    pub mmp_magic: u64,
    pub mmp_delay: u64,
    pub mmp_config: u64,
    pub checkpoint_txg: u64,
    pub raidz_reflow_info: u64,
}

const _: () = {
    assert!(size_of::<Uberblock>() == UBERBLOCK_PAYLOAD_SIZE);
    assert!(offset_of!(Uberblock, magic) == 0);
    assert!(offset_of!(Uberblock, version) == 8);
    assert!(offset_of!(Uberblock, txg) == 16);
    assert!(offset_of!(Uberblock, guid_sum) == 24);
    assert!(offset_of!(Uberblock, timestamp) == 32);
    assert!(offset_of!(Uberblock, rootbp) == 40);
    assert!(offset_of!(Uberblock, software_version) == 168);
    assert!(offset_of!(Uberblock, mmp_magic) == 176);
    assert!(offset_of!(Uberblock, mmp_delay) == 184);
    assert!(offset_of!(Uberblock, mmp_config) == 192);
    assert!(offset_of!(Uberblock, checkpoint_txg) == 200);
    assert!(offset_of!(Uberblock, raidz_reflow_info) == 208);
};

impl Uberblock {
    /// Decode the 216-byte `Uberblock` fields using the given byte order.
    pub fn from_bytes(bytes: &[u8], endian: Endianness) -> Result<Self, ZfsError> {
        if bytes.len() < UBERBLOCK_PAYLOAD_SIZE {
            return Err(ZfsError::InvalidBufferLength {
                expected: UBERBLOCK_PAYLOAD_SIZE,
                actual: bytes.len(),
            });
        }
        let read_u64 = |off: usize| {
            endian.read_u64([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ])
        };

        let mut bp_bytes = [0u8; BLKPTR_SIZE];
        bp_bytes.copy_from_slice(&bytes[40..40 + BLKPTR_SIZE]);

        Ok(Self {
            magic: read_u64(0),
            version: read_u64(8),
            txg: read_u64(16),
            guid_sum: read_u64(24),
            timestamp: read_u64(32),
            rootbp: Blkptr::from_bytes(&bp_bytes, endian),
            software_version: read_u64(168),
            mmp_magic: read_u64(176),
            mmp_delay: read_u64(184),
            mmp_config: read_u64(192),
            checkpoint_txg: read_u64(200),
            raidz_reflow_info: read_u64(208),
        })
    }

    /// Encode the 216-byte `Uberblock` payload in the given byte order.
    #[must_use]
    pub fn to_bytes(&self, endian: Endianness) -> [u8; UBERBLOCK_PAYLOAD_SIZE] {
        let mut out = [0u8; UBERBLOCK_PAYLOAD_SIZE];
        out[0..8].copy_from_slice(&endian.write_u64(self.magic));
        out[8..16].copy_from_slice(&endian.write_u64(self.version));
        out[16..24].copy_from_slice(&endian.write_u64(self.txg));
        out[24..32].copy_from_slice(&endian.write_u64(self.guid_sum));
        out[32..40].copy_from_slice(&endian.write_u64(self.timestamp));
        out[40..168].copy_from_slice(&self.rootbp.to_bytes(endian));
        out[168..176].copy_from_slice(&endian.write_u64(self.software_version));
        out[176..184].copy_from_slice(&endian.write_u64(self.mmp_magic));
        out[184..192].copy_from_slice(&endian.write_u64(self.mmp_delay));
        out[192..200].copy_from_slice(&endian.write_u64(self.mmp_config));
        out[200..208].copy_from_slice(&endian.write_u64(self.checkpoint_txg));
        out[208..216].copy_from_slice(&endian.write_u64(self.raidz_reflow_info));
        out
    }

    /// Verify and decode an entire uberblock slot (size `1 KiB..=8 KiB`) at `physical_offset`.
    ///
    /// Performs full `ZIO_CHECKSUM_LABEL` (`zio_eck_t` + SHA-256 with physical offset verifier),
    /// validates `ub_magic == UBERBLOCK_MAGIC`, SPA version, and `ub_txg > 0`.
    pub fn parse_and_verify_slot(
        slot: &[u8],
        physical_offset: u64,
    ) -> Result<(Self, ZioEck, Endianness), ZfsError> {
        if slot.len() < UBERBLOCK_PAYLOAD_SIZE + ZIO_ECK_SIZE {
            return Err(ZfsError::InvalidBufferLength {
                expected: 1 << UBERBLOCK_MIN_SHIFT,
                actual: slot.len(),
            });
        }

        let (eck, endian) = verify_label_eck(slot, physical_offset)?;
        let ub = Self::from_bytes(slot, endian)?;
        ub.validate()?;
        Ok((ub, eck, endian))
    }

    /// Write this `Uberblock` into a zeroed `slot` buffer and stamp its `zio_eck_t` label checksum.
    pub fn write_slot(
        &self,
        slot: &mut [u8],
        physical_offset: u64,
        endian: Endianness,
    ) -> Result<ZioEck, ZfsError> {
        if slot.len() < UBERBLOCK_PAYLOAD_SIZE + ZIO_ECK_SIZE {
            return Err(ZfsError::InvalidBufferLength {
                expected: 1 << UBERBLOCK_MIN_SHIFT,
                actual: slot.len(),
            });
        }
        slot.fill(0);
        slot[..UBERBLOCK_PAYLOAD_SIZE].copy_from_slice(&self.to_bytes(endian));
        stamp_label_eck(slot, physical_offset, endian)
    }

    /// Validate structural invariants (`ub_magic`, `ub_version`, `ub_txg > 0`).
    pub const fn validate(&self) -> Result<(), ZfsError> {
        if self.magic != UBERBLOCK_MAGIC {
            return Err(ZfsError::BadUberblockMagic(self.magic));
        }
        if !is_valid_spa_version(self.version) {
            return Err(ZfsError::UnsupportedSpaVersion(self.version));
        }
        if self.txg == 0 {
            return Err(ZfsError::EmptyUberblock);
        }
        Ok(())
    }

    /// Whether Multi-Modifier Protection (MMP) metadata is valid (`MMP_VALID`).
    #[must_use]
    pub const fn mmp_valid(&self) -> bool {
        self.magic == UBERBLOCK_MAGIC && self.mmp_magic == MMP_MAGIC
    }

    /// MMP write interval in milliseconds if present (`MMP_INTERVAL`).
    #[must_use]
    pub const fn mmp_interval_ms(&self) -> Option<u32> {
        if self.mmp_valid() && (self.mmp_config & MMP_INTERVAL_VALID_BIT) != 0 {
            Some(((self.mmp_config & MMP_INTERVAL_MASK) >> 8) as u32)
        } else {
            None
        }
    }

    /// MMP sub-second sequence number if present (`MMP_SEQ`).
    #[must_use]
    pub const fn mmp_seq(&self) -> Option<u16> {
        if self.mmp_valid() && (self.mmp_config & MMP_SEQ_VALID_BIT) != 0 {
            Some(((self.mmp_config & MMP_SEQ_MASK) >> 32) as u16)
        } else {
            None
        }
    }

    /// MMP fail intervals if present (`MMP_FAIL_INT`).
    #[must_use]
    pub const fn mmp_fail_intervals(&self) -> Option<u16> {
        if self.mmp_valid() && (self.mmp_config & MMP_FAIL_INT_VALID_BIT) != 0 {
            Some(((self.mmp_config & MMP_FAIL_INT_MASK) >> 48) as u16)
        } else {
            None
        }
    }
}

/// Compare two uberblocks using OpenZFS's exact `vdev_uberblock_compare` ordering:
/// `(ub_txg, ub_timestamp, mmp_seq_or_zero)`.
#[must_use]
pub fn compare_uberblocks(a: &Uberblock, b: &Uberblock) -> Ordering {
    a.txg
        .cmp(&b.txg)
        .then_with(|| a.timestamp.cmp(&b.timestamp))
        .then_with(|| a.mmp_seq().unwrap_or(0).cmp(&b.mmp_seq().unwrap_or(0)))
}

/// An elected valid uberblock together with its on-disk provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ElectedUberblock {
    pub label_index: usize,
    pub slot_index: usize,
    pub physical_offset: u64,
    pub endian: Endianness,
    pub uberblock: Uberblock,
}

/// Elect the highest-TXG valid uberblock from an iterator of candidates,
/// optionally capped at `max_txg` (matching OpenZFS `spa_load_max_txg`).
///
/// Invalid uberblocks (`validate().is_err()`) are ignored.
#[must_use]
pub fn elect_best_uberblock<'a>(
    candidates: impl IntoIterator<Item = &'a Uberblock>,
    max_txg: Option<u64>,
) -> Option<&'a Uberblock> {
    let mut best: Option<&'a Uberblock> = None;
    for ub in candidates {
        if ub.validate().is_err() {
            continue;
        }
        if let Some(cap) = max_txg
            && ub.txg > cap
        {
            continue;
        }
        match best {
            None => best = Some(ub),
            Some(curr) if compare_uberblocks(ub, curr) == Ordering::Greater => {
                best = Some(ub);
            }
            _ => {}
        }
    }
    best
}
