//! OpenZFS 4×256 KiB vdev label locator, `vdev_phys_t` verification, and
//! full vdev uberblock ring scanner.
//!
//! Layout constants match OpenZFS 2.4.4 `include/sys/vdev_impl.h` and
//! `module/zfs/vdev_label.c`:
//! - Label 0: `0`
//! - Label 1: `256 KiB`
//! - Label 2: `aligned_psize - 512 KiB`
//! - Label 3: `aligned_psize - 256 KiB`
//!
//! Inside each 256 KiB `vdev_label_t`:
//! - `0x00000..0x02000` (8 KiB): `vl_pad1`
//! - `0x02000..0x04000` (8 KiB): `vl_be` (`vdev_boot_envblock_t`)
//! - `0x04000..0x20000` (112 KiB): `vl_vdev_phys` (XDR `nvlist` + trailing 40-byte `zio_eck_t`)
//! - `0x20000..0x40000` (128 KiB): `vl_uberblock` ring (`ashift`-scaled slots)

use alloc::vec;

use crate::BlockDevice;
use crate::checksum::{Endianness, ZIO_ECK_SIZE, ZioEck, stamp_label_eck, verify_label_eck};
use crate::error::ZfsError;
use crate::nvlist::{NvList, VdevLabelConfig, decode_xdr_nvlist, encode_xdr_nvlist};
use crate::uberblock::{
    ElectedUberblock, Uberblock, compare_uberblocks, uberblock_count_for_ashift,
    uberblock_shift_for_ashift, uberblock_size_for_ashift,
};

/// Number of redundant vdev labels on every leaf vdev (`VDEV_LABELS`).
pub const VDEV_LABELS: usize = 4;
/// Size of `vl_pad1` and `vl_be` (`VDEV_PAD_SIZE = 8 KiB`).
pub const VDEV_PAD_SIZE: usize = 8 * 1024;
/// Offset of `vl_vdev_phys` inside a `vdev_label_t` (`16 KiB`).
pub const VDEV_PHYS_OFFSET: usize = VDEV_PAD_SIZE * 2;
/// Size of `vdev_phys_t` (`VDEV_PHYS_SIZE = 112 KiB`).
pub const VDEV_PHYS_SIZE: usize = 112 * 1024;
/// Size of the `vp_nvlist` region inside `vdev_phys_t` (`112 KiB - 40 = 114,648` bytes).
pub const VDEV_PHYS_NVLIST_SIZE: usize = VDEV_PHYS_SIZE - ZIO_ECK_SIZE;
/// Offset of `vl_uberblock` ring inside a `vdev_label_t` (`128 KiB`).
pub const VDEV_UBERBLOCK_RING_OFFSET: usize = VDEV_PHYS_OFFSET + VDEV_PHYS_SIZE;
/// Size of `vl_uberblock` ring (`VDEV_UBERBLOCK_RING = 128 KiB`).
pub const VDEV_UBERBLOCK_RING: usize = 128 * 1024;
/// Total size of one `vdev_label_t` (`256 KiB`).
pub const VDEV_LABEL_SIZE: usize = 256 * 1024;
/// Size of the embedded boot area following L0/L1 (`3.5 MiB`).
pub const VDEV_BOOT_SIZE: u64 = 7 << 19;
/// Total reserved space at the start of every leaf vdev (`L0 + L1 + boot = 4 MiB`).
pub const VDEV_LABEL_START_SIZE: u64 = (2 * VDEV_LABEL_SIZE as u64) + VDEV_BOOT_SIZE;
/// Total reserved space at the end of every leaf vdev (`L2 + L3 = 512 KiB`).
pub const VDEV_LABEL_END_SIZE: u64 = 2 * VDEV_LABEL_SIZE as u64;
/// Minimum device size required to house all four non-overlapping 256 KiB labels (`1 MiB`).
pub const VDEV_MIN_LABELS_DEVICE_SIZE: u64 = (VDEV_LABELS * VDEV_LABEL_SIZE) as u64;

const _: () = {
    assert!(VDEV_PHYS_OFFSET == 0x4000);
    assert!(VDEV_PHYS_SIZE == 0x1_c000);
    assert!(VDEV_PHYS_NVLIST_SIZE == 114_648);
    assert!(VDEV_UBERBLOCK_RING_OFFSET == 0x2_0000);
    assert!(VDEV_UBERBLOCK_RING == 0x2_0000);
    assert!(VDEV_LABEL_SIZE == 0x4_0000);
    assert!(VDEV_UBERBLOCK_RING_OFFSET + VDEV_UBERBLOCK_RING == VDEV_LABEL_SIZE);
    assert!(VDEV_LABEL_START_SIZE == 4 * 1024 * 1024);
    assert!(VDEV_LABEL_END_SIZE == 512 * 1024);
};

/// Align a physical device size down to a multiple of `VDEV_LABEL_SIZE` (256 KiB),
/// matching OpenZFS `P2ALIGN(psize, sizeof(vdev_label_t))`.
pub const fn aligned_vdev_size(device_size: u64) -> Result<u64, ZfsError> {
    let aligned = device_size & !(VDEV_LABEL_SIZE as u64 - 1);
    if aligned < VDEV_MIN_LABELS_DEVICE_SIZE {
        return Err(ZfsError::DeviceTooSmall {
            device_size,
            min_size: VDEV_MIN_LABELS_DEVICE_SIZE,
        });
    }
    Ok(aligned)
}

/// Compute the physical byte offset on disk for `(label_index, inner_offset)`,
/// matching OpenZFS `vdev_label_offset(psize, l, offset)`.
pub const fn vdev_label_offset(
    aligned_psize: u64,
    label_index: usize,
    inner_offset: u64,
) -> Result<u64, ZfsError> {
    if label_index >= VDEV_LABELS {
        return Err(ZfsError::InvalidLabelIndex(label_index));
    }
    if inner_offset >= VDEV_LABEL_SIZE as u64 {
        return Err(ZfsError::OutOfBounds {
            offset: inner_offset,
            len: 0,
            device_size: VDEV_LABEL_SIZE as u64,
        });
    }
    if aligned_psize < VDEV_MIN_LABELS_DEVICE_SIZE
        || (aligned_psize & (VDEV_LABEL_SIZE as u64 - 1)) != 0
    {
        return Err(ZfsError::DeviceTooSmall {
            device_size: aligned_psize,
            min_size: VDEV_MIN_LABELS_DEVICE_SIZE,
        });
    }

    let label_base = if label_index < VDEV_LABELS / 2 {
        (label_index as u64) * (VDEV_LABEL_SIZE as u64)
    } else {
        aligned_psize - ((VDEV_LABELS - label_index) as u64) * (VDEV_LABEL_SIZE as u64)
    };
    Ok(label_base + inner_offset)
}

/// Return the four 256 KiB vdev label base offsets `[L0, L1, L2, L3]`.
pub const fn vdev_label_bases(device_size: u64) -> Result<[u64; VDEV_LABELS], ZfsError> {
    let aligned = match aligned_vdev_size(device_size) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok([
        0,
        VDEV_LABEL_SIZE as u64,
        aligned - 2 * (VDEV_LABEL_SIZE as u64),
        aligned - (VDEV_LABEL_SIZE as u64),
    ])
}

/// A verified and decoded vdev label (`vl_vdev_phys`).
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedVdevLabel {
    pub label_index: usize,
    pub phys_offset: u64,
    pub endian: Endianness,
    pub eck: ZioEck,
    pub raw_nvlist: NvList,
    pub config: VdevLabelConfig,
}

/// Read, checksum-verify, and decode `vl_vdev_phys` for a single label `0..4`.
pub fn read_vdev_label<D: BlockDevice>(
    dev: &D,
    label_index: usize,
) -> Result<ParsedVdevLabel, ZfsError> {
    let aligned = aligned_vdev_size(dev.size())?;
    let phys_offset = vdev_label_offset(aligned, label_index, VDEV_PHYS_OFFSET as u64)?;

    let mut phys_buf = vec![0u8; VDEV_PHYS_SIZE];
    dev.read_at(phys_offset, &mut phys_buf)?;

    let (eck, endian) = verify_label_eck(&phys_buf, phys_offset)?;
    let (raw_nvlist, _consumed) = decode_xdr_nvlist(&phys_buf[..VDEV_PHYS_NVLIST_SIZE])?;
    let config = VdevLabelConfig::from_nvlist(&raw_nvlist)?;

    Ok(ParsedVdevLabel {
        label_index,
        phys_offset,
        endian,
        eck,
        raw_nvlist,
        config,
    })
}

/// Format a 112 KiB `vdev_phys_t` block from an [`NvList`] with a valid `zio_eck_t`
/// checksum for `phys_offset`.
pub fn format_vdev_phys(
    nvl: &NvList,
    phys_offset: u64,
    endian: Endianness,
) -> Result<alloc::vec::Vec<u8>, ZfsError> {
    let encoded = encode_xdr_nvlist(nvl);
    if encoded.len() > VDEV_PHYS_NVLIST_SIZE {
        return Err(ZfsError::InvalidBufferLength {
            expected: VDEV_PHYS_NVLIST_SIZE,
            actual: encoded.len(),
        });
    }
    let mut phys_buf = vec![0u8; VDEV_PHYS_SIZE];
    phys_buf[..encoded.len()].copy_from_slice(&encoded);
    stamp_label_eck(&mut phys_buf, phys_offset, endian)?;
    Ok(phys_buf)
}

/// Diagnostics collected while scanning the uberblock rings across L0..L3.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UberblockScanStats {
    pub ub_shift: u32,
    pub slots_per_label: usize,
    pub total_slots_scanned: usize,
    pub valid_uberblocks: usize,
    pub corrupted_slots: usize,
    pub empty_slots: usize,
}

/// Full result of probing a single ZFS leaf vdev (all 4 labels + uberblock election).
#[derive(Debug, Clone, PartialEq)]
pub struct VdevProbe {
    pub aligned_psize: u64,
    pub label_results: [Result<ParsedVdevLabel, ZfsError>; VDEV_LABELS],
    /// Index (`0..4`) of the highest-TXG valid label configuration.
    pub best_label_index: usize,
    pub ashift: u64,
    pub scan_stats: UberblockScanStats,
    pub active_uberblock: ElectedUberblock,
}

impl VdevProbe {
    /// Return a reference to the selected best valid [`ParsedVdevLabel`].
    #[must_use]
    pub fn best_label(&self) -> &ParsedVdevLabel {
        // `probe_vdev` guarantees `label_results[best_label_index]` is `Ok`.
        match &self.label_results[self.best_label_index] {
            Ok(lbl) => lbl,
            Err(_) => unreachable!("best_label_index always refers to an Ok label"),
        }
    }

    /// Number of valid labels (`0..=4`) that passed `zio_eck_t` and XDR nvlist verification.
    #[must_use]
    pub fn valid_label_count(&self) -> usize {
        self.label_results.iter().filter(|r| r.is_ok()).count()
    }
}

/// Scan all 4 uberblock rings (L0..L3) using `ashift`-scaled slot sizing and elect
/// the highest-TXG valid uberblock (optionally capped by `max_txg`).
pub fn scan_and_elect_uberblock<D: BlockDevice>(
    dev: &D,
    ashift: u64,
    max_txg: Option<u64>,
) -> Result<(ElectedUberblock, UberblockScanStats), ZfsError> {
    if !(9..=16).contains(&ashift) {
        return Err(ZfsError::InvalidAshift(ashift));
    }

    let aligned = aligned_vdev_size(dev.size())?;
    let ub_shift = uberblock_shift_for_ashift(ashift);
    let ub_size = uberblock_size_for_ashift(ashift);
    let ub_count = uberblock_count_for_ashift(ashift);

    let mut stats = UberblockScanStats {
        ub_shift,
        slots_per_label: ub_count,
        total_slots_scanned: 0,
        valid_uberblocks: 0,
        corrupted_slots: 0,
        empty_slots: 0,
    };

    let mut ring_buf = vec![0u8; VDEV_UBERBLOCK_RING];
    let mut best: Option<ElectedUberblock> = None;

    for label_index in 0..VDEV_LABELS {
        let ring_offset =
            vdev_label_offset(aligned, label_index, VDEV_UBERBLOCK_RING_OFFSET as u64)?;
        if dev.read_at(ring_offset, &mut ring_buf).is_err() {
            stats.corrupted_slots += ub_count;
            stats.total_slots_scanned += ub_count;
            continue;
        }

        for slot_index in 0..ub_count {
            stats.total_slots_scanned += 1;
            let start = slot_index * ub_size;
            let slot = &ring_buf[start..start + ub_size];
            let slot_phys_offset = ring_offset + (start as u64);

            // Fast-path all-zero unused slot detection.
            if slot.iter().all(|&b| b == 0) {
                stats.empty_slots += 1;
                continue;
            }

            match Uberblock::parse_and_verify_slot(slot, slot_phys_offset) {
                Ok((ub, _eck, endian)) => {
                    stats.valid_uberblocks += 1;
                    if let Some(cap) = max_txg
                        && ub.txg > cap
                    {
                        continue;
                    }
                    let candidate = ElectedUberblock {
                        label_index,
                        slot_index,
                        physical_offset: slot_phys_offset,
                        endian,
                        uberblock: ub,
                    };
                    match best {
                        None => best = Some(candidate),
                        Some(curr)
                            if compare_uberblocks(&candidate.uberblock, &curr.uberblock)
                                == core::cmp::Ordering::Greater =>
                        {
                            best = Some(candidate);
                        }
                        _ => {}
                    }
                }
                Err(ZfsError::EmptyUberblock) => {
                    stats.empty_slots += 1;
                }
                Err(_) => {
                    stats.corrupted_slots += 1;
                }
            }
        }
    }

    let elected = best.ok_or(ZfsError::NoValidUberblock)?;
    Ok((elected, stats))
}

/// Probe a ZFS leaf vdev: verify all 4 labels (L0..L3), decode the highest-TXG
/// valid label config, scan the `ashift`-scaled uberblock rings across all 4 labels,
/// and elect the active highest-TXG uberblock.
pub fn probe_vdev<D: BlockDevice>(dev: &D) -> Result<VdevProbe, ZfsError> {
    probe_vdev_with_max_txg(dev, None)
}

/// Like [`probe_vdev`], with an optional upper TXG bound for uberblock election.
pub fn probe_vdev_with_max_txg<D: BlockDevice>(
    dev: &D,
    max_txg: Option<u64>,
) -> Result<VdevProbe, ZfsError> {
    let aligned_psize = aligned_vdev_size(dev.size())?;

    let l0 = read_vdev_label(dev, 0);
    let l1 = read_vdev_label(dev, 1);
    let l2 = read_vdev_label(dev, 2);
    let l3 = read_vdev_label(dev, 3);
    let label_results = [l0, l1, l2, l3];

    let mut best_label_index: Option<usize> = None;
    let mut best_label_txg: u64 = 0;

    for (idx, res) in label_results.iter().enumerate() {
        if let Ok(lbl) = res
            && (best_label_index.is_none() || lbl.config.txg >= best_label_txg)
        {
            best_label_index = Some(idx);
            best_label_txg = lbl.config.txg;
        }
    }

    let best_label_index = best_label_index.ok_or(ZfsError::NoValidLabel)?;
    let ashift = match &label_results[best_label_index] {
        Ok(lbl) => lbl.config.ashift().unwrap_or(12),
        Err(_) => unreachable!(),
    };

    let (active_uberblock, scan_stats) = scan_and_elect_uberblock(dev, ashift, max_txg)?;

    Ok(VdevProbe {
        aligned_psize,
        label_results,
        best_label_index,
        ashift,
        scan_stats,
        active_uberblock,
    })
}
