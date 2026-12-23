//! Pure-safe power, thermal, and cache-partitioning oracle for Elysian Realm
//! (`DAB-531`, `DAB-532`, `DAB-330`).

#[cfg(kani)]
mod kani_proofs;

/// Maximum valid Intel/AMD MBA bandwidth throttle percentage.
pub const MAX_MBA_DELAY_PCT: u8 = 90;
/// Maximum supported L3 CAT way count.
pub const MAX_CAT_WAYS: u8 = 32;
/// Fixed-point permille scale denominator.
pub const PERMILLE_SCALE: u64 = 1000;

/// Unified validation error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleError {
    /// Invalid HWP performance request ordering.
    InvalidHwpRequest,
    /// Malformed or truncated HFI header buffer.
    MalformedHfiHeader,
    /// Non-monotonic HFI sequence number.
    NonMonotonicHfiSeq,
    /// Unsupported HFI class count.
    InvalidHfiClassCount,
    /// Invalid SCMI v3.x performance domain bounds.
    InvalidScmiDomain,
    /// Zero or overflowing AMU reference cycle denominator.
    InvalidAmuSample,
    /// No eligible EAS CPU candidate remained within capacity.
    NoEligibleEasCpu,
    /// Non-contiguous or zero L3 CAT way bitmask.
    InvalidCatBitmask,
    /// CAT bitmask exceeds platform way count.
    CatMaskOutOfRange,
    /// MBA delay percentage exceeds safe limit (`MAX_MBA_DELAY_PCT`).
    InvalidMbaDelay(u8),
    /// CLOS index out of allocator capacity.
    ClosOutOfRange(usize),
    /// CLOS slot is already allocated.
    ClosAlreadyAllocated(usize),
    /// CLOS slot is not allocated.
    ClosNotAllocated(usize),
}

// ---------------------------------------------------------------------------
// 1. Intel HWP / ITMT / Thread Director HFI (`DAB-531`)
// ---------------------------------------------------------------------------

/// Intel Hardware P-state (HWP) request register model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwpRequest {
    /// Minimum performance level (0..=255).
    pub min_perf: u8,
    /// Maximum performance level (0..=255).
    pub max_perf: u8,
    /// Desired performance level (0 = autonomous, else within `min..=max`).
    pub desired_perf: u8,
    /// Energy Performance Preference (0 = perf, 255 = efficiency).
    pub epp: u8,
}

/// Validate an HWP performance request.
pub const fn validate_hwp_request(req: HwpRequest) -> Result<(), OracleError> {
    if req.min_perf == 0 || req.min_perf > req.max_perf {
        return Err(OracleError::InvalidHwpRequest);
    }
    if req.desired_perf != 0 && (req.desired_perf < req.min_perf || req.desired_perf > req.max_perf)
    {
        return Err(OracleError::InvalidHwpRequest);
    }
    Ok(())
}

/// Parsed Intel Thread Director HFI thermal-IRQ header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfiThermalHeader {
    /// Hardware timestamp counter snapshot.
    pub timestamp: u64,
    /// Monotonic update sequence number.
    pub seq: u32,
    /// Number of hardware workload classes in table (1..=8).
    pub num_classes: u8,
    /// Thermal throttling active flag.
    pub thermal_throttle: bool,
}

/// Parse a 16-byte little-endian HFI header and verify monotonic sequence.
pub fn parse_hfi_header(
    buf: &[u8],
    last_seq: Option<u32>,
) -> Result<HfiThermalHeader, OracleError> {
    if buf.len() < 16 {
        return Err(OracleError::MalformedHfiHeader);
    }
    let timestamp = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let seq = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let num_classes = buf[12];
    let flags = buf[13];
    if num_classes == 0 || num_classes > 8 {
        return Err(OracleError::InvalidHfiClassCount);
    }
    if let Some(prev) = last_seq
        && seq <= prev
    {
        return Err(OracleError::NonMonotonicHfiSeq);
    }
    Ok(HfiThermalHeader {
        timestamp,
        seq,
        num_classes,
        thermal_throttle: (flags & 0x01) != 0,
    })
}

/// Thread Director / ITMT capability row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HfiCapabilityRow {
    /// Performance capability score.
    pub perf_cap: u8,
    /// Efficiency capability score.
    pub eff_cap: u8,
    /// Preferred ITMT ranking (higher = favored).
    pub itmt_priority: u8,
}

/// Select the preferred CPU index using ITMT priority, then perf/eff capability.
pub fn select_itmt_cpu(rows: &[HfiCapabilityRow]) -> Option<usize> {
    let mut best: Option<(usize, HfiCapabilityRow)> = None;
    let mut i = 0;
    while i < rows.len() {
        let r = rows[i];
        let replace = match best {
            None => true,
            Some((_, b)) => {
                (r.itmt_priority, r.perf_cap, r.eff_cap) > (b.itmt_priority, b.perf_cap, b.eff_cap)
            }
        };
        if replace {
            best = Some((i, r));
        }
        i += 1;
    }
    best.map(|(idx, _)| idx)
}

// ---------------------------------------------------------------------------
// 2. ARM64 / Apple Silicon SCMI v3.x / CPPC / AMU FIE + EAS (`DAB-532`)
// ---------------------------------------------------------------------------

/// SCMI v3.x / CPPC performance domain descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScmiPerfDomain {
    /// Firmware domain identifier.
    pub domain_id: u16,
    /// Minimum performance level.
    pub min_level: u32,
    /// Sustained performance level.
    pub sustained_level: u32,
    /// Maximum (boost) performance level.
    pub max_level: u32,
}

/// Validate SCMI performance domain ordering invariants.
pub const fn validate_scmi_domain(dom: ScmiPerfDomain) -> Result<(), OracleError> {
    if dom.min_level == 0
        || dom.min_level > dom.sustained_level
        || dom.sustained_level > dom.max_level
    {
        return Err(OracleError::InvalidScmiDomain);
    }
    Ok(())
}

/// ARM Activity Monitors Unit (AMU) frequency-invariant utilization sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmuFieSample {
    /// Core active cycle delta.
    pub core_cycles: u64,
    /// Constant reference counter delta.
    pub const_cycles: u64,
    /// Architecture nominal scale (1..=1024).
    pub arch_scale: u64,
}

/// Compute clamped frequency-invariant utilization in permille (`0..=1000`).
pub fn compute_amu_util_permille(sample: AmuFieSample) -> Result<u16, OracleError> {
    if sample.const_cycles == 0 || sample.arch_scale == 0 || sample.arch_scale > 1024 {
        return Err(OracleError::InvalidAmuSample);
    }
    let num = sample
        .core_cycles
        .checked_mul(sample.arch_scale)
        .ok_or(OracleError::InvalidAmuSample)?;
    let scaled = num / sample.const_cycles;
    let clamped = if scaled > PERMILLE_SCALE {
        PERMILLE_SCALE
    } else {
        scaled
    };
    Ok(clamped as u16)
}

/// Energy-Aware Scheduling (EAS) CPU placement candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EasCandidate {
    /// Logical CPU identifier.
    pub cpu_id: u16,
    /// Projected utilization after task placement.
    pub util_after: u32,
    /// Normalized CPU capacity.
    pub capacity: u32,
    /// Estimated energy delta in milliwatts.
    pub energy_delta_mw: u32,
}

/// Choose the lowest-energy CPU that remains within capacity (tie-break: lowest `cpu_id`).
pub fn select_eas_cpu(candidates: &[EasCandidate]) -> Result<u16, OracleError> {
    let mut best: Option<EasCandidate> = None;
    let mut i = 0;
    while i < candidates.len() {
        let c = candidates[i];
        if c.capacity > 0 && c.util_after <= c.capacity {
            let replace = match best {
                None => true,
                Some(b) => (c.energy_delta_mw, c.cpu_id) < (b.energy_delta_mw, b.cpu_id),
            };
            if replace {
                best = Some(c);
            }
        }
        i += 1;
    }
    best.map(|c| c.cpu_id).ok_or(OracleError::NoEligibleEasCpu)
}

// ---------------------------------------------------------------------------
// 3. AMD Zen 5 L3 CAT/CDP + MBA (`DAB-330`)
// ---------------------------------------------------------------------------

/// Verify `mask` is non-zero, fits within `max_ways`, and consists of a single
/// contiguous run of set bits (required by hardware L3 CAT/CDP MSRs).
pub const fn is_contiguous_bitmask(mask: u32, max_ways: u8) -> bool {
    if mask == 0 || max_ways == 0 || max_ways > MAX_CAT_WAYS {
        return false;
    }
    if max_ways < 32 && (mask >> max_ways) != 0 {
        return false;
    }
    // Shift out trailing zeros; remaining value must be 2^k - 1.
    let shifted = mask >> mask.trailing_zeros();
    shifted.wrapping_add(1) & shifted == 0
}

/// Single L3 CAT/CDP + MBA Class of Service (CLOS) allocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosAllocation {
    /// Active flag.
    pub active: bool,
    /// Data cache way bitmask.
    pub data_mask: u32,
    /// Code/instruction cache way bitmask (equals `data_mask` when CDP is off).
    pub code_mask: u32,
    /// Memory Bandwidth Allocation throttle delay percentage (`0..=90`).
    pub mba_delay_pct: u8,
}

impl ClosAllocation {
    /// Inactive empty slot constant.
    pub const EMPTY: Self = Self {
        active: false,
        data_mask: 0,
        code_mask: 0,
        mba_delay_pct: 0,
    };
}

/// Fixed-capacity AMD Zen 5 L3 CAT/CDP + MBA allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatAllocator<const MAX_CLOS: usize, const MAX_WAYS: u8> {
    slots: [ClosAllocation; MAX_CLOS],
}

impl<const MAX_CLOS: usize, const MAX_WAYS: u8> Default for CatAllocator<MAX_CLOS, MAX_WAYS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_CLOS: usize, const MAX_WAYS: u8> CatAllocator<MAX_CLOS, MAX_WAYS> {
    /// Create an empty allocator with all CLOS slots inactive.
    pub const fn new() -> Self {
        Self {
            slots: [ClosAllocation::EMPTY; MAX_CLOS],
        }
    }

    /// Allocate a CLOS entry after enforcing contiguous bitmasks and MBA bounds.
    pub fn allocate(
        &mut self,
        clos_id: usize,
        data_mask: u32,
        code_mask: u32,
        mba_delay_pct: u8,
    ) -> Result<(), OracleError> {
        if clos_id >= MAX_CLOS {
            return Err(OracleError::ClosOutOfRange(clos_id));
        }
        if self.slots[clos_id].active {
            return Err(OracleError::ClosAlreadyAllocated(clos_id));
        }
        if MAX_WAYS == 0 || MAX_WAYS > MAX_CAT_WAYS {
            return Err(OracleError::CatMaskOutOfRange);
        }
        if !is_contiguous_bitmask(data_mask, MAX_WAYS)
            || !is_contiguous_bitmask(code_mask, MAX_WAYS)
        {
            return Err(OracleError::InvalidCatBitmask);
        }
        if mba_delay_pct > MAX_MBA_DELAY_PCT {
            return Err(OracleError::InvalidMbaDelay(mba_delay_pct));
        }
        self.slots[clos_id] = ClosAllocation {
            active: true,
            data_mask,
            code_mask,
            mba_delay_pct,
        };
        Ok(())
    }

    /// Release an active CLOS slot.
    pub fn release(&mut self, clos_id: usize) -> Result<(), OracleError> {
        if clos_id >= MAX_CLOS {
            return Err(OracleError::ClosOutOfRange(clos_id));
        }
        if !self.slots[clos_id].active {
            return Err(OracleError::ClosNotAllocated(clos_id));
        }
        self.slots[clos_id] = ClosAllocation::EMPTY;
        Ok(())
    }

    /// Return the bitwise union of all active data and code masks.
    pub fn active_union_mask(&self) -> u32 {
        let mut union = 0u32;
        let mut i = 0;
        while i < MAX_CLOS {
            if self.slots[i].active {
                union |= self.slots[i].data_mask | self.slots[i].code_mask;
            }
            i += 1;
        }
        union
    }

    /// Return number of currently allocated CLOS slots.
    pub fn active_count(&self) -> usize {
        let mut count = 0usize;
        let mut i = 0;
        while i < MAX_CLOS {
            if self.slots[i].active {
                count += 1;
            }
            i += 1;
        }
        count
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    use super::*;

    #[test]
    fn hwp_and_hfi_positive_and_negative() {
        assert_eq!(
            validate_hwp_request(HwpRequest {
                min_perf: 10,
                max_perf: 100,
                desired_perf: 0,
                epp: 128,
            }),
            Ok(())
        );
        assert_eq!(
            validate_hwp_request(HwpRequest {
                min_perf: 80,
                max_perf: 50,
                desired_perf: 0,
                epp: 0,
            }),
            Err(OracleError::InvalidHwpRequest)
        );
        let mut raw = [0u8; 16];
        raw[0..8].copy_from_slice(&42u64.to_le_bytes());
        raw[8..12].copy_from_slice(&7u32.to_le_bytes());
        raw[12] = 4;
        raw[13] = 1;
        let hdr = parse_hfi_header(&raw, Some(6)).expect("valid hdr");
        assert_eq!(hdr.timestamp, 42);
        assert_eq!(hdr.seq, 7);
        assert!(hdr.thermal_throttle);
        assert_eq!(
            parse_hfi_header(&raw, Some(7)),
            Err(OracleError::NonMonotonicHfiSeq)
        );
        assert_eq!(
            parse_hfi_header(&raw[..8], None),
            Err(OracleError::MalformedHfiHeader)
        );
        let rows = [
            HfiCapabilityRow {
                perf_cap: 100,
                eff_cap: 50,
                itmt_priority: 1,
            },
            HfiCapabilityRow {
                perf_cap: 90,
                eff_cap: 80,
                itmt_priority: 3,
            },
        ];
        assert_eq!(select_itmt_cpu(&rows), Some(1));
    }

    #[test]
    fn scmi_amu_and_eas_positive_and_negative() {
        assert_eq!(
            validate_scmi_domain(ScmiPerfDomain {
                domain_id: 0,
                min_level: 100,
                sustained_level: 400,
                max_level: 500,
            }),
            Ok(())
        );
        assert_eq!(
            validate_scmi_domain(ScmiPerfDomain {
                domain_id: 0,
                min_level: 500,
                sustained_level: 400,
                max_level: 600,
            }),
            Err(OracleError::InvalidScmiDomain)
        );
        assert_eq!(
            compute_amu_util_permille(AmuFieSample {
                core_cycles: 500,
                const_cycles: 1000,
                arch_scale: 1000,
            }),
            Ok(500)
        );
        assert_eq!(
            compute_amu_util_permille(AmuFieSample {
                core_cycles: 10,
                const_cycles: 0,
                arch_scale: 1000,
            }),
            Err(OracleError::InvalidAmuSample)
        );
        let cands = [
            EasCandidate {
                cpu_id: 0,
                util_after: 900,
                capacity: 800,
                energy_delta_mw: 10,
            },
            EasCandidate {
                cpu_id: 4,
                util_after: 300,
                capacity: 500,
                energy_delta_mw: 25,
            },
            EasCandidate {
                cpu_id: 2,
                util_after: 300,
                capacity: 500,
                energy_delta_mw: 25,
            },
        ];
        assert_eq!(select_eas_cpu(&cands), Ok(2));
    }

    #[test]
    fn cat_cdp_mba_allocator_enforces_contiguous_masks() {
        assert!(is_contiguous_bitmask(0b0011_1100, 16));
        assert!(!is_contiguous_bitmask(0b0010_1100, 16));
        assert!(!is_contiguous_bitmask(0, 16));
        assert!(!is_contiguous_bitmask(1 << 16, 16));

        let mut alloc: CatAllocator<8, 16> = CatAllocator::new();
        assert_eq!(alloc.allocate(0, 0x00ff, 0x000f, 30), Ok(()));
        assert_eq!(alloc.active_count(), 1);
        assert_eq!(alloc.active_union_mask(), 0x00ff);
        assert_eq!(
            alloc.allocate(0, 0x00ff, 0x00ff, 10),
            Err(OracleError::ClosAlreadyAllocated(0))
        );
        assert_eq!(
            alloc.allocate(1, 0b1010, 0b1010, 10),
            Err(OracleError::InvalidCatBitmask)
        );
        assert_eq!(
            alloc.allocate(1, 0x0f00, 0x0f00, 95),
            Err(OracleError::InvalidMbaDelay(95))
        );
        assert_eq!(alloc.release(0), Ok(()));
        assert_eq!(alloc.active_count(), 0);
        assert_eq!(alloc.release(0), Err(OracleError::ClosNotAllocated(0)));
    }
}

#[cfg(all(test, loom))]
mod loom_tests;
