//! AArch64 hardware CFI and memory-tagging policy (`DAB-314`).
//!
//! Pure-safe `#![no_std]` models and validators for:
//! - **Pointer Authentication (`PAuth` / `PAC`)**: key-set descriptors,
//!   `SCTLR_EL1.En{IA,IB,DA,DB}` gating, `TBI` / `VA_BITS` tag masks, and
//!   fail-closed sign/authenticate checks.
//! - **Branch Target Identification (`BTI`)**: exact Armv8.5-A `PSTATE.BTYPE`
//!   transition matrix, landing-pad instruction decoding (`BTI`, `BTI c`,
//!   `BTI j`, `BTI jc`, `PACIASP`, `PACIBSP`), and guarded-page (`GP`) PTE bit.
//! - **Memory Tagging Extension (`MTE`)**: 4-bit logical/allocation tags,
//!   `GCR_EL1.Exclude` tag generation, `SCTLR_EL1.TCF`/`TCF0` fault modes, and
//!   a bounded granule tag table with atomic fault accounting.
//!
//! Zero `unsafe`; all hardware MSR reads/writes live outside this module.

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

/// `SCTLR_EL1` bit 30: Enable pointer authentication for instruction key `B` (`EnIB`).
pub const SCTLR_EL1_EN_IB: u64 = 1 << 30;
/// `SCTLR_EL1` bit 31: Enable pointer authentication for instruction key `A` (`EnIA`).
pub const SCTLR_EL1_EN_IA: u64 = 1 << 31;
/// `SCTLR_EL1` bit 27: Enable pointer authentication for data key `A` (`EnDA`).
pub const SCTLR_EL1_EN_DA: u64 = 1 << 27;
/// `SCTLR_EL1` bit 13: Enable pointer authentication for data key `B` (`EnDB`).
pub const SCTLR_EL1_EN_DB: u64 = 1 << 13;

/// Armv8.5-A stage-1 executable PTE bit 50: Guarded Page (`GP`) for `BTI`.
pub const ARM64_PTE_GP: u64 = 1 << 50;

/// Encoding of `BTI` (accepts `BTYPE == 0` only).
pub const INSN_BTI: u32 = 0xD503_241F;
/// Encoding of `BTI c` (accepts indirect calls via `BLR` and `BR x16`/`x17`).
pub const INSN_BTI_C: u32 = 0xD503_245F;
/// Encoding of `BTI j` (accepts indirect jumps).
pub const INSN_BTI_J: u32 = 0xD503_249F;
/// Encoding of `BTI jc` (accepts both indirect calls and indirect jumps).
pub const INSN_BTI_JC: u32 = 0xD503_24DF;
/// Encoding of `PACIASP` (implicit `BTI c` landing pad).
pub const INSN_PACIASP: u32 = 0xD503_233F;
/// Encoding of `PACIBSP` (implicit `BTI c` landing pad).
pub const INSN_PACIBSP: u32 = 0xD503_237F;

/// `MTE` allocation-tag granule size in bytes (16 B per Armv8.5-A).
pub const MTE_GRANULE_SIZE: usize = 16;
/// Bit shift of the 4-bit logical `MTE` tag inside a 64-bit tagged VA (`[59:56]`).
pub const MTE_TAG_SHIFT: u32 = 56;
/// Mask for a 4-bit `MTE` logical/allocation tag (`0..=15`).
pub const MTE_TAG_MASK: u8 = 0x0F;
/// Number of distinct 4-bit `MTE` tag values.
pub const MTE_TAG_COUNT: u8 = 16;

/// `SCTLR_EL1.TCF0` shift (EL0 tag-check fault mode, bits `[39:38]`).
pub const SCTLR_EL1_TCF0_SHIFT: u32 = 38;
/// `SCTLR_EL1.TCF` shift (EL1 tag-check fault mode, bits `[41:40]`).
pub const SCTLR_EL1_TCF_SHIFT: u32 = 40;

/// Errors returned by ARM64 PAC, BTI, and MTE validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CfiMteError {
    /// Unsupported virtual-address width for PAC tagging (must be 39, 48, or 52).
    InvalidVaBits,
    /// Pointer authentication key material is disabled in `SCTLR_EL1`.
    PacKeyDisabled,
    /// Pointer authentication key entropy is zero (uninitialized context key).
    PacKeyZeroEntropy,
    /// Pointer authentication tag verification failed (fail-closed trap).
    PacAuthFailure,
    /// Indirect branch landed on a non-matching instruction inside a `GP` page.
    BtiViolation {
        /// Branch type in `PSTATE.BTYPE`.
        btype: Btype,
        /// Instruction word observed at the target address.
        insn: u32,
    },
    /// Executable page lacks the mandatory `GP` bit under strict BTI policy.
    MissingGuardedPageBit,
    /// `GCR_EL1.Exclude` excludes all 16 MTE tag values (`0xFFFF`).
    MteAllTagsExcluded,
    /// Access address or range overflows or falls outside the tag table.
    MteOutOfBounds,
    /// MTE logical tag does not match the granule's allocation tag.
    MteTagMismatch {
        /// Logical tag carried in VA bits `[59:56]`.
        logical_tag: u8,
        /// Allocation tag recorded for the faulting 16-byte granule.
        alloc_tag: u8,
        /// Byte index of the faulting granule within the table.
        granule: usize,
        /// Active fault delivery mode (`Sync`, `Async`, or `Asymm`).
        mode: MteFaultMode,
    },
}

/// Which of the 5 Armv8.3-A `PAuth` key registers is selected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacKeyKind {
    /// Instruction key A (`APIAKey_EL1`).
    Apia,
    /// Instruction key B (`APIBKey_EL1`).
    Apib,
    /// Data key A (`APDAKey_EL1`).
    Apda,
    /// Data key B (`APDBKey_EL1`).
    Apdb,
    /// Generic authentication key A (`APGAKey_EL1`).
    Apga,
}

/// Per-context `PAuth` key descriptor (identifiers/digested key words, no raw secrets logged).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacKeySet {
    /// 64-bit truncated key word for `APIA`.
    pub apia: u64,
    /// 64-bit truncated key word for `APIB`.
    pub apib: u64,
    /// 64-bit truncated key word for `APDA`.
    pub apda: u64,
    /// 64-bit truncated key word for `APDB`.
    pub apdb: u64,
    /// 64-bit truncated key word for `APGA`.
    pub apga: u64,
    /// Monotonic context key generation.
    pub generation: u64,
}

impl PacKeySet {
    /// Constructs a validated key set, rejecting any zero key word.
    pub const fn new(
        apia: u64,
        apib: u64,
        apda: u64,
        apdb: u64,
        apga: u64,
        generation: u64,
    ) -> Result<Self, CfiMteError> {
        if apia == 0 || apib == 0 || apda == 0 || apdb == 0 || apga == 0 {
            return Err(CfiMteError::PacKeyZeroEntropy);
        }
        Ok(Self {
            apia,
            apib,
            apda,
            apdb,
            apga,
            generation,
        })
    }

    /// Returns the key word for `kind`.
    #[inline]
    pub const fn key_word(&self, kind: PacKeyKind) -> u64 {
        match kind {
            PacKeyKind::Apia => self.apia,
            PacKeyKind::Apib => self.apib,
            PacKeyKind::Apda => self.apda,
            PacKeyKind::Apdb => self.apdb,
            PacKeyKind::Apga => self.apga,
        }
    }

    /// Zeroizes all key words when destroying a context.
    pub fn zeroize(&mut self) {
        self.apia = 0;
        self.apib = 0;
        self.apda = 0;
        self.apdb = 0;
        self.apga = 0;
    }

    /// Checks whether `kind` is enabled by the given `SCTLR_EL1` value.
    #[inline]
    pub const fn key_enabled(sctlr_el1: u64, kind: PacKeyKind) -> bool {
        match kind {
            PacKeyKind::Apia => (sctlr_el1 & SCTLR_EL1_EN_IA) != 0,
            PacKeyKind::Apib => (sctlr_el1 & SCTLR_EL1_EN_IB) != 0,
            PacKeyKind::Apda => (sctlr_el1 & SCTLR_EL1_EN_DA) != 0,
            PacKeyKind::Apdb => (sctlr_el1 & SCTLR_EL1_EN_DB) != 0,
            PacKeyKind::Apga => true,
        }
    }
}

/// Virtual-address layout governing which upper bits carry a `PAC` signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacTagConfig {
    /// Active virtual-address width (`39`, `48`, or `52`).
    pub va_bits: u8,
    /// `true` when Top Byte Ignore (`TCR_EL1.TBI*`) reserves bits `[63:56]`.
    pub tbi: bool,
}

impl PacTagConfig {
    /// Creates a validated `PAC` tag layout configuration.
    pub const fn new(va_bits: u8, tbi: bool) -> Result<Self, CfiMteError> {
        if !matches!(va_bits, 39 | 48 | 52) {
            return Err(CfiMteError::InvalidVaBits);
        }
        Ok(Self { va_bits, tbi })
    }

    /// Bitmask of bits available for the `PAC` field inside a 64-bit pointer.
    #[inline]
    pub const fn pac_mask(&self) -> u64 {
        let top_excl = if self.tbi { 56u32 } else { 64u32 };
        let low = self.va_bits as u32;
        if top_excl <= low {
            return 0;
        }
        let width = top_excl - low;
        if width >= 64 {
            u64::MAX
        } else {
            ((1u64 << width) - 1) << low
        }
    }

    /// Strips `PAC` bits from `ptr`, restoring sign-extension of bit `va_bits - 1`.
    #[inline]
    pub const fn strip_pac(&self, ptr: u64) -> u64 {
        let addr_mask = (1u64 << (self.va_bits as u32)) - 1;
        let canonical = ptr & addr_mask;
        let sign_bit = 1u64 << ((self.va_bits as u32) - 1);
        let top_preserve = if self.tbi {
            ptr & 0xFF00_0000_0000_0000
        } else {
            0
        };
        if (canonical & sign_bit) != 0 {
            let ext = !addr_mask
                & if self.tbi {
                    0x00FF_FFFF_FFFF_FFFF
                } else {
                    u64::MAX
                };
            canonical | ext | top_preserve
        } else {
            canonical | top_preserve
        }
    }

    /// Deterministic model `PAC` tag mixer (NOT cryptographic QARMA; for policy &
    /// state-machine testing/verification).
    #[inline]
    const fn compute_model_pac(&self, canonical_ptr: u64, modifier: u64, key_word: u64) -> u64 {
        let mixed = canonical_ptr.wrapping_mul(0x9E37_79B9_7F4A_7C15)
            ^ modifier.rotate_left(17).wrapping_mul(0xBF58_476D_1CE4_E5B9)
            ^ key_word.rotate_right(11);
        mixed & self.pac_mask()
    }

    /// Signs `ptr` with `kind` and `modifier`, failing closed if the key is disabled or zero.
    pub const fn sign_ptr_model(
        &self,
        keys: &PacKeySet,
        sctlr_el1: u64,
        kind: PacKeyKind,
        ptr: u64,
        modifier: u64,
    ) -> Result<u64, CfiMteError> {
        if !PacKeySet::key_enabled(sctlr_el1, kind) {
            return Err(CfiMteError::PacKeyDisabled);
        }
        let key = keys.key_word(kind);
        if key == 0 {
            return Err(CfiMteError::PacKeyZeroEntropy);
        }
        let stripped = self.strip_pac(ptr);
        let pac = self.compute_model_pac(stripped, modifier, key);
        Ok((stripped & !self.pac_mask()) | pac)
    }

    /// Authenticates `signed_ptr` with `kind` and `modifier`, returning the stripped
    /// canonical pointer on match or [`CfiMteError::PacAuthFailure`] on any mismatch.
    pub const fn auth_ptr_model(
        &self,
        keys: &PacKeySet,
        sctlr_el1: u64,
        kind: PacKeyKind,
        signed_ptr: u64,
        modifier: u64,
    ) -> Result<u64, CfiMteError> {
        if !PacKeySet::key_enabled(sctlr_el1, kind) {
            return Err(CfiMteError::PacKeyDisabled);
        }
        let key = keys.key_word(kind);
        if key == 0 {
            return Err(CfiMteError::PacKeyZeroEntropy);
        }
        let stripped = self.strip_pac(signed_ptr);
        let expected_pac = self.compute_model_pac(stripped, modifier, key);
        let observed_pac = signed_ptr & self.pac_mask();
        if observed_pac != expected_pac {
            return Err(CfiMteError::PacAuthFailure);
        }
        Ok(stripped)
    }
}

/// Armv8.5-A `PSTATE.BTYPE` indirect-branch type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Btype {
    /// `0b00`: No active indirect branch expectation.
    None = 0,
    /// `0b01`: Indirect jump via `x16`/`x17` (accepts `BTI j`, `BTI jc`).
    IndirectJumpX16X17 = 1,
    /// `0b10`: Indirect call via `BLR` (accepts `BTI c`, `BTI jc`, `PACIASP`, `PACIBSP`).
    IndirectCall = 2,
    /// `0b11`: Indirect jump via non-`x16`/`x17` register (accepts `BTI j`, `BTI jc`).
    IndirectJumpOther = 3,
}

/// Decoded Armv8.5-A landing-pad instruction kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LandingPad {
    /// `BTI` (`#0`): no indirect targets permitted when `BTYPE != 0`.
    BtiNone,
    /// `BTI c` (`#1`): indirect calls (`BLR`) and `x16`/`x17` branches.
    BtiCall,
    /// `BTI j` (`#2`): indirect jumps (`BR` via `x16`/`x17` or other registers).
    BtiJump,
    /// `BTI jc` (`#3`): both indirect calls and indirect jumps.
    BtiJumpCall,
    /// `PACIASP` / `PACIBSP`: implicit `BTI c` landing pad.
    PacSignSp,
    /// Any other instruction (never a valid landing pad).
    Other,
}

/// Decodes a 32-bit AArch64 instruction word into its `BTI` landing-pad class.
#[inline]
pub const fn decode_landing_pad(insn: u32) -> LandingPad {
    match insn {
        INSN_BTI => LandingPad::BtiNone,
        INSN_BTI_C => LandingPad::BtiCall,
        INSN_BTI_J => LandingPad::BtiJump,
        INSN_BTI_JC => LandingPad::BtiJumpCall,
        INSN_PACIASP | INSN_PACIBSP => LandingPad::PacSignSp,
        _ => LandingPad::Other,
    }
}

/// Validates an indirect branch landing according to Armv8.5-A `PSTATE.BTYPE`
/// compatibility rules.
///
/// Exact table (ARM DDI 0487, `BTypeCompatible_BTI`):
/// - `BTYPE == 0b00`: always permitted.
/// - Non-guarded page (`guarded_page == false`): always permitted.
/// - `BTYPE == 0b01` (`BR x16`/`x17`): accepts `BTI c`, `BTI j`, `BTI jc`, `PACIASP`/`PACIBSP`.
/// - `BTYPE == 0b10` (`BLR`): accepts `BTI c`, `BTI jc`, `PACIASP`/`PACIBSP`.
/// - `BTYPE == 0b11` (`BR` other reg): accepts `BTI j`, `BTI jc`.
pub const fn validate_bti_landing(
    btype: Btype,
    guarded_page: bool,
    insn: u32,
) -> Result<(), CfiMteError> {
    if !guarded_page || matches!(btype, Btype::None) {
        return Ok(());
    }
    let pad = decode_landing_pad(insn);
    let ok = matches!(
        (btype, pad),
        (_, LandingPad::BtiJumpCall)
            | (
                Btype::IndirectJumpX16X17,
                LandingPad::BtiCall | LandingPad::BtiJump | LandingPad::PacSignSp,
            )
            | (
                Btype::IndirectCall,
                LandingPad::BtiCall | LandingPad::PacSignSp
            )
            | (Btype::IndirectJumpOther, LandingPad::BtiJump)
    );
    if ok {
        Ok(())
    } else {
        Err(CfiMteError::BtiViolation { btype, insn })
    }
}

/// Verifies an executable PTE carries `GP` (`ARM64_PTE_GP`) when strict BTI is required.
#[inline]
pub const fn validate_exec_page_bti(pte: u64, bti_required: bool) -> Result<(), CfiMteError> {
    if bti_required && (pte & ARM64_PTE_GP) == 0 {
        return Err(CfiMteError::MissingGuardedPageBit);
    }
    Ok(())
}

/// Armv8.5-A `MTE` tag-check fault delivery mode (`SCTLR_EL1.TCF` / `TCF0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MteFaultMode {
    /// `0b00`: Tag-check faults ignored.
    None = 0,
    /// `0b01`: Synchronous fault delivered on the offending load/store.
    Sync = 1,
    /// `0b10`: Asynchronous fault accumulated in `TFSR_EL1`.
    Async = 2,
    /// `0b11`: Asymmetric (reads synchronous, writes asynchronous).
    Asymm = 3,
}

impl MteFaultMode {
    /// Encodes the 2-bit mode field at `shift` inside `SCTLR_EL1`.
    #[inline]
    pub const fn to_sctlr_bits(self, shift: u32) -> u64 {
        (self as u64) << shift
    }
}

/// `MTE` configuration descriptor (`GCR_EL1.Exclude` and `SCTLR_EL1.TCF`/`TCF0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MteConfig {
    /// 16-bit exclusion bitmask matching `GCR_EL1.Exclude`.
    pub gcr_exclude: u16,
    /// EL1 (kernel) fault mode.
    pub tcf_el1: MteFaultMode,
    /// EL0 (userspace) fault mode.
    pub tcf_el0: MteFaultMode,
}

impl MteConfig {
    /// Creates a validated `MTE` config, rejecting `gcr_exclude == 0xFFFF`.
    pub const fn new(
        gcr_exclude: u16,
        tcf_el1: MteFaultMode,
        tcf_el0: MteFaultMode,
    ) -> Result<Self, CfiMteError> {
        if gcr_exclude == u16::MAX {
            return Err(CfiMteError::MteAllTagsExcluded);
        }
        Ok(Self {
            gcr_exclude,
            tcf_el1,
            tcf_el0,
        })
    }

    /// Deterministically selects a non-excluded 4-bit tag from `seed`.
    pub const fn pick_logical_tag(&self, seed: u8) -> Result<u8, CfiMteError> {
        if self.gcr_exclude == u16::MAX {
            return Err(CfiMteError::MteAllTagsExcluded);
        }
        let start = seed & MTE_TAG_MASK;
        let mut i = 0u8;
        while i < MTE_TAG_COUNT {
            let candidate = (start + i) & MTE_TAG_MASK;
            if (self.gcr_exclude & (1u16 << candidate)) == 0 {
                return Ok(candidate);
            }
            i += 1;
        }
        Err(CfiMteError::MteAllTagsExcluded)
    }
}

/// Extracts the 4-bit logical `MTE` tag from VA bits `[59:56]`.
#[inline]
pub const fn extract_mte_tag(va: u64) -> u8 {
    ((va >> MTE_TAG_SHIFT) & (MTE_TAG_MASK as u64)) as u8
}

/// Inserts a 4-bit logical `MTE` tag into VA bits `[59:56]`.
#[inline]
pub const fn apply_mte_tag(va: u64, tag: u8) -> u64 {
    let cleared = va & !((MTE_TAG_MASK as u64) << MTE_TAG_SHIFT);
    cleared | (((tag & MTE_TAG_MASK) as u64) << MTE_TAG_SHIFT)
}

/// Strips the 4-bit logical `MTE` tag from VA bits `[59:56]`, restoring
/// canonical sign-extension from bit 55 (EL0 `0x0`, EL1 `0xF`).
#[inline]
pub const fn untag_mte_va(va: u64) -> u64 {
    if (va & (1u64 << 55)) != 0 {
        va | ((MTE_TAG_MASK as u64) << MTE_TAG_SHIFT)
    } else {
        va & !((MTE_TAG_MASK as u64) << MTE_TAG_SHIFT)
    }
}

/// Atomic counters for `MTE` and `PAC`/`BTI` trap accounting.
#[derive(Debug, Default)]
pub struct Arm64CfiStats {
    /// Total observed `MTE` tag-check mismatches.
    pub mte_faults: AtomicU64,
    /// Total observed `BTI` violations.
    pub bti_faults: AtomicU64,
    /// Total observed `PAC` authentication failures.
    pub pac_faults: AtomicU64,
}

impl Arm64CfiStats {
    /// Creates zeroed counters.
    pub const fn new() -> Self {
        Self {
            mte_faults: AtomicU64::new(0),
            bti_faults: AtomicU64::new(0),
            pac_faults: AtomicU64::new(0),
        }
    }

    /// Increments the `MTE` fault counter.
    #[inline]
    pub fn record_mte_fault(&self) {
        self.mte_faults.fetch_add(1, Ordering::Relaxed);
    }

    /// Reads the `MTE` fault counter.
    #[inline]
    pub fn mte_faults(&self) -> u64 {
        self.mte_faults.load(Ordering::Relaxed)
    }
}

/// Bounded allocation-tag table modeling 16-byte `MTE` granules.
#[derive(Debug)]
pub struct MteTagTable<const GRANULES: usize> {
    tags: [u8; GRANULES],
}

impl<const GRANULES: usize> Default for MteTagTable<GRANULES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const GRANULES: usize> MteTagTable<GRANULES> {
    /// Creates a zero-tagged table.
    pub const fn new() -> Self {
        Self {
            tags: [0u8; GRANULES],
        }
    }

    /// Sets the 4-bit allocation tag for `granule`.
    pub fn set_alloc_tag(&mut self, granule: usize, tag: u8) -> Result<(), CfiMteError> {
        let slot = self
            .tags
            .get_mut(granule)
            .ok_or(CfiMteError::MteOutOfBounds)?;
        *slot = tag & MTE_TAG_MASK;
        Ok(())
    }

    /// Returns the 4-bit allocation tag for `granule`.
    pub fn get_alloc_tag(&self, granule: usize) -> Result<u8, CfiMteError> {
        self.tags
            .get(granule)
            .copied()
            .ok_or(CfiMteError::MteOutOfBounds)
    }

    /// Checks a memory access starting at tagged `va` of `len` bytes against all
    /// spanned 16-byte granules under `mode`.
    pub fn check_access(
        &self,
        base_untagged: u64,
        va: u64,
        len: usize,
        mode: MteFaultMode,
    ) -> Result<(), CfiMteError> {
        if len == 0 {
            return Ok(());
        }
        let logical = extract_mte_tag(va);
        let untagged = untag_mte_va(va);
        let rel_start = untagged
            .checked_sub(base_untagged)
            .ok_or(CfiMteError::MteOutOfBounds)?;
        let len_u64 = u64::try_from(len).map_err(|_| CfiMteError::MteOutOfBounds)?;
        let rel_end = rel_start
            .checked_add(len_u64)
            .ok_or(CfiMteError::MteOutOfBounds)?;
        let first_granule = usize::try_from(rel_start / (MTE_GRANULE_SIZE as u64))
            .map_err(|_| CfiMteError::MteOutOfBounds)?;
        let last_granule = usize::try_from((rel_end - 1) / (MTE_GRANULE_SIZE as u64))
            .map_err(|_| CfiMteError::MteOutOfBounds)?;
        if last_granule >= GRANULES {
            return Err(CfiMteError::MteOutOfBounds);
        }
        if matches!(mode, MteFaultMode::None) {
            return Ok(());
        }
        for (g, &alloc_tag) in self
            .tags
            .iter()
            .enumerate()
            .take(last_granule + 1)
            .skip(first_granule)
        {
            if alloc_tag != logical {
                return Err(CfiMteError::MteTagMismatch {
                    logical_tag: logical,
                    alloc_tag,
                    granule: g,
                    mode,
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pac_sign_auth_roundtrip_and_tamper_rejection() {
        let keys = PacKeySet::new(0x11, 0x22, 0x33, 0x44, 0x55, 1).unwrap();
        let cfg = PacTagConfig::new(48, true).unwrap();
        let sctlr = SCTLR_EL1_EN_IA | SCTLR_EL1_EN_DA;
        let ptr = 0xFFFF_8000_0040_1000u64;
        let modifier = 0xFFFF_8000_007F_FF00u64;

        let signed = cfg
            .sign_ptr_model(&keys, sctlr, PacKeyKind::Apia, ptr, modifier)
            .unwrap();
        assert_eq!(
            cfg.auth_ptr_model(&keys, sctlr, PacKeyKind::Apia, signed, modifier),
            Ok(ptr)
        );
        // Wrong modifier must fail closed.
        assert_eq!(
            cfg.auth_ptr_model(&keys, sctlr, PacKeyKind::Apia, signed, modifier ^ 8),
            Err(CfiMteError::PacAuthFailure)
        );
        // Disabled key must fail closed.
        assert_eq!(
            cfg.sign_ptr_model(&keys, sctlr, PacKeyKind::Apib, ptr, modifier),
            Err(CfiMteError::PacKeyDisabled)
        );
        // Bit flip in PAC region must fail closed.
        assert_eq!(
            cfg.auth_ptr_model(
                &keys,
                sctlr,
                PacKeyKind::Apia,
                signed ^ (1u64 << 49),
                modifier
            ),
            Err(CfiMteError::PacAuthFailure)
        );
        // Zero key rejected.
        assert_eq!(
            PacKeySet::new(0, 2, 3, 4, 5, 1),
            Err(CfiMteError::PacKeyZeroEntropy)
        );
    }

    #[test]
    fn bti_matrix_and_guarded_page_bit() {
        assert!(validate_bti_landing(Btype::IndirectCall, true, INSN_BTI_C).is_ok());
        assert!(validate_bti_landing(Btype::IndirectCall, true, INSN_PACIASP).is_ok());
        assert!(validate_bti_landing(Btype::IndirectCall, true, INSN_BTI_JC).is_ok());
        assert!(validate_bti_landing(Btype::IndirectCall, true, INSN_BTI_J).is_err());
        assert!(validate_bti_landing(Btype::IndirectJumpOther, true, INSN_BTI_J).is_ok());
        assert!(validate_bti_landing(Btype::IndirectJumpOther, true, INSN_BTI_C).is_err());
        assert!(validate_bti_landing(Btype::IndirectJumpX16X17, true, INSN_BTI_C).is_ok());
        assert!(validate_bti_landing(Btype::IndirectJumpX16X17, true, INSN_BTI_J).is_ok());
        assert!(validate_bti_landing(Btype::IndirectCall, true, 0xD503_201F).is_err());
        assert!(validate_bti_landing(Btype::IndirectCall, false, 0xD503_201F).is_ok());
        assert!(validate_bti_landing(Btype::None, true, 0xD503_201F).is_ok());

        assert_eq!(
            validate_exec_page_bti(0x4000_0000, true),
            Err(CfiMteError::MissingGuardedPageBit)
        );
        assert!(validate_exec_page_bti(0x4000_0000 | ARM64_PTE_GP, true).is_ok());
    }

    #[test]
    fn mte_tag_generation_and_cross_granule_check() {
        let cfg = MteConfig::new(
            0b0000_0000_0000_0011,
            MteFaultMode::Sync,
            MteFaultMode::Async,
        )
        .unwrap();
        for seed in 0..32u8 {
            let tag = cfg.pick_logical_tag(seed).unwrap();
            assert!(tag < MTE_TAG_COUNT);
            assert_eq!(cfg.gcr_exclude & (1u16 << tag), 0);
        }
        assert_eq!(
            MteConfig::new(u16::MAX, MteFaultMode::Sync, MteFaultMode::Sync),
            Err(CfiMteError::MteAllTagsExcluded)
        );

        let base = 0xFFFF_0000_1000_0000u64;
        let mut tbl = MteTagTable::<4>::new();
        tbl.set_alloc_tag(0, 0xA).unwrap();
        tbl.set_alloc_tag(1, 0xA).unwrap();
        tbl.set_alloc_tag(2, 0xB).unwrap();

        let va_ok = apply_mte_tag(base, 0xA);
        assert_eq!(extract_mte_tag(va_ok), 0xA);
        assert!(
            tbl.check_access(base, va_ok, 32, MteFaultMode::Sync)
                .is_ok()
        );
        assert_eq!(
            tbl.check_access(base, va_ok, 33, MteFaultMode::Sync),
            Err(CfiMteError::MteTagMismatch {
                logical_tag: 0xA,
                alloc_tag: 0xB,
                granule: 2,
                mode: MteFaultMode::Sync,
            })
        );
        assert!(
            tbl.check_access(base, va_ok, 33, MteFaultMode::None)
                .is_ok()
        );
        assert_eq!(
            tbl.check_access(base, va_ok, 128, MteFaultMode::Sync),
            Err(CfiMteError::MteOutOfBounds)
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_bti_rejects_non_landing_pad_on_guarded_page() {
        let btype = match kani::any::<u8>() % 3 {
            0 => Btype::IndirectJumpX16X17,
            1 => Btype::IndirectCall,
            _ => Btype::IndirectJumpOther,
        };
        let insn: u32 = kani::any();
        if !matches!(
            insn,
            INSN_BTI_C | INSN_BTI_J | INSN_BTI_JC | INSN_PACIASP | INSN_PACIBSP
        ) {
            assert!(validate_bti_landing(btype, true, insn).is_err());
        }
    }

    #[kani::proof]
    fn kani_mte_pick_tag_respects_exclude_mask() {
        let exclude: u16 = kani::any();
        let seed: u8 = kani::any();
        match MteConfig::new(exclude, MteFaultMode::Sync, MteFaultMode::Sync) {
            Ok(cfg) => {
                let tag = cfg.pick_logical_tag(seed).unwrap();
                assert!(tag < MTE_TAG_COUNT);
                assert_eq!(exclude & (1u16 << tag), 0);
            }
            Err(e) => {
                assert_eq!(e, CfiMteError::MteAllTagsExcluded);
                assert_eq!(exclude, u16::MAX);
            }
        }
    }
}
