//! Pure-safe Linux `riscv_hwprobe(2)` ABI types, keys, flags, and evaluator.
//!
//! Clean-room implementation from the public RISC-V ABI specification.

use crate::RiscvMmuError;

/// Linux `riscv_hwprobe(2)` flag requesting filtering by an explicit CPU mask.
pub const RISCV_HWPROBE_WHICH_CPUS: u32 = 1 << 0;

/// Key: `mvendorid` CSR value.
pub const KEY_MVENDORID: i64 = 0;
/// Key: `marchid` CSR value.
pub const KEY_MARCHID: i64 = 1;
/// Key: `mimpid` CSR value.
pub const KEY_MIMPID: i64 = 2;
/// Key: base behavior bitmask (`BASE_BEHAVIOR_IMA`).
pub const KEY_BASE_BEHAVIOR: i64 = 3;
/// Key: standard extension bitmask (`IMA_EXT_0_*`).
pub const KEY_IMA_EXT_0: i64 = 4;
/// Key: CPU performance characteristics (`CPUPERF_0`).
pub const KEY_CPUPERF_0: i64 = 5;
/// Key: misaligned scalar memory access performance.
pub const KEY_MISALIGNED_SCALAR_PERF: i64 = 9;
/// Key: `Zicbop` cache-block prefetch size in bytes.
pub const KEY_ZICBOP_BLOCK_SIZE: i64 = 11;
/// Key: `Zicboz` cache-block zero size in bytes.
pub const KEY_ZICBOZ_BLOCK_SIZE: i64 = 12;
/// Key: `Zicbom` cache-block management size in bytes.
pub const KEY_ZICBOM_BLOCK_SIZE: i64 = 13;
/// Key: misaligned vector memory access performance.
pub const KEY_VECTOR_UNALIGNED_PERF: i64 = 14;

/// `BASE_BEHAVIOR` flag: `RV64IMA` with coherent standard Linux/Elysia ABI behavior.
pub const BASE_BEHAVIOR_IMA: u64 = 1 << 0;

/// `IMA_EXT_0`: single- and double-precision floating point (`F` + `D`).
pub const IMA_EXT_0_FD: u64 = 1 << 0;
/// `IMA_EXT_0`: compressed instructions (`C`).
pub const IMA_EXT_0_C: u64 = 1 << 1;
/// `IMA_EXT_0`: vector extension (`V` / RVV 1.0).
pub const IMA_EXT_0_V: u64 = 1 << 2;
/// `IMA_EXT_0`: `Zba` address-generation bitmanip.
pub const IMA_EXT_0_ZBA: u64 = 1 << 3;
/// `IMA_EXT_0`: `Zbb` basic bitmanip.
pub const IMA_EXT_0_ZBB: u64 = 1 << 4;
/// `IMA_EXT_0`: `Zbs` single-bit instructions.
pub const IMA_EXT_0_ZBS: u64 = 1 << 5;
/// `IMA_EXT_0`: `Zicboz` cache-block zero.
pub const IMA_EXT_0_ZICBOZ: u64 = 1 << 6;
/// `IMA_EXT_0`: `Zbc` carry-less multiplication.
pub const IMA_EXT_0_ZBC: u64 = 1 << 7;
/// `IMA_EXT_0`: `Zicbom` cache-block management.
pub const IMA_EXT_0_ZICBOM: u64 = 1 << 8;
/// `IMA_EXT_0`: `Zicbop` cache-block prefetch.
pub const IMA_EXT_0_ZICBOP: u64 = 1 << 9;
/// `IMA_EXT_0`: `Zihintpause`.
pub const IMA_EXT_0_ZIHINTPAUSE: u64 = 1 << 10;
/// `IMA_EXT_0`: `Zfa` additional floating-point.
pub const IMA_EXT_0_ZFA: u64 = 1 << 26;
/// `IMA_EXT_0`: `Zfh` half-precision floating-point.
pub const IMA_EXT_0_ZFH: u64 = 1 << 27;

/// Misaligned access performance unknown.
pub const MISALIGNED_UNKNOWN: u64 = 0;
/// Misaligned access emulated in firmware/kernel trap handler.
pub const MISALIGNED_EMULATED: u64 = 1;
/// Misaligned access handled in hardware but slower than aligned.
pub const MISALIGNED_SLOW: u64 = 2;
/// Misaligned access handled in hardware at full speed.
pub const MISALIGNED_FAST: u64 = 3;
/// Misaligned access unsupported.
pub const MISALIGNED_UNSUPPORTED: u64 = 4;

/// Shift for misaligned scalar performance inside `KEY_CPUPERF_0`.
pub const CPUPERF_0_MISALIGNED_MASK: u64 = 0x7;

/// Upper bound on `pair_count` accepted by `validate_hwprobe_args`.
pub const MAX_HWPROBE_PAIRS: usize = 64;

/// Single `struct riscv_hwprobe` key/value entry (16 bytes, `#[repr(C)]`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RiscvHwprobePair {
    /// Requested key on input; unchanged on output or `-1` if unknown/unsupported.
    pub key: i64,
    /// Populated feature/ID value on output; `0` when `key == -1`.
    pub value: u64,
}

impl RiscvHwprobePair {
    /// Constructs a query entry with `value == 0`.
    #[inline]
    pub const fn query(key: i64) -> Self {
        Self { key, value: 0 }
    }
}

/// Platform capability snapshot used to answer `riscv_hwprobe(2)` queries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RiscvHwprobeInfo {
    /// `mvendorid` CSR value.
    pub mvendorid: u64,
    /// `marchid` CSR value.
    pub marchid: u64,
    /// `mimpid` CSR value.
    pub mimpid: u64,
    /// `KEY_BASE_BEHAVIOR` bitmask.
    pub base_behavior: u64,
    /// `KEY_IMA_EXT_0` bitmask.
    pub ima_ext_0: u64,
    /// Misaligned scalar access performance class (`MISALIGNED_*`).
    pub misaligned_scalar: u64,
    /// Misaligned vector access performance class (`MISALIGNED_*`).
    pub misaligned_vector: u64,
    /// `Zicbop` block size in bytes (`0` if unsupported).
    pub zicbop_block_size: u64,
    /// `Zicboz` block size in bytes (`0` if unsupported).
    pub zicboz_block_size: u64,
    /// `Zicbom` block size in bytes (`0` if unsupported).
    pub zicbom_block_size: u64,
}

impl RiscvHwprobeInfo {
    /// Baseline `RV64GC` (`IMAFDC`) profile without optional vector or CBO extensions.
    pub const fn rv64gc_default() -> Self {
        Self {
            mvendorid: 0,
            marchid: 0,
            mimpid: 0,
            base_behavior: BASE_BEHAVIOR_IMA,
            ima_ext_0: IMA_EXT_0_FD | IMA_EXT_0_C,
            misaligned_scalar: MISALIGNED_SLOW,
            misaligned_vector: MISALIGNED_UNSUPPORTED,
            zicbop_block_size: 0,
            zicboz_block_size: 0,
            zicbom_block_size: 0,
        }
    }

    /// Evaluates a single `riscv_hwprobe` key, returning `None` for unknown or
    /// unsupported keys (which must be encoded as `key = -1, value = 0`).
    pub const fn evaluate_key(&self, key: i64) -> Option<u64> {
        match key {
            KEY_MVENDORID => Some(self.mvendorid),
            KEY_MARCHID => Some(self.marchid),
            KEY_MIMPID => Some(self.mimpid),
            KEY_BASE_BEHAVIOR => Some(self.base_behavior),
            KEY_IMA_EXT_0 => Some(self.ima_ext_0),
            KEY_CPUPERF_0 => Some(self.misaligned_scalar & CPUPERF_0_MISALIGNED_MASK),
            KEY_MISALIGNED_SCALAR_PERF => Some(self.misaligned_scalar),
            KEY_ZICBOP_BLOCK_SIZE if (self.ima_ext_0 & IMA_EXT_0_ZICBOP) != 0 => {
                Some(self.zicbop_block_size)
            }
            KEY_ZICBOZ_BLOCK_SIZE if (self.ima_ext_0 & IMA_EXT_0_ZICBOZ) != 0 => {
                Some(self.zicboz_block_size)
            }
            KEY_ZICBOM_BLOCK_SIZE if (self.ima_ext_0 & IMA_EXT_0_ZICBOM) != 0 => {
                Some(self.zicbom_block_size)
            }
            KEY_VECTOR_UNALIGNED_PERF if (self.ima_ext_0 & IMA_EXT_0_V) != 0 => {
                Some(self.misaligned_vector)
            }
            _ => None,
        }
    }

    /// Evaluates `pairs` in place, failing closed (`key = -1, value = 0`) on
    /// every unknown or unsupported key.
    pub fn evaluate_pairs(&self, pairs: &mut [RiscvHwprobePair]) {
        for pair in pairs {
            match self.evaluate_key(pair.key) {
                Some(val) => pair.value = val,
                None => {
                    pair.key = -1;
                    pair.value = 0;
                }
            }
        }
    }
}

/// Validates `riscv_hwprobe(2)` syscall `flags` and `cpus`/`cpusetsize` invariants.
pub const fn validate_hwprobe_args(
    pair_count: usize,
    cpusetsize: usize,
    has_cpus: bool,
    flags: u32,
) -> Result<(), RiscvMmuError> {
    if (flags & !RISCV_HWPROBE_WHICH_CPUS) != 0 {
        return Err(RiscvMmuError::InvalidHwprobeParam);
    }
    if pair_count > MAX_HWPROBE_PAIRS {
        return Err(RiscvMmuError::InvalidHwprobeParam);
    }
    if cpusetsize == 0 && has_cpus {
        return Err(RiscvMmuError::InvalidHwprobeParam);
    }
    if cpusetsize != 0 && !has_cpus {
        return Err(RiscvMmuError::InvalidHwprobeParam);
    }
    if (flags & RISCV_HWPROBE_WHICH_CPUS) != 0 && !has_cpus {
        return Err(RiscvMmuError::InvalidHwprobeParam);
    }
    Ok(())
}
