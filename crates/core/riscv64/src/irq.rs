//! Pure-safe RISC-V PLIC (Platform-Level Interrupt Controller) and CLINT
//! (Core-Local Interruptor) register offset calculators and validation helpers.

use crate::RiscvMmuError;

/// Maximum standard PLIC interrupt source ID (`1..=1023`).
pub const PLIC_MAX_SOURCES: u32 = 1023;
/// Maximum standard PLIC hart context count (`1..=15872`).
pub const PLIC_MAX_CONTEXTS: u32 = 15872;
/// Base offset of PLIC pending bitmaps.
pub const PLIC_PENDING_OFFSET: u64 = 0x0000_1000;
/// Base offset of PLIC per-context enable bitmaps.
pub const PLIC_ENABLE_OFFSET: u64 = 0x0000_2000;
/// Stride of each PLIC context enable region (128 bytes = 1024 bits).
pub const PLIC_ENABLE_STRIDE: u64 = 0x80;
/// Base offset of PLIC per-context threshold and claim/complete registers.
pub const PLIC_CONTEXT_OFFSET: u64 = 0x0020_0000;
/// Stride between PLIC context control blocks (4 KiB).
pub const PLIC_CONTEXT_STRIDE: u64 = 0x1000;
/// Offset of the claim/complete register within a PLIC context block.
pub const PLIC_CLAIM_OFFSET: u64 = 0x4;

/// Default QEMU `virt` PLIC MMIO base address.
pub const VIRT_PLIC_BASE: u64 = 0x0C00_0000;
/// Default QEMU `virt` CLINT MMIO base address.
pub const VIRT_CLINT_BASE: u64 = 0x0200_0000;

/// CLINT `msip` array base offset (4 bytes per hart).
pub const CLINT_MSIP_OFFSET: u64 = 0x0000;
/// CLINT `mtimecmp` array base offset (8 bytes per hart).
pub const CLINT_MTIMECMP_OFFSET: u64 = 0x4000;
/// CLINT `mtime` register offset (shared 64-bit counter).
pub const CLINT_MTIME_OFFSET: u64 = 0xBFF8;
/// Maximum hart count supported by standard CLINT register window (`4095`).
pub const CLINT_MAX_HARTS: u32 = 4095;

/// Validated PLIC register-map descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlicLayout {
    /// MMIO base address (4 KiB aligned).
    pub base: u64,
    /// Number of external interrupt sources (`1..=1023`).
    pub num_sources: u32,
    /// Number of hart privilege contexts (`1..=15872`).
    pub num_contexts: u32,
}

impl PlicLayout {
    /// Constructs and validates a `PlicLayout`.
    pub const fn new(
        base: u64,
        num_sources: u32,
        num_contexts: u32,
    ) -> Result<Self, RiscvMmuError> {
        if (base & 0xFFF) != 0 {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        if num_sources == 0 || num_sources > PLIC_MAX_SOURCES {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        if num_contexts == 0 || num_contexts > PLIC_MAX_CONTEXTS {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        Ok(Self {
            base,
            num_sources,
            num_contexts,
        })
    }

    /// QEMU `virt` PLIC layout (`0x0C00_0000`, `num_sources = 96`, `num_contexts = 2 * harts`).
    pub const fn qemu_virt(harts: u32) -> Result<Self, RiscvMmuError> {
        let Some(contexts) = harts.checked_mul(2) else {
            return Err(RiscvMmuError::InvalidIrqParam);
        };
        Self::new(VIRT_PLIC_BASE, 96, contexts)
    }

    /// Returns the MMIO address of the priority register for `source` (`1..=num_sources`).
    pub const fn priority_addr(&self, source: u32) -> Result<u64, RiscvMmuError> {
        if source == 0 || source > self.num_sources {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        match self.base.checked_add((source as u64) * 4) {
            Some(addr) => Ok(addr),
            None => Err(RiscvMmuError::InvalidIrqParam),
        }
    }

    /// Returns `(word_addr, bit_index)` inside the PLIC pending bitmap for `source`.
    pub const fn pending_bit(&self, source: u32) -> Result<(u64, u32), RiscvMmuError> {
        if source == 0 || source > self.num_sources {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        let word = (source / 32) as u64;
        let bit = source % 32;
        match self.base.checked_add(PLIC_PENDING_OFFSET + word * 4) {
            Some(addr) => Ok((addr, bit)),
            None => Err(RiscvMmuError::InvalidIrqParam),
        }
    }

    /// Returns `(word_addr, bit_index)` inside the enable bitmap for `(context, source)`.
    pub const fn enable_bit(&self, context: u32, source: u32) -> Result<(u64, u32), RiscvMmuError> {
        if context >= self.num_contexts || source == 0 || source > self.num_sources {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        let off =
            PLIC_ENABLE_OFFSET + (context as u64) * PLIC_ENABLE_STRIDE + ((source / 32) as u64) * 4;
        let bit = source % 32;
        match self.base.checked_add(off) {
            Some(addr) => Ok((addr, bit)),
            None => Err(RiscvMmuError::InvalidIrqParam),
        }
    }

    /// Returns the priority threshold register address for `context`.
    pub const fn threshold_addr(&self, context: u32) -> Result<u64, RiscvMmuError> {
        if context >= self.num_contexts {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        let off = PLIC_CONTEXT_OFFSET + (context as u64) * PLIC_CONTEXT_STRIDE;
        match self.base.checked_add(off) {
            Some(addr) => Ok(addr),
            None => Err(RiscvMmuError::InvalidIrqParam),
        }
    }

    /// Returns the claim/complete register address for `context`.
    pub const fn claim_complete_addr(&self, context: u32) -> Result<u64, RiscvMmuError> {
        match self.threshold_addr(context) {
            Ok(addr) => match addr.checked_add(PLIC_CLAIM_OFFSET) {
                Some(c) => Ok(c),
                None => Err(RiscvMmuError::InvalidIrqParam),
            },
            Err(e) => Err(e),
        }
    }

    /// Returns the S-mode PLIC context index for `hart` (`2 * hart + 1`).
    pub const fn supervisor_context(&self, hart: u32) -> Result<u32, RiscvMmuError> {
        let Some(even) = hart.checked_mul(2) else {
            return Err(RiscvMmuError::InvalidIrqParam);
        };
        let Some(ctx) = even.checked_add(1) else {
            return Err(RiscvMmuError::InvalidIrqParam);
        };
        if ctx >= self.num_contexts {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        Ok(ctx)
    }
}

/// Returns `true` when an interrupt with `priority` is masked by `threshold`.
/// Per the PLIC spec, priority `0` means "never interrupt", and delivery requires
/// `priority > threshold`.
#[inline]
pub const fn priority_is_masked(priority: u32, threshold: u32) -> bool {
    priority == 0 || priority <= threshold
}

/// Validated CLINT register-map descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClintLayout {
    /// MMIO base address (4 KiB aligned).
    pub base: u64,
    /// Number of harts (`1..=4095`).
    pub num_harts: u32,
}

impl ClintLayout {
    /// Constructs and validates a `ClintLayout`.
    pub const fn new(base: u64, num_harts: u32) -> Result<Self, RiscvMmuError> {
        if (base & 0xFFF) != 0 || num_harts == 0 || num_harts > CLINT_MAX_HARTS {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        Ok(Self { base, num_harts })
    }

    /// QEMU `virt` CLINT layout (`0x0200_0000`).
    pub const fn qemu_virt(num_harts: u32) -> Result<Self, RiscvMmuError> {
        Self::new(VIRT_CLINT_BASE, num_harts)
    }

    /// Returns the `msip` MMIO address for `hart`.
    pub const fn msip_addr(&self, hart: u32) -> Result<u64, RiscvMmuError> {
        if hart >= self.num_harts {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        match self.base.checked_add(CLINT_MSIP_OFFSET + (hart as u64) * 4) {
            Some(addr) => Ok(addr),
            None => Err(RiscvMmuError::InvalidIrqParam),
        }
    }

    /// Returns the `mtimecmp` MMIO address for `hart`.
    pub const fn mtimecmp_addr(&self, hart: u32) -> Result<u64, RiscvMmuError> {
        if hart >= self.num_harts {
            return Err(RiscvMmuError::InvalidIrqParam);
        }
        match self
            .base
            .checked_add(CLINT_MTIMECMP_OFFSET + (hart as u64) * 8)
        {
            Some(addr) => Ok(addr),
            None => Err(RiscvMmuError::InvalidIrqParam),
        }
    }

    /// Returns the shared `mtime` MMIO address.
    pub const fn mtime_addr(&self) -> Result<u64, RiscvMmuError> {
        match self.base.checked_add(CLINT_MTIME_OFFSET) {
            Some(addr) => Ok(addr),
            None => Err(RiscvMmuError::InvalidIrqParam),
        }
    }
}

/// Computes `now + delta` with overflow checking, rejecting `delta == 0`.
#[inline]
pub const fn next_timer_deadline(now: u64, delta: u64) -> Option<u64> {
    if delta == 0 {
        return None;
    }
    now.checked_add(delta)
}

/// Returns `true` when `now >= deadline`.
#[inline]
pub const fn deadline_expired(now: u64, deadline: u64) -> bool {
    now >= deadline
}
