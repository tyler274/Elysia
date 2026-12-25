//! Clean-room relocatable module loader hook contract for `ElyLD`.
//!
//! Validates section permissions (strict W^X, forbidding `RWX`), relocation
//! offsets/widths against section bounds, ABI magic/version handshakes, and
//! symbol resolution against [`ModuleExportTable`] before a loader applies
//! any bytes to executable kernel memory.

use crate::errno::{EINVAL, LinuxErrno};
use crate::module_abi::{MODULE_ABI_MAGIC, MODULE_ABI_VERSION, ModuleExportTable, SymbolCategory};

/// Section memory protection enforcing strict W^X.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionPerm {
    /// Executable code (`.text`): read + execute only.
    ReadExec,
    /// Immutable data (`.rodata`): read only.
    ReadOnly,
    /// Mutable data (`.data`, `.bss`): read + write only.
    ReadWrite,
    /// Forbidden writable-and-executable mapping (`RWX`).
    ReadWriteExec,
}

impl SectionPerm {
    /// Returns `true` when this permission satisfies strict W^X.
    #[must_use]
    pub const fn is_wx_safe(self) -> bool {
        !matches!(self, Self::ReadWriteExec)
    }
}

/// Relocatable section descriptor handed to `ElyLD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionDesc {
    /// Virtual or relative offset within the module image.
    pub offset: u64,
    /// Section size in bytes (non-zero for loaded sections).
    pub size: u64,
    /// Required power-of-two alignment.
    pub align: u64,
    /// Section protection.
    pub perm: SectionPerm,
}

impl SectionDesc {
    /// Validates alignment, non-zero size, overflow freedom, and strict W^X.
    pub const fn validate(self) -> Result<(), LinuxErrno> {
        if self.size == 0 || !self.perm.is_wx_safe() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if self.align == 0 || !self.align.is_power_of_two() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if (self.offset & (self.align - 1)) != 0 {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        if self.offset.checked_add(self.size).is_none() {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        Ok(())
    }
}

/// Supported relocatable module relocation kinds across `x86_64` and `aarch64`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocKind {
    /// `R_X86_64_64` (8-byte absolute).
    X86Abs64,
    /// `R_X86_64_PC32` (4-byte PC-relative).
    X86Pc32,
    /// `R_X86_64_PLT32` (4-byte PLT-relative).
    X86Plt32,
    /// `R_X86_64_GOTPCREL` (4-byte GOT PC-relative).
    X86GotPcRel,
    /// `R_AARCH64_ABS64` (8-byte absolute).
    Aarch64Abs64,
    /// `R_AARCH64_CALL26` (4-byte branch).
    Aarch64Call26,
    /// `R_AARCH64_ADR_PREL_PG_HI21` (4-byte page-relative ADRP).
    Aarch64AdrpPage21,
    /// `R_AARCH64_ADD_ABS_LO12_NC` (4-byte low-12 add).
    Aarch64AddAbsLo12,
}

impl RelocKind {
    /// Patch width in bytes written by this relocation.
    #[must_use]
    pub const fn patch_bytes(self) -> u64 {
        match self {
            Self::X86Abs64 | Self::Aarch64Abs64 => 8,
            Self::X86Pc32
            | Self::X86Plt32
            | Self::X86GotPcRel
            | Self::Aarch64Call26
            | Self::Aarch64AdrpPage21
            | Self::Aarch64AddAbsLo12 => 4,
        }
    }
}

/// Single relocation record validated by `ElyLD` before patching.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ModuleReloc {
    /// Index into the module's section table.
    pub section_index: usize,
    /// Byte offset inside that section.
    pub offset: u64,
    /// Relocation encoding.
    pub kind: RelocKind,
    /// Target symbol ID resolved via [`ModuleExportTable`].
    pub symbol_id: u32,
    /// Expected category matching the export entry.
    pub expected_category: SymbolCategory,
    /// Signed addend.
    pub addend: i64,
}

/// Validated load summary returned by [`validate_module_plan`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoaderHookResult {
    /// Number of validated sections.
    pub section_count: usize,
    /// Number of resolved relocations.
    pub reloc_count: usize,
    /// ABI version agreed between module and kernel export table.
    pub abi_version: u32,
}

/// Validates an `ElyLD` relocatable module plan before applying relocations:
/// checks magic/version, strict W^X on every section, bounds/overflow on every
/// relocation, and export-table symbol resolution.
pub fn validate_module_plan<const S: usize>(
    magic: u32,
    abi_version: u32,
    sections: &[SectionDesc],
    relocs: &[ModuleReloc],
    exports: &ModuleExportTable<S>,
) -> Result<LoaderHookResult, LinuxErrno> {
    if magic != MODULE_ABI_MAGIC || abi_version != MODULE_ABI_VERSION || sections.is_empty() {
        return Err(LinuxErrno::new(EINVAL).unwrap());
    }
    for sec in sections {
        sec.validate()?;
    }
    for rel in relocs {
        let sec = sections
            .get(rel.section_index)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        // Refuse patching immutable sections only? No: relocations run while
        // pages are staged RW before final RX/R seal; still enforce bounds.
        let end = rel
            .offset
            .checked_add(rel.kind.patch_bytes())
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        if end > sec.size {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
        let sym = exports
            .lookup_by_id(rel.symbol_id)
            .ok_or_else(|| LinuxErrno::new(EINVAL).unwrap())?;
        if sym.abi_version != abi_version || sym.category != rel.expected_category {
            return Err(LinuxErrno::new(EINVAL).unwrap());
        }
    }
    Ok(LoaderHookResult {
        section_count: sections.len(),
        reloc_count: relocs.len(),
        abi_version,
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use crate::module_abi::{ContextRule, LinuxKpiSymbol};

    #[test]
    fn loader_hook_enforces_wx_bounds_and_symbol_resolution() {
        let mut exports: ModuleExportTable<4> = ModuleExportTable::new();
        exports
            .register(
                LinuxKpiSymbol::new(
                    10,
                    MODULE_ABI_VERSION,
                    SymbolCategory::Irq,
                    ContextRule::AnyContext,
                    b"request_irq",
                )
                .unwrap(),
            )
            .unwrap();

        let bad_sections = [SectionDesc {
            offset: 0x1000,
            size: 0x1000,
            align: 0x1000,
            perm: SectionPerm::ReadWriteExec,
        }];
        assert_eq!(
            validate_module_plan(
                MODULE_ABI_MAGIC,
                MODULE_ABI_VERSION,
                &bad_sections,
                &[],
                &exports,
            ),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );

        let good_sections = [SectionDesc {
            offset: 0x1000,
            size: 0x1000,
            align: 0x1000,
            perm: SectionPerm::ReadExec,
        }];
        let oob_reloc = [ModuleReloc {
            section_index: 0,
            offset: 0xFFD,
            kind: RelocKind::X86Plt32,
            symbol_id: 10,
            expected_category: SymbolCategory::Irq,
            addend: -4,
        }];
        assert_eq!(
            validate_module_plan(
                MODULE_ABI_MAGIC,
                MODULE_ABI_VERSION,
                &good_sections,
                &oob_reloc,
                &exports,
            ),
            Err(LinuxErrno::new(EINVAL).unwrap())
        );

        let ok_reloc = [ModuleReloc {
            section_index: 0,
            offset: 0x100,
            kind: RelocKind::X86Plt32,
            symbol_id: 10,
            expected_category: SymbolCategory::Irq,
            addend: -4,
        }];
        assert_eq!(
            validate_module_plan(
                MODULE_ABI_MAGIC,
                MODULE_ABI_VERSION,
                &good_sections,
                &ok_reloc,
                &exports,
            ),
            Ok(LoaderHookResult {
                section_count: 1,
                reloc_count: 1,
                abi_version: MODULE_ABI_VERSION,
            })
        );
    }
}
