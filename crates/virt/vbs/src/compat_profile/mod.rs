//! Pure-safe `#![no_std]` VBS/HVCI profile matrix, VTL0/VTL1 NPT `W^X`
//! red-team policy validator, and cross-OS/cross-arch binary compatibility oracle.

pub mod binary_compat;
pub mod vbs_profile;

#[cfg(kani)]
mod kani_proofs;

pub use binary_compat::{
    BinaryArch, BinaryError, BinaryFormat, CompatDecision, HostArch, ParsedBinary, TranslationPath,
    evaluate_compat, parse_binary_header, parse_elf_header, parse_elf32_header, parse_elf64_header,
    parse_macho_header, parse_pe_header,
};
pub use vbs_profile::{
    NptMapping, PolicyViolation, VbsPolicyConfig, VbsProfile, VtlLevel, validate_dma_window,
    validate_module_load, validate_npt_mapping, validate_profile_transition,
};
