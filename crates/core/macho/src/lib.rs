//! Pure-safe `#![no_std]` Mach-O 64-bit (`MH_MAGIC_64`), Universal/Fat binary
//! (`FAT_MAGIC` / `FAT_MAGIC_64`), load-command iterator, and `dyld` header /
//! security validator (`DAB-275`, `DAB-257`).
//!
//! All parsing is bounds-checked, overflow-checked, and panic-free on
//! untrusted byte slices with zero `unsafe` code.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod chained_fixups;
pub mod codesig;
pub mod compat;
pub mod darwin_abi;
pub mod header;
pub mod load_cmd;
pub mod metal_bridge;
pub mod validate;

#[cfg(kani)]
mod kani_proofs;

#[cfg(kani)]
mod darwin_metal_kani;

#[cfg(all(test, loom))]
mod darwin_metal_loom;

pub use chained_fixups::{
    ChainedFixupsError, ChainedFixupsHeader, ChainedImportEntry, ChainedPtrDecode,
    ChainedStartsInSegment, DYLD_CHAINED_FIXUPS_HEADER_SIZE, DYLD_CHAINED_IMPORT,
    DYLD_CHAINED_IMPORT_ADDEND, DYLD_CHAINED_IMPORT_ADDEND64, DYLD_CHAINED_PTR_64,
    DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_ARM64E, DYLD_CHAINED_PTR_ARM64E_USERLAND,
    DYLD_CHAINED_PTR_ARM64E_USERLAND24, DYLD_CHAINED_PTR_START_MULTI, DYLD_CHAINED_PTR_START_NONE,
    MAX_CHAIN_STEPS, MAX_CHAINED_IMPORTS, MAX_CHAINED_PAGES, MAX_CHAINED_SEGMENTS,
    ValidatedChainedFixups, chained_ptr_stride, decode_chained_ptr_64, parse_chained_imports,
    parse_chained_starts_in_image, validate_chained_fixups, validate_chained_fixups_from_image,
    walk_chained_fixups_page,
};
pub use codesig::{
    CS_CODEDIRECTORY_MIN_SIZE, CS_HASH_TYPE_SHA256, CS_HASH_TYPE_SHA384, CSMAGIC_BLOBWRAPPER,
    CodeDirectoryInfo, EmbeddedSignatureInfo, code_directory_hash_slot, parse_code_directory,
    parse_embedded_code_signature,
};
pub use header::{
    CPU_TYPE_ARM64, CPU_TYPE_ARM64_32, CPU_TYPE_X86_64, CpuType, Endian, FAT_ARCH_64_SIZE,
    FAT_ARCH_SIZE, FAT_CIGAM, FAT_CIGAM_64, FAT_HEADER_SIZE, FAT_MAGIC, FAT_MAGIC_64, FatArch,
    FatHeader, MACH_HEADER_64_SIZE, MH_CIGAM_64, MH_DYLDLINK, MH_EXECUTE, MH_MAGIC_64,
    MH_NO_HEAP_EXECUTION, MH_NOUNDEFS, MH_PIE, MH_TWOLEVEL, MachHeader64, MachOError,
    MachOFileType, fat_arch_count, iter_fat_arches, parse_fat_slices, select_fat_slice,
};
pub use load_cmd::{
    BuildVersion, DylibCommand, LC_BUILD_VERSION, LC_CODE_SIGNATURE, LC_DATA_IN_CODE,
    LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_DYLD_INFO_ONLY, LC_DYSYMTAB,
    LC_FUNCTION_STARTS, LC_ID_DYLIB, LC_ID_DYLINKER, LC_LOAD_DYLIB, LC_LOAD_DYLINKER,
    LC_LOAD_WEAK_DYLIB, LC_MAIN, LC_REEXPORT_DYLIB, LC_REQ_DYLD, LC_RPATH, LC_SEGMENT_64,
    LC_SYMTAB, LC_UUID, LinkeditData, LoadCommand, LoadCommandIter, SECTION_64_SIZE,
    SEGMENT_COMMAND_64_SIZE, Section64, Segment64, SymtabCommand, VM_PROT_EXECUTE, VM_PROT_READ,
    VM_PROT_WRITE,
};
pub use validate::{
    CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_SIGNATURE, CodeSignatureHeader, DyldValidationOptions,
    ValidatedMachO, parse_code_signature_superblob, validate_dyld_image,
};

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use super::*;

    fn push_u32_le(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u64_le(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }
    fn push_u32_be(out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&v.to_be_bytes());
    }
    fn push_name16(out: &mut Vec<u8>, name: &str) {
        let mut buf = [0u8; 16];
        let n = name.len().min(16);
        buf[..n].copy_from_slice(&name.as_bytes()[..n]);
        out.extend_from_slice(&buf);
    }

    fn build_segment_64(
        name: &str,
        vmaddr: u64,
        vmsize: u64,
        fileoff: u64,
        filesize: u64,
        prot: (u32, u32),
        sects: &[(&str, u64, u64, u32)],
    ) -> Vec<u8> {
        let (maxprot, initprot) = prot;
        let cmdsize = (SEGMENT_COMMAND_64_SIZE + sects.len() * SECTION_64_SIZE) as u32;
        let mut cmd = Vec::with_capacity(cmdsize as usize);
        push_u32_le(&mut cmd, LC_SEGMENT_64);
        push_u32_le(&mut cmd, cmdsize);
        push_name16(&mut cmd, name);
        push_u64_le(&mut cmd, vmaddr);
        push_u64_le(&mut cmd, vmsize);
        push_u64_le(&mut cmd, fileoff);
        push_u64_le(&mut cmd, filesize);
        push_u32_le(&mut cmd, maxprot);
        push_u32_le(&mut cmd, initprot);
        push_u32_le(&mut cmd, sects.len() as u32);
        push_u32_le(&mut cmd, 0);
        for &(sname, addr, size, offset) in sects {
            push_name16(&mut cmd, sname);
            push_name16(&mut cmd, name);
            push_u64_le(&mut cmd, addr);
            push_u64_le(&mut cmd, size);
            push_u32_le(&mut cmd, offset);
            push_u32_le(&mut cmd, 2); // align 2^2
            push_u32_le(&mut cmd, 0); // reloff
            push_u32_le(&mut cmd, 0); // nreloc
            push_u32_le(&mut cmd, 0); // flags
            push_u32_le(&mut cmd, 0); // reserved1
            push_u32_le(&mut cmd, 0); // reserved2
            push_u32_le(&mut cmd, 0); // reserved3
        }
        cmd
    }

    fn build_valid_macho(cputype: u32, initprot_text: u32, file_total: usize) -> Vec<u8> {
        let seg_pagezero = build_segment_64("__PAGEZERO", 0, 0x1_0000_0000, 0, 0, (0, 0), &[]);
        let seg_text = build_segment_64(
            "__TEXT",
            0x1_0000_0000,
            0x4000,
            0,
            0x1000,
            (VM_PROT_READ | VM_PROT_EXECUTE, initprot_text),
            &[("__text", 0x1_0000_0800, 0x100, 0x800)],
        );
        let seg_data = build_segment_64(
            "__DATA",
            0x1_0000_4000,
            0x4000,
            0x1000,
            0x0800,
            (VM_PROT_READ | VM_PROT_WRITE, VM_PROT_READ | VM_PROT_WRITE),
            &[],
        );

        let mut lc_main = Vec::with_capacity(24);
        push_u32_le(&mut lc_main, LC_MAIN);
        push_u32_le(&mut lc_main, 24);
        push_u64_le(&mut lc_main, 0x800); // entryoff
        push_u64_le(&mut lc_main, 0); // stacksize

        let dylinker_path = b"/usr/lib/dyld\0";
        let dl_size = ((12 + dylinker_path.len() + 7) & !7) as u32;
        let mut lc_dylinker = Vec::with_capacity(dl_size as usize);
        push_u32_le(&mut lc_dylinker, LC_LOAD_DYLINKER);
        push_u32_le(&mut lc_dylinker, dl_size);
        push_u32_le(&mut lc_dylinker, 12);
        lc_dylinker.extend_from_slice(dylinker_path);
        lc_dylinker.resize(dl_size as usize, 0);

        let mut lc_uuid = Vec::with_capacity(24);
        push_u32_le(&mut lc_uuid, LC_UUID);
        push_u32_le(&mut lc_uuid, 24);
        lc_uuid.extend_from_slice(&[
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ]);

        let mut lc_cs = Vec::with_capacity(16);
        push_u32_le(&mut lc_cs, LC_CODE_SIGNATURE);
        push_u32_le(&mut lc_cs, 16);
        push_u32_le(&mut lc_cs, 0x1800);
        push_u32_le(&mut lc_cs, 32);

        let mut cmds = Vec::new();
        cmds.extend_from_slice(&seg_pagezero);
        cmds.extend_from_slice(&seg_text);
        cmds.extend_from_slice(&seg_data);
        cmds.extend_from_slice(&lc_main);
        cmds.extend_from_slice(&lc_dylinker);
        cmds.extend_from_slice(&lc_uuid);
        cmds.extend_from_slice(&lc_cs);

        let mut img = vec![0u8; file_total.max(MACH_HEADER_64_SIZE + cmds.len())];
        let mut hdr = Vec::with_capacity(MACH_HEADER_64_SIZE);
        push_u32_le(&mut hdr, MH_MAGIC_64);
        push_u32_le(&mut hdr, cputype);
        push_u32_le(&mut hdr, 0);
        push_u32_le(&mut hdr, MH_EXECUTE);
        push_u32_le(&mut hdr, 7); // ncmds
        push_u32_le(&mut hdr, cmds.len() as u32);
        push_u32_le(&mut hdr, MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE);
        push_u32_le(&mut hdr, 0);
        img[..MACH_HEADER_64_SIZE].copy_from_slice(&hdr);
        img[MACH_HEADER_64_SIZE..MACH_HEADER_64_SIZE + cmds.len()].copy_from_slice(&cmds);

        // Place valid SuperBlob at 0x1800 (size 32).
        if img.len() >= 0x1820 {
            let mut sb = Vec::with_capacity(32);
            push_u32_be(&mut sb, CSMAGIC_EMBEDDED_SIGNATURE);
            push_u32_be(&mut sb, 32);
            push_u32_be(&mut sb, 1); // 1 blob
            push_u32_be(&mut sb, 0); // CodeDirectory slot
            push_u32_be(&mut sb, 20); // offset = 20
            push_u32_be(&mut sb, CSMAGIC_CODEDIRECTORY);
            push_u32_be(&mut sb, 12);
            push_u32_be(&mut sb, 0);
            img[0x1800..0x1820].copy_from_slice(&sb);
        }
        img
    }

    #[test]
    fn valid_macho64_passes_dyld_validation() {
        let img = build_valid_macho(CPU_TYPE_ARM64, VM_PROT_READ | VM_PROT_EXECUTE, 0x2000);
        let validated = validate_dyld_image(&img, DyldValidationOptions::strict()).unwrap();
        assert_eq!(validated.header.cputype, CpuType::Arm64);
        assert_eq!(validated.header.filetype, MachOFileType::Execute);
        assert_eq!(validated.segments.len(), 3);
        assert_eq!(validated.entry_offset, Some(0x800));
        assert_eq!(validated.dylinker_path.as_deref(), Some("/usr/lib/dyld"));
        assert!(validated.is_pie);
        assert!(validated.is_wx_clean);
        assert_eq!(validated.code_signature.unwrap().count, 1);
        assert_eq!(validated.uuid.unwrap()[0], 0x11);
    }

    #[test]
    fn wx_segment_rejected_under_strict_policy() {
        let img = build_valid_macho(
            CPU_TYPE_X86_64,
            VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
            0x2000,
        );
        assert_eq!(
            validate_dyld_image(&img, DyldValidationOptions::strict()),
            Err(MachOError::WritableExecutableSegment)
        );
    }

    #[test]
    fn fat_binary_selects_preferred_arch_and_rejects_overlap() {
        let arm = build_valid_macho(CPU_TYPE_ARM64, VM_PROT_READ | VM_PROT_EXECUTE, 0x2000);
        let x86 = build_valid_macho(CPU_TYPE_X86_64, VM_PROT_READ | VM_PROT_EXECUTE, 0x2000);

        let mut fat = vec![0u8; 0xa000];
        let mut hdr = Vec::new();
        push_u32_be(&mut hdr, FAT_MAGIC);
        push_u32_be(&mut hdr, 2);
        // Arch 0: x86_64 @ 0x4000 (16 KiB aligned, align = 14)
        push_u32_be(&mut hdr, CPU_TYPE_X86_64);
        push_u32_be(&mut hdr, 3);
        push_u32_be(&mut hdr, 0x4000);
        push_u32_be(&mut hdr, x86.len() as u32);
        push_u32_be(&mut hdr, 14);
        // Arch 1: arm64 @ 0x8000 (16 KiB aligned, align = 14)
        push_u32_be(&mut hdr, CPU_TYPE_ARM64);
        push_u32_be(&mut hdr, 0);
        push_u32_be(&mut hdr, 0x8000);
        push_u32_be(&mut hdr, arm.len() as u32);
        push_u32_be(&mut hdr, 14);
        fat[..hdr.len()].copy_from_slice(&hdr);
        fat[0x4000..0x4000 + x86.len()].copy_from_slice(&x86);
        fat[0x8000..0x8000 + arm.len()].copy_from_slice(&arm);

        assert_eq!(fat_arch_count(&fat).unwrap(), 2);
        let selected = select_fat_slice(&fat, CPU_TYPE_ARM64).unwrap();
        let validated = validate_dyld_image(selected, DyldValidationOptions::strict()).unwrap();
        assert_eq!(validated.header.cputype, CpuType::Arm64);
        assert_eq!(
            select_fat_slice(&fat, 0x0100_0099),
            Err(MachOError::ArchNotFound)
        );
        // Misaligned slice offset (0x6000 with align=14) must be rejected.
        let mut bad_fat = fat;
        bad_fat[FAT_HEADER_SIZE + FAT_ARCH_SIZE + 8..FAT_HEADER_SIZE + FAT_ARCH_SIZE + 12]
            .copy_from_slice(&0x6000u32.to_be_bytes());
        assert_eq!(
            select_fat_slice(&bad_fat, CPU_TYPE_ARM64),
            Err(MachOError::InvalidFatSlice)
        );
    }

    #[test]
    fn big_endian_cigam_header_and_malformed_inputs_handled() {
        let mut hdr = [0u8; MACH_HEADER_64_SIZE];
        hdr[0..4].copy_from_slice(&MH_MAGIC_64.to_be_bytes());
        hdr[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
        hdr[12..16].copy_from_slice(&MH_EXECUTE.to_be_bytes());
        let parsed = MachHeader64::parse(&hdr).unwrap();
        assert_eq!(parsed.endian, Endian::Big);
        assert_eq!(parsed.cputype, CpuType::Arm64);
        assert_eq!(parsed.filetype, MachOFileType::Execute);

        assert_eq!(MachHeader64::parse(&[0u8; 8]), Err(MachOError::Truncated));
        assert_eq!(
            MachHeader64::parse(&[0xffu8; MACH_HEADER_64_SIZE]),
            Err(MachOError::InvalidMagic)
        );
        assert_eq!(
            parse_code_signature_superblob(&[0u8; 4]),
            Err(MachOError::Truncated)
        );
    }

    #[test]
    fn fat_magic64_and_slice_overlap_rejection() {
        let arm = build_valid_macho(CPU_TYPE_ARM64, VM_PROT_READ | VM_PROT_EXECUTE, 0x2000);
        let x86 = build_valid_macho(CPU_TYPE_X86_64, VM_PROT_READ | VM_PROT_EXECUTE, 0x2000);

        // Valid touching FAT_MAGIC_64 slices: [0x4000, 0x6000) and [0x6000, 0x8000).
        let mut fat64 = vec![0u8; 0x8000];
        let mut hdr = Vec::new();
        push_u32_be(&mut hdr, FAT_MAGIC_64);
        push_u32_be(&mut hdr, 2);
        // Arch 0: x86_64 @ 0x4000
        push_u32_be(&mut hdr, CPU_TYPE_X86_64);
        push_u32_be(&mut hdr, 3);
        hdr.extend_from_slice(&0x4000u64.to_be_bytes());
        hdr.extend_from_slice(&(x86.len() as u64).to_be_bytes());
        push_u32_be(&mut hdr, 14);
        push_u32_be(&mut hdr, 0); // reserved
        // Arch 1: arm64 @ 0x6000 (touching endpoint allowed)
        push_u32_be(&mut hdr, CPU_TYPE_ARM64);
        push_u32_be(&mut hdr, 0);
        hdr.extend_from_slice(&0x6000u64.to_be_bytes());
        hdr.extend_from_slice(&(arm.len() as u64).to_be_bytes());
        push_u32_be(&mut hdr, 12); // 4 KiB aligned
        push_u32_be(&mut hdr, 0);
        fat64[..hdr.len()].copy_from_slice(&hdr);
        fat64[0x4000..0x6000].copy_from_slice(&x86);
        fat64[0x6000..0x8000].copy_from_slice(&arm);

        let parsed = parse_fat_slices(&fat64).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            select_fat_slice(&fat64, CPU_TYPE_ARM64).unwrap().len(),
            0x2000
        );

        // Overlapping slices: move arch 1 to 0x5000 (overlaps [0x4000, 0x6000)).
        let mut overlap = fat64.clone();
        let a1_off = FAT_HEADER_SIZE + FAT_ARCH_64_SIZE + 8;
        overlap[a1_off..a1_off + 8].copy_from_slice(&0x5000u64.to_be_bytes());
        assert_eq!(parse_fat_slices(&overlap), Err(MachOError::InvalidFatSlice));
        assert_eq!(
            select_fat_slice(&overlap, CPU_TYPE_X86_64),
            Err(MachOError::InvalidFatSlice)
        );
    }

    #[test]
    fn chained_fixups_parse_decode_and_reject_malformed() {
        let mut blob = Vec::new();
        // Header (28 B): starts @ 28, imports @ 64, symbols @ 68, count = 1, fmt = IMPORT (1)
        push_u32_le(&mut blob, 0); // fixups_version
        push_u32_le(&mut blob, 28); // starts_offset
        push_u32_le(&mut blob, 64); // imports_offset
        push_u32_le(&mut blob, 68); // symbols_offset
        push_u32_le(&mut blob, 1); // imports_count
        push_u32_le(&mut blob, DYLD_CHAINED_IMPORT); // imports_format
        push_u32_le(&mut blob, 0); // symbols_format

        // starts_in_image @ 28: seg_count=1, seg_info_offset[0]=8 -> starts_in_segment @ 36
        push_u32_le(&mut blob, 1);
        push_u32_le(&mut blob, 8);
        // starts_in_segment @ 36 (24 B + 4 B padding -> 28 B, ends @ 64)
        push_u32_le(&mut blob, 24); // size
        blob.extend_from_slice(&4096u16.to_le_bytes()); // page_size
        blob.extend_from_slice(&DYLD_CHAINED_PTR_64_OFFSET.to_le_bytes()); // pointer_format
        push_u64_le(&mut blob, 0x4000); // segment_offset
        push_u32_le(&mut blob, 0); // max_valid_pointer
        blob.extend_from_slice(&1u16.to_le_bytes()); // page_count
        blob.extend_from_slice(&0x0010u16.to_le_bytes()); // page_start[0]
        push_u32_le(&mut blob, 0); // align padding to offset 64

        // import @ 64: lib_ordinal=1, weak=0, name_offset=1
        push_u32_le(&mut blob, 1 | (1 << 9));
        // symbols @ 68
        blob.extend_from_slice(b"\0_printf\0");

        let validated = validate_chained_fixups(&blob).unwrap();
        assert_eq!(validated.segments.len(), 1);
        assert_eq!(validated.imports.len(), 1);
        assert_eq!(validated.imports[0].lib_ordinal, 1);
        assert_eq!(validated.imports[0].symbol_name, "_printf");

        // Walk 2-entry page chain: rebase (next=2 -> +8 B) -> bind ordinal 0 (next=0).
        let mut page = vec![0u8; 64];
        let rebase_raw: u64 = 0x1234 | (2u64 << 51);
        let bind_raw: u64 = (1u64 << 63) | (3u64 << 24);
        page[0x10..0x18].copy_from_slice(&rebase_raw.to_le_bytes());
        page[0x18..0x20].copy_from_slice(&bind_raw.to_le_bytes());
        let steps = walk_chained_fixups_page(&page, 0x10, DYLD_CHAINED_PTR_64_OFFSET, 1).unwrap();
        assert_eq!(
            steps,
            vec![
                ChainedPtrDecode::Rebase {
                    target: 0x1234,
                    high8: 0,
                    next: 2,
                },
                ChainedPtrDecode::Bind {
                    ordinal: 0,
                    addend: 3,
                    next: 0,
                },
            ]
        );

        // Bind ordinal >= imports_count must fail closed.
        assert_eq!(
            decode_chained_ptr_64((1u64 << 63) | 1, DYLD_CHAINED_PTR_64_OFFSET, 1),
            Err(ChainedFixupsError::InvalidImportOrdinal)
        );
        // Overlapping header offsets must fail closed.
        let mut bad = blob;
        bad[8..12].copy_from_slice(&28u32.to_le_bytes()); // imports_offset == starts_offset
        assert_eq!(
            validate_chained_fixups(&bad),
            Err(ChainedFixupsError::InvalidLayout)
        );
        // Overflowing LinkeditData range must fail closed.
        assert_eq!(
            validate_chained_fixups_from_image(
                &[0u8; 8],
                LinkeditData {
                    dataoff: u32::MAX,
                    datasize: 16,
                }
            ),
            Err(ChainedFixupsError::InvalidLayout)
        );
    }

    #[test]
    fn atomic_mach_port_copy_move_revoke_and_aba_guard() {
        let tbl: darwin_abi::AtomicMachPortTable<2> = darwin_abi::AtomicMachPortTable::new();
        let p0 = tbl.alloc_receive().unwrap();
        let p1 = tbl.alloc_receive().unwrap();
        assert_eq!(
            tbl.alloc_receive(),
            Err(darwin_abi::MachPortError::TableFull)
        );

        tbl.make_send(p0).unwrap();
        tbl.copy_send(p0).unwrap();
        assert_eq!(tbl.total_live_refs(), 4);

        tbl.move_send_into(p0, p1).unwrap();
        assert_eq!(tbl.total_live_refs(), 4);

        // Revoking p0 blocks make_send, copy_send, and move_send_into while allowing drain.
        tbl.revoke(p0).unwrap();
        assert_eq!(tbl.make_send(p0), Err(darwin_abi::MachPortError::Revoked));
        assert_eq!(tbl.copy_send(p0), Err(darwin_abi::MachPortError::Revoked));
        assert_eq!(
            tbl.move_send_into(p0, p1),
            Err(darwin_abi::MachPortError::Revoked)
        );
        assert_eq!(
            tbl.move_send_into(p1, p0),
            Err(darwin_abi::MachPortError::Revoked)
        );
        assert_eq!(tbl.total_live_refs(), 4);

        // Drain p0 completely, reallocate slot 0, verify stale handle fails ABA check.
        assert!(tbl.destroy_receive(p0).unwrap());
        assert!(!tbl.dealloc_send(p0).unwrap());
        let p0_new = tbl.alloc_receive().unwrap();
        assert_eq!(p0_new.slot, p0.slot);
        assert_ne!(p0_new.generation, p0.generation);
        assert_eq!(
            tbl.make_send(p0),
            Err(darwin_abi::MachPortError::StaleGeneration)
        );
        assert_eq!(
            tbl.revoke(p0),
            Err(darwin_abi::MachPortError::StaleGeneration)
        );
        tbl.make_send(p0_new).unwrap();
        assert_eq!(tbl.total_live_refs(), 4);
    }

    #[test]
    fn metal_vulkan_typed_encoders_pipelines_and_blit_bounds() {
        let mut cb = metal_bridge::MetalCommandBuffer::new();
        let sh = metal_bridge::MetalShaderDesc {
            spirv_magic: 0x0723_0203,
            word_count: 16,
            binding_count: 4,
        };
        let render_pipe = metal_bridge::MetalRenderPipelineDesc {
            vertex_shader: sh,
            fragment_shader: sh,
            color_format: metal_bridge::MetalPixelFormat::Bgra8Unorm,
            depth_format: Some(metal_bridge::MetalPixelFormat::Depth32Float),
            sample_count: 4,
            blend_enabled: true,
        };
        let compute_pipe = metal_bridge::MetalComputePipelineDesc {
            compute_shader: sh,
            threads_per_threadgroup: [8, 8, 2],
        };
        let copy = metal_bridge::MetalBufferCopyDesc {
            src_offset: 16,
            dst_offset: 32,
            size: 64,
            src_len: 128,
            dst_len: 128,
        };

        cb.begin_typed_encoder(metal_bridge::MetalEncoderKind::Render)
            .unwrap();
        assert_eq!(
            cb.record_compute_dispatch(&compute_pipe),
            Err(metal_bridge::MetalBridgeError::EncoderMismatch)
        );
        let lowered_gfx = cb.record_render_draw(&render_pipe).unwrap();
        assert_eq!(
            lowered_gfx.bind_point,
            metal_bridge::VulkanBindPoint::Graphics
        );
        assert_eq!(
            lowered_gfx.color_format,
            metal_bridge::VulkanFormat::B8G8R8A8Unorm
        );
        assert_eq!(lowered_gfx.total_bindings, 8);
        cb.end_encoder().unwrap();

        cb.begin_typed_encoder(metal_bridge::MetalEncoderKind::Compute)
            .unwrap();
        let lowered_comp = cb.record_compute_dispatch(&compute_pipe).unwrap();
        assert_eq!(lowered_comp.total_threads, 128);
        cb.end_encoder().unwrap();

        cb.begin_typed_encoder(metal_bridge::MetalEncoderKind::Blit)
            .unwrap();
        cb.record_blit_copy(&copy).unwrap();
        let bad_copy = metal_bridge::MetalBufferCopyDesc {
            src_offset: u64::MAX - 4,
            size: 16,
            ..copy
        };
        assert_eq!(
            cb.record_blit_copy(&bad_copy),
            Err(metal_bridge::MetalBridgeError::OutOfBoundsCopy)
        );
        cb.end_encoder().unwrap();
        cb.commit().unwrap();

        assert_eq!(
            metal_bridge::MetalPixelFormat::Unknown(999).try_to_vulkan(),
            Err(metal_bridge::MetalBridgeError::UnsupportedPixelFormat)
        );
    }
}
