//! Zero-`kani::assume` bounded formal verification harnesses for `macho`.

use crate::header::{
    Endian, FAT_HEADER_SIZE, FatHeader, MACH_HEADER_64_SIZE, MAX_FAT_ALIGN_EXP, MAX_FAT_ARCHES,
    MachHeader64, validate_fat_arch_bounds,
};
use crate::load_cmd::{
    VM_PROT_EXECUTE, VM_PROT_WRITE, parse_linkedit_data, validate_load_cmd_frame,
};
use crate::validate::parse_code_signature_superblob;

#[kani::proof]
fn kani_macho_header_parse_never_panics() {
    let raw: [u8; MACH_HEADER_64_SIZE] = kani::any();
    if let Ok(hdr) = MachHeader64::parse(&raw) {
        let _ = hdr.is_pie();
        let _ = hdr.cputype.raw();
    }
}

#[kani::proof]
fn kani_fat_header_select_never_panics() {
    let hdr_raw: [u8; FAT_HEADER_SIZE] = kani::any();
    if let Ok(hdr) = FatHeader::parse(&hdr_raw) {
        assert!(hdr.nfat_arch >= 1 && hdr.nfat_arch <= MAX_FAT_ARCHES);
    }

    let data_len: u64 = kani::any();
    let table_end: u64 = kani::any();
    let slice_off: u64 = kani::any();
    let slice_size: u64 = kani::any();
    let align: u32 = kani::any();
    if validate_fat_arch_bounds(data_len, table_end, slice_off, slice_size, align).is_ok() {
        assert!(align <= MAX_FAT_ALIGN_EXP);
        assert!(slice_size > 0);
        assert!(slice_off >= table_end);
        assert!((slice_off & ((1u64 << align) - 1)) == 0);
        assert!(slice_off.checked_add(slice_size).unwrap() <= data_len);
    }
}

#[kani::proof]
fn kani_load_cmd_iter_bounded_and_safe() {
    let cmds_len: usize = kani::any();
    let pos: usize = kani::any();
    let cmdsize: usize = kani::any();
    if let Ok(end) = validate_load_cmd_frame(cmds_len, pos, cmdsize) {
        assert!(cmdsize >= 8);
        assert!((cmdsize & 3) == 0);
        assert!(end >= pos);
        assert!(end <= cmds_len);
        assert!(end - pos == cmdsize);
    }

    let raw: [u8; 16] = kani::any();
    let endian = if kani::any::<bool>() {
        Endian::Big
    } else {
        Endian::Little
    };
    let _ = parse_linkedit_data(&raw, endian);
}

#[kani::proof]
fn kani_dyld_wx_mask_check() {
    let initprot: u32 = kani::any();
    let maxprot: u32 = kani::any();
    let wx_init =
        (initprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE);
    let wx_max = (maxprot & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE);
    assert_eq!(
        wx_init,
        (initprot & VM_PROT_WRITE != 0) && (initprot & VM_PROT_EXECUTE != 0)
    );
    assert_eq!(
        wx_max,
        (maxprot & VM_PROT_WRITE != 0) && (maxprot & VM_PROT_EXECUTE != 0)
    );
}

#[kani::proof]
#[kani::unwind(5)]
fn kani_code_sig_superblob_bounds_safe() {
    let mut raw: [u8; 32] = kani::any();
    let count = u32::from(kani::any::<u8>() & 0x03);
    raw[8..12].copy_from_slice(&count.to_be_bytes());
    if let Ok(cs) = parse_code_signature_superblob(&raw) {
        assert!(cs.length as usize <= raw.len());
        assert!(cs.length as usize >= 12);
    }
}

#[kani::proof]
fn kani_fat_slices_overlap_symmetric_and_safe() {
    let a = crate::header::FatArch {
        cputype: crate::header::CpuType::Arm64,
        cpusubtype: 0,
        offset: kani::any(),
        size: kani::any(),
        align: 12,
    };
    let b = crate::header::FatArch {
        cputype: crate::header::CpuType::X86_64,
        cpusubtype: 0,
        offset: kani::any(),
        size: kani::any(),
        align: 12,
    };
    let ab = crate::header::fat_slices_overlap(&a, &b);
    let ba = crate::header::fat_slices_overlap(&b, &a);
    assert_eq!(ab, ba);
    if let Ok(false) = ab {
        let a_end = a.offset.checked_add(a.size).unwrap();
        let b_end = b.offset.checked_add(b.size).unwrap();
        assert!(a_end <= b.offset || b_end <= a.offset);
    }
}

#[kani::proof]
fn kani_chained_fixups_header_and_ptr64_safe() {
    let raw: [u8; crate::chained_fixups::DYLD_CHAINED_FIXUPS_HEADER_SIZE] = kani::any();
    if let Ok(hdr) = crate::chained_fixups::ChainedFixupsHeader::parse(&raw) {
        assert_eq!(hdr.fixups_version, 0);
        assert_eq!(hdr.symbols_format, 0);
        assert!(hdr.imports_count <= crate::chained_fixups::MAX_CHAINED_IMPORTS);
        assert!(hdr.starts_offset <= hdr.imports_offset);
        assert!(hdr.imports_offset <= hdr.symbols_offset);
    }

    let ptr_word: u64 = kani::any();
    let imports_count: u32 = kani::any();
    if let Ok(decoded) = crate::chained_fixups::decode_chained_ptr_64(
        ptr_word,
        crate::chained_fixups::DYLD_CHAINED_PTR_64_OFFSET,
        imports_count,
    ) {
        if let crate::chained_fixups::ChainedPtrDecode::Bind { ordinal, .. } = decoded {
            assert!(ordinal < imports_count);
        }
    }
}
