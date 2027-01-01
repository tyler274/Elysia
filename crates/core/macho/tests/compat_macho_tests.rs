//! Integration tests for `elysia-macho` (synthetic clean-room inputs only).

use macho::compat::{
    ApfsHookOp, ApfsHookRequest, ArchKind, AtomicDarwinLatch, BSD_SYSCALL_CLASS,
    BSD_SYSCALL_CLASS_SHIFT, CAP_APFS_CLONE, CAP_BSD_FS, CAP_BSD_PROC, CAP_DISPATCH, CAP_KQUEUE,
    CAP_MACH_IPC, CPU_TYPE_ARM64, CPU_TYPE_X86_64, CoreAudioStreamDesc, DarwinSyscallRoute,
    DispatchQueueConfig, FAT_MAGIC, KqueueEventSpec, LC_DYLD_CHAINED_FIXUPS, LC_MAIN,
    LC_SEGMENT_64, MACH_TRAP_CLASS, METALLIB_MAGIC, MH_MAGIC_64, MachMsg2Header, MachoError,
    MetalSpirvLowerer, MetalStage, StubMetalLowerer, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE,
    ZfsBackingTarget, decode_darwin_syscall, parse_fat_slices, parse_macho64,
    plan_coreaudio_to_pipewire, resolve_chained_rebase, select_fat_slice, validate_apfs_hook,
    validate_chained_fixups_header, validate_dispatch_queue, validate_kqueue_batch,
    validate_mach_msg2, validate_metallib_header, validate_wx_prot,
};

fn build_synthetic_fat32() -> Vec<u8> {
    let mut img = vec![0u8; 256];
    img[0..4].copy_from_slice(&FAT_MAGIC.to_be_bytes());
    img[4..8].copy_from_slice(&2u32.to_be_bytes());
    // Slice 0: x86_64 at offset 64, size 64.
    img[8..12].copy_from_slice(&CPU_TYPE_X86_64.to_be_bytes());
    img[16..20].copy_from_slice(&64u32.to_be_bytes());
    img[20..24].copy_from_slice(&64u32.to_be_bytes());
    img[24..28].copy_from_slice(&12u32.to_be_bytes());
    // Slice 1: arm64 at offset 128, size 96.
    img[28..32].copy_from_slice(&CPU_TYPE_ARM64.to_be_bytes());
    img[36..40].copy_from_slice(&128u32.to_be_bytes());
    img[40..44].copy_from_slice(&96u32.to_be_bytes());
    img[44..48].copy_from_slice(&14u32.to_be_bytes());
    img
}

fn build_synthetic_macho64(initprot: u32, maxprot: u32) -> Vec<u8> {
    let sizeofcmds = 72u32 + 24 + 16;
    let total = 32usize + sizeofcmds as usize + 64;
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    buf[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    buf[12..16].copy_from_slice(&2u32.to_le_bytes()); // filetype
    buf[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds
    buf[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());

    // LC_SEGMENT_64 (72 bytes at offset 32)
    let seg = 32;
    buf[seg..seg + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    buf[seg + 4..seg + 8].copy_from_slice(&72u32.to_le_bytes());
    buf[seg + 8..seg + 14].copy_from_slice(b"__TEXT");
    buf[seg + 24..seg + 32].copy_from_slice(&0x1_0000_0000u64.to_le_bytes()); // vmaddr
    buf[seg + 32..seg + 40].copy_from_slice(&0x4000u64.to_le_bytes()); // vmsize
    buf[seg + 40..seg + 48].copy_from_slice(&0u64.to_le_bytes()); // fileoff
    buf[seg + 48..seg + 56].copy_from_slice(&(total as u64).to_le_bytes()); // filesize
    buf[seg + 56..seg + 60].copy_from_slice(&maxprot.to_le_bytes());
    buf[seg + 60..seg + 64].copy_from_slice(&initprot.to_le_bytes());

    // LC_MAIN (24 bytes at offset 104)
    let main_cmd = 104;
    buf[main_cmd..main_cmd + 4].copy_from_slice(&LC_MAIN.to_le_bytes());
    buf[main_cmd + 4..main_cmd + 8].copy_from_slice(&24u32.to_le_bytes());
    buf[main_cmd + 8..main_cmd + 16].copy_from_slice(&144u64.to_le_bytes()); // entryoff

    // LC_DYLD_CHAINED_FIXUPS (16 bytes at offset 128)
    let fix_cmd = 128;
    buf[fix_cmd..fix_cmd + 4].copy_from_slice(&LC_DYLD_CHAINED_FIXUPS.to_le_bytes());
    buf[fix_cmd + 4..fix_cmd + 8].copy_from_slice(&16u32.to_le_bytes());
    buf[fix_cmd + 8..fix_cmd + 12].copy_from_slice(&144u32.to_le_bytes()); // dataoff
    buf[fix_cmd + 12..fix_cmd + 16].copy_from_slice(&32u32.to_le_bytes()); // datasize

    // Minimal chained fixups header at offset 144 (version 0, offsets 0, imports_count 2).
    buf[144 + 16..144 + 20].copy_from_slice(&2u32.to_le_bytes());
    buf
}

#[test]
fn universal_fat_and_thin_macho64_parsing_and_wx() {
    let fat = build_synthetic_fat32();
    let slices = parse_fat_slices(&fat).unwrap();
    assert_eq!(slices.len(), 2);
    assert_eq!(
        select_fat_slice(&slices, ArchKind::X86_64).unwrap().offset,
        64
    );
    assert_eq!(select_fat_slice(&slices, ArchKind::Arm64).unwrap().size, 96);

    // Reject overlapping slices.
    let mut overlap = fat.clone();
    overlap[36..40].copy_from_slice(&96u32.to_be_bytes());
    assert_eq!(
        parse_fat_slices(&overlap),
        Err(MachoError::InvalidSliceBounds)
    );

    // Valid RX segment parses cleanly.
    let ok_img = build_synthetic_macho64(
        VM_PROT_READ | VM_PROT_EXECUTE,
        VM_PROT_READ | VM_PROT_EXECUTE,
    );
    let parsed = parse_macho64(&ok_img).unwrap();
    assert_eq!(parsed.header.arch, ArchKind::Arm64);
    assert_eq!(parsed.segments.len(), 1);
    assert_eq!(parsed.entry.unwrap().entryoff, 144);
    let (off, sz) = parsed.chained_fixups_blob.unwrap();
    let fix = validate_chained_fixups_header(&ok_img[off as usize..(off + sz) as usize]).unwrap();
    assert_eq!(fix.imports_count, 2);
    assert_eq!(
        resolve_chained_rebase(0x1_0000_0000, 0x200, 0x4000),
        Ok(0x1_0000_0200)
    );
    assert_eq!(
        resolve_chained_rebase(u64::MAX - 4, 8, 16),
        Err(MachoError::ArithmeticOverflow)
    );

    // Strict W^X rejection.
    let wx_img = build_synthetic_macho64(
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE,
    );
    assert_eq!(parse_macho64(&wx_img), Err(MachoError::WxViolation));
    assert_eq!(
        validate_wx_prot(
            VM_PROT_WRITE | VM_PROT_EXECUTE,
            VM_PROT_WRITE | VM_PROT_EXECUTE
        ),
        Err(MachoError::WxViolation)
    );
}

#[test]
fn darwin_syscalls_ipc_and_apfs_hooks() {
    let bsd_read = (BSD_SYSCALL_CLASS << BSD_SYSCALL_CLASS_SHIFT) | 3;
    let bsd_pid = (BSD_SYSCALL_CLASS << BSD_SYSCALL_CLASS_SHIFT) | 20;
    let mach_trap = (MACH_TRAP_CLASS << BSD_SYSCALL_CLASS_SHIFT) | 28;
    assert_eq!(
        decode_darwin_syscall(bsd_read, 0),
        Err(MachoError::CapabilityDenied)
    );
    assert_eq!(
        decode_darwin_syscall(bsd_read, CAP_BSD_FS),
        Ok(DarwinSyscallRoute::BsdFilesystem(3))
    );
    assert_eq!(
        decode_darwin_syscall(bsd_pid, CAP_BSD_PROC),
        Ok(DarwinSyscallRoute::BsdProcess(20))
    );
    assert_eq!(
        decode_darwin_syscall(mach_trap, CAP_MACH_IPC),
        Ok(DarwinSyscallRoute::MachTrap(28))
    );
    assert_eq!(
        decode_darwin_syscall(
            (BSD_SYSCALL_CLASS << BSD_SYSCALL_CLASS_SHIFT) | 599,
            CAP_BSD_FS | CAP_BSD_PROC
        ),
        Err(MachoError::SyscallDenied)
    );

    let msg = MachMsg2Header {
        bits: 0,
        size: 32,
        remote_port: 7,
        local_port: 3,
        id: 100,
    };
    assert_eq!(validate_mach_msg2(msg, CAP_MACH_IPC), Ok(()));
    assert_eq!(
        validate_mach_msg2(MachMsg2Header { size: 25, ..msg }, CAP_MACH_IPC),
        Err(MachoError::InvalidMachMsg)
    );
    assert_eq!(
        validate_kqueue_batch(
            KqueueEventSpec {
                changelist_len: 4,
                eventlist_len: 4
            },
            CAP_KQUEUE
        ),
        Ok(())
    );
    assert_eq!(
        validate_dispatch_queue(
            DispatchQueueConfig {
                max_concurrency: 1,
                serial: true,
                stack_bytes: 65_536
            },
            CAP_DISPATCH
        ),
        Ok(())
    );

    assert_eq!(
        validate_apfs_hook(
            ApfsHookRequest {
                op: ApfsHookOp::LookupCaseInsensitive,
                path: "/Users/alice/App"
            },
            0
        ),
        Ok(ZfsBackingTarget::ZfsCaseInsensitiveLookup)
    );
    assert_eq!(
        validate_apfs_hook(
            ApfsHookRequest {
                op: ApfsHookOp::CloneFile,
                path: "/Users/alice/file.bin"
            },
            0
        ),
        Err(MachoError::CapabilityDenied)
    );
    assert_eq!(
        validate_apfs_hook(
            ApfsHookRequest {
                op: ApfsHookOp::CloneFile,
                path: "/Users/alice/file.bin"
            },
            CAP_APFS_CLONE
        ),
        Ok(ZfsBackingTarget::ZfsReflinkClone)
    );
    for denied in [
        "//boot/efi",
        "//dev/sdd",
        "/ETC/passwd",
        "/var/lib/sbctl/keys",
        "/Users/../boot/efi",
        "/Users/a\x7fb",
    ] {
        assert_eq!(
            validate_apfs_hook(
                ApfsHookRequest {
                    op: ApfsHookOp::LookupCaseInsensitive,
                    path: denied
                },
                CAP_APFS_CLONE
            ),
            Err(MachoError::InvalidApfsPath),
            "expected denial for {denied}"
        );
    }
}

#[test]
fn coreaudio_and_metal_bridge_contracts() {
    let plan = plan_coreaudio_to_pipewire(CoreAudioStreamDesc {
        sample_rate_hz: 48_000,
        channels: 2,
        bits_per_sample: 32,
        frames_per_callback: 64,
    })
    .unwrap();
    assert_eq!(plan.buffer_bytes, 512);
    assert_eq!(plan.quantum_ns, 1_333_333);

    let mut mtlb = vec![0u8; 32];
    mtlb[0..4].copy_from_slice(&METALLIB_MAGIC);
    mtlb[4..6].copy_from_slice(&2u16.to_le_bytes());
    mtlb[6..8].copy_from_slice(&7u16.to_le_bytes());
    mtlb[8..12].copy_from_slice(&32u32.to_le_bytes());
    mtlb[12..16].copy_from_slice(&1u32.to_le_bytes());
    let hdr = validate_metallib_header(&mtlb).unwrap();
    assert_eq!(hdr.function_count, 1);
    assert_eq!(
        StubMetalLowerer.lower_metallib(hdr, MetalStage::Compute, &mtlb[16..]),
        Err(MachoError::UnsupportedShader)
    );
    assert_eq!(
        StubMetalLowerer.lower_metallib(hdr, MetalStage::Compute, &[]),
        Err(MachoError::InvalidMetallib)
    );
}

#[test]
fn darwin_latch_fault_absorbs() {
    let latch = AtomicDarwinLatch::new(2, 1);
    assert!(!latch.is_faulted());
    assert_eq!(latch.record_slice_loaded(), (2, 2, false));
    assert_eq!(latch.latch_fault(), (2, 2, true));
    assert_eq!(latch.record_slice_loaded(), (2, 3, true));
    assert_eq!(latch.advance_epoch(), (3, 3, true));
    assert!(latch.is_faulted());
}

#[test]
fn macho64_rejects_bad_nsects_overlap_and_duplicate_singletons() {
    // nsects = 1 inside a 72-byte LC_SEGMENT_64 command must fail closed.
    let mut bad_nsects = build_synthetic_macho64(VM_PROT_READ, VM_PROT_READ);
    bad_nsects[96..100].copy_from_slice(&1u32.to_le_bytes());
    assert_eq!(
        parse_macho64(&bad_nsects),
        Err(MachoError::InvalidLoadCommand)
    );
    bad_nsects[96..100].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        parse_macho64(&bad_nsects),
        Err(MachoError::InvalidLoadCommand)
    );

    // Overlapping LC_SEGMENT_64 virtual address ranges must fail closed.
    let sizeofcmds = 72u32 * 2;
    let mut overlap = vec![0u8; 32 + sizeofcmds as usize + 64];
    overlap[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    overlap[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    overlap[12..16].copy_from_slice(&2u32.to_le_bytes());
    overlap[16..20].copy_from_slice(&2u32.to_le_bytes());
    overlap[20..24].copy_from_slice(&sizeofcmds.to_le_bytes());
    for (idx, vmaddr) in [0x1_0000_0000u64, 0x1_0000_2000u64].into_iter().enumerate() {
        let seg = 32 + idx * 72;
        overlap[seg..seg + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
        overlap[seg + 4..seg + 8].copy_from_slice(&72u32.to_le_bytes());
        overlap[seg + 24..seg + 32].copy_from_slice(&vmaddr.to_le_bytes());
        overlap[seg + 32..seg + 40].copy_from_slice(&0x4000u64.to_le_bytes());
        overlap[seg + 56..seg + 60].copy_from_slice(&VM_PROT_READ.to_le_bytes());
        overlap[seg + 60..seg + 64].copy_from_slice(&VM_PROT_READ.to_le_bytes());
    }
    assert_eq!(
        parse_macho64(&overlap),
        Err(MachoError::InvalidSegmentBounds)
    );

    // Duplicate LC_MAIN must fail closed.
    let mut dup_main = vec![0u8; 32 + 48 + 16];
    dup_main[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    dup_main[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    dup_main[12..16].copy_from_slice(&2u32.to_le_bytes());
    dup_main[16..20].copy_from_slice(&2u32.to_le_bytes());
    dup_main[20..24].copy_from_slice(&48u32.to_le_bytes());
    for idx in 0..2 {
        let cmd = 32 + idx * 24;
        dup_main[cmd..cmd + 4].copy_from_slice(&LC_MAIN.to_le_bytes());
        dup_main[cmd + 4..cmd + 8].copy_from_slice(&24u32.to_le_bytes());
        dup_main[cmd + 8..cmd + 16].copy_from_slice(&80u64.to_le_bytes());
    }
    assert_eq!(
        parse_macho64(&dup_main),
        Err(MachoError::InvalidLoadCommand)
    );

    // Duplicate LC_DYLD_CHAINED_FIXUPS must fail closed.
    let mut dup_fix = vec![0u8; 32 + 32 + 32];
    dup_fix[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    dup_fix[4..8].copy_from_slice(&CPU_TYPE_ARM64.to_le_bytes());
    dup_fix[12..16].copy_from_slice(&2u32.to_le_bytes());
    dup_fix[16..20].copy_from_slice(&2u32.to_le_bytes());
    dup_fix[20..24].copy_from_slice(&32u32.to_le_bytes());
    for idx in 0..2 {
        let cmd = 32 + idx * 16;
        dup_fix[cmd..cmd + 4].copy_from_slice(&LC_DYLD_CHAINED_FIXUPS.to_le_bytes());
        dup_fix[cmd + 4..cmd + 8].copy_from_slice(&16u32.to_le_bytes());
        dup_fix[cmd + 8..cmd + 12].copy_from_slice(&64u32.to_le_bytes());
        dup_fix[cmd + 12..cmd + 16].copy_from_slice(&32u32.to_le_bytes());
    }
    assert_eq!(parse_macho64(&dup_fix), Err(MachoError::InvalidLoadCommand));
}

#[test]
fn chained_fixups_header_rejects_overlap_and_oob_imports() {
    let mut blob = [0u8; 36];
    // starts_offset overlapping 28-byte header
    blob[4..8].copy_from_slice(&16u32.to_le_bytes());
    assert_eq!(
        validate_chained_fixups_header(&blob),
        Err(MachoError::InvalidFixup)
    );
    blob[4..8].copy_from_slice(&0u32.to_le_bytes());
    // imports_offset overlapping header
    blob[8..12].copy_from_slice(&12u32.to_le_bytes());
    assert_eq!(
        validate_chained_fixups_header(&blob),
        Err(MachoError::InvalidFixup)
    );
    blob[8..12].copy_from_slice(&0u32.to_le_bytes());
    // symbols_offset overlapping header
    blob[12..16].copy_from_slice(&8u32.to_le_bytes());
    assert_eq!(
        validate_chained_fixups_header(&blob),
        Err(MachoError::InvalidFixup)
    );
    blob[12..16].copy_from_slice(&0u32.to_le_bytes());
    // imports_offset = 28 with 4 entries (28 + 16 = 44 > 36)
    blob[8..12].copy_from_slice(&28u32.to_le_bytes());
    blob[16..20].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(
        validate_chained_fixups_header(&blob),
        Err(MachoError::InvalidFixup)
    );
    // imports_offset = 28 with 2 entries (28 + 8 = 36 <= 36)
    blob[16..20].copy_from_slice(&2u32.to_le_bytes());
    assert!(validate_chained_fixups_header(&blob).is_ok());
}
