//! Zero-`assume` Kani bounded model-checking proofs for `elysia-macho`.

use super::bridges::{
    CoreAudioStreamDesc, MAX_AUDIO_CHANNELS, MAX_AUDIO_FRAMES, MAX_AUDIO_SAMPLE_RATE,
    MIN_AUDIO_SAMPLE_RATE, validate_coreaudio_stream,
};
use super::darwin_ipc::{
    CAP_BSD_FS, CAP_BSD_PROC, CAP_MACH_IPC, MAX_MACH_MSG_BYTES, MachMsg2Header,
    decode_darwin_syscall, validate_mach_msg2,
};
use super::latch::{DARWIN_EPOCH_MASK, pack_darwin_latch, unpack_darwin_latch};
use super::macho_loader::{
    MAX_CHAINED_FIXUPS, VM_PROT_EXECUTE, VM_PROT_WRITE, resolve_chained_rebase,
    validate_chained_fixups_header, validate_wx_prot,
};

#[kani::proof]
fn kani_wx_prot_never_allows_write_and_execute() {
    let initprot: u32 = kani::any();
    let maxprot: u32 = kani::any();
    if validate_wx_prot(initprot, maxprot).is_ok() {
        assert!(!((initprot & VM_PROT_WRITE) != 0 && (initprot & VM_PROT_EXECUTE) != 0));
        assert!(!((maxprot & VM_PROT_WRITE) != 0 && (maxprot & VM_PROT_EXECUTE) != 0));
        assert_eq!(initprot & !maxprot, 0);
    }
}

#[kani::proof]
fn kani_chained_rebase_bounds_and_no_overflow() {
    let image_base: u64 = kani::any();
    let target_offset: u64 = kani::any();
    let max_image_size: u64 = kani::any();
    if let Ok(resolved) = resolve_chained_rebase(image_base, target_offset, max_image_size) {
        assert!(max_image_size > 0);
        assert!(target_offset < max_image_size);
        assert!(resolved >= image_base);
        assert_eq!(resolved - image_base, target_offset);
    }
}

#[kani::proof]
fn kani_darwin_syscall_and_mach_msg2_fail_closed() {
    let raw_num: u32 = kani::any();
    assert!(decode_darwin_syscall(raw_num, 0).is_err());
    let _ = CAP_BSD_FS | CAP_BSD_PROC;

    let hdr = MachMsg2Header {
        bits: kani::any(),
        size: kani::any(),
        remote_port: kani::any(),
        local_port: kani::any(),
        id: kani::any(),
    };
    assert!(validate_mach_msg2(hdr, 0).is_err());
    if validate_mach_msg2(hdr, CAP_MACH_IPC).is_ok() {
        assert!(hdr.size >= 24 && hdr.size <= MAX_MACH_MSG_BYTES);
        assert!(hdr.size.is_multiple_of(4));
        assert!(hdr.remote_port != 0);
    }
}

#[kani::proof]
fn kani_coreaudio_stream_bounds_sound() {
    let desc = CoreAudioStreamDesc {
        sample_rate_hz: kani::any(),
        channels: kani::any(),
        bits_per_sample: kani::any(),
        frames_per_callback: kani::any(),
    };
    if validate_coreaudio_stream(desc).is_ok() {
        assert!(
            desc.sample_rate_hz >= MIN_AUDIO_SAMPLE_RATE
                && desc.sample_rate_hz <= MAX_AUDIO_SAMPLE_RATE
        );
        assert!(desc.channels >= 1 && desc.channels <= MAX_AUDIO_CHANNELS);
        assert!(desc.frames_per_callback >= 1 && desc.frames_per_callback <= MAX_AUDIO_FRAMES);
    }
}

#[kani::proof]
fn kani_validate_chained_fixups_header_bounds() {
    let blob: [u8; 40] = kani::any();
    if let Ok(hdr) = validate_chained_fixups_header(&blob) {
        assert_eq!(hdr.fixups_version, 0);
        assert!(hdr.imports_count <= MAX_CHAINED_FIXUPS);
        assert!(hdr.starts_offset == 0 || hdr.starts_offset >= 28);
        assert!(hdr.imports_offset == 0 || hdr.imports_offset >= 28);
        assert!(hdr.symbols_offset == 0 || hdr.symbols_offset >= 28);
        assert!((hdr.starts_offset as usize) <= blob.len());
        assert!((hdr.imports_offset as usize) <= blob.len());
        assert!((hdr.symbols_offset as usize) <= blob.len());
        if hdr.imports_offset != 0 && hdr.imports_count > 0 {
            let end = (hdr.imports_offset as usize) + (hdr.imports_count as usize) * 4;
            assert!(end <= blob.len());
        }
    }
}

#[kani::proof]
fn kani_darwin_latch_roundtrip_and_fault_absorbing() {
    let epoch: u32 = kani::any();
    let loaded: u32 = kani::any();
    let faulted: bool = kani::any();
    let word = pack_darwin_latch(epoch, loaded, faulted);
    let (e2, l2, f2) = unpack_darwin_latch(word);
    assert_eq!(e2, epoch & DARWIN_EPOCH_MASK);
    assert_eq!(l2, loaded);
    assert_eq!(f2, faulted);
    let (_, _, f3) = unpack_darwin_latch(pack_darwin_latch(epoch, loaded, true));
    assert!(f3);
}
