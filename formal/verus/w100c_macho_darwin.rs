//! Standalone Verus model for `elysia-macho` (`DAB-1842`, Milestone M43.1).
//!
//! Run with: `verus formal/verus/w100c_macho_darwin.rs`.

use vstd::prelude::*;

verus! {

pub const FAT_MAGIC: u32 = 0xCAFEBABE;
pub const MH_MAGIC_64: u32 = 0xFEEDFACF;
pub const VM_PROT_READ: u32 = 1;
pub const VM_PROT_WRITE: u32 = 2;
pub const VM_PROT_EXECUTE: u32 = 4;
pub const MAX_FAT_SLICES: usize = 8;
pub const MAX_LOAD_COMMANDS: u32 = 128;
pub const MAX_SIZEOFCMDS: u32 = 65536;
pub const MAX_CHAINED_FIXUPS: u32 = 4096;
pub const MAX_SLICE_BYTES: u64 = 268435456;

pub const BSD_SYSCALL_CLASS_SHIFT: u32 = 24;
pub const MACH_TRAP_CLASS: u32 = 1;
pub const BSD_SYSCALL_CLASS: u32 = 2;
pub const MAX_BSD_SYSCALL_NUM: u32 = 600;
pub const MAX_MACH_MSG_BYTES: u32 = 16384;
pub const MAX_KQUEUE_EVENTS: usize = 256;
pub const MAX_DISPATCH_CONCURRENCY: u32 = 64;
pub const MAX_APFS_PATH_BYTES: usize = 1024;

pub const MIN_AUDIO_SAMPLE_RATE: u32 = 8000;
pub const MAX_AUDIO_SAMPLE_RATE: u32 = 192000;
pub const MAX_AUDIO_CHANNELS: u32 = 32;
pub const MAX_AUDIO_FRAMES: u32 = 4096;
pub const MAX_METALLIB_BYTES: u32 = 16777216;
pub const MAX_SHADER_FUNCTIONS: u32 = 512;

pub const DARWIN_FAULT_BIT: u64 = 0x8000000000000000;
pub const DARWIN_EPOCH_SHIFT: u32 = 32;
pub const DARWIN_EPOCH_MASK: u32 = 0x7FFFFFFF;
pub const DARWIN_LOADED_MASK: u32 = 0xFFFFFFFF;

pub fn check_wx_prot(initprot: u32, maxprot: u32) -> (ok: bool)
    ensures
        ok <==> ((initprot & !7u32) == 0
            && (maxprot & !7u32) == 0
            && !((initprot & VM_PROT_WRITE) != 0 && (initprot & VM_PROT_EXECUTE) != 0)
            && !((maxprot & VM_PROT_WRITE) != 0 && (maxprot & VM_PROT_EXECUTE) != 0)
            && (initprot & !maxprot) == 0),
{
    if (initprot & !7u32) != 0 || (maxprot & !7u32) != 0 {
        return false;
    }
    if (initprot & VM_PROT_WRITE) != 0 && (initprot & VM_PROT_EXECUTE) != 0 {
        return false;
    }
    if (maxprot & VM_PROT_WRITE) != 0 && (maxprot & VM_PROT_EXECUTE) != 0 {
        return false;
    }
    (initprot & !maxprot) == 0
}

pub fn check_chained_rebase(image_base: u64, target_offset: u64, max_image_size: u64) -> (res: Option<u64>)
    ensures
        (max_image_size > 0 && target_offset < max_image_size && image_base <= u64::MAX - target_offset)
            ==> res.is_some(),
        match res {
            Some(addr) =>
                max_image_size > 0
                    && target_offset < max_image_size
                    && addr >= image_base
                    && addr - image_base == target_offset,
            None => true,
        },
{
    if max_image_size == 0 || target_offset >= max_image_size {
        return None;
    }
    if image_base > u64::MAX - target_offset {
        return None;
    }
    Some(image_base + target_offset)
}

pub fn check_mach_msg2_valid(size: u32, remote_port: u32, has_cap: bool) -> (ok: bool)
    ensures
        ok <==> (has_cap && size >= 24 && size <= MAX_MACH_MSG_BYTES && size % 4 == 0 && remote_port != 0),
{
    has_cap && size >= 24 && size <= MAX_MACH_MSG_BYTES && size % 4 == 0 && remote_port != 0
}

pub fn check_audio_format_valid(rate: u32, channels: u32, bits: u16, frames: u32) -> (ok: bool)
    ensures
        ok <==> (rate >= MIN_AUDIO_SAMPLE_RATE
            && rate <= MAX_AUDIO_SAMPLE_RATE
            && channels >= 1
            && channels <= MAX_AUDIO_CHANNELS
            && (bits == 16 || bits == 24 || bits == 32)
            && frames >= 1
            && frames <= MAX_AUDIO_FRAMES),
{
    if rate < MIN_AUDIO_SAMPLE_RATE || rate > MAX_AUDIO_SAMPLE_RATE {
        return false;
    }
    if channels == 0 || channels > MAX_AUDIO_CHANNELS {
        return false;
    }
    if bits != 16 && bits != 24 && bits != 32 {
        return false;
    }
    frames > 0 && frames <= MAX_AUDIO_FRAMES
}

pub fn pack_latch_model(epoch: u32, loaded: u32, faulted: bool) -> (raw: u64)
    ensures
        ((raw & DARWIN_FAULT_BIT) != 0) == faulted,
        (((raw >> DARWIN_EPOCH_SHIFT) as u32) & DARWIN_EPOCH_MASK) == (epoch & DARWIN_EPOCH_MASK),
        ((raw as u32) & DARWIN_LOADED_MASK) == loaded,
{
    let fault: u64 = if faulted { DARWIN_FAULT_BIT } else { 0u64 };
    let ep: u64 = ((epoch & DARWIN_EPOCH_MASK) as u64) << DARWIN_EPOCH_SHIFT;
    let raw: u64 = fault | ep | (loaded as u64);
    assert(((raw & DARWIN_FAULT_BIT) != 0) == faulted) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (loaded as u64));
    assert((((raw >> 32u32) as u32) & 0x7FFFFFFFu32) == (epoch & 0x7FFFFFFFu32)) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (loaded as u64));
    assert(((raw as u32) & 0xFFFFFFFFu32) == loaded) by (bit_vector)
        requires
            fault == (if faulted { 0x8000000000000000u64 } else { 0u64 }),
            ep == (((epoch & 0x7FFFFFFFu32) as u64) << 32u32),
            raw == (fault | ep | (loaded as u64));
    raw
}

pub fn proof_macho_darwin_smoke() {
    assert(((5u32 & !7u32) == 0)
        && !((5u32 & 2u32) != 0 && (5u32 & 4u32) != 0)
        && ((5u32 & !5u32) == 0)) by (bit_vector);
    let wx_ok = check_wx_prot(5, 5);
    assert(wx_ok);
    assert((7u32 & 2u32) != 0 && (7u32 & 4u32) != 0) by (bit_vector);
    let wx_bad = check_wx_prot(7, 7);
    assert(!wx_bad);
    let reb = check_chained_rebase(0x100000000u64, 0x200u64, 0x4000u64);
    assert(reb.is_some());
    let msg_ok = check_mach_msg2_valid(32, 7, true);
    assert(msg_ok);
    let aud_ok = check_audio_format_valid(48000, 2, 32, 64);
    assert(aud_ok);
    let latched = pack_latch_model(2, 1, true);
    assert((latched & DARWIN_FAULT_BIT) != 0);
}

} // verus!

fn main() {}
