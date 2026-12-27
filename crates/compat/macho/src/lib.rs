//! Clean-room `no_std` macOS binary compatibility foundation (`DAB-1842`, Milestone M43.1).
//!
//! Licensed `MIT OR Apache-2.0`. Zero Apple SDK/framework headers, zero
//! APSL/GPL source code, and zero committed macOS binaries or blobs.
//!
//! - `macho_loader`: Universal/Fat Mach-O (`x86_64`, `arm64`) parser, W^X
//!   enforcement, and `dyld4` chained-fixups bounds checking.
//! - `darwin_ipc`: Capability-bounded Darwin BSD syscall, `mach_msg2`,
//!   `kqueue`, `libdispatch`, and APFS-to-ZFS hook contracts.
//! - `bridges`: CoreAudio to `elysian-pipewire` and Metal `MTLB` to Vulkan 1.3
//!   SPIR-V clean-room bridge contracts.
//! - `latch`: Lock-free absorbing loader fault and epoch latch.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bridges;
pub mod darwin_ipc;
pub mod latch;
pub mod macho_loader;

#[cfg(kani)]
mod kani_proofs;

#[cfg(all(test, loom))]
mod loom_tests;

pub use bridges::{
    CoreAudioStreamDesc, LoweredSpirvSummary, MAX_AUDIO_CHANNELS, MAX_AUDIO_FRAMES,
    MAX_AUDIO_SAMPLE_RATE, MAX_METALLIB_BYTES, MAX_SHADER_FUNCTIONS, MAX_SPIRV_WORDS,
    METALLIB_MAGIC, MIN_AUDIO_SAMPLE_RATE, MetalSpirvLowerer, MetalStage, MetallibHeader,
    PipewireBridgePlan, StubMetalLowerer, plan_coreaudio_to_pipewire, validate_coreaudio_stream,
    validate_metallib_header,
};
pub use darwin_ipc::{
    ApfsHookOp, ApfsHookRequest, BSD_SYSCALL_CLASS, BSD_SYSCALL_CLASS_SHIFT, CAP_APFS_CLONE,
    CAP_BSD_FS, CAP_BSD_PROC, CAP_DISPATCH, CAP_KQUEUE, CAP_MACH_IPC, DarwinSyscallRoute,
    DispatchQueueConfig, KqueueEventSpec, MACH_TRAP_CLASS, MAX_APFS_PATH_BYTES,
    MAX_BSD_SYSCALL_NUM, MAX_DISPATCH_CONCURRENCY, MAX_KQUEUE_EVENTS, MAX_MACH_MSG_BYTES,
    MachMsg2Header, ZfsBackingTarget, decode_darwin_syscall, validate_apfs_hook,
    validate_dispatch_queue, validate_kqueue_batch, validate_mach_msg2,
};
pub use latch::{
    AtomicDarwinLatch, DARWIN_EPOCH_MASK, DARWIN_EPOCH_SHIFT, DARWIN_FAULT_BIT, DARWIN_LOADED_MASK,
    pack_darwin_latch, unpack_darwin_latch,
};
pub use macho_loader::{
    ArchKind, CPU_TYPE_ARM64, CPU_TYPE_X86_64, ChainedFixupsHeader, EntryPoint, FAT_CIGAM,
    FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, FatSlice, LC_DYLD_CHAINED_FIXUPS, LC_MAIN,
    LC_SEGMENT_64, MAX_CHAINED_FIXUPS, MAX_FAT_SLICES, MAX_LOAD_COMMANDS, MAX_SIZEOFCMDS,
    MAX_SLICE_BYTES, MH_MAGIC_64, MachoHeader64, PAGE_ALIGN_4K, PAGE_ALIGN_16K, ParsedMacho64,
    Segment64, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE, parse_fat_slices, parse_macho64,
    resolve_chained_rebase, select_fat_slice, validate_chained_fixups_header, validate_wx_prot,
};

/// Errors produced by `elysia-macho` parsing, ABI validation, and bridge planning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MachoError {
    /// Input buffer was shorter than the required header or declared payload.
    TruncatedBuffer,
    /// Universal or thin Mach-O magic did not match supported formats.
    BadMagic,
    /// Unsupported CPU architecture identifier.
    UnsupportedArch,
    /// Fat archive declared zero or more than [`MAX_FAT_SLICES`] slices.
    InvalidSliceCount,
    /// Slice offset or size overlapped another slice or exceeded bounds.
    InvalidSliceBounds,
    /// Load command count, size, or offset exceeded bounds.
    InvalidLoadCommand,
    /// Segment protection violated strict W^X or carried unknown bits.
    WxViolation,
    /// Segment virtual or file mapping bounds overflowed or fell out of range.
    InvalidSegmentBounds,
    /// Entry point offset fell outside the Mach-O image slice.
    InvalidEntryPoint,
    /// Chained fixups metadata or rebase target was malformed or out of bounds.
    InvalidFixup,
    /// Darwin syscall class or number is unsupported or denied.
    SyscallDenied,
    /// Required capability bit was missing for the requested ABI operation.
    CapabilityDenied,
    /// `mach_msg2` header failed size, alignment, or port checks.
    InvalidMachMsg,
    /// `kqueue` event batch size was out of bounds.
    InvalidKqueueBatch,
    /// `libdispatch` queue configuration was invalid.
    InvalidDispatchConfig,
    /// APFS hook path failed confinement, traversal, or denylist checks.
    InvalidApfsPath,
    /// CoreAudio stream descriptor exceeded safe RT bounds.
    InvalidAudioFormat,
    /// Metal `MTLB` container header or lowering output failed validation.
    InvalidMetallib,
    /// Lowering implementation does not yet support this shader payload.
    UnsupportedShader,
    /// Arithmetic overflow occurred during bounds calculation.
    ArithmeticOverflow,
}
