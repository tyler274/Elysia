//! Zero-`kani::assume` bounded model-checking proofs for `elysian-darwin-metal-bridge`.

use crate::darwin_abi::{
    DARWIN_CLASS_BSD, DARWIN_CLASS_MACH, DarwinSyscall, MachPortTable, map_kevent_filter,
    route_darwin_syscall,
};
use crate::metal_bridge::{CmdBufPhase, MetalCommandBuffer, MetalShaderDesc};

#[kani::proof]
fn kani_darwin_syscall_class_exclusive() {
    let raw: u32 = kani::any();
    match route_darwin_syscall(raw) {
        DarwinSyscall::Bsd(nr) => {
            assert_eq!(raw & 0xFF00_0000, DARWIN_CLASS_BSD);
            assert!(nr <= 0x00FF_FFFF);
        }
        DarwinSyscall::Mach(nr) => {
            assert_eq!(raw & 0xFF00_0000, DARWIN_CLASS_MACH);
            assert!(nr <= 0x00FF_FFFF);
        }
        DarwinSyscall::InvalidClass(c) => {
            assert!(c != DARWIN_CLASS_BSD && c != DARWIN_CLASS_MACH);
        }
    }
}

#[kani::proof]
fn kani_kevent_filter_total_and_safe() {
    let f: i16 = kani::any();
    let mapped = map_kevent_filter(f);
    if f == -1 || f == -2 || f == -4 || f == -6 || f == -7 {
        assert!(mapped.is_some());
    } else {
        assert!(mapped.is_none());
    }
}

#[kani::proof]
fn kani_mach_port_transfer_conserves_total_refs() {
    let mut tbl: MachPortTable<2> = MachPortTable::new();
    let p0 = tbl.alloc_receive().unwrap();
    let p1 = tbl.alloc_receive().unwrap();
    let extra: bool = kani::any();
    if extra {
        tbl.make_send(p0).unwrap();
    }
    let before = tbl.total_live_refs();
    let dst_is_p1: bool = kani::any();
    let _ = tbl.move_send_right(p0, if dst_is_p1 { p1 } else { p0 });
    assert_eq!(tbl.total_live_refs(), before);
}

#[kani::proof]
fn kani_metal_cmdbuf_phase_monotonic() {
    let mut cb = MetalCommandBuffer::new();
    let bindings: u32 = kani::any();
    let sh = MetalShaderDesc {
        spirv_magic: 0x0723_0203,
        word_count: 8,
        binding_count: bindings,
    };
    assert_eq!(cb.phase(), CmdBufPhase::Created);
    cb.begin_encoder().unwrap();
    assert!(cb.commit().is_err());
    if cb.record_dispatch(&sh).is_ok() {
        assert!(bindings <= crate::metal_bridge::MAX_METAL_BINDINGS);
    }
    cb.end_encoder().unwrap();
    cb.commit().unwrap();
    cb.mark_scheduled().unwrap();
    cb.mark_completed().unwrap();
    assert_eq!(cb.phase(), CmdBufPhase::Completed);
}
