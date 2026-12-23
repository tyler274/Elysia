//! Loom DPOR exhaustive concurrency tests for Mach port right conservation
//! and `MTLCommandBuffer` commit/completion ordering.

use crate::darwin_abi::MachPortTable;
use crate::metal_bridge::{CmdBufPhase, MetalCommandBuffer, MetalShaderDesc};
use loom::sync::{Arc, Mutex};
use loom::thread;

#[test]
fn loom_mach_port_concurrent_transfer_conserves_rights() {
    loom::model(|| {
        let mut init: MachPortTable<4> = MachPortTable::new();
        let p0 = init.alloc_receive().unwrap();
        let p1 = init.alloc_receive().unwrap();
        init.make_send(p0).unwrap();
        let tbl = Arc::new(Mutex::new(init));

        let t_a = Arc::clone(&tbl);
        let t_b = Arc::clone(&tbl);

        let h1 = thread::spawn(move || {
            let mut g = t_a.lock().unwrap();
            let _ = g.move_send_right(p0, p1);
        });
        let h2 = thread::spawn(move || {
            let mut g = t_b.lock().unwrap();
            let _ = g.move_send_right(p1, p0);
        });

        h1.join().unwrap();
        h2.join().unwrap();
        assert_eq!(tbl.lock().unwrap().total_live_refs(), 3);
    });
}

#[test]
fn loom_metal_cmdbuf_commit_schedule_complete_ordered() {
    loom::model(|| {
        let mut init = MetalCommandBuffer::new();
        let sh = MetalShaderDesc {
            spirv_magic: 0x0723_0203,
            word_count: 16,
            binding_count: 2,
        };
        init.begin_encoder().unwrap();
        init.record_dispatch(&sh).unwrap();
        init.end_encoder().unwrap();
        let cb = Arc::new(Mutex::new(init));

        let c1 = Arc::clone(&cb);
        let c2 = Arc::clone(&cb);

        let submit = thread::spawn(move || {
            let mut g = c1.lock().unwrap();
            g.commit().unwrap();
        });
        let finish = thread::spawn(move || {
            let mut g = c2.lock().unwrap();
            if g.phase() == CmdBufPhase::Committed {
                g.mark_scheduled().unwrap();
                g.mark_completed().unwrap();
            }
        });

        submit.join().unwrap();
        finish.join().unwrap();
        let mut g = cb.lock().unwrap();
        if g.phase() == CmdBufPhase::Committed {
            g.mark_scheduled().unwrap();
            g.mark_completed().unwrap();
        }
        assert_eq!(g.phase(), CmdBufPhase::Completed);
    });
}
