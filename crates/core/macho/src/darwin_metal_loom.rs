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

#[test]
fn loom_atomic_mach_port_move_send_and_revoke_conserve_rights() {
    loom::model(|| {
        let tbl = Arc::new(crate::darwin_abi::AtomicMachPortTable::<2>::new());
        let p0 = tbl.alloc_receive().unwrap();
        let p1 = tbl.alloc_receive().unwrap();
        tbl.make_send(p0).unwrap();
        tbl.make_send(p1).unwrap();
        // Initial rights: p0(recv+send) + p1(recv+send) = 4.
        let t_a = Arc::clone(&tbl);
        let t_b = Arc::clone(&tbl);

        let h1 = thread::spawn(move || {
            let _ = t_a.move_send_into(p0, p1);
        });
        let h2 = thread::spawn(move || {
            let _ = t_b.revoke(p0);
        });

        h1.join().unwrap();
        h2.join().unwrap();
        assert_eq!(tbl.total_live_refs(), 4);
        assert!(tbl.snapshot(p0.slot as usize).unwrap().revoked);
    });
}

#[test]
fn loom_atomic_mach_port_reap_realloc_bumps_generation() {
    loom::model(|| {
        let tbl = Arc::new(crate::darwin_abi::AtomicMachPortTable::<1>::new());
        let p0 = tbl.alloc_receive().unwrap();
        let t_a = Arc::clone(&tbl);
        let t_b = Arc::clone(&tbl);

        let h1 = thread::spawn(move || {
            let _ = t_a.destroy_receive(p0);
            t_a.alloc_receive().ok()
        });
        let h2 = thread::spawn(move || t_b.make_send(p0));

        let realloc = h1.join().unwrap();
        let minted = h2.join().unwrap();
        if let Some(p_new) = realloc {
            assert!(p_new.generation > p0.generation);
            assert_eq!(
                tbl.make_send(p0),
                Err(crate::darwin_abi::MachPortError::StaleGeneration)
            );
        }
        if minted.is_ok() {
            assert!(tbl.total_live_refs() >= 1);
        }
    });
}

#[test]
fn loom_atomic_mach_port_failed_move_never_exposes_phantom_send() {
    loom::model(|| {
        let tbl = Arc::new(crate::darwin_abi::AtomicMachPortTable::<2>::new());
        let p0 = tbl.alloc_receive().unwrap();
        let p1 = tbl.alloc_receive().unwrap();
        tbl.make_send(p0).unwrap();
        // Initial rights: p0(recv+send) + p1(recv, send_refs=0) = 3.
        let t_a = Arc::clone(&tbl);
        let t_b = Arc::clone(&tbl);

        let h1 = thread::spawn(move || t_a.move_send_into(p0, p1));
        let h2 = thread::spawn(move || {
            let _ = t_b.revoke(p0);
            t_b.copy_send(p1)
        });

        let moved = h1.join().unwrap().is_ok();
        let copied = h2.join().unwrap().is_ok();
        if !moved {
            assert!(!copied, "failed move_send_into exposed phantom send right");
            assert_eq!(tbl.snapshot(p1.slot as usize).unwrap().send_refs, 0);
        }
        assert_eq!(tbl.total_live_refs(), 3 + u64::from(copied));
    });
}
