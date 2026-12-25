//! Loom DPOR exhaustive concurrency tests for `elysia-nv-shim`.

use crate::dmabuf_pool::DmaBufPool;
use crate::gsp_rpc::{GspRpcOpcode, GspRpcRing};
use crate::hdcp_gsp::{
    NvHdcpAuthRequest, NvHdcpContentType, NvHdcpError, NvHdcpGspBridge, NvHdcpVersion,
};
use crate::prime::NvidiaPrimeMeta;
use loom::sync::atomic::{AtomicU64, Ordering};
use loom::sync::{Arc, Mutex};
use loom::thread;

#[test]
fn loom_gsp_hdcp_bridge_concurrent_auth_and_disable() {
    loom::model(|| {
        let bridge = Arc::new(Mutex::new(NvHdcpGspBridge::<4>::new(512)));
        let disabled = Arc::new(AtomicU64::new(0));

        let b_auth = Arc::clone(&bridge);
        let b_dis = Arc::clone(&bridge);
        let d_auth = Arc::clone(&disabled);
        let d_dis = Arc::clone(&disabled);

        let t_auth = thread::spawn(move || {
            let mut b = b_auth.lock().unwrap();
            let bad = NvHdcpAuthRequest {
                head_id: 0,
                version: NvHdcpVersion::V14,
                content_type: NvHdcpContentType::Type1,
                receiver_id: [1, 2, 3, 4, 5],
            };
            assert_eq!(b.submit_auth(&bad), Err(NvHdcpError::DowngradeForbidden));

            let req = NvHdcpAuthRequest {
                head_id: 0,
                version: NvHdcpVersion::V23,
                content_type: NvHdcpContentType::Type1,
                receiver_id: [1, 2, 3, 4, 5],
            };
            let seq = b.submit_auth(&req).unwrap();
            b.complete_rpc(seq, 0).unwrap();
            if d_auth.load(Ordering::Acquire) != 0 {
                let s_off = b.submit_disable().unwrap();
                b.complete_rpc(s_off, 0).unwrap();
            }
        });

        let t_dis = thread::spawn(move || {
            let mut b = b_dis.lock().unwrap();
            d_dis.store(1, Ordering::Release);
            let seq = b.submit_disable().unwrap();
            b.complete_rpc(seq, 0).unwrap();
        });

        t_auth.join().unwrap();
        t_dis.join().unwrap();

        let b = bridge.lock().unwrap();
        assert_eq!(b.active_version(), None);
        assert_eq!(b.active_type(), NvHdcpContentType::Type0);
    });
}

#[test]
fn loom_gsp_rpc_ring_producer_consumer_fifo() {
    loom::model(|| {
        let ring = Arc::new(Mutex::new(GspRpcRing::<4>::new(256)));
        let submitted = Arc::new(AtomicU64::new(0));
        let completed = Arc::new(AtomicU64::new(0));

        let r_prod = Arc::clone(&ring);
        let r_cons = Arc::clone(&ring);
        let s_prod = Arc::clone(&submitted);
        let c_cons = Arc::clone(&completed);

        let prod = thread::spawn(move || {
            let mut r = r_prod.lock().unwrap();
            let seq1 = r.submit(GspRpcOpcode::RmControl, 16).unwrap();
            let seq2 = r.submit(GspRpcOpcode::RmControl, 16).unwrap();
            assert_eq!(seq2, seq1 + 1);
            s_prod.store(2, Ordering::Release);
            seq1
        });

        let cons = thread::spawn(move || {
            let mut r = r_cons.lock().unwrap();
            if let Ok(hdr) = r.complete(1, 0) {
                assert_eq!(hdr.sequence, 1);
                c_cons.fetch_add(1, Ordering::AcqRel);
            }
        });

        let seq1 = prod.join().unwrap();
        cons.join().unwrap();

        let mut r = ring.lock().unwrap();
        let done_so_far = completed.load(Ordering::Acquire);
        if done_so_far == 0 {
            let h1 = r.complete(seq1, 0).unwrap();
            assert_eq!(h1.sequence, seq1);
        }
        let h2 = r.complete(seq1 + 1, 0).unwrap();
        assert_eq!(h2.sequence, seq1 + 1);
        assert!(r.is_empty());
        assert_eq!(submitted.load(Ordering::Acquire), 2);
        assert_eq!(r.last_completed_seq(), Some(seq1 + 1));
    });
}

#[test]
fn loom_dmabuf_pool_concurrent_export_import_close_zero_leak() {
    loom::model(|| {
        let meta = NvidiaPrimeMeta {
            gpu_index: 0,
            width: 0,
            height: 0,
            pitch: 0,
            fourcc: 0,
        };
        let mut init = DmaBufPool::<2>::new(64 << 20);
        let slot = init.alloc_gem(1, 4096, meta).unwrap();
        let pool = Arc::new(Mutex::new(init));
        let exported = Arc::new(AtomicU64::new(0));

        let p_exp = Arc::clone(&pool);
        let p_imp = Arc::clone(&pool);
        let e_exp = Arc::clone(&exported);
        let e_imp = Arc::clone(&exported);

        let t_exp = thread::spawn(move || {
            let mut p = p_exp.lock().unwrap();
            p.export_fd(slot).unwrap();
            e_exp.store(1, Ordering::Release);
            assert!(p.pages_alive(slot));
        });

        let t_imp = thread::spawn(move || {
            let mut p = p_imp.lock().unwrap();
            if e_imp.load(Ordering::Acquire) != 0 {
                p.import_gem(slot).unwrap();
                assert!(p.close_gem(slot).unwrap());
            }
        });

        t_exp.join().unwrap();
        t_imp.join().unwrap();

        let mut p = pool.lock().unwrap();
        // Close fd, then original GEM handle: pages remain live until the final drop.
        assert!(p.close_fd(slot).unwrap());
        assert!(p.close_fd(slot).is_err());
        assert!(!p.close_gem(slot).unwrap());
        assert_eq!(p.live_count(), 0);
        assert!(!p.pages_alive(slot));
    });
}

#[test]
fn loom_os_atomic_spinlock_mutual_exclusion() {
    use crate::os_interface::OsAtomicSpinlock;

    loom::model(|| {
        let lock = Arc::new(OsAtomicSpinlock::new());
        let shared = Arc::new(AtomicU64::new(0));

        let l1 = Arc::clone(&lock);
        let l2 = Arc::clone(&lock);
        let s1 = Arc::clone(&shared);
        let s2 = Arc::clone(&shared);

        let t1 = thread::spawn(move || {
            if l1.try_acquire() {
                let v = s1.load(Ordering::Relaxed);
                s1.store(v + 1, Ordering::Relaxed);
                l1.release();
                1u64
            } else {
                0u64
            }
        });

        let t2 = thread::spawn(move || {
            if l2.try_acquire() {
                let v = s2.load(Ordering::Relaxed);
                s2.store(v + 1, Ordering::Relaxed);
                l2.release();
                1u64
            } else {
                0u64
            }
        });

        let entered = t1.join().unwrap() + t2.join().unwrap();
        assert_eq!(shared.load(Ordering::Acquire), entered);
        assert!(!lock.is_locked());
    });
}
