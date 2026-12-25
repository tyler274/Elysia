use core::mem::MaybeUninit;

use elysia_core::test::MockCpuOps;
use loom::future::block_on;
use loom::sync::Arc;
use loom::thread;
use ringbuf::storage::Heap;

use crate::PAGE_SIZE;
use crate::allocators::phys::tests::TestFixture;
use crate::kbuf::KBufCore;

#[test]
fn loom_frame_allocator_concurrent_alloc_free() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let fixture = Arc::new(TestFixture::new(&[(0, 4096 * PAGE_SIZE)], &[]));
        let initial_free = fixture.allocator.free_pages();

        let f1 = Arc::clone(&fixture);
        let t1 = thread::spawn(move || {
            let alloc = f1.allocator.alloc_frames(0).unwrap();
            let pfn = alloc.region().start_address().to_pfn();
            drop(alloc);
            pfn
        });

        let f2 = Arc::clone(&fixture);
        let t2 = thread::spawn(move || {
            let alloc = f2.allocator.alloc_frames(0).unwrap();
            let pfn = alloc.region().start_address().to_pfn();
            drop(alloc);
            pfn
        });

        let _ = t1.join().unwrap();
        let _ = t2.join().unwrap();

        assert_eq!(fixture.allocator.free_pages(), initial_free);
    });
}

#[test]
fn loom_kbuf_core_concurrent_write_read_no_lost_wakeup() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(1);
    builder.max_branches = 10_000;
    builder.check(|| {
        let storage = Heap::<u8>::new(8);
        let kbuf = KBufCore::<u8, Heap<u8>, MockCpuOps>::new(storage);

        let prod_buf = kbuf.clone();
        let producer = thread::spawn(move || {
            let pushed = prod_buf.try_push_slice(&[10, 20, 30, 40]);
            assert_eq!(pushed, 4);
        });

        let cons_buf = kbuf.clone();
        let consumer = thread::spawn(move || {
            block_on(cons_buf.read_ready());
            let mut out = [0u8; 4];
            let mut read = 0;
            while read < 4 {
                read += cons_buf.try_pop_slice(&mut out[read..]);
                if read < 4 {
                    block_on(cons_buf.read_ready());
                }
            }
            out
        });

        producer.join().unwrap();
        assert_eq!(consumer.join().unwrap(), [10, 20, 30, 40]);
        let _ = MaybeUninit::<u8>::uninit();
    });
}

#[test]
fn loom_mseal_latch_monotonic_or() {
    use crate::mseal_xom::{MsealLatch, SEAL_IMMUTABLE, SEAL_MSEAL, VmaMutationOp};

    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.max_branches = 10_000;
    builder.check(|| {
        let latch = Arc::new(MsealLatch::new());
        let l1 = Arc::clone(&latch);
        let l2 = Arc::clone(&latch);

        let t1 = thread::spawn(move || {
            l1.seal(SEAL_MSEAL).unwrap();
            assert!(l1.is_sealed());
        });
        let t2 = thread::spawn(move || {
            l2.seal(SEAL_IMMUTABLE).unwrap();
            assert!(l2.is_sealed());
        });

        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(latch.load(), SEAL_MSEAL | SEAL_IMMUTABLE);
        assert!(
            latch
                .check_mutation(VmaMutationOp::MadviseDiscard, false)
                .is_err()
        );
    });
}

#[test]
fn loom_pkey_allocator_disjoint_and_never_zero() {
    use crate::mseal_xom::PkeyAllocator;

    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(2);
    builder.max_branches = 10_000;
    builder.check(|| {
        let pool = Arc::new(PkeyAllocator::new());
        let p1 = Arc::clone(&pool);
        let p2 = Arc::clone(&pool);

        let t1 = thread::spawn(move || p1.alloc_key().unwrap());
        let t2 = thread::spawn(move || p2.alloc_key().unwrap());

        let k1 = t1.join().unwrap();
        let k2 = t2.join().unwrap();
        assert_ne!(k1, 0);
        assert_ne!(k2, 0);
        assert_ne!(k1, k2);
        pool.free_key(k1).unwrap();
        pool.free_key(k2).unwrap();
    });
}
