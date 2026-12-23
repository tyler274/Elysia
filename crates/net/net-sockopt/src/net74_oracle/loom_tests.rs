//! Loom DPOR concurrency proofs for [`ThreadPidfd`].

use loom::sync::Arc;
use loom::thread;

use crate::net74_oracle::pidfd_thread::{PidfdCred, PidfdState, ThreadPidfd};

#[test]
fn loom_pidfd_single_delivery_winner() {
    loom::model(|| {
        let cred = PidfdCred {
            tgid: 42,
            tid: 43,
            uid: 1000,
            generation: 7,
        };
        let p = Arc::new(ThreadPidfd::new(cred));
        let p1 = Arc::clone(&p);
        let p2 = Arc::clone(&p);

        let t1 = thread::spawn(move || p1.deliver(42, 7));
        let t2 = thread::spawn(move || p2.deliver(42, 7));

        let r1 = t1.join().unwrap();
        let r2 = t2.join().unwrap();
        let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
        assert_eq!(ok_count, 1);
        assert_eq!(p.state(), PidfdState::Delivered);
    });
}

#[test]
fn loom_pidfd_single_close_winner() {
    loom::model(|| {
        let cred = PidfdCred {
            tgid: 42,
            tid: 44,
            uid: 1000,
            generation: 9,
        };
        let p = Arc::new(ThreadPidfd::new(cred));
        let p1 = Arc::clone(&p);
        let p2 = Arc::clone(&p);

        let t1 = thread::spawn(move || p1.try_close());
        let t2 = thread::spawn(move || p2.try_close());

        let c1 = t1.join().unwrap();
        let c2 = t2.join().unwrap();
        assert_eq!(usize::from(c1) + usize::from(c2), 1);
        assert_eq!(p.state(), PidfdState::Closed);
    });
}
