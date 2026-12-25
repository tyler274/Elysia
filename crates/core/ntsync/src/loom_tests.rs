//! Loom check of the driver's wait protocol: the device sits behind one lock,
//! a waiter checks its outcome and sleeps on a condition variable under that
//! lock, and a releaser notifies after handing an object over. Loom runs
//! every interleaving; a lost wakeup shows up as a deadlock.

use loom::sync::{Arc, Condvar, Mutex};
use loom::thread;

use crate::device::NtsyncDevice;
use crate::object::ObjState;
use crate::uapi::{NtsyncEventArgs, NtsyncMutexArgs, NtsyncSemArgs};

struct Shared {
    dev: Mutex<NtsyncDevice>,
    cv: Condvar,
}

fn wait_any(shared: &Shared, owner: u32, objs: &[u64]) -> crate::device::WaitOutcome {
    let mut dev = shared.dev.lock().unwrap();
    let wid = dev.begin_wait(owner, objs, None, false).unwrap();
    while dev.outcome(wid).is_none() {
        dev = shared.cv.wait(dev).unwrap();
    }
    dev.end_wait(wid).unwrap()
}

fn wait_all(
    shared: &Shared,
    owner: u32,
    objs: &[u64],
    alert: Option<u64>,
) -> crate::device::WaitOutcome {
    let mut dev = shared.dev.lock().unwrap();
    let wid = dev.begin_wait(owner, objs, alert, true).unwrap();
    while dev.outcome(wid).is_none() {
        dev = shared.cv.wait(dev).unwrap();
    }
    dev.end_wait(wid).unwrap()
}

#[test]
fn wait_any_vs_concurrent_release_never_loses_a_wakeup() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_sem(NtsyncSemArgs { count: 0, max: 1 }).unwrap(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || wait_any(&shared, 5, &[1]))
        };

        let woke = shared.dev.lock().unwrap().sem_release(1, 1).unwrap().woke;
        if woke {
            shared.cv.notify_all();
        }

        assert_eq!(waiter.join().unwrap().index, 0);
        assert_eq!(shared.dev.lock().unwrap().sem_read(1).unwrap().count, 0);
    });
}

#[test]
fn abandoned_mutex_reaches_concurrent_waiter() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_mutex(NtsyncMutexArgs { owner: 9, count: 1 }).unwrap(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || wait_any(&shared, 5, &[1]))
        };

        let woke = shared.dev.lock().unwrap().mutex_kill(1, 9).unwrap().woke;
        if woke {
            shared.cv.notify_all();
        }

        assert!(waiter.join().unwrap().ownerdead);
    });
}

#[test]
fn wait_all_vs_concurrent_releases_never_loses_a_wakeup() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_sem(NtsyncSemArgs { count: 0, max: 1 }).unwrap(),
        )
        .unwrap();
        dev.insert(
            2,
            ObjState::new_mutex(NtsyncMutexArgs { owner: 9, count: 1 }).unwrap(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || wait_all(&shared, 5, &[1, 2], None))
        };

        let woke1 = shared.dev.lock().unwrap().sem_release(1, 1).unwrap().woke;
        if woke1 {
            shared.cv.notify_all();
        }
        let woke2 = shared.dev.lock().unwrap().mutex_unlock(2, 9).unwrap().woke;
        if woke2 {
            shared.cv.notify_all();
        }

        let outcome = waiter.join().unwrap();
        assert_eq!(outcome.index, 0);
        assert!(!outcome.ownerdead);
        let dev = shared.dev.lock().unwrap();
        assert_eq!(dev.sem_read(1).unwrap().count, 0);
        assert_eq!(
            dev.mutex_read(2).unwrap(),
            (NtsyncMutexArgs { owner: 5, count: 1 }, false)
        );
    });
}

#[test]
fn alert_event_wakes_wait_all_without_taking_objects() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_sem(NtsyncSemArgs { count: 1, max: 1 }).unwrap(),
        )
        .unwrap();
        dev.insert(
            2,
            ObjState::new_event(NtsyncEventArgs {
                manual: 0,
                signaled: 0,
            }),
        )
        .unwrap();
        dev.insert(
            3,
            ObjState::new_event(NtsyncEventArgs {
                manual: 0,
                signaled: 0,
            }),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || wait_all(&shared, 5, &[1, 2], Some(3)))
        };

        let woke = shared.dev.lock().unwrap().event_set(3).unwrap().woke;
        if woke {
            shared.cv.notify_all();
        }

        let outcome = waiter.join().unwrap();
        assert_eq!(outcome.index, 2);
        assert!(!outcome.ownerdead);
        let dev = shared.dev.lock().unwrap();
        assert_eq!(dev.sem_read(1).unwrap().count, 1);
        assert_eq!(dev.event_read(3).unwrap().signaled, 0);
    });
}
