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

#[test]
fn event_pulse_vs_wait_all_and_close_never_leaks() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_event(NtsyncEventArgs {
                manual: 1,
                signaled: 0,
            }),
        )
        .unwrap();
        dev.insert(
            2,
            ObjState::new_sem(NtsyncSemArgs { count: 1, max: 1 }).unwrap(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let waiter = {
            let shared = shared.clone();
            thread::spawn(move || {
                let mut dev = shared.dev.lock().unwrap();
                let wid = dev.begin_wait(7, &[1, 2], None, true).unwrap();
                shared.cv.notify_all();
                while dev.outcome(wid).is_none() {
                    dev = shared.cv.wait(dev).unwrap();
                }
                dev.end_wait(wid).unwrap()
            })
        };

        // Ensure the waiter has queued before pulsing and closing fd 1.
        {
            let mut dev = shared.dev.lock().unwrap();
            while dev.waiter_count() == 0 {
                dev = shared.cv.wait(dev).unwrap();
            }
            // Pulse wakes the manual-reset wait-all waiter and leaves the event unsignaled.
            let woke = dev.event_pulse(1).unwrap().woke;
            assert!(woke);
            shared.cv.notify_all();
            // Closing the event fd while waiter may still be finishing must keep it alive
            // until end_wait drops the queued wait reference.
            dev.close(1);
        }

        let outcome = waiter.join().unwrap();
        assert_eq!(outcome.index, 0);
        assert!(!outcome.ownerdead);
        let dev = shared.dev.lock().unwrap();
        assert!(!dev.contains(1));
        assert_eq!(dev.obj_refcount(1), None);
        assert_eq!(dev.obj_refcount(2), Some(1));
        assert_eq!(dev.sem_read(2).unwrap().count, 0);
        assert_eq!(dev.waiter_count(), 0);
    });
}

#[test]
fn concurrent_mutex_unlock_grants_single_waiter() {
    loom::model(|| {
        let mut dev = NtsyncDevice::new();
        dev.insert(
            1,
            ObjState::new_mutex(NtsyncMutexArgs { owner: 1, count: 1 }).unwrap(),
        )
        .unwrap();
        let shared = Arc::new(Shared {
            dev: Mutex::new(dev),
            cv: Condvar::new(),
        });

        let w1 = {
            let shared = shared.clone();
            thread::spawn(move || {
                let outcome = wait_any(&shared, 2, &[1]);
                let mut dev = shared.dev.lock().unwrap();
                assert_eq!(dev.mutex_read(1).unwrap().0.owner, 2);
                if dev.mutex_unlock(1, 2).unwrap().woke {
                    shared.cv.notify_all();
                }
                outcome
            })
        };
        let w2 = {
            let shared = shared.clone();
            thread::spawn(move || {
                let outcome = wait_any(&shared, 3, &[1]);
                let mut dev = shared.dev.lock().unwrap();
                assert_eq!(dev.mutex_read(1).unwrap().0.owner, 3);
                if dev.mutex_unlock(1, 3).unwrap().woke {
                    shared.cv.notify_all();
                }
                outcome
            })
        };

        let woke = shared.dev.lock().unwrap().mutex_unlock(1, 1).unwrap().woke;
        if woke {
            shared.cv.notify_all();
        }

        let o1 = w1.join().unwrap();
        let o2 = w2.join().unwrap();
        assert_eq!(o1.index, 0);
        assert_eq!(o2.index, 0);
        assert!(!o1.ownerdead && !o2.ownerdead);
        let dev = shared.dev.lock().unwrap();
        assert_eq!(
            dev.mutex_read(1).unwrap(),
            (NtsyncMutexArgs { owner: 0, count: 0 }, false)
        );
        assert_eq!(dev.waiter_count(), 0);
    });
}
