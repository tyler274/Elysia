//! Lock-free, write-once publication cell (`EarlyInitCell<T>`).
//!
//! Designed to replace `SyncUnsafeCell<T>` + ad-hoc `AtomicBool` pairs across
//! early-boot platform tables (`ACPI`, `SMP`, `IVRS`, etc.) where readers run
//! lock-free after a single writer publishes the initialized value.
//!
//! State machine: `UNINIT (0) -> INITIALIZING (1) -> READY (2)`.
//! Transitions are strictly monotonic via `compare_exchange` and
//! `Acquire`/`Release` ordering.

use core::mem::MaybeUninit;

use crate::sync_prim::{AtomicU8, Ordering, UnsafeCell};

const STATE_UNINIT: u8 = 0;
const STATE_INITIALIZING: u8 = 1;
const STATE_READY: u8 = 2;
const STATE_TAKING: u8 = 3;
const STATE_TAKEN: u8 = 4;

/// A lock-free cell initialized at most once and readable without locking.
pub struct EarlyInitCell<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `try_init` / `try_init_with` serialize exclusive initialization via
// `compare_exchange(UNINIT, INITIALIZING, AcqRel, Acquire)` and publish `READY`
// with `Release`. Readers only dereference `value` after observing `READY` with
// `Acquire`, so `T: Send + Sync` makes concurrent access sound.
unsafe impl<T: Send + Sync> Sync for EarlyInitCell<T> {}
// SAFETY: Dropping or moving an `EarlyInitCell<T>` transfers ownership of the
// contained `T` (if initialized), which is sound whenever `T: Send`.
unsafe impl<T: Send> Send for EarlyInitCell<T> {}

impl<T> EarlyInitCell<T> {
    /// Creates an empty `EarlyInitCell`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Creates an empty `EarlyInitCell` (non-`const` under `cfg(loom)`).
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Returns `true` once a value has been published (`STATE_READY`).
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_READY
    }

    /// Attempts to initialize the cell with `val`.
    ///
    /// Returns `Ok(())` if this call published `val`, or `Err(val)` if another
    /// initializer already claimed or completed the cell.
    pub fn try_init(&self, val: T) -> Result<(), T> {
        if self
            .state
            .compare_exchange(
                STATE_UNINIT,
                STATE_INITIALIZING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(val);
        }
        self.value.with_mut(|ptr| {
            // SAFETY: The `compare_exchange` above grants unique write access
            // while `state == STATE_INITIALIZING`; no reader observes `READY`
            // until the `Release` store below.
            unsafe { (*ptr).write(val) };
        });
        self.state.store(STATE_READY, Ordering::Release);
        Ok(())
    }

    /// Attempts to initialize the cell using a closure invoked at most once.
    ///
    /// Returns `true` if this call initialized and published the cell.
    pub fn try_init_with<F: FnOnce() -> T>(&self, f: F) -> bool {
        if self
            .state
            .compare_exchange(
                STATE_UNINIT,
                STATE_INITIALIZING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return false;
        }
        let val = f();
        self.value.with_mut(|ptr| {
            // SAFETY: Unique ownership during `STATE_INITIALIZING`; published
            // with `Release` below before any reader can dereference `value`.
            unsafe { (*ptr).write(val) };
        });
        self.state.store(STATE_READY, Ordering::Release);
        true
    }

    /// Returns a shared reference to the initialized value, or `None` if not
    /// yet published.
    #[inline]
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) != STATE_READY {
            return None;
        }
        Some(self.value.with(|ptr| {
            // SAFETY: Observing `STATE_READY` with `Acquire` synchronizes with
            // the writer's `Release` store after initializing `value`. The cell
            // is never reset or mutated again while `&self` exists.
            unsafe { (*ptr).assume_init_ref() }
        }))
    }

    /// Returns the initialized value, or `fallback` if not yet published.
    #[inline]
    pub fn get_or<'a>(&'a self, fallback: &'a T) -> &'a T {
        self.get().unwrap_or(fallback)
    }
}

impl<T> Default for EarlyInitCell<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for EarlyInitCell<T> {
    fn drop(&mut self) {
        if self.state.load(Ordering::Acquire) == STATE_READY {
            self.value.with_mut(|ptr| {
                // SAFETY: `&mut self` guarantees exclusive access and
                // `state == STATE_READY` proves `value` was initialized once.
                unsafe { (*ptr).assume_init_drop() };
            });
        }
    }
}

/// Lock-free single-use handoff cell (`UNINIT -> INITIALIZING -> READY -> TAKING -> TAKEN`).
///
/// Designed for early-boot secrets and one-shot handoff records (e.g. TPM2 boot
/// keys) that must be published once, consumed at most once, and wiped on take.
pub struct TakeOnceCell<T> {
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

// SAFETY: `try_init` holds exclusive access while `STATE_INITIALIZING`, and
// `take`/`take_zeroed` hold exclusive access while `STATE_TAKING` via
// `compare_exchange` with `AcqRel` ordering.
unsafe impl<T: Send> Sync for TakeOnceCell<T> {}
// SAFETY: Moving or dropping transfers ownership of `T` (if `STATE_READY`).
unsafe impl<T: Send> Send for TakeOnceCell<T> {}

impl<T> TakeOnceCell<T> {
    /// Creates an empty `TakeOnceCell`.
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Creates an empty `TakeOnceCell` (non-`const` under `cfg(loom)`).
    #[cfg(loom)]
    pub fn new() -> Self {
        Self {
            state: AtomicU8::new(STATE_UNINIT),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Publishes `val` if the cell has never been initialized.
    pub fn try_init(&self, val: T) -> Result<(), T> {
        if self
            .state
            .compare_exchange(
                STATE_UNINIT,
                STATE_INITIALIZING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(val);
        }
        self.value.with_mut(|ptr| {
            // SAFETY: Unique ownership while `state == STATE_INITIALIZING`.
            unsafe { (*ptr).write(val) };
        });
        self.state.store(STATE_READY, Ordering::Release);
        Ok(())
    }

    /// Consumes and returns the contained value at most once.
    pub fn take(&self) -> Option<T> {
        if self
            .state
            .compare_exchange(
                STATE_READY,
                STATE_TAKING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }
        let val = self.value.with_mut(|ptr| {
            // SAFETY: Unique ownership while `state == STATE_TAKING`, and
            // `STATE_READY` proved `value` was initialized.
            unsafe { (*ptr).assume_init_read() }
        });
        self.state.store(STATE_TAKEN, Ordering::Release);
        Some(val)
    }

    /// Consumes the contained value and volatile-zeroizes its backing slot.
    pub fn take_zeroed(&self) -> Option<T> {
        if self
            .state
            .compare_exchange(
                STATE_READY,
                STATE_TAKING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }
        let val = self.value.with_mut(|ptr| {
            // SAFETY: Unique ownership while `state == STATE_TAKING`.
            let v = unsafe { (*ptr).assume_init_read() };
            let byte_ptr = ptr.cast::<u8>();
            let len = core::mem::size_of::<T>();
            for i in 0..len {
                // SAFETY: `byte_ptr..byte_ptr + len` is the exclusive storage of `*ptr`.
                unsafe { byte_ptr.add(i).write_volatile(0) };
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
            v
        });
        self.state.store(STATE_TAKEN, Ordering::Release);
        Some(val)
    }

    /// Returns `true` if a value is currently ready to be taken.
    #[inline]
    pub fn is_ready(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_READY
    }
}

impl<T> Default for TakeOnceCell<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> Drop for TakeOnceCell<T> {
    fn drop(&mut self) {
        if self.state.load(Ordering::Acquire) == STATE_READY {
            self.value.with_mut(|ptr| {
                // SAFETY: `&mut self` guarantees exclusive access and
                // `STATE_READY` proves `value` was initialized and not taken.
                unsafe { (*ptr).assume_init_drop() };
            });
        }
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn write_once_lifecycle_and_fallback() {
        let cell: EarlyInitCell<u32> = EarlyInitCell::new();
        let fallback = 7u32;
        assert!(!cell.is_ready());
        assert_eq!(cell.get(), None);
        assert_eq!(*cell.get_or(&fallback), 7);

        assert_eq!(cell.try_init(42), Ok(()));
        assert!(cell.is_ready());
        assert_eq!(cell.get(), Some(&42));
        assert_eq!(*cell.get_or(&fallback), 42);
        assert_eq!(cell.try_init(99), Err(99));
        assert_eq!(cell.get(), Some(&42));
    }

    #[test]
    fn drop_runs_exactly_once() {
        use core::sync::atomic::{AtomicUsize, Ordering as StdOrd};

        static DROPS: AtomicUsize = AtomicUsize::new(0);
        struct CountDrop;
        impl Drop for CountDrop {
            fn drop(&mut self) {
                DROPS.fetch_add(1, StdOrd::SeqCst);
            }
        }

        DROPS.store(0, StdOrd::SeqCst);
        {
            let empty: EarlyInitCell<CountDrop> = EarlyInitCell::new();
            let _ = empty;
        }
        assert_eq!(DROPS.load(StdOrd::SeqCst), 0);
        {
            let cell: EarlyInitCell<CountDrop> = EarlyInitCell::new();
            assert!(cell.try_init(CountDrop).is_ok());
            assert!(cell.try_init(CountDrop).is_err());
            assert_eq!(DROPS.load(StdOrd::SeqCst), 1);
        }
        assert_eq!(DROPS.load(StdOrd::SeqCst), 2);
    }

    #[test]
    fn take_once_consumes_and_zeroizes() {
        let cell: TakeOnceCell<[u8; 8]> = TakeOnceCell::new();
        assert!(!cell.is_ready());
        assert_eq!(cell.take(), None);
        assert_eq!(cell.try_init([0xA5; 8]), Ok(()));
        assert!(cell.is_ready());
        assert_eq!(cell.try_init([0x5A; 8]), Err([0x5A; 8]));
        assert_eq!(cell.take_zeroed(), Some([0xA5; 8]));
        assert!(!cell.is_ready());
        assert_eq!(cell.take(), None);
        assert_eq!(cell.try_init([1; 8]), Err([1; 8]));
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_early_init_single_winner_and_consistent_reads() {
        loom::model(|| {
            let cell = Arc::new(EarlyInitCell::<u32>::new());
            let c1 = cell.clone();
            let c2 = cell.clone();

            let t1 = thread::spawn(move || c1.try_init(11).is_ok());
            let t2 = thread::spawn(move || c2.try_init(22).is_ok());
            let seen = cell.get().copied();

            let w1 = t1.join().unwrap();
            let w2 = t2.join().unwrap();
            assert_eq!(usize::from(w1) + usize::from(w2), 1);

            let expected = if w1 { 11 } else { 22 };
            if let Some(v) = seen {
                assert_eq!(v, expected);
            }
            assert_eq!(cell.get().copied(), Some(expected));
        });
    }

    #[test]
    fn loom_take_once_single_consumer() {
        loom::model(|| {
            let cell = Arc::new(TakeOnceCell::<u32>::new());
            assert!(cell.try_init(77).is_ok());
            let c1 = cell.clone();
            let c2 = cell.clone();
            let t1 = thread::spawn(move || c1.take());
            let t2 = thread::spawn(move || c2.take());
            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            assert!((r1 == Some(77) && r2.is_none()) || (r1.is_none() && r2 == Some(77)));
        });
    }

    #[test]
    fn loom_take_once_zeroed_single_consumer_and_init_race() {
        loom::model(|| {
            let cell = Arc::new(TakeOnceCell::<[u8; 4]>::new());
            let c_init = cell.clone();
            let c_take1 = cell.clone();
            let c_take2 = cell.clone();

            let t_init = thread::spawn(move || c_init.try_init([0xAB; 4]).is_ok());
            let t_take1 = thread::spawn(move || c_take1.take_zeroed());
            let t_take2 = thread::spawn(move || c_take2.take_zeroed());

            assert!(t_init.join().unwrap());
            let r1 = t_take1.join().unwrap();
            let r2 = t_take2.join().unwrap();
            assert!(!(r1.is_some() && r2.is_some()));
            if let Some(v) = r1.or(r2) {
                assert_eq!(v, [0xAB; 4]);
            } else {
                // Both consumers observed state before READY; final drain succeeds once.
                assert_eq!(cell.take_zeroed(), Some([0xAB; 4]));
            }
            assert_eq!(cell.take_zeroed(), None);
        });
    }
}
