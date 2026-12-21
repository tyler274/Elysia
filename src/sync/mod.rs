use crate::arch::ArchImpl;

pub mod per_cpu;

pub type SpinLock<T> = elysia_lib::sync::spinlock::SpinLockIrq<T, ArchImpl>;
pub type Mutex<T> = elysia_lib::sync::mutex::Mutex<T, ArchImpl>;
pub type AsyncMutexGuard<'a, T> = elysia_lib::sync::mutex::AsyncMutexGuard<'a, T, ArchImpl>;
#[expect(dead_code)]
pub type Rwlock<T> = elysia_lib::sync::rwlock::Rwlock<T, ArchImpl>;
#[expect(dead_code)]
pub type AsyncRwlockReadGuard<'a, T> =
    elysia_lib::sync::rwlock::AsyncRwlockReadGuard<'a, T, ArchImpl>;
#[expect(dead_code)]
pub type AsyncRwlockWriteGuard<'a, T> =
    elysia_lib::sync::rwlock::AsyncRwlockWriteGuard<'a, T, ArchImpl>;
pub type OnceLock<T> = elysia_lib::sync::once_lock::OnceLock<T, ArchImpl>;
pub type CondVar<T> = elysia_lib::sync::condvar::CondVar<T, ArchImpl>;
// pub type Reciever<T> = elysia_lib::sync::mpsc::Reciever<T, ArchImpl>;
// pub type Sender<T> = elysia_lib::sync::mpsc::Sender<T, ArchImpl>;

// pub fn channel<T: Send>() -> (Sender<T>, Reciever<T>) {
//     elysia_lib::sync::mpsc::channel()
// }
