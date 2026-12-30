use crate::clock::ClockId;
use crate::clock::realtime::set_date;
use crate::clock::timespec::TimeSpec;
use elysia_lib::error::{KernelError, Result};
use elysia_lib::memory::address::TUA;

pub async fn sys_clock_settime(clockid: i32, time_spec: TUA<TimeSpec>) -> Result<usize> {
    let time_spec = TimeSpec::copy_from_user(time_spec).await?;
    match ClockId::try_from(clockid).map_err(|_| KernelError::InvalidValue)? {
        ClockId::Monotonic | ClockId::MonotonicCoarse | ClockId::MonotonicRaw => {
            // Monotonic clock cannot be set
            Err(KernelError::InvalidValue)
        }
        ClockId::Realtime => {
            set_date(time_spec.into());
            Ok(0)
        }
        _ => Err(KernelError::NotSupported),
    }
}
