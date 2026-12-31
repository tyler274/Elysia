use crate::clock::realtime::{date, set_date};
use crate::clock::syscalls::itimer::TimeVal;
use crate::memory::uaccess::{copy_from_user, copy_to_user};
use crate::sched::syscall_ctx::ProcessCtx;
use core::time::Duration;
use elysia_lib::proc::caps::CapabilitiesFlags;
use elysia_lib::{error::Result, memory::address::TUA};

#[repr(C)]
#[derive(Copy, Clone, elysia_lib::pod::Pod)]
#[pod(crate = elysia_lib)]
pub struct TimeZone {
    _tz_minuteswest: i32,
    _tz_dsttime: i32,
}

crate::impl_user_copyable_pod!(TimeZone);

pub async fn sys_gettimeofday(tv: TUA<TimeVal>, tz: TUA<TimeZone>) -> Result<usize> {
    if !tv.is_null() {
        let time: TimeVal = date().into();
        copy_to_user(tv, time).await?;
    }

    if !tz.is_null() {
        copy_to_user(
            tz,
            TimeZone {
                _tz_minuteswest: 0,
                _tz_dsttime: 0,
            },
        )
        .await?;
    }

    Ok(0)
}

pub async fn sys_settimeofday(
    ctx: &ProcessCtx,
    tv: TUA<TimeVal>,
    tz: TUA<TimeZone>,
) -> Result<usize> {
    if !tv.is_null() || !tz.is_null() {
        let creds = ctx.shared().creds.lock_save_irq();
        creds
            .caps()
            .check_capable(CapabilitiesFlags::CAP_SYS_TIME)?;
    }
    // TODO: Handle timezone
    if !tv.is_null() {
        let time: TimeVal = copy_from_user(tv).await?;
        let duration: Duration = time.to_duration()?;
        set_date(duration);
    }
    Ok(0)
}
