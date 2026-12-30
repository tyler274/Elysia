//! Real-time clock (RTC) drivers.
//!
//! RTCs often differ in how they represent time, so the idea is to return a [`Duration`] since the Unix epoch,
//! with each driver responsible for converting/handling hardware bugs.

#[cfg(target_arch = "aarch64")]
pub mod pl031;

use crate::sync::OnceLock;
use alloc::sync::Arc;
use core::time::Duration;

pub trait Rtc: Send + Sync {
    /// Gets the current RTC time as a `Duration` since the Unix epoch.
    fn time(&self) -> Option<Duration>;

    /// Sets the RTC time. The provided `Duration` should represent the time since the Unix epoch.
    #[expect(unused)]
    fn set_time(&mut self, time: Duration) -> elysia_lib::error::Result<()>;
}

pub static RTC_DRIVER: OnceLock<Arc<dyn Rtc>> = OnceLock::new();

pub fn get_rtc() -> Option<&'static Arc<dyn Rtc>> {
    RTC_DRIVER.get()
}

fn set_rtc_driver(driver: Arc<dyn Rtc>) -> bool {
    RTC_DRIVER.set(driver).is_ok()
}

#[cfg(target_arch = "x86_64")]
pub fn register_cmos_rtc() {
    use crate::arch::x86_64::typed_io::X86PortIo;
    use elysia_lib::error::{KernelError, Result};
    use elysia_ostd::typed_io::PortIoBackend;

    struct CmosRtc;
    impl Rtc for CmosRtc {
        fn time(&self) -> Option<Duration> {
            // SAFETY: Ring-0 access to fixed PC MC146818 CMOS ports 0x70/0x71.
            let io = unsafe { X86PortIo::new() };
            rtc_cmos::read_cmos_unix_secs(|reg| {
                let _ = io.port_write(rtc_cmos::CMOS_INDEX_PORT, reg & 0x7F);
                io.port_read::<u8>(rtc_cmos::CMOS_DATA_PORT).unwrap_or(0xFF)
            })
            .map(Duration::from_secs)
        }
        fn set_time(&mut self, _time: Duration) -> Result<()> {
            Err(KernelError::NotSupported)
        }
    }
    let _ = set_rtc_driver(Arc::new(CmosRtc));
}
