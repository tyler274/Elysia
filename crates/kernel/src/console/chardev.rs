use crate::{
    drivers::{
        CharDriver, DM, DriverManager, OpenableDevice, ReservedMajors,
        fs::dev::{devfs, devpts},
        init::PlatformBus,
    },
    fs::{
        fops::{FileOps, PollFlagsFut},
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    process::{
        fd_table::{Fd, select::PollFlags},
        thread_group::signal::{InterruptResult, Interruptable},
    },
    sched::current_work,
    sync::{CondVar, OnceLock, SpinLock},
};
use alloc::{boxed::Box, collections::BTreeMap, string::ToString, sync::Arc, vec};
use async_trait::async_trait;
use elysia_lib::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, SeekFrom, attr::FilePermissions},
    memory::address::UA,
    sync::condvar::WakeupType,
};
use tty::{
    PTMX_DEV_MINOR, PTY_RING_CAP, PtyEnd, PtyIoResult, PtyPairState, UNIX98_PTY_SLAVE_MAJOR,
};

use super::{CONSOLE, tty::tty_ioctl_xfer};

type PtyMap = BTreeMap<u32, Arc<CondVar<PtyPairState>>>;
static PTY_REG: OnceLock<SpinLock<PtyMap>> = OnceLock::new();
fn pty_reg() -> &'static SpinLock<PtyMap> {
    PTY_REG.get_or_init(|| SpinLock::new(BTreeMap::new()))
}
const fn wake_all(yes: bool) -> WakeupType {
    if yes {
        WakeupType::All
    } else {
        WakeupType::None
    }
}

#[derive(Clone)]
pub struct PtyHandle(PtyEnd, Arc<CondVar<PtyPairState>>);

struct PtyFile(u32, PtyHandle);

impl PtyHandle {
    async fn xfer(&self, fl: OpenFlags, w: Option<&[u8]>, dst: &mut [u8]) -> Result<usize> {
        let nonblock = fl.contains(OpenFlags::O_NONBLOCK);
        loop {
            let (mut r, mut seen) = (PtyIoResult::WouldBlock, 0u64);
            self.1.update(|s| {
                let (v, wake) = s.step_io(self.0, w, dst);
                r = v;
                seen = s.state_gen();
                wake_all(wake)
            });
            match r {
                PtyIoResult::Bytes(n) => return Ok(n),
                PtyIoResult::Hup => return Err(FsError::Io.into()),
                PtyIoResult::WouldBlock if nonblock => return Err(KernelError::TryAgain),
                PtyIoResult::WouldBlock => {
                    let wr = self
                        .1
                        .wait_until(|s| (s.state_gen() != seen).then_some(()))
                        .interruptable()
                        .await;
                    if matches!(wr, InterruptResult::Interrupted) {
                        return Err(KernelError::Interrupted);
                    }
                }
            }
        }
    }

    pub(crate) async fn read_u(&self, fl: OpenFlags, buf: UA, count: usize) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        let mut kbuf = vec![0u8; count.min(PTY_RING_CAP)];
        let n = self.xfer(fl, None, &mut kbuf).await?;
        if n > 0 {
            copy_to_user_slice(&kbuf[..n], buf).await?;
        }
        Ok(n)
    }

    pub(crate) async fn write_u(&self, fl: OpenFlags, buf: UA, count: usize) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        let mut kbuf = vec![0u8; count.min(PTY_RING_CAP)];
        copy_from_user_slice(buf, &mut kbuf).await?;
        self.xfer(fl, Some(&kbuf), &mut []).await
    }

    pub(crate) async fn ioctl_u(&self, request: usize, argp: usize) -> Result<usize> {
        let p = current_work().process.clone();
        let (pg, sid) = (
            p.pgid.lock_save_irq().value(),
            p.sid.lock_save_irq().value(),
        );
        tty_ioctl_xfer(request, argp, |cmd, buf| {
            let mut ok = false;
            self.1.update(|s| {
                let (h, wake) = s.apply_ioctl(self.0, cmd, buf, pg, sid);
                ok = h;
                wake_all(wake)
            });
            ok
        })
        .await
    }
}

impl PtyFile {
    fn open_file(
        idx: u32,
        end: PtyEnd,
        pair: Arc<CondVar<PtyPairState>>,
        fl: OpenFlags,
    ) -> Arc<OpenFile> {
        Arc::new(OpenFile::new(Box::new(Self(idx, PtyHandle(end, pair))), fl))
    }
}

impl Drop for PtyFile {
    fn drop(&mut self) {
        self.1.1.update(|s| {
            s.close_end(self.1.0);
            WakeupType::All
        });
        let mut dead = false;
        let mut reg = pty_reg().lock_save_irq();
        if reg.get(&self.0).is_some_and(|e| Arc::ptr_eq(e, &self.1.1)) {
            self.1.1.update(|s| {
                dead = s.is_dead();
                WakeupType::None
            });
            if dead {
                reg.remove(&self.0);
            }
        }
        drop(reg);
        if dead {
            devpts().release_pty(self.0);
        }
    }
}

#[async_trait]
impl FileOps for PtyFile {
    fn as_pty_handle(&self) -> Option<PtyHandle> {
        Some(self.1.clone())
    }
    async fn read(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.1.read_u(ctx.flags, buf, count).await
    }
    async fn readat(&mut self, buf: UA, count: usize, _off: u64) -> Result<usize> {
        self.1.read_u(OpenFlags::O_RDWR, buf, count).await
    }
    async fn write(&mut self, ctx: &mut FileCtx, buf: UA, count: usize) -> Result<usize> {
        self.1.write_u(ctx.flags, buf, count).await
    }
    async fn writeat(&mut self, buf: UA, count: usize, _off: u64) -> Result<usize> {
        self.1.write_u(OpenFlags::O_RDWR, buf, count).await
    }
    fn poll_override(&self, events: PollFlags) -> Option<PollFlagsFut> {
        let (h, req) = (self.1.clone(), events.bits());
        Some(Box::pin(async move {
            let rev =
                h.1.wait_until(|s| (s.poll(h.0, req) != 0).then(|| s.poll(h.0, req)))
                    .await;
            Ok(PollFlags::from_bits_retain(rev))
        }))
    }
    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        self.1.ioctl_u(request, argp).await
    }
    async fn seek(&mut self, _ctx: &mut FileCtx, _pos: SeekFrom) -> Result<u64> {
        Err(KernelError::SeekPipe)
    }
}

struct PtmxDev;
impl OpenableDevice for PtmxDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let task = current_work();
        let c = task.creds.lock_save_irq();
        let (uid, gid) = (c.uid(), c.gid());
        drop(c);
        let idx = devpts().alloc_pty_with_owner(uid, gid)?;
        let pair = Arc::new(CondVar::new(PtyPairState::new(
            idx,
            u32::from(uid),
            u32::from(gid),
        )));
        pty_reg().lock_save_irq().insert(idx, pair.clone());
        Ok(PtyFile::open_file(idx, PtyEnd::Master, pair, flags))
    }
}

struct PtsSlaveDev(u32, Arc<CondVar<PtyPairState>>);
impl OpenableDevice for PtsSlaveDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let mut ok = false;
        self.1.update(|s| {
            ok = s.open_slave();
            wake_all(ok)
        });
        ok.then(|| PtyFile::open_file(self.0, PtyEnd::Slave, self.1.clone(), flags))
            .ok_or_else(|| FsError::Io.into())
    }
}

struct PtsSlaveCharDev;
impl CharDriver for PtsSlaveCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        let idx = u32::try_from(minor).ok()?;
        Some(Arc::new(PtsSlaveDev(
            idx,
            pty_reg().lock_save_irq().get(&idx)?.clone(),
        )))
    }
}

struct TtyDev {}
impl OpenableDevice for TtyDev {
    fn open(&self, _args: OpenFlags) -> Result<Arc<OpenFile>> {
        // TODO: This should really open the controlling terminal of the session.
        Ok(current_work()
            .fd_table
            .lock_save_irq()
            .get(Fd(0))
            .ok_or(FsError::NoDevice)?)
    }
}

struct ConsoleDev {}

impl OpenableDevice for ConsoleDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        let d = match *CONSOLE.lock_save_irq() {
            super::ConsoleState::Buffered => return Err(FsError::NoDevice.into()),
            super::ConsoleState::Device(_, d) => d,
        };
        let drv = DM
            .lock_save_irq()
            .find_char_driver(d.major)
            .ok_or(FsError::NoDevice)?;
        drv.get_device(d.minor)
            .ok_or(FsError::NoDevice)?
            .open(flags)
    }
}

struct ConsoleCharDev {
    tty_dev: Arc<dyn OpenableDevice>,
    console_dev: Arc<dyn OpenableDevice>,
    ptmx_dev: Arc<dyn OpenableDevice>,
}

impl ConsoleCharDev {
    pub fn new() -> Result<Self> {
        for (name, minor) in [("console", 1), ("tty", 0)] {
            devfs().mknod(
                name.to_string(),
                CharDevDescriptor {
                    major: ReservedMajors::Console as _,
                    minor,
                },
                FilePermissions::from_bits_retain(0o600),
            )?;
        }
        Ok(Self {
            tty_dev: Arc::new(TtyDev {}),
            console_dev: Arc::new(ConsoleDev {}),
            ptmx_dev: Arc::new(PtmxDev),
        })
    }
}

impl CharDriver for ConsoleCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        match minor {
            0 => Some(self.tty_dev.clone()),
            1 => Some(self.console_dev.clone()),
            PTMX_DEV_MINOR => Some(self.ptmx_dev.clone()),
            _ => None,
        }
    }
}

pub fn console_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let ccd = ConsoleCharDev::new()?;
    dm.register_char_driver(ReservedMajors::Console as _, Arc::new(ccd))?;
    dm.register_char_driver(UNIX98_PTY_SLAVE_MAJOR, Arc::new(PtsSlaveCharDev))?;
    Ok(())
}

kernel_driver!(console_chardev_init);
