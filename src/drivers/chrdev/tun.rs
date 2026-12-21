//! Live `/dev/net/tun` character device backed by [`crate::net::vnet`].
//!
//! Exposes Linux `v7.4` `if_tun.h` control ioctls (`TUNSETIFF`, `TUNGETIFF`,
//! `TUNGETFEATURES`, `TUNSETPERSIST`, `TUNSETOWNER`, `TUNSETGROUP`) in pure
//! safe Rust (`#![forbid(unsafe_code)]`) for rootless/privileged virtual
//! networking in Elysia sandboxes.
// `kernel_driver!` expands to `#[unsafe(no_mangle)]` / `#[unsafe(link_section)]`;
// this module itself contains zero `unsafe` blocks.
#![deny(unsafe_op_in_unsafe_fn)]

use alloc::{boxed::Box, sync::Arc};
use async_trait::async_trait;
use libkernel::{
    driver::CharDevDescriptor,
    error::{KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use libkernel_net_fw::{
    packet::{IFNAMSIZ, IfName},
    vnet::{
        TUN_FEATURES_SUPPORTED, TUNGETFEATURES, TUNGETIFF, TUNSETGROUP, TUNSETIFF, TUNSETOWNER,
        TUNSETPERSIST,
    },
};

use crate::{
    drivers::{
        CharDriver, DriverManager, OpenableDevice, ReservedMajors, fs::dev::devfs,
        init::PlatformBus,
    },
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    kernel_driver,
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    net::vnet,
    sched::current_work,
    sync::SpinLock,
};

/// Size of the leading `ifr_name[16]` + `ifr_flags` (`u16`) region of `struct ifreq`.
const IFREQ_TUN_LEN: usize = IFNAMSIZ + 2;

#[derive(Default)]
struct TunAttachment {
    ifindex: Option<u32>,
    name: Option<IfName>,
    tun_flags: u16,
    persist: bool,
    owner_uid: Option<u32>,
    owner_gid: Option<u32>,
}

struct TunFileOps {
    state: SpinLock<TunAttachment>,
}

fn current_creds() -> (u32, u32, bool) {
    let work = current_work();
    let creds = work.creds.lock_save_irq();
    let uid = creds.uid().into();
    let gid = creds.gid().into();
    let has_net_admin = creds
        .caps()
        .check_capable(CapabilitiesFlags::CAP_NET_ADMIN)
        .is_ok();
    drop(creds);
    let landlock_ok = if has_net_admin {
        crate::process::landlock::check_capability(
            &work,
            CapabilitiesFlags::CAP_NET_ADMIN.bits().trailing_zeros(),
        )
        .is_ok()
    } else {
        false
    };
    (uid, gid, has_net_admin && landlock_ok)
}

#[async_trait]
impl FileOps for TunFileOps {
    async fn readat(&mut self, _buf: UA, _len: usize, _offset: u64) -> Result<usize> {
        if self.state.lock_save_irq().ifindex.is_none() {
            return Err(KernelError::BadFd);
        }
        Err(KernelError::TryAgain)
    }

    async fn writeat(&mut self, _buf: UA, _len: usize, _offset: u64) -> Result<usize> {
        if self.state.lock_save_irq().ifindex.is_none() {
            return Err(KernelError::BadFd);
        }
        Err(KernelError::TryAgain)
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, arg_raw: usize) -> Result<usize> {
        let cmd = request as u32;
        let argp = UA::from_value(arg_raw);
        match cmd {
            TUNGETFEATURES => {
                if argp.is_null() {
                    return Err(KernelError::Fault);
                }
                copy_to_user_slice(&TUN_FEATURES_SUPPORTED.to_ne_bytes(), argp).await?;
                Ok(0)
            }
            TUNSETIFF => {
                if argp.is_null() {
                    return Err(KernelError::Fault);
                }
                let mut raw = [0u8; IFREQ_TUN_LEN];
                copy_from_user_slice(argp, &mut raw).await?;
                let name_bytes = &raw[..IFNAMSIZ];
                let flags = u16::from_ne_bytes([raw[IFNAMSIZ], raw[IFNAMSIZ + 1]]);
                let (uid, gid, has_net_admin) = current_creds();

                let ifindex = vnet::open_tun_tap(name_bytes, flags, uid, gid, has_net_admin)?;
                let nul_len = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_bytes.len());
                let name_str = core::str::from_utf8(&name_bytes[..nul_len])
                    .map_err(|_| KernelError::InvalidValue)?;
                let created = vnet::get_by_name(name_str);

                {
                    let mut st = self.state.lock_save_irq();
                    st.ifindex = Some(ifindex);
                    st.tun_flags = flags;
                    st.name = created.as_ref().map(|iface| iface.name);
                }

                if let Some(iface) = created {
                    raw[..IFNAMSIZ].fill(0);
                    let src = iface.name.as_bytes();
                    let n = src.len().min(IFNAMSIZ - 1);
                    raw[..n].copy_from_slice(&src[..n]);
                    raw[IFNAMSIZ..IFREQ_TUN_LEN].copy_from_slice(&iface.tun_flags.to_ne_bytes());
                    copy_to_user_slice(&raw, argp).await?;
                }
                Ok(0)
            }
            TUNGETIFF => {
                if argp.is_null() {
                    return Err(KernelError::Fault);
                }
                let raw = {
                    let st = self.state.lock_save_irq();
                    let Some(name) = st.name else {
                        return Err(KernelError::BadFd);
                    };
                    let mut raw = [0u8; IFREQ_TUN_LEN];
                    let src = name.as_bytes();
                    let n = src.len().min(IFNAMSIZ - 1);
                    raw[..n].copy_from_slice(&src[..n]);
                    raw[IFNAMSIZ..IFREQ_TUN_LEN].copy_from_slice(&st.tun_flags.to_ne_bytes());
                    raw
                };
                copy_to_user_slice(&raw, argp).await?;
                Ok(0)
            }
            TUNSETPERSIST => {
                let (_, _, has_net_admin) = current_creds();
                if !has_net_admin {
                    return Err(KernelError::NotPermitted);
                }
                let mut st = self.state.lock_save_irq();
                if st.ifindex.is_none() {
                    return Err(KernelError::BadFd);
                }
                st.persist = argp.value() != 0;
                Ok(0)
            }
            TUNSETOWNER => {
                let (_, _, has_net_admin) = current_creds();
                if !has_net_admin {
                    return Err(KernelError::NotPermitted);
                }
                let mut st = self.state.lock_save_irq();
                if st.ifindex.is_none() {
                    return Err(KernelError::BadFd);
                }
                st.owner_uid = Some(argp.value() as u32);
                Ok(0)
            }
            TUNSETGROUP => {
                let (_, _, has_net_admin) = current_creds();
                if !has_net_admin {
                    return Err(KernelError::NotPermitted);
                }
                let mut st = self.state.lock_save_irq();
                if st.ifindex.is_none() {
                    return Err(KernelError::BadFd);
                }
                st.owner_gid = Some(argp.value() as u32);
                Ok(0)
            }
            _ => Err(KernelError::InvalidValue),
        }
    }
}

impl Drop for TunFileOps {
    fn drop(&mut self) {
        let st = self.state.lock_save_irq();
        if !st.persist
            && let Some(ifindex) = st.ifindex
        {
            let _ = vnet::delete_if(ifindex, true);
        }
    }
}

struct TunDev;

impl OpenableDevice for TunDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(
            Box::new(TunFileOps {
                state: SpinLock::new(TunAttachment::default()),
            }),
            flags,
        )))
    }
}

struct TunCharDev {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for TunCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == 0).then(|| self.dev.clone())
    }
}

/// Registers `/dev/net/tun` backed by the kernel virtual network device table.
pub fn tun_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    devfs().mknod_in_dir(
        "net",
        "tun",
        CharDevDescriptor {
            major: ReservedMajors::Tun as _,
            minor: 0,
        },
        FilePermissions::from_bits_retain(0o660),
    )?;
    dm.register_char_driver(
        ReservedMajors::Tun as _,
        Arc::new(TunCharDev {
            dev: Arc::new(TunDev),
        }),
    )?;
    Ok(())
}

kernel_driver!(tun_chardev_init);
