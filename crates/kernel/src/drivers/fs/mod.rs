use alloc::sync::Arc;
use bcachefs::BcachefsFsDriver;
use cgroup::CgroupFsDriver;
use dev::DevFsDriver;
use ext4::Ext4FsDriver;
use f2fs::F2fsFsDriver;
use fat32::Fat32FsDriver;
use overlay::OverlayFsDriver;
use proc::ProcFsDriver;
use squashfs::SquashFsDriver;
use sys::SysFsDriver;
use tmpfs::TmpFsDriver;
use wave38::{CephFsDriver, ExfatFsDriver, Nfs4FsDriver, Ntfs3FsDriver};
use xfs::XfsFsDriver;
use zfs::ZfsDriver;

use super::DM;

pub mod bcachefs;
pub mod cgroup;
pub mod dev;
pub mod ext4;
pub mod f2fs;
pub mod fat32;
pub mod overlay;
pub mod pidfs;
pub mod proc;
pub mod squashfs;
pub mod sys;
pub mod tmpfs;
pub mod wave38;
pub mod xfs;
pub mod zfs;

pub fn register_fs_drivers() {
    let mut dm = DM.lock_save_irq();

    dm.insert_driver(Arc::new(Ext4FsDriver::new()));
    dm.insert_driver(Arc::new(F2fsFsDriver::new()));
    dm.insert_driver(Arc::new(Fat32FsDriver::new()));
    dm.insert_driver(Arc::new(SquashFsDriver::new()));
    dm.insert_driver(Arc::new(DevFsDriver::new()));
    dm.insert_driver(Arc::new(DevFsDriver::devpts()));
    dm.insert_driver(Arc::new(ProcFsDriver::new()));
    dm.insert_driver(Arc::new(SysFsDriver::new()));
    dm.insert_driver(Arc::new(TmpFsDriver::new()));
    dm.insert_driver(Arc::new(TmpFsDriver::ramfs()));
    dm.insert_driver(Arc::new(CgroupFsDriver::new()));
    dm.insert_driver(Arc::new(ZfsDriver::new()));
    dm.insert_driver(Arc::new(BcachefsFsDriver::new()));
    dm.insert_driver(Arc::new(XfsFsDriver::new()));
    dm.insert_driver(Arc::new(OverlayFsDriver::new()));
    dm.insert_driver(Arc::new(Ntfs3FsDriver::new()));
    dm.insert_driver(Arc::new(ExfatFsDriver::new()));
    dm.insert_driver(Arc::new(CephFsDriver::new()));
    dm.insert_driver(Arc::new(Nfs4FsDriver::new()));
}
