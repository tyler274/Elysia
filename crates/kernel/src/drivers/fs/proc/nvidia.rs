//! Read-only `/proc/driver/nvidia/*` procfs directory tree.
//!
//! Formatting and path classification live in the pure-safe `elysia-nv-shim` crate.

use alloc::{boxed::Box, format, string::String, string::ToString, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::any::Any;
use elysia_lib::{
    error::{FsError, Result},
    fs::{DirStream, FileType, Inode, InodeId, SimpleDirStream, SimpleFile, attr::FileAttr},
};
use elysia_nv_shim::procfs::{
    NVIDIA_PROC_STATIC_ENTRIES, NvidiaProcEntry, ProcGpuInfo, format_gpu_information,
    format_params, format_registry, format_version, parse_nvidia_proc_entry,
};

use crate::drivers::fs::proc::{dirent_for, proc_id, static_attr};
use crate::drivers::gpu::nvidia::chardev::{NvidiaGpuSummary, attached_gpus};

fn bdf_dir_name(g: &NvidiaGpuSummary) -> String {
    format!("0000:{:02x}:{:02x}.{}", g.bus, g.device, g.function)
}

enum NvidiaDirKind {
    Driver,
    Nvidia,
    Gpus,
    GpuEntry { idx: usize, bdf: String },
}

/// Directory inode backing `/proc/driver/` and its `nvidia/*` subdirectories.
pub struct ProcDriverDirInode {
    id: InodeId,
    kind: NvidiaDirKind,
}

impl ProcDriverDirInode {
    pub fn new(id: InodeId) -> Self {
        Self {
            id,
            kind: NvidiaDirKind::Driver,
        }
    }

    fn child_dir(id: InodeId, kind: NvidiaDirKind) -> Arc<dyn Inode> {
        Arc::new(Self { id, kind })
    }
}

#[async_trait]
impl Inode for ProcDriverDirInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        match &self.kind {
            NvidiaDirKind::Driver if name == "nvidia" => Ok(Self::child_dir(
                proc_id(&["driver", "nvidia"]),
                NvidiaDirKind::Nvidia,
            )),
            NvidiaDirKind::Nvidia => {
                let entry = parse_nvidia_proc_entry(name).ok_or(FsError::NotFound)?;
                let id = proc_id(&["driver", "nvidia", name]);
                let kind = match entry {
                    NvidiaProcEntry::Version => NvidiaTextKind::Version,
                    NvidiaProcEntry::Params => NvidiaTextKind::Params,
                    NvidiaProcEntry::Registry => NvidiaTextKind::Registry,
                    NvidiaProcEntry::GpusDir => {
                        return Ok(Self::child_dir(id, NvidiaDirKind::Gpus));
                    }
                };
                Ok(Arc::new(ProcNvidiaTextInode { id, kind }))
            }
            NvidiaDirKind::Gpus => {
                let (idx, _) = attached_gpus()
                    .iter()
                    .enumerate()
                    .find(|(_, g)| bdf_dir_name(g) == name)
                    .ok_or(FsError::NotFound)?;
                Ok(Self::child_dir(
                    proc_id(&["driver", "nvidia", "gpus", name]),
                    NvidiaDirKind::GpuEntry {
                        idx,
                        bdf: name.to_string(),
                    },
                ))
            }
            NvidiaDirKind::GpuEntry { idx, bdf } if name == "information" => {
                Ok(Arc::new(ProcNvidiaTextInode {
                    id: proc_id(&["driver", "nvidia", "gpus", bdf, "information"]),
                    kind: NvidiaTextKind::GpuInfo(*idx),
                }))
            }
            _ => Err(FsError::NotFound.into()),
        }
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(static_attr(FileType::Directory, 0o555))
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let entries = match &self.kind {
            NvidiaDirKind::Driver => {
                alloc::vec![dirent_for(
                    "nvidia",
                    proc_id(&["driver", "nvidia"]),
                    true,
                    1
                )]
            }
            NvidiaDirKind::Nvidia => NVIDIA_PROC_STATIC_ENTRIES
                .iter()
                .enumerate()
                .map(|(i, &n)| {
                    dirent_for(
                        n,
                        proc_id(&["driver", "nvidia", n]),
                        n == "gpus",
                        (i + 1) as u64,
                    )
                })
                .collect(),
            NvidiaDirKind::Gpus => attached_gpus()
                .iter()
                .enumerate()
                .map(|(i, g)| {
                    let n = bdf_dir_name(g);
                    let id = proc_id(&["driver", "nvidia", "gpus", &n]);
                    dirent_for(&n, id, true, (i + 1) as u64)
                })
                .collect(),
            NvidiaDirKind::GpuEntry { bdf, .. } => alloc::vec![dirent_for(
                "information",
                proc_id(&["driver", "nvidia", "gpus", bdf, "information"]),
                false,
                1,
            )],
        };
        Ok(Box::new(SimpleDirStream::new(entries, start_offset)))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

enum NvidiaTextKind {
    Version,
    Params,
    Registry,
    GpuInfo(usize),
}

struct ProcNvidiaTextInode {
    id: InodeId,
    kind: NvidiaTextKind,
}

#[async_trait]
impl SimpleFile for ProcNvidiaTextInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(static_attr(FileType::File, 0o444))
    }

    async fn read(&self) -> Result<Vec<u8>> {
        let mut out = String::new();
        let _ = match self.kind {
            NvidiaTextKind::Version => format_version(&mut out),
            NvidiaTextKind::Params => format_params(&mut out, attached_gpus().len()),
            NvidiaTextKind::Registry => format_registry(&mut out, attached_gpus().len()),
            NvidiaTextKind::GpuInfo(idx) => {
                let gpus = attached_gpus();
                let Some(g) = gpus.get(idx) else {
                    return Err(FsError::NotFound.into());
                };
                format_gpu_information(
                    &mut out,
                    &ProcGpuInfo {
                        domain: 0,
                        bus: g.bus,
                        device: g.device,
                        function: g.function,
                        vendor_id: g.vendor_id,
                        device_id: g.device_id,
                        chip_id: g.chip_id,
                        arch_name: g.arch_name,
                        chip_name: g.chip_name,
                        marketing_name: g.marketing_name,
                        bar0_bytes: g.bar0_size,
                        bar1_bytes: g.bar1_size,
                        wpr2_present: g.wpr2_present,
                        gsp_rm_supported: g.gsp_rm_supported,
                        gsp_boot_phase: g.gsp_boot_phase,
                    },
                )
            }
        };
        Ok(out.into_bytes())
    }
}
