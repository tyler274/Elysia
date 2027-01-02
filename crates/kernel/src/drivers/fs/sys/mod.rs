//! `sysfs` kernel facade delegating the static hierarchy and `/sys/block`
//! attribute dispatch to pure-safe `#![forbid(unsafe_code)]` crate
//! `fs_sys`.

pub mod cpufreq;

use alloc::{boxed::Box, collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use elysia_lib::{
    error::{KernelError, Result},
    fs::{BlockDevice, Filesystem},
};
pub use fs_sys::{
    StaticSysfsAttr, SysFs, SysfsAttrOps, SysfsBlockProvider, SysfsClassEntryKind,
    SysfsClassProvider, SysfsPciDevice, SysfsPciProvider, pci_device_sysfs_attrs,
};
use log::warn;

use crate::{
    drivers::Driver,
    fs::FilesystemDriver,
    sync::{OnceLock, SpinLock},
};

type BlockAttrMap = BTreeMap<String, BTreeMap<String, Arc<dyn SysfsAttrOps>>>;

struct KernelBlockRegistry;

static BLOCK_REGISTRY: SpinLock<BlockAttrMap> = SpinLock::new(BTreeMap::new());

impl SysfsBlockProvider for KernelBlockRegistry {
    fn devices(&self) -> Vec<String> {
        BLOCK_REGISTRY.lock_save_irq().keys().cloned().collect()
    }

    fn attrs(&self, dev: &str) -> Option<Vec<String>> {
        BLOCK_REGISTRY
            .lock_save_irq()
            .get(dev)
            .map(|m| m.keys().cloned().collect())
    }

    fn lookup_attr(&self, dev: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
        BLOCK_REGISTRY
            .lock_save_irq()
            .get(dev)
            .and_then(|m| m.get(attr).cloned())
    }
}

static SYSFS_INSTANCE: OnceLock<Arc<SysFs>> = OnceLock::new();

fn is_valid_sysfs_segment(name: &str) -> bool {
    !name.is_empty() && name != "." && name != ".." && !name.contains('/') && !name.contains('\0')
}

/// Registers a `/sys/block/<dev_name>/<attr_name>` attribute handler.
///
/// Safe to invoke either before or after [`sysfs`] is first initialized.
pub fn register_block_attr(
    dev_name: &str,
    attr_name: &str,
    ops: Arc<dyn SysfsAttrOps>,
) -> Result<()> {
    if !is_valid_sysfs_segment(dev_name) || !is_valid_sysfs_segment(attr_name) {
        return Err(KernelError::InvalidValue);
    }
    let mut reg = BLOCK_REGISTRY.lock_save_irq();
    reg.entry(String::from(dev_name))
        .or_default()
        .insert(String::from(attr_name), ops);
    Ok(())
}

type ClassAttrMap = BTreeMap<Vec<String>, Arc<dyn SysfsAttrOps>>;

fn tree_children(
    reg: &ClassAttrMap,
    path: &[String],
) -> Option<Vec<(String, SysfsClassEntryKind)>> {
    let mut out: BTreeMap<String, SysfsClassEntryKind> = BTreeMap::new();
    for key in reg.keys() {
        if key.len() <= path.len() || key[..path.len()] != *path {
            continue;
        }
        let kind = if key.len() == path.len() + 1 {
            SysfsClassEntryKind::Attr
        } else {
            SysfsClassEntryKind::Dir
        };
        out.entry(key[path.len()].clone()).or_insert(kind);
    }
    if out.is_empty() && !path.is_empty() {
        None
    } else {
        Some(out.into_iter().collect())
    }
}

macro_rules! sysfs_tree_registry {
    ($name:ident, $static:ident) => {
        struct $name;
        static $static: SpinLock<ClassAttrMap> = SpinLock::new(BTreeMap::new());
        impl SysfsClassProvider for $name {
            fn children(&self, path: &[String]) -> Option<Vec<(String, SysfsClassEntryKind)>> {
                tree_children(&$static.lock_save_irq(), path)
            }
            fn lookup_attr(&self, path: &[String]) -> Option<Arc<dyn SysfsAttrOps>> {
                $static.lock_save_irq().get(path).cloned()
            }
        }
    };
}

sysfs_tree_registry!(KernelClassRegistry, CLASS_REGISTRY);
sysfs_tree_registry!(KernelDevicesRegistry, DEVICES_REGISTRY);
sysfs_tree_registry!(KernelBusRegistry, BUS_REGISTRY);
sysfs_tree_registry!(KernelModuleRegistry, MODULE_REGISTRY);

fn register_tree_attr(
    reg: &SpinLock<ClassAttrMap>,
    path: &[&str],
    ops: Arc<dyn SysfsAttrOps>,
) -> Result<()> {
    if path.is_empty() || !path.iter().all(|s| is_valid_sysfs_segment(s)) {
        return Err(KernelError::InvalidValue);
    }
    reg.lock_save_irq()
        .insert(path.iter().map(|s| String::from(*s)).collect(), ops);
    Ok(())
}

/// Registers a `/sys/class/<path...>` attribute handler.
pub fn register_class_attr(path: &[&str], ops: Arc<dyn SysfsAttrOps>) -> Result<()> {
    register_tree_attr(&CLASS_REGISTRY, path, ops)
}
/// Registers a `/sys/devices/<path...>` attribute handler.
pub fn register_device_attr(path: &[&str], ops: Arc<dyn SysfsAttrOps>) -> Result<()> {
    register_tree_attr(&DEVICES_REGISTRY, path, ops)
}
/// Registers a `/sys/bus/<path...>` attribute handler.
pub fn register_bus_attr(path: &[&str], ops: Arc<dyn SysfsAttrOps>) -> Result<()> {
    register_tree_attr(&BUS_REGISTRY, path, ops)
}
/// Registers a `/sys/module/<path...>` attribute handler.
pub fn register_module_attr(path: &[&str], ops: Arc<dyn SysfsAttrOps>) -> Result<()> {
    register_tree_attr(&MODULE_REGISTRY, path, ops)
}

struct KvmAmdNestedAttr;
impl SysfsAttrOps for KvmAmdNestedAttr {
    fn mode(&self) -> u16 {
        0o444
    }
    fn read(&self) -> Result<String> {
        #[cfg(target_arch = "x86_64")]
        let enabled = {
            let vsm = crate::arch::x86_64::svm::probe_vsm_backend();
            let depth = vsm.nested_depth_supported();
            vsm.capabilities().is_some()
                && depth > 0
                && crate::drivers::vmm::nested_multi::validate_nested_depth(depth).is_ok()
        };
        #[cfg(not(target_arch = "x86_64"))]
        let enabled = false;
        Ok(String::from(proc_fmt::format_kvm_nested_param(enabled)))
    }
}

struct KernelPciRegistry;

#[cfg(target_arch = "x86_64")]
fn snapshot_pci_devices() -> Vec<SysfsPciDevice> {
    crate::drivers::pci::devices()
        .into_iter()
        .map(|d| SysfsPciDevice {
            bdf: alloc::format!(
                "{:04x}:{:02x}:{:02x}.{:x}",
                d.bdf.segment,
                d.bdf.bus,
                d.bdf.device,
                d.bdf.function
            ),
            vendor: d.vendor_id,
            device: d.device_id,
            class: (u32::from(d.class_code) << 16)
                | (u32::from(d.subclass) << 8)
                | u32::from(d.prog_if),
            subsystem_vendor: d.subsystem_vendor_id,
            subsystem_device: d.subsystem_device_id,
            driver: None,
        })
        .collect()
}

#[cfg(not(target_arch = "x86_64"))]
fn snapshot_pci_devices() -> Vec<SysfsPciDevice> {
    Vec::new()
}

impl SysfsPciProvider for KernelPciRegistry {
    fn devices(&self) -> Vec<String> {
        let mut bdfs: Vec<String> = snapshot_pci_devices().into_iter().map(|d| d.bdf).collect();
        bdfs.sort();
        bdfs.dedup();
        bdfs
    }

    fn attrs(&self, bdf: &str) -> Option<Vec<String>> {
        let dev = snapshot_pci_devices().into_iter().find(|d| d.bdf == bdf)?;
        let mut names: Vec<String> = pci_device_sysfs_attrs(&dev)
            .into_iter()
            .map(|(k, _)| String::from(k))
            .collect();
        names.sort();
        Some(names)
    }

    fn lookup_attr(&self, bdf: &str, attr: &str) -> Option<Arc<dyn SysfsAttrOps>> {
        let dev = snapshot_pci_devices().into_iter().find(|d| d.bdf == bdf)?;
        pci_device_sysfs_attrs(&dev)
            .into_iter()
            .find(|(k, _)| *k == attr)
            .map(|(_, val)| Arc::new(StaticSysfsAttr::read_only(val)) as Arc<dyn SysfsAttrOps>)
    }
}

/// Initializes and/or returns the global singleton [`SysFs`] instance.
pub fn sysfs() -> Arc<SysFs> {
    SYSFS_INSTANCE
        .get_or_init(|| {
            log::info!("sysfs initialized");
            cpufreq::register_default_sysfs();
            let _ = register_module_attr(
                &["kvm_amd", "parameters", "nested"],
                Arc::new(KvmAmdNestedAttr),
            );
            SysFs::with_all_providers_and_pci(
                Arc::new(KernelBlockRegistry),
                Arc::new(KernelClassRegistry),
                Arc::new(KernelDevicesRegistry),
                Arc::new(KernelBusRegistry),
                Arc::new(KernelModuleRegistry),
                Arc::new(KernelPciRegistry),
            )
        })
        .clone()
}

pub struct SysFsDriver;

impl SysFsDriver {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Default for SysFsDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver for SysFsDriver {
    fn name(&self) -> &'static str {
        "sysfs"
    }

    fn as_filesystem_driver(self: Arc<Self>) -> Option<Arc<dyn FilesystemDriver>> {
        Some(self)
    }
}

#[async_trait]
impl FilesystemDriver for SysFsDriver {
    async fn construct(
        &self,
        _fs_id: u64,
        device: Option<Box<dyn BlockDevice>>,
    ) -> Result<Arc<dyn Filesystem>> {
        if device.is_some() {
            warn!("sysfs should not be constructed with a block device");
            return Err(KernelError::InvalidValue);
        }
        Ok(sysfs())
    }
}

#[cfg(test)]
mod tests {
    use super::{KernelPciRegistry, SysfsPciProvider, is_valid_sysfs_segment};
    use elysia_macros::ktest;

    #[ktest]
    fn sysfs_segment_validation_rejects_traversal_and_empty() {
        assert!(is_valid_sysfs_segment("zram0"));
        assert!(is_valid_sysfs_segment("mm_stat"));
        assert!(is_valid_sysfs_segment(".hidden"));
        for bad in ["", ".", "..", "a/b", "/zram0", "zram0/", "a\0b"] {
            assert!(!is_valid_sysfs_segment(bad), "expected reject for {bad:?}");
        }
    }

    #[ktest]
    fn kernel_pci_registry_returns_sorted_unique_bdfs_and_valid_attrs() {
        let reg = KernelPciRegistry;
        let devs = reg.devices();
        for pair in devs.windows(2) {
            assert!(pair[0] < pair[1], "BDF list must be strictly sorted");
        }
        assert!(reg.attrs("9999:ff:1f.7").is_none());
        if let Some(bdf) = devs.first() {
            let attrs = reg.attrs(bdf).expect("attrs for enumerated BDF");
            assert_eq!(
                attrs,
                [
                    "class",
                    "device",
                    "subsystem_device",
                    "subsystem_vendor",
                    "uevent",
                    "vendor",
                ]
            );
            assert!(reg.lookup_attr(bdf, "vendor").is_some());
            assert!(reg.lookup_attr(bdf, "nonexistent").is_none());
        }
    }
}
