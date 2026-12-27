//! VirtIO transport discovery (`virtio-mmio` cmdline + `virtio-pci` bus scan)
//! and device registry for `virtio-blk`, `virtio-net`, and `virtio-rng`.

#[cfg(target_arch = "x86_64")]
use alloc::vec;
use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
#[cfg(target_arch = "x86_64")]
use core::ptr::NonNull;

use async_trait::async_trait;
#[cfg(target_arch = "x86_64")]
use elysia_lib::memory::{
    address::{PA, VA},
    address_space::{KernAddressSpace, VirtualMemory},
    region::PhysMemoryRegion,
};
use elysia_lib::{
    error::{IoError, KernelError, Result},
    fs::BlockDevice,
};
#[cfg(target_arch = "x86_64")]
use log::{debug, info, warn};
use nvme_core::gpt;
#[cfg(target_arch = "x86_64")]
use virtio_drivers::{
    PhysAddr,
    transport::{
        DeviceStatus, DeviceType, InterruptStatus, SomeTransport, Transport,
        mmio::{MmioTransport, VirtIOHeader},
        pci::{
            PciTransport,
            bus::{Command, ConfigurationAccess, DeviceFunction, PciRoot},
            virtio_device_type,
        },
    },
};
#[cfg(target_arch = "x86_64")]
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::sync::SpinLock;

pub mod blk;
pub mod net;
pub mod rng;

use blk::{VirtioBlkDevice, VirtioBlkHandle};
use net::VirtioNetDevice;

/// Wrapper around `SomeTransport` that enforces strict VirtIO 1.1 §3.1.1
/// step-by-step `DeviceStatus` transitions (`0 -> ACKNOWLEDGE -> ACKNOWLEDGE|DRIVER`).
///
/// Firecracker's VirtIO-MMIO device rejects `virtio-drivers`' combined
/// `0x0 -> ACKNOWLEDGE | DRIVER` (`0x3`) write as an invalid status transition.
pub struct StrictTransport(pub SomeTransport<'static>);

impl Transport for StrictTransport {
    fn device_type(&self) -> DeviceType {
        self.0.device_type()
    }

    fn read_device_features(&mut self) -> u64 {
        // Mask out `VIRTIO_RING_F_EVENT_IDX` (bit 29) so used-buffer interrupts
        // are controlled directly by the avail ring flags and never suppressed.
        const VIRTIO_RING_F_EVENT_IDX: u64 = 1 << 29;
        self.0.read_device_features() & !VIRTIO_RING_F_EVENT_IDX
    }

    fn write_driver_features(&mut self, driver_features: u64) {
        self.0.write_driver_features(driver_features);
    }

    fn max_queue_size(&mut self, queue: u16) -> u32 {
        self.0.max_queue_size(queue)
    }

    fn notify(&mut self, queue: u16) {
        self.0.notify(queue);
    }

    fn get_status(&self) -> DeviceStatus {
        self.0.get_status()
    }

    fn set_status(&mut self, status: DeviceStatus) {
        if status == (DeviceStatus::ACKNOWLEDGE | DeviceStatus::DRIVER)
            && self.0.get_status().is_empty()
        {
            self.0.set_status(DeviceStatus::ACKNOWLEDGE);
        }
        self.0.set_status(status);
    }

    fn set_guest_page_size(&mut self, guest_page_size: u32) {
        self.0.set_guest_page_size(guest_page_size);
    }

    fn requires_legacy_layout(&self) -> bool {
        self.0.requires_legacy_layout()
    }

    fn queue_set(
        &mut self,
        queue: u16,
        size: u32,
        descriptors: PhysAddr,
        driver_area: PhysAddr,
        device_area: PhysAddr,
    ) {
        self.0
            .queue_set(queue, size, descriptors, driver_area, device_area);
    }

    fn queue_unset(&mut self, queue: u16) {
        self.0.queue_unset(queue);
    }

    fn queue_used(&mut self, queue: u16) -> bool {
        self.0.queue_used(queue)
    }

    fn ack_interrupt(&mut self) -> InterruptStatus {
        self.0.ack_interrupt()
    }

    fn read_config_generation(&self) -> u32 {
        self.0.read_config_generation()
    }

    fn read_config_space<T: FromBytes + IntoBytes>(
        &self,
        offset: usize,
    ) -> virtio_drivers::Result<T> {
        self.0.read_config_space(offset)
    }

    fn write_config_space<T: IntoBytes + Immutable>(
        &mut self,
        offset: usize,
        value: T,
    ) -> virtio_drivers::Result<()> {
        self.0.write_config_space(offset, value)
    }
}

/// GPT partition view backed by a parent [`VirtioBlkDevice`] (reusing `nvme_core::gpt`).
pub struct VirtioBlkPartitionHandle {
    parent: Arc<VirtioBlkDevice>,
    dev_name: String,
    first_lba: u64,
    last_lba: u64,
    lba_size: usize,
    kind: gpt::PartitionKind,
}

impl VirtioBlkPartitionHandle {
    /// Logical partition name (for example `"vda2"`).
    pub fn dev_name(&self) -> &str {
        &self.dev_name
    }

    /// Decoded GPT partition type classification.
    pub fn kind(&self) -> gpt::PartitionKind {
        self.kind
    }

    fn resolve_abs_lba(&self, rel_lba: u64, byte_len: usize) -> Result<u64> {
        gpt::resolve_partition_io(
            self.first_lba,
            self.last_lba,
            rel_lba,
            byte_len,
            self.lba_size,
        )
        .map_err(|err| match err {
            gpt::GptError::InvalidLbaSize { .. } => KernelError::InvalidValue,
            _ => KernelError::Io(IoError::OutOfBounds),
        })
    }
}

#[async_trait]
impl BlockDevice for VirtioBlkPartitionHandle {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let abs_lba = self.resolve_abs_lba(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        self.parent.read_sectors_sync(abs_lba, buf)
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let abs_lba = self.resolve_abs_lba(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        self.parent.write_sectors_sync(abs_lba, buf)
    }

    async fn sync(&self) -> Result<()> {
        self.parent.flush_sync()
    }

    fn block_size(&self) -> usize {
        self.lba_size
    }

    fn size_bytes(&self) -> Option<u64> {
        self.last_lba
            .checked_sub(self.first_lba)
            .and_then(|diff| diff.checked_add(1))
            .and_then(|count| count.checked_mul(self.lba_size as u64))
    }
}

struct VirtioBlkPartitionRef(Arc<VirtioBlkPartitionHandle>);

#[async_trait]
impl BlockDevice for VirtioBlkPartitionRef {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        self.0.read(block_id, buf).await
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        self.0.write(block_id, buf).await
    }

    async fn sync(&self) -> Result<()> {
        self.0.sync().await
    }

    fn block_size(&self) -> usize {
        self.0.block_size()
    }

    fn size_bytes(&self) -> Option<u64> {
        self.0.size_bytes()
    }
}

static BLK_DEVICES: SpinLock<Vec<Arc<VirtioBlkDevice>>> = SpinLock::new(Vec::new());
static BLK_PARTITIONS: SpinLock<Vec<Arc<VirtioBlkPartitionHandle>>> = SpinLock::new(Vec::new());
static NET_DEVICES: SpinLock<Vec<Arc<VirtioNetDevice>>> = SpinLock::new(Vec::new());

/// Parsed `virtio_mmio.device=<size>@<base>:<irq>[:<id>]` descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtioMmioSpec {
    pub phys_base: u64,
    pub size: usize,
    pub irq: usize,
}

fn parse_size_bytes(raw: &str) -> Option<usize> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let (digits, mult) = match raw.as_bytes().last().copied()? {
        b'K' | b'k' => (&raw[..raw.len() - 1], 1024usize),
        b'M' | b'm' => (&raw[..raw.len() - 1], 1024 * 1024),
        b'G' | b'g' => (&raw[..raw.len() - 1], 1024 * 1024 * 1024),
        _ => (raw, 1usize),
    };
    let base = parse_u64_radix(digits)?;
    usize::try_from(base).ok()?.checked_mul(mult)
}

fn parse_u64_radix(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u64>().ok()
    }
}

/// Parses all `virtio_mmio.device=<size>@<base>:<irq>[:<id>]` entries from a
/// Linux/Firecracker kernel command line.
pub fn parse_virtio_mmio_cmdline(cmdline: &str) -> Vec<VirtioMmioSpec> {
    let mut specs = Vec::new();
    for token in cmdline.split_whitespace() {
        let Some(rest) = token.strip_prefix("virtio_mmio.device=") else {
            continue;
        };
        let Some((size_str, addr_irq)) = rest.split_once('@') else {
            continue;
        };
        let Some((addr_str, irq_rest)) = addr_irq.split_once(':') else {
            continue;
        };
        let irq_str = irq_rest.split(':').next().unwrap_or(irq_rest);

        let (Some(size), Some(phys_base), Some(irq_u64)) = (
            parse_size_bytes(size_str),
            parse_u64_radix(addr_str),
            parse_u64_radix(irq_str),
        ) else {
            continue;
        };

        if size > 0
            && let Ok(irq) = usize::try_from(irq_u64)
        {
            specs.push(VirtioMmioSpec {
                phys_base,
                size,
                irq,
            });
        }
    }
    specs
}

/// Returns the first discovered VirtIO block device (`vda`) as a `BlockDevice`.
pub fn primary_block_device() -> Option<Box<dyn BlockDevice>> {
    block_device(0)
}

/// Returns the `index`-th discovered VirtIO block device (`0 = vda`, `1 = vdb`, ...).
pub fn block_device(index: usize) -> Option<Box<dyn BlockDevice>> {
    BLK_DEVICES
        .lock_save_irq()
        .get(index)
        .cloned()
        .map(|dev| Box::new(VirtioBlkHandle(dev)) as Box<dyn BlockDevice>)
}

/// Resolves a VirtIO block device or GPT partition name (`vda`, `/dev/vda`, `vda2`, `/dev/vda2`).
pub fn block_device_by_name(name: &str) -> Option<Box<dyn BlockDevice>> {
    let short = name.strip_prefix("/dev/").unwrap_or(name);
    if let Some(part) = partition_by_name(short) {
        return Some(Box::new(VirtioBlkPartitionRef(part)) as Box<dyn BlockDevice>);
    }
    let suffix = short.strip_prefix("vd")?;
    let bytes = suffix.as_bytes();
    if bytes.len() == 1 && bytes[0].is_ascii_lowercase() {
        let idx = (bytes[0] - b'a') as usize;
        return block_device(idx);
    }
    None
}

/// Looks up a discovered GPT partition on an attached VirtIO block device by name.
pub fn partition_by_name(name: &str) -> Option<Arc<VirtioBlkPartitionHandle>> {
    let short = name.strip_prefix("/dev/").unwrap_or(name);
    BLK_PARTITIONS
        .lock_save_irq()
        .iter()
        .find(|part| part.dev_name == short)
        .cloned()
}

/// Returns the logical names of all discovered VirtIO GPT partitions in probe order.
#[allow(dead_code)]
pub fn partition_names() -> Vec<String> {
    BLK_PARTITIONS
        .lock_save_irq()
        .iter()
        .map(|part| part.dev_name.clone())
        .collect()
}

/// Returns VirtIO GPT partition names ordered with `ZfsRoot`/`ZfsPool` partitions first.
#[cfg(target_arch = "x86_64")]
pub fn zfs_partition_names() -> Vec<String> {
    let parts = BLK_PARTITIONS.lock_save_irq();
    let mut zfs = Vec::new();
    let mut other = Vec::new();
    for part in parts.iter() {
        if matches!(
            part.kind,
            gpt::PartitionKind::ZfsRoot | gpt::PartitionKind::ZfsPool
        ) {
            zfs.push(part.dev_name.clone());
        } else {
            other.push(part.dev_name.clone());
        }
    }
    zfs.extend(other);
    zfs
}

/// Returns VirtIO GPT partition names ordered with `LinuxFilesystem` partitions first.
#[cfg(target_arch = "x86_64")]
pub fn linux_fs_partition_names() -> Vec<String> {
    let entries: Vec<(gpt::PartitionKind, String)> = BLK_PARTITIONS
        .lock_save_irq()
        .iter()
        .map(|part| (part.kind, part.dev_name.clone()))
        .collect();
    gpt::order_linux_fs_first(&entries)
}

#[cfg(target_arch = "x86_64")]
fn try_read_gpt_table(
    dev: &VirtioBlkDevice,
    header_lba: u64,
    source: gpt::GptHeaderSource,
) -> Option<gpt::GptTable> {
    let num_lbas = dev.capacity_sectors();
    if header_lba >= num_lbas {
        return None;
    }
    let lba_size = gpt::MIN_LBA_SIZE;
    let mut hdr_buf = vec![0u8; lba_size];
    dev.read_sectors_sync(header_lba, &mut hdr_buf).ok()?;
    let hdr = gpt::parse_gpt_header(&hdr_buf, lba_size, source).ok()?;
    let entry_count = usize::try_from(hdr.num_partition_entries).ok()?;
    let entry_size = usize::try_from(hdr.size_of_partition_entry).ok()?;
    let array_bytes = entry_count.checked_mul(entry_size)?;
    if array_bytes == 0 || array_bytes > gpt::MAX_GPT_ARRAY_BYTES {
        return None;
    }
    let array_lbas = array_bytes.div_ceil(lba_size);
    let array_end = hdr.partition_entry_lba.checked_add(array_lbas as u64)?;
    if array_end > num_lbas {
        return None;
    }
    let read_bytes = array_lbas.checked_mul(lba_size)?;
    let mut entries_buf = vec![0u8; read_bytes];
    dev.read_sectors_sync(hdr.partition_entry_lba, &mut entries_buf)
        .ok()?;
    gpt::parse_gpt(&hdr_buf, &entries_buf, lba_size, source).ok()
}

#[cfg(target_arch = "x86_64")]
fn probe_partitions_for(
    dev: &Arc<VirtioBlkDevice>,
    disk_idx: usize,
) -> Vec<Arc<VirtioBlkPartitionHandle>> {
    let num_lbas = dev.capacity_sectors();
    if num_lbas < 3 {
        return Vec::new();
    }
    let lba_size = gpt::MIN_LBA_SIZE;
    let mut mbr = vec![0u8; lba_size];
    if dev.read_sectors_sync(0, &mut mbr).is_err() {
        return Vec::new();
    }
    let disk_letter = (b'a' + (disk_idx as u8).min(25)) as char;
    let mut out = Vec::new();
    if gpt::validate_protective_mbr(&mbr).is_err() {
        let Ok(mbr_parts) = gpt::parse_mbr_partitions(&mbr, num_lbas) else {
            return Vec::new();
        };
        for part in mbr_parts {
            let Some(part_num) = part.slot_index.checked_add(1) else {
                continue;
            };
            let dev_name = format!("vd{disk_letter}{part_num}");
            let size_mib = part.size_bytes(lba_size).map_or(0, |b| b / (1024 * 1024));
            let kind = gpt::PartitionKind::Unknown([part.partition_type; 16]);
            info!(
                "virtio-blk: mbr partition {dev_name} (lba {}..={}, {size_mib} MiB, type=0x{:02x})",
                part.first_lba, part.last_lba, part.partition_type
            );
            out.push(Arc::new(VirtioBlkPartitionHandle {
                parent: Arc::clone(dev),
                dev_name,
                first_lba: part.first_lba,
                last_lba: part.last_lba,
                lba_size,
                kind,
            }));
        }
        return out;
    }
    let Some(table) = try_read_gpt_table(dev, 1, gpt::GptHeaderSource::Primary)
        .or_else(|| try_read_gpt_table(dev, num_lbas - 1, gpt::GptHeaderSource::Backup))
    else {
        return Vec::new();
    };
    for part in table.partitions {
        if part.last_lba >= num_lbas || part.lba_count().is_none() {
            continue;
        }
        let Some(part_num) = part.slot_index.checked_add(1) else {
            continue;
        };
        let dev_name = format!("vd{disk_letter}{part_num}");
        let size_mib = part.size_bytes(lba_size).map_or(0, |b| b / (1024 * 1024));
        info!(
            "virtio-blk: partition {dev_name} (lba {}..={}, {size_mib} MiB, kind={:?})",
            part.first_lba, part.last_lba, part.kind
        );
        out.push(Arc::new(VirtioBlkPartitionHandle {
            parent: Arc::clone(dev),
            dev_name,
            first_lba: part.first_lba,
            last_lba: part.last_lba,
            lba_size,
            kind: part.kind,
        }));
    }
    out
}

/// Returns the number of discovered VirtIO block devices.
#[allow(dead_code)]
pub fn block_device_count() -> usize {
    BLK_DEVICES.lock_save_irq().len()
}

/// Returns the number of discovered VirtIO network devices.
#[allow(dead_code)]
pub fn net_device_count() -> usize {
    NET_DEVICES.lock_save_irq().len()
}

#[cfg(target_arch = "x86_64")]
fn attach_transport(transport: SomeTransport<'static>, irq: Option<usize>, label: &str) {
    let transport = StrictTransport(transport);
    let dev_type = transport.device_type();
    match dev_type {
        DeviceType::Block => match VirtioBlkDevice::attach(transport, irq, label) {
            Ok(dev) => {
                let disk_idx = {
                    let mut devs = BLK_DEVICES.lock_save_irq();
                    let idx = devs.len();
                    devs.push(Arc::clone(&dev));
                    idx
                };
                let parts = probe_partitions_for(&dev, disk_idx);
                if !parts.is_empty() {
                    BLK_PARTITIONS.lock_save_irq().extend(parts);
                }
            }
            Err(e) => warn!("Failed to attach virtio-blk ({label}): {e}"),
        },
        DeviceType::Network => match VirtioNetDevice::attach(transport, irq, label) {
            Ok(dev) => {
                NET_DEVICES.lock_save_irq().push(Arc::clone(&dev));
                crate::net::register_virtio_net(dev);
            }
            Err(e) => warn!("Failed to attach virtio-net ({label}): {e}"),
        },
        DeviceType::EntropySource => {
            if let Err(e) = rng::VirtioTransportRng::attach(transport, label) {
                warn!("Failed to attach virtio-rng ({label}): {e}");
            }
        }
        DeviceType::GPU => crate::drivers::display::virtio::attach_transport(transport, label),
        other => {
            debug!("Ignoring unsupported VirtIO device {other:?} ({label})");
        }
    }
}

/// Legacy x86_64 PCI Configuration Mechanism #1 (`0xCF8` / `0xCFC`).
#[cfg(target_arch = "x86_64")]
struct PortIoCam;

#[cfg(target_arch = "x86_64")]
impl PortIoCam {
    const CONFIG_ADDRESS: u16 = 0xCF8;
    const CONFIG_DATA: u16 = 0xCFC;

    #[inline]
    fn address(df: DeviceFunction, offset: u8) -> u32 {
        0x8000_0000
            | ((df.bus as u32) << 16)
            | (((df.device as u32) & 0x1F) << 11)
            | (((df.function as u32) & 0x07) << 8)
            | ((offset as u32) & 0xFC)
    }
}

#[cfg(target_arch = "x86_64")]
impl ConfigurationAccess for PortIoCam {
    fn read_word(&self, device_function: DeviceFunction, register_offset: u8) -> u32 {
        unsafe {
            crate::arch::x86_64::cpu_ops::outl(
                Self::CONFIG_ADDRESS,
                Self::address(device_function, register_offset),
            );
            crate::arch::x86_64::cpu_ops::inl(Self::CONFIG_DATA)
        }
    }

    fn write_word(&mut self, device_function: DeviceFunction, register_offset: u8, data: u32) {
        unsafe {
            crate::arch::x86_64::cpu_ops::outl(
                Self::CONFIG_ADDRESS,
                Self::address(device_function, register_offset),
            );
            crate::arch::x86_64::cpu_ops::outl(Self::CONFIG_DATA, data);
        }
    }

    unsafe fn unsafe_clone(&self) -> Self {
        Self
    }
}

#[cfg(target_arch = "x86_64")]
fn probe_mmio_spec(spec: VirtioMmioSpec) -> Result<()> {
    use crate::arch::ArchImpl;

    let mapped: VA =
        ArchImpl::kern_address_space()
            .lock_save_irq()
            .map_mmio(PhysMemoryRegion::new(
                PA::from_value(spec.phys_base as usize),
                spec.size,
            ))?;

    let header =
        NonNull::new(mapped.value() as *mut VirtIOHeader).ok_or(KernelError::InvalidValue)?;

    // SAFETY: `mapped` maps the device's physical MMIO page(s) with uncached
    // device attributes for the lifetime of the kernel.
    let transport = unsafe {
        MmioTransport::new(header, spec.size)
            .map_err(|_| KernelError::Other("invalid virtio-mmio header"))?
    };

    let label = format!("mmio@0x{:x}:irq{}", spec.phys_base, spec.irq);
    attach_transport(SomeTransport::Mmio(transport), Some(spec.irq), &label);
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn probe_pci_bus0() {
    use crate::drivers::virtio_hal::VirtioHal;

    let mut pci_root = PciRoot::new(PortIoCam);
    // Quick check: if host bridge vendor ID is 0xFFFF, no PCI bus is present.
    let host_id = PortIoCam.read_word(
        DeviceFunction {
            bus: 0,
            device: 0,
            function: 0,
        },
        0,
    );
    if (host_id & 0xFFFF) == 0xFFFF {
        return;
    }

    let mut buses = alloc::vec![0u8];
    for dev in crate::drivers::pci::devices() {
        if !buses.contains(&dev.bdf.bus) {
            buses.push(dev.bdf.bus);
        }
    }
    let mut found = Vec::new();
    for bus in buses {
        for (df, info) in pci_root.enumerate_bus(bus) {
            if virtio_device_type(&info).is_some() {
                found.push(df);
            }
        }
    }

    for df in found {
        pci_root.set_command(
            df,
            Command::IO_SPACE | Command::MEMORY_SPACE | Command::BUS_MASTER,
        );
        let irq_line = (PortIoCam.read_word(df, 0x3C) & 0xFF) as usize;
        let irq = if irq_line < crate::arch::x86_64::apic::IRQ_SPI_COUNT {
            Some(irq_line)
        } else {
            None
        };
        let label = format!("pci:{}:{}.{}", df.bus, df.device, df.function);
        match PciTransport::new::<VirtioHal, _>(&mut pci_root, df) {
            Ok(transport) => attach_transport(SomeTransport::Pci(transport), irq, &label),
            Err(e) => debug!("Skipping non-modern virtio-pci device {label}: {e:?}"),
        }
    }
}

/// Discovers and attaches `x86_64` VirtIO devices via `virtio-mmio` cmdline
/// descriptors (Firecracker) and optional `virtio-pci` bus 0 scan (QEMU/bare metal).
#[cfg(target_arch = "x86_64")]
pub fn probe_x86_64(cmdline: &str) {
    let mmio_specs = parse_virtio_mmio_cmdline(cmdline);
    if !mmio_specs.is_empty() {
        info!(
            "x86_64 virtio-mmio: probing {} cmdline device(s)",
            mmio_specs.len()
        );
        for spec in mmio_specs {
            if let Err(e) = probe_mmio_spec(spec) {
                warn!(
                    "virtio-mmio probe failed for 0x{:x} (size=0x{:x}, irq={}): {e}",
                    spec.phys_base, spec.size, spec.irq
                );
            }
        }
    }

    let pci_disabled = cmdline.split_whitespace().any(|tok| tok == "pci=off");
    if !pci_disabled {
        probe_pci_bus0();
    }
}
