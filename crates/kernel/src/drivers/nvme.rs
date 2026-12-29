//! NVM Express (NVMe) PCIe block device driver implementing `BlockDevice`.
//!
//! All protocol, queue-pair, PRP-list, and HMB negotiation logic lives in the
//! pure-safe `#![forbid(unsafe_code)]` crate `nvme`. This module binds
//! that state machine to PCIe BAR0 MMIO, coherent DMA buffers, MSI/MSI-X IRQ
//! registration, GPT partition discovery, and VFS `BlockDevice` handles.

pub mod dmabuf;
pub mod gpt;

use alloc::{boxed::Box, format, string::String, sync::Arc, vec, vec::Vec};
use core::{
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    task::{Context, Poll},
    time::Duration,
};

use async_trait::async_trait;
use elysia_lib::{
    error::{IoError, KernelError, Result},
    fs::{
        BlockDevice,
        blk::cache::{BlockCache, DEFAULT_BLOCK_CACHE_BYTES, next_miss_run},
    },
    memory::PAGE_SIZE,
    pci::PciBar,
    sync::waker_set::WakerSet,
};
use log::{info, warn};
use nvme::{
    self as core_nvme, CqeOutcome, InFlightMeta, InFlightSlot, MAX_DMA_BYTES, NVME_REG_ACQ,
    NVME_REG_AQA, NVME_REG_ASQ, NVME_REG_CAP, NVME_REG_CC, NvmeDmaBuf, NvmeIrqEpoch, NvmeMmio,
    NvmePlatform, NvmeQueuePair, NvmeSqe, QUEUE_DEPTH,
};

use crate::{
    arch::x86_64::{apic, cpu_ops},
    drivers::{
        DM, Driver,
        dma::DmaBuffer,
        mmio::MmioRegion,
        pci::{self, PciDevice, PciInterruptMode},
        timer,
    },
    sync::{Mutex, OnceLock, SpinLock},
};

struct KernelDma(DmaBuffer);

impl NvmeDmaBuf for KernelDma {
    #[inline]
    fn alloc_zeroed(len: usize) -> Result<Self> {
        DmaBuffer::alloc_zeroed(len).map(Self)
    }

    #[inline]
    fn phys_addr(&self) -> u64 {
        self.0.phys_addr()
    }

    #[inline]
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self.0.as_mut_slice()
    }

    #[inline]
    fn write_sqe_dwords(&mut self, offset: usize, dwords: [u32; 16]) -> Result<()> {
        self.0.write_volatile(offset, dwords)
    }

    #[inline]
    fn read_cqe_dwords(&self, offset: usize) -> Result<[u32; 4]> {
        self.0.read_volatile(offset)
    }

    #[inline]
    fn write_prp_u64(&mut self, offset: usize, pa: u64) -> Result<()> {
        self.0.write_volatile(offset, pa)
    }
}

struct KernelMmio(MmioRegion);

impl NvmeMmio for KernelMmio {
    #[inline]
    fn read32(&self, offset: usize) -> Result<u32> {
        self.0.read::<u32>(offset)
    }

    #[inline]
    fn write32(&self, offset: usize, val: u32) -> Result<()> {
        self.0.write::<u32>(offset, val)
    }
}

struct KernelNvmePlatform;

impl NvmePlatform for KernelNvmePlatform {
    type Dma = KernelDma;
    type Mmio = KernelMmio;

    #[inline]
    fn pause() {
        cpu_ops::pause();
    }
}

type NvmeController = core_nvme::NvmeController<KernelNvmePlatform>;

/// Host-wide HMB DMA budget across all attached NVMe controllers (128 MiB).
const NVME_TOTAL_HMB_BUDGET_PAGES: u64 = (128 * 1024 * 1024) / PAGE_SIZE as u64;
/// Per-drive HMB budget ceiling (64 MiB, matching Crucial P310 `HMPRE`).
const NVME_PER_DRIVE_HMB_BUDGET_BYTES: u64 = 64 * 1024 * 1024;

static NVME_DEVICES: SpinLock<Vec<Arc<NvmeDevice>>> = SpinLock::new(Vec::new());
static NVME_PARTITIONS: SpinLock<Vec<Arc<NvmePartitionHandle>>> = SpinLock::new(Vec::new());
static NVME_HMB_PAGES_USED: AtomicU64 = AtomicU64::new(0);
static NVME_MSI_HOOK_HITS: AtomicU64 = AtomicU64::new(0);
static NVME_IRQ_EPOCH: NvmeIrqEpoch = NvmeIrqEpoch::new();
static NVME_IRQ_WAITERS: OnceLock<SpinLock<WakerSet>> = OnceLock::new();

#[inline]
fn nvme_irq_waiters() -> &'static SpinLock<WakerSet> {
    NVME_IRQ_WAITERS.get_or_init(|| SpinLock::new(WakerSet::new()))
}

/// Maximum async wait rounds (~5 s total at 2 ms fallback interval).
const NVME_ASYNC_WAIT_ROUNDS: u32 = 2_500;
/// Fallback timer interval when awaiting an NVMe MSI/MSI-X completion.
const NVME_IRQ_FALLBACK_POLL_MS: u64 = 2;

fn on_nvme_msi(_vec: u8) {
    NVME_MSI_HOOK_HITS.fetch_add(1, Ordering::Relaxed);
    NVME_IRQ_EPOCH.signal();
    if let Some(waiters) = NVME_IRQ_WAITERS.get() {
        waiters.lock_save_irq().wake_all();
    }
}

struct NvmeIrqWait {
    seen_epoch: u64,
    token: Option<u64>,
}

impl Drop for NvmeIrqWait {
    fn drop(&mut self) {
        if let Some(token) = self.token.take() {
            nvme_irq_waiters().lock_save_irq().remove(token);
        }
    }
}

impl Future for NvmeIrqWait {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let mut waiters = nvme_irq_waiters().lock_save_irq();
        if NVME_IRQ_EPOCH.has_changed(this.seen_epoch) {
            if let Some(token) = this.token.take() {
                waiters.remove(token);
            }
            return Poll::Ready(());
        }
        if let Some(token) = this.token.take() {
            waiters.remove(token);
        }
        this.token = Some(waiters.register(cx.waker()));
        Poll::Pending
    }
}

struct NvmeIrqOrTimeout {
    irq: NvmeIrqWait,
    sleep: Pin<Box<dyn Future<Output = ()> + Send>>,
}

impl Future for NvmeIrqOrTimeout {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if Pin::new(&mut this.irq).poll(cx).is_ready() {
            return Poll::Ready(());
        }
        if this.sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(());
        }
        Poll::Pending
    }
}

struct NvmeCtrlState {
    ctrl: NvmeController,
    in_flight: InFlightSlot<KernelDma>,
}

/// Active PCIe NVMe namespace 1 block device.
pub struct NvmeDevice {
    ctrl: SpinLock<NvmeCtrlState>,
    io_lock: Mutex<()>,
    cache: Mutex<BlockCache>,
    dev_name: String,
    model: String,
    lba_size: usize,
    num_lbas: u64,
    nsid: u32,
    hmb_pages: u32,
    interrupt_mode: PciInterruptMode,
}

impl Driver for NvmeDevice {
    fn name(&self) -> &'static str {
        "nvme-blk"
    }
}

impl NvmeDevice {
    /// Returns the active interrupt routing (`MsiX`, `Msi`, `IntX`, or `Polled`).
    pub fn interrupt_mode(&self) -> PciInterruptMode {
        self.interrupt_mode
    }

    /// Returns the total delivered MSI/MSI-X interrupts for this NVMe controller.
    pub fn irq_count(&self) -> u64 {
        match self.interrupt_mode {
            PciInterruptMode::MsiX { vector, .. } | PciInterruptMode::Msi { vector } => {
                apic::msi_irq_count(vector)
            }
            _ => NVME_MSI_HOOK_HITS.load(Ordering::Relaxed),
        }
    }

    /// Returns the controller's parsed model name.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// Returns the controller's logical namespace name (e.g. `"nvme0n1"`).
    pub fn device_name(&self) -> &str {
        &self.dev_name
    }

    /// Returns the active Host Memory Buffer size in 4 KiB pages (`0` if disabled).
    pub fn hmb_pages(&self) -> u32 {
        self.hmb_pages
    }

    /// Returns total logical blocks on namespace 1.
    pub fn block_count(&self) -> u64 {
        self.num_lbas
    }

    fn attach_pci(pci_dev: &PciDevice, ctrl_idx: usize) -> Result<Arc<Self>> {
        let Some(bar0 @ PciBar::Memory { .. }) = pci_dev.bars[0] else {
            return Err(KernelError::NoMemRegion);
        };
        let bar0 = KernelMmio(pci::map_bar_region(bar0)?);
        let interrupt_mode = pci::configure_msi_or_msix(pci_dev, Some(on_nvme_msi));

        let mut ctrl = NvmeController {
            bar0,
            db_stride_bytes: 4,
            admin_q: NvmeQueuePair::new(0)?,
            io_q: NvmeQueuePair::new(1)?,
            prp_list_buf: KernelDma::alloc_zeroed(PAGE_SIZE)?,
            hmb: None,
        };

        let cap = ctrl.read64(NVME_REG_CAP)?;
        let dstrd = ((cap >> 32) & 0xF) as usize;
        ctrl.db_stride_bytes = 4usize << dstrd;

        // Disable controller and wait until CSTS.RDY == 0.
        let cc = ctrl.read32(NVME_REG_CC)?;
        if (cc & 1) != 0 {
            ctrl.write32(NVME_REG_CC, cc & !1)?;
        }
        ctrl.wait_ready(false)?;

        // Program Admin Queue Attributes, Submission Queue, and Completion Queue.
        let q_bits = (QUEUE_DEPTH as u32) - 1;
        ctrl.write32(NVME_REG_AQA, (q_bits << 16) | q_bits)?;
        ctrl.write64(NVME_REG_ASQ, ctrl.admin_q.sq_buf.phys_addr())?;
        ctrl.write64(NVME_REG_ACQ, ctrl.admin_q.cq_buf.phys_addr())?;

        // Enable controller: EN=1, CSS=0 (NVM), MPS=0 (4KiB), IOSQES=6 (64B), IOCQES=4 (16B).
        let cc_enable = 1u32 | (6u32 << 16) | (4u32 << 20);
        ctrl.write32(NVME_REG_CC, cc_enable)?;
        ctrl.wait_ready(true)?;
        NvmeController::ring_doorbell(&ctrl.bar0, ctrl.db_stride_bytes, 0, false, 0)?;
        NvmeController::ring_doorbell(&ctrl.bar0, ctrl.db_stride_bytes, 0, true, 0)?;

        let mut id_buf = DmaBuffer::alloc_zeroed(PAGE_SIZE)?;

        // Admin Identify Controller (opcode 0x06, CNS=1).
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x06,
            prp1: id_buf.phys_addr(),
            cdw10: 1,
            ..Default::default()
        })?;
        let model = core_nvme::parse_identify_controller_model(id_buf.as_slice());

        // Optional Host Memory Buffer setup (no-op when HMPRE == 0), bounded
        // by both per-drive and remaining host-wide multi-drive HMB budget.
        let used_pages = NVME_HMB_PAGES_USED.load(Ordering::Relaxed);
        let remaining_bytes = NVME_TOTAL_HMB_BUDGET_PAGES
            .saturating_sub(used_pages)
            .saturating_mul(PAGE_SIZE as u64);
        let drive_budget = remaining_bytes.min(NVME_PER_DRIVE_HMB_BUDGET_BYTES);
        let hmb_alloc = ctrl.try_enable_hmb_with_budget(
            pci_dev.vendor_id,
            pci_dev.device_id,
            pci_dev.bdf.bus,
            pci_dev.bdf.device,
            pci_dev.bdf.function,
            id_buf.as_slice(),
            drive_budget,
        );
        let hmb_pages = hmb_alloc.as_ref().map_or(0, |h| h.total_pages);
        if hmb_pages > 0 {
            NVME_HMB_PAGES_USED.fetch_add(hmb_pages as u64, Ordering::Relaxed);
        }
        ctrl.hmb = hmb_alloc;

        // Admin Identify Namespace 1 (opcode 0x06, NSID=1, CNS=0).
        id_buf.as_mut_slice().fill(0);
        let nsid = 1u32;
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x06,
            nsid,
            prp1: id_buf.phys_addr(),
            cdw10: 0,
            ..Default::default()
        })?;
        let (num_lbas, lba_size) = core_nvme::parse_identify_namespace(id_buf.as_slice())?;

        // Admin Create I/O Completion Queue (opcode 0x05): QID=1, QSIZE=63, IV=0, IEN=1, PC=1.
        let ien_bit = match interrupt_mode {
            PciInterruptMode::MsiX { .. } | PciInterruptMode::Msi { .. } => 1u32 << 1,
            _ => 0,
        };
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x05,
            prp1: ctrl.io_q.cq_buf.phys_addr(),
            cdw10: (q_bits << 16) | 1,
            cdw11: 1 | ien_bit,
            ..Default::default()
        })?;

        // Admin Create I/O Submission Queue (opcode 0x01): QID=1, QSIZE=63, CQID=1, PC=1.
        ctrl.admin_cmd(NvmeSqe {
            cdw0: 0x01,
            prp1: ctrl.io_q.sq_buf.phys_addr(),
            cdw10: (q_bits << 16) | 1,
            cdw11: (1u32 << 16) | 1,
            ..Default::default()
        })?;

        let dev_name = format!("nvme{ctrl_idx}n1");
        let dev = Arc::new(Self {
            ctrl: SpinLock::new(NvmeCtrlState {
                ctrl,
                in_flight: InFlightSlot::new(),
            }),
            io_lock: Mutex::new(()),
            cache: Mutex::new(BlockCache::new(lba_size, DEFAULT_BLOCK_CACHE_BYTES)),
            dev_name,
            model,
            lba_size,
            num_lbas,
            nsid,
            hmb_pages,
            interrupt_mode,
        });

        DM.lock_save_irq().insert_driver(dev.clone());
        info!(
            "nvme: attached {} at {:02x}:{:02x}.{} \"{}\" nsid={} lbas={} ({} MiB, lba_size={}) hmb_pages={} irq={:?}",
            dev.dev_name,
            pci_dev.bdf.bus,
            pci_dev.bdf.device,
            pci_dev.bdf.function,
            dev.model,
            dev.nsid,
            dev.num_lbas,
            (dev.num_lbas * dev.lba_size as u64) / (1024 * 1024),
            dev.lba_size,
            dev.hmb_pages,
            dev.interrupt_mode,
        );

        Ok(dev)
    }

    /// Boot-only synchronous I/O helper (used by early GPT/partition discovery
    /// before the async executor and BlockDevice handles are active).
    fn rw_blocks_sync(&self, is_write: bool, block_id: u64, buf: &mut [u8]) -> Result<()> {
        if !buf.len().is_multiple_of(self.lba_size) {
            return Err(KernelError::InvalidValue);
        }
        let blocks = (buf.len() / self.lba_size) as u64;
        if block_id
            .checked_add(blocks)
            .is_none_or(|end| end > self.num_lbas)
        {
            return Err(KernelError::Io(IoError::OutOfBounds));
        }
        if buf.is_empty() {
            return Ok(());
        }

        let mut offset = 0usize;
        let mut cur_lba = block_id;
        let mut state = self.ctrl.lock_save_irq();

        while offset < buf.len() {
            let chunk_bytes = (buf.len() - offset).min(MAX_DMA_BYTES);
            let chunk_lbas = (chunk_bytes / self.lba_size) as u32;
            let mut dma = DmaBuffer::alloc_zeroed(chunk_bytes)?;
            if is_write {
                dma.as_mut_slice()
                    .copy_from_slice(&buf[offset..offset + chunk_bytes]);
            }

            let (prp1, prp2) = state.ctrl.encode_prps(dma.phys_addr(), chunk_bytes)?;
            state.ctrl.io_cmd(NvmeSqe {
                cdw0: if is_write { 0x01 } else { 0x02 },
                nsid: self.nsid,
                prp1,
                prp2,
                cdw10: cur_lba as u32,
                cdw11: (cur_lba >> 32) as u32,
                cdw12: chunk_lbas - 1,
                ..Default::default()
            })?;

            if !is_write {
                buf[offset..offset + chunk_bytes].copy_from_slice(dma.as_slice());
            }

            offset += chunk_bytes;
            cur_lba += chunk_lbas as u64;
        }

        Ok(())
    }

    /// Awaits the single active command in `self.ctrl.in_flight` until hardware
    /// confirms retirement (returning its DMA buffer) or permanently quarantines
    /// it on unconfirmed fault/timeout. Caller must hold `self.io_lock`.
    async fn await_in_flight_locked(&self) -> Result<(Option<KernelDma>, InFlightMeta)> {
        let Some(cid) = self.ctrl.lock_save_irq().in_flight.active_cid() else {
            return Err(KernelError::InvalidValue);
        };
        let mut mismatched: u32 = 0;
        let has_msi = matches!(
            self.interrupt_mode,
            PciInterruptMode::MsiX { .. } | PciInterruptMode::Msi { .. }
        );
        for _ in 0..NVME_ASYNC_WAIT_ROUNDS {
            let seen_epoch = NVME_IRQ_EPOCH.snapshot();
            enum PollStep {
                Pending,
                Completed(Option<KernelDma>, InFlightMeta),
                FailedRetired(Option<KernelDma>, InFlightMeta),
                InvalidRetired,
                FaultUnretired(KernelError, Option<InFlightMeta>),
            }
            let step = {
                let mut state = self.ctrl.lock_save_irq();
                let outcome = state.ctrl.poll_io_cqe_outcome(cid, &mut mismatched);
                match outcome {
                    CqeOutcome::Pending => PollStep::Pending,
                    CqeOutcome::Completed(_) => match state.in_flight.take_retired() {
                        Some((dma, meta)) => PollStep::Completed(dma, meta),
                        None => PollStep::InvalidRetired,
                    },
                    CqeOutcome::FailedRetired(_) => match state.in_flight.take_retired() {
                        Some((dma, meta)) => PollStep::FailedRetired(dma, meta),
                        None => PollStep::InvalidRetired,
                    },
                    CqeOutcome::FaultUnretired(e) => {
                        let meta = state.in_flight.quarantine_unretired();
                        PollStep::FaultUnretired(e, meta)
                    }
                }
            };
            match step {
                PollStep::Pending => {}
                PollStep::Completed(dma, meta) => return Ok((dma, meta)),
                PollStep::FailedRetired(dma, meta) => {
                    drop(dma);
                    if meta.is_write {
                        self.cache
                            .lock()
                            .await
                            .invalidate_range(meta.lba, meta.blocks);
                    }
                    return Err(KernelError::Io(IoError::OutOfBounds));
                }
                PollStep::InvalidRetired => return Err(KernelError::InvalidValue),
                PollStep::FaultUnretired(e, meta) => {
                    if let Some(m) = meta
                        && m.is_write
                    {
                        self.cache.lock().await.invalidate_range(m.lba, m.blocks);
                    }
                    return Err(e);
                }
            }
            if has_msi {
                NvmeIrqOrTimeout {
                    irq: NvmeIrqWait {
                        seen_epoch,
                        token: None,
                    },
                    sleep: Box::pin(timer::sleep(Duration::from_millis(
                        NVME_IRQ_FALLBACK_POLL_MS,
                    ))),
                }
                .await;
            } else {
                timer::sleep(Duration::from_millis(1)).await;
            }
        }
        // Timed out without confirmed CQE retirement: quarantine DMA forever.
        let meta = self.ctrl.lock_save_irq().in_flight.quarantine_unretired();
        if let Some(m) = meta
            && m.is_write
        {
            self.cache.lock().await.invalidate_range(m.lba, m.blocks);
        }
        Err(KernelError::TimedOut)
    }

    /// Retires any orphaned in-flight command left behind by a previously
    /// cancelled/killed task before submitting a new command on `QID=1`.
    async fn drain_orphaned_io_locked(&self) -> Result<()> {
        if self.ctrl.lock_save_irq().in_flight.active_cid().is_none() {
            return Ok(());
        }
        match self.await_in_flight_locked().await {
            Ok((dma, meta)) => {
                drop(dma);
                if meta.is_write {
                    self.cache
                        .lock()
                        .await
                        .invalidate_range(meta.lba, meta.blocks);
                }
                Ok(())
            }
            Err(KernelError::Io(IoError::OutOfBounds)) => Ok(()),
            Err(e) => Err(e),
        }
    }

    async fn read_blocks_hw_async(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let _io = self.io_lock.lock().await;
        self.drain_orphaned_io_locked().await?;
        let mut offset = 0usize;
        let mut cur_lba = block_id;
        while offset < buf.len() {
            let chunk_bytes = (buf.len() - offset).min(MAX_DMA_BYTES);
            let chunk_lbas = (chunk_bytes / self.lba_size) as u32;
            let dma = KernelDma(DmaBuffer::alloc_zeroed(chunk_bytes)?);
            let meta = InFlightMeta {
                is_write: false,
                lba: cur_lba,
                blocks: chunk_lbas as u64,
            };
            // Encode PRPs, submit SQE, and arm `in_flight` under one lock acquisition
            // so future cancellation after doorbell ring can never free active DMA.
            {
                let mut state = self.ctrl.lock_save_irq();
                let (prp1, prp2) = state.ctrl.encode_prps(dma.phys_addr(), chunk_bytes)?;
                let cid = state.ctrl.submit_io_sqe(NvmeSqe {
                    cdw0: 0x02,
                    nsid: self.nsid,
                    prp1,
                    prp2,
                    cdw10: cur_lba as u32,
                    cdw11: (cur_lba >> 32) as u32,
                    cdw12: chunk_lbas - 1,
                    ..Default::default()
                })?;
                state.in_flight.arm(cid, Some(dma), meta);
            }
            let (Some(dma), _) = self.await_in_flight_locked().await? else {
                return Err(KernelError::InvalidValue);
            };
            buf[offset..offset + chunk_bytes].copy_from_slice(dma.0.as_slice());
            drop(dma);
            offset += chunk_bytes;
            cur_lba += chunk_lbas as u64;
        }
        Ok(())
    }

    async fn write_blocks_hw_async(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let _io = self.io_lock.lock().await;
        self.drain_orphaned_io_locked().await?;
        let mut offset = 0usize;
        let mut cur_lba = block_id;
        while offset < buf.len() {
            let chunk_bytes = (buf.len() - offset).min(MAX_DMA_BYTES);
            let chunk_lbas = (chunk_bytes / self.lba_size) as u32;
            let mut dma = KernelDma(DmaBuffer::alloc_zeroed(chunk_bytes)?);
            dma.as_mut_slice()
                .copy_from_slice(&buf[offset..offset + chunk_bytes]);
            let meta = InFlightMeta {
                is_write: true,
                lba: cur_lba,
                blocks: chunk_lbas as u64,
            };
            {
                let mut state = self.ctrl.lock_save_irq();
                let (prp1, prp2) = state.ctrl.encode_prps(dma.phys_addr(), chunk_bytes)?;
                let cid = state.ctrl.submit_io_sqe(NvmeSqe {
                    cdw0: 0x01,
                    nsid: self.nsid,
                    prp1,
                    prp2,
                    cdw10: cur_lba as u32,
                    cdw11: (cur_lba >> 32) as u32,
                    cdw12: chunk_lbas - 1,
                    ..Default::default()
                })?;
                state.in_flight.arm(cid, Some(dma), meta);
            }
            let (dma, _) = self.await_in_flight_locked().await?;
            drop(dma);
            offset += chunk_bytes;
            cur_lba += chunk_lbas as u64;
        }
        Ok(())
    }

    fn validate_io_bounds(&self, block_id: u64, byte_len: usize) -> Result<u64> {
        if !byte_len.is_multiple_of(self.lba_size) {
            return Err(KernelError::InvalidValue);
        }
        let blocks = (byte_len / self.lba_size) as u64;
        if block_id
            .checked_add(blocks)
            .is_none_or(|end| end > self.num_lbas)
        {
            return Err(KernelError::Io(IoError::OutOfBounds));
        }
        Ok(blocks)
    }

    async fn read_blocks_async(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let blocks = self.validate_io_bounds(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        let mut hit_mask = vec![false; blocks as usize];
        let (hit_count, gen_before) = {
            let mut cache = self.cache.lock().await;
            let hits = cache.fill_hits(block_id, buf, &mut hit_mask);
            (hits, cache.generation())
        };
        if hit_count == hit_mask.len() {
            return Ok(());
        }
        while let Some((run_start, run_len)) = next_miss_run(&hit_mask) {
            let run_lba = block_id + run_start as u64;
            let byte_start = run_start * self.lba_size;
            let byte_end = (run_start + run_len) * self.lba_size;
            self.read_blocks_hw_async(run_lba, &mut buf[byte_start..byte_end])
                .await?;
            let mut cache = self.cache.lock().await;
            // Only populate cache if no concurrent write/invalidation raced our miss.
            if cache.generation() == gen_before {
                cache.insert_range(run_lba, &buf[byte_start..byte_end]);
            }
            drop(cache);
            hit_mask[run_start..run_start + run_len].fill(true);
        }
        Ok(())
    }

    async fn write_blocks_async(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let blocks = self.validate_io_bounds(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        match self.write_blocks_hw_async(block_id, buf).await {
            Ok(()) => {
                self.cache.lock().await.write_through_range(block_id, buf);
                Ok(())
            }
            Err(err) => {
                self.cache.lock().await.invalidate_range(block_id, blocks);
                Err(err)
            }
        }
    }

    async fn sync_async(&self) -> Result<()> {
        let _io = self.io_lock.lock().await;
        self.drain_orphaned_io_locked().await?;
        {
            let mut state = self.ctrl.lock_save_irq();
            let cid = state.ctrl.submit_io_sqe(NvmeSqe {
                cdw0: 0x00,
                nsid: self.nsid,
                ..Default::default()
            })?;
            state.in_flight.arm(
                cid,
                None,
                InFlightMeta {
                    is_write: false,
                    lba: 0,
                    blocks: 0,
                },
            );
        }
        let _ = self.await_in_flight_locked().await?;
        Ok(())
    }
}

#[async_trait]
impl BlockDevice for NvmeDevice {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        self.read_blocks_async(block_id, buf).await
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        self.write_blocks_async(block_id, buf).await
    }

    async fn sync(&self) -> Result<()> {
        self.sync_async().await
    }

    fn block_size(&self) -> usize {
        self.lba_size
    }

    fn size_bytes(&self) -> Option<u64> {
        Some(self.num_lbas * self.lba_size as u64)
    }
}

/// `BlockDevice` handle wrapping a shared `NvmeDevice`.
pub struct NvmeBlockHandle(pub Arc<NvmeDevice>);

#[async_trait]
impl BlockDevice for NvmeBlockHandle {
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

/// Bounds-checked `BlockDevice` handle covering one validated GPT partition
/// extent `[first_lba, last_lba]` on an [`NvmeDevice`].
pub struct NvmePartitionHandle {
    parent: Arc<NvmeDevice>,
    dev_name: String,
    first_lba: u64,
    last_lba: u64,
    lba_size: usize,
    kind: gpt::PartitionKind,
}

impl NvmePartitionHandle {
    /// Logical partition name (e.g. `"nvme0n1p2"`).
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
impl BlockDevice for NvmePartitionHandle {
    async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
        let abs_lba = self.resolve_abs_lba(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        self.parent.read_blocks_async(abs_lba, buf).await
    }

    async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
        let abs_lba = self.resolve_abs_lba(block_id, buf.len())?;
        if buf.is_empty() {
            return Ok(());
        }
        self.parent.write_blocks_async(abs_lba, buf).await
    }

    async fn sync(&self) -> Result<()> {
        self.parent.sync().await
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

struct NvmePartitionRef(Arc<NvmePartitionHandle>);

#[async_trait]
impl BlockDevice for NvmePartitionRef {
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

fn try_read_gpt_table(
    nvme: &NvmeDevice,
    header_lba: u64,
    source: gpt::GptHeaderSource,
) -> Option<gpt::GptTable> {
    if header_lba >= nvme.num_lbas {
        return None;
    }
    let lba_size = nvme.lba_size;
    let mut hdr_buf = vec![0u8; lba_size];
    nvme.rw_blocks_sync(false, header_lba, &mut hdr_buf).ok()?;
    let hdr = gpt::parse_gpt_header(&hdr_buf, lba_size, source).ok()?;
    let entry_count = usize::try_from(hdr.num_partition_entries).ok()?;
    let entry_size = usize::try_from(hdr.size_of_partition_entry).ok()?;
    let array_bytes = entry_count.checked_mul(entry_size)?;
    if array_bytes == 0 || array_bytes > gpt::MAX_GPT_ARRAY_BYTES {
        return None;
    }
    let array_lbas = array_bytes.div_ceil(lba_size);
    let array_end = hdr.partition_entry_lba.checked_add(array_lbas as u64)?;
    if array_end > nvme.num_lbas {
        return None;
    }
    let read_bytes = array_lbas.checked_mul(lba_size)?;
    let mut entries_buf = vec![0u8; read_bytes];
    nvme.rw_blocks_sync(false, hdr.partition_entry_lba, &mut entries_buf)
        .ok()?;
    gpt::parse_gpt(&hdr_buf, &entries_buf, lba_size, source).ok()
}

static NVME_LABELS: SpinLock<Vec<(String, String)>> = SpinLock::new(Vec::new());

fn register_nvme_nodes(
    dev_name: &str,
    size_bytes: u64,
    lba_size: usize,
    minor: u64,
    label: Option<&str>,
) {
    use crate::drivers::fs::{
        dev::devfs,
        sys::{register_block_attr, register_class_attr},
    };
    use elysia_lib::{driver::CharDevDescriptor, fs::attr::FilePermissions};
    use fs_sys::StaticSysfsAttr;

    let _ = devfs().mknod_block(
        String::from(dev_name),
        CharDevDescriptor { major: 259, minor },
        FilePermissions::from_bits_retain(0o660),
    );
    if let Some(lbl) = label
        && !lbl.is_empty()
    {
        let target = format!("../../{dev_name}");
        let _ = devfs().symlink_in_path(&["disk", "by-label"], lbl, &target);
        NVME_LABELS
            .lock_save_irq()
            .push((String::from(lbl), String::from(dev_name)));
    }
    for (attr, val) in fs_sys::block_device_sysfs_attrs(size_bytes, lba_size) {
        let ops = Arc::new(StaticSysfsAttr::read_only(val));
        let _ = register_block_attr(dev_name, attr, ops.clone());
        let _ = register_class_attr(&["block", dev_name, attr], ops);
    }
}

fn probe_partitions_for(nvme: &Arc<NvmeDevice>, disk_idx: usize) -> Vec<Arc<NvmePartitionHandle>> {
    if nvme.lba_size < gpt::MIN_LBA_SIZE || !nvme.lba_size.is_power_of_two() || nvme.num_lbas < 3 {
        return Vec::new();
    }
    let mut mbr = vec![0u8; nvme.lba_size];
    if nvme.rw_blocks_sync(false, 0, &mut mbr).is_err() {
        return Vec::new();
    }
    if gpt::validate_protective_mbr(&mbr).is_err() {
        return Vec::new();
    }
    let Some(table) = try_read_gpt_table(nvme, 1, gpt::GptHeaderSource::Primary)
        .or_else(|| try_read_gpt_table(nvme, nvme.num_lbas - 1, gpt::GptHeaderSource::Backup))
    else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for part in table.partitions {
        if part.last_lba >= nvme.num_lbas || part.lba_count().is_none() {
            continue;
        }
        let Some(part_num) = part.slot_index.checked_add(1) else {
            continue;
        };
        let dev_name = format!("{}p{part_num}", nvme.dev_name);
        let size_mib = part
            .size_bytes(nvme.lba_size)
            .map_or(0, |b| b / (1024 * 1024));
        info!(
            "nvme: partition {dev_name} (lba {}..={}, {size_mib} MiB, kind={:?})",
            part.first_lba, part.last_lba, part.kind
        );
        let size_bytes = part.size_bytes(nvme.lba_size).unwrap_or(0);
        let part_label: Option<String> = (!part.name.is_empty()).then(|| part.name.clone());
        let mut fs_label: Option<String> = None;
        if part.kind == gpt::PartitionKind::EfiSystem {
            let mut vbr = vec![0u8; nvme.lba_size];
            if nvme.rw_blocks_sync(false, part.first_lba, &mut vbr).is_ok() {
                fs_label = elysia_lib::fs::filesystems::fat32::parse_fat_volume_label(&vbr)
                    .map(String::from);
            }
        } else if part.kind == gpt::PartitionKind::LinuxFilesystem {
            let sb_lbas = 2048usize.div_ceil(nvme.lba_size);
            let mut sb = vec![0u8; sb_lbas * nvme.lba_size];
            if nvme.rw_blocks_sync(false, part.first_lba, &mut sb).is_ok() {
                fs_label = gpt::parse_ext4_volume_label(&sb).map(String::from);
            }
        }
        if let Some(pl) = part_label.as_deref() {
            let target = format!("../../{dev_name}");
            let _ = crate::drivers::fs::dev::devfs().symlink_in_path(
                &["disk", "by-partlabel"],
                pl,
                &target,
            );
        }
        // Prefer the filesystem label for /dev/disk/by-label/ (matching Linux udev),
        // falling back to the GPT partition name when no filesystem label is present.
        let label = fs_label.or(part_label);
        register_nvme_nodes(
            &dev_name,
            size_bytes,
            nvme.lba_size,
            (disk_idx as u64) * 16 + (part_num as u64),
            label.as_deref(),
        );
        out.push(Arc::new(NvmePartitionHandle {
            parent: Arc::clone(nvme),
            dev_name,
            first_lba: part.first_lba,
            last_lba: part.last_lba,
            lba_size: nvme.lba_size,
            kind: part.kind,
        }));
    }
    out
}

/// Returns the first attached NVMe namespace as a boxed VFS `BlockDevice`.
pub fn primary_nvme_block_device() -> Option<Box<dyn BlockDevice>> {
    primary_nvme_device().map(|dev| Box::new(NvmeBlockHandle(dev)) as Box<dyn BlockDevice>)
}

/// Looks up an attached NVMe device by name.
pub fn nvme_device_by_name(name: &str) -> Option<Arc<NvmeDevice>> {
    let short = name.strip_prefix("/dev/").unwrap_or(name);
    NVME_DEVICES
        .lock_save_irq()
        .iter()
        .find(|dev| dev.dev_name == short)
        .cloned()
}

/// Looks up a discovered GPT partition on an attached NVMe namespace by name.
pub fn nvme_partition_by_name(name: &str) -> Option<Arc<NvmePartitionHandle>> {
    let short = name.strip_prefix("/dev/").unwrap_or(name);
    NVME_PARTITIONS
        .lock_save_irq()
        .iter()
        .find(|part| part.dev_name == short)
        .cloned()
}

/// Looks up an attached NVMe namespace or GPT partition by name (or `/dev/disk/by-label/<label>`).
pub fn nvme_block_device_by_name(name: &str) -> Option<Box<dyn BlockDevice>> {
    let resolved = name.strip_prefix("/dev/disk/by-label/").and_then(|lbl| {
        NVME_LABELS
            .lock_save_irq()
            .iter()
            .find(|(l, _)| l == lbl)
            .map(|(_, dev)| dev.clone())
    });
    let target = resolved.as_deref().unwrap_or(name);
    if let Some(dev) = nvme_device_by_name(target) {
        return Some(Box::new(NvmeBlockHandle(dev)) as Box<dyn BlockDevice>);
    }
    nvme_partition_by_name(target)
        .map(|part| Box::new(NvmePartitionRef(part)) as Box<dyn BlockDevice>)
}

/// Returns the logical names of all attached NVMe namespaces in probe order.
pub fn nvme_device_names() -> Vec<String> {
    NVME_DEVICES
        .lock_save_irq()
        .iter()
        .map(|dev| dev.dev_name.clone())
        .collect()
}

/// Returns the logical names of all discovered NVMe GPT partitions in probe order.
pub fn nvme_partition_names() -> Vec<String> {
    NVME_PARTITIONS
        .lock_save_irq()
        .iter()
        .map(|part| part.dev_name.clone())
        .collect()
}

/// Returns NVMe GPT partition names ordered with `LinuxFilesystem` partitions first.
pub fn linux_fs_partition_names() -> Vec<String> {
    let entries: Vec<(gpt::PartitionKind, String)> = NVME_PARTITIONS
        .lock_save_irq()
        .iter()
        .map(|part| (part.kind, part.dev_name.clone()))
        .collect();
    gpt::order_linux_fs_first(&entries)
}

/// Returns the number of attached NVMe controllers in the registry.
pub fn nvme_device_count() -> usize {
    NVME_DEVICES.lock_save_irq().len()
}

/// Returns total active Host Memory Buffer pages allocated across all attached
/// NVMe controllers.
pub fn total_hmb_pages() -> u64 {
    NVME_HMB_PAGES_USED.load(Ordering::Relaxed)
}

/// Returns `(device_name, hmb_pages)` telemetry for every attached NVMe drive.
pub fn nvme_hmb_summary() -> Vec<(String, u32)> {
    NVME_DEVICES
        .lock_save_irq()
        .iter()
        .map(|dev| (dev.dev_name.clone(), dev.hmb_pages))
        .collect()
}

/// Probes all discovered PCIe devices for NVM Express controllers (`01:08:02`),
/// attaches each namespace 1 as `nvme0n1`, `nvme1n1`, ..., and registers any
/// validated GPT partitions as `nvme0n1p1`, `nvme0n1p2`, ...
pub fn probe_pci_nvme() {
    for dev in pci::devices() {
        if dev.class_code == 0x01 && dev.subclass == 0x08 && dev.prog_if == 0x02 {
            let next_idx = NVME_DEVICES.lock_save_irq().len();
            match NvmeDevice::attach_pci(&dev, next_idx) {
                Ok(nvme) => {
                    if let Err(e) = dmabuf::register_pci_controller(
                        dev.bdf.segment,
                        dev.bdf.bus,
                        dev.bdf.device,
                        dev.bdf.function,
                    ) {
                        warn!(
                            "nvme: dmabuf-nvme registration failed for {:02x}:{:02x}.{}: {e:?}",
                            dev.bdf.bus, dev.bdf.device, dev.bdf.function
                        );
                    }
                    register_nvme_nodes(
                        &nvme.dev_name,
                        nvme.num_lbas.saturating_mul(nvme.lba_size as u64),
                        nvme.lba_size,
                        (next_idx as u64) * 16,
                        None,
                    );
                    let parts = probe_partitions_for(&nvme, next_idx);
                    NVME_DEVICES.lock_save_irq().push(nvme);
                    if !parts.is_empty() {
                        NVME_PARTITIONS.lock_save_irq().extend(parts);
                    }
                }
                Err(e) => warn!(
                    "nvme: failed to attach {:02x}:{:02x}.{}: {e}",
                    dev.bdf.bus, dev.bdf.device, dev.bdf.function
                ),
            }
        }
    }
}

/// Returns all attached NVMe block devices in probe order.
pub fn nvme_devices() -> Vec<Arc<NvmeDevice>> {
    NVME_DEVICES.lock_save_irq().clone()
}

/// Returns the first attached NVMe block device, if any.
pub fn primary_nvme_device() -> Option<Arc<NvmeDevice>> {
    NVME_DEVICES.lock_save_irq().first().cloned()
}
