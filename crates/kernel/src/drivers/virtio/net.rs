//! Transport-agnostic VirtIO network device driver (`virtio-net`).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};

use elysia_lib::error::{KernelError, Result};
use log::info;
use virtio_drivers::device::net::VirtIONet;

use super::StrictTransport;

use crate::{
    drivers::{DM, Driver, virtio_hal::VirtioHal},
    interrupts::{
        ClaimedInterrupt, InterruptConfig, InterruptDescriptor, InterruptHandler, TriggerMode,
        get_interrupt_root,
    },
    sync::SpinLock,
};

const NET_QUEUE_SIZE: usize = 16;
const NET_RX_BUF_LEN: usize = 2048;

/// VirtIO network interface backed by either `MmioTransport` or `PciTransport`.
pub struct VirtioNetDevice {
    dev: SpinLock<VirtIONet<VirtioHal, StrictTransport, NET_QUEUE_SIZE>>,
    mac: [u8; 6],
    irq_count: AtomicU64,
    _claimed_irq: Option<ClaimedInterrupt>,
}

// SAFETY: `VirtIONet` is serialized through `SpinLock` and uses DMA buffers in
// kernel direct-mapped memory.
unsafe impl Send for VirtioNetDevice {}
unsafe impl Sync for VirtioNetDevice {}

impl VirtioNetDevice {
    /// Initializes a `VirtioNetDevice` and claims its IOAPIC/GIC SPI IRQ if provided.
    pub fn attach(
        transport: StrictTransport,
        irq: Option<usize>,
        label: &str,
    ) -> Result<Arc<Self>> {
        let mut net = VirtIONet::<VirtioHal, _, NET_QUEUE_SIZE>::new(transport, NET_RX_BUF_LEN)
            .map_err(|_| KernelError::Other("virtio-net init failed"))?;
        let mac = net.mac_address();

        let device = if let Some(gsi) = irq
            && let Some(root_irq) = get_interrupt_root()
        {
            net.enable_interrupts();
            root_irq.claim_interrupt(
                InterruptConfig {
                    descriptor: InterruptDescriptor::Spi(gsi),
                    trigger: TriggerMode::EdgeRising,
                },
                |claimed| Self {
                    dev: SpinLock::new(net),
                    mac,
                    irq_count: AtomicU64::new(0),
                    _claimed_irq: Some(claimed),
                },
            )?
        } else {
            net.disable_interrupts();
            Arc::new(Self {
                dev: SpinLock::new(net),
                mac,
                irq_count: AtomicU64::new(0),
                _claimed_irq: None,
            })
        };

        DM.lock_save_irq().insert_driver(device.clone());

        info!(
            "virtio-net online ({label}): mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, irq={:?}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], irq,
        );

        Ok(device)
    }

    #[allow(dead_code)]
    pub fn mac_address(&self) -> [u8; 6] {
        self.mac
    }

    #[allow(dead_code)]
    pub fn irq_count(&self) -> u64 {
        self.irq_count.load(Ordering::Relaxed)
    }
}

impl Driver for VirtioNetDevice {
    fn name(&self) -> &'static str {
        "virtio-net"
    }
}

impl InterruptHandler for VirtioNetDevice {
    fn handle_irq(&self, _desc: InterruptDescriptor) {
        let status = self.dev.lock_save_irq().ack_interrupt();
        if !status.is_empty() {
            self.irq_count.fetch_add(1, Ordering::Relaxed);
            crate::net::process_packets();
        }
    }
}
