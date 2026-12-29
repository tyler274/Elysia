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
            let mut net_slot = Some(net);
            match root_irq.claim_interrupt(
                InterruptConfig {
                    descriptor: InterruptDescriptor::Spi(gsi),
                    trigger: TriggerMode::EdgeRising,
                },
                |claimed| Self {
                    dev: SpinLock::new(net_slot.take().expect("virtio-net moved once")),
                    mac,
                    irq_count: AtomicU64::new(0),
                    _claimed_irq: Some(claimed),
                },
            ) {
                Ok(dev) => dev,
                Err(KernelError::InUse) => {
                    let mut fallback = net_slot.take().expect("virtio-net still present on InUse");
                    fallback.disable_interrupts();
                    log::warn!(
                        "virtio-net ({label}): GSI {gsi} already claimed; falling back to polled RX/TX"
                    );
                    Arc::new(Self {
                        dev: SpinLock::new(fallback),
                        mac,
                        irq_count: AtomicU64::new(0),
                        _claimed_irq: None,
                    })
                }
                Err(e) => return Err(e),
            }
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
        for (attr, val) in fs_sys::net_device_sysfs_attrs(mac, 1500, 2) {
            let ops = Arc::new(fs_sys::StaticSysfsAttr::read_only(val));
            let _ = crate::drivers::fs::sys::register_class_attr(&["net", "eth0", attr], ops);
        }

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

    /// Pops one received Ethernet frame from the RX virtqueue into `out`,
    /// recycling the DMA descriptor before releasing the device lock.
    pub fn try_receive_packet(&self, out: &mut alloc::vec::Vec<u8>) -> bool {
        let mut dev = self.dev.lock_save_irq();
        let Ok(rx_buf) = dev.receive() else {
            return false;
        };
        let pkt = rx_buf.packet();
        out.clear();
        out.extend_from_slice(pkt);
        let _ = dev.recycle_rx_buffer(rx_buf);
        true
    }

    /// Transmits one Ethernet frame through the TX virtqueue.
    pub fn transmit_packet(&self, data: &[u8]) -> Result<()> {
        let mut dev = self.dev.lock_save_irq();
        if !dev.can_send() {
            return Err(KernelError::TryAgain);
        }
        let mut tx_buf = dev.new_tx_buffer(data.len());
        tx_buf.packet_mut().copy_from_slice(data);
        dev.send(tx_buf)
            .map_err(|_| KernelError::Other("virtio-net tx failed"))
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
