//! Transport-agnostic VirtIO entropy source (`virtio-rng`) for MMIO and PCI.

use alloc::sync::Arc;

use elysia_lib::error::{KernelError, Result};
use log::info;
use virtio_drivers::device::rng::VirtIORng;

use super::StrictTransport;

use crate::{
    drivers::{DM, Driver, virtio_hal::VirtioHal},
    kernel::rand::{EntropySource, register_entropy_source},
    sync::SpinLock,
};

/// VirtIO RNG device backed by `StrictTransport` (`MmioTransport` or `PciTransport`).
pub struct VirtioTransportRng {
    rng: SpinLock<VirtIORng<VirtioHal, StrictTransport>>,
}

// SAFETY: Access to `VirtIORng` is serialized by `SpinLock`.
unsafe impl Send for VirtioTransportRng {}
unsafe impl Sync for VirtioTransportRng {}

impl VirtioTransportRng {
    /// Initializes a `VirtioTransportRng` and registers it with Elysia's entropy pool.
    pub fn attach(transport: StrictTransport, label: &str) -> Result<Arc<Self>> {
        let rng = VirtIORng::<VirtioHal, _>::new(transport)
            .map_err(|_| KernelError::Other("virtio-rng init failed"))?;
        let driver = Arc::new(Self {
            rng: SpinLock::new(rng),
        });

        register_entropy_source(driver.clone());
        DM.lock_save_irq().insert_driver(driver.clone());

        info!("virtio-rng online ({label})");
        Ok(driver)
    }
}

impl Driver for VirtioTransportRng {
    fn name(&self) -> &'static str {
        "virtio-rng"
    }
}

impl EntropySource for VirtioTransportRng {
    fn get_entropy(&self, buf: &mut [u8]) -> (usize, usize) {
        let mut rng = self.rng.lock_save_irq();
        match rng.request_entropy(buf) {
            Ok(n) => (n, n * 8),
            Err(_) => (0, 0),
        }
    }
}
