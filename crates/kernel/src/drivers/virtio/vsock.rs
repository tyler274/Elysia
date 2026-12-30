#![forbid(unsafe_code)]
//! Thin VirtIO socket (`virtio-vsock`, device ID 19) transport attachment shim.

#[cfg(target_arch = "x86_64")]
use super::StrictTransport;
use crate::sync::SpinLock;
#[cfg(target_arch = "x86_64")]
use virtio_drivers::transport::Transport;
use virtio_vsock::{AtomicVsockLatch, VMADDR_CID_LOCAL, VsockRing};

static VSOCK_LATCH: AtomicVsockLatch = AtomicVsockLatch::new();
static VSOCK_INFO: SpinLock<(u32, bool, u16)> = SpinLock::new((VMADDR_CID_LOCAL as u32, false, 0));

/// Returns the active local `AF_VSOCK` CID (`VMADDR_CID_LOCAL = 1` when unattached).
pub fn local_cid() -> u32 {
    VSOCK_INFO.lock_save_irq().0
}

/// Returns `true` when a `virtio-vsock` transport was probed and validated.
#[allow(dead_code)]
pub fn is_device_present() -> bool {
    let info = VSOCK_INFO.lock_save_irq();
    info.1 && info.2 > 0
}

/// Validates and activates a probed `virtio-vsock` transport.
#[cfg(target_arch = "x86_64")]
pub fn attach(mut transport: StrictTransport, label: &str) -> elysia_lib::error::Result<()> {
    let max_q = transport.max_queue_size(0).min(u16::MAX as u32) as u16;
    let ring = VsockRing::new(max_q).map_err(|_| elysia_lib::error::KernelError::Other("vsock"))?;
    VSOCK_LATCH
        .activate()
        .map_err(|_| elysia_lib::error::KernelError::InUse)?;
    let mut info = VSOCK_INFO.lock_save_irq();
    (info.1, info.2) = (true, ring.size());
    crate::net::vsock::set_local_cid(info.0);
    log::info!(
        "virtio-vsock online ({label}, cid={}, qdepth={})",
        info.0,
        info.2
    );
    Ok(())
}
