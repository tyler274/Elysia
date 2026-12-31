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
    // VirtIO 1.2 §5.10.4: `guest_cid` is a little-endian u64 at config offset 0.
    let cid_lo = transport
        .read_config_space::<u32>(0)
        .map_err(|_| elysia_lib::error::KernelError::Other("vsock"))?;
    let cid_hi = transport
        .read_config_space::<u32>(4)
        .map_err(|_| elysia_lib::error::KernelError::Other("vsock"))?;
    let raw_cid = u64::from(cid_lo) | (u64::from(cid_hi) << 32);
    let cid = match virtio_vsock::validate_guest_cid(raw_cid) {
        Ok(cid) => cid,
        Err(_) => {
            log::warn!(
                "virtio-vsock ({label}): invalid guest_cid={raw_cid}, keeping loopback cid={VMADDR_CID_LOCAL}"
            );
            VMADDR_CID_LOCAL as u32
        }
    };
    VSOCK_LATCH
        .activate()
        .map_err(|_| elysia_lib::error::KernelError::InUse)?;
    let qdepth = ring.size();
    {
        let mut info = VSOCK_INFO.lock_save_irq();
        *info = (cid, true, qdepth);
    }
    crate::net::vsock::set_local_cid(cid);
    log::info!("virtio-vsock online ({label}, cid={cid}, qdepth={qdepth})");
    Ok(())
}
