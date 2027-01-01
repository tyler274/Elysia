//! Pure-safe `/dev/vfio/vfio` character device facade wiring `elysia-vfio-mdev`
//! and `elysia-vgsp` into the live kernel (`DAB-3476`, `M40` closure).
//!
//! Zero `unsafe`, zero raw `Atomic*` or `Ordering::*` tokens in this file:
//! fault/epoch state is delegated to `vfio_mdev::latch::AtomicMdevLatch` and
//! `vgsp::AtomicVgspLatch`. Every mutating ioctl requires `CAP_SYS_ADMIN` and
//! enforces the M28.6 fail-closed host-storage denylist, exclusive single-VM
//! `mdev` binding, strict FLR-before-host-rebind sequencing, and default-deny
//! `vGSP` RPC command authorization.

#![forbid(unsafe_code)]

use alloc::{boxed::Box, string::String, sync::Arc, vec, vec::Vec};
use async_trait::async_trait;
use core::{fmt, future::Future, pin::Pin};
use elysia_lib::{
    driver::CharDevDescriptor,
    error::{FsError, KernelError, Result},
    fs::{OpenFlags, attr::FilePermissions},
    memory::address::UA,
    proc::caps::CapabilitiesFlags,
};
use vfio_mdev::{
    MdevError,
    latch::AtomicMdevLatch,
    lifecycle::{MdevBus, MdevUuid},
    pci_cfg::{PCI_BAR_COUNT, VirtualPciConfig},
    policy::{
        HostRestoreState, RestoreEvent, VgpuAttachRequest, advance_restore_state, check_vgpu_attach,
    },
};
use vgsp::{
    AtomicVgspLatch, MAX_RPC_FRAME_BYTES, TenantHandleTable, TenantId, TsgScheduler, VgspError,
    authorize_rpc_frame, parse_rpc_frame,
};

use crate::{
    arch::x86_64::acpi,
    drivers::{CharDriver, DriverManager, OpenableDevice, fs::dev::devfs, init::PlatformBus},
    fs::{
        fops::FileOps,
        open_file::{FileCtx, OpenFile},
    },
    memory::uaccess::{copy_from_user_slice, copy_to_user_slice},
    sched::current_work,
    sync::SpinLock,
};

const VFIO_MINOR: u64 = 0;

/// Linux VFIO container API version and ioctl base (`_IO(';', base)`).
const VFIO_API_VERSION: usize = 0;
const VFIO_TYPE1_IOMMU: usize = 1;
const VFIO_TYPE1V2_IOMMU: usize = 3;
const VFIO_GET_API_VERSION: usize = (0x3b << 8) | 100;
const VFIO_CHECK_EXTENSION: usize = (0x3b << 8) | 101;

/// Elysia-scoped VFIO mdev and vGSP control ioctls (`0x3b`, offsets `140..=147`).
const VFIO_MDEV_CREATE: usize = (0x3b << 8) | 140;
const VFIO_MDEV_ATTACH: usize = (0x3b << 8) | 141;
const VFIO_MDEV_DETACH: usize = (0x3b << 8) | 142;
const VFIO_MDEV_DESTROY: usize = (0x3b << 8) | 143;
const VFIO_MDEV_CFG_READ: usize = (0x3b << 8) | 144;
const VFIO_MDEV_CFG_WRITE: usize = (0x3b << 8) | 145;
const VGSP_RPC_SUBMIT: usize = (0x3b << 8) | 146;
const VFIO_MDEV_HOST_RESTORE_STEP: usize = (0x3b << 8) | 147;

const CREATE_FLAG_RPOOL_BACKING: u8 = 1 << 0;
const CREATE_FLAG_HOST_BOOT_BACKING: u8 = 1 << 1;
const CREATE_FLAG_OPT_IN_MEDIATED: u8 = 1 << 2;
const CREATE_FLAG_HOST_RESTORE_ARMED: u8 = 1 << 3;
const CREATE_FLAGS_MASK: u8 = CREATE_FLAG_RPOOL_BACKING
    | CREATE_FLAG_HOST_BOOT_BACKING
    | CREATE_FLAG_OPT_IN_MEDIATED
    | CREATE_FLAG_HOST_RESTORE_ARMED;

const MDEV_CREATE_BYTES: usize = 48;
const MDEV_BIND_BYTES: usize = 24;
const MDEV_CFG_IO_BYTES: usize = 24;
const MDEV_RESTORE_BYTES: usize = 24;
const VGSP_RPC_REQ_BYTES: usize = 24;

struct MdevMeta {
    uuid: MdevUuid,
    pci_cfg: VirtualPciConfig,
    restore_state: HostRestoreState,
    tenant: TenantId,
    vm_id: u32,
}

struct VfioMdevState {
    bus: MdevBus,
    metas: Vec<MdevMeta>,
    handles: TenantHandleTable,
    scheduler: TsgScheduler,
    next_vm_id: u32,
}

impl VfioMdevState {
    const fn new() -> Self {
        Self {
            bus: MdevBus::new(),
            metas: Vec::new(),
            handles: TenantHandleTable::new(),
            scheduler: TsgScheduler::new(),
            next_vm_id: 1,
        }
    }

    fn alloc_vm_id(&mut self) -> u32 {
        if self.next_vm_id == 0 {
            self.next_vm_id = 1;
        }
        let id = self.next_vm_id;
        self.next_vm_id = self.next_vm_id.wrapping_add(1);
        id
    }

    fn meta_index(&self, uuid: MdevUuid) -> Option<usize> {
        self.metas.iter().position(|m| m.uuid == uuid)
    }
}

static STATE: SpinLock<VfioMdevState> = SpinLock::new(VfioMdevState::new());
static MDEV_LATCH: AtomicMdevLatch = AtomicMdevLatch::new();
static VGSP_LATCH: AtomicVgspLatch = AtomicVgspLatch::new(0, 0);

fn map_mdev_err(err: MdevError) -> KernelError {
    match err {
        MdevError::HostStorageDenied | MdevError::MediatedOptInRequired => {
            KernelError::NotPermitted
        }
        MdevError::NotFound => FsError::NotFound.into(),
        MdevError::DuplicateUuid | MdevError::AlreadyAttached | MdevError::StillAttached => {
            KernelError::InUse
        }
        MdevError::BusFull => KernelError::NoMemory,
        MdevError::DeviceFaulted | MdevError::DeviceDestroyed => FsError::Io.into(),
        MdevError::InvalidUuid
        | MdevError::InvalidVmId
        | MdevError::NotAttachedByOwner
        | MdevError::InvalidPciConfig
        | MdevError::InvalidMsixVector
        | MdevError::InvalidRestoreTransition => KernelError::InvalidValue,
    }
}

fn map_vgsp_err(err: VgspError) -> KernelError {
    match err {
        VgspError::CommandDenied(_) | VgspError::CrossTenantAccess => KernelError::NotPermitted,
        VgspError::DeviceFaulted => FsError::Io.into(),
        VgspError::HandleNotFound | VgspError::TsgNotFound | VgspError::VramSliceNotFound => {
            FsError::NotFound.into()
        }
        VgspError::HandleCollision => KernelError::InUse,
        VgspError::TableFull | VgspError::TsgFull | VgspError::VramPoolFull => {
            KernelError::NoMemory
        }
        VgspError::OversizedPayload => KernelError::TooLarge,
        _ => KernelError::InvalidValue,
    }
}

fn require_cap_sys_admin() -> Result<()> {
    let allowed = current_work()
        .creds
        .lock_save_irq()
        .caps()
        .is_capable(CapabilitiesFlags::CAP_SYS_ADMIN);
    if allowed {
        Ok(())
    } else {
        Err(KernelError::NotPermitted)
    }
}

fn read_uuid(raw: &[u8]) -> MdevUuid {
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&raw[0..16]);
    MdevUuid(uuid)
}

fn read_u16_le(raw: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([raw[off], raw[off + 1]])
}

fn read_u32_le(raw: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
}

fn read_u64_le(raw: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        raw[off],
        raw[off + 1],
        raw[off + 2],
        raw[off + 3],
        raw[off + 4],
        raw[off + 5],
        raw[off + 6],
        raw[off + 7],
    ])
}

fn decode_restore_event(raw: u32) -> Result<RestoreEvent> {
    match raw {
        0 => Ok(RestoreEvent::EnterMediated),
        1 => Ok(RestoreEvent::BeginTeardown),
        2 => Ok(RestoreEvent::FlrComplete),
        3 => Ok(RestoreEvent::RebindHost),
        4 => Ok(RestoreEvent::Fault),
        _ => Err(KernelError::InvalidValue),
    }
}

fn encode_restore_state(state: HostRestoreState) -> u32 {
    match state {
        HostRestoreState::HostBound => 0,
        HostRestoreState::MediatedActive => 1,
        HostRestoreState::FlrPending => 2,
        HostRestoreState::RestoredToHost => 3,
        HostRestoreState::Faulted => 4,
    }
}

/// Allocates a unique non-zero VM identifier for `KvmVm` ownership tracking.
pub fn alloc_vm_id() -> u32 {
    STATE.lock_save_irq().alloc_vm_id()
}

/// Tears down `vGSP` handles/TSGs and clears ownership metadata for one `mdev` slot.
///
/// Returns `true` when a non-zero tenant binding was removed so callers can
/// decrement `VGSP_LATCH` after dropping `STATE`.
fn clear_tenant_binding(st: &mut VfioMdevState, idx: usize) -> bool {
    let tenant = st.metas[idx].tenant;
    let had_tenant = tenant.0 != 0;
    if had_tenant {
        let _ = st.handles.teardown_tenant(tenant);
        let _ = st.scheduler.teardown_tenant(tenant);
    }
    st.metas[idx].vm_id = 0;
    st.metas[idx].tenant = TenantId(0);
    had_tenant
}

/// Detaches every `mdev` instance and tears down all `vGSP` handles/TSGs owned by `vm_id`.
///
/// Called automatically from `impl Drop for KvmVm` so closing a VM never leaves
/// dangling mediated bindings or cross-tenant GPU state behind.
pub fn detach_vm_devices(vm_id: u32) {
    if vm_id == 0 {
        return;
    }
    let mut detached = false;
    let mut removed_tenants = 0usize;
    {
        let mut st = STATE.lock_save_irq();
        if st.metas.is_empty() {
            return;
        }
        let mut targets: Vec<MdevUuid> = Vec::new();
        for meta in &st.metas {
            if meta.vm_id == vm_id {
                targets.push(meta.uuid);
            }
        }
        for uuid in targets {
            let _ = st.bus.detach(uuid, vm_id);
            if let Some(idx) = st.meta_index(uuid) {
                if clear_tenant_binding(&mut st, idx) {
                    removed_tenants += 1;
                }
                let next =
                    advance_restore_state(st.metas[idx].restore_state, RestoreEvent::BeginTeardown)
                        .unwrap_or(HostRestoreState::Faulted);
                st.metas[idx].restore_state = next;
            }
            detached = true;
        }
    }
    for _ in 0..removed_tenants {
        let _ = VGSP_LATCH.unregister_tenant();
    }
    if detached {
        let _ = MDEV_LATCH.bump_epoch();
    }
}

/// Formats compact zero-state-mutation VFIO mdev and vGSP telemetry for `/proc/kdebug`.
pub fn format_status(w: &mut impl fmt::Write) -> fmt::Result {
    let (mdev_faulted, mdev_epoch) = MDEV_LATCH.snapshot();
    let (vgsp_epoch, vgsp_tenants, vgsp_faulted) = VGSP_LATCH.snapshot();
    let (live, handles, tsgs) = {
        let st = STATE.lock_save_irq();
        (
            st.bus.live_count(),
            st.handles.total_handles(),
            st.scheduler.tsg_count(),
        )
    };
    writeln!(
        w,
        "vfio_mdev: live={live} faulted={mdev_faulted} epoch={mdev_epoch} | vgsp: tenants={vgsp_tenants} handles={handles} tsgs={tsgs} faulted={vgsp_faulted} epoch={vgsp_epoch}"
    )
}

async fn handle_mdev_create(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    if MDEV_LATCH.snapshot().0 {
        return Err(FsError::Io.into());
    }
    let mut raw = [0u8; MDEV_CREATE_BYTES];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let uuid = read_uuid(&raw);
    let vendor_id = read_u16_le(&raw, 16);
    let device_id = read_u16_le(&raw, 18);
    let parent_bdf = read_u16_le(&raw, 20);
    let base_class = raw[22];
    let subclass = raw[23];
    let type_index = raw[24];
    let flags = raw[25];
    let msix_vectors = read_u16_le(&raw, 26);
    let bar0_size = read_u64_le(&raw, 32);
    let bar2_size = read_u64_le(&raw, 40);
    if (flags & !CREATE_FLAGS_MASK) != 0 {
        return Err(KernelError::InvalidValue);
    }

    let req = VgpuAttachRequest {
        vendor_id,
        device_id,
        base_class,
        is_rpool_backing: (flags & CREATE_FLAG_RPOOL_BACKING) != 0,
        is_host_boot_backing: (flags & CREATE_FLAG_HOST_BOOT_BACKING) != 0,
        opt_in_mediated: (flags & CREATE_FLAG_OPT_IN_MEDIATED) != 0,
        host_restore_armed: (flags & CREATE_FLAG_HOST_RESTORE_ARMED) != 0,
    };
    let _decision = check_vgpu_attach(req).map_err(map_mdev_err)?;

    let mut bar_sizes = [0u64; PCI_BAR_COUNT];
    bar_sizes[0] = bar0_size;
    bar_sizes[2] = bar2_size;
    let pci_cfg = VirtualPciConfig::new(
        vendor_id,
        device_id,
        base_class,
        subclass,
        bar_sizes,
        msix_vectors,
    )
    .map_err(map_mdev_err)?;

    {
        let mut st = STATE.lock_save_irq();
        st.bus
            .create(uuid, parent_bdf, type_index)
            .map_err(map_mdev_err)?;
        st.metas.push(MdevMeta {
            uuid,
            pci_cfg,
            restore_state: HostRestoreState::HostBound,
            tenant: TenantId(0),
            vm_id: 0,
        });
    }
    let _ = MDEV_LATCH.bump_epoch();
    Ok(0)
}

async fn handle_mdev_attach(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    if MDEV_LATCH.snapshot().0 || VGSP_LATCH.is_faulted() {
        return Err(FsError::Io.into());
    }
    let mut raw = [0u8; MDEV_BIND_BYTES];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let uuid = read_uuid(&raw);
    let vm_id = read_u32_le(&raw, 16);
    let tenant_id = read_u32_le(&raw, 20);
    if vm_id == 0 || tenant_id == 0 {
        return Err(KernelError::InvalidValue);
    }

    {
        let mut st = STATE.lock_save_irq();
        if st.metas.iter().any(|m| m.tenant == TenantId(tenant_id)) {
            return Err(KernelError::InUse);
        }
        let idx = st.meta_index(uuid).ok_or(FsError::NotFound)?;
        let next_restore =
            advance_restore_state(st.metas[idx].restore_state, RestoreEvent::EnterMediated)
                .map_err(map_mdev_err)?;
        st.bus.attach(uuid, vm_id).map_err(map_mdev_err)?;
        st.metas[idx].restore_state = next_restore;
        st.metas[idx].vm_id = vm_id;
        st.metas[idx].tenant = TenantId(tenant_id);
    }
    let _ = MDEV_LATCH.bump_epoch();
    let _ = VGSP_LATCH.register_tenant();
    Ok(0)
}

async fn handle_mdev_detach(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    let mut raw = [0u8; MDEV_BIND_BYTES];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let uuid = read_uuid(&raw);
    let vm_id = read_u32_le(&raw, 16);

    let mut removed_tenant = false;
    {
        let mut st = STATE.lock_save_irq();
        st.bus.detach(uuid, vm_id).map_err(map_mdev_err)?;
        if let Some(idx) = st.meta_index(uuid) {
            removed_tenant = clear_tenant_binding(&mut st, idx);
            let next_restore =
                advance_restore_state(st.metas[idx].restore_state, RestoreEvent::BeginTeardown)
                    .unwrap_or(HostRestoreState::Faulted);
            st.metas[idx].restore_state = next_restore;
        }
    }
    if removed_tenant {
        let _ = VGSP_LATCH.unregister_tenant();
    }
    let _ = MDEV_LATCH.bump_epoch();
    Ok(0)
}

async fn handle_mdev_destroy(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    let mut raw = [0u8; 16];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let uuid = MdevUuid(raw);
    {
        let mut st = STATE.lock_save_irq();
        st.bus.destroy(uuid).map_err(map_mdev_err)?;
        if let Some(idx) = st.meta_index(uuid) {
            st.metas.swap_remove(idx);
        }
    }
    let _ = MDEV_LATCH.bump_epoch();
    Ok(0)
}

async fn handle_mdev_cfg_read(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    if MDEV_LATCH.snapshot().0 || VGSP_LATCH.is_faulted() {
        return Err(FsError::Io.into());
    }
    let mut raw = [0u8; MDEV_CFG_IO_BYTES];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let uuid = read_uuid(&raw);
    let offset = read_u32_le(&raw, 16) as usize;
    let val = {
        let st = STATE.lock_save_irq();
        let idx = st.meta_index(uuid).ok_or(FsError::NotFound)?;
        if st.metas[idx].restore_state == HostRestoreState::Faulted {
            return Err(FsError::Io.into());
        }
        st.metas[idx]
            .pci_cfg
            .read_u32(offset)
            .map_err(map_mdev_err)?
    };
    raw[20..24].copy_from_slice(&val.to_le_bytes());
    copy_to_user_slice(&raw, UA::from_value(argp)).await?;
    Ok(0)
}

async fn handle_mdev_cfg_write(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    if MDEV_LATCH.snapshot().0 || VGSP_LATCH.is_faulted() {
        return Err(FsError::Io.into());
    }
    let mut raw = [0u8; MDEV_CFG_IO_BYTES];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let uuid = read_uuid(&raw);
    let offset = read_u32_le(&raw, 16) as usize;
    let val = read_u32_le(&raw, 20);
    let mut st = STATE.lock_save_irq();
    let idx = st.meta_index(uuid).ok_or(FsError::NotFound)?;
    if st.metas[idx].restore_state == HostRestoreState::Faulted {
        return Err(FsError::Io.into());
    }
    st.metas[idx]
        .pci_cfg
        .write_u32(offset, val)
        .map_err(map_mdev_err)?;
    Ok(0)
}

async fn handle_mdev_restore_step(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    let mut raw = [0u8; MDEV_RESTORE_BYTES];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let uuid = read_uuid(&raw);
    let event = decode_restore_event(read_u32_le(&raw, 16))?;
    if event == RestoreEvent::EnterMediated {
        return Err(KernelError::InvalidValue);
    }
    let mut removed_tenant = false;
    let next_state = {
        let mut st = STATE.lock_save_irq();
        let idx = st.meta_index(uuid).ok_or(FsError::NotFound)?;
        let next =
            advance_restore_state(st.metas[idx].restore_state, event).map_err(map_mdev_err)?;
        st.metas[idx].restore_state = next;
        match event {
            RestoreEvent::BeginTeardown => {
                let vm_id = st.metas[idx].vm_id;
                if vm_id != 0 {
                    let _ = st.bus.detach(uuid, vm_id);
                }
                removed_tenant = clear_tenant_binding(&mut st, idx);
            }
            RestoreEvent::Fault => {
                removed_tenant = clear_tenant_binding(&mut st, idx);
                let _ = st.bus.fault(uuid);
            }
            _ => {}
        }
        next
    };
    if removed_tenant {
        let _ = VGSP_LATCH.unregister_tenant();
    }
    if event == RestoreEvent::Fault {
        MDEV_LATCH.latch_fault();
        let _ = VGSP_LATCH.latch_fault();
    } else {
        let _ = MDEV_LATCH.bump_epoch();
    }
    raw[20..24].copy_from_slice(&encode_restore_state(next_state).to_le_bytes());
    copy_to_user_slice(&raw, UA::from_value(argp)).await?;
    Ok(0)
}

async fn handle_vgsp_rpc_submit(argp: usize) -> Result<usize> {
    require_cap_sys_admin()?;
    if MDEV_LATCH.snapshot().0 || VGSP_LATCH.is_faulted() {
        return Err(FsError::Io.into());
    }
    let mut raw = [0u8; VGSP_RPC_REQ_BYTES];
    copy_from_user_slice(UA::from_value(argp), &mut raw).await?;
    let tenant_id = read_u32_le(&raw, 0);
    let frame_len = read_u32_le(&raw, 4) as usize;
    let frame_ptr = read_u64_le(&raw, 8) as usize;
    if tenant_id == 0 || frame_len == 0 || frame_len > MAX_RPC_FRAME_BYTES {
        return Err(KernelError::InvalidValue);
    }
    let attached = {
        let st = STATE.lock_save_irq();
        st.metas.iter().any(|m| m.tenant == TenantId(tenant_id))
    };
    if !attached {
        return Err(KernelError::NotPermitted);
    }
    let mut frame_buf = vec![0u8; frame_len];
    copy_from_user_slice(UA::from_value(frame_ptr), &mut frame_buf).await?;
    let frame = parse_rpc_frame(&frame_buf).map_err(map_vgsp_err)?;
    let _class = authorize_rpc_frame(frame.header).map_err(map_vgsp_err)?;
    let (epoch, _, _) = VGSP_LATCH.advance_epoch();
    raw[16..20].copy_from_slice(&frame.header.function_id.to_le_bytes());
    raw[20..24].copy_from_slice(&epoch.to_le_bytes());
    copy_to_user_slice(&raw, UA::from_value(argp)).await?;
    Ok(0)
}

struct VfioFileOps;

#[async_trait]
impl FileOps for VfioFileOps {
    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        let mut status = String::new();
        let _ = format_status(&mut status);
        let bytes = status.into_bytes();
        let off = usize::try_from(offset).unwrap_or(bytes.len());
        if off >= bytes.len() || count == 0 {
            return Ok(0);
        }
        let n = (bytes.len() - off).min(count);
        copy_to_user_slice(&bytes[off..off + n], buf).await?;
        Ok(n)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            VFIO_GET_API_VERSION => Ok(VFIO_API_VERSION),
            VFIO_CHECK_EXTENSION => {
                let iommu_ready = acpi::ivrs_bytes().is_some();
                Ok(usize::from(
                    iommu_ready && matches!(argp, VFIO_TYPE1_IOMMU | VFIO_TYPE1V2_IOMMU),
                ))
            }
            VFIO_MDEV_CREATE => handle_mdev_create(argp).await,
            VFIO_MDEV_ATTACH => handle_mdev_attach(argp).await,
            VFIO_MDEV_DETACH => handle_mdev_detach(argp).await,
            VFIO_MDEV_DESTROY => handle_mdev_destroy(argp).await,
            VFIO_MDEV_CFG_READ => handle_mdev_cfg_read(argp).await,
            VFIO_MDEV_CFG_WRITE => handle_mdev_cfg_write(argp).await,
            VFIO_MDEV_HOST_RESTORE_STEP => handle_mdev_restore_step(argp).await,
            VGSP_RPC_SUBMIT => handle_vgsp_rpc_submit(argp).await,
            _ => Err(KernelError::NotATty),
        }
    }
}

struct VfioDevice;

impl OpenableDevice for VfioDevice {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        Ok(Arc::new(OpenFile::new(Box::new(VfioFileOps), flags)))
    }
}

struct VfioCharDriver {
    dev: Arc<dyn OpenableDevice>,
}

impl CharDriver for VfioCharDriver {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        (minor == VFIO_MINOR).then(|| self.dev.clone())
    }
}

/// Registers `/dev/vfio/vfio` (mode `0600`) backed by `elysia-vfio-mdev` and `elysia-vgsp`.
pub fn vfio_mdev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let major = dm._allocate_major();
    devfs().mknod_in_dir(
        "vfio",
        "vfio",
        CharDevDescriptor {
            major,
            minor: VFIO_MINOR,
        },
        FilePermissions::from_bits_retain(0o600),
    )?;
    dm.register_char_driver(
        major,
        Arc::new(VfioCharDriver {
            dev: Arc::new(VfioDevice),
        }),
    )
}
