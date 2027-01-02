use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};
use async_trait::async_trait;
use core::mem::{align_of, size_of};
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, Ordering};
use drm::uapi::{
    self, DRM_CLOEXEC, DRM_IOCTL_GEM_CLOSE, DRM_IOCTL_GEM_FLINK, DRM_IOCTL_GEM_OPEN,
    DRM_IOCTL_GET_CAP, DRM_IOCTL_MODE_ADDFB, DRM_IOCTL_MODE_ADDFB2, DRM_IOCTL_MODE_CREATE_DUMB,
    DRM_IOCTL_MODE_DESTROY_DUMB, DRM_IOCTL_MODE_GETCONNECTOR, DRM_IOCTL_MODE_GETCRTC,
    DRM_IOCTL_MODE_GETENCODER, DRM_IOCTL_MODE_GETRESOURCES, DRM_IOCTL_MODE_MAP_DUMB,
    DRM_IOCTL_MODE_PAGE_FLIP, DRM_IOCTL_MODE_RMFB, DRM_IOCTL_MODE_SETCRTC,
    DRM_IOCTL_PRIME_FD_TO_HANDLE, DRM_IOCTL_PRIME_HANDLE_TO_FD, DRM_IOCTL_SET_CLIENT_CAP,
    DRM_IOCTL_VERSION, DRM_MODE_TYPE_PREFERRED_DRIVER, DRM_RDWR, KERNEL_MAX_DUMB_BUFFER_BYTES,
    MAX_DUMB_BUFFERS_PER_FD, MAX_FRAMEBUFFERS_PER_FD,
};
use elysia_lib::driver::CharDevDescriptor;
use elysia_lib::error::{FsError, KernelError, Result};
use elysia_lib::fs::OpenFlags;
use elysia_lib::fs::attr::FilePermissions;
use elysia_lib::memory::address::{TUA, UA};
use elysia_lib::pci::gsp_r620::kms;
use elysia_lib::pod::Pod;

use crate::drivers::display::{dma_buf, system_display};
use crate::drivers::fs::dev::devfs;
use crate::drivers::init::PlatformBus;
use crate::drivers::{CharDriver, DriverManager, OpenableDevice, ReservedMajors};
use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::kernel_driver;
use crate::memory::shared_anon::SharedAnon;
use crate::memory::uaccess::{
    UserCopyable, copy_from_user, copy_to_user, copy_to_user_slice, validate_user_buf,
};
use crate::process::fd_table::{Fd, FdFlags};
use crate::sched::current_work;
use crate::sync::SpinLock;
use security::{SecurityError, toctou::SingleFetchGuard};

const DEFAULT_CRTC_ID: u32 = kms::DRM_CRTC_ID_BASE;
const DEFAULT_CONNECTOR_ID: u32 = kms::DRM_CONNECTOR_ID_BASE;
const DEFAULT_ENCODER_ID: u32 = kms::DRM_ENCODER_ID_BASE;

const _: () = {
    assert!(DRM_CLOEXEC == OpenFlags::O_CLOEXEC.bits());
    assert!(DRM_RDWR == OpenFlags::O_RDWR.bits());
    assert!(uapi::DUMB_PITCH_ALIGN == kms::FB_PITCH_ALIGN);
    assert!(drm::gem::DRM_PAGE_SIZE == kms::FB_PAGE_SIZE);
    assert!(drm::gem::DRM_PAGE_SIZE == elysia_lib::memory::PAGE_SIZE as u64);
    assert!(uapi::DRM_CAP_SYNCOBJ == super::syncobj::DRM_CAP_SYNCOBJ);
};

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmVersion {
    version_major: i32,
    version_minor: i32,
    version_patchlevel: i32,
    _pad0: u32,
    name_len: usize,
    name: usize,
    date_len: usize,
    date: usize,
    desc_len: usize,
    desc: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmGetCap {
    capability: u64,
    value: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeCardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeModeInfo {
    clock: u32,
    hdisplay: u16,
    hsync_start: u16,
    hsync_end: u16,
    htotal: u16,
    hskew: u16,
    vdisplay: u16,
    vsync_start: u16,
    vsync_end: u16,
    vtotal: u16,
    vscan: u16,
    vrefresh: u32,
    flags: u32,
    mode_type: u32,
    name: [u8; 32],
}

impl DrmModeModeInfo {
    fn from_display_mode(m: &kms::DisplayMode) -> Self {
        Self {
            clock: m.clock_khz,
            hdisplay: m.h_active,
            hsync_start: m.h_sync_start,
            hsync_end: m.h_sync_end,
            htotal: m.h_total,
            hskew: 0,
            vdisplay: m.v_active,
            vsync_start: m.v_sync_start,
            vsync_end: m.v_sync_end,
            vtotal: m.v_total,
            vscan: 0,
            vrefresh: m.refresh_hz().unwrap_or(0),
            flags: 0,
            mode_type: DRM_MODE_TYPE_PREFERRED_DRIVER,
            name: uapi::format_mode_name(m.h_active, m.v_active),
        }
    }

    fn from_resolution(w: usize, h: usize) -> Option<Self> {
        let t = uapi::timings_from_resolution(w, h)?;
        Some(Self::from_display_mode(&kms::DisplayMode {
            clock_khz: t.clock_khz,
            h_active: t.h_active,
            h_sync_start: t.h_sync_start,
            h_sync_end: t.h_sync_end,
            h_total: t.h_total,
            v_active: t.v_active,
            v_sync_start: t.v_sync_start,
            v_sync_end: t.v_sync_end,
            v_total: t.v_total,
        }))
    }

    const fn to_display_mode(self) -> kms::DisplayMode {
        kms::DisplayMode {
            clock_khz: self.clock,
            h_active: self.hdisplay,
            h_sync_start: self.hsync_start,
            h_sync_end: self.hsync_end,
            h_total: self.htotal,
            v_active: self.vdisplay,
            v_sync_start: self.vsync_start,
            v_sync_end: self.vsync_end,
            v_total: self.vtotal,
        }
    }

    const fn zero() -> Self {
        Self {
            clock: 0,
            hdisplay: 0,
            hsync_start: 0,
            hsync_end: 0,
            htotal: 0,
            hskew: 0,
            vdisplay: 0,
            vsync_start: 0,
            vsync_end: 0,
            vtotal: 0,
            vscan: 0,
            vrefresh: 0,
            flags: 0,
            mode_type: 0,
            name: [0; 32],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeCrtc {
    set_connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: DrmModeModeInfo,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeGetEncoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeGetConnector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32,
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeCreateDumb {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeMapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeDestroyDumb {
    handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmGemClose {
    handle: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmGemFlink {
    handle: u32,
    name: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmGemOpen {
    name: u32,
    handle: u32,
    size: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmPrimeHandle {
    handle: u32,
    flags: u32,
    fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeFbCmd {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeFbCmd2 {
    fb_id: u32,
    width: u32,
    height: u32,
    pixel_format: u32,
    flags: u32,
    handles: [u32; 4],
    pitches: [u32; 4],
    offsets: [u32; 4],
    _pad: u32,
    modifier: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Pod)]
#[pod(crate = elysia_lib)]
struct DrmModeCrtcPageFlip {
    crtc_id: u32,
    fb_id: u32,
    flags: u32,
    reserved: u32,
    user_data: u64,
}

const _: () = {
    assert!(size_of::<DrmVersion>() == 64);
    assert!(align_of::<DrmVersion>() == 8);
    assert!(size_of::<DrmGetCap>() == 16);
    assert!(size_of::<DrmModeCardRes>() == 64);
    assert!(size_of::<DrmModeModeInfo>() == 68);
    assert!(align_of::<DrmModeModeInfo>() == 4);
    assert!(size_of::<DrmModeCrtc>() == 104);
    assert!(align_of::<DrmModeCrtc>() == 8);
    assert!(size_of::<DrmModeGetEncoder>() == 20);
    assert!(align_of::<DrmModeGetEncoder>() == 4);
    assert!(size_of::<DrmModeGetConnector>() == 80);
    assert!(align_of::<DrmModeGetConnector>() == 8);
    assert!(size_of::<DrmModeFbCmd>() == 28);
    assert!(align_of::<DrmModeFbCmd>() == 4);
    assert!(size_of::<DrmModeFbCmd2>() == 104);
    assert!(align_of::<DrmModeFbCmd2>() == 8);
    assert!(size_of::<DrmModeCrtcPageFlip>() == 24);
    assert!(align_of::<DrmModeCrtcPageFlip>() == 8);
    assert!(size_of::<DrmModeCreateDumb>() == 32);
    assert!(size_of::<DrmModeMapDumb>() == 16);
    assert!(size_of::<DrmModeDestroyDumb>() == 4);
    assert!(size_of::<DrmGemClose>() == 8);
    assert!(size_of::<DrmGemFlink>() == 8);
    assert!(size_of::<DrmGemOpen>() == 16);
    assert!(size_of::<DrmPrimeHandle>() == 12);
};

crate::impl_user_copyable_pod!(
    DrmVersion,
    DrmGetCap,
    DrmModeCardRes,
    DrmModeModeInfo,
    DrmModeCrtc,
    DrmModeGetEncoder,
    DrmModeGetConnector,
    DrmModeFbCmd,
    DrmModeFbCmd2,
    DrmModeCrtcPageFlip,
    DrmModeCreateDumb,
    DrmModeMapDumb,
    DrmModeDestroyDumb,
    DrmGemClose,
    DrmGemFlink,
    DrmGemOpen,
    DrmPrimeHandle,
);

fn map_kms_err(err: kms::KmsError) -> KernelError {
    match err {
        kms::KmsError::InvalidMode
        | kms::KmsError::InvalidFramebuffer
        | kms::KmsError::Disconnected
        | kms::KmsError::CrtcDisabled => KernelError::InvalidValue,
        kms::KmsError::BadCrtc | kms::KmsError::BadConnector => FsError::NotFound.into(),
        kms::KmsError::ConnectorBusy => FsError::Busy.into(),
    }
}

fn has_nvidia_gpu() -> bool {
    !crate::drivers::gpu::nvidia::chardev::attached_gpus().is_empty()
}

fn resolve_crtc_index(has_nvidia: bool, crtc_id: u32) -> Result<usize> {
    if has_nvidia {
        kms::ModesetState::crtc_index(crtc_id).ok_or(KernelError::Fs(FsError::NotFound))
    } else if crtc_id == DEFAULT_CRTC_ID {
        Ok(0)
    } else {
        Err(KernelError::Fs(FsError::NotFound))
    }
}

#[derive(Clone, Copy, Default)]
struct DumbGeom {
    width: u32,
    height: u32,
    pitch: u32,
    fourcc: u32,
}

struct DumbBuffer {
    map_offset: u64,
    size: u64,
    geom: DumbGeom,
    backing: Arc<SharedAnon>,
}

struct DrmFramebuffer {
    fb: kms::ScanoutFb,
    _backing: Arc<SharedAnon>,
}

struct DrmFileOps {
    next_handle: u32,
    next_fb_id: u32,
    dumb_buffers: SpinLock<BTreeMap<u32, DumbBuffer>>,
    framebuffers: SpinLock<BTreeMap<u32, DrmFramebuffer>>,
    crtc_fbs: SpinLock<[u32; kms::MAX_CRTCS]>,
    fallback_kms: SpinLock<kms::ModesetState>,
    syncobjs: super::syncobj::SyncobjTable,
}

impl DrmFileOps {
    fn new() -> Self {
        let mut fallback = kms::ModesetState::new();
        if system_display().is_some() {
            let _ = fallback.set_connected(0, None);
        }
        Self {
            next_handle: 1,
            next_fb_id: 1,
            dumb_buffers: SpinLock::new(BTreeMap::new()),
            framebuffers: SpinLock::new(BTreeMap::new()),
            crtc_fbs: SpinLock::new([0; kms::MAX_CRTCS]),
            fallback_kms: SpinLock::new(fallback),
            syncobjs: super::syncobj::SyncobjTable::new(),
        }
    }

    fn insert_framebuffer(
        &mut self,
        handle: u32,
        width: u32,
        height: u32,
        pitch: u32,
        fourcc: u32,
    ) -> Result<u32> {
        let needed = uapi::validate_fb_dims(handle, width, height, pitch)
            .map_err(|_| KernelError::InvalidValue)?;
        let (size, backing) = self
            .dumb_buffers
            .lock_save_irq()
            .get(&handle)
            .map(|b| (b.size, b.backing.clone()))
            .ok_or(FsError::NotFound)?;
        uapi::validate_fb_backing(size, needed).map_err(|_| KernelError::InvalidValue)?;
        let fb = kms::ScanoutFb {
            width,
            height,
            pitch,
            size_bytes: size,
            fourcc,
        };
        let mut fbs = self.framebuffers.lock_save_irq();
        let cand = uapi::allocate_next_id(
            &mut self.next_fb_id,
            fbs.len(),
            MAX_FRAMEBUFFERS_PER_FD,
            |id| fbs.contains_key(&id),
        )
        .ok_or(KernelError::NoMemory)?;
        fbs.insert(
            cand,
            DrmFramebuffer {
                fb,
                _backing: backing,
            },
        );
        Ok(cand)
    }

    fn insert_buffer(
        &mut self,
        size: u64,
        geom: DumbGeom,
        backing: Arc<SharedAnon>,
    ) -> Result<u32> {
        let mut buffers = self.dumb_buffers.lock_save_irq();
        let cand = uapi::allocate_next_id(
            &mut self.next_handle,
            buffers.len(),
            MAX_DUMB_BUFFERS_PER_FD,
            |id| buffers.contains_key(&id),
        )
        .ok_or(KernelError::NoMemory)?;
        buffers.insert(
            cand,
            DumbBuffer {
                map_offset: uapi::dumb_map_offset(cand),
                size,
                geom,
                backing,
            },
        );
        Ok(cand)
    }
}

async fn fetch_ioctl<T: UserCopyable>(argp: usize) -> Result<T> {
    fetch_ioctl_checked(argp, |_| Ok(())).await
}

async fn fetch_ioctl_checked<T: UserCopyable>(
    argp: usize,
    validate: fn(&T) -> core::result::Result<(), SecurityError>,
) -> Result<T> {
    Ok(
        SingleFetchGuard::from_single_copy(copy_from_user(TUA::<T>::from_value(argp)).await?)
            .validate(validate)
            .map_err(|_| KernelError::InvalidValue)?
            .consume(),
    )
}

async fn copy_u32_slice(ptr: u64, count: u32, mut id_at: impl FnMut(usize) -> u32) -> Result<()> {
    if ptr == 0 || count == 0 {
        return Ok(());
    }
    let n = count as usize;
    let base = ptr as usize;
    let bytes = n.checked_mul(size_of::<u32>()).ok_or(KernelError::Fault)?;
    validate_user_buf(UA::from_value(base), bytes)?;
    for i in 0..n {
        let off = base
            .checked_add(i * size_of::<u32>())
            .ok_or(KernelError::Fault)?;
        copy_to_user(TUA::<u32>::from_value(off), id_at(i)).await?;
    }
    Ok(())
}

async fn copy_drm_string(ptr: usize, len_field: &mut usize, value: &[u8]) -> Result<()> {
    let user_cap = *len_field;
    *len_field = value.len();
    if ptr != 0 && user_cap > 0 {
        let to_copy = user_cap.min(value.len());
        validate_user_buf(UA::from_value(ptr), to_copy)?;
        copy_to_user_slice(&value[..to_copy], UA::from_value(ptr)).await?;
        if user_cap > to_copy {
            let nul_addr = ptr.checked_add(to_copy).ok_or(KernelError::Fault)?;
            copy_to_user(TUA::<u8>::from_value(nul_addr), 0u8).await?;
        }
    }
    Ok(())
}

#[async_trait]
impl FileOps for DrmFileOps {
    async fn readat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Ok(0)
    }

    async fn writeat(&mut self, _buf: UA, _count: usize, _offset: u64) -> Result<usize> {
        Err(KernelError::InvalidValue)
    }

    fn poll_read_ready(&self) -> Pin<Box<dyn Future<Output = Result<()>> + Send>> {
        Box::pin(async { Ok(()) })
    }

    fn mmap_shared(&mut self, offset: u64, len: usize) -> Option<Result<(Arc<SharedAnon>, u64)>> {
        let Ok(end) = uapi::validate_mmap_range(offset, len) else {
            return Some(Err(KernelError::InvalidValue));
        };
        let guard = self.dumb_buffers.lock_save_irq();
        for buf in guard.values() {
            if let Some(buf_end) = buf.map_offset.checked_add(buf.size)
                && offset >= buf.map_offset
                && end <= buf_end
            {
                return Some(Ok((buf.backing.clone(), offset - buf.map_offset)));
            }
        }
        Some(Err(KernelError::InvalidValue))
    }

    async fn ioctl(&mut self, _ctx: &mut FileCtx, request: usize, argp: usize) -> Result<usize> {
        match request {
            DRM_IOCTL_VERSION => {
                let mut ver: DrmVersion = fetch_ioctl(argp).await?;
                ver.version_major = 1;
                ver.version_minor = 0;
                ver.version_patchlevel = 0;
                let has_nvidia = has_nvidia_gpu();
                let vendor_id = super::vendor_drm::active_driver_identity();
                let (driver_name, desc) = if has_nvidia {
                    (
                        b"nvidia-drm".as_slice(),
                        b"NVIDIA DRM kernel mode setting".as_slice(),
                    )
                } else if let Some((vname, vdesc)) = vendor_id {
                    (vname.as_bytes(), vdesc.as_bytes())
                } else if system_display().is_some() {
                    (
                        b"virtio_gpu".as_slice(),
                        b"Elysia VirtIO-GPU DRM".as_slice(),
                    )
                } else {
                    (
                        b"elysia_drm".as_slice(),
                        b"Elysia DRM Display Driver".as_slice(),
                    )
                };
                copy_drm_string(ver.name, &mut ver.name_len, driver_name).await?;
                copy_drm_string(ver.date, &mut ver.date_len, b"20261216").await?;
                copy_drm_string(ver.desc, &mut ver.desc_len, desc).await?;
                copy_to_user(TUA::<DrmVersion>::from_value(argp), ver).await?;
                Ok(0)
            }
            DRM_IOCTL_GET_CAP => {
                let mut cap: DrmGetCap = fetch_ioctl(argp).await?;
                cap.value = uapi::resolve_kernel_cap(cap.capability);
                copy_to_user(TUA::<DrmGetCap>::from_value(argp), cap).await?;
                Ok(0)
            }
            DRM_IOCTL_SET_CLIENT_CAP => Ok(0),
            req if super::syncobj::is_syncobj_ioctl(req) => {
                super::syncobj::handle_ioctl(&self.syncobjs, req, argp).await
            }
            DRM_IOCTL_GEM_CLOSE => {
                let req: DrmGemClose = fetch_ioctl_checked(argp, |r: &DrmGemClose| {
                    if r.handle == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .await?;
                if self
                    .dumb_buffers
                    .lock_save_irq()
                    .remove(&req.handle)
                    .is_none()
                {
                    return Err(KernelError::InvalidValue);
                }
                Ok(0)
            }
            DRM_IOCTL_GEM_FLINK => {
                let mut req: DrmGemFlink = fetch_ioctl_checked(argp, |r: &DrmGemFlink| {
                    if r.handle == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .await?;
                if !self.dumb_buffers.lock_save_irq().contains_key(&req.handle) {
                    return Err(KernelError::InvalidValue);
                }
                req.name = req.handle;
                copy_to_user(TUA::<DrmGemFlink>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_GEM_OPEN => {
                let mut req: DrmGemOpen = fetch_ioctl_checked(argp, |r: &DrmGemOpen| {
                    if r.name == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .await?;
                let size = self
                    .dumb_buffers
                    .lock_save_irq()
                    .get(&req.name)
                    .map(|b| b.size)
                    .ok_or(FsError::NotFound)?;
                req.handle = req.name;
                req.size = size;
                copy_to_user(TUA::<DrmGemOpen>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_PRIME_HANDLE_TO_FD => {
                let mut req: DrmPrimeHandle = fetch_ioctl_checked(argp, |r: &DrmPrimeHandle| {
                    uapi::validate_prime_handle_to_fd(r.handle, r.flags)
                        .map(|_| ())
                        .map_err(|_| SecurityError::Einval)
                })
                .await?;
                let (backing, size, geom) = self
                    .dumb_buffers
                    .lock_save_irq()
                    .get(&req.handle)
                    .map(|b| (b.backing.clone(), b.size, b.geom))
                    .ok_or(FsError::NotFound)?;
                let mut open_flags = if req.flags & DRM_RDWR != 0 {
                    OpenFlags::O_RDWR
                } else {
                    OpenFlags::O_RDONLY
                };
                let fd_flags = if req.flags & DRM_CLOEXEC != 0 {
                    open_flags |= OpenFlags::O_CLOEXEC;
                    FdFlags::CLOEXEC
                } else {
                    FdFlags::empty()
                };
                let file = if has_nvidia_gpu() {
                    let meta = dma_buf::NvidiaGemMeta {
                        gpu_index: 0,
                        width: geom.width,
                        height: geom.height,
                        pitch: geom.pitch,
                        fourcc: geom.fourcc,
                    };
                    match dma_buf::export_nvidia_gem(backing.clone(), size, open_flags, meta) {
                        Ok(f) => f,
                        // Fall back cleanly if the GPU disappeared or generic export applies.
                        Err(KernelError::Fs(FsError::NoDevice)) => {
                            dma_buf::export(backing, size, open_flags)
                        }
                        Err(e) => return Err(e),
                    }
                } else {
                    dma_buf::export(backing, size, open_flags)
                };
                // Reserve, copy, then install, as Linux `get_unused_fd_flags` and
                // `fd_install`: a faulting or cancelled copy drops `reserved`,
                // releasing the number without closing anything reused.
                let reserved = current_work().reserve_fd()?;
                req.fd = reserved.fd().as_raw();
                copy_to_user(TUA::<DrmPrimeHandle>::from_value(argp), req).await?;
                let _ = reserved.install(file, fd_flags);
                Ok(0)
            }
            DRM_IOCTL_PRIME_FD_TO_HANDLE => {
                let mut req: DrmPrimeHandle = fetch_ioctl(argp).await?;
                let file = current_work()
                    .fd_table
                    .shared()
                    .lock_save_irq()
                    .get(Fd(req.fd))
                    .ok_or(KernelError::BadFd)?;
                let buf = dma_buf::lookup(&file).ok_or(KernelError::InvalidValue)?;
                dma_buf::validate_import_for_drm(&buf, KERNEL_MAX_DUMB_BUFFER_BYTES)?;
                drop(file);
                // Importing the same pages again returns the existing handle.
                let existing = self
                    .dumb_buffers
                    .lock_save_irq()
                    .iter()
                    .find(|(_, b)| Arc::ptr_eq(&b.backing, buf.backing()))
                    .map(|(&handle, _)| handle);
                let imported_geom = match buf.origin() {
                    dma_buf::DmaBufOrigin::NvidiaGem(meta) => DumbGeom {
                        width: meta.width,
                        height: meta.height,
                        pitch: meta.pitch,
                        fourcc: meta.fourcc,
                    },
                    dma_buf::DmaBufOrigin::GenericGem => DumbGeom::default(),
                };
                let (handle, created) = match existing {
                    Some(handle) => (handle, false),
                    None => (
                        self.insert_buffer(buf.size(), imported_geom, buf.backing().clone())?,
                        true,
                    ),
                };
                req.handle = handle;
                if let Err(e) = copy_to_user(TUA::<DrmPrimeHandle>::from_value(argp), req).await {
                    if created {
                        self.dumb_buffers.lock_save_irq().remove(&handle);
                    }
                    return Err(e);
                }
                Ok(0)
            }
            DRM_IOCTL_MODE_GETRESOURCES => {
                let mut res: DrmModeCardRes = fetch_ioctl(argp).await?;
                let has_nvidia = has_nvidia_gpu();
                let (n_crtcs, n_conns, n_encs) = if has_nvidia {
                    (
                        kms::MAX_CRTCS as u32,
                        kms::MAX_CONNECTORS as u32,
                        kms::MAX_CONNECTORS as u32,
                    )
                } else {
                    (1, 1, 1)
                };
                copy_u32_slice(res.crtc_id_ptr, res.count_crtcs.min(n_crtcs), |i| {
                    DEFAULT_CRTC_ID + i as u32
                })
                .await?;
                copy_u32_slice(
                    res.connector_id_ptr,
                    res.count_connectors.min(n_conns),
                    |i| DEFAULT_CONNECTOR_ID + i as u32,
                )
                .await?;
                copy_u32_slice(res.encoder_id_ptr, res.count_encoders.min(n_encs), |i| {
                    DEFAULT_ENCODER_ID + i as u32
                })
                .await?;
                let fb_ids: alloc::vec::Vec<u32> =
                    self.framebuffers.lock_save_irq().keys().copied().collect();
                let n_fbs = fb_ids.len() as u32;
                copy_u32_slice(res.fb_id_ptr, res.count_fbs.min(n_fbs), |i| fb_ids[i]).await?;
                res.count_fbs = n_fbs;
                res.count_crtcs = n_crtcs;
                res.count_connectors = n_conns;
                res.count_encoders = n_encs;
                res.min_width = 320;
                res.min_height = 200;
                (res.max_width, res.max_height) = uapi::card_res_max_dims(has_nvidia);
                copy_to_user(TUA::<DrmModeCardRes>::from_value(argp), res).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_GETCRTC => {
                let mut req: DrmModeCrtc = fetch_ioctl(argp).await?;
                let zero_mode = DrmModeModeInfo::zero();
                if has_nvidia_gpu() {
                    let snap = crate::drivers::gpu::nvidia::modeset_snapshot();
                    let cq = snap.query_crtc(req.crtc_id).ok_or(FsError::NotFound)?;
                    let idx =
                        kms::ModesetState::crtc_index(req.crtc_id).ok_or(FsError::NotFound)?;
                    req.fb_id = self.crtc_fbs.lock_save_irq()[idx];
                    req.x = 0;
                    req.y = 0;
                    req.gamma_size = 0;
                    if let Some(m) = cq.mode
                        && cq.enabled
                    {
                        req.mode_valid = 1;
                        req.mode = DrmModeModeInfo::from_display_mode(&m);
                    } else {
                        req.mode_valid = 0;
                        req.mode = zero_mode;
                    }
                } else {
                    if req.crtc_id != DEFAULT_CRTC_ID {
                        return Err(FsError::NotFound.into());
                    }
                    let fb_id = self.crtc_fbs.lock_save_irq()[0];
                    let active_mode = self
                        .fallback_kms
                        .lock_save_irq()
                        .query_crtc(DEFAULT_CRTC_ID)
                        .and_then(|q| if q.enabled { q.mode } else { None });
                    req.fb_id = fb_id;
                    req.x = 0;
                    req.y = 0;
                    req.gamma_size = 0;
                    if let Some(m) = active_mode {
                        req.mode_valid = 1;
                        req.mode = DrmModeModeInfo::from_display_mode(&m);
                    } else if let Some(disp) = system_display()
                        && let Some(m) = {
                            let (w, h) = disp.resolution();
                            DrmModeModeInfo::from_resolution(w, h)
                        }
                    {
                        req.mode_valid = 1;
                        req.mode = m;
                    } else {
                        req.mode_valid = 0;
                        req.mode = zero_mode;
                    }
                }
                copy_to_user(TUA::<DrmModeCrtc>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_SETCRTC => {
                let req: DrmModeCrtc = fetch_ioctl(argp).await?;
                let has_nvidia = has_nvidia_gpu();
                let crtc_idx = resolve_crtc_index(has_nvidia, req.crtc_id)?;
                if req.fb_id == 0 {
                    if has_nvidia {
                        crate::drivers::gpu::nvidia::kms_disable_crtc(crtc_idx)
                            .map_err(map_kms_err)?;
                    } else {
                        self.fallback_kms
                            .lock_save_irq()
                            .disable_crtc(crtc_idx)
                            .map_err(map_kms_err)?;
                    }
                    self.crtc_fbs.lock_save_irq()[crtc_idx] = 0;
                    return Ok(0);
                }
                if req.mode_valid == 0 || req.count_connectors == 0 || req.set_connectors_ptr == 0 {
                    return Err(KernelError::InvalidValue);
                }
                validate_user_buf(
                    UA::from_value(req.set_connectors_ptr as usize),
                    size_of::<u32>(),
                )?;
                let conn_id =
                    copy_from_user(TUA::<u32>::from_value(req.set_connectors_ptr as usize)).await?;
                let conn_idx = if has_nvidia {
                    kms::ModesetState::connector_index(conn_id).ok_or(FsError::NotFound)?
                } else {
                    if conn_id != DEFAULT_CONNECTOR_ID {
                        return Err(FsError::NotFound.into());
                    }
                    0
                };
                let fb = self
                    .framebuffers
                    .lock_save_irq()
                    .get(&req.fb_id)
                    .map(|entry| entry.fb)
                    .ok_or(FsError::NotFound)?;
                let mode = req.mode.to_display_mode();
                if has_nvidia {
                    crate::drivers::gpu::nvidia::kms_commit_modeset(crtc_idx, conn_idx, mode, fb)
                        .map_err(map_kms_err)?;
                } else {
                    self.fallback_kms
                        .lock_save_irq()
                        .commit_modeset(crtc_idx, conn_idx, mode, fb)
                        .map_err(map_kms_err)?;
                }
                self.crtc_fbs.lock_save_irq()[crtc_idx] = req.fb_id;
                Ok(0)
            }
            DRM_IOCTL_MODE_ADDFB => {
                let mut req: DrmModeFbCmd = fetch_ioctl_checked(argp, |r: &DrmModeFbCmd| {
                    uapi::validate_addfb(r.bpp, r.depth)
                        .map(|_| ())
                        .map_err(|_| SecurityError::Einval)
                })
                .await?;
                let fourcc = uapi::dumb_fourcc_for_bpp(req.bpp);
                req.fb_id =
                    self.insert_framebuffer(req.handle, req.width, req.height, req.pitch, fourcc)?;
                if let Err(e) = copy_to_user(TUA::<DrmModeFbCmd>::from_value(argp), req).await {
                    self.framebuffers.lock_save_irq().remove(&req.fb_id);
                    return Err(e);
                }
                Ok(0)
            }
            DRM_IOCTL_MODE_ADDFB2 => {
                let mut req: DrmModeFbCmd2 = fetch_ioctl_checked(argp, |r: &DrmModeFbCmd2| {
                    uapi::validate_addfb2(r.handles[0], r.offsets[0], r.flags)
                        .map_err(|_| SecurityError::Einval)
                })
                .await?;
                req.fb_id = self.insert_framebuffer(
                    req.handles[0],
                    req.width,
                    req.height,
                    req.pitches[0],
                    req.pixel_format,
                )?;
                if let Err(e) = copy_to_user(TUA::<DrmModeFbCmd2>::from_value(argp), req).await {
                    self.framebuffers.lock_save_irq().remove(&req.fb_id);
                    return Err(e);
                }
                Ok(0)
            }
            DRM_IOCTL_MODE_RMFB => {
                let fb_id: u32 = fetch_ioctl_checked(argp, |&id: &u32| {
                    if id == 0 {
                        Err(SecurityError::Einval)
                    } else {
                        Ok(())
                    }
                })
                .await?;
                if self.framebuffers.lock_save_irq().remove(&fb_id).is_none() {
                    return Err(FsError::NotFound.into());
                }
                let has_nvidia = has_nvidia_gpu();
                let mut crtc_fbs = self.crtc_fbs.lock_save_irq();
                for (idx, active_fb) in crtc_fbs.iter_mut().enumerate() {
                    if *active_fb == fb_id {
                        *active_fb = 0;
                        if has_nvidia {
                            let _ = crate::drivers::gpu::nvidia::kms_disable_crtc(idx);
                        } else {
                            let _ = self.fallback_kms.lock_save_irq().disable_crtc(idx);
                        }
                    }
                }
                Ok(0)
            }
            DRM_IOCTL_MODE_PAGE_FLIP => {
                let req: DrmModeCrtcPageFlip =
                    fetch_ioctl_checked(argp, |r: &DrmModeCrtcPageFlip| {
                        uapi::validate_page_flip(r.fb_id, r.reserved, r.flags)
                            .map_err(|_| SecurityError::Einval)
                    })
                    .await?;
                let has_nvidia = has_nvidia_gpu();
                let crtc_idx = resolve_crtc_index(has_nvidia, req.crtc_id)?;
                let fb = self
                    .framebuffers
                    .lock_save_irq()
                    .get(&req.fb_id)
                    .map(|entry| entry.fb)
                    .ok_or(FsError::NotFound)?;
                if has_nvidia {
                    crate::drivers::gpu::nvidia::kms_page_flip(crtc_idx, fb)
                        .map_err(map_kms_err)?;
                } else {
                    self.fallback_kms
                        .lock_save_irq()
                        .page_flip(crtc_idx, fb)
                        .map_err(map_kms_err)?;
                }
                self.crtc_fbs.lock_save_irq()[crtc_idx] = req.fb_id;
                Ok(0)
            }
            DRM_IOCTL_MODE_GETENCODER => {
                let mut req: DrmModeGetEncoder = fetch_ioctl(argp).await?;
                if has_nvidia_gpu() {
                    let snap = crate::drivers::gpu::nvidia::modeset_snapshot();
                    let eq = snap
                        .query_encoder(req.encoder_id)
                        .ok_or(FsError::NotFound)?;
                    req.encoder_type = eq.encoder_type;
                    req.crtc_id = eq.crtc_id;
                    req.possible_crtcs = eq.possible_crtcs;
                    req.possible_clones = eq.possible_clones;
                } else {
                    if req.encoder_id != DEFAULT_ENCODER_ID {
                        return Err(FsError::NotFound.into());
                    }
                    req.encoder_type = kms::DRM_MODE_ENCODER_TMDS;
                    req.crtc_id = if system_display().is_some() {
                        DEFAULT_CRTC_ID
                    } else {
                        0
                    };
                    req.possible_crtcs = 1;
                    req.possible_clones = 0;
                }
                copy_to_user(TUA::<DrmModeGetEncoder>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_GETCONNECTOR => {
                let mut req: DrmModeGetConnector = fetch_ioctl(argp).await?;
                let (conn_type, conn_type_id, connection, active_enc, enc_id, mode_opt) =
                    if has_nvidia_gpu() {
                        let snap = crate::drivers::gpu::nvidia::modeset_snapshot();
                        let cq = snap
                            .query_connector(req.connector_id)
                            .ok_or(FsError::NotFound)?;
                        (
                            cq.connector_type,
                            cq.connector_type_id,
                            cq.connection,
                            cq.active_encoder_id,
                            cq.encoder_id,
                            cq.preferred_mode
                                .as_ref()
                                .map(DrmModeModeInfo::from_display_mode),
                        )
                    } else {
                        if req.connector_id != DEFAULT_CONNECTOR_ID {
                            return Err(FsError::NotFound.into());
                        }
                        let disp = system_display();
                        let (conn, active, mode) = match disp {
                            Some(d) => {
                                let (w, h) = d.resolution();
                                (
                                    kms::DRM_MODE_CONNECTED,
                                    DEFAULT_ENCODER_ID,
                                    DrmModeModeInfo::from_resolution(w, h),
                                )
                            }
                            None => (kms::DRM_MODE_DISCONNECTED, 0, None),
                        };
                        (
                            kms::DRM_MODE_CONNECTOR_DISPLAYPORT,
                            1,
                            conn,
                            active,
                            DEFAULT_ENCODER_ID,
                            mode,
                        )
                    };
                if req.encoders_ptr != 0 && req.count_encoders >= 1 {
                    validate_user_buf(UA::from_value(req.encoders_ptr as usize), size_of::<u32>())?;
                    copy_to_user(TUA::<u32>::from_value(req.encoders_ptr as usize), enc_id).await?;
                }
                let n_modes = u32::from(mode_opt.is_some());
                if let Some(m) = mode_opt
                    && req.modes_ptr != 0
                    && req.count_modes >= 1
                {
                    validate_user_buf(
                        UA::from_value(req.modes_ptr as usize),
                        size_of::<DrmModeModeInfo>(),
                    )?;
                    copy_to_user(
                        TUA::<DrmModeModeInfo>::from_value(req.modes_ptr as usize),
                        m,
                    )
                    .await?;
                }
                req.count_modes = n_modes;
                req.count_props = 0;
                req.count_encoders = 1;
                req.encoder_id = active_enc;
                req.connector_type = conn_type;
                req.connector_type_id = conn_type_id;
                req.connection = connection;
                req.mm_width = 0;
                req.mm_height = 0;
                req.subpixel = 0;
                req.pad = 0;
                copy_to_user(TUA::<DrmModeGetConnector>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_CREATE_DUMB => {
                let mut req: DrmModeCreateDumb =
                    fetch_ioctl_checked(argp, |r: &DrmModeCreateDumb| {
                        uapi::compute_dumb_geometry(
                            r.width,
                            r.height,
                            r.bpp,
                            KERNEL_MAX_DUMB_BUFFER_BYTES,
                        )
                        .map(|_| ())
                        .map_err(|_| SecurityError::Einval)
                    })
                    .await?;
                let dg = uapi::compute_dumb_geometry(
                    req.width,
                    req.height,
                    req.bpp,
                    KERNEL_MAX_DUMB_BUFFER_BYTES,
                )
                .map_err(|_| KernelError::InvalidValue)?;
                let backing = Arc::new(SharedAnon::new());
                backing.truncate(dg.size as usize);
                let geom = DumbGeom {
                    width: dg.width,
                    height: dg.height,
                    pitch: dg.pitch,
                    fourcc: uapi::dumb_fourcc_for_bpp(dg.bpp),
                };
                let handle = self.insert_buffer(dg.size, geom, backing)?;
                req.handle = handle;
                req.pitch = dg.pitch;
                req.size = dg.size;
                if let Err(e) = copy_to_user(TUA::<DrmModeCreateDumb>::from_value(argp), req).await
                {
                    self.dumb_buffers.lock_save_irq().remove(&handle);
                    return Err(e);
                }
                Ok(0)
            }
            DRM_IOCTL_MODE_MAP_DUMB => {
                let mut req: DrmModeMapDumb = fetch_ioctl(argp).await?;
                let offset = {
                    let buffers = self.dumb_buffers.lock_save_irq();
                    buffers
                        .get(&req.handle)
                        .map(|b| b.map_offset)
                        .ok_or(KernelError::InvalidValue)?
                };
                req.offset = offset;
                copy_to_user(TUA::<DrmModeMapDumb>::from_value(argp), req).await?;
                Ok(0)
            }
            DRM_IOCTL_MODE_DESTROY_DUMB => {
                let req: DrmModeDestroyDumb = fetch_ioctl(argp).await?;
                let removed = self.dumb_buffers.lock_save_irq().remove(&req.handle);
                if removed.is_none() {
                    return Err(KernelError::InvalidValue);
                }
                Ok(0)
            }
            _ => Err(KernelError::NotATty),
        }
    }
}

struct DrmDev;

impl OpenableDevice for DrmDev {
    fn open(&self, flags: OpenFlags) -> Result<Arc<OpenFile>> {
        if system_display().is_none() && !has_nvidia_gpu() && !super::vendor_drm::is_active() {
            return Err(FsError::NotFound.into());
        }
        Ok(Arc::new(OpenFile::new(Box::new(DrmFileOps::new()), flags)))
    }
}

struct DrmCharDev {
    card0: Arc<dyn OpenableDevice>,
}

impl CharDriver for DrmCharDev {
    fn get_device(&self, minor: u64) -> Option<Arc<dyn OpenableDevice>> {
        if minor == 0 {
            Some(self.card0.clone())
        } else {
            None
        }
    }
}

static CARD0_PUBLISHED: AtomicBool = AtomicBool::new(false);

/// Publishes `/dev/dri/card0` once a display backend (`virtio-gpu`) is attached.
pub fn publish_card0() {
    if CARD0_PUBLISHED.swap(true, Ordering::AcqRel) {
        return;
    }
    let _ = devfs().mknod_in_dir(
        "dri",
        "card0",
        CharDevDescriptor {
            major: ReservedMajors::Drm as _,
            minor: 0,
        },
        FilePermissions::from_bits_retain(0o666),
    );
}

pub fn drm_chardev_init(_bus: &mut PlatformBus, dm: &mut DriverManager) -> Result<()> {
    let cdev = Arc::new(DrmCharDev {
        card0: Arc::new(DrmDev),
    });
    dm.register_char_driver(ReservedMajors::Drm as _, cdev)?;
    if system_display().is_some() {
        publish_card0();
    }
    Ok(())
}

kernel_driver!(drm_chardev_init);
