//! Pure-safe `#![no_std]` Linux `v7.4` DRM UAPI ioctl validation helpers.
//!
//! Centralizes overflow-free geometry, capability, resource-list, dumb-buffer,
//! and PRIME handle-export checks shared by headless `virtio-gpu-pci` and
//! atomic KMS paths (`DAB-3680`, `DAB-3667`).

use crate::gem::DRM_PAGE_SIZE;
use crate::kms::MAX_FB_DIMENSION;

/// `DRM_IOCTL_VERSION` (`_IOWR('d', 0x00, struct drm_version)`).
pub const DRM_IOCTL_VERSION: usize = 0xC040_6400;
/// `DRM_IOCTL_GEM_CLOSE` (`_IOW('d', 0x09, struct drm_gem_close)`).
pub const DRM_IOCTL_GEM_CLOSE: usize = 0x4008_6409;
/// `DRM_IOCTL_GEM_FLINK` (`_IOWR('d', 0x0a, struct drm_gem_flink)`).
pub const DRM_IOCTL_GEM_FLINK: usize = 0xC008_640A;
/// `DRM_IOCTL_GEM_OPEN` (`_IOWR('d', 0x0b, struct drm_gem_open)`).
pub const DRM_IOCTL_GEM_OPEN: usize = 0xC010_640B;
/// `DRM_IOCTL_GET_CAP` (`_IOWR('d', 0x0c, struct drm_get_cap)`).
pub const DRM_IOCTL_GET_CAP: usize = 0xC010_640C;
/// `DRM_IOCTL_SET_CLIENT_CAP` (`_IOW('d', 0x0d, struct drm_set_client_cap)`).
pub const DRM_IOCTL_SET_CLIENT_CAP: usize = 0x4010_640D;
/// `DRM_IOCTL_PRIME_HANDLE_TO_FD` (`_IOWR('d', 0x2d, struct drm_prime_handle)`).
pub const DRM_IOCTL_PRIME_HANDLE_TO_FD: usize = 0xC00C_642D;
/// `DRM_IOCTL_PRIME_FD_TO_HANDLE` (`_IOWR('d', 0x2e, struct drm_prime_handle)`).
pub const DRM_IOCTL_PRIME_FD_TO_HANDLE: usize = 0xC00C_642E;
/// `DRM_IOCTL_MODE_GETRESOURCES` (`_IOWR('d', 0xa0, struct drm_mode_card_res)`).
pub const DRM_IOCTL_MODE_GETRESOURCES: usize = 0xC040_64A0;
/// `DRM_IOCTL_MODE_GETCRTC` (`_IOWR('d', 0xa1, struct drm_mode_crtc)`).
pub const DRM_IOCTL_MODE_GETCRTC: usize = 0xC068_64A1;
/// `DRM_IOCTL_MODE_SETCRTC` (`_IOWR('d', 0xa2, struct drm_mode_crtc)`).
pub const DRM_IOCTL_MODE_SETCRTC: usize = 0xC068_64A2;
/// `DRM_IOCTL_MODE_GETENCODER` (`_IOWR('d', 0xa6, struct drm_mode_get_encoder)`).
pub const DRM_IOCTL_MODE_GETENCODER: usize = 0xC014_64A6;
/// `DRM_IOCTL_MODE_GETCONNECTOR` (`_IOWR('d', 0xa7, struct drm_mode_get_connector)`).
pub const DRM_IOCTL_MODE_GETCONNECTOR: usize = 0xC050_64A7;
/// `DRM_IOCTL_MODE_ADDFB` (`_IOWR('d', 0xae, struct drm_mode_fb_cmd)`).
pub const DRM_IOCTL_MODE_ADDFB: usize = 0xC01C_64AE;
/// `DRM_IOCTL_MODE_RMFB` (`_IOWR('d', 0xaf, unsigned int)`).
pub const DRM_IOCTL_MODE_RMFB: usize = 0xC004_64AF;
/// `DRM_IOCTL_MODE_PAGE_FLIP` (`_IOWR('d', 0xb0, struct drm_mode_crtc_page_flip)`).
pub const DRM_IOCTL_MODE_PAGE_FLIP: usize = 0xC018_64B0;
/// `DRM_IOCTL_MODE_CREATE_DUMB` (`_IOWR('d', 0xb2, struct drm_mode_create_dumb)`).
pub const DRM_IOCTL_MODE_CREATE_DUMB: usize = 0xC020_64B2;
/// `DRM_IOCTL_MODE_MAP_DUMB` (`_IOWR('d', 0xb3, struct drm_mode_map_dumb)`).
pub const DRM_IOCTL_MODE_MAP_DUMB: usize = 0xC010_64B3;
/// `DRM_IOCTL_MODE_DESTROY_DUMB` (`_IOWR('d', 0xb4, struct drm_mode_destroy_dumb)`).
pub const DRM_IOCTL_MODE_DESTROY_DUMB: usize = 0xC004_64B4;
/// `DRM_IOCTL_MODE_ADDFB2` (`_IOWR('d', 0xb8, struct drm_mode_fb_cmd2)`).
pub const DRM_IOCTL_MODE_ADDFB2: usize = 0xC068_64B8;

/// `DRM_CAP_DUMB_BUFFER`.
pub const DRM_CAP_DUMB_BUFFER: u64 = 0x1;
/// `DRM_CAP_VBLANK_HIGH_CRTC`.
pub const DRM_CAP_VBLANK_HIGH_CRTC: u64 = 0x2;
/// `DRM_CAP_DUMB_PREFERRED_DEPTH`.
pub const DRM_CAP_DUMB_PREFERRED_DEPTH: u64 = 0x3;
/// `DRM_CAP_DUMB_PREFER_SHADOW`.
pub const DRM_CAP_DUMB_PREFER_SHADOW: u64 = 0x4;
/// `DRM_CAP_PRIME`.
pub const DRM_CAP_PRIME: u64 = 0x5;
/// `DRM_CAP_TIMESTAMP_MONOTONIC`.
pub const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;
/// `DRM_CAP_ASYNC_PAGE_FLIP`.
pub const DRM_CAP_ASYNC_PAGE_FLIP: u64 = 0x7;
/// `DRM_CAP_CURSOR_WIDTH`.
pub const DRM_CAP_CURSOR_WIDTH: u64 = 0x8;
/// `DRM_CAP_CURSOR_HEIGHT`.
pub const DRM_CAP_CURSOR_HEIGHT: u64 = 0x9;
/// `DRM_CAP_ADDFB2_MODIFIERS`.
pub const DRM_CAP_ADDFB2_MODIFIERS: u64 = 0x10;
/// `DRM_CAP_PAGE_FLIP_TARGET`.
pub const DRM_CAP_PAGE_FLIP_TARGET: u64 = 0x11;
/// `DRM_CAP_CRTC_IN_VBLANK_EVENT`.
pub const DRM_CAP_CRTC_IN_VBLANK_EVENT: u64 = 0x12;
/// `DRM_CAP_SYNCOBJ`.
pub const DRM_CAP_SYNCOBJ: u64 = 0x13;
/// `DRM_CAP_SYNCOBJ_TIMELINE`.
pub const DRM_CAP_SYNCOBJ_TIMELINE: u64 = 0x14;
/// `DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP`.
pub const DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP: u64 = 0x15;

/// `DRM_PRIME_CAP_IMPORT`.
pub const DRM_PRIME_CAP_IMPORT: u64 = 0x1;
/// `DRM_PRIME_CAP_EXPORT`.
pub const DRM_PRIME_CAP_EXPORT: u64 = 0x2;

/// `DRM_CLOEXEC` (`O_CLOEXEC`).
pub const DRM_CLOEXEC: u32 = 0o2_000_000;
/// `DRM_RDWR` (`O_RDWR`).
pub const DRM_RDWR: u32 = 0x2;
/// Bitmask of valid flags accepted by `DRM_IOCTL_PRIME_HANDLE_TO_FD`.
pub const DRM_PRIME_VALID_FLAGS: u32 = DRM_CLOEXEC | DRM_RDWR;

/// `DRM_MODE_TYPE_PREFERRED | DRM_MODE_TYPE_DRIVER`.
pub const DRM_MODE_TYPE_PREFERRED_DRIVER: u32 = (1 << 3) | (1 << 6);
/// `DRM_MODE_FB_INTERLACED | DRM_MODE_FB_MODIFIERS`.
pub const DRM_MODE_FB_FLAGS_MASK: u32 = 0x03;
/// `DRM_MODE_PAGE_FLIP_EVENT | DRM_MODE_PAGE_FLIP_ASYNC`.
pub const DRM_MODE_PAGE_FLIP_FLAGS_MASK: u32 = 0x03;
/// `DRM_FORMAT_XRGB8888` (`"XR24"` little-endian).
pub const DRM_FORMAT_XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

/// Byte alignment enforced on dumb-buffer row pitch.
pub const DUMB_PITCH_ALIGN: u32 = 64;
/// Maximum supported bits per pixel for dumb buffers.
pub const DUMB_MAX_BPP: u32 = 64;
/// Default maximum dumb-buffer allocation size (256 MiB).
pub const DEFAULT_MAX_DUMB_BYTES: u64 = 256 * 1024 * 1024;
/// Per-fd dumb-buffer limit enforced by the kernel DRM chardev.
pub const MAX_DUMB_BUFFERS_PER_FD: usize = 256;
/// Maximum single dumb-buffer allocation enforced by the kernel DRM chardev (64 MiB).
pub const KERNEL_MAX_DUMB_BUFFER_BYTES: u64 = 64 * 1024 * 1024;
/// Per-fd registered KMS framebuffer limit enforced by the kernel DRM chardev.
pub const MAX_FRAMEBUFFERS_PER_FD: usize = 64;
/// Bit shift used to derive disjoint fake `mmap` offsets from dumb-buffer handles.
pub const DUMB_MAP_OFFSET_SHIFT: u32 = 28;
/// Upper bound on user buffer lengths reported to `DRM_IOCTL_VERSION`.
pub const MAX_VERSION_STR_BYTES: usize = 4096;
/// Maximum object ID count copied in a single `DRM_IOCTL_MODE_GETRESOURCES` call.
pub const MAX_RESOURCE_IDS: u32 = 1024;

/// Validation error returned by DRM UAPI boundary helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrmUapiError {
    /// Zero or out-of-range width or height.
    InvalidDimensions,
    /// Bits-per-pixel value is zero, exceeds 64, or is not byte-aligned.
    InvalidBpp,
    /// Arithmetic overflow computing pitch, byte size, or copy length.
    SizeOverflow,
    /// Calculated dumb-buffer size exceeds the configured limit.
    BufferTooLarge,
    /// Zero or invalid GEM/dumb handle.
    InvalidHandle,
    /// Unsupported or unknown flag bit was set.
    InvalidFlags,
    /// Reserved padding field was non-zero.
    ReservedFieldNonZero,
    /// Caller-supplied string buffer length exceeded [`MAX_VERSION_STR_BYTES`].
    InvalidBufferLen,
    /// Requested capability identifier is unsupported.
    UnknownCapability,
    /// Requested resource ID array count exceeded [`MAX_RESOURCE_IDS`] or overflowed bytes.
    CountOverflow,
}

/// Validated geometry and aligned backing size for `DRM_IOCTL_MODE_CREATE_DUMB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DumbBufferGeometry {
    /// Width in pixels (`1..=MAX_FB_DIMENSION`).
    pub width: u32,
    /// Height in pixels (`1..=MAX_FB_DIMENSION`).
    pub height: u32,
    /// Bits per pixel (`8`, `16`, `24`, `32`, `40`, `48`, `56`, or `64`).
    pub bpp: u32,
    /// Row stride in bytes aligned up to [`DUMB_PITCH_ALIGN`].
    pub pitch: u32,
    /// Backing size in bytes aligned up to [`DRM_PAGE_SIZE`].
    pub size: u64,
}

/// Validated element counts to copy out for `DRM_IOCTL_MODE_GETRESOURCES`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceCopyPlan {
    /// Number of framebuffer IDs to copy.
    pub copy_fbs: u32,
    /// Number of CRTC IDs to copy.
    pub copy_crtcs: u32,
    /// Number of connector IDs to copy.
    pub copy_connectors: u32,
    /// Number of encoder IDs to copy.
    pub copy_encoders: u32,
}

const fn align_up_u32(value: u32, align_pow2: u32) -> Option<u32> {
    let mask = align_pow2 - 1;
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

const fn align_up_u64(value: u64, align_pow2: u64) -> Option<u64> {
    let mask = align_pow2 - 1;
    match value.checked_add(mask) {
        Some(v) => Some(v & !mask),
        None => None,
    }
}

/// Clamps the number of bytes copied out for a `DRM_IOCTL_VERSION` string field.
pub const fn validate_version_copy_len(
    user_len: usize,
    src_len: usize,
) -> Result<usize, DrmUapiError> {
    if user_len > MAX_VERSION_STR_BYTES {
        return Err(DrmUapiError::InvalidBufferLen);
    }
    if user_len < src_len {
        Ok(user_len)
    } else {
        Ok(src_len)
    }
}

/// Resolves a `DRM_IOCTL_GET_CAP` capability query against active driver features.
pub const fn resolve_cap_value(
    capability: u64,
    has_syncobj: bool,
    has_syncobj_timeline: bool,
    has_prime_import: bool,
    has_prime_export: bool,
) -> Result<u64, DrmUapiError> {
    match capability {
        DRM_CAP_DUMB_BUFFER => Ok(1),
        DRM_CAP_VBLANK_HIGH_CRTC => Ok(1),
        DRM_CAP_DUMB_PREFERRED_DEPTH => Ok(24),
        DRM_CAP_DUMB_PREFER_SHADOW => Ok(0),
        DRM_CAP_PRIME => {
            let mut val = 0u64;
            if has_prime_import {
                val |= DRM_PRIME_CAP_IMPORT;
            }
            if has_prime_export {
                val |= DRM_PRIME_CAP_EXPORT;
            }
            Ok(val)
        }
        DRM_CAP_TIMESTAMP_MONOTONIC => Ok(1),
        DRM_CAP_ASYNC_PAGE_FLIP => Ok(0),
        DRM_CAP_CURSOR_WIDTH => Ok(64),
        DRM_CAP_CURSOR_HEIGHT => Ok(64),
        DRM_CAP_ADDFB2_MODIFIERS => Ok(1),
        DRM_CAP_PAGE_FLIP_TARGET => Ok(0),
        DRM_CAP_CRTC_IN_VBLANK_EVENT => Ok(1),
        DRM_CAP_SYNCOBJ => Ok(if has_syncobj { 1 } else { 0 }),
        DRM_CAP_SYNCOBJ_TIMELINE => Ok(if has_syncobj && has_syncobj_timeline {
            1
        } else {
            0
        }),
        DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP => Ok(0),
        _ => Err(DrmUapiError::UnknownCapability),
    }
}

const fn capped_u32_copy_count(user_count: u32, avail_count: u32) -> Result<u32, DrmUapiError> {
    let count = if user_count < avail_count {
        user_count
    } else {
        avail_count
    };
    if count > MAX_RESOURCE_IDS {
        return Err(DrmUapiError::CountOverflow);
    }
    if count.checked_mul(4).is_none() {
        return Err(DrmUapiError::CountOverflow);
    }
    Ok(count)
}

/// Element counts for `DRM_IOCTL_MODE_GETRESOURCES` object ID arrays.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceCounts {
    /// Number of framebuffer IDs.
    pub fbs: u32,
    /// Number of CRTC IDs.
    pub crtcs: u32,
    /// Number of connector IDs.
    pub connectors: u32,
    /// Number of encoder IDs.
    pub encoders: u32,
}

/// Validates and caps `DRM_IOCTL_MODE_GETRESOURCES` output array counts so
/// `count * size_of::<u32>()` cannot overflow or exceed [`MAX_RESOURCE_IDS`].
pub const fn validate_getresources_counts(
    requested: ResourceCounts,
    available: ResourceCounts,
) -> Result<ResourceCopyPlan, DrmUapiError> {
    let copy_fbs = match capped_u32_copy_count(requested.fbs, available.fbs) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let copy_crtcs = match capped_u32_copy_count(requested.crtcs, available.crtcs) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let copy_connectors = match capped_u32_copy_count(requested.connectors, available.connectors) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let copy_encoders = match capped_u32_copy_count(requested.encoders, available.encoders) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    Ok(ResourceCopyPlan {
        copy_fbs,
        copy_crtcs,
        copy_connectors,
        copy_encoders,
    })
}

/// Simple 60 Hz display timings synthesized from active pixel dimensions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimpleModeTimings {
    /// Pixel clock in kHz (at least `1`).
    pub clock_khz: u32,
    /// Horizontal active pixels.
    pub h_active: u16,
    /// Horizontal sync start pixel.
    pub h_sync_start: u16,
    /// Horizontal sync end pixel.
    pub h_sync_end: u16,
    /// Horizontal total pixels.
    pub h_total: u16,
    /// Vertical active lines.
    pub v_active: u16,
    /// Vertical sync start line.
    pub v_sync_start: u16,
    /// Vertical sync end line.
    pub v_sync_end: u16,
    /// Vertical total lines.
    pub v_total: u16,
}

const fn write_u16_dec(dst: &mut [u8], mut pos: usize, mut val: u16) -> usize {
    let mut digits = [0u8; 5];
    let mut len = 0usize;
    if val == 0 {
        digits[0] = b'0';
        len = 1;
    } else {
        while val > 0 && len < digits.len() {
            digits[len] = b'0' + (val % 10) as u8;
            val /= 10;
            len += 1;
        }
    }
    while len > 0 && pos < dst.len() {
        len -= 1;
        dst[pos] = digits[len];
        pos += 1;
    }
    pos
}

/// Formats a NUL-padded DRM mode name (`"<width>x<height>"`).
pub const fn format_mode_name(h_active: u16, v_active: u16) -> [u8; 32] {
    let mut name = [0u8; 32];
    let mut pos = write_u16_dec(&mut name, 0, h_active);
    if pos < name.len() {
        name[pos] = b'x';
        pos += 1;
    }
    let _ = write_u16_dec(&mut name, pos, v_active);
    name
}

/// Derives simple 60 Hz blanking timings from active pixel dimensions.
pub const fn timings_from_resolution(w: usize, h: usize) -> Option<SimpleModeTimings> {
    if w == 0 || h == 0 || w > u16::MAX as usize || h > u16::MAX as usize {
        return None;
    }
    let h_active = w as u16;
    let v_active = h as u16;
    let Some(h_sync_start) = h_active.checked_add(16) else {
        return None;
    };
    let Some(h_sync_end) = h_sync_start.checked_add(16) else {
        return None;
    };
    let Some(h_total) = h_sync_end.checked_add(16) else {
        return None;
    };
    let Some(v_sync_start) = v_active.checked_add(3) else {
        return None;
    };
    let Some(v_sync_end) = v_sync_start.checked_add(3) else {
        return None;
    };
    let Some(v_total) = v_sync_end.checked_add(3) else {
        return None;
    };
    let raw_clock = ((h_total as u64) * (v_total as u64) * 60 / 1000) as u32;
    Some(SimpleModeTimings {
        clock_khz: if raw_clock == 0 { 1 } else { raw_clock },
        h_active,
        h_sync_start,
        h_sync_end,
        h_total,
        v_active,
        v_sync_start,
        v_sync_end,
        v_total,
    })
}

/// Returns the default `fourcc` implied by a dumb-buffer or legacy `ADDFB` bpp.
pub const fn dumb_fourcc_for_bpp(bpp: u32) -> u32 {
    if bpp == 32 { DRM_FORMAT_XRGB8888 } else { 0 }
}

/// Computes the disjoint fake `mmap` offset assigned to a dumb-buffer handle.
pub const fn dumb_map_offset(handle: u32) -> u64 {
    (handle as u64) << DUMB_MAP_OFFSET_SHIFT
}

/// Validates a `mmap(offset, len)` range and returns the exclusive end offset.
pub const fn validate_mmap_range(offset: u64, len: usize) -> Result<u64, DrmUapiError> {
    if len == 0 {
        return Err(DrmUapiError::InvalidBufferLen);
    }
    match offset.checked_add(len as u64) {
        Some(end) => Ok(end),
        None => Err(DrmUapiError::SizeOverflow),
    }
}

/// Computes aligned pitch and backing size for a dumb buffer without enforcing
/// `flags == 0` or [`MAX_FB_DIMENSION`].
pub const fn compute_dumb_geometry(
    width: u32,
    height: u32,
    bpp: u32,
    max_bytes: u64,
) -> Result<DumbBufferGeometry, DrmUapiError> {
    if width == 0 || height == 0 {
        return Err(DrmUapiError::InvalidDimensions);
    }
    if bpp == 0 || bpp > DUMB_MAX_BPP || (bpp & 7) != 0 {
        return Err(DrmUapiError::InvalidBpp);
    }
    let bytes_per_px = bpp >> 3;
    let raw_pitch = match width.checked_mul(bytes_per_px) {
        Some(v) => v,
        None => return Err(DrmUapiError::SizeOverflow),
    };
    let pitch = match align_up_u32(raw_pitch, DUMB_PITCH_ALIGN) {
        Some(v) => v,
        None => return Err(DrmUapiError::SizeOverflow),
    };
    let raw_size = match (pitch as u64).checked_mul(height as u64) {
        Some(v) => v,
        None => return Err(DrmUapiError::SizeOverflow),
    };
    let size = match align_up_u64(raw_size, DRM_PAGE_SIZE) {
        Some(v) => v,
        None => return Err(DrmUapiError::SizeOverflow),
    };
    if size == 0 || size > max_bytes {
        return Err(DrmUapiError::BufferTooLarge);
    }
    Ok(DumbBufferGeometry {
        width,
        height,
        bpp,
        pitch,
        size,
    })
}

/// Validates a `DRM_IOCTL_MODE_CREATE_DUMB` request and computes aligned pitch and size.
pub const fn validate_create_dumb(
    width: u32,
    height: u32,
    bpp: u32,
    flags: u32,
    max_bytes: u64,
) -> Result<DumbBufferGeometry, DrmUapiError> {
    if flags != 0 {
        return Err(DrmUapiError::InvalidFlags);
    }
    if width == 0 || height == 0 || width > MAX_FB_DIMENSION || height > MAX_FB_DIMENSION {
        return Err(DrmUapiError::InvalidDimensions);
    }
    compute_dumb_geometry(width, height, bpp, max_bytes)
}

/// Validates a legacy `DRM_IOCTL_MODE_ADDFB` bpp/depth pair and returns its `fourcc`.
pub const fn validate_addfb(bpp: u32, depth: u32) -> Result<u32, DrmUapiError> {
    if bpp == 0 || depth == 0 || depth > bpp {
        return Err(DrmUapiError::InvalidBpp);
    }
    Ok(dumb_fourcc_for_bpp(bpp))
}

/// Validates primary plane fields of `DRM_IOCTL_MODE_ADDFB2`.
pub const fn validate_addfb2(handle0: u32, offset0: u32, flags: u32) -> Result<(), DrmUapiError> {
    if handle0 == 0 {
        return Err(DrmUapiError::InvalidHandle);
    }
    if offset0 != 0 {
        return Err(DrmUapiError::ReservedFieldNonZero);
    }
    if (flags & !DRM_MODE_FB_FLAGS_MASK) != 0 {
        return Err(DrmUapiError::InvalidFlags);
    }
    Ok(())
}

/// Validates a `DRM_IOCTL_MODE_PAGE_FLIP` request.
pub const fn validate_page_flip(fb_id: u32, reserved: u32, flags: u32) -> Result<(), DrmUapiError> {
    if fb_id == 0 {
        return Err(DrmUapiError::InvalidHandle);
    }
    if reserved != 0 {
        return Err(DrmUapiError::ReservedFieldNonZero);
    }
    if (flags & !DRM_MODE_PAGE_FLIP_FLAGS_MASK) != 0 {
        return Err(DrmUapiError::InvalidFlags);
    }
    Ok(())
}

/// Validates framebuffer geometry and returns the required byte span (`pitch * height`).
pub const fn validate_fb_dims(
    handle: u32,
    width: u32,
    height: u32,
    pitch: u32,
) -> Result<u64, DrmUapiError> {
    if handle == 0 {
        return Err(DrmUapiError::InvalidHandle);
    }
    if width == 0 || height == 0 || pitch == 0 || (pitch & (DUMB_PITCH_ALIGN - 1)) != 0 {
        return Err(DrmUapiError::InvalidDimensions);
    }
    match (pitch as u64).checked_mul(height as u64) {
        Some(needed) => Ok(needed),
        None => Err(DrmUapiError::SizeOverflow),
    }
}

/// Validates that a backing buffer is non-empty, page-aligned, and covers `needed` bytes.
pub const fn validate_fb_backing(size: u64, needed: u64) -> Result<(), DrmUapiError> {
    if size == 0 || (size & (DRM_PAGE_SIZE - 1)) != 0 || needed > size {
        return Err(DrmUapiError::BufferTooLarge);
    }
    Ok(())
}

/// Resolves a `DRM_IOCTL_GET_CAP` query using the kernel DRM chardev capability set.
pub const fn resolve_kernel_cap(capability: u64) -> u64 {
    match capability {
        DRM_CAP_DUMB_BUFFER | DRM_CAP_TIMESTAMP_MONOTONIC | DRM_CAP_SYNCOBJ => 1,
        DRM_CAP_PRIME => DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT,
        _ => 0,
    }
}

/// Returns the `(max_width, max_height)` advertised by `DRM_IOCTL_MODE_GETRESOURCES`.
pub const fn card_res_max_dims(has_nvidia: bool) -> (u32, u32) {
    if has_nvidia {
        (7680, 4320)
    } else {
        (4096, 4096)
    }
}

/// Allocates the next non-zero ID below `max_entries` using wrapping cursor search.
pub fn allocate_next_id(
    next: &mut u32,
    current_len: usize,
    max_entries: usize,
    mut is_taken: impl FnMut(u32) -> bool,
) -> Option<u32> {
    if current_len >= max_entries {
        return None;
    }
    for _ in 0..=max_entries {
        let cand = *next;
        *next = next.wrapping_add(1).max(1);
        if cand != 0 && !is_taken(cand) {
            return Some(cand);
        }
    }
    None
}

/// Validates a `DRM_IOCTL_MODE_MAP_DUMB` request (non-zero handle, zero `pad`).
pub const fn validate_map_dumb(handle: u32, pad: u32) -> Result<u32, DrmUapiError> {
    if handle == 0 {
        return Err(DrmUapiError::InvalidHandle);
    }
    if pad != 0 {
        return Err(DrmUapiError::ReservedFieldNonZero);
    }
    Ok(handle)
}

/// Validates a `DRM_IOCTL_PRIME_HANDLE_TO_FD` request (non-zero handle, valid flags).
pub const fn validate_prime_handle_to_fd(
    handle: u32,
    flags: u32,
) -> Result<(u32, u32), DrmUapiError> {
    if handle == 0 {
        return Err(DrmUapiError::InvalidHandle);
    }
    if (flags & !DRM_PRIME_VALID_FLAGS) != 0 {
        return Err(DrmUapiError::InvalidFlags);
    }
    Ok((handle, flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_dumb_computes_aligned_pitch_and_size() {
        let g = validate_create_dumb(1280, 720, 32, 0, DEFAULT_MAX_DUMB_BYTES).unwrap();
        assert_eq!(g.pitch, 5120);
        assert_eq!(g.pitch % DUMB_PITCH_ALIGN, 0);
        assert_eq!(g.size, 3_686_400);
        assert_eq!(g.size % DRM_PAGE_SIZE, 0);

        let odd = validate_create_dumb(101, 1, 24, 0, DEFAULT_MAX_DUMB_BYTES).unwrap();
        assert_eq!(odd.pitch, 320);
        assert_eq!(odd.size, DRM_PAGE_SIZE);
    }

    #[test]
    fn create_dumb_rejects_bad_dims_bpp_flags_and_limits() {
        assert_eq!(
            validate_create_dumb(0, 100, 32, 0, DEFAULT_MAX_DUMB_BYTES),
            Err(DrmUapiError::InvalidDimensions)
        );
        assert_eq!(
            validate_create_dumb(MAX_FB_DIMENSION + 1, 1, 32, 0, DEFAULT_MAX_DUMB_BYTES),
            Err(DrmUapiError::InvalidDimensions)
        );
        for bad_bpp in [0, 7, 12, 72, u32::MAX] {
            assert_eq!(
                validate_create_dumb(64, 64, bad_bpp, 0, DEFAULT_MAX_DUMB_BYTES),
                Err(DrmUapiError::InvalidBpp)
            );
        }
        assert_eq!(
            validate_create_dumb(64, 64, 32, 1, DEFAULT_MAX_DUMB_BYTES),
            Err(DrmUapiError::InvalidFlags)
        );
        assert_eq!(
            validate_create_dumb(1920, 1080, 32, 0, DRM_PAGE_SIZE),
            Err(DrmUapiError::BufferTooLarge)
        );
    }

    #[test]
    fn map_dumb_and_prime_validate_handle_pad_and_flags() {
        assert_eq!(validate_map_dumb(0, 0), Err(DrmUapiError::InvalidHandle));
        assert_eq!(
            validate_map_dumb(3, 1),
            Err(DrmUapiError::ReservedFieldNonZero)
        );
        assert_eq!(validate_map_dumb(3, 0), Ok(3));

        assert_eq!(
            validate_prime_handle_to_fd(0, DRM_CLOEXEC),
            Err(DrmUapiError::InvalidHandle)
        );
        assert_eq!(
            validate_prime_handle_to_fd(7, DRM_CLOEXEC | 0x4),
            Err(DrmUapiError::InvalidFlags)
        );
        assert_eq!(
            validate_prime_handle_to_fd(7, DRM_CLOEXEC | DRM_RDWR),
            Ok((7, DRM_CLOEXEC | DRM_RDWR))
        );
    }

    #[test]
    fn version_cap_and_getresources_helpers_enforced() {
        assert_eq!(validate_version_copy_len(8, 12), Ok(8));
        assert_eq!(validate_version_copy_len(32, 12), Ok(12));
        assert_eq!(
            validate_version_copy_len(MAX_VERSION_STR_BYTES + 1, 4),
            Err(DrmUapiError::InvalidBufferLen)
        );

        assert_eq!(
            resolve_cap_value(DRM_CAP_DUMB_BUFFER, true, true, true, true),
            Ok(1)
        );
        assert_eq!(
            resolve_cap_value(DRM_CAP_PRIME, true, false, true, true),
            Ok(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT)
        );
        assert_eq!(
            resolve_cap_value(DRM_CAP_SYNCOBJ_TIMELINE, false, true, false, false),
            Ok(0)
        );
        assert_eq!(
            resolve_cap_value(0x9999, true, true, true, true),
            Err(DrmUapiError::UnknownCapability)
        );

        let plan = validate_getresources_counts(
            ResourceCounts {
                fbs: 8,
                crtcs: 2,
                connectors: 0,
                encoders: u32::MAX,
            },
            ResourceCounts {
                fbs: 4,
                crtcs: 4,
                connectors: 2,
                encoders: 1,
            },
        )
        .unwrap();
        assert_eq!(
            plan,
            ResourceCopyPlan {
                copy_fbs: 4,
                copy_crtcs: 2,
                copy_connectors: 0,
                copy_encoders: 1,
            }
        );
        assert_eq!(
            validate_getresources_counts(
                ResourceCounts {
                    fbs: 2048,
                    crtcs: 0,
                    connectors: 0,
                    encoders: 0,
                },
                ResourceCounts {
                    fbs: 2048,
                    crtcs: 0,
                    connectors: 0,
                    encoders: 0,
                },
            ),
            Err(DrmUapiError::CountOverflow)
        );
    }

    #[test]
    fn mode_formatting_and_timings_match_expected() {
        let name = format_mode_name(1920, 1080);
        assert_eq!(&name[..9], b"1920x1080");
        assert!(name[9..].iter().all(|&b| b == 0));

        let zero_name = format_mode_name(0, 0);
        assert_eq!(&zero_name[..3], b"0x0");

        let t = timings_from_resolution(1920, 1080).unwrap();
        assert_eq!(t.h_active, 1920);
        assert_eq!(t.h_total, 1968);
        assert_eq!(t.v_active, 1080);
        assert_eq!(t.v_total, 1089);
        assert!(t.clock_khz >= 1);

        assert_eq!(timings_from_resolution(0, 1080), None);
        assert_eq!(timings_from_resolution(u16::MAX as usize, 10), None);
    }

    #[test]
    fn kernel_uapi_validators_and_id_allocator_enforced() {
        assert_eq!(dumb_fourcc_for_bpp(32), DRM_FORMAT_XRGB8888);
        assert_eq!(dumb_fourcc_for_bpp(16), 0);
        assert_eq!(dumb_map_offset(3), 3u64 << DUMB_MAP_OFFSET_SHIFT);

        assert_eq!(validate_mmap_range(4096, 8192), Ok(12_288));
        assert_eq!(
            validate_mmap_range(4096, 0),
            Err(DrmUapiError::InvalidBufferLen)
        );
        assert_eq!(
            validate_mmap_range(u64::MAX - 4, 8),
            Err(DrmUapiError::SizeOverflow)
        );

        let wide = compute_dumb_geometry(MAX_FB_DIMENSION + 1, 1, 32, KERNEL_MAX_DUMB_BUFFER_BYTES)
            .unwrap();
        assert_eq!(wide.pitch % DUMB_PITCH_ALIGN, 0);
        assert_eq!(wide.size % DRM_PAGE_SIZE, 0);

        assert_eq!(validate_addfb(32, 24), Ok(DRM_FORMAT_XRGB8888));
        assert_eq!(validate_addfb(16, 16), Ok(0));
        assert_eq!(validate_addfb(24, 32), Err(DrmUapiError::InvalidBpp));

        assert_eq!(validate_addfb2(1, 0, 0x03), Ok(()));
        assert_eq!(validate_addfb2(0, 0, 0), Err(DrmUapiError::InvalidHandle));
        assert_eq!(
            validate_addfb2(1, 4, 0),
            Err(DrmUapiError::ReservedFieldNonZero)
        );
        assert_eq!(validate_addfb2(1, 0, 0x04), Err(DrmUapiError::InvalidFlags));

        assert_eq!(validate_page_flip(2, 0, 0x03), Ok(()));
        assert_eq!(
            validate_page_flip(0, 0, 0),
            Err(DrmUapiError::InvalidHandle)
        );
        assert_eq!(
            validate_page_flip(2, 1, 0),
            Err(DrmUapiError::ReservedFieldNonZero)
        );
        assert_eq!(
            validate_page_flip(2, 0, 0x04),
            Err(DrmUapiError::InvalidFlags)
        );

        assert_eq!(validate_fb_dims(1, 64, 16, 256), Ok(4096));
        assert_eq!(
            validate_fb_dims(0, 64, 16, 256),
            Err(DrmUapiError::InvalidHandle)
        );
        assert_eq!(
            validate_fb_dims(1, 64, 16, 250),
            Err(DrmUapiError::InvalidDimensions)
        );
        assert_eq!(
            validate_fb_dims(1, 64, u32::MAX, 64),
            Err(DrmUapiError::SizeOverflow)
        );

        assert_eq!(validate_fb_backing(4096, 4096), Ok(()));
        assert_eq!(
            validate_fb_backing(4097, 4096),
            Err(DrmUapiError::BufferTooLarge)
        );
        assert_eq!(
            validate_fb_backing(4096, 8192),
            Err(DrmUapiError::BufferTooLarge)
        );

        assert_eq!(resolve_kernel_cap(DRM_CAP_DUMB_BUFFER), 1);
        assert_eq!(resolve_kernel_cap(DRM_CAP_TIMESTAMP_MONOTONIC), 1);
        assert_eq!(resolve_kernel_cap(DRM_CAP_SYNCOBJ), 1);
        assert_eq!(
            resolve_kernel_cap(DRM_CAP_PRIME),
            DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT
        );
        assert_eq!(resolve_kernel_cap(DRM_CAP_ASYNC_PAGE_FLIP), 0);

        assert_eq!(card_res_max_dims(true), (7680, 4320));
        assert_eq!(card_res_max_dims(false), (4096, 4096));

        let mut next = u32::MAX;
        assert_eq!(allocate_next_id(&mut next, 0, 4, |_| false), Some(u32::MAX));
        assert_eq!(allocate_next_id(&mut next, 1, 4, |id| id == 1), Some(2));
        assert_eq!(allocate_next_id(&mut next, 4, 4, |_| false), None);
        let mut stuck = 1;
        assert_eq!(allocate_next_id(&mut stuck, 1, 4, |_| true), None);
    }
}
