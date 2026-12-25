//! Clean-room devfs and procfs node contracts for NVIDIA user-space ABIs.

/// Standard Linux character-device major number for `/dev/nvidia*`.
pub const NVIDIA_CHAR_MAJOR: u32 = 195;
/// Minor number reserved for `/dev/nvidiactl`.
pub const NVIDIA_CTL_MINOR: u32 = 255;
/// Minor number reserved for `/dev/nvidia-modeset`.
pub const NVIDIA_MODESET_MINOR: u32 = 254;
/// Maximum number of GPU nodes (`/dev/nvidia0..MAX_NV_GPUS-1`).
pub const MAX_NV_GPUS: u8 = 32;

/// Clean-room representation of an NVIDIA character device node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvDevNode {
    /// `/dev/nvidiactl` global control device.
    Control,
    /// `/dev/nvidia<N>` per-GPU node (`0..MAX_NV_GPUS`).
    Gpu(u8),
    /// `/dev/nvidia-uvm` Unified Virtual Memory device.
    Uvm,
    /// `/dev/nvidia-uvm-tools` UVM diagnostics device.
    UvmTools,
    /// `/dev/nvidia-modeset` display modesetting control device.
    Modeset,
}

impl NvDevNode {
    /// Parses a canonical `/dev/nvidia*` path.
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        match path {
            "/dev/nvidiactl" => Some(Self::Control),
            "/dev/nvidia-uvm" => Some(Self::Uvm),
            "/dev/nvidia-uvm-tools" => Some(Self::UvmTools),
            "/dev/nvidia-modeset" => Some(Self::Modeset),
            _ => {
                let rest = path.strip_prefix("/dev/nvidia")?;
                let idx = parse_u8_strict(rest)?;
                if idx < MAX_NV_GPUS {
                    Some(Self::Gpu(idx))
                } else {
                    None
                }
            }
        }
    }

    /// Returns the static minor number for major [`NVIDIA_CHAR_MAJOR`] nodes.
    /// UVM nodes are allocated dynamically on a separate dynamic major.
    #[must_use]
    pub const fn static_minor(self) -> Option<u32> {
        match self {
            Self::Control => Some(NVIDIA_CTL_MINOR),
            Self::Modeset => Some(NVIDIA_MODESET_MINOR),
            Self::Gpu(n) if n < MAX_NV_GPUS => Some(n as u32),
            Self::Gpu(_) | Self::Uvm | Self::UvmTools => None,
        }
    }

    /// Returns `true` when this node requires an open-privileged credential or
    /// graphics/video group membership.
    #[must_use]
    pub const fn requires_gpu_access(self) -> bool {
        !matches!(self, Self::UvmTools)
    }
}

/// Clean-room representation of `/proc/driver/nvidia/*` virtual files.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvProcNode {
    /// `/proc/driver/nvidia/version`.
    Version,
    /// `/proc/driver/nvidia/params`.
    Params,
    /// `/proc/driver/nvidia/gpus/<idx>/information`.
    GpuInfo(u8),
    /// `/proc/driver/nvidia/gpus/<idx>/power`.
    GpuPower(u8),
    /// `/proc/driver/nvidia/gpus/<idx>/registry`.
    GpuRegistry(u8),
    /// `/proc/driver/nvidia/capabilities/mig/config`.
    MigCapabilities,
}

impl NvProcNode {
    /// Parses a canonical `/proc/driver/nvidia/*` path.
    #[must_use]
    pub fn parse(path: &str) -> Option<Self> {
        match path {
            "/proc/driver/nvidia/version" => Some(Self::Version),
            "/proc/driver/nvidia/params" => Some(Self::Params),
            "/proc/driver/nvidia/capabilities/mig/config" => Some(Self::MigCapabilities),
            _ => {
                let rest = path.strip_prefix("/proc/driver/nvidia/gpus/")?;
                let (idx_s, leaf) = rest.split_once('/')?;
                let idx = parse_u8_strict(idx_s)?;
                if idx >= MAX_NV_GPUS {
                    return None;
                }
                match leaf {
                    "information" => Some(Self::GpuInfo(idx)),
                    "power" => Some(Self::GpuPower(idx)),
                    "registry" => Some(Self::GpuRegistry(idx)),
                    _ => None,
                }
            }
        }
    }

    /// Returns the POSIX permission mode for this procfs node. All nodes are
    /// read-only except `GpuRegistry` (`0o600`, root-only).
    #[must_use]
    pub const fn mode(self) -> u16 {
        match self {
            Self::GpuRegistry(_) => 0o600,
            Self::Version | Self::Params | Self::GpuInfo(_) | Self::GpuPower(_) => 0o444,
            Self::MigCapabilities => 0o440,
        }
    }

    /// Returns `true` when non-root users may write to this node (always `false`).
    #[must_use]
    pub const fn allows_unprivileged_write(self) -> bool {
        false
    }

    /// Validates a read or write access attempt fail-closed.
    #[must_use]
    pub const fn check_access(self, is_root: bool, in_video_group: bool, write: bool) -> bool {
        if write {
            return matches!(self, Self::GpuRegistry(_)) && is_root;
        }
        match self {
            Self::Version | Self::Params | Self::GpuInfo(_) | Self::GpuPower(_) => true,
            Self::MigCapabilities => is_root || in_video_group,
            Self::GpuRegistry(_) => is_root,
        }
    }
}

/// Strict unsigned decimal parser rejecting leading zeros (except `"0"`),
/// signs, empty strings, and overflow beyond `u8`.
fn parse_u8_strict(s: &str) -> Option<u8> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || (bytes.len() > 1 && bytes[0] == b'0') {
        return None;
    }
    let mut val: u16 = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + (b - b'0') as u16;
        if val > u8::MAX as u16 {
            return None;
        }
        i += 1;
    }
    Some(val as u8)
}

/// Errors produced by [`NvDeviceTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NvNodeError {
    /// GPU index exceeds `MAX_NV_GPUS - 1`.
    InvalidGpuIndex,
    /// GPU index is already registered.
    AlreadyRegistered,
    /// GPU index is not registered.
    NotRegistered,
    /// Table capacity exhausted.
    TableFull,
    /// Cannot unregister while open handles remain.
    BusyOpenHandles,
    /// Decrement requested with zero open handles.
    NoOpenHandles,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GpuNodeSlot {
    gpu_index: u8,
    open_handles: u32,
}

/// Bounded registry tracking live `/dev/nvidia<N>` nodes and open handles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvDeviceTable<const N: usize> {
    slots: [Option<GpuNodeSlot>; N],
}

impl<const N: usize> Default for NvDeviceTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> NvDeviceTable<N> {
    /// Creates an empty GPU device table.
    #[must_use]
    pub const fn new() -> Self {
        Self { slots: [None; N] }
    }

    /// Registers `/dev/nvidia<gpu_index>` if valid and unique.
    pub fn register_gpu(&mut self, gpu_index: u8) -> Result<NvDevNode, NvNodeError> {
        if gpu_index >= MAX_NV_GPUS {
            return Err(NvNodeError::InvalidGpuIndex);
        }
        let mut free_idx = None;
        let mut i = 0;
        while i < N {
            match self.slots[i] {
                Some(s) if s.gpu_index == gpu_index => {
                    return Err(NvNodeError::AlreadyRegistered);
                }
                None if free_idx.is_none() => free_idx = Some(i),
                _ => {}
            }
            i += 1;
        }
        let idx = free_idx.ok_or(NvNodeError::TableFull)?;
        self.slots[idx] = Some(GpuNodeSlot {
            gpu_index,
            open_handles: 0,
        });
        Ok(NvDevNode::Gpu(gpu_index))
    }

    /// Increments the open handle count for a registered GPU node.
    pub fn open_gpu(&mut self, gpu_index: u8) -> Result<u32, NvNodeError> {
        let mut i = 0;
        while i < N {
            if let Some(s) = self.slots[i].as_mut()
                && s.gpu_index == gpu_index
            {
                let next = s
                    .open_handles
                    .checked_add(1)
                    .ok_or(NvNodeError::TableFull)?;
                s.open_handles = next;
                return Ok(next);
            }
            i += 1;
        }
        Err(NvNodeError::NotRegistered)
    }

    /// Decrements the open handle count for a registered GPU node.
    pub fn close_gpu(&mut self, gpu_index: u8) -> Result<u32, NvNodeError> {
        let mut i = 0;
        while i < N {
            if let Some(s) = self.slots[i].as_mut()
                && s.gpu_index == gpu_index
            {
                if s.open_handles == 0 {
                    return Err(NvNodeError::NoOpenHandles);
                }
                s.open_handles -= 1;
                return Ok(s.open_handles);
            }
            i += 1;
        }
        Err(NvNodeError::NotRegistered)
    }

    /// Unregisters a GPU node only when zero open handles remain.
    pub fn unregister_gpu(&mut self, gpu_index: u8) -> Result<(), NvNodeError> {
        let mut i = 0;
        while i < N {
            if let Some(s) = self.slots[i]
                && s.gpu_index == gpu_index
            {
                if s.open_handles != 0 {
                    return Err(NvNodeError::BusyOpenHandles);
                }
                self.slots[i] = None;
                return Ok(());
            }
            i += 1;
        }
        Err(NvNodeError::NotRegistered)
    }

    /// Number of currently registered GPU nodes.
    #[must_use]
    pub fn len(&self) -> usize {
        let mut count = 0;
        let mut i = 0;
        while i < N {
            if self.slots[i].is_some() {
                count += 1;
            }
            i += 1;
        }
        count
    }

    /// Returns `true` when zero GPU nodes are registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn parses_dev_and_proc_nodes_strictly() {
        assert_eq!(NvDevNode::parse("/dev/nvidiactl"), Some(NvDevNode::Control));
        assert_eq!(NvDevNode::parse("/dev/nvidia0"), Some(NvDevNode::Gpu(0)));
        assert_eq!(NvDevNode::parse("/dev/nvidia31"), Some(NvDevNode::Gpu(31)));
        assert_eq!(NvDevNode::parse("/dev/nvidia32"), None);
        assert_eq!(NvDevNode::parse("/dev/nvidia00"), None);
        assert_eq!(NvDevNode::parse("/dev/nvidia-uvm"), Some(NvDevNode::Uvm));
        assert_eq!(
            NvDevNode::parse("/dev/nvidia-modeset"),
            Some(NvDevNode::Modeset)
        );
        assert_eq!(NvDevNode::Control.static_minor(), Some(NVIDIA_CTL_MINOR));
        assert_eq!(NvDevNode::Uvm.static_minor(), None);

        assert_eq!(
            NvProcNode::parse("/proc/driver/nvidia/version"),
            Some(NvProcNode::Version)
        );
        assert_eq!(
            NvProcNode::parse("/proc/driver/nvidia/gpus/0/information"),
            Some(NvProcNode::GpuInfo(0))
        );
        assert_eq!(
            NvProcNode::parse("/proc/driver/nvidia/gpus/3/registry"),
            Some(NvProcNode::GpuRegistry(3))
        );
        assert_eq!(
            NvProcNode::parse("/proc/driver/nvidia/capabilities/mig/config"),
            Some(NvProcNode::MigCapabilities)
        );
        assert_eq!(NvProcNode::parse("/proc/driver/nvidia/gpus/32/power"), None);
    }

    #[test]
    fn proc_access_is_fail_closed() {
        assert!(NvProcNode::Version.check_access(false, false, false));
        assert!(!NvProcNode::Version.check_access(true, true, true));
        assert!(!NvProcNode::GpuRegistry(0).check_access(false, true, false));
        assert!(NvProcNode::GpuRegistry(0).check_access(true, false, true));
        assert!(!NvProcNode::MigCapabilities.check_access(false, false, false));
        assert!(NvProcNode::MigCapabilities.check_access(false, true, false));
        assert!(!NvProcNode::MigCapabilities.check_access(true, true, true));
    }

    #[test]
    fn device_table_tracks_open_handles_and_uniqueness() {
        let mut tbl: NvDeviceTable<4> = NvDeviceTable::new();
        assert_eq!(tbl.register_gpu(32), Err(NvNodeError::InvalidGpuIndex));
        assert_eq!(tbl.register_gpu(0), Ok(NvDevNode::Gpu(0)));
        assert_eq!(tbl.register_gpu(0), Err(NvNodeError::AlreadyRegistered));
        assert_eq!(tbl.open_gpu(0), Ok(1));
        assert_eq!(tbl.unregister_gpu(0), Err(NvNodeError::BusyOpenHandles));
        assert_eq!(tbl.close_gpu(0), Ok(0));
        assert_eq!(tbl.close_gpu(0), Err(NvNodeError::NoOpenHandles));
        assert_eq!(tbl.unregister_gpu(0), Ok(()));
        assert!(tbl.is_empty());
    }
}
