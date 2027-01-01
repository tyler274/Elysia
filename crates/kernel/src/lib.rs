//! Core `#![no_std]` identity and boot-contract primitives for the Elysia kernel.
//!
//! Elysia (Miss Pink Elf) is a high-assurance, Linux-compatible Rust OS kernel
//! with zero unsafe code. This crate has zero dependencies, forbids `unsafe` code,
//! and exposes shared descriptor types consumed by the kernel, bootloaders, and
//! host tooling.

#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]

use core::cmp::Ordering;
use core::error::Error;
use core::fmt;

/// Canonical boot-contract magic identifying an Elysia kernel descriptor.
///
/// Encodes ASCII `"ELYSIA"` followed by contract revision `0x0001`.
pub const ELYSIA_BOOT_MAGIC: u64 = 0x454C_5953_4941_0001;

/// Canonical kernel name string.
pub const ELYSIA_KERNEL_NAME: &str = "elysia";

/// Semantic version of the current `elysia` crate release.
pub const ELYSIA_VERSION: ElysiaVersion = ElysiaVersion::new(0, 1, 0, Some("alpha.2"));

/// Semantic version descriptor for the Elysia kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ElysiaVersion {
    /// Major ABI/architecture version.
    pub major: u16,
    /// Minor feature version.
    pub minor: u16,
    /// Patch revision.
    pub patch: u16,
    /// Optional SemVer pre-release tag (for example `"alpha.1"`).
    pub pre: Option<&'static str>,
}

impl ElysiaVersion {
    /// Constructs a new [`ElysiaVersion`].
    #[must_use]
    pub const fn new(major: u16, minor: u16, patch: u16, pre: Option<&'static str>) -> Self {
        Self {
            major,
            minor,
            patch,
            pre,
        }
    }

    /// Returns `true` when this version carries a pre-release identifier.
    #[must_use]
    pub const fn is_prerelease(&self) -> bool {
        self.pre.is_some()
    }

    /// Returns the numeric `(major, minor, patch)` triple.
    #[must_use]
    pub const fn as_tuple(&self) -> (u16, u16, u16) {
        (self.major, self.minor, self.patch)
    }
}

impl PartialOrd for ElysiaVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ElysiaVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_tuple()
            .cmp(&other.as_tuple())
            .then_with(|| cmp_prerelease(self.pre, other.pre))
    }
}

impl fmt::Display for ElysiaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)?;
        if let Some(pre) = self.pre {
            write!(f, "-{pre}")?;
        }
        Ok(())
    }
}

fn cmp_prerelease(lhs: Option<&str>, rhs: Option<&str>) -> Ordering {
    match (lhs, rhs) {
        (None, None) => Ordering::Equal,
        // Per SemVer 2.0.0 §11.3, a normal release has higher precedence than a pre-release.
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (Some(a), Some(b)) => {
            let mut a_parts = a.split('.');
            let mut b_parts = b.split('.');
            loop {
                match (a_parts.next(), b_parts.next()) {
                    (None, None) => return Ordering::Equal,
                    (None, Some(_)) => return Ordering::Less,
                    (Some(_), None) => return Ordering::Greater,
                    (Some(pa), Some(pb)) => {
                        let ord = cmp_pre_identifier(pa, pb);
                        if ord != Ordering::Equal {
                            return ord;
                        }
                    }
                }
            }
        }
    }
}

fn cmp_pre_identifier(lhs: &str, rhs: &str) -> Ordering {
    let lhs_num = parse_ascii_digits(lhs);
    let rhs_num = parse_ascii_digits(rhs);
    match (lhs_num, rhs_num) {
        (Some(a), Some(b)) => a.cmp(&b),
        // Numeric identifiers always have lower precedence than non-numeric identifiers.
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => lhs.as_bytes().cmp(rhs.as_bytes()),
    }
}

fn parse_ascii_digits(s: &str) -> Option<u128> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u128>().ok()
}

/// CPU architecture targeted by an Elysia kernel image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TargetArch {
    /// 64-bit x86 (`x86_64`).
    X86_64,
    /// 64-bit ARM (`aarch64`).
    Aarch64,
    /// 64-bit RISC-V (`riscv64`).
    Riscv64,
}

impl TargetArch {
    /// Returns the canonical lowercase architecture identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
            Self::Riscv64 => "riscv64",
        }
    }

    /// Parses a canonical architecture identifier.
    #[must_use]
    pub fn from_str_name(name: &str) -> Option<Self> {
        match name {
            "x86_64" => Some(Self::X86_64),
            "aarch64" => Some(Self::Aarch64),
            "riscv64" => Some(Self::Riscv64),
            _ => None,
        }
    }

    /// Returns the native virtual-pointer width in bits.
    #[must_use]
    pub const fn pointer_width_bits(&self) -> u16 {
        match self {
            Self::X86_64 | Self::Aarch64 | Self::Riscv64 => 64,
        }
    }

    /// Returns the base translation-table page size in bytes.
    #[must_use]
    pub const fn page_size_bytes(&self) -> usize {
        match self {
            Self::X86_64 | Self::Aarch64 | Self::Riscv64 => 4096,
        }
    }
}

impl fmt::Display for TargetArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Security and scheduling assurance profile selected for an Elysia kernel build.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SecurityProfile {
    /// Maximum hardening: strict W^X, measured boot required, fail-closed policy.
    #[default]
    Strict,
    /// Hardened default balancing protection with broad hardware compatibility.
    Balanced,
    /// Throughput-oriented profile keeping core memory-safety invariants active.
    Performance,
    /// Deterministic real-time profile with strict bounded interrupt latency.
    RtDeterministic,
}

impl SecurityProfile {
    /// Returns the canonical lowercase profile identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Strict => "strict",
            Self::Balanced => "balanced",
            Self::Performance => "performance",
            Self::RtDeterministic => "rt-deterministic",
        }
    }

    /// Returns `true` when strict W^X page permissions are enforced.
    #[must_use]
    pub const fn enforces_wx(&self) -> bool {
        match self {
            Self::Strict | Self::Balanced | Self::Performance | Self::RtDeterministic => true,
        }
    }

    /// Returns `true` when measured-boot verification is mandatory.
    #[must_use]
    pub const fn requires_measured_boot(&self) -> bool {
        matches!(self, Self::Strict)
    }

    /// Returns `true` when bounded interrupt-latency guarantees are required.
    #[must_use]
    pub const fn requires_bounded_irq_latency(&self) -> bool {
        matches!(self, Self::RtDeterministic)
    }
}

impl fmt::Display for SecurityProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Firmware-to-kernel handoff protocol used to boot Elysia.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BootProtocol {
    /// UEFI boot via the PhiLia093 bootloader with optional Secure Boot / TPM2 attestation.
    UefiPhilia093,
    /// Direct Xen/Firecracker PVH boot protocol (`x86_64`).
    Pvh,
    /// Flattened Device Tree boot protocol (`aarch64`, `riscv64`).
    Fdt,
}

impl BootProtocol {
    /// Returns the canonical lowercase boot-protocol identifier.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UefiPhilia093 => "uefi-philia093",
            Self::Pvh => "pvh",
            Self::Fdt => "fdt",
        }
    }

    /// Returns `true` when this boot protocol is supported on `arch`.
    #[must_use]
    pub const fn supports_arch(&self, arch: TargetArch) -> bool {
        matches!(
            (self, arch),
            (
                Self::UefiPhilia093,
                TargetArch::X86_64 | TargetArch::Aarch64
            ) | (Self::Pvh, TargetArch::X86_64)
                | (Self::Fdt, TargetArch::Aarch64 | TargetArch::Riscv64)
        )
    }
}

impl fmt::Display for BootProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors returned when validating an Elysia kernel contract descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContractError {
    /// The selected boot protocol does not support the target architecture.
    IncompatibleBootProtocol {
        /// Requested target architecture.
        arch: TargetArch,
        /// Requested boot protocol.
        protocol: BootProtocol,
    },
    /// The provided boot-contract magic does not match [`ELYSIA_BOOT_MAGIC`].
    InvalidBootMagic {
        /// Unexpected magic value observed at the boundary.
        found: u64,
    },
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::IncompatibleBootProtocol { arch, protocol } => {
                write!(
                    f,
                    "boot protocol '{protocol}' is not supported on architecture '{arch}'"
                )
            }
            Self::InvalidBootMagic { found } => {
                write!(
                    f,
                    "invalid elysia boot magic {found:#018x} (expected {ELYSIA_BOOT_MAGIC:#018x})"
                )
            }
        }
    }
}

impl Error for ContractError {}

/// Validated identity and boot-contract descriptor for an Elysia kernel build.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KernelIdentity {
    /// Kernel name string (typically [`ELYSIA_KERNEL_NAME`]).
    pub name: &'static str,
    /// Kernel semantic version.
    pub version: ElysiaVersion,
    /// Target CPU architecture.
    pub arch: TargetArch,
    /// Selected security and scheduling assurance profile.
    pub security: SecurityProfile,
    /// Boot handoff protocol.
    pub boot_protocol: BootProtocol,
    /// Contract magic tag (must equal [`ELYSIA_BOOT_MAGIC`]).
    pub boot_magic: u64,
}

impl KernelIdentity {
    /// Constructs and validates a [`KernelIdentity`] using [`ELYSIA_KERNEL_NAME`],
    /// [`ELYSIA_VERSION`], and [`ELYSIA_BOOT_MAGIC`].
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::IncompatibleBootProtocol`] if `boot_protocol`
    /// is not supported on `arch`.
    pub const fn new(
        arch: TargetArch,
        security: SecurityProfile,
        boot_protocol: BootProtocol,
    ) -> Result<Self, ContractError> {
        if !boot_protocol.supports_arch(arch) {
            return Err(ContractError::IncompatibleBootProtocol {
                arch,
                protocol: boot_protocol,
            });
        }
        Ok(Self {
            name: ELYSIA_KERNEL_NAME,
            version: ELYSIA_VERSION,
            arch,
            security,
            boot_protocol,
            boot_magic: ELYSIA_BOOT_MAGIC,
        })
    }

    /// Validates that `self.boot_magic` matches [`ELYSIA_BOOT_MAGIC`] and that
    /// `self.boot_protocol` supports `self.arch`.
    ///
    /// # Errors
    ///
    /// Returns [`ContractError::InvalidBootMagic`] or
    /// [`ContractError::IncompatibleBootProtocol`] on contract violation.
    pub const fn validate(&self) -> Result<(), ContractError> {
        if self.boot_magic != ELYSIA_BOOT_MAGIC {
            return Err(ContractError::InvalidBootMagic {
                found: self.boot_magic,
            });
        }
        if !self.boot_protocol.supports_arch(self.arch) {
            return Err(ContractError::IncompatibleBootProtocol {
                arch: self.arch,
                protocol: self.boot_protocol,
            });
        }
        Ok(())
    }
}

#[cfg(any(
    feature = "facade-core",
    feature = "facade-fs",
    feature = "facade-net",
    feature = "facade-sched",
    feature = "facade-security",
    feature = "facade-drivers",
    feature = "facade-virt",
    feature = "facade-zfs",
))]
/// Feature-gated re-export facade over Elysia's extracted subsystem crates.
///
/// The default `elysia` library target exposes only the minimal boot-contract
/// and identity surface defined at the crate root. Enabling one or more
/// `facade-*` features (or `facade-all`) exposes the corresponding domain
/// crates directly through `elysia::facade::<domain>::<crate>` while keeping
/// the crate `#![no_std]`, `#![forbid(unsafe_code)]`, and zero-overhead.
pub mod facade {
    /// Core kernel, process, synchronization, and observability crates.
    #[cfg(feature = "facade-core")]
    pub mod core {
        /// `clone` syscall policy and validation helpers.
        pub use ::clone;
        /// CPU hotplug state machine and admission logic.
        pub use ::elysia_cpu_hotplug;
        /// Firmware table parsers (ACPI/SMBIOS/DTB helpers).
        pub use ::elysia_fw_tables;
        /// Shared `#![no_std]` kernel library facade (`elysia-lib`).
        pub use ::elysia_lib;
        /// Safe kernel framework primitives (`elysia-ostd`).
        pub use ::elysia_ostd;
        /// Partition isolation and registry primitives.
        pub use ::elysia_partition;
        /// `epoll` interest and readiness table logic.
        pub use ::epoll;
        /// Process exit-state and waitable lifecycle tracking.
        pub use ::exit_state;
        /// File descriptor table management.
        pub use ::fd_table;
        /// Futex wait-queue and PI protocol helpers.
        pub use ::futex;
        /// Scatter-gather `iovec` bounds validation.
        pub use ::iov;
        /// Core IRQ dispatch and waker bridge helpers.
        pub use ::irq_core;
        /// Interval timer (`itimer`) state accounting.
        pub use ::itimer;
        /// Windows NT synchronization primitive emulation (`ntsync`).
        pub use ::ntsync;
        /// Performance counter and ring buffer accounting.
        pub use ::perf;
        /// `prctl` process policy validation.
        pub use ::prctl;
        /// `/proc` directory enumeration helpers.
        pub use ::proc_dir;
        /// `/proc` text formatting helpers.
        pub use ::proc_fmt;
        /// `ptrace` state and access checks.
        pub use ::ptrace;
        /// `timerfd` expiration and readiness logic.
        pub use ::timerfd;
        /// Deterministic time-travel debugging (`ttd`) core.
        pub use ::ttd;
        /// `userfaultfd` event and registration logic.
        pub use ::userfaultfd;
        /// `uts` namespace string storage and validation.
        pub use ::uts;
        /// `wait4`/`waitid` status encoding and filtering.
        pub use ::wait;
        /// Compressed swap (`zswap`) pool and policy logic.
        pub use ::zswap;
    }

    /// Filesystem, VFS, and block-layer crates.
    #[cfg(feature = "facade-fs")]
    pub mod fs {
        /// `copy_file_range` validation helpers.
        pub use ::copy_range;
        /// `dm-crypt` block encryption framing.
        pub use ::dm_crypt;
        /// File locking (`flock`) conflict logic.
        pub use ::flock;
        /// Anonymous inode filesystem helpers.
        pub use ::fs_anon;
        /// bcachefs read-only/on-disk parser crate.
        pub use ::fs_bcachefs;
        /// Ceph client protocol helpers.
        pub use ::fs_ceph;
        /// cgroup v2 virtual filesystem logic.
        pub use ::fs_cgroup;
        /// `/dev` virtual node registry helpers.
        pub use ::fs_dev;
        /// exFAT filesystem parser crate.
        pub use ::fs_exfat;
        /// F2FS filesystem parser crate.
        pub use ::fs_f2fs;
        /// NFS client protocol helpers.
        pub use ::fs_nfs;
        /// NTFS filesystem parser crate.
        pub use ::fs_ntfs;
        /// OverlayFS stacking helpers.
        pub use ::fs_overlay;
        /// `/sys` virtual filesystem helpers.
        pub use ::fs_sys;
        /// XFS filesystem parser crate.
        pub use ::fs_xfs;
        /// `inotify` watch descriptor and event queue logic.
        pub use ::inotify;
        /// Mount table and flag validation helpers.
        pub use ::mount;
        /// `open`/`openat` flag normalization helpers.
        pub use ::open_flags;
        /// Pipe ring buffer and readiness helpers.
        pub use ::pipe;
        /// `lseek` offset validation helpers.
        pub use ::seek;
        /// `stat` structure population helpers.
        pub use ::stat;
        /// `stat` ABI layout definitions.
        pub use ::stat_abi;
        /// `statfs` ABI layout definitions.
        pub use ::statfs_abi;
        /// Extended attribute (`xattr`) validation helpers.
        pub use ::xattr;
    }

    /// Networking, socket, RDMA, and wireless crates.
    #[cfg(feature = "facade-net")]
    pub mod net {
        /// Packet firewall and filtering helpers.
        pub use ::net_fw;
        /// Socket message header and control-buffer helpers.
        pub use ::net_msg;
        /// Socket option (`getsockopt`/`setsockopt`) helpers.
        pub use ::net_sockopt;
        /// Unix domain socket state and passing helpers.
        pub use ::net_unix;
        /// WireGuard protocol framing helpers.
        pub use ::net_wg;
        /// RDMA core ABI and queue-pair logic.
        pub use ::rdma;
        /// Realtek RTL8126 NIC ring and register logic.
        pub use ::rtl8126;
        /// Socket descriptor state helpers.
        pub use ::socket_desc;
        /// Wireless networking helpers.
        pub use ::wireless;
    }

    /// Scheduler, RT admission, partitioning, and cpufreq crates.
    #[cfg(feature = "facade-sched")]
    pub mod sched {
        /// Asymmetric core scheduling policy crate.
        pub use ::asym_sched;
        /// AMD cpufreq governor/P-state helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::cpufreq_amd;
        /// ARM cpufreq, SCMI, CPPC, AMU, EAS, and Apple DVFS models (`aarch64` only).
        #[cfg(target_arch = "aarch64")]
        pub use ::cpufreq_arm;
        /// Intel cpufreq governor/P-state helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::cpufreq_intel;
        /// RISC-V RPMI mailbox, DT capacity, and Sstc FIE models (`riscv64` only).
        #[cfg(target_arch = "riscv64")]
        pub use ::cpufreq_rv;
        /// Time/resource partition scheduling crate.
        pub use ::partition;
        /// Real-time admission and executor crate.
        pub use ::rt;
        /// Scheduler policy validation helpers.
        pub use ::sched_policy;
        /// Scheduler run-state machine crate.
        pub use ::sched_state;
    }

    /// Security, eBPF, capability, and confinement crates.
    #[cfg(feature = "facade-security")]
    pub mod security {
        /// eBPF verifier, maps, and runtime helpers.
        pub use ::bpf;
        /// eBPF JIT code generation helpers.
        pub use ::bpf_jit;
        /// POSIX capability set arithmetic.
        pub use ::caps;
        /// Core security policy, seccomp, and Landlock helpers.
        pub use ::security;
        /// Security wire encoding helpers.
        pub use ::security_wire;
    }

    /// Device driver protocol and hardware abstraction crates.
    #[cfg(feature = "facade-drivers")]
    pub mod drivers {
        /// `dma-buf` to NVMe peer-to-peer helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::dmabuf_nvme;
        /// Core DRM/KMS mode-setting and GEM helpers.
        pub use ::drm;
        /// AMD DRM driver helpers.
        pub use ::drm_amd;
        /// Intel DRM driver helpers.
        pub use ::drm_intel;
        /// Qualcomm/MSM DRM driver helpers.
        pub use ::drm_msm;
        /// Hotplug bus state machine (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::elysia_hotplug_bus;
        /// Pure-safe hot-swap control plane and uevent framing crate (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::elysia_hotswap_ctrl;
        /// NVIDIA GSP shim interface crate.
        pub use ::elysia_nv_shim;
        /// Clean-room NVIDIA devfs/procfs UABI and ioctl envelope contracts.
        pub use ::elysia_nv_uabi;
        /// Input/HID event queue helpers.
        pub use ::input;
        /// IOMMU translation and domain helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::iommu;
        /// Linux KPI compatibility shims.
        pub use ::linuxkpi;
        /// Media (audio/video) ring buffer helpers.
        pub use ::media;
        /// NVMe driver helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::nvme;
        /// NVMe core command/queue helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::nvme_core;
        /// Platform device helpers.
        pub use ::platform;
        /// TTY line discipline and termios helpers.
        pub use ::tty;
        /// USB/xHCI ring and descriptor helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::usb;
    }

    /// Virtualization and hypervisor crates (`x86_64` only).
    #[cfg(feature = "facade-virt")]
    pub mod virt {
        /// Nested AMD SVM virtualization crate (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::nested_svm;
        /// Paravirtual clock helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::pvclock;
        /// Virtual machine monitor (VMM) helpers (`x86_64` only).
        #[cfg(target_arch = "x86_64")]
        pub use ::vmm;
    }

    /// ZFS storage and ioctl crates.
    #[cfg(feature = "facade-zfs")]
    pub mod zfs {
        /// Core `#![no_std]` ZFS implementation crate.
        pub use ::elysia_zfs;
        /// ZFS ioctl ABI translation crate.
        pub use ::elysia_zfs_ioctl;
    }
}

#[cfg(all(test, not(target_os = "none")))]
mod tests {
    extern crate alloc;

    use alloc::string::ToString;

    use super::*;

    #[test]
    fn crate_constants_match_contract() {
        assert_eq!(ELYSIA_KERNEL_NAME, "elysia");
        assert_eq!(ELYSIA_BOOT_MAGIC, 0x454C_5953_4941_0001);
        assert_eq!(ELYSIA_VERSION.as_tuple(), (0, 1, 0));
        assert_eq!(ELYSIA_VERSION.pre, Some("alpha.2"));
        assert!(ELYSIA_VERSION.is_prerelease());
        assert_eq!(ELYSIA_VERSION.to_string(), "0.1.0-alpha.2");
    }

    #[test]
    fn version_ordering_follows_semver_rules() {
        let alpha1 = ElysiaVersion::new(0, 1, 0, Some("alpha.1"));
        let alpha2 = ElysiaVersion::new(0, 1, 0, Some("alpha.2"));
        let alpha10 = ElysiaVersion::new(0, 1, 0, Some("alpha.10"));
        let beta1 = ElysiaVersion::new(0, 1, 0, Some("beta.1"));
        let release = ElysiaVersion::new(0, 1, 0, None);
        let next = ElysiaVersion::new(0, 2, 0, None);

        assert!(alpha1 < alpha2);
        assert!(alpha2 < alpha10);
        assert!(alpha10 < beta1);
        assert!(beta1 < release);
        assert!(release < next);
        assert!(!release.is_prerelease());
        assert_eq!(release.to_string(), "0.1.0");
    }

    #[test]
    fn target_arch_round_trip_and_geometry() {
        for arch in [TargetArch::X86_64, TargetArch::Aarch64, TargetArch::Riscv64] {
            assert_eq!(TargetArch::from_str_name(arch.as_str()), Some(arch));
            assert_eq!(arch.to_string(), arch.as_str());
            assert_eq!(arch.pointer_width_bits(), 64);
            assert_eq!(arch.page_size_bytes(), 4096);
        }
        assert_eq!(TargetArch::from_str_name("unknown"), None);
    }

    #[test]
    fn security_profiles_expose_expected_invariants() {
        assert_eq!(SecurityProfile::default(), SecurityProfile::Strict);
        assert!(SecurityProfile::Strict.requires_measured_boot());
        assert!(!SecurityProfile::Balanced.requires_measured_boot());
        assert!(SecurityProfile::RtDeterministic.requires_bounded_irq_latency());
        assert!(!SecurityProfile::Performance.requires_bounded_irq_latency());

        for profile in [
            SecurityProfile::Strict,
            SecurityProfile::Balanced,
            SecurityProfile::Performance,
            SecurityProfile::RtDeterministic,
        ] {
            assert!(profile.enforces_wx());
            assert_eq!(profile.to_string(), profile.as_str());
        }
    }

    #[test]
    fn boot_protocol_arch_matrix() {
        assert!(BootProtocol::UefiPhilia093.supports_arch(TargetArch::X86_64));
        assert!(BootProtocol::UefiPhilia093.supports_arch(TargetArch::Aarch64));
        assert!(!BootProtocol::UefiPhilia093.supports_arch(TargetArch::Riscv64));

        assert!(BootProtocol::Pvh.supports_arch(TargetArch::X86_64));
        assert!(!BootProtocol::Pvh.supports_arch(TargetArch::Aarch64));
        assert!(!BootProtocol::Pvh.supports_arch(TargetArch::Riscv64));

        assert!(!BootProtocol::Fdt.supports_arch(TargetArch::X86_64));
        assert!(BootProtocol::Fdt.supports_arch(TargetArch::Aarch64));
        assert!(BootProtocol::Fdt.supports_arch(TargetArch::Riscv64));
    }

    #[test]
    fn kernel_identity_validates_protocol_and_magic() {
        let id = KernelIdentity::new(
            TargetArch::X86_64,
            SecurityProfile::Strict,
            BootProtocol::UefiPhilia093,
        )
        .expect("valid x86_64 UEFI identity");
        assert_eq!(id.name, ELYSIA_KERNEL_NAME);
        assert_eq!(id.version, ELYSIA_VERSION);
        assert_eq!(id.boot_magic, ELYSIA_BOOT_MAGIC);
        assert_eq!(id.validate(), Ok(()));

        let bad_proto = KernelIdentity::new(
            TargetArch::Riscv64,
            SecurityProfile::RtDeterministic,
            BootProtocol::Pvh,
        );
        assert_eq!(
            bad_proto,
            Err(ContractError::IncompatibleBootProtocol {
                arch: TargetArch::Riscv64,
                protocol: BootProtocol::Pvh,
            })
        );
        assert!(bad_proto.unwrap_err().to_string().contains("pvh"));

        let mut bad_magic = id;
        bad_magic.boot_magic = 0;
        assert_eq!(
            bad_magic.validate(),
            Err(ContractError::InvalidBootMagic { found: 0 })
        );
        assert!(
            bad_magic
                .validate()
                .unwrap_err()
                .to_string()
                .contains("magic")
        );
    }

    #[test]
    fn prerelease_length_and_numeric_vs_alpha_ordering() {
        let shorter = ElysiaVersion::new(1, 0, 0, Some("alpha"));
        let longer = ElysiaVersion::new(1, 0, 0, Some("alpha.1"));
        let num = ElysiaVersion::new(1, 0, 0, Some("1"));
        let alpha = ElysiaVersion::new(1, 0, 0, Some("alpha"));
        let alpha_eq = ElysiaVersion::new(1, 0, 0, Some("alpha"));

        assert!(shorter < longer);
        assert!(num < alpha);
        assert_eq!(alpha.cmp(&alpha_eq), Ordering::Equal);
    }
}
