//! Linux `v7.4` `io_uring` `IO_REGBUF_TYPE_DMABUF`, `REQ_DMABUF`, and
//! `nvme-pci` scatter-gather validation constants and codecs.

use core::mem::{align_of, offset_of, size_of};

/// `enum io_uring_regbuf_type::IO_REGBUF_TYPE_EMPTY` (`include/uapi/linux/io_uring.h:813`).
pub const IO_REGBUF_TYPE_EMPTY: u32 = 0;
/// `enum io_uring_regbuf_type::IO_REGBUF_TYPE_UADDR` (`include/uapi/linux/io_uring.h:814`).
pub const IO_REGBUF_TYPE_UADDR: u32 = 1;
/// `enum io_uring_regbuf_type::IO_REGBUF_TYPE_DMABUF` (`include/uapi/linux/io_uring.h:815`).
pub const IO_REGBUF_TYPE_DMABUF: u32 = 2;
/// `enum io_uring_regbuf_type::__IO_REGBUF_TYPE_MAX` (`include/uapi/linux/io_uring.h:817`).
pub const IO_REGBUF_TYPE_MAX: u32 = 3;

/// `IORING_RSRC_REGISTER_SPARSE` (`include/uapi/linux/io_uring.h:777`).
pub const IORING_RSRC_REGISTER_SPARSE: u32 = 1 << 0;
/// `IORING_RSRC_UPDATE_EXTENDED` (`include/uapi/linux/io_uring.h:808`).
pub const IORING_RSRC_UPDATE_EXTENDED: u32 = 1 << 1;

/// Internal `io_uring` buffer flag marking a kernel-mapped buffer slot
/// (`io_uring/rsrc.h:29`).
pub const IO_REGBUF_F_KBUF: u32 = 1 << 0;
/// Internal `io_uring` buffer flag marking a registered `dma-buf` slot
/// (`io_uring/rsrc.h:30`).
pub const IO_REGBUF_F_DMABUF: u32 = 1 << 1;
/// Internal `io_uring` import flag allowing `dma-buf` attachment
/// (`io_uring/rsrc.h:34`, used at `io_uring/rw.c:364`).
pub const IO_REGBUF_IMPORT_ALLOW_DMABUF: u32 = 1 << 1;

/// Bit index for `blk_types.h:__REQ_DMABUF` (`include/linux/blk_types.h:337,390-411,444`;
/// `REQ_OP_BITS = 8` through `__REQ_ATOMIC = 27`, so `__REQ_DMABUF = 28`).
pub const REQ_DMABUF_BIT: u32 = 28;
/// Block request flag `REQ_DMABUF` (`include/linux/blk_types.h:444`).
pub const REQ_DMABUF: u64 = 1u64 << REQ_DMABUF_BIT;

/// NVMe controller minimum page size (`drivers/nvme/host/pci-dmabuf.c:37`).
pub const NVME_CTRL_PAGE_SIZE: u64 = 4096;

/// Exact byte size of Linux `v7.4` `struct io_uring_rsrc_update2`.
pub const IO_URING_RSRC_UPDATE2_SIZE: usize = 32;
/// Exact byte size of Linux `v7.4` `struct io_uring_regbuf_desc`.
pub const IO_URING_REGBUF_DESC_SIZE: usize = 80;

/// Maximum scatter-gather entries accepted in a bounded validation pass.
pub const MAX_SG_ENTRIES: usize = 1024;

/// Error codes aligned with Linux negative errno conventions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmabufError {
    /// `-EPERM` (`-1`): operation forbidden by policy or capability grant.
    Perm,
    /// `-ENOMEM` (`-12`): table or slot capacity exhausted.
    NoMem,
    /// `-EACCES` (`-13`): container or IOMMU access denied.
    Access,
    /// `-EBUSY` (`-16`): resource has active in-flight references.
    Busy,
    /// `-ENODEV` (`-19`): device removed, dead, or quarantined.
    NoDev,
    /// `-EINVAL` (`-22`): malformed descriptor, alignment, or state transition.
    Invalid,
    /// `-ENOSPC` (`-28`): container VRAM quota exceeded.
    NoSpace,
    /// `-EOVERFLOW` (`-75`): integer overflow on size or offset calculation.
    Overflow,
    /// `-EOPNOTSUPP` (`-95`): unsupported transport or configuration.
    OpNotSupp,
    /// `-ECANCELED` (`-125`): mapping invalidated while request pending.
    Canceled,
}

impl DmabufError {
    /// Returns the Linux negative errno value.
    #[must_use]
    pub const fn errno(self) -> i32 {
        match self {
            Self::Perm => -1,
            Self::NoMem => -12,
            Self::Access => -13,
            Self::Busy => -16,
            Self::NoDev => -19,
            Self::Invalid => -22,
            Self::NoSpace => -28,
            Self::Overflow => -75,
            Self::OpNotSupp => -95,
            Self::Canceled => -125,
        }
    }
}

/// Linux `v7.4` `struct io_uring_rsrc_update2` (`include/uapi/linux/io_uring.h:793-800`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoUringRsrcUpdate2 {
    /// Starting resource table slot offset.
    pub offset: u32,
    /// `IORING_RSRC_UPDATE_*` flags (e.g. [`IORING_RSRC_UPDATE_EXTENDED`]).
    pub flags: u32,
    /// Pointer to `struct io_uring_regbuf_desc` array when extended.
    pub data: u64,
    /// Optional pointer to user tag array.
    pub tags: u64,
    /// Number of entries to update.
    pub nr: u32,
    /// Reserved; must be `0`.
    pub resv2: u32,
}

const _: () = {
    assert!(size_of::<IoUringRsrcUpdate2>() == IO_URING_RSRC_UPDATE2_SIZE);
    assert!(align_of::<IoUringRsrcUpdate2>() == 8);
    assert!(offset_of!(IoUringRsrcUpdate2, offset) == 0);
    assert!(offset_of!(IoUringRsrcUpdate2, flags) == 4);
    assert!(offset_of!(IoUringRsrcUpdate2, data) == 8);
    assert!(offset_of!(IoUringRsrcUpdate2, tags) == 16);
    assert!(offset_of!(IoUringRsrcUpdate2, nr) == 24);
    assert!(offset_of!(IoUringRsrcUpdate2, resv2) == 28);
};

/// Linux `v7.4` `struct io_uring_regbuf_desc` (`include/uapi/linux/io_uring.h:820-829`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IoUringRegbufDesc {
    /// Registration type (`IO_REGBUF_TYPE_*`).
    pub reg_type: u32,
    /// Must be `0` in Linux `v7.4`.
    pub flags: u32,
    /// Buffer length in bytes.
    pub size: u64,
    /// Userspace address (must be `0` for `IO_REGBUF_TYPE_DMABUF`).
    pub uaddr: u64,
    /// Exported `dma-buf` file descriptor.
    pub dmabuf_fd: i32,
    /// Target NVMe / block device file descriptor.
    pub target_fd: i32,
    /// Reserved words; must all be zero.
    pub resv: [u64; 6],
}

const _: () = {
    assert!(size_of::<IoUringRegbufDesc>() == IO_URING_REGBUF_DESC_SIZE);
    assert!(align_of::<IoUringRegbufDesc>() == 8);
    assert!(offset_of!(IoUringRegbufDesc, reg_type) == 0);
    assert!(offset_of!(IoUringRegbufDesc, flags) == 4);
    assert!(offset_of!(IoUringRegbufDesc, size) == 8);
    assert!(offset_of!(IoUringRegbufDesc, uaddr) == 16);
    assert!(offset_of!(IoUringRegbufDesc, dmabuf_fd) == 24);
    assert!(offset_of!(IoUringRegbufDesc, target_fd) == 28);
    assert!(offset_of!(IoUringRegbufDesc, resv) == 32);
};

/// Decodes a little-endian 80-byte `io_uring_regbuf_desc` from raw bytes.
pub fn decode_regbuf_desc(raw: &[u8]) -> Result<IoUringRegbufDesc, DmabufError> {
    if raw.len() < IO_URING_REGBUF_DESC_SIZE {
        return Err(DmabufError::Invalid);
    }
    let u32_at = |off: usize| -> u32 {
        u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]])
    };
    let u64_at = |off: usize| -> u64 {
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
    };
    let mut resv = [0u64; 6];
    for (i, slot) in resv.iter_mut().enumerate() {
        *slot = u64_at(32 + i * 8);
    }
    Ok(IoUringRegbufDesc {
        reg_type: u32_at(0),
        flags: u32_at(4),
        size: u64_at(8),
        uaddr: u64_at(16),
        dmabuf_fd: u32_at(24) as i32,
        target_fd: u32_at(28) as i32,
        resv,
    })
}

/// Validates an `io_uring_regbuf_desc` against Linux `v7.4` `io_sqe_buffer_register`
/// and `nvme_dma_buf_io_map` constraints.
///
/// Enforces:
/// - `reg_type == IO_REGBUF_TYPE_DMABUF`
/// - `flags == 0` and all `resv` words `== 0`
/// - `uaddr == 0` (must not mix user VA with `dma-buf` fd)
/// - `dmabuf_fd >= 0` and `target_fd >= 0`
/// - `0 < size <= u32::MAX` and `size % NVME_CTRL_PAGE_SIZE == 0`
///
/// Note: upstream `io_uring/dma-buf.c:29-30` requires `desc->size == 0` on the
/// syscall descriptor and then validates `dmabuf->size` with the same NVMe
/// constraints in `drivers/nvme/host/pci-dmabuf.c:36-38`. In this pure-safe
/// model without VFS fd lookup, callers supply the resolved `dma-buf` byte
/// length in `desc.size`.
pub const fn validate_dmabuf_regbuf_desc(desc: &IoUringRegbufDesc) -> Result<(), DmabufError> {
    if desc.reg_type >= IO_REGBUF_TYPE_MAX {
        return Err(DmabufError::Invalid);
    }
    if desc.flags != 0 {
        return Err(DmabufError::Invalid);
    }
    let mut i = 0;
    while i < 6 {
        if desc.resv[i] != 0 {
            return Err(DmabufError::Invalid);
        }
        i += 1;
    }
    if desc.reg_type != IO_REGBUF_TYPE_DMABUF {
        return Err(DmabufError::Invalid);
    }
    if desc.uaddr != 0 || desc.dmabuf_fd < 0 || desc.target_fd < 0 {
        return Err(DmabufError::Invalid);
    }
    if desc.size == 0
        || desc.size > (u32::MAX as u64)
        || !desc.size.is_multiple_of(NVME_CTRL_PAGE_SIZE)
    {
        return Err(DmabufError::Invalid);
    }
    Ok(())
}

/// DMA transfer direction matching Linux `enum dma_data_direction`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDirection {
    /// Device reads from buffer (`DMA_TO_DEVICE`).
    ToDevice = 1,
    /// Device writes to buffer (`DMA_FROM_DEVICE`).
    FromDevice = 2,
    /// Both read and write (`DMA_BIDIRECTIONAL`).
    Bidirectional = 3,
}

/// One DMA scatter-gather segment produced by `dma_buf_map_attachment`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SgEntry {
    /// Device-visible DMA bus address (must be 4 KiB-aligned).
    pub dma_addr: u64,
    /// Segment length in bytes (must be non-zero and 4 KiB-aligned).
    pub len: u64,
}

/// Validates a scatter-gather table for `nvme-pci` `dma-buf` I/O mapping
/// (`drivers/nvme/host/pci-dmabuf.c:54-60`).
///
/// Rejects empty tables, oversized tables (`> MAX_SG_ENTRIES`), zero/unaligned
/// segments, address-range overflow, and total byte mismatch against `expected_size`.
pub const fn validate_sg_table(entries: &[SgEntry], expected_size: u64) -> Result<(), DmabufError> {
    if entries.is_empty() || entries.len() > MAX_SG_ENTRIES {
        return Err(DmabufError::Invalid);
    }
    if expected_size == 0
        || expected_size > (u32::MAX as u64)
        || !expected_size.is_multiple_of(NVME_CTRL_PAGE_SIZE)
    {
        return Err(DmabufError::Invalid);
    }
    let mut total: u64 = 0;
    let mut i = 0;
    while i < entries.len() {
        let seg = entries[i];
        if seg.len == 0
            || !seg.len.is_multiple_of(NVME_CTRL_PAGE_SIZE)
            || !seg.dma_addr.is_multiple_of(NVME_CTRL_PAGE_SIZE)
        {
            return Err(DmabufError::Invalid);
        }
        if seg.dma_addr.checked_add(seg.len).is_none() {
            return Err(DmabufError::Overflow);
        }
        let Some(next) = total.checked_add(seg.len) else {
            return Err(DmabufError::Overflow);
        };
        total = next;
        i += 1;
    }
    if total != expected_size {
        return Err(DmabufError::Invalid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regbuf_desc_decode_and_strict_validation() {
        let mut raw = [0u8; IO_URING_REGBUF_DESC_SIZE];
        raw[0..4].copy_from_slice(&IO_REGBUF_TYPE_DMABUF.to_le_bytes());
        raw[8..16].copy_from_slice(&(8192u64).to_le_bytes());
        raw[24..28].copy_from_slice(&5i32.to_le_bytes());
        raw[28..32].copy_from_slice(&6i32.to_le_bytes());

        let desc = decode_regbuf_desc(&raw).unwrap();
        assert_eq!(validate_dmabuf_regbuf_desc(&desc), Ok(()));

        // Non-zero flags must fail closed.
        let mut bad_flags = desc;
        bad_flags.flags = 1;
        assert_eq!(
            validate_dmabuf_regbuf_desc(&bad_flags),
            Err(DmabufError::Invalid)
        );

        // Non-zero reserved word must fail closed.
        let mut bad_resv = desc;
        bad_resv.resv[5] = 1;
        assert_eq!(
            validate_dmabuf_regbuf_desc(&bad_resv),
            Err(DmabufError::Invalid)
        );

        // Unaligned size or negative fd must fail closed.
        let mut bad_size = desc;
        bad_size.size = 5000;
        assert_eq!(
            validate_dmabuf_regbuf_desc(&bad_size),
            Err(DmabufError::Invalid)
        );

        let mut bad_fd = desc;
        bad_fd.dmabuf_fd = -1;
        assert_eq!(
            validate_dmabuf_regbuf_desc(&bad_fd),
            Err(DmabufError::Invalid)
        );
    }

    #[test]
    fn sg_table_validates_alignment_total_and_overflow() {
        let ok = [
            SgEntry {
                dma_addr: 0x1000_0000,
                len: 4096,
            },
            SgEntry {
                dma_addr: 0x2000_0000,
                len: 8192,
            },
        ];
        assert_eq!(validate_sg_table(&ok, 12_288), Ok(()));
        assert_eq!(validate_sg_table(&ok, 8192), Err(DmabufError::Invalid));

        let ov = [SgEntry {
            dma_addr: u64::MAX - 4095,
            len: 4096,
        }];
        assert_eq!(validate_sg_table(&ov, 4096), Err(DmabufError::Overflow));
    }

    #[test]
    fn linux_v7_4_uapi_constants_and_layout_parity() {
        // include/uapi/linux/io_uring.h:777,808,812-818
        assert_eq!(IORING_RSRC_REGISTER_SPARSE, 1 << 0);
        assert_eq!(IORING_RSRC_UPDATE_EXTENDED, 1 << 1);
        assert_eq!(IORING_RSRC_REGISTER_SPARSE & IORING_RSRC_UPDATE_EXTENDED, 0);
        assert_eq!(IO_REGBUF_TYPE_EMPTY, 0);
        assert_eq!(IO_REGBUF_TYPE_UADDR, 1);
        assert_eq!(IO_REGBUF_TYPE_DMABUF, 2);
        assert_eq!(IO_REGBUF_TYPE_MAX, 3);

        // io_uring/rsrc.h:29-34
        assert_eq!(IO_REGBUF_F_KBUF, 1 << 0);
        assert_eq!(IO_REGBUF_F_DMABUF, 1 << 1);
        assert_eq!(IO_REGBUF_F_KBUF & IO_REGBUF_F_DMABUF, 0);
        assert_eq!(IO_REGBUF_IMPORT_ALLOW_DMABUF, 1 << 1);

        // include/linux/blk_types.h:337,390-411,444
        assert_eq!(REQ_DMABUF_BIT, 28);
        assert_eq!(REQ_DMABUF, 1u64 << 28);

        // include/uapi/linux/io_uring.h:793-800
        assert_eq!(size_of::<IoUringRsrcUpdate2>(), 32);
        assert_eq!(align_of::<IoUringRsrcUpdate2>(), 8);
        assert_eq!(offset_of!(IoUringRsrcUpdate2, offset), 0);
        assert_eq!(offset_of!(IoUringRsrcUpdate2, flags), 4);
        assert_eq!(offset_of!(IoUringRsrcUpdate2, data), 8);
        assert_eq!(offset_of!(IoUringRsrcUpdate2, tags), 16);
        assert_eq!(offset_of!(IoUringRsrcUpdate2, nr), 24);
        assert_eq!(offset_of!(IoUringRsrcUpdate2, resv2), 28);

        // include/uapi/linux/io_uring.h:820-829
        assert_eq!(size_of::<IoUringRegbufDesc>(), 80);
        assert_eq!(align_of::<IoUringRegbufDesc>(), 8);
        assert_eq!(offset_of!(IoUringRegbufDesc, reg_type), 0);
        assert_eq!(offset_of!(IoUringRegbufDesc, flags), 4);
        assert_eq!(offset_of!(IoUringRegbufDesc, size), 8);
        assert_eq!(offset_of!(IoUringRegbufDesc, uaddr), 16);
        assert_eq!(offset_of!(IoUringRegbufDesc, dmabuf_fd), 24);
        assert_eq!(offset_of!(IoUringRegbufDesc, target_fd), 28);
        assert_eq!(offset_of!(IoUringRegbufDesc, resv), 32);

        // Reject deprecated draft flags or wrong IO_REGBUF_TYPE_EMPTY/UADDR.
        let mut wrong_type = IoUringRegbufDesc {
            reg_type: IO_REGBUF_TYPE_UADDR,
            flags: 0,
            size: NVME_CTRL_PAGE_SIZE,
            uaddr: 0,
            dmabuf_fd: 3,
            target_fd: 4,
            resv: [0; 6],
        };
        assert_eq!(
            validate_dmabuf_regbuf_desc(&wrong_type),
            Err(DmabufError::Invalid)
        );
        wrong_type.reg_type = IO_REGBUF_TYPE_MAX;
        assert_eq!(
            validate_dmabuf_regbuf_desc(&wrong_type),
            Err(DmabufError::Invalid)
        );
    }

    #[test]
    fn pci_acs_constants_match_linux_v7_4() {
        use crate::acs_iommu::{
            PCI_ACS_CAP, PCI_ACS_CR, PCI_ACS_CTRL, PCI_ACS_DT, PCI_ACS_EC, PCI_ACS_RR, PCI_ACS_SV,
            PCI_ACS_TB, PCI_ACS_UF, PCI_EXT_CAP_ID_ACS,
        };
        // include/uapi/linux/pci_regs.h:738,1018-1028
        assert_eq!(PCI_EXT_CAP_ID_ACS, 0x000D);
        assert_eq!(PCI_ACS_CAP, 0x04);
        assert_eq!(PCI_ACS_CTRL, 0x06);
        assert_eq!(PCI_ACS_SV, 0x0001);
        assert_eq!(PCI_ACS_TB, 0x0002);
        assert_eq!(PCI_ACS_RR, 0x0004);
        assert_eq!(PCI_ACS_CR, 0x0008);
        assert_eq!(PCI_ACS_UF, 0x0010);
        assert_eq!(PCI_ACS_EC, 0x0020);
        assert_eq!(PCI_ACS_DT, 0x0040);
    }
}
