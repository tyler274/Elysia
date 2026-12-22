//! Firecracker / Xen PVH `hvm_start_info` boot protocol parser.
//!
//! Reference: Xen `include/public/arch-x86/hvm/start_info.h` and Firecracker's
//! `linux-loader` PVH direct ELF boot contract. All wire decoding is delegated
//! to the pure-safe `#![forbid(unsafe_code)]` [`elysia_fw_tables::pvh`] module.

#![deny(clippy::undocumented_unsafe_blocks)]

use elysia_fw_tables::pvh::{
    ELYSIA_BOOT_KEY_HANDOFF_LEN, HVM_MEMMAP_ENTRY_LEN, HVM_MODLIST_ENTRY_LEN, HVM_START_INFO_LEN,
    parse_boot_key_handoff, parse_hvm_start_info, parse_memmap_entry, parse_modlist_entry,
};
pub use elysia_fw_tables::pvh::{ElysiaBootKeyHandoff, HVM_MEMMAP_TYPE_RAM, HvmMemmapEntry};
use elysia_lib::error::{KernelError, Result};
use elysia_lib::sync::early_init::{EarlyInitCell, TakeOnceCell};
use elysia_ostd::mmio::MmioRegion;

/// Optional `HvmStartInfo::flags` bit set when handed off from Elysia's UEFI EFI-stub (`elysia-uefi`).
pub const ELYSIA_BOOT_FLAG_UEFI: u32 = 1 << 0;

/// Optional `HvmStartInfo::flags` bit indicating `modlist[0]` carries a `ElysiaBootKeyHandoff`.
pub const ELYSIA_BOOT_FLAG_BOOT_KEY: u32 = 1 << 1;

/// Optional `HvmStartInfo::flags` bit indicating a 64-byte PhiLia093 v1 handoff
/// record (`PL093HND`) is carried in the PVH modlist.
pub const ELYSIA_BOOT_FLAG_PHILIA_HANDOFF: u32 = 1 << 2;

/// Exact byte length of the serialized PhiLia093 v1 EFI Configuration Table.
pub const PHILIA_HANDOFF_LEN: usize = 64;

/// Maximum number of PVH memory-map entries copied during early boot.
pub const MAX_MEMMAP_ENTRIES: usize = 128;

/// Maximum kernel command-line length copied during early boot.
pub const MAX_CMDLINE_LEN: usize = 2048;

/// Upper bound of the early bootstrap 4 GiB identity mapping (`start.S` `PML4[0]`).
const EARLY_IDENTITY_LIMIT: usize = 0x1_0000_0000;

const _: () = {
    assert!(HVM_START_INFO_LEN == 56);
    assert!(HVM_MEMMAP_ENTRY_LEN == 24);
    assert!(HVM_MODLIST_ENTRY_LEN == 32);
    assert!(ELYSIA_BOOT_KEY_HANDOFF_LEN == 64);
};

/// Parsed, higher-half-resident snapshot of PVH boot metadata.
///
/// Copying out of low physical memory before dropping the identity map guarantees
/// that command-line and memory-map metadata remain safely accessible once `CR3`
/// switches onto the higher-half kernel page tables.
pub struct PvhBootInfo {
    pub version: u32,
    pub flags: u32,
    pub rsdp_paddr: u64,
    pub start_info_paddr: usize,
    pub memmap_paddr: usize,
    pub cmdline_paddr: usize,
    memmap: [HvmMemmapEntry; MAX_MEMMAP_ENTRIES],
    memmap_len: usize,
    cmdline: [u8; MAX_CMDLINE_LEN],
    cmdline_len: usize,
}

impl PvhBootInfo {
    const fn empty() -> Self {
        Self {
            version: 0,
            flags: 0,
            rsdp_paddr: 0,
            start_info_paddr: 0,
            memmap_paddr: 0,
            cmdline_paddr: 0,
            memmap: [HvmMemmapEntry {
                addr: 0,
                size: 0,
                entry_type: 0,
                reserved: 0,
            }; MAX_MEMMAP_ENTRIES],
            memmap_len: 0,
            cmdline: [0; MAX_CMDLINE_LEN],
            cmdline_len: 0,
        }
    }

    pub fn memmap_entries(&self) -> &[HvmMemmapEntry] {
        &self.memmap[..self.memmap_len]
    }

    pub fn cmdline_str(&self) -> &str {
        core::str::from_utf8(&self.cmdline[..self.cmdline_len]).unwrap_or("")
    }

    pub fn cmdline_bytes_len(&self) -> usize {
        self.cmdline_len
    }

    pub fn is_uefi_boot(&self) -> bool {
        (self.flags & ELYSIA_BOOT_FLAG_UEFI) != 0
    }
}

static PVH_INFO: EarlyInitCell<PvhBootInfo> = EarlyInitCell::new();
static BOOT_KEY_HANDOFF: TakeOnceCell<ElysiaBootKeyHandoff> = TakeOnceCell::new();
static PHILIA_HANDOFF_RAW: TakeOnceCell<[u8; PHILIA_HANDOFF_LEN]> = TakeOnceCell::new();

#[inline]
fn range_in_early_identity(pa: usize, len: usize) -> bool {
    pa != 0
        && len > 0
        && pa
            .checked_add(len)
            .is_some_and(|end| end <= EARLY_IDENTITY_LIMIT)
}

#[inline]
fn read_phys_bytes(mem: &MmioRegion, pa: usize, dst: &mut [u8]) -> bool {
    range_in_early_identity(pa, dst.len()) && mem.read_bytes(pa, dst).is_ok()
}

/// Parses `hvm_start_info` at physical address `pvh_start_info_pa` while the
/// early 4 GiB identity mapping is still active, storing a higher-half copy in
/// `PVH_INFO`.
///
/// # Safety
/// Must be called once during early single-core boot while `[0, 4 GiB)` is
/// identity-mapped.
pub unsafe fn parse_and_store(pvh_start_info_pa: usize) -> Result<&'static PvhBootInfo> {
    // SAFETY: Caller guarantees `[0, EARLY_IDENTITY_LIMIT)` is identity-mapped
    // during single-core early boot; `read_phys_bytes` rejects `pa == 0` and
    // delegates checked volatile loads/wipes to `MmioRegion`.
    let mem = unsafe {
        MmioRegion::from_ptr(
            core::ptr::with_exposed_provenance_mut(0),
            EARLY_IDENTITY_LIMIT,
        )
    };
    let mut info_buf = [0u8; HVM_START_INFO_LEN];
    if !read_phys_bytes(&mem, pvh_start_info_pa, &mut info_buf) {
        return Err(KernelError::InvalidValue);
    }

    let raw_info = parse_hvm_start_info(&info_buf).map_err(|_| KernelError::InvalidValue)?;

    let mut parsed = PvhBootInfo::empty();
    parsed.version = raw_info.version;
    parsed.flags = raw_info.flags;
    parsed.rsdp_paddr = raw_info.rsdp_paddr;
    parsed.start_info_paddr = pvh_start_info_pa;

    // Copy memory map table if version >= 1 and memmap_paddr is present.
    if raw_info.version >= 1
        && raw_info.memmap_paddr != 0
        && raw_info.memmap_entries > 0
        && let Ok(memmap_pa) = usize::try_from(raw_info.memmap_paddr)
    {
        parsed.memmap_paddr = memmap_pa;
        let count = (raw_info.memmap_entries as usize).min(MAX_MEMMAP_ENTRIES);
        let mut entry_buf = [0u8; HVM_MEMMAP_ENTRY_LEN];
        let mut written = 0usize;
        for (i, slot) in parsed.memmap.iter_mut().enumerate().take(count) {
            let Some(off) = i.checked_mul(HVM_MEMMAP_ENTRY_LEN) else {
                break;
            };
            let Some(entry_pa) = memmap_pa.checked_add(off) else {
                break;
            };
            if !read_phys_bytes(&mem, entry_pa, &mut entry_buf) {
                break;
            }
            let Ok(entry) = parse_memmap_entry(&entry_buf) else {
                break;
            };
            *slot = entry;
            written += 1;
        }
        parsed.memmap_len = written;
    }

    // Copy NUL-terminated kernel command line if present.
    if raw_info.cmdline_paddr != 0
        && let Ok(cmdline_pa) = usize::try_from(raw_info.cmdline_paddr)
    {
        parsed.cmdline_paddr = cmdline_pa;
        let mut len = 0usize;
        let mut byte = [0u8; 1];
        while len < MAX_CMDLINE_LEN {
            let Some(addr) = cmdline_pa.checked_add(len) else {
                break;
            };
            if !read_phys_bytes(&mem, addr, &mut byte) || byte[0] == 0 {
                break;
            }
            parsed.cmdline[len] = byte[0];
            len += 1;
        }
        parsed.cmdline_len = len;
    }

    // Copy and immediately wipe any early-boot TPM2 key handoff before dropping identity map.
    if (raw_info.flags & ELYSIA_BOOT_FLAG_BOOT_KEY) != 0
        && raw_info.nr_modules >= 1
        && raw_info.modlist_paddr != 0
        && let Ok(modlist_pa) = usize::try_from(raw_info.modlist_paddr)
    {
        let mut mod_buf = [0u8; HVM_MODLIST_ENTRY_LEN];
        if read_phys_bytes(&mem, modlist_pa, &mut mod_buf)
            && let Ok(mod_entry) = parse_modlist_entry(&mod_buf)
            && mod_entry.paddr != 0
            && mod_entry.size >= ELYSIA_BOOT_KEY_HANDOFF_LEN as u64
            && let Ok(key_pa) = usize::try_from(mod_entry.paddr)
        {
            let mut key_buf = [0u8; ELYSIA_BOOT_KEY_HANDOFF_LEN];
            if read_phys_bytes(&mem, key_pa, &mut key_buf)
                && let Ok(handoff) = parse_boot_key_handoff(&key_buf)
            {
                let _ = mem.zero_bytes(key_pa, ELYSIA_BOOT_KEY_HANDOFF_LEN);
                let _ = BOOT_KEY_HANDOFF.try_init(handoff);
            }
        }
    }

    // Copy any 64-byte PhiLia093 v1 EFI Configuration Table handoff (`PL093HND`).
    if (raw_info.flags & ELYSIA_BOOT_FLAG_PHILIA_HANDOFF) != 0
        && raw_info.nr_modules >= 1
        && raw_info.modlist_paddr != 0
        && let Ok(modlist_pa) = usize::try_from(raw_info.modlist_paddr)
    {
        let scan = raw_info.nr_modules.min(4) as usize;
        for idx in 0..scan {
            let Some(entry_pa) = modlist_pa.checked_add(idx * HVM_MODLIST_ENTRY_LEN) else {
                break;
            };
            let mut mod_buf = [0u8; HVM_MODLIST_ENTRY_LEN];
            if !read_phys_bytes(&mem, entry_pa, &mut mod_buf) {
                break;
            }
            let Ok(mod_entry) = parse_modlist_entry(&mod_buf) else {
                continue;
            };
            if mod_entry.paddr == 0 || mod_entry.size < PHILIA_HANDOFF_LEN as u64 {
                continue;
            }
            let Ok(tbl_pa) = usize::try_from(mod_entry.paddr) else {
                continue;
            };
            let mut tbl_buf = [0u8; PHILIA_HANDOFF_LEN];
            if read_phys_bytes(&mem, tbl_pa, &mut tbl_buf) && &tbl_buf[0..8] == b"PL093HND" {
                let _ = PHILIA_HANDOFF_RAW.try_init(tbl_buf);
                break;
            }
        }
    }

    let _ = PVH_INFO.try_init(parsed);
    PVH_INFO.get().ok_or(KernelError::InvalidValue)
}

/// Returns the parsed kernel command line, if PVH boot info was initialized.
pub fn get_cmdline() -> Option<&'static str> {
    PVH_INFO.get().map(PvhBootInfo::cmdline_str)
}

/// Returns the parsed PVH physical memory map entries, if PVH boot info was initialized.
pub fn memmap_entries() -> &'static [HvmMemmapEntry] {
    PVH_INFO.get().map_or(&[], PvhBootInfo::memmap_entries)
}

/// Returns `true` when Elysia was booted via the UEFI EFI-stub (`elysia-uefi`).
pub fn is_uefi_boot() -> bool {
    PVH_INFO.get().is_some_and(PvhBootInfo::is_uefi_boot)
}

/// Consumes and returns the raw 64-byte PhiLia093 v1 handoff table if present.
pub fn take_philia_handoff() -> Option<[u8; PHILIA_HANDOFF_LEN]> {
    PHILIA_HANDOFF_RAW.take()
}

/// Consumes and zeroizes the single-use early-boot TPM2 key handoff record, if present.
pub fn take_boot_key() -> Option<ElysiaBootKeyHandoff> {
    BOOT_KEY_HANDOFF.take_zeroed()
}
