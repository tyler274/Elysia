//! AHCI HBA register offsets, command header, PRDT, and Register H2D FIS
//! codecs aligned with Linux `v7.4` `drivers/ata/ahci.h`.

use crate::StorageProtoError;
use core::mem::{offset_of, size_of};

/// `HOST_CAP` (host capabilities).
pub const HOST_CAP: usize = 0x00;
/// `HOST_CTL` (global host control).
pub const HOST_CTL: usize = 0x04;
/// `HOST_IRQ_STAT` (interrupt status).
pub const HOST_IRQ_STAT: usize = 0x08;
/// `HOST_PORTS_IMPL` (bitmap of implemented ports).
pub const HOST_PORTS_IMPL: usize = 0x0C;
/// `HOST_CAP2` (extended host capabilities).
pub const HOST_CAP2: usize = 0x24;

/// `HOST_CAP_NCQ`: Native Command Queueing support.
pub const HOST_CAP_NCQ: u32 = 1 << 30;
/// `HOST_CAP_64`: 64-bit DMA support.
pub const HOST_CAP_64: u32 = 1 << 31;

/// `PORT_LST_ADDR`: command list DMA address low.
pub const PORT_LST_ADDR: usize = 0x00;
/// `PORT_LST_ADDR_HI`: command list DMA address high.
pub const PORT_LST_ADDR_HI: usize = 0x04;
/// `PORT_FIS_ADDR`: received FIS buffer DMA address low.
pub const PORT_FIS_ADDR: usize = 0x08;
/// `PORT_FIS_ADDR_HI`: received FIS buffer DMA address high.
pub const PORT_FIS_ADDR_HI: usize = 0x0C;
/// `PORT_IRQ_STAT`: port interrupt status.
pub const PORT_IRQ_STAT: usize = 0x10;
/// `PORT_CMD`: port command and status.
pub const PORT_CMD: usize = 0x18;
/// `PORT_TFDATA`: taskfile data.
pub const PORT_TFDATA: usize = 0x20;
/// `PORT_SIG`: device taskfile signature.
pub const PORT_SIG: usize = 0x24;
/// `PORT_SCR_STAT`: SATA PHY SStatus.
pub const PORT_SCR_STAT: usize = 0x28;
/// `PORT_CMD_ISSUE`: command issue bitmask.
pub const PORT_CMD_ISSUE: usize = 0x38;

/// Maximum AHCI command slots per port.
pub const AHCI_MAX_CMDS: usize = 32;
/// Maximum byte count per PRDT entry (`4 MiB`, stored as `dbc = len - 1`).
pub const AHCI_PRDT_MAX_BYTES: u32 = 4 * 1024 * 1024;
/// Register Host-to-Device FIS type ID.
pub const FIS_TYPE_REG_H2D: u8 = 0x27;

/// AHCI Command Header (`32` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AhciCmdHeader {
    /// Flags (`cfl` in bits `0..=4`, `W` bit `6`, `P` bit `7`, `C` bit `10`).
    pub opts: u16,
    /// Number of PRDT entries (`prdtl`).
    pub prdtl: u16,
    /// Physical region descriptor byte count transferred (`prdbc`).
    pub prdbc: u32,
    /// Command Table base address low (`128`-byte aligned).
    pub ctba: u32,
    /// Command Table base address high.
    pub ctba_hi: u32,
    /// Reserved words.
    pub reserved: [u32; 4],
}

/// AHCI Physical Region Descriptor Table entry (`16` bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AhciPrdtEntry {
    /// Data base address low (word-aligned: bit `0` must be `0`).
    pub dba: u32,
    /// Data base address high.
    pub dba_hi: u32,
    /// Reserved.
    pub reserved: u32,
    /// Byte count minus one in bits `0..=21` (`dbc`), interrupt-on-completion bit `31`.
    pub dbc: u32,
}

const _: () = {
    assert!(size_of::<AhciCmdHeader>() == 32);
    assert!(offset_of!(AhciCmdHeader, ctba) == 8);
    assert!(size_of::<AhciPrdtEntry>() == 16);
    assert!(offset_of!(AhciPrdtEntry, dbc) == 12);
};

impl AhciPrdtEntry {
    /// Returns the encoded transfer byte count (`(dbc & 0x3F_FFFF) + 1`).
    #[must_use]
    pub const fn byte_len(self) -> u32 {
        (self.dbc & 0x003F_FFFF) + 1
    }

    /// Returns the 64-bit DMA base address.
    #[must_use]
    pub const fn base_addr(self) -> u64 {
        (self.dba as u64) | ((self.dba_hi as u64) << 32)
    }
}

/// Validates an AHCI command header and its PRDT entries, returning the total
/// DMA byte length without overflow.
pub const fn validate_cmd_and_prdt(
    hdr: &AhciCmdHeader,
    prdt: &[AhciPrdtEntry],
) -> Result<u64, StorageProtoError> {
    let cfl = hdr.opts & 0x1F;
    if cfl < 2 || cfl > 16 {
        return Err(StorageProtoError::InvalidGeometry);
    }
    let ctba = (hdr.ctba as u64) | ((hdr.ctba_hi as u64) << 32);
    if ctba == 0 || !ctba.is_multiple_of(128) {
        return Err(StorageProtoError::InvalidGeometry);
    }
    if (hdr.prdtl as usize) != prdt.len() {
        return Err(StorageProtoError::InvalidGeometry);
    }
    let mut total: u64 = 0;
    let mut i = 0;
    while i < prdt.len() {
        let e = prdt[i];
        // AHCI §4.2.3.3: DBA bit 0 must be 0 (word-aligned); DBC bit 0 must be 1
        // (even byte count); reserved DBC bits 30:22 must be zero; DMA base non-zero.
        if e.base_addr() == 0
            || (e.dba & 1) != 0
            || (e.dbc & 1) == 0
            || (e.dbc & 0x7FC0_0000) != 0
        {
            return Err(StorageProtoError::InvalidGeometry);
        }
        let len = e.byte_len();
        if len > AHCI_PRDT_MAX_BYTES {
            return Err(StorageProtoError::InvalidGeometry);
        }
        if e.base_addr().checked_add(len as u64).is_none() {
            return Err(StorageProtoError::Overflow);
        }
        let Some(next) = total.checked_add(len as u64) else {
            return Err(StorageProtoError::Overflow);
        };
        total = next;
        i += 1;
    }
    Ok(total)
}

/// Encodes a 20-byte SATA Register Host-to-Device FIS (`FIS_TYPE_REG_H2D`).
#[must_use]
pub const fn encode_fis_reg_h2d(cmd: u8, lba48: u64, sector_count: u16, device: u8) -> [u8; 20] {
    let mut fis = [0u8; 20];
    fis[0] = FIS_TYPE_REG_H2D;
    fis[1] = 0x80; // Command bit (C=1).
    fis[2] = cmd;
    fis[4] = (lba48 & 0xFF) as u8;
    fis[5] = ((lba48 >> 8) & 0xFF) as u8;
    fis[6] = ((lba48 >> 16) & 0xFF) as u8;
    fis[7] = device;
    fis[8] = ((lba48 >> 24) & 0xFF) as u8;
    fis[9] = ((lba48 >> 32) & 0xFF) as u8;
    fis[10] = ((lba48 >> 40) & 0xFF) as u8;
    fis[12] = (sector_count & 0xFF) as u8;
    fis[13] = ((sector_count >> 8) & 0xFF) as u8;
    fis
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ahci_prdt_validation_and_fis_encoding() {
        let hdr = AhciCmdHeader {
            opts: 5, // 20-byte H2D FIS = 5 DWORDs.
            prdtl: 2,
            prdbc: 0,
            ctba: 0x1000,
            ctba_hi: 0,
            reserved: [0; 4],
        };
        let prdt = [
            AhciPrdtEntry {
                dba: 0x2000_0000,
                dba_hi: 0,
                reserved: 0,
                dbc: 4096 - 1,
            },
            AhciPrdtEntry {
                dba: 0x2000_1000,
                dba_hi: 0,
                reserved: 0,
                dbc: 8192 - 1,
            },
        ];
        assert_eq!(validate_cmd_and_prdt(&hdr, &prdt), Ok(12_288));

        let bad_align = [AhciPrdtEntry {
            dba: 0x2001,
            dba_hi: 0,
            reserved: 0,
            dbc: 511,
        }];
        let bad_hdr = AhciCmdHeader { prdtl: 1, ..hdr };
        assert_eq!(
            validate_cmd_and_prdt(&bad_hdr, &bad_align),
            Err(StorageProtoError::InvalidGeometry)
        );

        let fis = encode_fis_reg_h2d(0x25, 0x0012_3456_789A, 8, 0x40);
        assert_eq!(fis[0], FIS_TYPE_REG_H2D);
        assert_eq!(fis[1], 0x80);
        assert_eq!(fis[2], 0x25);
        assert_eq!(fis[4], 0x9A);
        assert_eq!(fis[9], 0x12);
        assert_eq!(fis[10], 0x00);
        assert_eq!(fis[12], 8);
    }
}
