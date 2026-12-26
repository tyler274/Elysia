//! Zero-`kani::assume` bounded model-checking proofs for `storage-proto`.

use crate::StorageProtoError;
use crate::ahci::{AHCI_PRDT_MAX_BYTES, AhciCmdHeader, AhciPrdtEntry, validate_cmd_and_prdt};
use crate::btrfs::{BTRFS_CSUM_TYPE_BLAKE2, BTRFS_MAGIC, BTRFS_SUPER_INFO_SIZE, BtrfsSuperblock};
use crate::uas::{CommandIu, UasTagTable};

#[kani::proof]
fn kani_ahci_prdt_bounds_and_no_overflow() {
    let hdr = AhciCmdHeader {
        opts: kani::any(),
        prdtl: kani::any(),
        prdbc: 0,
        ctba: kani::any(),
        ctba_hi: kani::any(),
        reserved: [0; 4],
    };
    let e0 = AhciPrdtEntry {
        dba: kani::any(),
        dba_hi: kani::any(),
        reserved: 0,
        dbc: kani::any(),
    };
    let e1 = AhciPrdtEntry {
        dba: kani::any(),
        dba_hi: kani::any(),
        reserved: 0,
        dbc: kani::any(),
    };
    if let Ok(total) = validate_cmd_and_prdt(&hdr, &[e0, e1]) {
        assert!(hdr.prdtl == 2);
        assert!(((hdr.ctba as u64) | ((hdr.ctba_hi as u64) << 32)) != 0);
        assert!(e0.base_addr() != 0 && e1.base_addr() != 0);
        assert!((e0.dbc & 0x7FC0_0000) == 0 && (e1.dbc & 0x7FC0_0000) == 0);
        assert!(e0.byte_len() <= AHCI_PRDT_MAX_BYTES && e1.byte_len() <= AHCI_PRDT_MAX_BYTES);
        assert!(total == u64::from(e0.byte_len()) + u64::from(e1.byte_len()));
    }
}

#[kani::proof]
fn kani_uas_tag_table_no_overlap() {
    let t1: u16 = kani::any();
    let t2: u16 = kani::any();
    let mut table = UasTagTable::<4>::new();
    if table.acquire(t1).is_ok() {
        assert!(t1 != 0);
        if t1 == t2 {
            assert!(table.acquire(t2) == Err(StorageProtoError::OverlappedTag));
        }
        assert!(table.release(t1).is_ok());
        assert!(table.active_count() == 0);
    }
}

#[kani::proof]
fn kani_uas_iu_roundtrip_exact() {
    let tag: u16 = kani::any();
    let prio_attr: u8 = kani::any();
    let op: u8 = kani::any();
    if tag != 0 {
        let mut cdb = [0u8; 16];
        cdb[0] = op;
        let iu = CommandIu {
            tag,
            prio_attr,
            lun: [0; 8],
            cdb,
        };
        let wire = iu.encode();
        assert!(CommandIu::decode(&wire) == Ok(iu));
    }
}

#[kani::proof]
fn kani_btrfs_superblock_fail_closed() {
    let mut raw = [0u8; BTRFS_SUPER_INFO_SIZE];
    let magic: u64 = kani::any();
    let sectorsize: u32 = kani::any();
    let nodesize: u32 = kani::any();
    let stripesize: u32 = kani::any();
    let csum_type: u16 = kani::any();
    raw[0x40..0x48].copy_from_slice(&magic.to_le_bytes());
    raw[0x70..0x78].copy_from_slice(&(1024 * 1024u64).to_le_bytes());
    raw[0x88..0x90].copy_from_slice(&1u64.to_le_bytes());
    raw[0x90..0x94].copy_from_slice(&sectorsize.to_le_bytes());
    raw[0x94..0x98].copy_from_slice(&nodesize.to_le_bytes());
    raw[0x9C..0xA0].copy_from_slice(&stripesize.to_le_bytes());
    raw[0xC4..0xC6].copy_from_slice(&csum_type.to_le_bytes());
    if let Ok(sb) = BtrfsSuperblock::parse(&raw) {
        assert!(magic == BTRFS_MAGIC);
        assert!(sb.sectorsize.is_power_of_two() && sb.nodesize.is_power_of_two());
        assert!(sb.csum_type <= BTRFS_CSUM_TYPE_BLAKE2);
        assert!(sb.bytes_used <= sb.total_bytes);
    }
}
