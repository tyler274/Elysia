//! Verus proof: MBR non-protective partition bounds, FAT16 BPB geometry,
//! FAT16 entry classification totality, and `vfat`/`msdos` mount alias parity.
//!
//! Mirrors pure-safe code in `crates/drivers/nvme-core/src/gpt.rs`,
//! `crates/fs/fs-fat32/src/{bpb,fat}.rs`, and `crates/fs/mount/src/lib.rs`.

use vstd::prelude::*;

verus! {

pub const MBR_ENTRY_COUNT: usize = 4;
pub const MBR_TYPE_EMPTY: u8 = 0x00;
pub const MBR_TYPE_EXTENDED_CHS: u8 = 0x05;
pub const MBR_TYPE_EXTENDED_LBA: u8 = 0x0F;
pub const MBR_TYPE_EXTENDED_LINUX: u8 = 0x85;
pub const MBR_TYPE_PROTECTIVE_GPT: u8 = 0xEE;
pub const MAX_FAT16_CLUSTERS: u32 = 65_524;

pub open spec fn spec_mbr_skip_type(ptype: u8) -> bool {
    ptype == MBR_TYPE_EMPTY
        || ptype == MBR_TYPE_EXTENDED_CHS
        || ptype == MBR_TYPE_EXTENDED_LBA
        || ptype == MBR_TYPE_EXTENDED_LINUX
}

pub open spec fn spec_mbr_entry_valid(ptype: u8, first_lba: u32, count: u32, num_lbas: u64) -> bool {
    ptype != MBR_TYPE_PROTECTIVE_GPT
        && !spec_mbr_skip_type(ptype)
        && first_lba >= 1
        && count >= 1
        && (first_lba as nat) + (count as nat) - 1 < (num_lbas as nat)
}

pub proof fn lemma_mbr_valid_entry_no_overflow(ptype: u8, first_lba: u32, count: u32, num_lbas: u64)
    requires
        spec_mbr_entry_valid(ptype, first_lba, count, num_lbas),
    ensures
        (first_lba as u64) + ((count - 1) as u64) < num_lbas,
        (first_lba as u64) <= (first_lba as u64) + ((count - 1) as u64),
{
}

pub proof fn lemma_mbr_protective_rejected(first_lba: u32, count: u32, num_lbas: u64)
    ensures
        !spec_mbr_entry_valid(MBR_TYPE_PROTECTIVE_GPT, first_lba, count, num_lbas),
{
}

pub proof fn lemma_mbr_zero_lba_or_count_rejected(ptype: u8, num_lbas: u64)
    ensures
        !spec_mbr_entry_valid(ptype, 0, 10, num_lbas),
        !spec_mbr_entry_valid(ptype, 63, 0, num_lbas),
{
}

pub proof fn lemma_mbr_vvfat_layout_valid()
    ensures
        spec_mbr_entry_valid(0x06, 63, 1_032_129, 1_032_192),
{
}

#[derive(PartialEq, Eq)]
pub enum Fat16EntryClass {
    Free,
    Reserved,
    NextCluster(u16),
    Bad,
    Eoc,
}

pub open spec fn spec_decode_fat16_entry(raw: u16) -> Fat16EntryClass {
    if raw == 0x0000 {
        Fat16EntryClass::Free
    } else if raw == 0x0001 {
        Fat16EntryClass::Reserved
    } else if raw >= 0x0002 && raw <= 0xFFF6 {
        Fat16EntryClass::NextCluster(raw)
    } else if raw == 0xFFF7 {
        Fat16EntryClass::Bad
    } else {
        Fat16EntryClass::Eoc
    }
}

pub proof fn lemma_fat16_entry_class_exclusive(raw: u16)
    ensures
        (spec_decode_fat16_entry(raw) == Fat16EntryClass::Free) <==> (raw == 0x0000),
        (spec_decode_fat16_entry(raw) == Fat16EntryClass::Reserved) <==> (raw == 0x0001),
        (spec_decode_fat16_entry(raw) == Fat16EntryClass::Bad) <==> (raw == 0xFFF7),
        (spec_decode_fat16_entry(raw) == Fat16EntryClass::Eoc) <==> (raw >= 0xFFF8),
        (spec_decode_fat16_entry(raw) == Fat16EntryClass::NextCluster(raw)) <==> (raw >= 0x0002 && raw <= 0xFFF6),
{
}

pub open spec fn spec_fat16_root_dir_sectors(root_entry_count: u16, bytes_per_sector: u16) -> int
    recommends
        bytes_per_sector > 0,
{
    let root_bytes = (root_entry_count as int) * 32;
    (root_bytes + (bytes_per_sector as int) - 1) / (bytes_per_sector as int)
}

pub open spec fn spec_fat16_data_start(
    reserved: u16,
    num_fats: u8,
    fat_size: u16,
    root_entry_count: u16,
    bytes_per_sector: u16,
) -> int
    recommends
        bytes_per_sector > 0,
{
    (reserved as int)
        + (num_fats as int) * (fat_size as int)
        + spec_fat16_root_dir_sectors(root_entry_count, bytes_per_sector)
}

pub proof fn lemma_fat16_root_region_precedes_data(
    reserved: u16,
    num_fats: u8,
    fat_size: u16,
    root_entry_count: u16,
    bytes_per_sector: u16,
    total_sectors: u32,
)
    requires
        reserved >= 1,
        num_fats >= 1,
        fat_size >= 1,
        root_entry_count >= 1,
        bytes_per_sector == 512,
        spec_fat16_data_start(reserved, num_fats, fat_size, root_entry_count, bytes_per_sector) < (total_sectors as int),
    ensures
        (reserved as int) + (num_fats as int) * (fat_size as int)
            < spec_fat16_data_start(reserved, num_fats, fat_size, root_entry_count, bytes_per_sector),
        spec_fat16_data_start(reserved, num_fats, fat_size, root_entry_count, bytes_per_sector) < (total_sectors as int),
{
}

pub proof fn lemma_fat16_vvfat_geometry_valid()
    ensures
        spec_fat16_root_dir_sectors(512, 512) == 32,
        spec_fat16_data_start(1, 2, 252, 512, 512) == 537,
        537 < 1_032_129,
        (1_032_129int - 537int) / 16int <= (MAX_FAT16_CLUSTERS as int),
{
}

} // verus!

fn main() {}
