//! F2FS standard (214-slot) and inline directory entry block parsing and mutation.

use alloc::string::String;
use alloc::vec::Vec;

use crate::crc::{dentry_hash_with_casefold, is_valid_name, names_equal};
use crate::error::{F2fsError, Result};
use crate::sb::F2FS_BLKSIZE;

/// Number of directory entry slots in a standard 4 KiB dentry block.
pub const NR_DENTRY_IN_BLOCK: usize = 214;
/// Byte size of the standard dentry allocation bitmap (`ceil(214 / 8) = 27`).
pub const SIZE_OF_DENTRY_BITMAP: usize = 27;
/// Reserved padding bytes between bitmap and dentry array in a standard block.
pub const SIZE_OF_RESERVED: usize = 3;
/// Byte size of one `F2fsDirEntry` slot descriptor.
pub const DENTRY_ENTRY_SIZE: usize = 11;
/// Bytes of filename stored per occupied slot.
pub const F2FS_SLOT_LEN: usize = 8;

/// Byte offset of `dentry[0]` inside a standard 4 KiB dentry block.
pub const DENTRY_OFF_ENTRIES: usize = SIZE_OF_DENTRY_BITMAP + SIZE_OF_RESERVED; // 30
/// Byte offset of `filename[0]` inside a standard 4 KiB dentry block.
pub const DENTRY_OFF_NAMES: usize = DENTRY_OFF_ENTRIES + NR_DENTRY_IN_BLOCK * DENTRY_ENTRY_SIZE; // 2384

/// Decoded directory entry record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    /// Entry name hash (0 for `.` and `..`).
    pub hash_code: u32,
    /// Target inode number.
    pub ino: u32,
    /// Directory entry type (`F2FS_FT_*`).
    pub file_type: u8,
    /// Entry name bytes (UTF-8).
    pub name: String,
    /// Starting slot index inside the dentry block.
    pub slot: usize,
    /// Number of 8-byte slots occupied by this entry's name.
    pub slots_used: usize,
}

/// Computes the number of 8-byte slots required for a name of `name_len` bytes.
#[inline]
#[must_use]
pub const fn slots_for_name_len(name_len: usize) -> usize {
    name_len.div_ceil(F2FS_SLOT_LEN)
}

/// Layout view describing either a standard 4 KiB dentry block or an inline dentry buffer.
#[derive(Clone, Copy, Debug)]
struct DentryLayout {
    nr_slots: usize,
    bm_len: usize,
    entries_off: usize,
    names_off: usize,
}

impl DentryLayout {
    const fn standard() -> Self {
        Self {
            nr_slots: NR_DENTRY_IN_BLOCK,
            bm_len: SIZE_OF_DENTRY_BITMAP,
            entries_off: DENTRY_OFF_ENTRIES,
            names_off: DENTRY_OFF_NAMES,
        }
    }

    /// Computes exact inline dentry layout matching the F2FS specification formula.
    fn inline(buf_len: usize) -> Result<Self> {
        // Each slot consumes 8 bytes filename + 11 bytes entry + 1 bit bitmap (= 153 bits / 8).
        if buf_len < 32 {
            return Err(F2fsError::InvalidDentry);
        }
        let max_slots = (buf_len * 8) / (F2FS_SLOT_LEN * 8 + DENTRY_ENTRY_SIZE * 8 + 1);
        let mut nr_slots = max_slots;
        while nr_slots > 0 {
            let bm_len = nr_slots.div_ceil(8);
            let entries_off = bm_len;
            let names_off = buf_len - nr_slots * F2FS_SLOT_LEN;
            if entries_off + nr_slots * DENTRY_ENTRY_SIZE <= names_off {
                return Ok(Self {
                    nr_slots,
                    bm_len,
                    entries_off,
                    names_off,
                });
            }
            nr_slots -= 1;
        }
        Err(F2fsError::InvalidDentry)
    }

    #[inline]
    fn bit_is_set(&self, buf: &[u8], slot: usize) -> bool {
        if slot >= self.nr_slots {
            return false;
        }
        let byte = slot / 8;
        let bit = slot % 8;
        byte < self.bm_len && (buf[byte] & (1u8 << bit)) != 0
    }

    #[inline]
    fn set_bit(&self, buf: &mut [u8], slot: usize, val: bool) {
        let byte = slot / 8;
        let bit = slot % 8;
        if val {
            buf[byte] |= 1u8 << bit;
        } else {
            buf[byte] &= !(1u8 << bit);
        }
    }
}

/// Parses all valid directory entries from a buffer using `layout`.
fn list_entries_with_layout(buf: &[u8], layout: DentryLayout) -> Result<Vec<DirEntry>> {
    let mut out = Vec::new();
    let mut slot = 0usize;
    while slot < layout.nr_slots {
        if !layout.bit_is_set(buf, slot) {
            slot += 1;
            continue;
        }
        let eoff = layout.entries_off + slot * DENTRY_ENTRY_SIZE;
        let hash_code =
            u32::from_le_bytes([buf[eoff], buf[eoff + 1], buf[eoff + 2], buf[eoff + 3]]);
        let ino = u32::from_le_bytes([buf[eoff + 4], buf[eoff + 5], buf[eoff + 6], buf[eoff + 7]]);
        let name_len = u16::from_le_bytes([buf[eoff + 8], buf[eoff + 9]]) as usize;
        let file_type = buf[eoff + 10];
        if name_len == 0 || name_len > 255 {
            return Err(F2fsError::InvalidDentry);
        }
        let slots_used = slots_for_name_len(name_len);
        if slot + slots_used > layout.nr_slots {
            return Err(F2fsError::InvalidDentry);
        }
        // Verify all continuation slots are marked occupied.
        for k in 1..slots_used {
            if !layout.bit_is_set(buf, slot + k) {
                return Err(F2fsError::InvalidDentry);
            }
        }
        let nstart = layout.names_off + slot * F2FS_SLOT_LEN;
        let nend = nstart
            .checked_add(name_len)
            .ok_or(F2fsError::BoundsOverflow)?;
        let name_bytes = buf.get(nstart..nend).ok_or(F2fsError::InvalidDentry)?;
        if name_bytes.iter().any(|&b| b == 0 || b == b'/') {
            return Err(F2fsError::InvalidDentry);
        }
        let name_str = core::str::from_utf8(name_bytes).map_err(|_| F2fsError::InvalidDentry)?;
        out.push(DirEntry {
            hash_code,
            ino,
            file_type,
            name: String::from(name_str),
            slot,
            slots_used,
        });
        slot += slots_used;
    }
    Ok(out)
}

fn find_free_run(buf: &[u8], layout: DentryLayout, needed: usize) -> Option<usize> {
    if needed == 0 || needed > layout.nr_slots {
        return None;
    }
    let mut run_start = 0usize;
    let mut run_len = 0usize;
    for slot in 0..layout.nr_slots {
        if !layout.bit_is_set(buf, slot) {
            if run_len == 0 {
                run_start = slot;
            }
            run_len += 1;
            if run_len == needed {
                return Some(run_start);
            }
        } else {
            run_len = 0;
        }
    }
    None
}

fn insert_with_layout(
    buf: &mut [u8],
    layout: DentryLayout,
    name: &[u8],
    ino: u32,
    file_type: u8,
    casefold: bool,
    allow_dot: bool,
) -> Result<()> {
    if !allow_dot && !is_valid_name(name) {
        return Err(F2fsError::InvalidName);
    }
    if name.is_empty() || name.len() > 255 {
        return Err(F2fsError::InvalidName);
    }
    let needed = slots_for_name_len(name.len());
    let start = find_free_run(buf, layout, needed).ok_or(F2fsError::NoSpace)?;
    let hash = dentry_hash_with_casefold(name, casefold);
    let eoff = layout.entries_off + start * DENTRY_ENTRY_SIZE;
    buf[eoff..eoff + 4].copy_from_slice(&hash.to_le_bytes());
    buf[eoff + 4..eoff + 8].copy_from_slice(&ino.to_le_bytes());
    buf[eoff + 8..eoff + 10].copy_from_slice(&(name.len() as u16).to_le_bytes());
    buf[eoff + 10] = file_type;
    let nstart = layout.names_off + start * F2FS_SLOT_LEN;
    let total_name_bytes = needed * F2FS_SLOT_LEN;
    buf[nstart..nstart + total_name_bytes].fill(0);
    buf[nstart..nstart + name.len()].copy_from_slice(name);
    for k in 0..needed {
        layout.set_bit(buf, start + k, true);
    }
    Ok(())
}

fn remove_with_layout(
    buf: &mut [u8],
    layout: DentryLayout,
    name: &[u8],
    casefold: bool,
) -> Result<DirEntry> {
    let entries = list_entries_with_layout(buf, layout)?;
    let target = entries
        .into_iter()
        .find(|e| names_equal(e.name.as_bytes(), name, casefold))
        .ok_or(F2fsError::NotFound)?;
    for k in 0..target.slots_used {
        layout.set_bit(buf, target.slot + k, false);
    }
    let eoff = layout.entries_off + target.slot * DENTRY_ENTRY_SIZE;
    buf[eoff..eoff + DENTRY_ENTRY_SIZE].fill(0);
    let nstart = layout.names_off + target.slot * F2FS_SLOT_LEN;
    buf[nstart..nstart + target.slots_used * F2FS_SLOT_LEN].fill(0);
    Ok(target)
}

/// Lists all valid entries in a standard 4 KiB dentry block.
pub fn list_dentry_block(blk: &[u8; F2FS_BLKSIZE]) -> Result<Vec<DirEntry>> {
    list_entries_with_layout(blk, DentryLayout::standard())
}

/// Inserts an entry into a standard 4 KiB dentry block.
pub fn insert_dentry_block(
    blk: &mut [u8; F2FS_BLKSIZE],
    name: &[u8],
    ino: u32,
    file_type: u8,
    casefold: bool,
) -> Result<()> {
    insert_with_layout(
        blk,
        DentryLayout::standard(),
        name,
        ino,
        file_type,
        casefold,
        false,
    )
}

/// Inserts `.` or `..` into a standard 4 KiB dentry block.
pub fn insert_dot_entry_block(blk: &mut [u8; F2FS_BLKSIZE], name: &[u8], ino: u32) -> Result<()> {
    insert_with_layout(
        blk,
        DentryLayout::standard(),
        name,
        ino,
        crate::node::F2FS_FT_DIR,
        false,
        true,
    )
}

/// Removes an entry matching `name` from a standard 4 KiB dentry block.
pub fn remove_dentry_block(
    blk: &mut [u8; F2FS_BLKSIZE],
    name: &[u8],
    casefold: bool,
) -> Result<DirEntry> {
    remove_with_layout(blk, DentryLayout::standard(), name, casefold)
}

/// Lists all valid entries inside an inode's inline dentry payload buffer.
pub fn list_inline_dentries(inline_buf: &[u8]) -> Result<Vec<DirEntry>> {
    let layout = DentryLayout::inline(inline_buf.len())?;
    list_entries_with_layout(inline_buf, layout)
}

/// Inserts a non-dot entry into an inode's inline dentry payload buffer.
pub fn insert_inline_dentry(
    inline_buf: &mut [u8],
    name: &[u8],
    ino: u32,
    file_type: u8,
    casefold: bool,
) -> Result<()> {
    let layout = DentryLayout::inline(inline_buf.len())?;
    insert_with_layout(inline_buf, layout, name, ino, file_type, casefold, false)
}

/// Removes an entry matching `name` from an inode's inline dentry payload buffer.
pub fn remove_inline_dentry(
    inline_buf: &mut [u8],
    name: &[u8],
    casefold: bool,
) -> Result<DirEntry> {
    let layout = DentryLayout::inline(inline_buf.len())?;
    remove_with_layout(inline_buf, layout, name, casefold)
}

/// Returns the number of slots available in an inline dentry buffer of `buf_len` bytes.
pub fn inline_dentry_slot_count(buf_len: usize) -> Result<usize> {
    Ok(DentryLayout::inline(buf_len)?.nr_slots)
}
