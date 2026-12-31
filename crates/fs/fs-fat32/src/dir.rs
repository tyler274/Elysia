use core::time::Duration;

use super::{Cluster, Fat32Operations, file::Fat32FileNode, reader::Fat32Reader};
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use async_trait::async_trait;
use core::any::Any;
use elysia_core::error::{FsError, KernelError, Result};
use log::warn;
use vfs::{
    DirStream, Dirent, FileType, Inode, InodeId,
    attr::{FileAttr, FilePermissions},
};

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug)]
    struct Fat32Attributes: u8 {
        const READ_ONLY    = 0x01;
        const HIDDEN       = 0x02;
        const SYSTEM       = 0x04;
        const VOLUME_LABEL = 0x08;
        const DIRECTORY    = 0x10;
        const ARCHIVE      = 0x20;
        const DEVICE       = 0x40;
    }
}

impl TryFrom<Fat32Attributes> for FileType {
    type Error = KernelError;

    fn try_from(value: Fat32Attributes) -> Result<Self> {
        if value.contains(Fat32Attributes::DIRECTORY) {
            Ok(FileType::Directory)
        } else if value.contains(Fat32Attributes::VOLUME_LABEL)
            || value.contains(Fat32Attributes::DEVICE)
        {
            warn!("Entry is a volume label or device entry. Ignoring.");
            Err(FsError::InvalidFs.into())
        } else {
            Ok(FileType::File)
        }
    }
}

#[derive(Clone, Copy)]
struct LfnEntry {
    #[cfg(test)]
    sequence_number: u8,
    name1: [u16; 5], // Chars 1-5, UTF-16 LE
    #[cfg(test)]
    attributes: u8, // Always 0x0F
    #[cfg(test)]
    entry_type: u8, // Always 0x00
    #[cfg(test)]
    checksum: u8, // Checksum of the 8.3 name
    name2: [u16; 6], // Chars 6-11
    #[cfg(test)]
    first_cluster: u16, // Always 0x0000
    name3: [u16; 2], // Chars 12-13
}

impl LfnEntry {
    fn from_bytes(raw: &[u8; 32]) -> Self {
        let read_u16 = |off: usize| u16::from_le_bytes([raw[off], raw[off + 1]]);
        Self {
            #[cfg(test)]
            sequence_number: raw[0],
            name1: [
                read_u16(1),
                read_u16(3),
                read_u16(5),
                read_u16(7),
                read_u16(9),
            ],
            #[cfg(test)]
            attributes: raw[11],
            #[cfg(test)]
            entry_type: raw[12],
            #[cfg(test)]
            checksum: raw[13],
            name2: [
                read_u16(14),
                read_u16(16),
                read_u16(18),
                read_u16(20),
                read_u16(22),
                read_u16(24),
            ],
            #[cfg(test)]
            first_cluster: read_u16(26),
            name3: [read_u16(28), read_u16(30)],
        }
    }

    #[cfg(test)]
    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = self.sequence_number;
        for (i, ch) in self.name1.iter().enumerate() {
            out[1 + i * 2..3 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        out[11] = self.attributes;
        out[12] = self.entry_type;
        out[13] = self.checksum;
        for (i, ch) in self.name2.iter().enumerate() {
            out[14 + i * 2..16 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        out[26..28].copy_from_slice(&self.first_cluster.to_le_bytes());
        for (i, ch) in self.name3.iter().enumerate() {
            out[28 + i * 2..30 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        out
    }

    fn extract_chars(&self) -> Vec<u16> {
        let mut chars = Vec::with_capacity(13);
        chars.extend_from_slice(&self.name1);
        chars.extend_from_slice(&self.name2);
        chars.extend_from_slice(&self.name3);
        chars
    }
}

#[derive(Clone, Copy, Debug)]
struct DirEntry {
    dos_file_name: [u8; 8],
    dos_extension: [u8; 3],
    attributes: Fat32Attributes,
    _reserved: u8,
    ctime_ms: u8,
    ctime: u16,
    cdate: u16,
    adate: u16,
    clust_high: u16,
    mtime: u16,
    mdate: u16,
    clust_low: u16,
    size: u32,
}

impl DirEntry {
    fn from_bytes(raw: &[u8; 32]) -> Self {
        let read_u16 = |off: usize| u16::from_le_bytes([raw[off], raw[off + 1]]);
        Self {
            dos_file_name: raw[0..8].try_into().expect("8-byte DOS filename slice"),
            dos_extension: raw[8..11].try_into().expect("3-byte DOS extension slice"),
            attributes: Fat32Attributes::from_bits_retain(raw[11]),
            _reserved: raw[12],
            ctime_ms: raw[13],
            ctime: read_u16(14),
            cdate: read_u16(16),
            adate: read_u16(18),
            clust_high: read_u16(20),
            mtime: read_u16(22),
            mdate: read_u16(24),
            clust_low: read_u16(26),
            size: u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]),
        }
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.dos_file_name);
        out[8..11].copy_from_slice(&self.dos_extension);
        out[11] = self.attributes.bits();
        out[12] = self._reserved;
        out[13] = self.ctime_ms;
        out[14..16].copy_from_slice(&self.ctime.to_le_bytes());
        out[16..18].copy_from_slice(&self.cdate.to_le_bytes());
        out[18..20].copy_from_slice(&self.adate.to_le_bytes());
        out[20..22].copy_from_slice(&self.clust_high.to_le_bytes());
        out[22..24].copy_from_slice(&self.mtime.to_le_bytes());
        out[24..26].copy_from_slice(&self.mdate.to_le_bytes());
        out[26..28].copy_from_slice(&self.clust_low.to_le_bytes());
        out[28..32].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    pub fn parse_filename(&self) -> String {
        let name_part = self
            .dos_file_name
            .iter()
            .position(|&c| c == b' ')
            .unwrap_or(self.dos_file_name.len());

        // Find the end of the extension part
        let ext_part = self
            .dos_extension
            .iter()
            .position(|&c| c == b' ')
            .unwrap_or(self.dos_extension.len());

        let mut result = String::from_utf8_lossy(&self.dos_file_name[..name_part]).into_owned();

        if ext_part > 0 {
            result.push('.');
            result.push_str(&String::from_utf8_lossy(&self.dos_extension[..ext_part]));
        }

        result.to_ascii_lowercase()
    }
}

struct Fat32DirEntry {
    attr: FileAttr,
    cluster: Cluster,
    name: String,
    offset: u64,
    entry_slot: u64,
    lfn_start_slot: u64,
    raw: DirEntry,
}

/// Computes the standard FAT 8.3 short-name checksum used by LFN entries.
pub fn short_name_83_checksum(name: &[u8; 8], ext: &[u8; 3]) -> u8 {
    let mut sum: u8 = 0;
    for &byte in name.iter().chain(ext.iter()) {
        sum = (sum >> 1) | ((sum & 1) << 7);
        sum = sum.wrapping_add(byte);
    }
    sum
}

/// Validates a FAT filename component against forbidden characters, traversal, and LFN limits.
pub fn validate_fat_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        return Err(FsError::InvalidInput.into());
    }
    if name.bytes().any(|b| {
        b < 0x20
            || b == 0x7F
            || matches!(
                b,
                b'/' | b'\\' | b':' | b'*' | b'?' | b'"' | b'<' | b'>' | b'|'
            )
    }) {
        return Err(FsError::InvalidInput.into());
    }
    let utf16_len = name.encode_utf16().count();
    if utf16_len == 0 || utf16_len > 255 {
        return Err(FsError::InvalidInput.into());
    }
    Ok(())
}

fn is_valid_83_byte(b: u8) -> bool {
    b.is_ascii_uppercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'-'
                | b'@'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'}'
                | b'~'
        )
}

/// Generates a unique uppercase 8.3 short name, appending `~N` on collision or truncation.
pub fn generate_short_name(name: &str, existing: &[[u8; 11]]) -> Result<([u8; 8], [u8; 3])> {
    validate_fat_name(name)?;
    let (base_raw, ext_raw) = match name.rsplit_once('.') {
        Some((b, e)) if !b.is_empty() => (b, e),
        _ => (name, ""),
    };
    let mut base_clean = Vec::new();
    let mut needs_tilde = false;
    for b in base_raw.bytes() {
        let up = b.to_ascii_uppercase();
        if up == b' ' || up == b'.' {
            needs_tilde = true;
            continue;
        }
        if is_valid_83_byte(up) {
            base_clean.push(up);
        } else {
            base_clean.push(b'_');
            needs_tilde = true;
        }
    }
    let mut ext_clean = Vec::new();
    for b in ext_raw.bytes() {
        let up = b.to_ascii_uppercase();
        if up == b' ' || up == b'.' {
            needs_tilde = true;
            continue;
        }
        if ext_clean.len() < 3 {
            if is_valid_83_byte(up) {
                ext_clean.push(up);
            } else {
                ext_clean.push(b'_');
                needs_tilde = true;
            }
        } else {
            needs_tilde = true;
        }
    }
    if base_clean.len() > 8 {
        needs_tilde = true;
    }
    let mut dos_ext = [b' '; 3];
    for (i, &b) in ext_clean.iter().take(3).enumerate() {
        dos_ext[i] = b;
    }
    let matches_existing =
        |n: &[u8; 8], e: &[u8; 3]| existing.iter().any(|x| &x[..8] == n && &x[8..] == e);
    if !needs_tilde && !base_clean.is_empty() {
        let mut dos_name = [b' '; 8];
        for (i, &b) in base_clean.iter().enumerate() {
            dos_name[i] = b;
        }
        if !matches_existing(&dos_name, &dos_ext) {
            return Ok((dos_name, dos_ext));
        }
    }
    for n in 1u32..=999 {
        let suffix = alloc::format!("~{n}");
        let keep = 8usize.saturating_sub(suffix.len());
        let mut dos_name = [b' '; 8];
        let copy_len = base_clean.len().min(keep);
        if copy_len > 0 {
            dos_name[..copy_len].copy_from_slice(&base_clean[..copy_len]);
        } else {
            dos_name[0] = b'_';
        }
        let start = if copy_len > 0 { copy_len } else { 1 };
        let tail_start = start.min(keep);
        dos_name[tail_start..tail_start + suffix.len()].copy_from_slice(suffix.as_bytes());
        if !matches_existing(&dos_name, &dos_ext) {
            return Ok((dos_name, dos_ext));
        }
    }
    Err(KernelError::NoSpace)
}

/// Encodes a validated filename into on-disk reversed FAT LFN 32-byte entries.
pub fn encode_lfn_entries(name: &str, checksum: u8) -> Result<Vec<[u8; 32]>> {
    validate_fat_name(name)?;
    let mut units: Vec<u16> = name.encode_utf16().collect();
    let count = units.len().div_ceil(13);
    if count == 0 || count > 20 {
        return Err(FsError::InvalidInput.into());
    }
    if !units.len().is_multiple_of(13) {
        units.push(0x0000);
        while !units.len().is_multiple_of(13) {
            units.push(0xFFFF);
        }
    }
    let mut out = Vec::with_capacity(count);
    for seq in (1..=count).rev() {
        let start = (seq - 1) * 13;
        let chunk = &units[start..start + 13];
        let mut raw = [0u8; 32];
        raw[0] = (seq as u8) | if seq == count { 0x40 } else { 0 };
        for i in 0..5 {
            raw[1 + i * 2..3 + i * 2].copy_from_slice(&chunk[i].to_le_bytes());
        }
        raw[11] = 0x0F;
        raw[12] = 0x00;
        raw[13] = checksum;
        for i in 0..6 {
            raw[14 + i * 2..16 + i * 2].copy_from_slice(&chunk[5 + i].to_le_bytes());
        }
        raw[26..28].copy_from_slice(&0u16.to_le_bytes());
        for i in 0..2 {
            raw[28 + i * 2..30 + i * 2].copy_from_slice(&chunk[11 + i].to_le_bytes());
        }
        out.push(raw);
    }
    Ok(out)
}

/// Converts a Unix timestamp `Duration` to FAT `(date, time, centiseconds)`.
pub fn duration_to_fat_datetime(d: Duration) -> (u16, u16, u8) {
    let total_secs = d.as_secs();
    const EPOCH_DIFF: u64 = 3652 * 86_400;
    if total_secs < EPOCH_DIFF {
        return ((1 << 5) | 1, 0, 0);
    }
    let since_1980 = total_secs - EPOCH_DIFF;
    let mut days = (since_1980 / 86_400) as u32;
    let day_secs = since_1980 % 86_400;
    let mut year = 1980u32;
    while year < 2107 {
        let yd = 365 + is_leap_year(year) as u32;
        if days < yd {
            break;
        }
        days -= yd;
        year += 1;
    }
    let mut month = 1u32;
    while month < 12 {
        let md = days_in_month(year, month);
        if days < md {
            break;
        }
        days -= md;
        month += 1;
    }
    let day = (days + 1).min(31);
    let hours = (day_secs / 3600) as u16;
    let minutes = ((day_secs % 3600) / 60) as u16;
    let secs = (day_secs % 60) as u16;
    let date = (((year - 1980) as u16) << 9) | ((month as u16) << 5) | (day as u16);
    let time = (hours << 11) | (minutes << 5) | (secs / 2);
    let csecs = ((secs % 2) * 100) as u8;
    (date, time, csecs)
}

/// Extracts a trimmed ASCII volume label from a FAT16 (offset 43) or FAT32 (offset 71) boot sector.
pub fn parse_fat_volume_label(boot_sector: &[u8]) -> Option<&str> {
    if boot_sector.len() < 90 {
        return None;
    }
    let fat_size_16 = u16::from_le_bytes([boot_sector[22], boot_sector[23]]);
    let root_entries = u16::from_le_bytes([boot_sector[17], boot_sector[18]]);
    let slice = if fat_size_16 == 0 && root_entries == 0 {
        &boot_sector[71..82]
    } else {
        &boot_sector[43..54]
    };
    let s = core::str::from_utf8(slice).ok()?.trim_end_matches(' ');
    if s.is_empty()
        || s.eq_ignore_ascii_case("NO NAME")
        || s.bytes().any(|b| b < 0x20 || b == 0x7F || b == b'/')
    {
        None
    } else {
        Some(s)
    }
}

pub(crate) fn entry_inode_id(
    fs_id: u64,
    cluster: Cluster,
    parent_dir: Cluster,
    slot: u64,
) -> InodeId {
    let ino = if cluster.0 != 0 {
        cluster.value() as u64
    } else {
        // Empty FAT files share cluster 0, so derive a stable nonzero pseudo-inode
        // from `(parent_dir, slot)` until their first cluster is allocated.
        (1u64 << 63) | ((parent_dir.0 as u64) << 32) | (slot & 0xFFFF_FFFF)
    };
    InodeId::from_fsid_and_inodeid(fs_id, ino)
}

struct Fat32DirStream<T: Fat32Operations> {
    reader: Fat32Reader<T>,
    parent_dir: Cluster,
    offset: u64,
    lfn_buffer: Vec<u16>,
    fs_id: u64,
    is_fat16: bool,
}

impl<T: Fat32Operations> Clone for Fat32DirStream<T> {
    fn clone(&self) -> Self {
        Self {
            reader: self.reader.clone(),
            parent_dir: self.parent_dir,
            offset: self.offset,
            lfn_buffer: self.lfn_buffer.clone(),
            fs_id: self.fs_id,
            is_fat16: self.is_fat16,
        }
    }
}

/// Maximum UTF-16 code units buffered across consecutive FAT32 LFN entries
/// (20 entries * 13 code units, covering the 255-character FAT32 LFN limit).
const MAX_LFN_CHARS: usize = 20 * 13;

impl<T: Fat32Operations> Fat32DirStream<T> {
    pub async fn open(fs: Arc<T>, root: Cluster) -> Result<Self> {
        let max_sz = if let Some((_, _, root_bytes)) = fs.fixed_root_sectors(root) {
            root_bytes
        } else {
            let clusters = fs.collect_clusters(root, 65_536).await?;
            (clusters.len() as u64).saturating_mul(fs.bytes_per_cluster() as u64)
        };
        let fs_id = fs.id();
        let is_fat16 = fs.is_fat16();

        Ok(Self {
            reader: Fat32Reader::new_dir(fs, root, max_sz),
            parent_dir: root,
            offset: 0,
            lfn_buffer: Vec::new(),
            fs_id,
            is_fat16,
        })
    }

    pub fn advance(&mut self, offset: u64) {
        self.offset = offset;
    }

    async fn next_fat32_entry(&mut self) -> Result<Option<Fat32DirEntry>> {
        let mut lfn_start: Option<u64> = None;
        loop {
            let mut entry_bytes = [0; 32];
            let byte_off = self.offset.checked_mul(32).ok_or(FsError::OutOfBounds)?;
            let read_n = self.reader.read_at(byte_off, &mut entry_bytes).await?;
            if read_n < 32 {
                return Ok(None);
            }

            match entry_bytes[0] {
                0x00 => return Ok(None),
                0xE5 => {
                    self.lfn_buffer.clear();
                    lfn_start = None;
                    self.offset += 1;
                    continue;
                }
                _ => (),
            }

            let attribute_byte = entry_bytes[11];
            if attribute_byte == 0x0F {
                if self.lfn_buffer.len().saturating_add(13) > MAX_LFN_CHARS {
                    self.lfn_buffer.clear();
                    return Err(FsError::InvalidFs.into());
                }
                if lfn_start.is_none() {
                    lfn_start = Some(self.offset);
                }
                let lfn_entry = LfnEntry::from_bytes(&entry_bytes);
                let new_chars = lfn_entry.extract_chars();
                self.lfn_buffer.splice(0..0, new_chars);
                self.offset += 1;
                continue;
            }

            let dir_entry = DirEntry::from_bytes(&entry_bytes);

            if dir_entry.attributes.contains(Fat32Attributes::VOLUME_LABEL) {
                self.lfn_buffer.clear();
                lfn_start = None;
                self.offset += 1;
                continue;
            }

            let name = if !self.lfn_buffer.is_empty() {
                let len = self
                    .lfn_buffer
                    .iter()
                    .position(|&c| c == 0x0000 || c == 0xFFFF)
                    .unwrap_or(self.lfn_buffer.len());
                String::from_utf16_lossy(&self.lfn_buffer[..len])
            } else {
                dir_entry.parse_filename()
            };

            let file_type = FileType::try_from(dir_entry.attributes)?;
            let clust_high = if self.is_fat16 {
                0
            } else {
                dir_entry.clust_high
            };
            let cluster = Cluster::from_high_low(clust_high, dir_entry.clust_low);
            if file_type == FileType::File && dir_entry.size > 0 && cluster.0 == 0 {
                self.lfn_buffer.clear();
                return Err(FsError::InvalidFs.into());
            }
            let entry_slot = self.offset;
            let attr = FileAttr {
                id: entry_inode_id(self.fs_id, cluster, self.parent_dir, entry_slot),
                size: dir_entry.size as u64,
                blocks: (dir_entry.size as u64).div_ceil(512),
                file_type,
                permissions: FilePermissions::from_bits_retain(0o755),
                atime: fat_date_to_duration(dir_entry.adate),
                mtime: fat_datetime_to_duration(dir_entry.mdate, dir_entry.mtime, 0),
                ctime: fat_datetime_to_duration(
                    dir_entry.cdate,
                    dir_entry.ctime,
                    dir_entry.ctime_ms,
                ),
                ..Default::default()
            };

            let lfn_start_slot = lfn_start.unwrap_or(entry_slot);
            self.lfn_buffer.clear();
            self.offset += 1;

            return Ok(Some(Fat32DirEntry {
                attr,
                cluster,
                name,
                offset: self.offset,
                entry_slot,
                lfn_start_slot,
                raw: dir_entry,
            }));
        }
    }
}

async fn resolve_dir_slot<T: Fat32Operations>(
    fs: &Arc<T>,
    dir_root: Cluster,
    slot: u64,
) -> Result<(crate::Sector, usize)> {
    let sector_size = fs.sector_size();
    let byte_off = slot.checked_mul(32).ok_or(FsError::OutOfBounds)?;
    if let Some((start_sec, end_sec, root_bytes)) = fs.fixed_root_sectors(dir_root) {
        if byte_off.checked_add(32).is_none_or(|e| e > root_bytes) {
            return Err(KernelError::NoSpace);
        }
        let sec_idx = (byte_off / sector_size as u64) as usize;
        let off_in_sec = (byte_off % sector_size as u64) as usize;
        let sector = start_sec
            .sectors_until(end_sec)
            .nth(sec_idx)
            .ok_or(FsError::OutOfBounds)?;
        return Ok((sector, off_in_sec));
    }
    let bpc = fs.bytes_per_cluster() as u64;
    if bpc == 0 || sector_size == 0 {
        return Err(FsError::InvalidFs.into());
    }
    let cluster_idx = (byte_off / bpc) as usize;
    let off_in_cluster = (byte_off % bpc) as usize;
    let sec_idx = off_in_cluster / sector_size;
    let off_in_sec = off_in_cluster % sector_size;
    let clusters = fs.collect_clusters(dir_root, cluster_idx + 1).await?;
    let cluster = *clusters.get(cluster_idx).ok_or(FsError::OutOfBounds)?;
    let sector = fs
        .cluster_to_sectors(cluster)?
        .nth(sec_idx)
        .ok_or(FsError::OutOfBounds)?;
    Ok((sector, off_in_sec))
}

async fn write_dir_slot<T: Fat32Operations>(
    fs: &Arc<T>,
    dir_root: Cluster,
    slot: u64,
    bytes: &[u8; 32],
) -> Result<()> {
    let (sector, off) = resolve_dir_slot(fs, dir_root, slot).await?;
    fs.write_sector(sector, off, bytes).await?;
    Ok(())
}

pub(crate) async fn update_dir_entry_file_meta<T: Fat32Operations>(
    fs: &Arc<T>,
    parent_dir: Cluster,
    slot: u64,
    first_cluster: Cluster,
    size: u32,
    mtime: Duration,
) -> Result<()> {
    let (sector, off) = resolve_dir_slot(fs, parent_dir, slot).await?;
    let mut raw = [0u8; 32];
    fs.read_sector(sector, off, &mut raw).await?;
    let mut entry = DirEntry::from_bytes(&raw);
    entry.clust_high = if fs.is_fat16() {
        0
    } else {
        (first_cluster.0 >> 16) as u16
    };
    entry.clust_low = first_cluster.0 as u16;
    entry.size = size;
    let (mdate, mtime_val, _) = duration_to_fat_datetime(mtime);
    entry.mdate = mdate;
    entry.mtime = mtime_val;
    fs.write_sector(sector, off, &entry.to_bytes()).await?;
    Ok(())
}

async fn find_free_dir_slots<T: Fat32Operations>(
    fs: &Arc<T>,
    dir_root: Cluster,
    needed: usize,
) -> Result<u64> {
    let stream = Fat32DirStream::open(fs.clone(), dir_root).await?;
    let max_slots = stream.reader.max_sz_for_dir() / 32;
    let mut run_start = 0u64;
    let mut run_len = 0usize;
    let mut slot = 0u64;
    while slot < max_slots {
        let mut raw = [0u8; 32];
        let n = stream.reader.read_at(slot * 32, &mut raw).await?;
        if n < 32 {
            break;
        }
        if raw[0] == 0x00 || raw[0] == 0xE5 {
            if run_len == 0 {
                run_start = slot;
            }
            run_len += 1;
            if run_len >= needed {
                return Ok(run_start);
            }
            if raw[0] == 0x00 {
                if slot + (needed - run_len) as u64 <= max_slots {
                    return Ok(run_start);
                }
                break;
            }
        } else {
            run_len = 0;
        }
        slot += 1;
    }
    if fs.fixed_root_sectors(dir_root).is_some() {
        return Err(KernelError::NoSpace);
    }
    let clusters = fs.collect_clusters(dir_root, 65_536).await?;
    let last = *clusters.last().ok_or(FsError::InvalidFs)?;
    let new_cluster = fs.alloc_cluster().await?;
    fs.link_cluster(last, new_cluster).await?;
    Ok(max_slots)
}

async fn collect_existing_short_names<T: Fat32Operations>(
    fs: &Arc<T>,
    dir_root: Cluster,
) -> Result<Vec<[u8; 11]>> {
    let mut names = Vec::new();
    let mut stream = Fat32DirStream::open(fs.clone(), dir_root).await?;
    while let Some(entry) = stream.next_fat32_entry().await? {
        let mut combined = [b' '; 11];
        combined[..8].copy_from_slice(&entry.raw.dos_file_name);
        combined[8..].copy_from_slice(&entry.raw.dos_extension);
        names.push(combined);
    }
    Ok(names)
}

fn make_dos_dot_entry(name: [u8; 8], cluster: Cluster, is_fat16: bool) -> [u8; 32] {
    let entry = DirEntry {
        dos_file_name: name,
        dos_extension: [b' '; 3],
        attributes: Fat32Attributes::DIRECTORY,
        _reserved: 0,
        ctime_ms: 0,
        ctime: 0,
        cdate: 0,
        adate: 0,
        clust_high: if is_fat16 {
            0
        } else {
            (cluster.0 >> 16) as u16
        },
        mtime: 0,
        mdate: 0,
        clust_low: cluster.0 as u16,
        size: 0,
    };
    entry.to_bytes()
}

/// Determines if a given year is a leap year
#[inline(always)]
fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || (year.is_multiple_of(400))
}

/// Returns the number of days in the given month of the specified year.
fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 30, // Fallback (should not happen with valid FAT timestamps)
    }
}

/// Calculates the number of days elapsed since 1980-01-01.
fn days_since_1980(year: u32, mut month: u32, day: u32) -> u32 {
    let mut days = 0;

    // Add whole years.
    for y in 1980..year {
        days += 365 + is_leap_year(y) as u32;
    }

    // Add whole months in the current year.
    while month > 1 {
        month -= 1;
        days += days_in_month(year, month);
    }

    // Add remaining days (day is 1-based, but saturate to avoid underflow for invalid values).
    days + day.saturating_sub(1)
}

/// Converts a 16-bit FAT date field into a `Duration` since the Unix epoch.
fn fat_date_to_duration(date: u16) -> Duration {
    if date == 0 {
        return Duration::ZERO;
    }

    let day = (date & 0b1_1111) as u32;
    let month = ((date >> 5) & 0b1111) as u32;
    let year = ((date >> 9) & 0b111_1111) as u32 + 1980;

    // Guard against obviously invalid encodings (day or month zero).
    if day == 0 || month == 0 {
        return Duration::ZERO;
    }

    // Days between 1970-01-01 and 1980-01-01 = 3652 (incl. 1972 and 1976 leap years)
    const DAYS_OFFSET: u32 = 3652;
    let days_total = DAYS_OFFSET + days_since_1980(year, month, day);

    Duration::from_secs(days_total as u64 * 86_400)
}

/// Converts FAT (date, time, centisecond) fields into a `Duration` since epoch.
fn fat_datetime_to_duration(date: u16, time: u16, csecs: u8) -> Duration {
    // Zero date & time indicates an unset timestamp in FAT; treat as epoch.
    if date == 0 && time == 0 {
        return Duration::ZERO;
    }

    let base = fat_date_to_duration(date);

    let hours = ((time >> 11) & 0b1_1111) as u64;
    let minutes = ((time >> 5) & 0b11_1111) as u64;
    let two_secs = (time & 0b1_1111) as u64;
    let secs = two_secs * 2;

    let millis = (csecs as u64) * 10;

    base + Duration::from_secs(hours * 3600 + minutes * 60 + secs) + Duration::from_millis(millis)
}

#[async_trait]
impl<T: Fat32Operations> DirStream for Fat32DirStream<T> {
    async fn next_entry(&mut self) -> Result<Option<Dirent>> {
        let entry = self.next_fat32_entry().await?;

        Ok(entry.map(|x| Dirent {
            id: entry_inode_id(self.fs_id, x.cluster, self.parent_dir, x.entry_slot),
            name: x.name.clone(),
            file_type: x.attr.file_type,
            offset: x.offset,
        }))
    }
}

pub struct Fat32DirNode<T: Fat32Operations> {
    attr: FileAttr,
    root: Cluster,
    fs: Arc<T>,
}

impl<T: Fat32Operations> Fat32DirNode<T> {
    pub fn new(fs: Arc<T>, root: Cluster, attr: FileAttr) -> Self {
        Self { attr, root, fs }
    }

    async fn find_entry(&self, name: &str) -> Result<Option<Fat32DirEntry>> {
        let mut dir_iter = Fat32DirStream::open(self.fs.clone(), self.root).await?;
        while let Some(entry) = dir_iter.next_fat32_entry().await? {
            if entry.name.eq_ignore_ascii_case(name) {
                return Ok(Some(entry));
            }
        }
        Ok(None)
    }

    async fn is_dir_empty_async(&self, dir_root: Cluster) -> Result<bool> {
        let mut stream = Fat32DirStream::open(self.fs.clone(), dir_root).await?;
        while let Some(entry) = stream.next_fat32_entry().await? {
            if entry.name != "." && entry.name != ".." {
                return Ok(false);
            }
        }
        Ok(true)
    }

    async fn write_named_entry(&self, name: &str, raw: DirEntry) -> Result<u64> {
        validate_fat_name(name)?;
        let existing = collect_existing_short_names(&self.fs, self.root).await?;
        let (dos_name, dos_ext) = generate_short_name(name, &existing)?;
        let checksum = short_name_83_checksum(&dos_name, &dos_ext);
        let lfns = encode_lfn_entries(name, checksum)?;
        let needed = lfns.len() + 1;
        let start_slot = find_free_dir_slots(&self.fs, self.root, needed).await?;
        for (i, lfn) in lfns.iter().enumerate() {
            write_dir_slot(&self.fs, self.root, start_slot + i as u64, lfn).await?;
        }
        let mut short_entry = raw;
        short_entry.dos_file_name = dos_name;
        short_entry.dos_extension = dos_ext;
        let short_slot = start_slot + lfns.len() as u64;
        write_dir_slot(&self.fs, self.root, short_slot, &short_entry.to_bytes()).await?;
        Ok(short_slot)
    }

    async fn mark_deleted(&self, entry: &Fat32DirEntry) -> Result<()> {
        let mut del = [0u8; 32];
        del[0] = 0xE5;
        for slot in entry.lfn_start_slot..=entry.entry_slot {
            write_dir_slot(&self.fs, self.root, slot, &del).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl<T: Fat32Operations> Inode for Fat32DirNode<T> {
    fn id(&self) -> InodeId {
        InodeId::from_fsid_and_inodeid(self.fs.id(), self.root.value() as _)
    }

    async fn lookup(&self, name: &str) -> Result<Arc<dyn Inode>> {
        let Some(entry) = self.find_entry(name).await? else {
            return Err(FsError::NotFound.into());
        };
        match entry.attr.file_type {
            FileType::File => Ok(Arc::new(Fat32FileNode::with_parent(
                self.fs.clone(),
                self.root,
                entry.entry_slot,
                entry.cluster,
                entry.attr.clone(),
            )?)),
            FileType::Directory => Ok(Arc::new(Self::new(
                self.fs.clone(),
                entry.cluster,
                entry.attr.clone(),
            ))),
            _ => Err(KernelError::NotSupported),
        }
    }

    async fn create(
        &self,
        name: &str,
        file_type: FileType,
        permissions: FilePermissions,
        time: Option<Duration>,
    ) -> Result<Arc<dyn Inode>> {
        validate_fat_name(name)?;
        if self.find_entry(name).await?.is_some() {
            return Err(FsError::AlreadyExists.into());
        }
        let ts = time.unwrap_or(Duration::ZERO);
        let (date, time_val, csecs) = duration_to_fat_datetime(ts);
        let (attributes, cluster) = match file_type {
            FileType::File => (Fat32Attributes::ARCHIVE, Cluster(0)),
            FileType::Directory => {
                let c = self.fs.alloc_cluster().await?;
                let dot = make_dos_dot_entry(*b".       ", c, self.fs.is_fat16());
                let dotdot = make_dos_dot_entry(*b"..      ", self.root, self.fs.is_fat16());
                write_dir_slot(&self.fs, c, 0, &dot).await?;
                write_dir_slot(&self.fs, c, 1, &dotdot).await?;
                (Fat32Attributes::DIRECTORY, c)
            }
            _ => return Err(KernelError::NotSupported),
        };
        let raw = DirEntry {
            dos_file_name: [b' '; 8],
            dos_extension: [b' '; 3],
            attributes,
            _reserved: 0,
            ctime_ms: csecs,
            ctime: time_val,
            cdate: date,
            adate: date,
            clust_high: if self.fs.is_fat16() {
                0
            } else {
                (cluster.0 >> 16) as u16
            },
            mtime: time_val,
            mdate: date,
            clust_low: cluster.0 as u16,
            size: 0,
        };
        let slot = self.write_named_entry(name, raw).await?;
        self.fs.flush_metadata().await?;
        let attr = FileAttr {
            id: entry_inode_id(self.fs.id(), cluster, self.root, slot),
            size: 0,
            file_type,
            permissions,
            atime: ts,
            mtime: ts,
            ctime: ts,
            ..Default::default()
        };
        match file_type {
            FileType::File => Ok(Arc::new(Fat32FileNode::with_parent(
                self.fs.clone(),
                self.root,
                slot,
                cluster,
                attr,
            )?)),
            FileType::Directory => Ok(Arc::new(Self::new(self.fs.clone(), cluster, attr))),
            _ => unreachable!(),
        }
    }

    async fn unlink(&self, name: &str) -> Result<()> {
        validate_fat_name(name)?;
        let Some(entry) = self.find_entry(name).await? else {
            return Err(FsError::NotFound.into());
        };
        if entry.attr.file_type == FileType::Directory
            && !self.is_dir_empty_async(entry.cluster).await?
        {
            return Err(FsError::DirectoryNotEmpty.into());
        }
        self.mark_deleted(&entry).await?;
        if entry.cluster.0 != 0 {
            self.fs.free_chain(entry.cluster).await?;
        }
        self.fs.flush_metadata().await
    }

    async fn rename_from(
        &self,
        old_parent: Arc<dyn Inode>,
        old_name: &str,
        new_name: &str,
        no_replace: bool,
    ) -> Result<()> {
        validate_fat_name(old_name)?;
        validate_fat_name(new_name)?;
        let old_dir = old_parent
            .as_any()
            .downcast_ref::<Self>()
            .ok_or(FsError::InvalidInput)?;
        if old_dir.root == self.root && old_name == new_name {
            return Ok(());
        }
        let Some(src) = old_dir.find_entry(old_name).await? else {
            return Err(FsError::NotFound.into());
        };
        if old_dir.root != self.root && src.attr.file_type == FileType::Directory {
            // Walk target ancestors via `..` (bounded) to prevent directory cycles.
            let mut cur = self.root;
            for _ in 0..1024 {
                if cur == src.cluster {
                    return Err(FsError::InvalidInput.into());
                }
                if cur.0 == 0 {
                    break;
                }
                let parent_dir = Self::new(self.fs.clone(), cur, FileAttr::default());
                let Some(dotdot) = parent_dir.find_entry("..").await? else {
                    break;
                };
                if dotdot.cluster == cur || dotdot.cluster.0 == 0 {
                    break;
                }
                cur = dotdot.cluster;
            }
        }
        let existing_dst = self.find_entry(new_name).await?;
        if let Some(ref dst) = existing_dst {
            if old_dir.root == self.root && dst.entry_slot == src.entry_slot {
                // Case-alias rename onto the exact same directory slot.
                if new_name == src.name {
                    return Ok(());
                }
                let _new_slot = self.write_named_entry(new_name, src.raw).await?;
                old_dir.mark_deleted(&src).await?;
                return self.fs.sync_dev().await;
            }
            if no_replace {
                return Err(FsError::AlreadyExists.into());
            }
            if dst.attr.file_type == FileType::Directory {
                if src.attr.file_type != FileType::Directory {
                    return Err(FsError::IsADirectory.into());
                }
                if !self.is_dir_empty_async(dst.cluster).await? {
                    return Err(FsError::DirectoryNotEmpty.into());
                }
            } else if src.attr.file_type == FileType::Directory {
                return Err(FsError::NotADirectory.into());
            }
        }
        // Atomic temp-rename order: write destination entry first, then unlink
        // source entry, and only free replaced destination clusters last.
        let _new_slot = self.write_named_entry(new_name, src.raw).await?;
        if let Some(dst) = existing_dst {
            self.mark_deleted(&dst).await?;
            old_dir.mark_deleted(&src).await?;
            if dst.cluster.0 != 0 && dst.cluster != src.cluster {
                self.fs.free_chain(dst.cluster).await?;
            }
        } else {
            old_dir.mark_deleted(&src).await?;
        }
        if src.attr.file_type == FileType::Directory && old_dir.root != self.root {
            let dotdot = make_dos_dot_entry(*b"..      ", self.root, self.fs.is_fat16());
            write_dir_slot(&self.fs, src.cluster, 1, &dotdot).await?;
        }
        self.fs.sync_dev().await
    }

    async fn readdir(&self, start_offset: u64) -> Result<Box<dyn DirStream>> {
        let mut iter = Fat32DirStream::open(self.fs.clone(), self.root).await?;
        iter.advance(start_offset);
        Ok(Box::new(iter))
    }

    async fn getattr(&self) -> Result<FileAttr> {
        Ok(self.attr.clone())
    }

    async fn sync(&self) -> Result<()> {
        self.fs.sync_dev().await
    }

    async fn datasync(&self) -> Result<()> {
        self.fs.sync_dev().await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::file::test::MockFs;

    mod raw_test;

    fn checksum_83(name: &[u8; 8], ext: &[u8; 3]) -> u8 {
        let mut sum: u8 = 0;
        for &byte in name.iter().chain(ext.iter()) {
            sum = (sum >> 1) | ((sum & 1) << 7); // Rotate right
            sum = sum.wrapping_add(byte);
        }
        sum
    }

    /// A builder to easily create 32-byte DirEntry byte arrays for tests.
    struct DirEntryBuilder {
        entry: DirEntry,
    }

    impl DirEntryBuilder {
        fn new(name: &str, ext: &str) -> Self {
            let mut dos_file_name = [b' '; 8];
            let mut dos_extension = [b' '; 3];
            dos_file_name[..name.len()].copy_from_slice(name.as_bytes());
            dos_extension[..ext.len()].copy_from_slice(ext.as_bytes());

            Self {
                entry: DirEntry {
                    dos_file_name,
                    dos_extension,
                    attributes: Fat32Attributes::ARCHIVE,
                    _reserved: 0,
                    ctime_ms: 0,
                    ctime: 0,
                    cdate: 0,
                    adate: 0,
                    clust_high: 0,
                    mtime: 0,
                    mdate: 0,
                    clust_low: 0,
                    size: 0,
                },
            }
        }

        fn attributes(mut self, attrs: Fat32Attributes) -> Self {
            self.entry.attributes = attrs;
            self
        }

        fn cluster(mut self, cluster: u32) -> Self {
            self.entry.clust_high = (cluster >> 16) as u16;
            self.entry.clust_low = cluster as u16;
            self
        }

        fn size(mut self, size: u32) -> Self {
            self.entry.size = size;
            self
        }

        fn build(self) -> [u8; 32] {
            self.entry.to_bytes()
        }
    }

    /// A builder to create the series of LFN entries for a long name.
    struct LfnBuilder {
        long_name: String,
        checksum: u8,
    }

    impl LfnBuilder {
        fn new(long_name: &str, checksum: u8) -> Self {
            Self {
                long_name: long_name.to_string(),
                checksum,
            }
        }

        fn build(self) -> Vec<[u8; 32]> {
            let mut utf16_chars: Vec<u16> = self.long_name.encode_utf16().collect();
            utf16_chars.push(0x0000); // Null terminator

            // Pad to a multiple of 13 characters
            while !utf16_chars.len().is_multiple_of(13) {
                utf16_chars.push(0xFFFF);
            }

            let mut lfn_entries = Vec::new();
            let num_entries = utf16_chars.len() / 13;

            for i in 0..num_entries {
                let sequence_number = (num_entries - i) as u8;
                let chunk = &utf16_chars[(num_entries - 1 - i) * 13..][..13];

                let mut lfn = LfnEntry {
                    sequence_number,
                    name1: [0; 5],
                    attributes: 0x0F,
                    entry_type: 0,
                    checksum: self.checksum,
                    name2: [0; 6],
                    first_cluster: 0,
                    name3: [0; 2],
                };

                if i == 0 {
                    // First entry on disk is the last logically
                    lfn.sequence_number |= 0x40;
                }

                lfn.name1 = chunk[0..5].try_into().unwrap();
                lfn.name2 = chunk[5..11].try_into().unwrap();
                lfn.name3 = chunk[11..13].try_into().unwrap();

                lfn_entries.push(lfn.to_bytes());
            }
            lfn_entries
        }
    }

    /// Creates a mock Fat32Filesystem containing the directory data.
    async fn setup_dir_test(dir_data: Vec<u8>) -> Arc<MockFs> {
        Arc::new(MockFs::new(&dir_data, 512, 1))
    }

    async fn collect_entries<T: Fat32Operations>(
        mut iter: Fat32DirStream<T>,
    ) -> Vec<Fat32DirEntry> {
        let mut ret = Vec::new();

        while let Some(entry) = iter.next_fat32_entry().await.unwrap() {
            ret.push(entry);
        }
        ret
    }

    #[tokio::test]
    async fn test_simple_83_entries() {
        let mut data = Vec::new();
        data.extend_from_slice(
            &DirEntryBuilder::new("FILE", "TXT")
                .attributes(Fat32Attributes::ARCHIVE)
                .cluster(10)
                .size(1024)
                .build(),
        );
        data.extend_from_slice(
            &DirEntryBuilder::new("SUBDIR", "")
                .attributes(Fat32Attributes::DIRECTORY)
                .cluster(11)
                .build(),
        );

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 2);

        let file = &entries[0];
        assert_eq!(file.name, "file.txt");
        assert_eq!(file.attr.file_type, FileType::File);
        assert_eq!(file.cluster, Cluster(10));
        assert_eq!(file.attr.size, 1024);

        let dir = &entries[1];
        assert_eq!(dir.name, "subdir");
        assert_eq!(dir.attr.file_type, FileType::Directory);
        assert_eq!(dir.cluster, Cluster(11));
    }

    #[tokio::test]
    async fn test_single_lfn_entry() {
        let sfn = DirEntryBuilder::new("TESTFI~1", "TXT")
            .attributes(Fat32Attributes::ARCHIVE)
            .cluster(5)
            .build();

        let checksum = checksum_83(
            &sfn[0..8].try_into().unwrap(),
            &sfn[8..11].try_into().unwrap(),
        );
        let lfn = LfnBuilder::new("testfile.txt", checksum).build();

        let mut data = Vec::new();
        lfn.into_iter().for_each(|e| data.extend_from_slice(&e));
        data.extend_from_slice(&sfn);

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.name, "testfile.txt");
        assert_eq!(entry.cluster, Cluster(5));
        assert_eq!(entry.attr.file_type, FileType::File);
    }

    #[tokio::test]
    async fn test_multi_part_lfn_entry() {
        let sfn = DirEntryBuilder::new("AVERYL~1", "LOG")
            .attributes(Fat32Attributes::ARCHIVE)
            .cluster(42)
            .build();

        let checksum = checksum_83(
            &sfn[0..8].try_into().unwrap(),
            &sfn[8..11].try_into().unwrap(),
        );
        let lfn = LfnBuilder::new("a very long filename indeed.log", checksum).build();

        let mut data = Vec::new();
        lfn.into_iter().for_each(|e| data.extend_from_slice(&e));
        data.extend_from_slice(&sfn);

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 1);
        let entry = &entries[0];
        assert_eq!(entry.name, "a very long filename indeed.log");
        assert_eq!(entry.cluster, Cluster(42));
    }

    #[tokio::test]
    async fn ignores_deleted_entries() {
        let mut data = Vec::new();
        let mut deleted_entry = DirEntryBuilder::new("DELETED", "TMP").build();
        deleted_entry[0] = 0xE5; // Mark as deleted

        data.extend_from_slice(&deleted_entry);
        data.extend_from_slice(&DirEntryBuilder::new("GOODFILE", "DAT").build());

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "goodfile.dat");
        assert_eq!(entries[0].offset, 2);
    }

    #[tokio::test]
    async fn stops_at_end_of_dir_marker() {
        let mut data = Vec::new();
        data.extend_from_slice(&DirEntryBuilder::new("FIRST", "FIL").build());
        data.extend_from_slice(&[0u8; 32]); // End of directory marker
        data.extend_from_slice(&DirEntryBuilder::new("JUNK", "FIL").build()); // Should not be parsed

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "first.fil");
    }

    #[tokio::test]
    async fn test_ignores_volume_label() {
        let mut data = Vec::new();
        data.extend_from_slice(
            &DirEntryBuilder::new("MYVOLUME", "")
                .attributes(Fat32Attributes::VOLUME_LABEL)
                .build(),
        );
        data.extend_from_slice(&DirEntryBuilder::new("REALFILE", "TXT").build());

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "realfile.txt");
        assert_eq!(entries[0].offset, 2);
    }

    #[tokio::test]
    async fn raw() {
        let mut data = Vec::new();
        data.extend_from_slice(&raw_test::RAW_DATA);

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "test.txt");
        assert_eq!(entries[0].cluster, Cluster(0xb));
        assert_eq!(entries[0].attr.size, 0xd);
        assert_eq!(
            entries[1].name,
            "some-really-long-file-name-that-should-span-over-multiple-entries.txt"
        );
        assert_eq!(entries[1].cluster, Cluster(0));
        assert_eq!(entries[1].attr.size, 0);
    }

    #[tokio::test]
    async fn test_mixed_directory_listing() {
        let mut data = Vec::new();

        // 1. A standard 8.3 file
        data.extend_from_slice(
            &DirEntryBuilder::new("KERNEL", "ELF")
                .attributes(Fat32Attributes::ARCHIVE)
                .cluster(3)
                .build(),
        );

        // 2. A deleted LFN entry
        let deleted_sfn = DirEntryBuilder::new("OLDLOG~1", "TMP").build();
        let deleted_checksum = checksum_83(
            &deleted_sfn[0..8].try_into().unwrap(),
            &deleted_sfn[8..11].try_into().unwrap(),
        );
        let mut deleted_lfn_bytes = LfnBuilder::new("old-log-file.tmp", deleted_checksum)
            .build()
            .remove(0);
        deleted_lfn_bytes[0] = 0xE5;
        data.extend_from_slice(&deleted_lfn_bytes);

        // 3. A valid LFN file
        let sfn = DirEntryBuilder::new("MYNOTE~1", "MD")
            .attributes(Fat32Attributes::ARCHIVE)
            .cluster(4)
            .build();
        let checksum = checksum_83(
            &sfn[0..8].try_into().unwrap(),
            &sfn[8..11].try_into().unwrap(),
        );
        let lfn = LfnBuilder::new("my notes.md", checksum).build();
        lfn.into_iter().for_each(|e| data.extend_from_slice(&e));
        data.extend_from_slice(&sfn);

        let fs = setup_dir_test(data).await;
        let dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        let entries = collect_entries(dir_stream).await;

        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "kernel.elf");
        assert_eq!(entries[0].cluster, Cluster(3));
        assert_eq!(entries[1].name, "my notes.md");
        assert_eq!(entries[1].cluster, Cluster(4));
    }

    #[tokio::test]
    async fn rejects_oversized_lfn_sequence_and_truncated_entry() {
        // 21 consecutive LFN entries exceed MAX_LFN_CHARS (20 * 13) and must fail closed.
        let mut data = Vec::new();
        for i in 0..21u8 {
            let mut lfn = [0u8; 32];
            lfn[0] = i + 1;
            lfn[11] = 0x0F;
            data.extend_from_slice(&lfn);
        }
        data.extend_from_slice(&DirEntryBuilder::new("EVIL", "TXT").build());
        let fs = setup_dir_test(data).await;
        let mut dir_stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        assert!(matches!(
            dir_stream.next_fat32_entry().await,
            Err(KernelError::Fs(FsError::InvalidFs))
        ));

        // Truncated 16-byte directory entry must return Ok(None), not parse partial zeros.
        let fs_short = setup_dir_test(vec![b'A'; 16]).await;
        let mut short_stream = Fat32DirStream::open(fs_short, Cluster(2)).await.unwrap();
        // Overwrite max_sz directly to simulate a truncated cluster stream.
        short_stream.reader =
            Fat32Reader::new(Arc::new(MockFs::new(&[b'A'; 16], 512, 1)), Cluster(2), 16);
        assert!(short_stream.next_fat32_entry().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn rejects_nonempty_file_with_zero_cluster() {
        let sfn = DirEntryBuilder::new("BADFILE", "TXT")
            .attributes(Fat32Attributes::ARCHIVE)
            .cluster(0)
            .size(64)
            .build();
        let fs = setup_dir_test(sfn.to_vec()).await;
        let mut stream = Fat32DirStream::open(fs, Cluster(2)).await.unwrap();
        assert!(matches!(
            stream.next_fat32_entry().await,
            Err(KernelError::Fs(FsError::InvalidFs))
        ));
    }

    #[tokio::test]
    async fn fat32_rw_create_write_truncate_atomic_rename_and_remount() {
        use std::sync::Mutex;
        use vfs::{BlockDevice, Filesystem, blk::buffer::BlockBuffer};

        struct RwMemDev(Arc<Mutex<Vec<u8>>>);
        #[async_trait]
        impl BlockDevice for RwMemDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                let g = self.0.lock().unwrap();
                let start = (block_id as usize) * 512;
                buf.copy_from_slice(&g[start..start + buf.len()]);
                Ok(())
            }
            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                let mut g = self.0.lock().unwrap();
                let start = (block_id as usize) * 512;
                g[start..start + buf.len()].copy_from_slice(buf);
                Ok(())
            }
            async fn sync(&self) -> Result<()> {
                Ok(())
            }
            fn block_size(&self) -> usize {
                512
            }
        }

        // Build a minimal valid FAT32 volume: 512 B/sector, 1 sector/cluster,
        // 32 reserved sectors (FSInfo at 1), 2 FATs of 1 sector each, 64 data clusters.
        let total_sectors = 32 + 2 + 64;
        let mut img = vec![0u8; total_sectors * 512];
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1; // spc
        img[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved
        img[16] = 2; // num_fats
        img[32..36].copy_from_slice(&(total_sectors as u32).to_le_bytes());
        img[36..40].copy_from_slice(&1u32.to_le_bytes()); // fat_size_32
        img[44..48].copy_from_slice(&2u32.to_le_bytes()); // root_cluster
        img[48..50].copy_from_slice(&1u16.to_le_bytes()); // fsinfo sector
        img[71..82].copy_from_slice(b"ESP        ");
        assert_eq!(parse_fat_volume_label(&img[..512]), Some("ESP"));

        // FSInfo signatures at sector 1.
        let fsi = 512;
        img[fsi..fsi + 4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
        img[fsi + 484..fsi + 488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
        img[fsi + 508..fsi + 512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());

        // Initialize both FATs identically: cluster 0=media, 1=EOC, 2=root EOC.
        for fat_idx in 0..2 {
            let base = (32 + fat_idx) * 512;
            img[base..base + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            img[base + 4..base + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            img[base + 8..base + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }

        let backing = Arc::new(Mutex::new(img));
        let fs = crate::Fat32Filesystem::<elysia_core::test::MockCpuOps>::new(
            BlockBuffer::new(Box::new(RwMemDev(backing.clone()))),
            1,
        )
        .await
        .expect("mount initial FAT32");
        let root = fs.root_inode().await.expect("root");

        // Create temp file with LFN, write across >1 cluster, rename atomically.
        let tmp = root
            .create(
                "elysia-kernel.efi.tmp",
                FileType::File,
                FilePermissions::from_bits_retain(0o644),
                None,
            )
            .await
            .expect("create tmp");
        let payload = vec![0x5Au8; 1200];
        assert_eq!(
            tmp.write_at(0, &payload).await.expect("write"),
            payload.len()
        );
        tmp.sync().await.expect("sync");
        assert!(root.lookup("elysia-kernel.efi.tmp").await.is_ok());

        root.rename_from(
            root.clone(),
            "elysia-kernel.efi.tmp",
            "elysia-kernel.efi",
            false,
        )
        .await
        .expect("atomic rename");
        assert!(root.lookup("elysia-kernel.efi.tmp").await.is_err());

        // Verify overwrite via temp-rename + truncate + backup FAT consistency on remount.
        let tmp2 = root
            .create(
                "next.tmp",
                FileType::File,
                FilePermissions::from_bits_retain(0o644),
                None,
            )
            .await
            .expect("create tmp2");
        tmp2.write_at(0, b"UPDATED-ESP-IMAGE")
            .await
            .expect("write2");
        tmp2.truncate(7).await.expect("truncate");
        root.rename_from(root.clone(), "next.tmp", "elysia-kernel.efi", false)
            .await
            .expect("replace rename");
        root.sync().await.expect("root sync");
        drop(tmp2);
        drop(tmp);
        drop(root);
        drop(fs);

        // Remount verifies FAT0 == FAT1 byte-for-byte!
        let fs2 = crate::Fat32Filesystem::<elysia_core::test::MockCpuOps>::new(
            BlockBuffer::new(Box::new(RwMemDev(backing))),
            2,
        )
        .await
        .expect("remount verifies FAT mirror consistency");
        let root2 = fs2.root_inode().await.expect("root2");
        let file2 = root2
            .lookup("elysia-kernel.efi")
            .await
            .expect("lookup renamed");
        let mut out = vec![0u8; 32];
        let n = file2.read_at(0, &mut out).await.expect("read back");
        assert_eq!(&out[..n], b"UPDATED");

        // Self-rename fast path and case-alias rename must preserve entry & data.
        root2
            .rename_from(
                root2.clone(),
                "elysia-kernel.efi",
                "elysia-kernel.efi",
                true,
            )
            .await
            .expect("self-rename ok");
        root2
            .rename_from(
                root2.clone(),
                "elysia-kernel.efi",
                "ELYSIA-KERNEL.EFI",
                true,
            )
            .await
            .expect("case-alias rename ok");
        let aliased = root2.lookup("ELYSIA-KERNEL.EFI").await.expect("aliased");
        let mut out_alias = vec![0u8; 7];
        assert_eq!(aliased.read_at(0, &mut out_alias).await.unwrap(), 7);
        assert_eq!(&out_alias, b"UPDATED");

        // Directory cycle guard: moving ancestor directory into its own child must fail.
        let parent = root2
            .create(
                "parent",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("mkdir parent");
        let child = parent
            .create(
                "child",
                FileType::Directory,
                FilePermissions::from_bits_retain(0o755),
                None,
            )
            .await
            .expect("mkdir child");
        assert!(
            child
                .rename_from(root2.clone(), "parent", "looped", false)
                .await
                .is_err()
        );

        // Sparse hole / extending truncate over a previously written & unlinked cluster must read zeros.
        let victim = root2
            .create(
                "victim.bin",
                FileType::File,
                FilePermissions::from_bits_retain(0o644),
                None,
            )
            .await
            .expect("create victim");
        victim
            .write_at(0, &vec![0xEEu8; 512])
            .await
            .expect("poison cluster");
        drop(victim);
        root2.unlink("victim.bin").await.expect("unlink victim");

        let sparse = root2
            .create(
                "sparse.bin",
                FileType::File,
                FilePermissions::from_bits_retain(0o644),
                None,
            )
            .await
            .expect("create sparse");
        sparse.write_at(0, b"AB").await.expect("write head");
        sparse
            .write_at(600, b"Z")
            .await
            .expect("sparse write past cluster");
        let mut hole = vec![0xFFu8; 601];
        assert_eq!(sparse.read_at(0, &mut hole).await.unwrap(), 601);
        assert_eq!(&hole[..2], b"AB");
        assert!(
            hole[2..600].iter().all(|&b| b == 0),
            "sparse hole must be zero-filled"
        );
        assert_eq!(hole[600], b'Z');

        root2.unlink("ELYSIA-KERNEL.EFI").await.expect("unlink");
        assert!(root2.lookup("ELYSIA-KERNEL.EFI").await.is_err());
    }

    #[test]
    fn validates_fat_names_and_83_checksum_and_lfn_roundtrip() {
        assert!(validate_fat_name("BOOTX64.EFI").is_ok());
        assert!(validate_fat_name("..").is_err());
        assert!(validate_fat_name("a/b").is_err());
        assert!(validate_fat_name("bad:name").is_err());
        let (n, e) = generate_short_name("elysia-kernel.efi", &[]).unwrap();
        let csum = short_name_83_checksum(&n, &e);
        let lfns = encode_lfn_entries("elysia-kernel.efi", csum).unwrap();
        assert_eq!(lfns.len(), 2);
        assert_eq!(lfns[0][0], 0x42);
        assert_eq!(lfns[0][13], csum);
        assert_eq!(lfns[1][0], 0x01);
        assert_eq!(lfns[1][13], csum);
        let (n2, e2) = generate_short_name(
            "elysia-kernel.efi",
            &[{
                let mut x = [b' '; 11];
                x[..8].copy_from_slice(&n);
                x[8..].copy_from_slice(&e);
                x
            }],
        )
        .unwrap();
        assert_ne!((n, e), (n2, e2));
    }

    #[tokio::test]
    async fn fat32_real_cpuops_masks_and_restores_irqs() {
        use core::sync::atomic::{AtomicUsize, Ordering};
        use elysia_core::CpuOps;
        use std::sync::Mutex;
        use vfs::{BlockDevice, Filesystem, blk::buffer::BlockBuffer};

        static DISABLE_CALLS: AtomicUsize = AtomicUsize::new(0);
        static RESTORE_CALLS: AtomicUsize = AtomicUsize::new(0);
        static NEXT_TOKEN: AtomicUsize = AtomicUsize::new(1);

        struct CountingCpu;

        impl CpuOps for CountingCpu {
            type InterruptFlags = usize;

            fn id() -> usize {
                0
            }

            fn halt() -> ! {
                loop {
                    core::hint::spin_loop();
                }
            }

            fn disable_interrupts() -> Self::InterruptFlags {
                DISABLE_CALLS.fetch_add(1, Ordering::Relaxed);
                NEXT_TOKEN.fetch_add(1, Ordering::Relaxed)
            }

            fn restore_interrupt_state(flags: Self::InterruptFlags) {
                assert!(
                    flags != 0,
                    "restore_interrupt_state must receive saved token"
                );
                RESTORE_CALLS.fetch_add(1, Ordering::Relaxed);
            }

            fn enable_interrupts() {}
        }

        struct RwMemDev(Arc<Mutex<Vec<u8>>>);
        #[async_trait]
        impl BlockDevice for RwMemDev {
            async fn read(&self, block_id: u64, buf: &mut [u8]) -> Result<()> {
                let g = self.0.lock().unwrap();
                let start = (block_id as usize) * 512;
                buf.copy_from_slice(&g[start..start + buf.len()]);
                Ok(())
            }
            async fn write(&self, block_id: u64, buf: &[u8]) -> Result<()> {
                let mut g = self.0.lock().unwrap();
                let start = (block_id as usize) * 512;
                g[start..start + buf.len()].copy_from_slice(buf);
                Ok(())
            }
            async fn sync(&self) -> Result<()> {
                Ok(())
            }
            fn block_size(&self) -> usize {
                512
            }
        }

        let total_sectors = 32 + 2 + 16;
        let mut img = vec![0u8; total_sectors * 512];
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1;
        img[14..16].copy_from_slice(&32u16.to_le_bytes());
        img[16] = 2;
        img[32..36].copy_from_slice(&(total_sectors as u32).to_le_bytes());
        img[36..40].copy_from_slice(&1u32.to_le_bytes());
        img[44..48].copy_from_slice(&2u32.to_le_bytes());
        img[48..50].copy_from_slice(&1u16.to_le_bytes());
        for fat_idx in 0..2 {
            let base = (32 + fat_idx) * 512;
            img[base..base + 4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
            img[base + 4..base + 8].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
            img[base + 8..base + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        }

        let backing = Arc::new(Mutex::new(img));
        let d0 = DISABLE_CALLS.load(Ordering::Relaxed);
        let r0 = RESTORE_CALLS.load(Ordering::Relaxed);

        let fs = crate::Fat32Filesystem::<CountingCpu>::new(
            BlockBuffer::new(Box::new(RwMemDev(backing))),
            1,
        )
        .await
        .expect("mount FAT32 with CountingCpu");
        let _ = fs.statfs().await.expect("statfs");
        let root = fs.root_inode().await.expect("root");
        let f = root
            .create(
                "boot.cfg",
                FileType::File,
                FilePermissions::from_bits_retain(0o644),
                None,
            )
            .await
            .expect("create");
        assert_eq!(f.write_at(0, b"ok").await.expect("write"), 2);
        let mut out = [0u8; 2];
        assert_eq!(f.read_at(0, &mut out).await.expect("read"), 2);
        assert_eq!(&out, b"ok");
        f.sync().await.expect("sync");

        let d1 = DISABLE_CALLS.load(Ordering::Relaxed);
        let r1 = RESTORE_CALLS.load(Ordering::Relaxed);
        assert!(
            d1 - d0 >= 6,
            "expected FAT32/File/BlockBuffer mutex IRQ masking"
        );
        assert_eq!(d1 - d0, r1 - r0, "IRQ disable/restore must stay balanced");
    }
}
