//! Pure-Rust `#![no_std]` OpenZFS Block Cloning Table (`BRT`) entry codec and
//! refcount-conservation state machine.
//!
//! Covers both `com.fudosecurity:block_cloning` and the endian-fixed
//! `com.truenas:block_cloning_endian` on-disk layout (`BrtEndian`).

use alloc::collections::BTreeMap;

use crate::error::ZfsError;

/// Serialized size of a single [`BrtEntry`] record in bytes.
pub const BRT_ENTRY_SIZE: usize = 32;

/// Endianness flag matching `com.truenas:block_cloning_endian` vs legacy native.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrtEndian {
    /// Big-endian canonical encoding (`block_cloning_endian`).
    Big,
    /// Little-endian host-order encoding.
    Little,
}

/// On-disk Block Cloning Table entry tracking shared physical extent refcounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BrtEntry {
    /// Physical vdev byte offset of the cloned block.
    pub offset: u64,
    /// Physical allocated byte size (`psize` / `asize`).
    pub size: u64,
    /// Number of active block-pointer references sharing this extent (`>= 1` while live).
    pub refcnt: u64,
    /// Birth transaction group (`txg`) of the original allocation.
    pub birth_txg: u64,
}

impl BrtEntry {
    /// Encode this entry into a fixed 32-byte record using `endian`.
    #[must_use]
    pub const fn encode(&self, endian: BrtEndian) -> [u8; BRT_ENTRY_SIZE] {
        let (b0, b1, b2, b3) = match endian {
            BrtEndian::Big => (
                self.offset.to_be_bytes(),
                self.size.to_be_bytes(),
                self.refcnt.to_be_bytes(),
                self.birth_txg.to_be_bytes(),
            ),
            BrtEndian::Little => (
                self.offset.to_le_bytes(),
                self.size.to_le_bytes(),
                self.refcnt.to_le_bytes(),
                self.birth_txg.to_le_bytes(),
            ),
        };
        [
            b0[0], b0[1], b0[2], b0[3], b0[4], b0[5], b0[6], b0[7], b1[0], b1[1], b1[2], b1[3],
            b1[4], b1[5], b1[6], b1[7], b2[0], b2[1], b2[2], b2[3], b2[4], b2[5], b2[6], b2[7],
            b3[0], b3[1], b3[2], b3[3], b3[4], b3[5], b3[6], b3[7],
        ]
    }

    /// Decode a 32-byte BRT record using `endian`, rejecting truncated buffers.
    pub fn decode(bytes: &[u8], endian: BrtEndian) -> Result<Self, ZfsError> {
        if bytes.len() < BRT_ENTRY_SIZE {
            return Err(ZfsError::InvalidDmuObject("brt entry truncated"));
        }
        let read_u64 = |start: usize| -> u64 {
            let chunk = [
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ];
            match endian {
                BrtEndian::Big => u64::from_be_bytes(chunk),
                BrtEndian::Little => u64::from_le_bytes(chunk),
            }
        };
        Ok(Self {
            offset: read_u64(0),
            size: read_u64(8),
            refcnt: read_u64(16),
            birth_txg: read_u64(24),
        })
    }
}

/// Outcome of releasing a cloned block reference from [`BrtTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BrtReleaseOutcome {
    /// Entry remains live with the updated reference count (`>= 1`).
    Decremented { refcnt: u64 },
    /// Final reference dropped (`1 -> 0`); backing extent may now be freed.
    Freed { offset: u64, size: u64 },
}

/// Pure-safe in-memory Block Cloning Table preserving refcount conservation.
#[derive(Clone, Debug, Default)]
pub struct BrtTable {
    entries: BTreeMap<u64, BrtEntry>,
    cloned_bytes: u64,
}

impl BrtTable {
    /// Creates an empty BRT table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of distinct live cloned extents tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no live cloned extents remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total saved bytes across all active clones (`sum((refcnt - 1) * size)`).
    #[must_use]
    pub const fn saved_bytes(&self) -> u64 {
        self.cloned_bytes
    }

    /// Looks up an active entry by physical vdev offset.
    #[must_use]
    pub fn get(&self, offset: u64) -> Option<&BrtEntry> {
        self.entries.get(&offset)
    }

    /// Records the first clone of an existing physical extent (`refcnt` becomes `2`).
    ///
    /// If `offset` is already tracked, increments its reference count (verifying
    /// matching `size` and `birth_txg` to prevent silent extent aliasing).
    pub fn clone_block(&mut self, offset: u64, size: u64, birth_txg: u64) -> Result<u64, ZfsError> {
        if size == 0 {
            return Err(ZfsError::InvalidDmuObject("brt clone size must be > 0"));
        }
        if let Some(existing) = self.entries.get_mut(&offset) {
            if existing.size != size || existing.birth_txg != birth_txg {
                return Err(ZfsError::InvalidDmuObject(
                    "brt clone metadata mismatch for existing offset",
                ));
            }
            let next = existing
                .refcnt
                .checked_add(1)
                .ok_or(ZfsError::InvalidDmuObject("brt refcnt overflow"))?;
            let next_saved = self
                .cloned_bytes
                .checked_add(size)
                .ok_or(ZfsError::InvalidDmuObject("brt saved_bytes overflow"))?;
            existing.refcnt = next;
            self.cloned_bytes = next_saved;
            Ok(next)
        } else {
            // First clone links a second block pointer to the original allocation.
            let next_saved = self
                .cloned_bytes
                .checked_add(size)
                .ok_or(ZfsError::InvalidDmuObject("brt saved_bytes overflow"))?;
            self.entries.insert(
                offset,
                BrtEntry {
                    offset,
                    size,
                    refcnt: 2,
                    birth_txg,
                },
            );
            self.cloned_bytes = next_saved;
            Ok(2)
        }
    }

    /// Releases one reference to `offset`, freeing the extent only at `1 -> 0`.
    pub fn release_block(&mut self, offset: u64) -> Result<BrtReleaseOutcome, ZfsError> {
        let entry = self
            .entries
            .get_mut(&offset)
            .ok_or(ZfsError::InvalidDmuObject("brt offset not found"))?;
        if entry.refcnt == 0 {
            return Err(ZfsError::InvalidDmuObject("brt refcnt already zero"));
        }
        if entry.refcnt > 1 {
            entry.refcnt -= 1;
            self.cloned_bytes = self.cloned_bytes.saturating_sub(entry.size);
            return Ok(BrtReleaseOutcome::Decremented {
                refcnt: entry.refcnt,
            });
        }
        let size = entry.size;
        self.entries.remove(&offset);
        Ok(BrtReleaseOutcome::Freed { offset, size })
    }

    /// Verifies exact conservation: `saved_bytes == sum((e.refcnt - 1) * e.size)`.
    #[must_use]
    pub fn is_balanced(&self) -> bool {
        let mut expected = 0u64;
        for entry in self.entries.values() {
            if entry.refcnt == 0 {
                return false;
            }
            let Some(added) = (entry.refcnt - 1).checked_mul(entry.size) else {
                return false;
            };
            let Some(sum) = expected.checked_add(added) else {
                return false;
            };
            expected = sum;
        }
        expected == self.cloned_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn brt_entry_roundtrips_both_endians_and_rejects_truncation() {
        let entry = BrtEntry {
            offset: 0x0012_3456_789A_BCDE,
            size: 128 * 1024,
            refcnt: 7,
            birth_txg: 42,
        };
        let be = entry.encode(BrtEndian::Big);
        let le = entry.encode(BrtEndian::Little);
        assert_ne!(be, le);
        assert_eq!(BrtEntry::decode(&be, BrtEndian::Big).unwrap(), entry);
        assert_eq!(BrtEntry::decode(&le, BrtEndian::Little).unwrap(), entry);
        assert!(BrtEntry::decode(&be[..BRT_ENTRY_SIZE - 1], BrtEndian::Big).is_err());
    }

    #[test]
    fn brt_table_enforces_refcnt_conservation_and_no_premature_free() {
        let mut brt = BrtTable::new();
        assert_eq!(brt.clone_block(0x1000, 4096, 10).unwrap(), 2);
        assert_eq!(brt.saved_bytes(), 4096);
        assert!(brt.is_balanced());

        // Second clone increments to 3; metadata mismatch fails closed.
        assert_eq!(brt.clone_block(0x1000, 4096, 10).unwrap(), 3);
        assert!(brt.clone_block(0x1000, 8192, 10).is_err());
        assert!(brt.clone_block(0x1000, 4096, 11).is_err());
        assert_eq!(brt.saved_bytes(), 8192);
        assert!(brt.is_balanced());

        // Releases keep extent live until 1 -> 0.
        assert_eq!(
            brt.release_block(0x1000).unwrap(),
            BrtReleaseOutcome::Decremented { refcnt: 2 }
        );
        assert_eq!(
            brt.release_block(0x1000).unwrap(),
            BrtReleaseOutcome::Decremented { refcnt: 1 }
        );
        assert_eq!(brt.saved_bytes(), 0);
        assert!(brt.is_balanced());
        assert_eq!(
            brt.release_block(0x1000).unwrap(),
            BrtReleaseOutcome::Freed {
                offset: 0x1000,
                size: 4096,
            }
        );
        assert!(brt.is_empty());
        assert!(brt.is_balanced());
        assert!(brt.release_block(0x1000).is_err());
    }
}
