use vstd::prelude::*;

verus! {

pub spec const DNODE_SIZE: u64 = 512;
pub spec const DNODE_CORE_SIZE: u64 = 64;
pub spec const BLKPTR_SIZE: u64 = 128;
pub spec const ZAP_LEAF_CHUNKSIZE: u64 = 24;
pub spec const ZAP_LEAF_ARRAY_BYTES: u64 = 21;
pub spec const ZAP_HASH_MASK: u64 = 0xFFFF_FFF0_0000_0000u64;
pub spec const ZAP_HASH_LOW_MASK: u64 = 0x0000_000F_FFFF_FFFFu64;

pub open spec fn crc64_step(x: u64, poly: u64) -> u64 {
    (x >> 1) ^ (if (x & 1) != 0 { poly } else { 0u64 })
}

proof fn lemma_zap_hash_mask_clears_low_36_bits(crc: u64)
    ensures
        ((crc & ZAP_HASH_MASK) & ZAP_HASH_LOW_MASK) == 0u64,
{
    assert(((crc & ZAP_HASH_MASK) & ZAP_HASH_LOW_MASK) == 0u64) by (bit_vector);
}

proof fn lemma_zap_hash_mask_preserves_top_28_bits(crc: u64)
    ensures
        ((crc & ZAP_HASH_MASK) >> 36) == (crc >> 36),
{
    assert(((crc & ZAP_HASH_MASK) >> 36) == (crc >> 36)) by (bit_vector);
}

proof fn lemma_crc64_masks_complementary()
    ensures
        (ZAP_HASH_MASK | ZAP_HASH_LOW_MASK) == 0xFFFF_FFFF_FFFF_FFFFu64,
        (ZAP_HASH_MASK & ZAP_HASH_LOW_MASK) == 0u64,
{
    assert((ZAP_HASH_MASK | ZAP_HASH_LOW_MASK) == 0xFFFF_FFFF_FFFF_FFFFu64) by (bit_vector);
    assert((ZAP_HASH_MASK & ZAP_HASH_LOW_MASK) == 0u64) by (bit_vector);
}

proof fn lemma_crc64_step_deterministic_even_odd(x: u64, poly: u64)
    ensures
        (x & 1u64) == 0u64 ==> crc64_step(x, poly) == (x >> 1),
        (x & 1u64) == 1u64 ==> crc64_step(x, poly) == ((x >> 1) ^ poly),
{
    assert((x & 1u64) == 0u64 ==> ((x >> 1) ^ 0u64) == (x >> 1)) by (bit_vector);
    assert((x & 1u64) == 0u64 || (x & 1u64) == 1u64) by (bit_vector);
}

proof fn lemma_dnode_total_size_no_overflow(extra_slots: u8)
    ensures
        ((extra_slots as u64) + 1) * DNODE_SIZE <= 131_072u64,
        ((extra_slots as u64) + 1) * DNODE_SIZE >= DNODE_SIZE,
{
    assert(extra_slots <= 255);
}

proof fn lemma_dnode_bp_end_no_overflow(nblkptr: u8)
    ensures
        DNODE_CORE_SIZE + (nblkptr as u64) * BLKPTR_SIZE <= 32_704u64,
        DNODE_CORE_SIZE + (nblkptr as u64) * BLKPTR_SIZE >= DNODE_CORE_SIZE,
{
    assert(nblkptr <= 255);
}

proof fn lemma_dnode_bonus_capacity_partition(
    total_size: u64,
    bp_end: u64,
    spill_bytes: u64,
    bonus_len: u64,
)
    requires
        bp_end + spill_bytes <= total_size,
        total_size <= 131_072u64,
        bonus_len <= total_size - bp_end - spill_bytes,
    ensures
        bp_end + bonus_len <= total_size - spill_bytes,
{
}

proof fn lemma_indirect_epb_shift_strictly_bounded(indblkshift: u8)
    requires
        indblkshift >= 7u8,
        indblkshift <= 70u8,
    ensures
        ((indblkshift - 7u8) as u64) < 64u64,
        (1u64 << ((indblkshift - 7u8) as u64)) >= 1u64,
{
    let s = (indblkshift - 7u8) as u64;
    assert(s < 64u64);
    assert((s < 64u64) ==> (1u64 << s) >= 1u64) by (bit_vector);
}

proof fn lemma_zap_leaf_array_chunk_fits_in_chunk()
    ensures
        1u64 + ZAP_LEAF_ARRAY_BYTES + 2u64 == ZAP_LEAF_CHUNKSIZE,
{
}

proof fn lemma_zap_leaf_chain_take_bounded(total_bytes: nat, written: nat)
    requires
        written < total_bytes,
    ensures
        ({
            let rem = total_bytes - written;
            let take: int = if 21 < rem { 21 } else { rem };
            take >= 1 && take <= 21 && written + take <= total_bytes
        }),
{
}

proof fn lemma_micro_zap_max_entries_fits(block_size: nat)
    requires
        block_size >= 512,
        block_size <= 16_384,
        block_size % 512 == 0,
    ensures
        ({
            let max_entries = (block_size - 64) / 64;
            64 + max_entries * 64 <= block_size
        }),
{
}

proof fn lemma_fat_zap_div_ceil_covers_raw_len(len: nat)
    requires
        len <= 65_536,
    ensures
        ({
            let nchunks: nat = if len == 0 {
                1
            } else {
                (len + 20) / 21
            };
            nchunks >= 1 && nchunks * 21 >= len
        }),
{
}

fn main() {}

} // verus!
