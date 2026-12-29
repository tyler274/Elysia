use vstd::prelude::*;

verus! {

pub const MAX_PROC_CPUS: usize = 256;
pub const MAX_COMM_BYTES: usize = 15;
pub const MAX_ENTROPY_AVAIL_BITS: u32 = 4096;

pub const fn clamp_proc_cpus(cpu_count: usize) -> (out: usize)
    ensures
        out >= 1,
        out <= MAX_PROC_CPUS,
        (cpu_count >= 1 && cpu_count <= MAX_PROC_CPUS) ==> out == cpu_count,
{
    if cpu_count < 1 {
        1
    } else if cpu_count > MAX_PROC_CPUS {
        MAX_PROC_CPUS
    } else {
        cpu_count
    }
}

pub const fn clamp_entropy_avail(bits: u32) -> (out: u32)
    ensures
        out <= MAX_ENTROPY_AVAIL_BITS,
        bits <= MAX_ENTROPY_AVAIL_BITS ==> out == bits,
        bits > MAX_ENTROPY_AVAIL_BITS ==> out == MAX_ENTROPY_AVAIL_BITS,
{
    if bits > MAX_ENTROPY_AVAIL_BITS {
        MAX_ENTROPY_AVAIL_BITS
    } else {
        bits
    }
}

pub const fn mask_online_cpu_byte(byte_idx: usize, val: u8, active_cpus: usize) -> (out: u8)
    requires
        byte_idx < 32,
        active_cpus >= 1 && active_cpus <= 256,
    ensures
        byte_idx * 8 >= active_cpus ==> out == 0u8,
        byte_idx * 8 < active_cpus ==> (out & !val) == 0u8,
{
    let base = byte_idx * 8;
    if base >= active_cpus {
        0u8
    } else if active_cpus - base < 8 {
        let shift = (active_cpus - base) as u8;
        proof {
            assert(1u8 <= shift && shift <= 7u8);
            assert((1u8 << shift) >= 2u8) by (bit_vector)
                requires 1u8 <= shift && shift <= 7u8;
        }
        let valid = (1u8 << shift) - 1u8;
        let out = val & valid;
        proof {
            assert(((val & valid) & !val) == 0u8) by (bit_vector);
        }
        out
    } else {
        proof {
            assert((val & !val) == 0u8) by (bit_vector);
        }
        val
    }
}

pub const fn clamp_comm_len(base_len: usize) -> (out: usize)
    ensures
        out <= MAX_COMM_BYTES,
        base_len <= MAX_COMM_BYTES ==> out == base_len,
{
    if base_len > MAX_COMM_BYTES {
        MAX_COMM_BYTES
    } else {
        base_len
    }
}

pub const fn saturating_blocks_available(free_blocks: u64, reserved: u64) -> (out: u64)
    ensures
        out <= free_blocks,
        reserved >= free_blocks ==> out == 0u64,
        reserved < free_blocks ==> out == free_blocks - reserved,
{
    if reserved >= free_blocks {
        0u64
    } else {
        free_blocks - reserved
    }
}

pub const fn fat32_data_blocks(total_sectors: u64, data_start: u64, spc: u64) -> (out: u64)
    requires
        spc >= 1,
    ensures
        total_sectors <= data_start ==> out == 0u64,
        total_sectors > data_start ==> out as int == (total_sectors - data_start) / (spc as int),
{
    if total_sectors <= data_start {
        0u64
    } else {
        (total_sectors - data_start) / spc
    }
}

fn main() {}

} // verus!
