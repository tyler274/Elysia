use vstd::prelude::*;

verus! {

pub const RISCV_HWPROBE_WHICH_CPUS: u32 = 1u32 << 0;
pub const MAX_HWPROBE_PAIRS: u64 = 64;
pub const PLIC_MAX_SOURCES: u32 = 1023;
pub const PLIC_MAX_CONTEXTS: u32 = 15872;
pub const SSTATUS_SIE: u64 = 1u64 << 1;
pub const SSTATUS_SPIE: u64 = 1u64 << 5;
pub const SSTATUS_SPP: u64 = 1u64 << 8;
pub const SSTATUS_SUM: u64 = 1u64 << 18;
pub const SSTATUS_SD: u64 = 1u64 << 63;
pub const RVV_NUM_REGS: u64 = 32;

pub const fn priority_is_masked(priority: u32, threshold: u32) -> (out: bool)
    ensures
        out <==> (priority == 0 || priority <= threshold),
{
    priority == 0 || priority <= threshold
}

pub const fn next_timer_deadline(now: u64, delta: u64) -> (out: Option<u64>)
    ensures
        match out {
            Some(dl) => delta > 0 && dl > now && dl == now + delta,
            None => delta == 0 || now as nat + delta as nat > u64::MAX as nat,
        },
{
    if delta == 0 {
        None
    } else if now <= u64::MAX - delta {
        Some(now + delta)
    } else {
        None
    }
}

pub const fn validate_hwprobe_args_ok(
    pair_count: u64,
    cpusetsize: u64,
    has_cpus: bool,
    flags: u32,
) -> (out: bool)
    ensures
        out ==> (
            (flags & !RISCV_HWPROBE_WHICH_CPUS) == 0
            && pair_count <= MAX_HWPROBE_PAIRS
            && (cpusetsize != 0) == has_cpus
            && ((flags & RISCV_HWPROBE_WHICH_CPUS) != 0 ==> has_cpus)
        ),
{
    if (flags & !RISCV_HWPROBE_WHICH_CPUS) != 0 {
        return false;
    }
    if pair_count > MAX_HWPROBE_PAIRS {
        return false;
    }
    if cpusetsize == 0 && has_cpus {
        return false;
    }
    if cpusetsize != 0 && !has_cpus {
        return false;
    }
    if (flags & RISCV_HWPROBE_WHICH_CPUS) != 0 && !has_cpus {
        return false;
    }
    true
}

pub const fn sstatus_prepare_user_return(raw: u64) -> (out: u64)
    ensures
        (out & SSTATUS_SPP) == 0,
        (out & SSTATUS_SIE) == 0,
        (out & SSTATUS_SUM) == 0,
        (out & SSTATUS_SPIE) != 0,
{
    let cleared = raw & !(SSTATUS_SPP | SSTATUS_SIE | SSTATUS_SUM);
    let out = cleared | SSTATUS_SPIE;
    proof {
        assert((out & SSTATUS_SPP) == 0) by (bit_vector)
            requires out == ((raw & !(SSTATUS_SPP | SSTATUS_SIE | SSTATUS_SUM)) | SSTATUS_SPIE);
        assert((out & SSTATUS_SIE) == 0) by (bit_vector)
            requires out == ((raw & !(SSTATUS_SPP | SSTATUS_SIE | SSTATUS_SUM)) | SSTATUS_SPIE);
        assert((out & SSTATUS_SUM) == 0) by (bit_vector)
            requires out == ((raw & !(SSTATUS_SPP | SSTATUS_SIE | SSTATUS_SUM)) | SSTATUS_SPIE);
        assert((out & SSTATUS_SPIE) != 0) by (bit_vector)
            requires out == ((raw & !(SSTATUS_SPP | SSTATUS_SIE | SSTATUS_SUM)) | SSTATUS_SPIE);
    }
    out
}

pub const MAX_PHYS_ADDR: u64 = 0x00FF_FFFF_FFFF_FFFF;

pub const fn validate_hart_start_addr_ok(addr: u64) -> (out: bool)
    ensures
        out ==> (addr != 0 && (addr & 3u64) == 0 && addr <= MAX_PHYS_ADDR),
{
    if addr == 0 || (addr & 3u64) != 0 || addr > MAX_PHYS_ADDR {
        false
    } else {
        true
    }
}

pub const fn rvv_context_bytes(vlen: u32) -> (out: u64)
    requires
        64 <= vlen && vlen <= 65536,
    ensures
        out == ((vlen / 8) as u64) * RVV_NUM_REGS,
        out <= 262144,
{
    let vlenb = (vlen / 8) as u64;
    vlenb * RVV_NUM_REGS
}

pub const fn hsm_can_start(state: u64) -> (out: bool)
    ensures
        out <==> state == 1,
{
    state == 1
}

pub const fn hsm_can_stop(state: u64) -> (out: bool)
    ensures
        out <==> state == 0,
{
    state == 0
}

} // verus!

fn main() {}
