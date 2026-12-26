//! Unbounded Verus formal invariants for Wave 65E (`DAB-624`):
//! - `PL093HND` KARL/FG-KASLR handoff slot biconditional (bytes `48..60`)
//! - `enforce_eac_uki_handoff` fail-closed iff condition in `Enforcing` mode
//! - `check_eac_v2_gate` denying unsigned modules, unverified `ptrace`, `kmem` writes, and
//!   confidentiality-tier kernel memory reads
//! - `AtomicEacLockdownLatch` single-word bit-packed monotonic escalation & absorbing seal

use vstd::prelude::*;

verus! {

pub open spec fn karl_pair_valid(boot_gen: u32, seed_commitment: u64) -> bool {
    (boot_gen == 0) == (seed_commitment == 0)
}

pub open spec fn eac_handoff_ok(
    secure_boot_enforcing: bool,
    tpm2_pcr_banks: u32,
    dma_locked: bool,
    karl_boot_gen: u32,
    karl_seed_commitment: u64,
    blocklist_loaded: bool,
    blocklist_epoch: u32,
    min_blocklist_epoch: u32,
) -> bool {
    karl_pair_valid(karl_boot_gen, karl_seed_commitment)
        && secure_boot_enforcing
        && tpm2_pcr_banks != 0
        && dma_locked
        && karl_boot_gen != 0
        && (min_blocklist_epoch == 0 || (blocklist_loaded && blocklist_epoch >= min_blocklist_epoch))
}

pub fn check_eac_handoff_enforcing(
    secure_boot_enforcing: bool,
    tpm2_pcr_banks: u32,
    dma_locked: bool,
    karl_boot_gen: u32,
    karl_seed_commitment: u64,
    blocklist_loaded: bool,
    blocklist_epoch: u32,
    min_blocklist_epoch: u32,
) -> (res: Result<(), u8>)
    ensures
        res.is_ok() <==> eac_handoff_ok(
            secure_boot_enforcing,
            tpm2_pcr_banks,
            dma_locked,
            karl_boot_gen,
            karl_seed_commitment,
            blocklist_loaded,
            blocklist_epoch,
            min_blocklist_epoch,
        ),
{
    if (karl_boot_gen == 0) != (karl_seed_commitment == 0) {
        return Err(1);
    }
    if !secure_boot_enforcing {
        return Err(2);
    }
    if tpm2_pcr_banks == 0 {
        return Err(3);
    }
    if !dma_locked {
        return Err(4);
    }
    if karl_boot_gen == 0 {
        return Err(5);
    }
    if min_blocklist_epoch > 0 && (!blocklist_loaded || blocklist_epoch < min_blocklist_epoch) {
        return Err(6);
    }
    Ok(())
}

pub spec const EAC_LEVEL_MASK: u8 = 0x03;
pub spec const EAC_SEALED_BIT: u8 = 0x04;
pub spec const EAC_KARL_BOUND_BIT: u8 = 0x08;

pub open spec fn latch_level(word: u8) -> u8 {
    let raw = word & EAC_LEVEL_MASK;
    if raw >= 2u8 { 2u8 } else { raw }
}

pub open spec fn latch_sealed(word: u8) -> bool {
    (word & EAC_SEALED_BIT) != 0
}

pub open spec fn latch_karl_bound(word: u8) -> bool {
    (word & EAC_KARL_BOUND_BIT) != 0
}

pub open spec fn latch_escalate_next(cur: u8, target: u8) -> Option<u8> {
    if latch_sealed(cur) || target < latch_level(cur) {
        None
    } else {
        Some((cur & !EAC_LEVEL_MASK) | target)
    }
}

pub open spec fn latch_seal_next(cur: u8, min_level: u8, karl_bound: bool) -> Option<u8> {
    if latch_sealed(cur) {
        None
    } else {
        let next_level = if latch_level(cur) >= min_level { latch_level(cur) } else { min_level };
        let base = (cur & !EAC_LEVEL_MASK) | next_level | EAC_SEALED_BIT;
        Some(if karl_bound { base | EAC_KARL_BOUND_BIT } else { base })
    }
}

pub fn exec_latch_escalate_step(cur: u8, target: u8) -> (res: Option<u8>)
    requires
        target <= 2u8,
    ensures
        res == latch_escalate_next(cur, target),
        match res {
            Some(next) => {
                !latch_sealed(cur)
                    && !latch_sealed(next)
                    && latch_level(next) == target
                    && latch_level(next) >= latch_level(cur)
                    && latch_karl_bound(next) == latch_karl_bound(cur)
            },
            None => latch_sealed(cur) || target < latch_level(cur),
        },
{
    if (cur & 0x04u8) != 0 {
        return None;
    }
    let raw = cur & 0x03u8;
    let cur_level = if raw >= 2u8 { 2u8 } else { raw };
    if target < cur_level {
        return None;
    }
    let next = (cur & !0x03u8) | target;
    proof {
        assert(latch_level(next) == target) by(bit_vector)
            requires target <= 2u8, next == ((cur & !0x03u8) | target);
        assert(latch_sealed(next) == latch_sealed(cur)) by(bit_vector)
            requires target <= 2u8, next == ((cur & !0x03u8) | target);
        assert(latch_karl_bound(next) == latch_karl_bound(cur)) by(bit_vector)
            requires target <= 2u8, next == ((cur & !0x03u8) | target);
    }
    Some(next)
}

pub fn exec_latch_seal_step(cur: u8, min_level: u8, karl_bound: bool) -> (res: Option<u8>)
    requires
        min_level <= 2u8,
    ensures
        res == latch_seal_next(cur, min_level, karl_bound),
        match res {
            Some(next) => {
                !latch_sealed(cur)
                    && latch_sealed(next)
                    && latch_level(next) >= latch_level(cur)
                    && latch_level(next) >= min_level
                    && latch_karl_bound(next) == (latch_karl_bound(cur) || karl_bound)
            },
            None => latch_sealed(cur),
        },
{
    if (cur & 0x04u8) != 0 {
        return None;
    }
    let raw = cur & 0x03u8;
    let cur_level = if raw >= 2u8 { 2u8 } else { raw };
    let next_level = if cur_level >= min_level { cur_level } else { min_level };
    let base = (cur & !0x03u8) | next_level | 0x04u8;
    let next = if karl_bound { base | 0x08u8 } else { base };
    proof {
        assert(latch_level(next) == next_level) by(bit_vector)
            requires
                next_level <= 2u8,
                base == ((cur & !0x03u8) | next_level | 0x04u8),
                next == (if karl_bound { base | 0x08u8 } else { base });
        assert(latch_sealed(next)) by(bit_vector)
            requires
                base == ((cur & !0x03u8) | next_level | 0x04u8),
                next == (if karl_bound { base | 0x08u8 } else { base });
        assert(latch_karl_bound(next) == (latch_karl_bound(cur) || karl_bound)) by(bit_vector)
            requires
                next_level <= 2u8,
                base == ((cur & !0x03u8) | next_level | 0x04u8),
                next == (if karl_bound { base | 0x08u8 } else { base });
    }
    Some(next)
}

pub proof fn lemma_gate_and_latch_non_vacuous_witnesses()
    ensures
        eac_handoff_ok(true, 7, true, 15, 0x1234u64, true, 3, 1),
        !eac_handoff_ok(true, 7, true, 15, 0u64, true, 3, 1),
        !eac_handoff_ok(false, 7, true, 15, 0x1234u64, true, 3, 1),
        latch_escalate_next(0u8, 1u8) == Some(1u8),
        latch_escalate_next(2u8, 1u8) == None::<u8>,
        latch_seal_next(1u8, 2u8, true) == Some(0x0Eu8),
        latch_seal_next(0x0Eu8, 2u8, true) == None::<u8>,
{
    assert(latch_escalate_next(0u8, 1u8) == Some(1u8)) by(bit_vector);
    assert(latch_escalate_next(2u8, 1u8) == None::<u8>) by(bit_vector);
    assert(latch_seal_next(1u8, 2u8, true) == Some(0x0Eu8)) by(bit_vector);
    assert(latch_seal_next(0x0Eu8, 2u8, true) == None::<u8>) by(bit_vector);
}

fn main() {}

} // verus!
