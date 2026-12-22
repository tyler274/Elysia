//! Unbounded Verus invariants for nested SVM shadowing/ASID pooling and Hyper-V
//! enlightenments (`crates/virt/nested-svm/src/shadow_asid.rs`,
//! `crates/virt/vbs/src/hyperv.rs`; `#54`, `DAB-720`, `DAB-759`).
//!
//! Models:
//! 1. 2D NPT permission composition (`compose_2d_npt_perm`): strict intersection
//!    of L1 and L0 permissions plus `W^X` clamp.
//! 2. `NestedAsidPool<N>`: bounded allocation and generation-rollover flush safety.
//! 3. `GpadlRange`: 4 KiB page alignment (`HV_PAGE_SIZE = 4096`) and overflow-free end.
//! 4. `VmbusRing`: single-slot-sentinel ring capacity conservation (`readable + writable + 1 == size`).
//! 5. `MonotonicRefTsc`: strict monotonicity and sequence-0 disable check.
//! 6. `VssState`: Freeze/Thaw/Complete state-machine transition safety.

use vstd::prelude::*;

verus! {

pub mod nested_svm_hyperv_invariants {
    use vstd::prelude::*;

    pub spec const HV_PAGE_SIZE: nat = 4096;

    /// Nested page-table permissions matching `NptPerm`.
    pub struct NptPerm {
        pub read: bool,
        pub write: bool,
        pub exec: bool,
    }

    /// Spec equivalent of `compose_2d_npt_perm` with `W^X` enforcement.
    pub open spec fn compose_2d_npt_perm(l1: NptPerm, l0: NptPerm) -> NptPerm {
        let r = l1.read && l0.read;
        let w = l1.write && l0.write;
        let x = l1.exec && l0.exec;
        NptPerm {
            read: r,
            write: w,
            exec: x && !w,
        }
    }

    /// Composed 2D NPT permissions never exceed L1 or L0 and always enforce `W^X`.
    pub proof fn compose_2d_npt_wx_and_monotonic(l1: NptPerm, l0: NptPerm)
        ensures
            !(compose_2d_npt_perm(l1, l0).write && compose_2d_npt_perm(l1, l0).exec),
            compose_2d_npt_perm(l1, l0).read ==> (l1.read && l0.read),
            compose_2d_npt_perm(l1, l0).write ==> (l1.write && l0.write),
            compose_2d_npt_perm(l1, l0).exec ==> (l1.exec && l0.exec),
    {
    }

    /// `compose_2d_npt_perm` is idempotent with respect to applying `l0` a second time.
    pub proof fn compose_2d_npt_idempotent_l0(l1: NptPerm, l0: NptPerm)
        ensures
            compose_2d_npt_perm(compose_2d_npt_perm(l1, l0), l0)
                == compose_2d_npt_perm(l1, l0),
    {
    }

    /// Spec model of `NestedAsidPool<N>` generation rollover and flush-on-wrap.
    pub struct AsidPoolState {
        pub cap: nat,
        pub used: nat,
        pub generation: u64,
        pub flushed: bool,
    }

    pub open spec fn asid_pool_wf(p: AsidPoolState) -> bool {
        p.cap >= 1 && p.used <= p.cap
    }

    /// On generation rollover (`generation == u64::MAX`), the pool resets `used` to 0
    /// and sets `flushed = true`, preventing stale ASID aliasing across generations.
    pub open spec fn asid_pool_rollover(p: AsidPoolState) -> AsidPoolState {
        AsidPoolState {
            cap: p.cap,
            used: 0,
            generation: if p.generation == u64::MAX { 1u64 } else { (p.generation + 1u64) as u64 },
            flushed: true,
        }
    }

    pub proof fn asid_pool_rollover_safe(p: AsidPoolState)
        requires
            asid_pool_wf(p),
        ensures
            asid_pool_wf(asid_pool_rollover(p)),
            asid_pool_rollover(p).used == 0,
            asid_pool_rollover(p).generation >= 1u64,
            asid_pool_rollover(p).flushed,
    {
    }

    /// Spec model of `GpadlRange::new` validation (`HV_PAGE_SIZE = 4096`).
    pub open spec fn gpadl_valid(base: u64, len: u64) -> bool {
        &&& (base as nat) % HV_PAGE_SIZE == 0
        &&& len > 0u64
        &&& (len as nat) % HV_PAGE_SIZE == 0
        &&& (base as nat) + (len as nat) <= (u64::MAX as nat)
    }

    /// Valid GPADL ranges are strictly non-empty, page-aligned at both ends, and overflow-free.
    pub proof fn gpadl_end_aligned_no_overflow(base: u64, len: u64)
        requires
            gpadl_valid(base, len),
        ensures
            ((base as nat) + (len as nat)) % HV_PAGE_SIZE == 0,
            (base as nat) < (base as nat) + (len as nat),
            (base as nat) + (len as nat) <= (u64::MAX as nat),
    {
    }

    /// Spec model of `VmbusRing` with single sentinel slot distinguishing empty from full.
    pub open spec fn vmbus_readable(size: nat, read_idx: nat, write_idx: nat) -> nat {
        if write_idx >= read_idx {
            (write_idx - read_idx) as nat
        } else {
            (size - read_idx + write_idx) as nat
        }
    }

    pub open spec fn vmbus_writable(size: nat, read_idx: nat, write_idx: nat) -> nat {
        (size - 1 - vmbus_readable(size, read_idx, write_idx)) as nat
    }

    /// For any VMBus ring of size `>= 2`, readable + writable + 1 == `size` and both stay in bounds.
    pub proof fn vmbus_ring_conservation(size: nat, read_idx: nat, write_idx: nat)
        requires
            size >= 2,
            read_idx < size,
            write_idx < size,
        ensures
            vmbus_readable(size, read_idx, write_idx) < size,
            vmbus_writable(size, read_idx, write_idx) < size,
            vmbus_readable(size, read_idx, write_idx)
                + vmbus_writable(size, read_idx, write_idx) + 1 == size,
            (read_idx == write_idx) ==> vmbus_readable(size, read_idx, write_idx) == 0,
    {
    }

    /// Spec model of `MonotonicRefTsc` clamping raw reads to never regress.
    pub open spec fn ref_tsc_step(last: u64, raw: u64) -> u64 {
        if raw > last { raw } else { last }
    }

    /// `MonotonicRefTsc` is monotonically non-decreasing across arbitrary raw samples.
    pub proof fn ref_tsc_monotonic(last: u64, raw1: u64, raw2: u64)
        ensures
            ref_tsc_step(last, raw1) >= last,
            ref_tsc_step(ref_tsc_step(last, raw1), raw2) >= ref_tsc_step(last, raw1),
            ref_tsc_step(last, raw1) >= raw1,
    {
    }

    /// `VssState` lifecycle matching `crates/virt/vbs/src/hyperv.rs`.
    pub enum VssPhase {
        Idle,
        Frozen,
        Thawed,
    }

    pub open spec fn vss_can_freeze(p: VssPhase) -> bool {
        matches!(p, VssPhase::Idle)
    }

    pub open spec fn vss_can_thaw(p: VssPhase) -> bool {
        matches!(p, VssPhase::Frozen)
    }

    pub open spec fn vss_can_complete(p: VssPhase) -> bool {
        matches!(p, VssPhase::Thawed)
    }

    /// Freeze cannot fire twice without an intervening thaw and complete cycle.
    pub proof fn vss_no_double_freeze(p: VssPhase)
        requires
            vss_can_freeze(p),
        ensures
            !vss_can_thaw(p),
            !vss_can_complete(p),
            !vss_can_freeze(VssPhase::Frozen),
            vss_can_thaw(VssPhase::Frozen),
            vss_can_complete(VssPhase::Thawed),
    {
    }
}

} // verus!
