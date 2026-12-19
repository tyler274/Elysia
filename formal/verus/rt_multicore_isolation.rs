use vstd::prelude::*;

verus! {

// RT-M8.1 (AMC 20-193) multi-core isolation model mirroring
// `crates/libkernel-rt/src/{multicore,cache_partition,memguard}.rs`.

pub struct SpecCoreWindow {
    pub partition: nat,
    pub cores: Set<nat>,
    pub start_ns: nat,
    pub end_ns: nat,
}

pub open spec fn spec_overlaps(a: SpecCoreWindow, b: SpecCoreWindow) -> bool {
    a.start_ns < b.end_ns && b.start_ns < a.end_ns
}

pub open spec fn spec_active(w: SpecCoreWindow, core: nat, t: nat) -> bool {
    w.cores.contains(core) && w.start_ns <= t && t < w.end_ns
}

/// The admission predicate enforced by `MultiCoreSchedule::new`: no two
/// windows that share a core overlap in time, and no window crosses a
/// minor-frame boundary.
pub open spec fn spec_schedule_ok(windows: Seq<SpecCoreWindow>, mifs: Seq<nat>) -> bool {
    (forall|i: int, j: int| #![auto]
        0 <= i < windows.len() && 0 <= j < windows.len() && i != j
            && spec_overlaps(windows[i], windows[j])
            ==> windows[i].cores.disjoint(windows[j].cores))
        && (forall|i: int, k: int| #![auto]
            0 <= i < windows.len() && 0 <= k < mifs.len()
                ==> windows[i].end_ns <= mifs[k] || windows[i].start_ns >= mifs[k])
}

/// At any instant each core runs at most one partition window.
pub proof fn lemma_one_owner_per_core_instant(
    windows: Seq<SpecCoreWindow>,
    mifs: Seq<nat>,
    i: int,
    j: int,
    core: nat,
    t: nat,
)
    requires
        spec_schedule_ok(windows, mifs),
        0 <= i < windows.len(),
        0 <= j < windows.len(),
        spec_active(windows[i], core, t),
        spec_active(windows[j], core, t),
    ensures
        i == j,
{
    if i != j {
        assert(spec_overlaps(windows[i], windows[j]));
        assert(windows[i].cores.disjoint(windows[j].cores));
        assert(windows[i].cores.contains(core) && windows[j].cores.contains(core));
    }
}

/// Every window is contained in a single minor frame, so a MIF barrier
/// never preempts a window midway and all cores observe the same boundary.
pub proof fn lemma_window_within_one_minor_frame(
    windows: Seq<SpecCoreWindow>,
    mifs: Seq<nat>,
    i: int,
    k: int,
    t: nat,
)
    requires
        spec_schedule_ok(windows, mifs),
        0 <= i < windows.len(),
        0 <= k < mifs.len(),
        windows[i].start_ns <= t && t < windows[i].end_ns,
        mifs[k] <= t,
    ensures
        windows[i].start_ns >= mifs[k],
{
}

// MIF barrier: generation advances exactly once, when the arrival mask
// first covers the participant mask.

pub open spec fn spec_arrive(arrived: Set<nat>, participants: Set<nat>, core: nat) -> (Set<nat>, bool) {
    let next = arrived.insert(core);
    if next =~= participants {
        (Set::empty(), true)
    } else {
        (next, false)
    }
}

pub proof fn lemma_barrier_release_requires_all(
    arrived: Set<nat>,
    participants: Set<nat>,
    core: nat,
)
    requires
        arrived.subset_of(participants),
        participants.contains(core),
        spec_arrive(arrived, participants, core).1,
    ensures
        forall|c: nat| #[trigger] participants.contains(c) ==> arrived.insert(core).contains(c),
{
}

// Cache partitioning: safety partitions own exclusive ways / colours.

pub open spec fn spec_cache_plan_ok(masks: Seq<u32>, safety: Seq<bool>) -> bool {
    masks.len() == safety.len()
        && forall|i: int, j: int|
            0 <= i < masks.len() && 0 <= j < masks.len() && i != j && (safety[i] || safety[j])
                ==> masks[i] & masks[j] == 0
}

pub proof fn lemma_safety_resource_never_shared(
    masks: Seq<u32>,
    safety: Seq<bool>,
    i: int,
    j: int,
    bit: u32,
)
    requires
        spec_cache_plan_ok(masks, safety),
        0 <= i < masks.len(),
        0 <= j < masks.len(),
        i != j,
        safety[i],
        bit < 32,
        masks[i] & (1u32 << bit) != 0,
    ensures
        masks[j] & (1u32 << bit) == 0,
{
    let a = masks[i];
    let b = masks[j];
    assert(a & b == 0);
    lemma_disjoint_bit(a, b, bit);
}

pub proof fn lemma_disjoint_bit(a: u32, b: u32, bit: u32)
    requires
        a & b == 0,
        bit < 32,
        a & (1u32 << bit) != 0,
    ensures
        b & (1u32 << bit) == 0,
{
    assert(a & b == 0 && bit < 32 && a & (1u32 << bit) != 0 ==> b & (1u32 << bit) == 0)
        by (bit_vector);
}

// MemGuard: admitted budgets fit the guaranteed bandwidth, and a regulated
// core cannot be dispatched again in a period after reaching its budget.

pub open spec fn spec_sum(budgets: Seq<nat>) -> nat
    decreases budgets.len(),
{
    if budgets.len() == 0 {
        0
    } else {
        budgets.last() + spec_sum(budgets.drop_last())
    }
}

pub proof fn lemma_sum_bounds_each(budgets: Seq<nat>, i: int)
    requires
        0 <= i < budgets.len(),
    ensures
        budgets[i] <= spec_sum(budgets),
    decreases budgets.len(),
{
    if i < budgets.len() - 1 {
        lemma_sum_bounds_each(budgets.drop_last(), i);
    }
}

pub proof fn lemma_admitted_core_budget_fits(budgets: Seq<nat>, guaranteed: nat, i: int)
    requires
        spec_sum(budgets) <= guaranteed,
        0 <= i < budgets.len(),
    ensures
        budgets[i] <= guaranteed,
{
    lemma_sum_bounds_each(budgets, i);
}

pub struct SpecRegulator {
    pub budget: nat,
    pub used: nat,
    pub throttled: bool,
}

pub open spec fn spec_account(r: SpecRegulator, delta: nat) -> SpecRegulator {
    let used = r.used + delta;
    SpecRegulator { budget: r.budget, used, throttled: r.throttled || used >= r.budget }
}

pub open spec fn spec_run(r: SpecRegulator, deltas: Seq<nat>) -> SpecRegulator
    decreases deltas.len(),
{
    if deltas.len() == 0 {
        r
    } else {
        spec_account(spec_run(r, deltas.drop_last()), deltas.last())
    }
}

pub proof fn lemma_throttle_is_sticky_within_period(r: SpecRegulator, deltas: Seq<nat>)
    requires
        r.throttled,
    ensures
        spec_run(r, deltas).throttled,
    decreases deltas.len(),
{
    if deltas.len() > 0 {
        lemma_throttle_is_sticky_within_period(r, deltas.drop_last());
    }
}

pub proof fn lemma_throttled_iff_budget_consumed(r: SpecRegulator, deltas: Seq<nat>)
    requires
        r.used == 0,
        !r.throttled,
        r.budget > 0,
    ensures
        spec_run(r, deltas).throttled <==> spec_run(r, deltas).used >= r.budget,
        spec_run(r, deltas).budget == r.budget,
    decreases deltas.len(),
{
    if deltas.len() > 0 {
        lemma_throttled_iff_budget_consumed(r, deltas.drop_last());
    }
}

// Faithful 64-bit spec of `CoreRegulator::{account,replenish,force_throttle}`
// and `CoreMonitor::{delta,read,overflow,tick}` in
// `crates/libkernel-rt/src/memguard.rs`. The functions below copy those
// operations, including saturating usage, wrapping counter arithmetic and
// the period-boundary refill. They are not a Verus refinement of the exec
// methods; `memguard.rs` is unchanged.

pub open spec fn spec_u64_max() -> nat {
    0xffff_ffff_ffff_ffffnat
}

pub open spec fn spec_sat_add(a: u64, b: u64) -> u64 {
    if a as nat + b as nat > spec_u64_max() {
        u64::MAX
    } else {
        (a + b) as u64
    }
}

pub open spec fn spec_counter_mask(bits: u32) -> u64 {
    u64::MAX >> ((64 - bits) as u64)
}

/// `CoreMonitor::delta`: wrapping difference masked to the counter width.
pub open spec fn spec_delta(raw: u64, last_raw: u64, mask: u64) -> u64 {
    raw.wrapping_sub(last_raw) & mask
}

/// Counter value after `events` increments, masked to the counter width.
pub open spec fn spec_advance(last_raw: u64, events: u64, mask: u64) -> u64 {
    last_raw.wrapping_add(events) & mask
}

pub struct SpecMonRegulator {
    pub budget: u64,
    pub regulated: bool,
    pub used: u64,
    pub throttled: bool,
}

pub open spec fn spec_mon_account(r: SpecMonRegulator, delta: u64) -> SpecMonRegulator {
    let used = spec_sat_add(r.used, delta);
    let throttled = if r.regulated {
        r.throttled || used >= r.budget
    } else {
        r.throttled
    };
    SpecMonRegulator { budget: r.budget, regulated: r.regulated, used, throttled }
}

pub open spec fn spec_mon_replenish(r: SpecMonRegulator) -> SpecMonRegulator {
    SpecMonRegulator { budget: r.budget, regulated: r.regulated, used: 0, throttled: false }
}

pub open spec fn spec_mon_force_throttle(r: SpecMonRegulator) -> SpecMonRegulator {
    if r.regulated {
        SpecMonRegulator { budget: r.budget, regulated: r.regulated, used: r.used, throttled: true }
    } else {
        r
    }
}

pub struct SpecMonitor {
    pub regulator: SpecMonRegulator,
    pub counter_mask: u64,
    pub reload: u64,
    pub last_raw: u64,
    pub period_ns: u64,
    pub period_start_ns: u64,
    pub periods: u64,
    pub missed_periods: u64,
}

pub open spec fn spec_read(m: SpecMonitor, raw: u64) -> SpecMonitor {
    let delta = spec_delta(raw, m.last_raw, m.counter_mask);
    SpecMonitor {
        regulator: spec_mon_account(m.regulator, delta),
        counter_mask: m.counter_mask,
        reload: m.reload,
        last_raw: raw & m.counter_mask,
        period_ns: m.period_ns,
        period_start_ns: m.period_start_ns,
        periods: m.periods,
        missed_periods: m.missed_periods,
    }
}

pub open spec fn spec_overflow(m: SpecMonitor, raw: u64) -> SpecMonitor {
    let after = spec_read(m, raw);
    if !after.regulator.regulated {
        after
    } else {
        SpecMonitor {
            regulator: spec_mon_force_throttle(after.regulator),
            counter_mask: after.counter_mask,
            reload: after.reload,
            last_raw: after.last_raw,
            period_ns: after.period_ns,
            period_start_ns: after.period_start_ns,
            periods: after.periods,
            missed_periods: after.missed_periods,
        }
    }
}

pub open spec fn spec_elapsed(now_ns: u64, period_start_ns: u64, period_ns: u64) -> u64 {
    now_ns.saturating_sub(period_start_ns) / period_ns
}

pub open spec fn spec_tick(m: SpecMonitor, now_ns: u64, raw: u64) -> SpecMonitor {
    let after = spec_read(m, raw);
    let elapsed = spec_elapsed(now_ns, after.period_start_ns, after.period_ns);
    if elapsed == 0 {
        after
    } else {
        SpecMonitor {
            regulator: spec_mon_replenish(after.regulator),
            counter_mask: after.counter_mask,
            reload: after.reload,
            last_raw: after.reload,
            period_ns: after.period_ns,
            period_start_ns: (after.period_start_ns + elapsed * after.period_ns) as u64,
            periods: spec_sat_add(after.periods, 1),
            missed_periods: spec_sat_add(after.missed_periods, (elapsed - 1) as u64),
        }
    }
}

pub open spec fn spec_tick_returns(m: SpecMonitor, now_ns: u64, raw: u64) -> Option<u64> {
    let after = spec_read(m, raw);
    if spec_elapsed(now_ns, after.period_start_ns, after.period_ns) == 0 {
        None
    } else {
        Some(after.reload)
    }
}

pub proof fn lemma_mask64()
    ensures
        spec_counter_mask(64) == u64::MAX,
{
    assert(u64::MAX >> ((64 - 64u32) as u64) == u64::MAX) by (bit_vector);
}

pub proof fn lemma_mask_lt64(bits: u32)
    requires
        1 <= bits < 64,
    ensures
        spec_counter_mask(bits) < u64::MAX,
        spec_counter_mask(bits) == (1u64 << (bits as u64)) - 1,
{
    assert(1 <= bits < 64 ==> (u64::MAX >> ((64 - bits) as u64)) < u64::MAX) by (bit_vector);
    assert(1 <= bits < 64 ==> (u64::MAX >> ((64 - bits) as u64)) == (1u64 << (bits as u64)) - 1)
        by (bit_vector);
}

pub proof fn lemma_and_le(v: u64, mask: u64)
    ensures
        v & mask <= mask,
{
    assert(v & mask <= mask) by (bit_vector);
}

pub proof fn lemma_low_mask_and(v: u64, bits: u32)
    requires
        1 <= bits <= 64,
        v <= spec_counter_mask(bits),
    ensures
        v & spec_counter_mask(bits) == v,
{
    if bits == 64 {
        lemma_mask64();
        assert(v & u64::MAX == v) by (bit_vector);
    } else {
        assert(1 <= bits < 64 && v <= (u64::MAX >> ((64 - bits) as u64))
            ==> v & (u64::MAX >> ((64 - bits) as u64)) == v) by (bit_vector);
    }
}

pub proof fn lemma_masked_le(v: u64, bits: u32)
    requires
        1 <= bits <= 64,
        v == v & spec_counter_mask(bits),
    ensures
        v <= spec_counter_mask(bits),
{
    lemma_and_le(v, spec_counter_mask(bits));
}

pub proof fn lemma_no_wrap_sub64(last_raw: u64, events: u64, bits: u32)
    requires
        1 <= bits < 64,
        last_raw == last_raw & spec_counter_mask(bits),
        events <= spec_counter_mask(bits),
        last_raw as nat + events as nat <= spec_counter_mask(bits) as nat,
    ensures
        ((last_raw + events) as u64).wrapping_sub(last_raw) & spec_counter_mask(bits) == events,
        spec_advance(last_raw, events, spec_counter_mask(bits)) == (last_raw + events) as u64,
{
    let mask = spec_counter_mask(bits);
    let sum = (last_raw + events) as u64;
    lemma_mask_lt64(bits);
    lemma_masked_le(last_raw, bits);
    assert(sum == last_raw + events);
    assert(sum.wrapping_sub(last_raw) == events) by (bit_vector)
        requires
            sum == last_raw + events,
    ;
    lemma_low_mask_and(events, bits);
    lemma_low_mask_and(sum, bits);
    assert(last_raw.wrapping_add(events) == sum) by (bit_vector)
        requires
            sum == last_raw + events,
    ;
}

pub proof fn lemma_one_wrap_sub64(last_raw: u64, events: u64, bits: u32)
    requires
        1 <= bits < 64,
        last_raw == last_raw & spec_counter_mask(bits),
        events <= spec_counter_mask(bits),
        last_raw as nat + events as nat > spec_counter_mask(bits) as nat,
        last_raw as nat + events as nat <= spec_u64_max(),
    ensures
        ((((last_raw + events) as u64) & spec_counter_mask(bits)).wrapping_sub(last_raw)
            & spec_counter_mask(bits))
            == events,
        spec_advance(last_raw, events, spec_counter_mask(bits))
            == ((last_raw + events) as u64) & spec_counter_mask(bits),
{
    let mask = spec_counter_mask(bits);
    let sum = (last_raw + events) as u64;
    lemma_mask_lt64(bits);
    lemma_masked_le(last_raw, bits);
    lemma_and_le(events, mask);
    assert(last_raw as nat + events as nat <= mask as nat + mask as nat);
    assert(sum > mask);
    assert(sum <= mask + mask) by (bit_vector)
        requires
            last_raw <= mask,
            events <= mask,
            sum == last_raw + events,
            mask < u64::MAX,
    ;
    assert(
        1 <= bits < 64
            && mask == (u64::MAX >> ((64 - bits) as u64))
            && last_raw <= mask
            && events <= mask
            && sum == last_raw + events
            && sum > mask
            ==> (((sum & mask).wrapping_sub(last_raw)) & mask) == events
    ) by (bit_vector);
    assert(last_raw.wrapping_add(events) == sum) by (bit_vector)
        requires
            sum == last_raw + events,
    ;
}

/// At most one wrap of a `bits`-wide counter: the masked wrapping delta
/// equals the event count that produced the next reading.
pub proof fn lemma_one_wrap_delta(last_raw: u64, events: u64, bits: u32)
    requires
        1 <= bits <= 64,
        last_raw == last_raw & spec_counter_mask(bits),
        events <= spec_counter_mask(bits),
    ensures
        spec_delta(
            spec_advance(last_raw, events, spec_counter_mask(bits)),
            last_raw,
            spec_counter_mask(bits),
        ) == events,
        spec_advance(last_raw, events, spec_counter_mask(bits))
            == spec_advance(last_raw, events, spec_counter_mask(bits)) & spec_counter_mask(bits),
{
    let mask = spec_counter_mask(bits);
    let raw = spec_advance(last_raw, events, mask);
    if bits == 64 {
        lemma_mask64();
        assert(last_raw.wrapping_add(events).wrapping_sub(last_raw) == events) by (bit_vector);
        assert(events & u64::MAX == events) by (bit_vector);
        assert(last_raw.wrapping_add(events) & u64::MAX == last_raw.wrapping_add(events))
            by (bit_vector);
        assert(raw == last_raw.wrapping_add(events));
        assert(raw.wrapping_sub(last_raw) & mask == events);
    } else {
        lemma_mask_lt64(bits);
        lemma_masked_le(last_raw, bits);
        lemma_and_le(events, mask);
        assert(1 <= bits < 64 ==> (u64::MAX >> ((64 - bits) as u64)) <= 0x7fff_ffff_ffff_ffffu64)
            by (bit_vector);
        assert(mask <= 0x7fff_ffff_ffff_ffffu64);
        assert(last_raw <= mask);
        assert(events <= mask);
        assert(last_raw as nat + events as nat <= spec_u64_max());
        let sum = (last_raw + events) as u64;
        if last_raw as nat + events as nat <= mask as nat {
            lemma_no_wrap_sub64(last_raw, events, bits);
            assert(raw == sum);
            assert(raw.wrapping_sub(last_raw) & mask == events);
        } else {
            lemma_one_wrap_sub64(last_raw, events, bits);
            assert(raw == sum & mask);
            assert(raw.wrapping_sub(last_raw) & mask == events);
        }
        assert(raw & mask == raw) by (bit_vector)
            requires
                raw == last_raw.wrapping_add(events) & mask,
        ;
    }
}

pub proof fn lemma_read_counts_one_wrap(m: SpecMonitor, events: u64, bits: u32)
    requires
        1 <= bits <= 64,
        m.counter_mask == spec_counter_mask(bits),
        m.last_raw == m.last_raw & m.counter_mask,
        events <= m.counter_mask,
    ensures
        spec_read(m, spec_advance(m.last_raw, events, m.counter_mask)).regulator.used
            == spec_sat_add(m.regulator.used, events),
        spec_read(m, spec_advance(m.last_raw, events, m.counter_mask)).last_raw
            == spec_advance(m.last_raw, events, m.counter_mask),
{
    lemma_one_wrap_delta(m.last_raw, events, bits);
}

pub proof fn lemma_account_throttles_at_budget(r: SpecMonRegulator, delta: u64)
    requires
        r.regulated,
        spec_sat_add(r.used, delta) >= r.budget,
    ensures
        spec_mon_account(r, delta).throttled,
{
}

pub proof fn lemma_throttle_sticky_account(r: SpecMonRegulator, delta: u64)
    requires
        r.throttled,
    ensures
        spec_mon_account(r, delta).throttled,
{
}

pub proof fn lemma_read_preserves_throttle(m: SpecMonitor, raw: u64)
    requires
        m.regulator.throttled,
    ensures
        spec_read(m, raw).regulator.throttled,
{
}

pub proof fn lemma_overflow_throttles_regulated(m: SpecMonitor, raw: u64)
    requires
        m.regulator.regulated,
    ensures
        spec_overflow(m, raw).regulator.throttled,
{
}

pub proof fn lemma_tick_before_boundary_keeps_throttle(m: SpecMonitor, now_ns: u64, raw: u64)
    requires
        m.period_ns > 0,
        m.regulator.throttled,
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == 0,
    ensures
        spec_tick(m, now_ns, raw).regulator.throttled,
        spec_tick_returns(m, now_ns, raw) is None,
        spec_tick(m, now_ns, raw).period_start_ns == m.period_start_ns,
{
    lemma_read_preserves_throttle(m, raw);
}

/// A regulated core whose usage reaches the budget stays throttled for the
/// rest of the period: later `read`s keep the flag, and a `tick` before the
/// boundary does not replenish.
pub proof fn lemma_budget_reached_then_throttled_until_boundary(
    m: SpecMonitor,
    raw: u64,
    later_raw: u64,
    now_ns: u64,
)
    requires
        m.period_ns > 0,
        m.regulator.regulated,
        spec_read(m, raw).regulator.used >= m.regulator.budget,
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == 0,
    ensures
        spec_read(m, raw).regulator.throttled,
        spec_read(spec_read(m, raw), later_raw).regulator.throttled,
        spec_tick(spec_read(m, raw), now_ns, later_raw).regulator.throttled,
        spec_tick_returns(spec_read(m, raw), now_ns, later_raw) is None,
{
    let after = spec_read(m, raw);
    lemma_account_throttles_at_budget(m.regulator, spec_delta(raw, m.last_raw, m.counter_mask));
    lemma_read_preserves_throttle(after, later_raw);
    lemma_tick_before_boundary_keeps_throttle(after, now_ns, later_raw);
}

pub proof fn lemma_elapsed_mul_fits(now_ns: u64, start: u64, period: u64)
    requires
        period > 0,
        now_ns >= start,
    ensures
        spec_elapsed(now_ns, start, period) * period <= now_ns - start,
        start as nat + spec_elapsed(now_ns, start, period) as nat * period as nat <= spec_u64_max(),
{
    let elapsed = spec_elapsed(now_ns, start, period);
    assert(now_ns.saturating_sub(start) == now_ns - start);
    let span = (now_ns as int) - (start as int);
    let p = period as int;
    let e = elapsed as int;
    assert(e == span / p);
    assert(e * p <= span) by (nonlinear_arith)
        requires
            p > 0,
            e == span / p,
    ;
    assert((start as int) + e * p <= (now_ns as int));
}

/// `tick` refills once when at least one period boundary has passed. The
/// new start sits in `(now_ns - period_ns, now_ns]`, so a second `tick` at
/// the same time does not refill again. `periods` rises by one and
/// `missed_periods` by `elapsed - 1`.
pub proof fn lemma_tick_refills_once_per_crossed_boundary(m: SpecMonitor, now_ns: u64, raw: u64)
    requires
        m.period_ns > 0,
        now_ns >= m.period_start_ns,
    ensures
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == 0 ==> {
            &&& spec_tick_returns(m, now_ns, raw) is None
            &&& spec_tick(m, now_ns, raw).period_start_ns == m.period_start_ns
            &&& spec_tick(m, now_ns, raw).periods == m.periods
            &&& spec_tick(m, now_ns, raw).missed_periods == m.missed_periods
        },
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) != 0 ==> {
            &&& spec_tick_returns(m, now_ns, raw) == Some(m.reload)
            &&& spec_tick(m, now_ns, raw).period_start_ns as nat
                == m.period_start_ns as nat
                    + spec_elapsed(now_ns, m.period_start_ns, m.period_ns) as nat
                        * m.period_ns as nat
            &&& spec_tick(m, now_ns, raw).period_start_ns <= now_ns
            &&& now_ns - spec_tick(m, now_ns, raw).period_start_ns < m.period_ns
            &&& spec_tick(m, now_ns, raw).periods == spec_sat_add(m.periods, 1)
            &&& spec_tick(m, now_ns, raw).missed_periods
                == spec_sat_add(
                    m.missed_periods,
                    (spec_elapsed(now_ns, m.period_start_ns, m.period_ns) - 1) as u64,
                )
            &&& spec_tick(m, now_ns, raw).regulator.used == 0
            &&& !spec_tick(m, now_ns, raw).regulator.throttled
            &&& spec_elapsed(
                now_ns,
                spec_tick(m, now_ns, raw).period_start_ns,
                spec_tick(m, now_ns, raw).period_ns,
            ) == 0
        },
{
    let after_read = spec_read(m, raw);
    let elapsed = spec_elapsed(now_ns, m.period_start_ns, m.period_ns);
    lemma_elapsed_mul_fits(now_ns, m.period_start_ns, m.period_ns);
    assert(after_read.period_start_ns == m.period_start_ns);
    assert(after_read.period_ns == m.period_ns);
    if elapsed == 0 {
    } else {
        let new_start = (m.period_start_ns + elapsed * m.period_ns) as u64;
        assert((new_start as nat)
            == (m.period_start_ns as nat) + (elapsed as nat) * (m.period_ns as nat));
        assert(new_start <= now_ns);
        let span = (now_ns as int) - (m.period_start_ns as int);
        let p = m.period_ns as int;
        let e = elapsed as int;
        let rem = (now_ns as int) - (new_start as int);
        assert(e == span / p);
        assert((new_start as int) == (m.period_start_ns as int) + e * p);
        assert(rem == span - e * p);
        assert(rem / p == 0) by (nonlinear_arith)
            requires
                p > 0,
                e == span / p,
                rem == span - e * p,
        ;
        assert(0 <= rem && rem / p == 0 && p > 0 ==> rem < p) by (nonlinear_arith);
        assert(now_ns.saturating_sub(new_start) == now_ns - new_start);
        assert(spec_elapsed(now_ns, new_start, m.period_ns) == 0);
    }
}

pub proof fn lemma_tick_skips_missed_periods(m: SpecMonitor, now_ns: u64, raw: u64, k: u64)
    requires
        m.period_ns > 0,
        now_ns >= m.period_start_ns,
        k >= 2,
        spec_elapsed(now_ns, m.period_start_ns, m.period_ns) == k,
    ensures
        spec_tick(m, now_ns, raw).missed_periods == spec_sat_add(m.missed_periods, (k - 1) as u64),
        spec_tick(m, now_ns, raw).periods == spec_sat_add(m.periods, 1),
        spec_tick_returns(m, now_ns, raw) == Some(m.reload),
{
    lemma_tick_refills_once_per_crossed_boundary(m, now_ns, raw);
}

pub proof fn lemma_clock_before_start_does_not_refill(m: SpecMonitor, now_ns: u64, raw: u64)
    requires
        m.period_ns > 0,
        now_ns < m.period_start_ns,
    ensures
        spec_tick_returns(m, now_ns, raw) is None,
        spec_tick(m, now_ns, raw).period_start_ns == m.period_start_ns,
{
    assert(now_ns.saturating_sub(m.period_start_ns) == 0);
}

} // verus!
