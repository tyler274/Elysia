use vstd::arithmetic::div_mod::{lemma_mod_multiples_basic, lemma_small_mod};
use vstd::prelude::*;
use verus_state_machines_macros::tokenized_state_machine;

verus! {

proof fn lemma_mod_eq_sub(x: nat, cap: nat)
    requires
        cap >= 1,
        cap <= x < 2 * cap,
    ensures
        x % cap == x - cap,
{
    let diff = (x - cap) as nat;
    assert(diff < cap);
    lemma_small_mod(diff, cap);
    assert(x == diff + cap);
    vstd::arithmetic::div_mod::lemma_mod_self_0(cap as int);
    vstd::arithmetic::div_mod::lemma_add_mod_noop(diff as int, cap as int, cap as int);
}

proof fn lemma_mod_step(head: nat, count: nat, cap: nat)
    requires
        cap >= 1,
        head < cap,
        count < cap,
    ensures
        (((head + count) % cap) + 1) % cap == (head + count + 1) % cap,
{
    let s = head + count;
    if s < cap {
        lemma_small_mod(s, cap);
        if s + 1 == cap {
            lemma_mod_multiples_basic(1, cap as int);
        } else {
            lemma_small_mod(s + 1, cap);
        }
    } else {
        lemma_mod_eq_sub(s, cap);
        lemma_mod_eq_sub(s + 1, cap);
        lemma_small_mod((s - cap + 1) as nat, cap);
    }
}

proof fn lemma_pop_mod(head: nat, count: nat, cap: nat)
    requires
        cap >= 1,
        head < cap,
        0 < count <= cap,
    ensures
        (((head + 1) % cap) + (count - 1) as nat) % cap == (head + count) % cap,
{
    if head + 1 == cap {
        lemma_mod_multiples_basic(1, cap as int);
        let lhs = (count - 1) as nat;
        let rhs = head + count;
        lemma_small_mod(lhs, cap);
        lemma_mod_eq_sub(rhs, cap);
    } else {
        lemma_small_mod(head + 1, cap);
        assert((head + 1) + (count - 1) == head + count);
    }
}

// Models `elysia_nv_shim::gsp_rpc::GspRpcRing<N>` for arbitrary `N >= 1`:
// ring wraparound relation `tail == (head + count) % capacity`, FIFO sequence
// monotonicity, and zero-leak reset.
tokenized_state_machine! {
    GspRpcRingModel {
        fields {
            #[sharding(constant)]
            pub capacity: nat,
            #[sharding(variable)]
            pub head: nat,
            #[sharding(variable)]
            pub tail: nat,
            #[sharding(variable)]
            pub count: nat,
            #[sharding(variable)]
            pub next_seq: nat,
            #[sharding(variable)]
            pub last_completed_seq: nat,
            #[sharding(variable)]
            pub seqs: Seq<nat>,
            #[sharding(variable)]
            pub submitted: nat,
            #[sharding(variable)]
            pub completed: nat,
            #[sharding(variable)]
            pub reset_reclaimed: nat,
        }

        init! {
            initialize(cap: nat) {
                require(cap >= 1);
                init capacity = cap;
                init head = 0;
                init tail = 0;
                init count = 0;
                init next_seq = 1;
                init last_completed_seq = 0;
                init seqs = Seq::empty();
                init submitted = 0;
                init completed = 0;
                init reset_reclaimed = 0;
            }
        }

        transition! {
            submit() {
                require(pre.count < pre.capacity);
                let seq = pre.next_seq;
                update tail = (pre.tail + 1) % pre.capacity;
                update count = pre.count + 1;
                update next_seq = pre.next_seq + 1;
                update seqs = pre.seqs.push(seq);
                update submitted = pre.submitted + 1;
            }
        }

        transition! {
            complete() {
                require(pre.count > 0);
                let seq = pre.seqs[0];
                update head = (pre.head + 1) % pre.capacity;
                update count = (pre.count - 1) as nat;
                update last_completed_seq = seq;
                update seqs = pre.seqs.subrange(1, pre.seqs.len() as int);
                update completed = pre.completed + 1;
            }
        }

        transition! {
            reset() {
                update head = 0;
                update tail = 0;
                update count = 0;
                update last_completed_seq = 0;
                update seqs = Seq::empty();
                update reset_reclaimed = pre.reset_reclaimed + pre.count;
            }
        }

        #[invariant]
        pub fn inv_bounds(&self) -> bool {
            self.capacity >= 1
                && self.head < self.capacity
                && self.tail < self.capacity
                && self.count <= self.capacity
                && self.tail == (self.head + self.count) % self.capacity
                && self.next_seq >= 1
                && self.seqs.len() == self.count
        }

        #[invariant]
        pub fn inv_seq_strictly_increasing(&self) -> bool {
            self.last_completed_seq < self.next_seq
            && (forall|i: int| 0 <= i < self.seqs.len() ==> (
                self.last_completed_seq < self.seqs[i] && self.seqs[i] < self.next_seq
            ))
            && (forall|i: int, j: int|
                0 <= i < j < self.seqs.len() ==> self.seqs[i] < self.seqs[j]
            )
        }

        #[invariant]
        pub fn inv_conservation(&self) -> bool {
            self.submitted == self.completed + self.reset_reclaimed + self.count
        }

        #[inductive(initialize)]
        fn initialize_inductive(post: Self, cap: nat) {
            lemma_small_mod(0, cap);
        }

        #[inductive(submit)]
        fn submit_inductive(pre: Self, post: Self) {
            lemma_mod_step(pre.head, pre.count, pre.capacity);
            assert(post.seqs == pre.seqs.push(pre.next_seq));
            assert forall|i: int| 0 <= i < post.seqs.len()
                implies post.last_completed_seq < post.seqs[i] && post.seqs[i] < post.next_seq by {
                if i < pre.seqs.len() {
                    assert(post.seqs[i] == pre.seqs[i]);
                } else {
                    assert(post.seqs[i] == pre.next_seq);
                }
            }
            assert forall|i: int, j: int| 0 <= i < j < post.seqs.len()
                implies post.seqs[i] < post.seqs[j] by {
                if j < pre.seqs.len() {
                    assert(post.seqs[i] == pre.seqs[i]);
                    assert(post.seqs[j] == pre.seqs[j]);
                } else {
                    assert(post.seqs[i] == pre.seqs[i]);
                    assert(post.seqs[j] == pre.next_seq);
                }
            }
        }

        #[inductive(complete)]
        fn complete_inductive(pre: Self, post: Self) {
            lemma_pop_mod(pre.head, pre.count, pre.capacity);
        }

        #[inductive(reset)]
        fn reset_inductive(pre: Self, post: Self) {
            lemma_small_mod(0, post.capacity);
        }
    }
}

/// BAR aperture kinds mirroring `elysia_nv_shim::bar_pat::BarApertureKind`.
pub open spec fn bar0_kind() -> int { 0 }
pub open spec fn bar1_kind() -> int { 1 }
pub open spec fn bar2_kind() -> int { 2 }

/// PAT cache mode tags mirroring `linuxkpi::mmio::BarCacheMode`.
pub open spec fn cache_uncached() -> int { 0 }
pub open spec fn cache_write_combining() -> int { 1 }

pub open spec fn valid_bar_desc(
    kind: int,
    base: nat,
    size: nat,
    align: nat,
    cache: int,
    min_bar0: nat,
    min_bar1: nat,
) -> bool {
    size > 0
        && align >= 4096
        && base % align == 0
        && size % align == 0
        && base + size <= 0xFFFF_FFFF_FFFF_FFFFnat
        && if kind == bar0_kind() {
            size >= min_bar0 && cache == cache_uncached()
        } else if kind == bar1_kind() {
            size >= min_bar1 && (cache == cache_write_combining() || cache == cache_uncached())
        } else {
            kind == bar2_kind() && (cache == cache_write_combining() || cache == cache_uncached())
        }
}

pub open spec fn bars_disjoint(a_base: nat, a_size: nat, b_base: nat, b_size: nat) -> bool {
    a_base + a_size <= b_base || b_base + b_size <= a_base
}

/// Proves that any validated BAR0/BAR1 pair preserves UC on BAR0, WC/UC on BAR1,
/// page-multiple alignment, overflow-free end bounds, and mutual disjointness.
pub proof fn theorem_bar_pat_alignment_and_disjoint(
    bar0_base: nat,
    bar0_size: nat,
    bar0_align: nat,
    bar0_cache: int,
    bar1_base: nat,
    bar1_size: nat,
    bar1_align: nat,
    bar1_cache: int,
)
    requires
        valid_bar_desc(bar0_kind(), bar0_base, bar0_size, bar0_align, bar0_cache, 16 * 1024 * 1024, 256 * 1024 * 1024),
        valid_bar_desc(bar1_kind(), bar1_base, bar1_size, bar1_align, bar1_cache, 16 * 1024 * 1024, 256 * 1024 * 1024),
        !(bar0_base < bar1_base + bar1_size && bar1_base < bar0_base + bar0_size),
    ensures
        bar0_cache == cache_uncached(),
        bar1_cache == cache_write_combining() || bar1_cache == cache_uncached(),
        bar0_base % bar0_align == 0 && bar0_size % bar0_align == 0,
        bar1_base % bar1_align == 0 && bar1_size % bar1_align == 0,
        bar0_base + bar0_size <= 0xFFFF_FFFF_FFFF_FFFFnat,
        bar1_base + bar1_size <= 0xFFFF_FFFF_FFFF_FFFFnat,
        bars_disjoint(bar0_base, bar0_size, bar1_base, bar1_size),
{
}

// Models `elysia_nv_shim::dmabuf_pool::DmaBufPool` reference counting for one slot:
// pages stay alive iff `gem_refs + fd_refs > 0`, zero underflow, and exact conservation.
tokenized_state_machine! {
    DmaBufSlotModel {
        fields {
            #[sharding(variable)]
            pub gem_refs: nat,
            #[sharding(variable)]
            pub fd_refs: nat,
            #[sharding(variable)]
            pub pages_alive: bool,
            #[sharding(variable)]
            pub acquires: nat,
            #[sharding(variable)]
            pub releases: nat,
        }

        init! {
            alloc_gem() {
                init gem_refs = 1;
                init fd_refs = 0;
                init pages_alive = true;
                init acquires = 1;
                init releases = 0;
            }
        }

        transition! {
            export_fd() {
                require(pre.pages_alive);
                require(pre.gem_refs > 0);
                update fd_refs = pre.fd_refs + 1;
                update acquires = pre.acquires + 1;
            }
        }

        transition! {
            import_gem() {
                require(pre.pages_alive);
                require(pre.fd_refs > 0);
                update gem_refs = pre.gem_refs + 1;
                update acquires = pre.acquires + 1;
            }
        }

        transition! {
            close_gem() {
                require(pre.pages_alive);
                require(pre.gem_refs > 0);
                let next_gem = (pre.gem_refs - 1) as nat;
                update gem_refs = next_gem;
                update pages_alive = (next_gem + pre.fd_refs) > 0;
                update releases = pre.releases + 1;
            }
        }

        transition! {
            close_fd() {
                require(pre.pages_alive);
                require(pre.fd_refs > 0);
                let next_fd = (pre.fd_refs - 1) as nat;
                update fd_refs = next_fd;
                update pages_alive = (pre.gem_refs + next_fd) > 0;
                update releases = pre.releases + 1;
            }
        }

        #[invariant]
        pub fn inv_pages_iff_live_refs(&self) -> bool {
            self.pages_alive <==> (self.gem_refs + self.fd_refs > 0)
        }

        #[invariant]
        pub fn inv_ref_conservation(&self) -> bool {
            self.acquires == self.releases + self.gem_refs + self.fd_refs
        }

        #[inductive(alloc_gem)]
        fn alloc_gem_inductive(post: Self) {}

        #[inductive(export_fd)]
        fn export_fd_inductive(pre: Self, post: Self) {}

        #[inductive(import_gem)]
        fn import_gem_inductive(pre: Self, post: Self) {}

        #[inductive(close_gem)]
        fn close_gem_inductive(pre: Self, post: Self) {}

        #[inductive(close_fd)]
        fn close_fd_inductive(pre: Self, post: Self) {}
    }
}

/// Combined unbounded GSP-RM ring invariant theorem.
pub proof fn theorem_gsp_ring_fifo_and_conservation(s: GspRpcRingModel::State)
    requires
        s.invariant(),
    ensures
        s.head < s.capacity && s.tail < s.capacity && s.count <= s.capacity,
        s.tail == (s.head + s.count) % s.capacity,
        s.submitted == s.completed + s.reset_reclaimed + s.count,
        s.next_seq >= 1,
{
}

/// Proves that backing pages are freed exactly when total GEM + PRIME fd refs reach zero.
pub proof fn theorem_dmabuf_teardown_exact(s: DmaBufSlotModel::State)
    requires
        s.invariant(),
    ensures
        !s.pages_alive <==> (s.gem_refs == 0 && s.fd_refs == 0 && s.acquires == s.releases),
{
}

} // verus!
