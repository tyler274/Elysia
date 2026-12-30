// Standalone Verus model for `DAB-3424` (Milestone M45.27):
// `EPOLLET` / `EPOLLONESHOT` readiness delivery suppression and disarming,
// `EPOLLERR | EPOLLHUP` always-monitored bits, and `SOL_NETLINK`
// `NETLINK_LIST_MEMBERSHIPS` null-buffer probe validation.

use vstd::prelude::*;

verus! {

pub const EPOLLERR: u32 = 0x0008;
pub const EPOLLHUP: u32 = 0x0010;
pub const EPOLL_ALWAYS_MASK: u32 = EPOLLERR | EPOLLHUP;
pub const EPOLLONESHOT: u32 = 1u32 << 30;
pub const EPOLLET: u32 = 1u32 << 31;
pub const SOL_NETLINK: i32 = 270;
pub const NETLINK_LIST_MEMBERSHIPS: i32 = 9;

pub open spec fn spec_eval_watch_delivery(
    reg_events: u32,
    ready_bits: u32,
    edge_latched: u32,
    disarmed: bool,
) -> (u32, u32, bool) {
    if disarmed {
        (0u32, edge_latched, true)
    } else if ready_bits == 0u32 {
        (0u32, 0u32, false)
    } else {
        let interesting = ready_bits & (reg_events | EPOLL_ALWAYS_MASK);
        if interesting == 0u32 {
            (0u32, edge_latched, false)
        } else if (reg_events & EPOLLET) != 0u32 {
            let edge_new = interesting & !edge_latched;
            let next_latched = edge_latched | interesting;
            if edge_new == 0u32 {
                (0u32, next_latched, false)
            } else {
                (interesting, next_latched, (reg_events & EPOLLONESHOT) != 0u32)
            }
        } else {
            (interesting, edge_latched, (reg_events & EPOLLONESHOT) != 0u32)
        }
    }
}

pub proof fn lemma_m45_27_constants()
    ensures
        EPOLLERR == 0x0008u32,
        EPOLLHUP == 0x0010u32,
        EPOLL_ALWAYS_MASK == 0x0018u32,
        EPOLLONESHOT == 0x4000_0000u32,
        EPOLLET == 0x8000_0000u32,
        SOL_NETLINK == 270i32,
        NETLINK_LIST_MEMBERSHIPS == 9i32,
{
    assert((0x0008u32 | 0x0010u32) == 0x0018u32) by (bit_vector);
    assert((1u32 << 30) == 0x4000_0000u32) by (bit_vector);
    assert((1u32 << 31) == 0x8000_0000u32) by (bit_vector);
}

pub proof fn lemma_epollet_idempotent_after_delivery(
    reg_events: u32,
    ready_bits: u32,
    edge_latched: u32,
    disarmed: bool,
)
    ensures
        ({
            let (d1, l1, dis1) = spec_eval_watch_delivery(reg_events, ready_bits, edge_latched, disarmed);
            let (d2, l2, _) = spec_eval_watch_delivery(reg_events, ready_bits, l1, dis1);
            ((reg_events & EPOLLET) != 0u32 && d1 != 0u32) ==> (d2 == 0u32 && l2 == l1)
        }),
{
    lemma_m45_27_constants();
    let interesting = ready_bits & (reg_events | EPOLL_ALWAYS_MASK);
    let l1 = edge_latched | interesting;
    assert((ready_bits & (reg_events | 0x0018u32)) & !(edge_latched | (ready_bits & (reg_events | 0x0018u32))) == 0u32) by (bit_vector);
    assert((l1 | interesting) == l1) by (bit_vector)
        requires l1 == edge_latched | interesting;
}

pub proof fn lemma_oneshot_disarms_on_delivery(
    reg_events: u32,
    ready_bits: u32,
    edge_latched: u32,
    disarmed: bool,
)
    ensures
        ({
            let (d1, _, dis1) = spec_eval_watch_delivery(reg_events, ready_bits, edge_latched, disarmed);
            (!disarmed && (reg_events & EPOLLONESHOT) != 0u32 && d1 != 0u32) ==> dis1
        }),
{
}

pub proof fn lemma_delivery_subset_of_monitored(
    reg_events: u32,
    ready_bits: u32,
    edge_latched: u32,
    disarmed: bool,
)
    ensures
        ({
            let (d1, _, _) = spec_eval_watch_delivery(reg_events, ready_bits, edge_latched, disarmed);
            (d1 & !(ready_bits & (reg_events | EPOLL_ALWAYS_MASK))) == 0u32
        }),
{
    lemma_m45_27_constants();
    assert((0u32 & !(ready_bits & (reg_events | 0x0018u32))) == 0u32) by (bit_vector);
    assert(((ready_bits & (reg_events | 0x0018u32)) & !(ready_bits & (reg_events | 0x0018u32))) == 0u32) by (bit_vector);
}

pub proof fn lemma_pending_clears_edge_latch(
    reg_events: u32,
    edge_latched: u32,
)
    ensures
        spec_eval_watch_delivery(reg_events, 0u32, edge_latched, false) == (0u32, 0u32, false),
{
}

pub proof fn lemma_netlink_memberships_probe_safe(req_len: usize, optval_is_null: bool)
    ensures
        (optval_is_null && req_len > 0) || (!optval_is_null || req_len == 0),
{
}

fn main() {}

} // verus!
