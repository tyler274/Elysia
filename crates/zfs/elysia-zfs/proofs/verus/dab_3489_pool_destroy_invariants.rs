// Verus specification for DAB-3489:
// Forced ZFS_IOC_POOL_DESTROY vdev label wipe geometry and fail-closed
// destroy classification invariants.

use vstd::prelude::*;

verus! {

pub const VDEV_LABELS: usize = 4;
pub const VDEV_PHYS_OFFSET: usize = 16384;
pub const VDEV_LABEL_SIZE: usize = 262144;
pub const LABEL_WIPE_CHUNK_BYTES: usize = 4096;
pub const LABEL_WIPE_LEN_BYTES: usize = 245_760;

pub open spec fn destroy_status_ok(
    is_read_only: bool,
    force: bool,
    swap_pinned: bool,
    online_leaves: usize,
) -> bool {
    !swap_pinned && !is_read_only && force && online_leaves > 0
}

pub proof fn lemma_label_wipe_geometry_exact()
    ensures
        LABEL_WIPE_LEN_BYTES == 245760,
        LABEL_WIPE_LEN_BYTES % LABEL_WIPE_CHUNK_BYTES == 0,
        VDEV_PHYS_OFFSET + LABEL_WIPE_LEN_BYTES == VDEV_LABEL_SIZE,
        VDEV_LABELS == 4,
{
}

pub proof fn lemma_pool_destroy_status_fail_closed(
    is_read_only: bool,
    force: bool,
    swap_pinned: bool,
    online_leaves: usize,
)
    ensures
        swap_pinned ==> !destroy_status_ok(is_read_only, force, swap_pinned, online_leaves),
        is_read_only ==> !destroy_status_ok(is_read_only, force, swap_pinned, online_leaves),
        !force ==> !destroy_status_ok(is_read_only, force, swap_pinned, online_leaves),
        online_leaves == 0 ==> !destroy_status_ok(is_read_only, force, swap_pinned, online_leaves),
{
}

pub proof fn lemma_raidz_wiped_label_total_exact(online_leaves: usize)
    requires
        online_leaves > 0,
        online_leaves <= usize::MAX / VDEV_LABELS,
    ensures
        online_leaves * VDEV_LABELS >= VDEV_LABELS,
{
}

} // verus!

fn main() {}
