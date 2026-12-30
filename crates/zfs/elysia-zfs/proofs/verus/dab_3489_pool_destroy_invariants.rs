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

pub open spec fn destroy_status_ok(is_read_only: bool, force: bool, is_raidz: bool, swap_pinned: bool) -> bool {
    !swap_pinned && !is_read_only && force && !is_raidz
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
    is_raidz: bool,
    swap_pinned: bool,
)
    ensures
        swap_pinned ==> !destroy_status_ok(is_read_only, force, is_raidz, swap_pinned),
        is_read_only ==> !destroy_status_ok(is_read_only, force, is_raidz, swap_pinned),
        !force ==> !destroy_status_ok(is_read_only, force, is_raidz, swap_pinned),
        is_raidz ==> !destroy_status_ok(is_read_only, force, is_raidz, swap_pinned),
{
}

} // verus!

fn main() {}
