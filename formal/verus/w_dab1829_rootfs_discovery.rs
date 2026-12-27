// Standalone Verus proofs for DAB-1829 L1 GPT ext4 rootfs discovery and stage-2 env policy.

use vstd::prelude::*;

verus! {

pub const EXT4_SUPERBLOCK_OFFSET: usize = 1024;
pub const EXT4_MAGIC_OFFSET: usize = 56;
pub const EXT4_MAGIC: u16 = 0xEF53;
pub const EXT4_VOLUME_NAME_OFFSET: usize = 120;
pub const EXT4_VOLUME_NAME_LEN: usize = 16;
pub const MAX_ROOT_LABEL_LEN: usize = 16;

pub open spec fn ext4_label_window_end_spec() -> nat {
    (EXT4_SUPERBLOCK_OFFSET as nat)
        + (EXT4_VOLUME_NAME_OFFSET as nat)
        + (EXT4_VOLUME_NAME_LEN as nat)
}

pub open spec fn ext4_magic_ok_spec(magic: u16) -> bool {
    magic == EXT4_MAGIC
}

pub open spec fn root_label_len_ok_spec(len: nat) -> bool {
    len >= 1 && len <= MAX_ROOT_LABEL_LEN as nat
}

pub open spec fn stage2_env_allowed_spec(is_sbin_init: bool, is_nix_store_init: bool) -> bool {
    is_sbin_init || is_nix_store_init
}

proof fn lemma_ext4_label_window_fits_in_4k()
    ensures
        ext4_label_window_end_spec() == 1160,
        ext4_label_window_end_spec() <= 4096,
        (EXT4_SUPERBLOCK_OFFSET as nat) + (EXT4_MAGIC_OFFSET as nat) + 2 <= ext4_label_window_end_spec(),
{
}

proof fn lemma_wrong_magic_rejected(magic: u16)
    requires
        magic != EXT4_MAGIC,
    ensures
        !ext4_magic_ok_spec(magic),
{
}

proof fn lemma_root_label_rejects_empty_and_oversize(len: nat)
    ensures
        len == 0 ==> !root_label_len_ok_spec(len),
        len > MAX_ROOT_LABEL_LEN as nat ==> !root_label_len_ok_spec(len),
        len >= 1 && len <= MAX_ROOT_LABEL_LEN as nat ==> root_label_len_ok_spec(len),
{
}

proof fn lemma_usertest_gets_no_stage2_env()
    ensures
        !stage2_env_allowed_spec(false, false),
        stage2_env_allowed_spec(true, false),
        stage2_env_allowed_spec(false, true),
{
}

} // verus!

fn main() {}
