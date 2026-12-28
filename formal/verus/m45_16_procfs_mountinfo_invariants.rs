use vstd::prelude::*;

verus! {

pub spec const MAX_MOUNTINFO_ENTRIES: nat = 256;
pub spec const MAX_MOUNTINFO_BYTES: nat = 65536;
pub spec const MAX_MOUNT_FIELD_LEN: nat = 1024;
pub spec const MAX_MODPROBE_PATH_LEN: nat = 255;
pub spec const MAX_DEVFS_NODES: nat = 4096;
pub spec const MAX_SYMLINK_TARGET_LEN: nat = 4096;

pub open spec fn needs_mount_escape_spec(b: u8) -> bool {
    b < 0x20u8 || b == 0x20u8 || b == 0x5cu8 || b >= 0x7fu8
}

pub open spec fn octal_d2(b: u8) -> u8 {
    (0x30u8 + (((b >> 6u8) & 0x07u8))) as u8
}

pub open spec fn octal_d1(b: u8) -> u8 {
    (0x30u8 + (((b >> 3u8) & 0x07u8))) as u8
}

pub open spec fn octal_d0(b: u8) -> u8 {
    (0x30u8 + (b & 0x07u8)) as u8
}

proof fn lemma_unescaped_byte_is_safe_field_char(b: u8)
    requires
        !needs_mount_escape_spec(b),
    ensures
        b > 0x20u8,
        b < 0x7fu8,
        b != 0x09u8,
        b != 0x0au8,
        b != 0x5cu8,
{
}

proof fn lemma_octal_escape_digits_are_valid_ascii(b: u8)
    ensures
        0x30u8 <= octal_d2(b) && octal_d2(b) <= 0x33u8,
        0x30u8 <= octal_d1(b) && octal_d1(b) <= 0x37u8,
        0x30u8 <= octal_d0(b) && octal_d0(b) <= 0x37u8,
{
    assert(((b >> 6u8) & 0x07u8) <= 3u8) by (bit_vector);
    assert(((b >> 3u8) & 0x07u8) <= 7u8) by (bit_vector);
    assert((b & 0x07u8) <= 7u8) by (bit_vector);
}

pub open spec fn escaped_field_len_bound(input_len: nat) -> nat {
    let clamped = if input_len <= MAX_MOUNT_FIELD_LEN { input_len } else { MAX_MOUNT_FIELD_LEN };
    clamped * 4
}

proof fn lemma_escaped_field_always_bounded(input_len: nat)
    ensures
        escaped_field_len_bound(input_len) <= 4 * MAX_MOUNT_FIELD_LEN,
{
}

pub open spec fn append_mount_line_ok(cur_len: nat, line_len: nat) -> bool {
    cur_len + line_len <= MAX_MOUNTINFO_BYTES
}

proof fn lemma_append_mount_line_preserves_budget(cur_len: nat, line_len: nat)
    requires
        cur_len <= MAX_MOUNTINFO_BYTES,
    ensures
        (if append_mount_line_ok(cur_len, line_len) { cur_len + line_len } else { cur_len })
            <= MAX_MOUNTINFO_BYTES,
{
}

pub open spec fn devfs_node_reserve_step(cur: nat, max_nodes: nat) -> (bool, nat) {
    if cur < max_nodes { (true, cur + 1) } else { (false, cur) }
}

pub open spec fn devfs_node_release_step(cur: nat) -> nat {
    if cur > 0 { (cur - 1) as nat } else { 0 }
}

proof fn lemma_devfs_node_cap_preserved(cur: nat, max_nodes: nat)
    requires
        cur <= max_nodes,
    ensures
        devfs_node_reserve_step(cur, max_nodes).1 <= max_nodes,
        devfs_node_release_step(cur) <= max_nodes,
{
}

proof fn lemma_devfs_reserve_release_roundtrip(cur: nat, max_nodes: nat)
    requires
        cur < max_nodes,
    ensures
        devfs_node_reserve_step(cur, max_nodes).0,
        devfs_node_release_step(devfs_node_reserve_step(cur, max_nodes).1) == cur,
{
}

pub open spec fn modprobe_len_valid(len: nat) -> bool {
    len <= MAX_MODPROBE_PATH_LEN
}

pub open spec fn kvm_nested_byte(enabled: bool) -> u8 {
    if enabled { b'Y' } else { b'N' }
}

proof fn lemma_kvm_nested_byte_bijective(a: bool, b: bool)
    ensures
        kvm_nested_byte(a) == kvm_nested_byte(b) <==> a == b,
        kvm_nested_byte(a) == b'Y' || kvm_nested_byte(a) == b'N',
{
}

proof fn lemma_modprobe_bound_non_negative(len: nat)
    ensures
        modprobe_len_valid(len) <==> len <= 255,
{
}

proof fn lemma_symlink_target_bounded(len: nat)
    ensures
        (len >= 1 && len <= MAX_SYMLINK_TARGET_LEN) ==> len <= 4096,
{
}

fn main() {}

} // verus!
