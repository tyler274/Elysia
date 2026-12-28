// Standalone Verus formal model for M45.18 (DAB-3379):
// systemd 262 syscall parity contracts: openat2, fchmodat2, open_tree,
// mount_setattr, keyctl, setxattrat/getxattrat, and NETLINK_NETFILTER CAP_NET_ADMIN.

#[allow(unused_imports)]
use vstd::prelude::*;

verus! {

pub const RESOLVE_NO_XDEV: u64 = 0x01u64;
pub const RESOLVE_NO_MAGICLINKS: u64 = 0x02u64;
pub const RESOLVE_NO_SYMLINKS: u64 = 0x04u64;
pub const RESOLVE_BENEATH: u64 = 0x08u64;
pub const RESOLVE_IN_ROOT: u64 = 0x10u64;

pub const MNT_LOCK_READONLY: u64 = 0x01u64;
pub const MNT_LOCK_NOSUID: u64 = 0x02u64;
pub const MNT_LOCK_NODEV: u64 = 0x04u64;
pub const MNT_LOCK_NOEXEC: u64 = 0x08u64;

pub const MOUNT_ATTR_RDONLY: u64 = 0x01u64;
pub const MOUNT_ATTR_NOSUID: u64 = 0x02u64;
pub const MOUNT_ATTR_NODEV: u64 = 0x04u64;
pub const MOUNT_ATTR_NOEXEC: u64 = 0x08u64;
pub const MOUNT_ATTR_SIZE_VER0: usize = 32usize;
pub const MOUNT_ATTR_MAX_SIZE: usize = 256usize;
pub const OPEN_TREE_VALID_FLAGS: u32 = 0x0008_9101u32;

pub const XATTR_ARGS_SIZE_VER0: usize = 16usize;
pub const XATTR_ARGS_MAX_SIZE: usize = 256usize;
pub const MAX_XATTR_VALUE_SIZE: u64 = 2_097_152u64;
pub const XATTRAT_VALID_AT_FLAGS: u32 = 0x1100u32;

pub const KEY_PERM_VALID_MASK: u32 = 0x3f3f_3f3fu32;
pub const MAX_KEYRING_ENTRIES: usize = 64usize;
pub const MAX_KEY_PAYLOAD_BYTES: usize = 4_096usize;
pub const MAX_KEY_DESC_BYTES: usize = 128usize;

pub fn check_openat2_step_beneath(is_dot: bool, is_dotdot: bool, depth: usize) -> (res: Option<usize>)
    ensures
        is_dot ==> res == Some(depth),
        (!is_dot && is_dotdot && depth == 0usize) ==> res.is_none(),
        (!is_dot && is_dotdot && depth > 0usize) ==> res == Some((depth - 1usize) as usize),
        (!is_dot && !is_dotdot && depth < usize::MAX) ==> res == Some((depth + 1usize) as usize),
        (!is_dot && !is_dotdot && depth == usize::MAX) ==> res.is_none(),
{
    if is_dot {
        return Some(depth);
    }
    if is_dotdot {
        if depth == 0usize {
            return None;
        }
        return Some(depth - 1usize);
    }
    depth.checked_add(1usize)
}

pub fn check_openat2_symlink_gate(resolve: u64, is_magic: bool) -> (ok: bool)
    ensures
        ok ==> (resolve & RESOLVE_NO_SYMLINKS) == 0u64,
        ok ==> (!is_magic || (resolve & RESOLVE_NO_MAGICLINKS) == 0u64),
{
    if (resolve & RESOLVE_NO_SYMLINKS) != 0u64 {
        return false;
    }
    if is_magic && (resolve & RESOLVE_NO_MAGICLINKS) != 0u64 {
        return false;
    }
    true
}

pub fn check_openat2_xdev_gate(resolve: u64, src_fs: u64, dst_fs: u64) -> (ok: bool)
    ensures
        ok ==> ((resolve & RESOLVE_NO_XDEV) == 0u64 || src_fs == dst_fs),
{
    if (resolve & RESOLVE_NO_XDEV) != 0u64 && src_fs != dst_fs {
        return false;
    }
    true
}

pub fn check_open_tree_flags_valid(flags: u32) -> (ok: bool)
    ensures
        ok == ((flags & !OPEN_TREE_VALID_FLAGS) == 0u32),
{
    (flags & !OPEN_TREE_VALID_FLAGS) == 0u32
}

pub fn check_mount_setattr_locked(
    locked: u64,
    cur: u64,
    attr_set: u64,
    attr_clr: u64,
) -> (res: Option<u64>)
    ensures
        match res {
            Some(next) => {
                next == ((cur & !attr_clr) | attr_set)
                    && (((locked & MNT_LOCK_READONLY) != 0u64 && (cur & MOUNT_ATTR_RDONLY) != 0u64) ==> (next & MOUNT_ATTR_RDONLY) != 0u64)
                    && (((locked & MNT_LOCK_NOSUID) != 0u64 && (cur & MOUNT_ATTR_NOSUID) != 0u64) ==> (next & MOUNT_ATTR_NOSUID) != 0u64)
                    && (((locked & MNT_LOCK_NODEV) != 0u64 && (cur & MOUNT_ATTR_NODEV) != 0u64) ==> (next & MOUNT_ATTR_NODEV) != 0u64)
                    && (((locked & MNT_LOCK_NOEXEC) != 0u64 && (cur & MOUNT_ATTR_NOEXEC) != 0u64) ==> (next & MOUNT_ATTR_NOEXEC) != 0u64)
            }
            None => true,
        }
{
    let next = (cur & !attr_clr) | attr_set;
    if (locked & MNT_LOCK_READONLY) != 0u64
        && (cur & MOUNT_ATTR_RDONLY) != 0u64
        && (next & MOUNT_ATTR_RDONLY) == 0u64
    {
        return None;
    }
    if (locked & MNT_LOCK_NOSUID) != 0u64
        && (cur & MOUNT_ATTR_NOSUID) != 0u64
        && (next & MOUNT_ATTR_NOSUID) == 0u64
    {
        return None;
    }
    if (locked & MNT_LOCK_NODEV) != 0u64
        && (cur & MOUNT_ATTR_NODEV) != 0u64
        && (next & MOUNT_ATTR_NODEV) == 0u64
    {
        return None;
    }
    if (locked & MNT_LOCK_NOEXEC) != 0u64
        && (cur & MOUNT_ATTR_NOEXEC) != 0u64
        && (next & MOUNT_ATTR_NOEXEC) == 0u64
    {
        return None;
    }
    Some(next)
}

pub fn check_xattrat_args_valid(
    args_size: usize,
    at_flags: u32,
    raw_xattr_flags: u32,
    value_size: u64,
    is_set: bool,
) -> (ok: bool)
    ensures
        ok ==> (args_size >= XATTR_ARGS_SIZE_VER0
            && args_size <= XATTR_ARGS_MAX_SIZE
            && (at_flags & !XATTRAT_VALID_AT_FLAGS) == 0u32
            && value_size <= MAX_XATTR_VALUE_SIZE
            && (if is_set { raw_xattr_flags <= 2u32 } else { raw_xattr_flags == 0u32 })),
{
    if args_size < XATTR_ARGS_SIZE_VER0 || args_size > XATTR_ARGS_MAX_SIZE {
        return false;
    }
    if (at_flags & !XATTRAT_VALID_AT_FLAGS) != 0u32 {
        return false;
    }
    if value_size > MAX_XATTR_VALUE_SIZE {
        return false;
    }
    if is_set {
        raw_xattr_flags <= 2u32
    } else {
        raw_xattr_flags == 0u32
    }
}

pub fn check_key_perm_valid(perm: u32) -> (ok: bool)
    ensures
        ok == ((perm & !KEY_PERM_VALID_MASK) == 0u32),
{
    (perm & !KEY_PERM_VALID_MASK) == 0u32
}

pub fn check_key_bounds(count: usize, payload_len: usize, desc_len: usize) -> (ok: bool)
    ensures
        ok == (count < MAX_KEYRING_ENTRIES
            && payload_len <= MAX_KEY_PAYLOAD_BYTES
            && desc_len >= 1usize
            && desc_len <= MAX_KEY_DESC_BYTES),
{
    count < MAX_KEYRING_ENTRIES
        && payload_len <= MAX_KEY_PAYLOAD_BYTES
        && desc_len >= 1usize
        && desc_len <= MAX_KEY_DESC_BYTES
}

pub fn check_key_access_gate(
    perm: u32,
    has_cap_sys_admin: bool,
    revoked: bool,
    required_bit: u8,
) -> (ok: bool)
    ensures
        revoked ==> !ok,
        (!revoked && has_cap_sys_admin) ==> ok,
        (!revoked && !has_cap_sys_admin && required_bit == 0u8) ==> !ok,
{
    if revoked {
        return false;
    }
    if has_cap_sys_admin {
        return true;
    }
    if required_bit == 0u8 {
        return false;
    }
    ((perm & KEY_PERM_VALID_MASK) != 0u32)
}

pub fn check_netfilter_admin(euid: u32, has_cap_net_admin: bool) -> (ok: bool)
    ensures
        ok == (euid == 0u32 || has_cap_net_admin),
{
    euid == 0u32 || has_cap_net_admin
}

fn main() {}

} // verus!
