//! Pure-safe `#![no_std]` bounded cgroup eBPF attach/detach table (`M45.30`, `DAB-3427`).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::bpffs::BpffsObject;
use crate::hooks::TraceHookKind;
use crate::uapi::{BpfCmd, BpfError};

/// Typed handle identifying a BPF object bound to an anonymous FD or `bpffs` pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BpfObjectRef {
    /// `BPF_MAP_*` map object.
    Map(u64),
    /// `BPF_MAP_TYPE_ARENA` sparse arena map object.
    Arena(u64),
    /// Verified eBPF program object.
    Prog(u64),
    /// Delegated `BPF_TOKEN` object.
    Token(u64),
    /// `BPF_LINK_CREATE` link object.
    Link(u64),
}

impl BpfObjectRef {
    /// Returns the anonymous `/proc/<pid>/fd` display name for this object kind.
    #[must_use]
    pub const fn anon_name(self) -> &'static str {
        match self {
            Self::Map(_) => "bpf-map",
            Self::Arena(_) => "bpf-arena",
            Self::Prog(_) => "bpf-prog",
            Self::Token(_) => "bpf-token",
            Self::Link(_) => "bpf-link",
        }
    }

    /// Converts a pinned `bpffs` entry into its typed object handle.
    #[must_use]
    pub const fn from_bpffs(obj: BpffsObject) -> Option<Self> {
        match obj {
            BpffsObject::Map(id) => Some(Self::Map(id)),
            BpffsObject::Arena { id, .. } => Some(Self::Arena(id)),
            BpffsObject::Prog(id) => Some(Self::Prog(id)),
            BpffsObject::Link(id) => Some(Self::Link(id)),
            BpffsObject::TokenMount(id) => Some(Self::Token(id)),
        }
    }
}

/// Bitmask of `bpf(2)` commands permitted to non-admin `CAP_BPF` tokens.
pub const NON_ADMIN_TOKEN_CMD_MASK: u64 = (1u64 << (BpfCmd::MapCreate as u32))
    | (1u64 << (BpfCmd::MapLookupElem as u32))
    | (1u64 << (BpfCmd::MapUpdateElem as u32))
    | (1u64 << (BpfCmd::MapDeleteElem as u32))
    | (1u64 << (BpfCmd::MapGetNextKey as u32))
    | (1u64 << (BpfCmd::ProgLoad as u32))
    | (1u64 << (BpfCmd::ObjPin as u32))
    | (1u64 << (BpfCmd::ObjGet as u32))
    | (1u64 << (BpfCmd::ProgRun as u32))
    | (1u64 << (BpfCmd::LinkCreate as u32));

/// Maps a Linux `enum bpf_attach_type` discriminant to a dynamic trace hook kind, if any.
#[must_use]
pub const fn trace_hook_for_attach_type(attach_type: u32) -> Option<TraceHookKind> {
    match attach_type {
        24 => Some(TraceHookKind::Fentry),
        25 => Some(TraceHookKind::Fexit),
        26 => Some(TraceHookKind::FmodRet),
        42 => Some(TraceHookKind::Kprobe),
        49 => Some(TraceHookKind::Uprobe),
        _ => None,
    }
}

/// Tracks open-FD bindings and FD/pin refcounts for live BPF kernel objects.
#[derive(Clone, Debug, Default)]
pub struct BpfRefTracker {
    fd_map: BTreeMap<u64, BpfObjectRef>,
    fd_refs: BTreeMap<BpfObjectRef, u64>,
    pin_refs: BTreeMap<BpfObjectRef, u64>,
}

impl BpfRefTracker {
    /// Creates an empty refcount tracker (`const` for kernel statics).
    pub const fn new() -> Self {
        Self {
            fd_map: BTreeMap::new(),
            fd_refs: BTreeMap::new(),
            pin_refs: BTreeMap::new(),
        }
    }

    /// Binds `open_file_id` to `obj` and increments `obj`'s FD refcount.
    pub fn bind_fd(&mut self, open_file_id: u64, obj: BpfObjectRef) {
        self.fd_map.insert(open_file_id, obj);
        let cnt = self.fd_refs.entry(obj).or_insert(0);
        *cnt = cnt.saturating_add(1);
    }

    /// Looks up the [`BpfObjectRef`] bound to `open_file_id`.
    #[must_use]
    pub fn lookup_fd(&self, open_file_id: u64) -> Option<BpfObjectRef> {
        self.fd_map.get(&open_file_id).copied()
    }

    /// Increments the `bpffs` pin refcount for `obj`.
    pub fn inc_pin(&mut self, obj: BpfObjectRef) {
        let pins = self.pin_refs.entry(obj).or_insert(0);
        *pins = pins.saturating_add(1);
    }

    /// Releases `open_file_id` and decrements `obj`'s FD refcount.
    /// Returns `true` when both FD and pin refcounts have reached zero.
    pub fn release_fd(&mut self, obj: BpfObjectRef, open_file_id: u64) -> bool {
        if open_file_id != 0 {
            self.fd_map.remove(&open_file_id);
        }
        let fds_left = match self.fd_refs.get_mut(&obj) {
            Some(cnt) if *cnt > 1 => {
                *cnt -= 1;
                *cnt
            }
            Some(_) => {
                self.fd_refs.remove(&obj);
                0
            }
            None => 0,
        };
        let pins_left = self.pin_refs.get(&obj).copied().unwrap_or(0);
        fds_left == 0 && pins_left == 0
    }
}

/// Maximum concurrent cgroup BPF program attachments stored in [`CgroupBpfAttachTable`].
pub const MAX_CGROUP_ATTACHES: usize = 256;

/// `BPF_F_ALLOW_OVERRIDE` attach flag (1).
pub const BPF_F_ALLOW_OVERRIDE: u32 = 1;
/// `BPF_F_ALLOW_MULTI` attach flag (2).
pub const BPF_F_ALLOW_MULTI: u32 = 2;
/// `BPF_F_REPLACE` attach flag (4).
pub const BPF_F_REPLACE: u32 = 4;
/// Known `BPF_PROG_ATTACH` flag bitmask.
pub const BPF_CGROUP_ATTACH_FLAGS_MASK: u32 = 7;

const _: () = assert!(
    BPF_CGROUP_ATTACH_FLAGS_MASK == (BPF_F_ALLOW_OVERRIDE | BPF_F_ALLOW_MULTI | BPF_F_REPLACE)
);

/// Linux `BPF_CGROUP_INET_INGRESS` (0).
pub const BPF_CGROUP_INET_INGRESS: u32 = 0;
/// Linux `BPF_CGROUP_INET_EGRESS` (1).
pub const BPF_CGROUP_INET_EGRESS: u32 = 1;
/// Linux `BPF_CGROUP_INET_SOCK_CREATE` (2).
pub const BPF_CGROUP_INET_SOCK_CREATE: u32 = 2;
/// Linux `BPF_CGROUP_SOCK_OPS` (3).
pub const BPF_CGROUP_SOCK_OPS: u32 = 3;
/// Linux `BPF_CGROUP_DEVICE` (6).
pub const BPF_CGROUP_DEVICE: u32 = 6;
/// Linux `BPF_CGROUP_INET4_BIND` (8).
pub const BPF_CGROUP_INET4_BIND: u32 = 8;
/// Linux `BPF_CGROUP_INET6_BIND` (9).
pub const BPF_CGROUP_INET6_BIND: u32 = 9;
/// Linux `BPF_CGROUP_INET4_CONNECT` (10).
pub const BPF_CGROUP_INET4_CONNECT: u32 = 10;
/// Linux `BPF_CGROUP_INET6_CONNECT` (11).
pub const BPF_CGROUP_INET6_CONNECT: u32 = 11;
/// Linux `BPF_CGROUP_INET4_POST_BIND` (12).
pub const BPF_CGROUP_INET4_POST_BIND: u32 = 12;
/// Linux `BPF_CGROUP_INET6_POST_BIND` (13).
pub const BPF_CGROUP_INET6_POST_BIND: u32 = 13;
/// Linux `BPF_CGROUP_UDP4_SENDMSG` (14).
pub const BPF_CGROUP_UDP4_SENDMSG: u32 = 14;
/// Linux `BPF_CGROUP_UDP6_SENDMSG` (15).
pub const BPF_CGROUP_UDP6_SENDMSG: u32 = 15;
/// Linux `BPF_CGROUP_UDP4_RECVMSG` (19).
pub const BPF_CGROUP_UDP4_RECVMSG: u32 = 19;
/// Linux `BPF_CGROUP_UDP6_RECVMSG` (20).
pub const BPF_CGROUP_UDP6_RECVMSG: u32 = 20;
/// Linux `BPF_CGROUP_INET4_GETPEERNAME` (29).
pub const BPF_CGROUP_INET4_GETPEERNAME: u32 = 29;
/// Linux `BPF_CGROUP_INET6_GETPEERNAME` (30).
pub const BPF_CGROUP_INET6_GETPEERNAME: u32 = 30;
/// Linux `BPF_CGROUP_INET4_GETSOCKNAME` (31).
pub const BPF_CGROUP_INET4_GETSOCKNAME: u32 = 31;
/// Linux `BPF_CGROUP_INET6_GETSOCKNAME` (32).
pub const BPF_CGROUP_INET6_GETSOCKNAME: u32 = 32;
/// Linux `BPF_CGROUP_INET_SOCK_RELEASE` (34).
pub const BPF_CGROUP_INET_SOCK_RELEASE: u32 = 34;

/// Returns `true` when `attach_type` is a supported Linux cgroup BPF attach hook.
#[must_use]
pub const fn is_supported_cgroup_attach_type(attach_type: u32) -> bool {
    matches!(
        attach_type,
        BPF_CGROUP_INET_INGRESS
            | BPF_CGROUP_INET_EGRESS
            | BPF_CGROUP_INET_SOCK_CREATE
            | BPF_CGROUP_SOCK_OPS
            | BPF_CGROUP_DEVICE
            | BPF_CGROUP_INET4_BIND
            | BPF_CGROUP_INET6_BIND
            | BPF_CGROUP_INET4_CONNECT
            | BPF_CGROUP_INET6_CONNECT
            | BPF_CGROUP_INET4_POST_BIND
            | BPF_CGROUP_INET6_POST_BIND
            | BPF_CGROUP_UDP4_SENDMSG
            | BPF_CGROUP_UDP6_SENDMSG
            | BPF_CGROUP_UDP4_RECVMSG
            | BPF_CGROUP_UDP6_RECVMSG
            | BPF_CGROUP_INET4_GETPEERNAME
            | BPF_CGROUP_INET6_GETPEERNAME
            | BPF_CGROUP_INET4_GETSOCKNAME
            | BPF_CGROUP_INET6_GETSOCKNAME
            | BPF_CGROUP_INET_SOCK_RELEASE
    )
}

/// Validates `BPF_PROG_ATTACH` flag bits (rejects unknown bits and `OVERRIDE | MULTI`).
#[must_use]
pub const fn validate_cgroup_attach_flags(flags: u32) -> bool {
    if (flags & !BPF_CGROUP_ATTACH_FLAGS_MASK) != 0 {
        return false;
    }
    if (flags & BPF_F_ALLOW_OVERRIDE) != 0 && (flags & BPF_F_ALLOW_MULTI) != 0 {
        return false;
    }
    true
}

/// Single cgroup eBPF attach entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupBpfAttachRecord {
    /// Kernel `OpenFile::id()` of the target cgroup directory descriptor.
    pub target_file_id: u64,
    /// Linux `enum bpf_attach_type` discriminant.
    pub attach_type: u32,
    /// Attached BPF program object ID.
    pub prog_id: u64,
    /// Attach flags (`BPF_F_ALLOW_OVERRIDE`, `BPF_F_ALLOW_MULTI`, `BPF_F_REPLACE`).
    pub attach_flags: u32,
}

/// Bounded pure-safe table mapping `(target_file_id, attach_type)` to attached BPF programs.
#[derive(Clone, Debug, Default)]
pub struct CgroupBpfAttachTable {
    entries: Vec<CgroupBpfAttachRecord>,
}

impl CgroupBpfAttachTable {
    /// Creates an empty attach table (const-initializable for kernel statics).
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Returns the number of active attachments.
    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no cgroup BPF programs are currently attached.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns `true` when `(target_file_id, attach_type)` has `prog_id` attached.
    pub fn contains(&self, target_file_id: u64, attach_type: u32, prog_id: u64) -> bool {
        self.entries.iter().any(|e| {
            e.target_file_id == target_file_id
                && e.attach_type == attach_type
                && e.prog_id == prog_id
        })
    }

    /// Attaches `prog_id` to `(target_file_id, attach_type)` enforcing bounds and flag rules.
    pub fn attach(
        &mut self,
        target_file_id: u64,
        attach_type: u32,
        prog_id: u64,
        attach_flags: u32,
        replace_prog_id: Option<u64>,
    ) -> Result<(), BpfError> {
        if !is_supported_cgroup_attach_type(attach_type)
            || !validate_cgroup_attach_flags(attach_flags)
        {
            return Err(BpfError::InvalidArg);
        }
        let is_multi = (attach_flags & BPF_F_ALLOW_MULTI) != 0;
        let is_replace = (attach_flags & BPF_F_REPLACE) != 0;
        if is_replace {
            let old = replace_prog_id.ok_or(BpfError::InvalidArg)?;
            let pos = self
                .entries
                .iter()
                .position(|e| {
                    e.target_file_id == target_file_id
                        && e.attach_type == attach_type
                        && e.prog_id == old
                })
                .ok_or(BpfError::NoEnt)?;
            self.entries[pos].prog_id = prog_id;
            self.entries[pos].attach_flags = attach_flags & !BPF_F_REPLACE;
            return Ok(());
        }
        if replace_prog_id.is_some() {
            return Err(BpfError::InvalidArg);
        }
        if is_multi {
            if self.contains(target_file_id, attach_type, prog_id) {
                return Err(BpfError::Exist);
            }
            if self.entries.len() >= MAX_CGROUP_ATTACHES {
                return Err(BpfError::NoSpace);
            }
            self.entries.push(CgroupBpfAttachRecord {
                target_file_id,
                attach_type,
                prog_id,
                attach_flags,
            });
            return Ok(());
        }
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.target_file_id == target_file_id && e.attach_type == attach_type)
        {
            let existing = self.entries[pos];
            if (existing.attach_flags & BPF_F_ALLOW_MULTI) != 0
                || (existing.attach_flags & BPF_F_ALLOW_OVERRIDE) == 0
            {
                return Err(BpfError::Perm);
            }
            self.entries[pos] = CgroupBpfAttachRecord {
                target_file_id,
                attach_type,
                prog_id,
                attach_flags,
            };
            return Ok(());
        }
        if self.entries.len() >= MAX_CGROUP_ATTACHES {
            return Err(BpfError::NoSpace);
        }
        self.entries.push(CgroupBpfAttachRecord {
            target_file_id,
            attach_type,
            prog_id,
            attach_flags,
        });
        Ok(())
    }

    /// Detaches the matching `(target_file_id, attach_type)` entry (or specific `prog_id`).
    pub fn detach(
        &mut self,
        target_file_id: u64,
        attach_type: u32,
        prog_id: Option<u64>,
    ) -> Result<u64, BpfError> {
        let pos = self
            .entries
            .iter()
            .position(|e| {
                e.target_file_id == target_file_id
                    && e.attach_type == attach_type
                    && prog_id.is_none_or(|p| e.prog_id == p)
            })
            .ok_or(BpfError::NoEnt)?;
        Ok(self.entries.swap_remove(pos).prog_id)
    }

    /// Removes all attachments referencing `prog_id` (e.g. on program teardown).
    pub fn remove_by_prog(&mut self, prog_id: u64) -> usize {
        let before = self.entries.len();
        self.entries.retain(|e| e.prog_id != prog_id);
        before - self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_attach_detach_multi_override_replace_and_cap() {
        let mut tbl = CgroupBpfAttachTable::new();
        assert!(tbl.is_empty());

        // Single attach without ALLOW_OVERRIDE rejects second attach.
        tbl.attach(10, BPF_CGROUP_INET_EGRESS, 1, 0, None).unwrap();
        assert!(tbl.contains(10, BPF_CGROUP_INET_EGRESS, 1));
        assert_eq!(
            tbl.attach(10, BPF_CGROUP_INET_EGRESS, 2, 0, None),
            Err(BpfError::Perm)
        );
        // Detach removes entry cleanly; repeating returns NoEnt.
        assert_eq!(tbl.detach(10, BPF_CGROUP_INET_EGRESS, None), Ok(1));
        assert_eq!(
            tbl.detach(10, BPF_CGROUP_INET_EGRESS, None),
            Err(BpfError::NoEnt)
        );

        // ALLOW_OVERRIDE permits replacing on attach.
        tbl.attach(10, BPF_CGROUP_DEVICE, 5, BPF_F_ALLOW_OVERRIDE, None)
            .unwrap();
        tbl.attach(10, BPF_CGROUP_DEVICE, 6, BPF_F_ALLOW_OVERRIDE, None)
            .unwrap();
        assert!(tbl.contains(10, BPF_CGROUP_DEVICE, 6));
        assert!(!tbl.contains(10, BPF_CGROUP_DEVICE, 5));

        // ALLOW_MULTI + REPLACE + remove_by_prog.
        tbl.attach(20, BPF_CGROUP_INET4_BIND, 11, BPF_F_ALLOW_MULTI, None)
            .unwrap();
        tbl.attach(20, BPF_CGROUP_INET4_BIND, 12, BPF_F_ALLOW_MULTI, None)
            .unwrap();
        assert_eq!(
            tbl.attach(20, BPF_CGROUP_INET4_BIND, 11, BPF_F_ALLOW_MULTI, None),
            Err(BpfError::Exist)
        );
        tbl.attach(20, BPF_CGROUP_INET4_BIND, 13, BPF_F_REPLACE, Some(11))
            .unwrap();
        assert!(tbl.contains(20, BPF_CGROUP_INET4_BIND, 13));
        assert_eq!(tbl.remove_by_prog(12), 1);

        // Reject invalid flags and unsupported attach type.
        assert_eq!(
            tbl.attach(
                20,
                BPF_CGROUP_INET_EGRESS,
                99,
                BPF_F_ALLOW_OVERRIDE | BPF_F_ALLOW_MULTI,
                None,
            ),
            Err(BpfError::InvalidArg)
        );
        assert_eq!(tbl.attach(20, 9999, 99, 0, None), Err(BpfError::InvalidArg));

        // Bounded capacity check.
        let mut full = CgroupBpfAttachTable::new();
        for i in 0..MAX_CGROUP_ATTACHES {
            full.attach(100 + i as u64, BPF_CGROUP_INET_INGRESS, i as u64, 0, None)
                .unwrap();
        }
        assert_eq!(
            full.attach(9999, BPF_CGROUP_INET_INGRESS, 9999, 0, None),
            Err(BpfError::NoSpace)
        );
    }
}
