//! Pure-safe `#![no_std]` Linux `keyctl(2)` constants, permission checks,
//! bounded keyring store, and atomic key-serial allocator (`DAB-3379`).

use alloc::{collections::BTreeMap, format, string::String, vec::Vec};
#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// `KEYCTL_GET_KEYRING_ID`: ask for a keyring's ID.
pub const KEYCTL_GET_KEYRING_ID: i32 = 0;
/// `KEYCTL_JOIN_SESSION_KEYRING`: join or start named session keyring.
pub const KEYCTL_JOIN_SESSION_KEYRING: i32 = 1;
/// `KEYCTL_UPDATE`: update a key's payload.
pub const KEYCTL_UPDATE: i32 = 2;
/// `KEYCTL_REVOKE`: revoke a key.
pub const KEYCTL_REVOKE: i32 = 3;
/// `KEYCTL_CHOWN`: set ownership of a key.
pub const KEYCTL_CHOWN: i32 = 4;
/// `KEYCTL_SETPERM`: set perms on a key.
pub const KEYCTL_SETPERM: i32 = 5;
/// `KEYCTL_DESCRIBE`: describe a key.
pub const KEYCTL_DESCRIBE: i32 = 6;
/// `KEYCTL_CLEAR`: clear contents of a keyring.
pub const KEYCTL_CLEAR: i32 = 7;
/// `KEYCTL_LINK`: link a key into a keyring.
pub const KEYCTL_LINK: i32 = 8;
/// `KEYCTL_UNLINK`: unlink a key from a keyring.
pub const KEYCTL_UNLINK: i32 = 9;
/// `KEYCTL_SEARCH`: search for a key in a keyring.
pub const KEYCTL_SEARCH: i32 = 10;
/// `KEYCTL_READ`: read a key or keyring's contents.
pub const KEYCTL_READ: i32 = 11;
/// `KEYCTL_GET_SECURITY`: get key security label.
pub const KEYCTL_GET_SECURITY: i32 = 17;
/// `KEYCTL_INVALIDATE`: invalidate a key.
pub const KEYCTL_INVALIDATE: i32 = 21;

/// Special thread keyring ID (`KEY_SPEC_THREAD_KEYRING`).
pub const KEY_SPEC_THREAD_KEYRING: i32 = -1;
/// Special process keyring ID (`KEY_SPEC_PROCESS_KEYRING`).
pub const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
/// Special session keyring ID (`KEY_SPEC_SESSION_KEYRING`).
pub const KEY_SPEC_SESSION_KEYRING: i32 = -3;
/// Special user keyring ID (`KEY_SPEC_USER_KEYRING`).
pub const KEY_SPEC_USER_KEYRING: i32 = -4;
/// Special user session keyring ID (`KEY_SPEC_USER_SESSION_KEYRING`).
pub const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;

/// Permission bit: view key description.
pub const KEY_PERM_VIEW: u8 = 0x01;
/// Permission bit: read key payload.
pub const KEY_PERM_READ: u8 = 0x02;
/// Permission bit: update/clear/revoke key.
pub const KEY_PERM_WRITE: u8 = 0x04;
/// Permission bit: search keyring.
pub const KEY_PERM_SEARCH: u8 = 0x08;
/// Permission bit: link key into keyring.
pub const KEY_PERM_LINK: u8 = 0x10;
/// Permission bit: change key attributes/permissions.
pub const KEY_PERM_SETATTR: u8 = 0x20;

/// Full 6-bit slice mask for a single permission class.
pub const KEY_PERM_CLASS_MASK: u32 = 0x3f;
/// All valid bits in a Linux `key_perm_t`.
pub const KEY_PERM_VALID_MASK: u32 = 0x3f3f_3f3f;
/// Default keyring permission mask: possessor and owner full access, group/other none.
pub const KEY_DEFAULT_KEYRING_PERM: u32 = 0x3f3f_0000;

/// Hard cap on keys stored in a scoped keyring table (`CWE-400`).
pub const MAX_KEYRING_ENTRIES: usize = 64;
/// Hard cap on a single key's payload length in bytes (`CWE-400`).
pub const MAX_KEY_PAYLOAD_BYTES: usize = 4096;
/// Hard cap on a single key's description length in bytes (`CWE-400`).
pub const MAX_KEY_DESC_BYTES: usize = 128;

/// Decoded supported `keyctl(2)` commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyctlCmd {
    /// `KEYCTL_GET_KEYRING_ID`.
    GetKeyringId,
    /// `KEYCTL_JOIN_SESSION_KEYRING`.
    JoinSessionKeyring,
    /// `KEYCTL_UPDATE`.
    Update,
    /// `KEYCTL_REVOKE`.
    Revoke,
    /// `KEYCTL_SETPERM`.
    SetPerm,
    /// `KEYCTL_DESCRIBE`.
    Describe,
    /// `KEYCTL_CLEAR`.
    Clear,
    /// `KEYCTL_LINK`.
    Link,
    /// `KEYCTL_UNLINK`.
    Unlink,
    /// `KEYCTL_READ`.
    Read,
    /// `KEYCTL_GET_SECURITY`.
    GetSecurity,
    /// `KEYCTL_INVALIDATE`.
    Invalidate,
}

/// Errors produced by pure-safe `keyctl(2)` validation and access checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyctlError {
    /// Unsupported `keyctl` command (`EOPNOTSUPP`).
    OpNotSupported,
    /// Invalid permission mask, description, or argument (`EINVAL`).
    InvalidValue,
    /// Payload or keyring count exceeds hard bounds (`EDQUOT`).
    QuotaExceeded,
    /// Caller lacks required key permission (`EACCES` / `EPERM`).
    AccessDenied,
    /// Target key has been revoked (`EKEYREVOKED`).
    KeyRevoked,
    /// Target key does not exist (`ENOKEY`).
    NoKey,
    /// Serial allocator exhausted positive `i32` range (`ENOSPC`).
    SerialExhausted,
}

/// Caller identity scope passed to [`KeyringStore`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyCaller {
    /// Thread ID (`tid`).
    pub tid: u64,
    /// Thread-group ID (`tgid`).
    pub tgid: u64,
    /// Effective UID.
    pub uid: u32,
    /// Effective GID.
    pub gid: u32,
    /// True when caller holds effective `CAP_SYS_ADMIN`.
    pub has_cap_sys_admin: bool,
}

/// Maps a [`KeyctlError`] onto a signed Linux errno value (`-errno`).
pub const fn keyctl_error_errno(err: KeyctlError) -> i32 {
    match err {
        KeyctlError::OpNotSupported => -95,
        KeyctlError::InvalidValue => -22,
        KeyctlError::QuotaExceeded => -122,
        KeyctlError::AccessDenied => -1,
        KeyctlError::KeyRevoked => -128,
        KeyctlError::NoKey => -126,
        KeyctlError::SerialExhausted => -28,
    }
}

/// Decodes a raw `keyctl(2)` command number into a supported [`KeyctlCmd`].
pub const fn validate_keyctl_cmd(cmd: i32) -> Result<KeyctlCmd, KeyctlError> {
    match cmd {
        KEYCTL_GET_KEYRING_ID => Ok(KeyctlCmd::GetKeyringId),
        KEYCTL_JOIN_SESSION_KEYRING => Ok(KeyctlCmd::JoinSessionKeyring),
        KEYCTL_UPDATE => Ok(KeyctlCmd::Update),
        KEYCTL_REVOKE => Ok(KeyctlCmd::Revoke),
        KEYCTL_SETPERM => Ok(KeyctlCmd::SetPerm),
        KEYCTL_DESCRIBE => Ok(KeyctlCmd::Describe),
        KEYCTL_CLEAR => Ok(KeyctlCmd::Clear),
        KEYCTL_LINK => Ok(KeyctlCmd::Link),
        KEYCTL_UNLINK => Ok(KeyctlCmd::Unlink),
        KEYCTL_READ => Ok(KeyctlCmd::Read),
        KEYCTL_GET_SECURITY => Ok(KeyctlCmd::GetSecurity),
        KEYCTL_INVALIDATE => Ok(KeyctlCmd::Invalidate),
        _ => Err(KeyctlError::OpNotSupported),
    }
}

/// Rejects unknown bits outside [`KEY_PERM_VALID_MASK`].
pub const fn validate_key_perm(perm: u32) -> Result<u32, KeyctlError> {
    if (perm & !KEY_PERM_VALID_MASK) != 0 {
        return Err(KeyctlError::InvalidValue);
    }
    Ok(perm)
}

/// Validates a key description length (`1..=MAX_KEY_DESC_BYTES`).
pub const fn validate_key_desc_len(len: usize) -> Result<(), KeyctlError> {
    if len == 0 || len > MAX_KEY_DESC_BYTES {
        return Err(KeyctlError::InvalidValue);
    }
    Ok(())
}

/// Validates a key payload length (`<= MAX_KEY_PAYLOAD_BYTES`).
pub const fn validate_key_payload_len(len: usize) -> Result<(), KeyctlError> {
    if len > MAX_KEY_PAYLOAD_BYTES {
        return Err(KeyctlError::QuotaExceeded);
    }
    Ok(())
}

/// Validates that inserting another entry keeps the keyring within
/// [`MAX_KEYRING_ENTRIES`].
pub const fn validate_keyring_insert(current_count: usize) -> Result<(), KeyctlError> {
    if current_count >= MAX_KEYRING_ENTRIES {
        return Err(KeyctlError::QuotaExceeded);
    }
    Ok(())
}

/// Checks whether a caller is permitted to perform `required_bit` on a key.
pub const fn check_key_access(
    perm: u32,
    is_possessor: bool,
    is_owner_uid: bool,
    is_owner_gid: bool,
    has_cap_sys_admin: bool,
    required_bit: u8,
    revoked: bool,
) -> Result<(), KeyctlError> {
    if revoked {
        return Err(KeyctlError::KeyRevoked);
    }
    if has_cap_sys_admin {
        return Ok(());
    }
    let mut allowed = (perm & KEY_PERM_CLASS_MASK) as u8;
    if is_possessor {
        allowed |= ((perm >> 24) & KEY_PERM_CLASS_MASK) as u8;
    }
    if is_owner_uid {
        allowed |= ((perm >> 16) & KEY_PERM_CLASS_MASK) as u8;
    }
    if is_owner_gid {
        allowed |= ((perm >> 8) & KEY_PERM_CLASS_MASK) as u8;
    }
    if (allowed & required_bit) == required_bit && required_bit != 0 {
        Ok(())
    } else {
        Err(KeyctlError::AccessDenied)
    }
}

/// Lock-free monotonic allocator for positive `i32` key serial numbers.
///
/// Serial `0` and all negative numbers are reserved (`KEY_SPEC_*`), so the
/// allocator starts at `1` and fails closed once `i32::MAX` is reached.
pub struct KeySerialEpoch {
    next: AtomicU64,
}

impl KeySerialEpoch {
    /// Creates a new serial allocator starting at `start` (clamped to `>= 1`).
    #[cfg(not(all(test, loom)))]
    pub const fn new(start: u32) -> Self {
        let seed = if start == 0 { 1 } else { start as u64 };
        Self {
            next: AtomicU64::new(seed),
        }
    }

    /// Creates a new serial allocator starting at `start` under Loom.
    #[cfg(all(test, loom))]
    pub fn new(start: u32) -> Self {
        let seed = if start == 0 { 1 } else { start as u64 };
        Self {
            next: AtomicU64::new(seed),
        }
    }

    /// Allocates the next strictly monotonic positive key serial, or returns
    /// [`KeyctlError::SerialExhausted`] if `i32::MAX` has been consumed.
    pub fn try_alloc_serial(&self) -> Result<i32, KeyctlError> {
        let max_serial = i32::MAX as u64;
        loop {
            let cur = self.next.load(Ordering::Acquire);
            if cur == 0 || cur > max_serial {
                return Err(KeyctlError::SerialExhausted);
            }
            if self
                .next
                .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(cur as i32);
            }
        }
    }

    /// Returns the next serial value that will be observed (monotonic snapshot).
    pub fn current(&self) -> u64 {
        self.next.load(Ordering::Acquire)
    }
}

struct KeyEntry {
    uid: u32,
    gid: u32,
    perm: u32,
    revoked: bool,
    desc: String,
    payload: Vec<u8>,
}

/// Hard cap on a `add_key(2)` type name length in bytes.
pub const MAX_KEY_TYPE_BYTES: usize = 32;

/// Validates an `add_key(2)` key type string (`1..=MAX_KEY_TYPE_BYTES`, no NUL).
pub fn validate_key_type(key_type: &str) -> Result<(), KeyctlError> {
    if key_type.is_empty()
        || key_type.len() > MAX_KEY_TYPE_BYTES
        || key_type.bytes().any(|b| b == 0)
    {
        return Err(KeyctlError::InvalidValue);
    }
    Ok(())
}

/// Bounded in-memory scoped keyring store enforcing [`check_key_access`] and
/// hard entry/payload/description caps.
pub struct KeyringStore {
    serials: KeySerialEpoch,
    entries: BTreeMap<i32, KeyEntry>,
    special: BTreeMap<(i32, u64), i32>,
    links: BTreeMap<i32, Vec<i32>>,
}

impl KeyringStore {
    /// Creates an empty keyring store.
    #[cfg(not(all(test, loom)))]
    pub const fn new() -> Self {
        Self {
            serials: KeySerialEpoch::new(1),
            entries: BTreeMap::new(),
            special: BTreeMap::new(),
            links: BTreeMap::new(),
        }
    }

    /// Creates an empty keyring store under Loom.
    #[cfg(all(test, loom))]
    pub fn new() -> Self {
        Self {
            serials: KeySerialEpoch::new(1),
            entries: BTreeMap::new(),
            special: BTreeMap::new(),
            links: BTreeMap::new(),
        }
    }

    fn special_key(caller: KeyCaller, spec: i32) -> Option<(u64, &'static str)> {
        match spec {
            KEY_SPEC_THREAD_KEYRING => Some((caller.tid, "_tid")),
            KEY_SPEC_PROCESS_KEYRING => Some((caller.tgid, "_pid")),
            KEY_SPEC_SESSION_KEYRING => Some((caller.tgid, "_ses")),
            KEY_SPEC_USER_KEYRING => Some((caller.uid as u64, "_uid")),
            KEY_SPEC_USER_SESSION_KEYRING => Some((caller.uid as u64, "_uid_ses")),
            _ => None,
        }
    }

    fn resolve(&self, caller: KeyCaller, raw_id: i32) -> Option<i32> {
        if let Some((owner, _)) = Self::special_key(caller, raw_id) {
            return self.special.get(&(raw_id, owner)).copied();
        }
        (raw_id > 0 && self.entries.contains_key(&raw_id)).then_some(raw_id)
    }

    fn possessed(&self, caller: KeyCaller, serial: i32) -> bool {
        [
            (KEY_SPEC_THREAD_KEYRING, caller.tid),
            (KEY_SPEC_PROCESS_KEYRING, caller.tgid),
            (KEY_SPEC_SESSION_KEYRING, caller.tgid),
            (KEY_SPEC_USER_KEYRING, caller.uid as u64),
            (KEY_SPEC_USER_SESSION_KEYRING, caller.uid as u64),
        ]
        .iter()
        .any(|k| self.special.get(k) == Some(&serial))
    }

    fn get_or_create(
        &mut self,
        caller: KeyCaller,
        spec: i32,
        create: bool,
        label: &str,
    ) -> Result<i32, KeyctlError> {
        let Some((owner, default_label)) = Self::special_key(caller, spec) else {
            if spec <= 0 {
                return Err(KeyctlError::NoKey);
            }
            let pos = self.possessed(caller, spec);
            let entry = self.entries.get(&spec).ok_or(KeyctlError::NoKey)?;
            check_key_access(
                entry.perm,
                pos,
                entry.uid == caller.uid,
                entry.gid == caller.gid,
                caller.has_cap_sys_admin,
                KEY_PERM_SEARCH,
                entry.revoked,
            )?;
            return Ok(spec);
        };
        if let Some(&serial) = self.special.get(&(spec, owner)) {
            if self.entries.contains_key(&serial) {
                return Ok(serial);
            }
            self.special.remove(&(spec, owner));
        }
        if !create {
            return Err(KeyctlError::NoKey);
        }
        let desc = if label.is_empty() {
            default_label
        } else {
            label
        };
        validate_keyring_insert(self.entries.len())?;
        validate_key_desc_len(desc.len())?;
        let serial = self.serials.try_alloc_serial()?;
        self.entries.insert(
            serial,
            KeyEntry {
                uid: caller.uid,
                gid: caller.gid,
                perm: KEY_DEFAULT_KEYRING_PERM,
                revoked: false,
                desc: String::from(desc),
                payload: Vec::new(),
            },
        );
        self.special.insert((spec, owner), serial);
        Ok(serial)
    }

    fn link_key(&mut self, caller: KeyCaller, src_id: i32, dst_id: i32) -> Result<(), KeyctlError> {
        let src = self.get_or_create(caller, src_id, true, "")?;
        let dst = self.get_or_create(caller, dst_id, true, "")?;
        if src == dst {
            return Err(KeyctlError::InvalidValue);
        }
        let src_pos = self.possessed(caller, src);
        let se = self.entries.get(&src).ok_or(KeyctlError::NoKey)?;
        check_key_access(
            se.perm,
            src_pos,
            se.uid == caller.uid,
            se.gid == caller.gid,
            caller.has_cap_sys_admin,
            KEY_PERM_LINK,
            se.revoked,
        )?;
        let dst_pos = self.possessed(caller, dst);
        let de = self.entries.get(&dst).ok_or(KeyctlError::NoKey)?;
        check_key_access(
            de.perm,
            dst_pos,
            de.uid == caller.uid,
            de.gid == caller.gid,
            caller.has_cap_sys_admin,
            KEY_PERM_WRITE,
            de.revoked,
        )?;
        let list = self.links.entry(dst).or_default();
        if !list.contains(&src) {
            validate_keyring_insert(list.len())?;
            list.push(src);
        }
        Ok(())
    }

    /// Creates or updates a key via `add_key(2)` and links it into `keyring_id`.
    pub fn add_key(
        &mut self,
        caller: KeyCaller,
        key_type: &str,
        desc: &str,
        payload: Vec<u8>,
        keyring_id: i32,
    ) -> Result<i32, KeyctlError> {
        validate_key_type(key_type)?;
        validate_key_desc_len(desc.len())?;
        validate_key_payload_len(payload.len())?;
        let dst = self.get_or_create(caller, keyring_id, true, "")?;
        let dst_pos = self.possessed(caller, dst);
        let de = self.entries.get(&dst).ok_or(KeyctlError::NoKey)?;
        check_key_access(
            de.perm,
            dst_pos,
            de.uid == caller.uid,
            de.gid == caller.gid,
            caller.has_cap_sys_admin,
            KEY_PERM_WRITE,
            de.revoked,
        )?;
        if let Some(&existing) = self.links.get(&dst).and_then(|l| {
            l.iter().find(|&&id| {
                self.entries
                    .get(&id)
                    .is_some_and(|e| e.desc == desc && !e.revoked)
            })
        }) {
            let e_pos = self.possessed(caller, existing);
            let e = self.entries.get_mut(&existing).ok_or(KeyctlError::NoKey)?;
            check_key_access(
                e.perm,
                e_pos,
                e.uid == caller.uid,
                e.gid == caller.gid,
                caller.has_cap_sys_admin,
                KEY_PERM_WRITE,
                e.revoked,
            )?;
            e.payload = payload;
            return Ok(existing);
        }
        let dst_len = self.links.get(&dst).map_or(0, Vec::len);
        validate_keyring_insert(dst_len)?;
        validate_keyring_insert(self.entries.len())?;
        let serial = self.serials.try_alloc_serial()?;
        self.entries.insert(
            serial,
            KeyEntry {
                uid: caller.uid,
                gid: caller.gid,
                perm: KEY_DEFAULT_KEYRING_PERM,
                revoked: false,
                desc: String::from(desc),
                payload,
            },
        );
        self.links.entry(dst).or_default().push(serial);
        Ok(serial)
    }

    /// Dispatches a validated `keyctl` command, returning `(ret_value, optional_out_bytes)`.
    pub fn execute(
        &mut self,
        caller: KeyCaller,
        cmd: KeyctlCmd,
        key_id: i32,
        arg3: u64,
        label: Option<&str>,
        payload: Option<Vec<u8>>,
    ) -> Result<(usize, Option<Vec<u8>>), KeyctlError> {
        match cmd {
            KeyctlCmd::GetKeyringId => {
                let s = self.get_or_create(caller, key_id, arg3 != 0, "")?;
                Ok((s as usize, None))
            }
            KeyctlCmd::JoinSessionKeyring => {
                let name = label.unwrap_or("_ses");
                validate_key_desc_len(name.len())?;
                let s = self.get_or_create(caller, KEY_SPEC_SESSION_KEYRING, true, name)?;
                let pos = self.possessed(caller, s);
                let entry = self.entries.get_mut(&s).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_SETATTR,
                    entry.revoked,
                )?;
                entry.desc = String::from(name);
                Ok((s as usize, None))
            }
            KeyctlCmd::Update => {
                let data = payload.unwrap_or_default();
                validate_key_payload_len(data.len())?;
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get_mut(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_WRITE,
                    entry.revoked,
                )?;
                entry.payload = data;
                Ok((0, None))
            }
            KeyctlCmd::Revoke => {
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get_mut(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_WRITE,
                    entry.revoked,
                )?;
                entry.revoked = true;
                entry.payload.clear();
                Ok((0, None))
            }
            KeyctlCmd::SetPerm => {
                let perm = validate_key_perm(arg3 as u32)?;
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get_mut(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_SETATTR,
                    entry.revoked,
                )?;
                entry.perm = perm;
                Ok((0, None))
            }
            KeyctlCmd::Describe => {
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_VIEW,
                    entry.revoked,
                )?;
                let bytes = format!(
                    "keyring;{};{};{:08x};{}\0",
                    entry.uid, entry.gid, entry.perm, entry.desc
                )
                .into_bytes();
                Ok((bytes.len(), Some(bytes)))
            }
            KeyctlCmd::Clear => {
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get_mut(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_WRITE,
                    entry.revoked,
                )?;
                entry.payload.clear();
                self.links.remove(&serial);
                Ok((0, None))
            }
            KeyctlCmd::Link => {
                self.link_key(caller, key_id, arg3 as i32)?;
                Ok((0, None))
            }
            KeyctlCmd::Unlink | KeyctlCmd::Invalidate => {
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_WRITE,
                    false,
                )?;
                self.entries.remove(&serial);
                self.special.retain(|_, v| *v != serial);
                self.links.remove(&serial);
                for list in self.links.values_mut() {
                    list.retain(|&id| id != serial);
                }
                Ok((0, None))
            }
            KeyctlCmd::Read => {
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_READ,
                    entry.revoked,
                )?;
                Ok((entry.payload.len(), Some(entry.payload.clone())))
            }
            KeyctlCmd::GetSecurity => {
                let serial = self.resolve(caller, key_id).ok_or(KeyctlError::NoKey)?;
                let pos = self.possessed(caller, serial);
                let entry = self.entries.get(&serial).ok_or(KeyctlError::NoKey)?;
                check_key_access(
                    entry.perm,
                    pos,
                    entry.uid == caller.uid,
                    entry.gid == caller.gid,
                    caller.has_cap_sys_admin,
                    KEY_PERM_VIEW,
                    entry.revoked,
                )?;
                let bytes = b"unconfined\0".to_vec();
                Ok((bytes.len(), Some(bytes)))
            }
        }
    }
}

impl Default for KeyringStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn keyctl_command_and_bounds_validation() {
        assert_eq!(
            validate_keyctl_cmd(KEYCTL_GET_KEYRING_ID),
            Ok(KeyctlCmd::GetKeyringId)
        );
        assert_eq!(validate_keyctl_cmd(KEYCTL_READ), Ok(KeyctlCmd::Read));
        assert_eq!(validate_keyctl_cmd(999), Err(KeyctlError::OpNotSupported));
        assert_eq!(
            validate_key_perm(KEY_DEFAULT_KEYRING_PERM),
            Ok(KEY_DEFAULT_KEYRING_PERM)
        );
        assert_eq!(
            validate_key_perm(0x8000_0000),
            Err(KeyctlError::InvalidValue)
        );
        assert_eq!(validate_key_desc_len(0), Err(KeyctlError::InvalidValue));
        assert_eq!(validate_key_desc_len(MAX_KEY_DESC_BYTES), Ok(()));
        assert_eq!(
            validate_key_desc_len(MAX_KEY_DESC_BYTES + 1),
            Err(KeyctlError::InvalidValue)
        );
        assert_eq!(validate_key_payload_len(MAX_KEY_PAYLOAD_BYTES), Ok(()));
        assert_eq!(
            validate_key_payload_len(MAX_KEY_PAYLOAD_BYTES + 1),
            Err(KeyctlError::QuotaExceeded)
        );
        assert_eq!(validate_keyring_insert(MAX_KEYRING_ENTRIES - 1), Ok(()));
        assert_eq!(
            validate_keyring_insert(MAX_KEYRING_ENTRIES),
            Err(KeyctlError::QuotaExceeded)
        );
    }

    #[test]
    fn keyctl_access_and_serial_invariants() {
        let mut store = KeyringStore::new();
        let owner = KeyCaller {
            tid: 1,
            tgid: 1,
            uid: 1000,
            gid: 1000,
            has_cap_sys_admin: false,
        };
        let other = KeyCaller {
            tid: 2,
            tgid: 2,
            uid: 2000,
            gid: 2000,
            has_cap_sys_admin: false,
        };
        let (serial, _) = store
            .execute(
                owner,
                KeyctlCmd::GetKeyringId,
                KEY_SPEC_USER_KEYRING,
                1,
                None,
                None,
            )
            .unwrap();
        store
            .execute(
                owner,
                KeyctlCmd::Update,
                serial as i32,
                0,
                None,
                Some(b"secret".to_vec()),
            )
            .unwrap();
        assert_eq!(
            store.execute(other, KeyctlCmd::Read, serial as i32, 0, None, None),
            Err(KeyctlError::AccessDenied)
        );
        assert_eq!(
            store.execute(owner, KeyctlCmd::Read, serial as i32, 0, None, None),
            Ok((6, Some(b"secret".to_vec())))
        );
        store
            .execute(owner, KeyctlCmd::Revoke, serial as i32, 0, None, None)
            .unwrap();
        assert_eq!(
            store.execute(owner, KeyctlCmd::Read, serial as i32, 0, None, None),
            Err(KeyctlError::KeyRevoked)
        );
        assert_eq!(
            store.execute(other, KeyctlCmd::GetKeyringId, serial as i32, 0, None, None),
            Err(KeyctlError::KeyRevoked)
        );
        let (ses, _) = store
            .execute(owner, KeyctlCmd::JoinSessionKeyring, 0, 0, Some("s1"), None)
            .unwrap();
        store
            .execute(owner, KeyctlCmd::Revoke, ses as i32, 0, None, None)
            .unwrap();
        assert_eq!(
            store.execute(owner, KeyctlCmd::JoinSessionKeyring, 0, 0, Some("s2"), None),
            Err(KeyctlError::KeyRevoked)
        );
        let (other_key, _) = store
            .execute(
                owner,
                KeyctlCmd::GetKeyringId,
                KEY_SPEC_PROCESS_KEYRING,
                1,
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            store.execute(
                other,
                KeyctlCmd::GetKeyringId,
                other_key as i32,
                0,
                None,
                None
            ),
            Err(KeyctlError::AccessDenied)
        );

        let end = KeySerialEpoch::new(i32::MAX as u32);
        assert_eq!(end.try_alloc_serial(), Ok(i32::MAX));
        assert_eq!(end.try_alloc_serial(), Err(KeyctlError::SerialExhausted));
    }

    #[test]
    fn keyctl_link_and_add_key() {
        let mut store = KeyringStore::new();
        let owner = KeyCaller {
            tid: 1,
            tgid: 1,
            uid: 0,
            gid: 0,
            has_cap_sys_admin: true,
        };
        assert_eq!(validate_key_type(""), Err(KeyctlError::InvalidValue));
        assert_eq!(validate_key_type("user"), Ok(()));
        assert_eq!(validate_keyctl_cmd(KEYCTL_LINK), Ok(KeyctlCmd::Link));
        store
            .execute(
                owner,
                KeyctlCmd::Link,
                KEY_SPEC_USER_KEYRING,
                KEY_SPEC_SESSION_KEYRING as i64 as u64,
                None,
                None,
            )
            .unwrap();
        let k1 = store
            .add_key(
                owner,
                "user",
                "invocation_id",
                alloc::vec![1u8; 16],
                KEY_SPEC_SESSION_KEYRING,
            )
            .unwrap();
        let k2 = store
            .add_key(
                owner,
                "user",
                "invocation_id",
                alloc::vec![2u8; 16],
                KEY_SPEC_SESSION_KEYRING,
            )
            .unwrap();
        assert_eq!(k1, k2);
        assert_eq!(
            store.execute(owner, KeyctlCmd::Read, k1, 0, None, None),
            Ok((16, Some(alloc::vec![2u8; 16])))
        );
        assert_eq!(
            store.execute(
                owner,
                KeyctlCmd::Link,
                KEY_SPEC_SESSION_KEYRING,
                KEY_SPEC_SESSION_KEYRING as i64 as u64,
                None,
                None,
            ),
            Err(KeyctlError::InvalidValue)
        );
    }

    #[test]
    fn add_key_checks_existing_key_write_perm_and_dst_capacity() {
        let mut store = KeyringStore::new();
        let owner = KeyCaller {
            tid: 1,
            tgid: 1,
            uid: 1000,
            gid: 1000,
            has_cap_sys_admin: false,
        };
        let other = KeyCaller {
            tid: 2,
            tgid: 2,
            uid: 2000,
            gid: 2000,
            has_cap_sys_admin: false,
        };
        let (kr, _) = store
            .execute(
                owner,
                KeyctlCmd::GetKeyringId,
                KEY_SPEC_USER_KEYRING,
                1,
                None,
                None,
            )
            .unwrap();
        let kr_id = kr as i32;
        store.entries.get_mut(&kr_id).unwrap().perm |= u32::from(KEY_PERM_WRITE); // other write
        let k = store
            .add_key(owner, "user", "ro_key", alloc::vec![9u8; 4], kr_id)
            .unwrap();
        // Existing key is owned by `owner` with no `other` write permission.
        assert_eq!(
            store.add_key(other, "user", "ro_key", alloc::vec![7u8; 4], kr_id),
            Err(KeyctlError::AccessDenied)
        );
        assert_eq!(
            store.execute(owner, KeyctlCmd::Read, k, 0, None, None),
            Ok((4, Some(alloc::vec![9u8; 4])))
        );
        // Full destination keyring rejects before inserting an unlinked entry.
        let mut cap_store = KeyringStore::new();
        let (ckr, _) = cap_store
            .execute(
                owner,
                KeyctlCmd::GetKeyringId,
                KEY_SPEC_USER_KEYRING,
                1,
                None,
                None,
            )
            .unwrap();
        let ckr_id = ckr as i32;
        cap_store
            .links
            .insert(ckr_id, (0..MAX_KEYRING_ENTRIES as i32).collect());
        let before = cap_store.entries.len();
        assert_eq!(
            cap_store.add_key(owner, "user", "overflow", alloc::vec![1u8], ckr_id),
            Err(KeyctlError::QuotaExceeded)
        );
        assert_eq!(cap_store.entries.len(), before);
    }
}

#[cfg(all(test, loom))]
mod loom_tests {
    use super::*;
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    fn loom_key_serial_alloc_distinct_and_monotonic() {
        loom::model(|| {
            let alloc = Arc::new(KeySerialEpoch::new(1));
            let a1 = Arc::clone(&alloc);
            let a2 = Arc::clone(&alloc);

            let t1 = thread::spawn(move || a1.try_alloc_serial());
            let t2 = thread::spawn(move || a2.try_alloc_serial());

            let s1 = t1.join().unwrap().unwrap();
            let s2 = t2.join().unwrap().unwrap();
            assert!(s1 >= 1 && s2 >= 1);
            assert_ne!(s1, s2);
            assert_eq!(alloc.current(), 3);
        });
    }

    #[test]
    fn loom_key_serial_alloc_near_overflow_never_wraps() {
        loom::model(|| {
            let alloc = Arc::new(KeySerialEpoch::new(i32::MAX as u32));
            let a1 = Arc::clone(&alloc);
            let a2 = Arc::clone(&alloc);

            let t1 = thread::spawn(move || a1.try_alloc_serial());
            let t2 = thread::spawn(move || a2.try_alloc_serial());

            let r1 = t1.join().unwrap();
            let r2 = t2.join().unwrap();
            match (r1, r2) {
                (Ok(v), Err(KeyctlError::SerialExhausted))
                | (Err(KeyctlError::SerialExhausted), Ok(v)) => assert_eq!(v, i32::MAX),
                other => panic!("expected exactly one MAX allocation, got {other:?}"),
            }
        });
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_validate_key_perm_exact() {
        let perm: u32 = kani::any();
        match validate_key_perm(perm) {
            Ok(p) => {
                assert_eq!(p, perm);
                assert_eq!(p & !KEY_PERM_VALID_MASK, 0);
            }
            Err(KeyctlError::InvalidValue) => assert_ne!(perm & !KEY_PERM_VALID_MASK, 0),
            Err(_) => panic!("unexpected error"),
        }
    }

    #[kani::proof]
    fn kani_check_key_access_revoked_and_unprivileged() {
        let perm: u32 = kani::any();
        let is_pos: bool = kani::any();
        let is_uid: bool = kani::any();
        let is_gid: bool = kani::any();
        let cap: bool = kani::any();
        let bit: u8 = kani::any();
        let revoked: bool = kani::any();
        let res = check_key_access(perm, is_pos, is_uid, is_gid, cap, bit, revoked);
        if revoked {
            assert_eq!(res, Err(KeyctlError::KeyRevoked));
        } else if !cap && (perm & KEY_PERM_VALID_MASK) == 0 {
            assert_eq!(res, Err(KeyctlError::AccessDenied));
        } else if !cap && bit == 0 {
            assert_eq!(res, Err(KeyctlError::AccessDenied));
        }
    }

    #[kani::proof]
    fn kani_validate_keyring_bounds() {
        let count: usize = kani::any();
        let payload: usize = kani::any();
        let desc: usize = kani::any();
        match validate_keyring_insert(count) {
            Ok(()) => assert!(count < MAX_KEYRING_ENTRIES),
            Err(KeyctlError::QuotaExceeded) => assert!(count >= MAX_KEYRING_ENTRIES),
            Err(_) => panic!("unexpected error"),
        }
        match validate_key_payload_len(payload) {
            Ok(()) => assert!(payload <= MAX_KEY_PAYLOAD_BYTES),
            Err(KeyctlError::QuotaExceeded) => assert!(payload > MAX_KEY_PAYLOAD_BYTES),
            Err(_) => panic!("unexpected error"),
        }
        match validate_key_desc_len(desc) {
            Ok(()) => assert!(desc >= 1 && desc <= MAX_KEY_DESC_BYTES),
            Err(KeyctlError::InvalidValue) => assert!(desc == 0 || desc > MAX_KEY_DESC_BYTES),
            Err(_) => panic!("unexpected error"),
        }
    }
}
