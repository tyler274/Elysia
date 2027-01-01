//! Pure-safe Linux `ip_tables` / `ip6_tables` (`IPT_SO_*` / `IP6T_SO_*`)
//! `getsockopt(2)` and `setsockopt(2)` wire-format validation and encoding.

use crate::SockOptError;

/// IPv4 socket option level (`IPPROTO_IP = 0`).
pub const IPPROTO_IP: i32 = 0;
/// IPv6 socket option level (`IPPROTO_IPV6 = 41`).
pub const IPPROTO_IPV6: i32 = 41;

/// `IPT_SO_SET_REPLACE` / `IP6T_SO_SET_REPLACE` (`64`).
pub const XT_SO_SET_REPLACE: i32 = 64;
/// `IPT_SO_SET_ADD_COUNTERS` / `IP6T_SO_SET_ADD_COUNTERS` (`65`).
pub const XT_SO_SET_ADD_COUNTERS: i32 = 65;

/// `IPT_SO_GET_INFO` / `IP6T_SO_GET_INFO` (`64`).
pub const XT_SO_GET_INFO: i32 = 64;
/// `IPT_SO_GET_ENTRIES` / `IP6T_SO_GET_ENTRIES` (`65`).
pub const XT_SO_GET_ENTRIES: i32 = 65;
/// `IPT_SO_GET_REVISION_MATCH` / `IP6T_SO_GET_REVISION_MATCH` (`66`).
pub const XT_SO_GET_REVISION_MATCH: i32 = 66;
/// `IPT_SO_GET_REVISION_TARGET` / `IP6T_SO_GET_REVISION_TARGET` (`67`).
pub const XT_SO_GET_REVISION_TARGET: i32 = 67;

/// Maximum `xt_table` name length including trailing NUL (`XT_TABLE_MAXNAMELEN`).
pub const XT_TABLE_MAXNAMELEN: usize = 32;
/// Maximum extension name length inside `struct xt_get_revision` (`XT_EXTENSION_MAXNAMELEN`).
pub const XT_EXTENSION_MAXNAMELEN: usize = 29;
/// Number of netfilter inet hooks (`NF_INET_NUMHOOKS`).
pub const NF_INET_NUMHOOKS: usize = 5;
/// Built-in hook bitmask for the `filter` table (`INPUT | FORWARD | OUTPUT`).
pub const XT_FILTER_VALID_HOOKS: u32 = (1 << 1) | (1 << 2) | (1 << 3);
/// Number of entries in an empty `filter` table (3 built-in hooks + 1 `ERROR` terminator).
pub const XT_FILTER_NUM_ENTRIES: u32 = 4;
/// Encoded standard verdict for `NF_ACCEPT` (`-NF_ACCEPT - 1 == -2`).
pub const XT_VERDICT_ACCEPT: i32 = -2;
/// Maximum supported revision returned for allowlisted match/target names.
pub const XT_MAX_SUPPORTED_REV: u8 = 5;

/// Exact LP64 size of `struct ipt_getinfo` and `struct ip6t_getinfo`.
pub const XT_GETINFO_SIZE: usize = 84;
/// Exact LP64 header size of `struct ipt_get_entries` and `struct ip6t_get_entries`.
pub const XT_GET_ENTRIES_HDR_SIZE: usize = 40;
/// Exact LP64 size of `struct xt_get_revision`.
pub const XT_GET_REVISION_SIZE: usize = 30;
/// Exact LP64 header size of `struct ipt_replace` and `struct ip6t_replace`.
pub const XT_REPLACE_HDR_SIZE: usize = 96;
/// Exact LP64 header size of `struct xt_counters_info`.
pub const XT_COUNTERS_INFO_HDR_SIZE: usize = 40;

/// Exact LP64 size of `struct ipt_entry`.
pub const IPT_ENTRY_SIZE: usize = 112;
/// Exact LP64 size of `struct ip6t_entry`.
pub const IP6T_ENTRY_SIZE: usize = 168;
/// Exact LP64 aligned size of `struct xt_standard_target`.
pub const XT_STANDARD_TARGET_SIZE: usize = 40;
/// Exact LP64 aligned size of `struct xt_error_target`.
pub const XT_ERROR_TARGET_SIZE: usize = 64;

/// Byte size of an empty IPv4 `filter` table entry payload (`3 * 152 + 176 = 632`).
pub const IPT_FILTER_ENTRIES_SIZE: usize =
    3 * (IPT_ENTRY_SIZE + XT_STANDARD_TARGET_SIZE) + (IPT_ENTRY_SIZE + XT_ERROR_TARGET_SIZE);
/// Byte size of an empty IPv6 `filter` table entry payload (`3 * 208 + 232 = 856`).
pub const IP6T_FILTER_ENTRIES_SIZE: usize =
    3 * (IP6T_ENTRY_SIZE + XT_STANDARD_TARGET_SIZE) + (IP6T_ENTRY_SIZE + XT_ERROR_TARGET_SIZE);
/// Maximum total wire byte size returned by `XT_SO_GET_ENTRIES` (`40 + 856 = 896`).
pub const MAX_XT_GET_ENTRIES_SIZE: usize = XT_GET_ENTRIES_HDR_SIZE + IP6T_FILTER_ENTRIES_SIZE;

/// Address family for legacy `x_tables` socket options.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XtablesFamily {
    /// IPv4 (`IPPROTO_IP` / `IPT_SO_*`).
    V4,
    /// IPv6 (`IPPROTO_IPV6` / `IP6T_SO_*`).
    V6,
}

impl XtablesFamily {
    /// Byte size of the entry header (`ipt_entry` or `ip6t_entry`).
    #[must_use]
    pub const fn entry_hdr_size(self) -> usize {
        match self {
            Self::V4 => IPT_ENTRY_SIZE,
            Self::V6 => IP6T_ENTRY_SIZE,
        }
    }

    /// Byte size of a single standard hook entry (`entry_hdr + xt_standard_target`).
    #[must_use]
    pub const fn standard_entry_stride(self) -> usize {
        self.entry_hdr_size() + XT_STANDARD_TARGET_SIZE
    }

    /// Total entry-table byte size of an empty `filter` table.
    #[must_use]
    pub const fn filter_entries_size(self) -> usize {
        match self {
            Self::V4 => IPT_FILTER_ENTRIES_SIZE,
            Self::V6 => IP6T_FILTER_ENTRIES_SIZE,
        }
    }

    /// Total `getsockopt` response byte size for `XT_SO_GET_ENTRIES` on `filter`.
    #[must_use]
    pub const fn filter_get_entries_total(self) -> usize {
        XT_GET_ENTRIES_HDR_SIZE + self.filter_entries_size()
    }
}

/// Decoded legacy `x_tables` `getsockopt(2)` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XtablesGetOp {
    /// `IPT_SO_GET_INFO` / `IP6T_SO_GET_INFO`.
    GetInfo,
    /// `IPT_SO_GET_ENTRIES` / `IP6T_SO_GET_ENTRIES`.
    GetEntries,
    /// `IPT_SO_GET_REVISION_MATCH` / `IP6T_SO_GET_REVISION_MATCH`.
    GetRevisionMatch,
    /// `IPT_SO_GET_REVISION_TARGET` / `IP6T_SO_GET_REVISION_TARGET`.
    GetRevisionTarget,
}

/// Decoded legacy `x_tables` `setsockopt(2)` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XtablesSetOp {
    /// `IPT_SO_SET_REPLACE` / `IP6T_SO_SET_REPLACE`.
    Replace,
    /// `IPT_SO_SET_ADD_COUNTERS` / `IP6T_SO_SET_ADD_COUNTERS`.
    AddCounters,
}

/// Classifies a legacy `x_tables` `getsockopt(level, optname)` call.
#[must_use]
pub const fn classify_xtables_getsockopt(
    level: i32,
    optname: i32,
) -> Option<(XtablesFamily, XtablesGetOp)> {
    let family = match level {
        IPPROTO_IP => XtablesFamily::V4,
        IPPROTO_IPV6 => XtablesFamily::V6,
        _ => return None,
    };
    let op = match optname {
        XT_SO_GET_INFO => XtablesGetOp::GetInfo,
        XT_SO_GET_ENTRIES => XtablesGetOp::GetEntries,
        XT_SO_GET_REVISION_MATCH => XtablesGetOp::GetRevisionMatch,
        XT_SO_GET_REVISION_TARGET => XtablesGetOp::GetRevisionTarget,
        _ => return None,
    };
    Some((family, op))
}

/// Classifies a legacy `x_tables` `setsockopt(level, optname)` call.
#[must_use]
pub const fn classify_xtables_setsockopt(
    level: i32,
    optname: i32,
) -> Option<(XtablesFamily, XtablesSetOp)> {
    let family = match level {
        IPPROTO_IP => XtablesFamily::V4,
        IPPROTO_IPV6 => XtablesFamily::V6,
        _ => return None,
    };
    let op = match optname {
        XT_SO_SET_REPLACE => XtablesSetOp::Replace,
        XT_SO_SET_ADD_COUNTERS => XtablesSetOp::AddCounters,
        _ => return None,
    };
    Some((family, op))
}

/// Validates a legacy `x_tables` `setsockopt` buffer pointer and minimum length.
pub const fn validate_xtables_set_request(
    op: XtablesSetOp,
    optval_is_null: bool,
    optlen: usize,
) -> Result<(), SockOptError> {
    let min_len = match op {
        XtablesSetOp::Replace => XT_REPLACE_HDR_SIZE,
        XtablesSetOp::AddCounters => XT_COUNTERS_INFO_HDR_SIZE,
    };
    if optval_is_null || optlen < min_len {
        return Err(SockOptError::InvalidValue);
    }
    Ok(())
}

/// Extracts a non-empty NUL-terminated ASCII name from a fixed wire field.
#[must_use]
pub fn parse_cstr_name(buf: &[u8]) -> Option<&[u8]> {
    let nul = buf.iter().position(|&b| b == 0)?;
    if nul == 0 {
        return None;
    }
    Some(&buf[..nul])
}

/// Returns `true` when `name` matches an allowlisted `x_tables` match extension.
#[must_use]
pub fn is_supported_match(name: &[u8]) -> bool {
    matches!(
        name,
        b"pkttype"
            | b"rpfilter"
            | b"conntrack"
            | b"state"
            | b"tcp"
            | b"udp"
            | b"icmp"
            | b"icmp6"
            | b"comment"
    )
}

/// Returns `true` when `name` matches an allowlisted `x_tables` target extension.
#[must_use]
pub fn is_supported_target(name: &[u8]) -> bool {
    matches!(
        name,
        b"ACCEPT" | b"DROP" | b"RETURN" | b"REJECT" | b"LOG" | b"STANDARD"
    )
}

/// Validates an `XT_SO_GET_ENTRIES` caller length and declared entry-table size.
pub const fn validate_get_entries_size(
    family: XtablesFamily,
    req_len: usize,
    declared_size: u32,
) -> Result<usize, SockOptError> {
    let expected = family.filter_entries_size();
    let total = family.filter_get_entries_total();
    if declared_size as usize != expected || req_len < total {
        return Err(SockOptError::InvalidValue);
    }
    Ok(total)
}

/// Encodes an exact LP64 `struct ipt_getinfo` / `struct ip6t_getinfo` response.
pub fn encode_getinfo(
    family: XtablesFamily,
    req_buf: &[u8; XT_GETINFO_SIZE],
) -> Result<[u8; XT_GETINFO_SIZE], SockOptError> {
    let name =
        parse_cstr_name(&req_buf[..XT_TABLE_MAXNAMELEN]).ok_or(SockOptError::InvalidValue)?;
    if name != b"filter" {
        return Err(SockOptError::NoEntry);
    }

    let stride = family.standard_entry_stride() as u32;
    let size = family.filter_entries_size() as u32;
    let mut out = [0u8; XT_GETINFO_SIZE];
    out[..6].copy_from_slice(b"filter");
    out[32..36].copy_from_slice(&XT_FILTER_VALID_HOOKS.to_ne_bytes());

    // Hooks: PREROUTING(0), INPUT(1), FORWARD(2), OUTPUT(3), POSTROUTING(4).
    let hook_offsets: [u32; NF_INET_NUMHOOKS] = [0, 0, stride, stride * 2, 0];
    for (i, off) in hook_offsets.iter().enumerate() {
        let pos = 36 + i * 4;
        out[pos..pos + 4].copy_from_slice(&off.to_ne_bytes());
        let upos = 56 + i * 4;
        out[upos..upos + 4].copy_from_slice(&off.to_ne_bytes());
    }
    out[76..80].copy_from_slice(&XT_FILTER_NUM_ENTRIES.to_ne_bytes());
    out[80..84].copy_from_slice(&size.to_ne_bytes());
    Ok(out)
}

/// Encodes an exact LP64 `struct ipt_get_entries` / `struct ip6t_get_entries`
/// response for an empty `filter` table into `out`, returning the total byte length.
pub fn encode_get_entries(
    family: XtablesFamily,
    req_hdr: &[u8; XT_GET_ENTRIES_HDR_SIZE],
    req_len: usize,
    out: &mut [u8; MAX_XT_GET_ENTRIES_SIZE],
) -> Result<usize, SockOptError> {
    let name =
        parse_cstr_name(&req_hdr[..XT_TABLE_MAXNAMELEN]).ok_or(SockOptError::InvalidValue)?;
    if name != b"filter" {
        return Err(SockOptError::NoEntry);
    }

    let declared_size = u32::from_ne_bytes([req_hdr[32], req_hdr[33], req_hdr[34], req_hdr[35]]);
    let total = validate_get_entries_size(family, req_len, declared_size)?;
    let expected_size = family.filter_entries_size();
    let hdr_size = family.entry_hdr_size();
    let std_next = hdr_size + XT_STANDARD_TARGET_SIZE;
    let err_next = hdr_size + XT_ERROR_TARGET_SIZE;

    let (target_offset_pos, next_offset_pos) = match family {
        XtablesFamily::V4 => (88usize, 90usize),
        XtablesFamily::V6 => (140usize, 142usize),
    };

    out.fill(0);
    out[..6].copy_from_slice(b"filter");
    out[32..36].copy_from_slice(&(expected_size as u32).to_ne_bytes());

    let mut pos = XT_GET_ENTRIES_HDR_SIZE;
    for _ in 0..3 {
        out[pos + target_offset_pos..pos + target_offset_pos + 2]
            .copy_from_slice(&(hdr_size as u16).to_ne_bytes());
        out[pos + next_offset_pos..pos + next_offset_pos + 2]
            .copy_from_slice(&(std_next as u16).to_ne_bytes());
        let tpos = pos + hdr_size;
        out[tpos..tpos + 2].copy_from_slice(&(XT_STANDARD_TARGET_SIZE as u16).to_ne_bytes());
        out[tpos + 32..tpos + 36].copy_from_slice(&XT_VERDICT_ACCEPT.to_ne_bytes());
        pos += std_next;
    }

    out[pos + target_offset_pos..pos + target_offset_pos + 2]
        .copy_from_slice(&(hdr_size as u16).to_ne_bytes());
    out[pos + next_offset_pos..pos + next_offset_pos + 2]
        .copy_from_slice(&(err_next as u16).to_ne_bytes());
    let tpos = pos + hdr_size;
    out[tpos..tpos + 2].copy_from_slice(&(XT_ERROR_TARGET_SIZE as u16).to_ne_bytes());
    out[tpos + 2..tpos + 7].copy_from_slice(b"ERROR");
    out[tpos + 32..tpos + 37].copy_from_slice(b"ERROR");
    pos += err_next;

    debug_assert_eq!(pos, total);
    Ok(total)
}

/// Validates a `struct xt_get_revision` query for `XT_SO_GET_REVISION_{MATCH,TARGET}`.
pub fn validate_get_revision(
    op: XtablesGetOp,
    req_buf: &[u8; XT_GET_REVISION_SIZE],
) -> Result<(), SockOptError> {
    let name =
        parse_cstr_name(&req_buf[..XT_EXTENSION_MAXNAMELEN]).ok_or(SockOptError::InvalidValue)?;
    let rev = req_buf[XT_EXTENSION_MAXNAMELEN];
    let supported = match op {
        XtablesGetOp::GetRevisionMatch => is_supported_match(name),
        XtablesGetOp::GetRevisionTarget => is_supported_target(name),
        _ => return Err(SockOptError::InvalidValue),
    };
    if !supported || rev > XT_MAX_SUPPORTED_REV {
        return Err(SockOptError::NoEntry);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_getinfo_req(name: &[u8]) -> [u8; XT_GETINFO_SIZE] {
        let mut buf = [0u8; XT_GETINFO_SIZE];
        buf[..name.len()].copy_from_slice(name);
        buf
    }

    fn make_get_entries_req(name: &[u8], size: u32) -> [u8; XT_GET_ENTRIES_HDR_SIZE] {
        let mut buf = [0u8; XT_GET_ENTRIES_HDR_SIZE];
        buf[..name.len()].copy_from_slice(name);
        buf[32..36].copy_from_slice(&size.to_ne_bytes());
        buf
    }

    #[test]
    fn lp64_struct_sizes_and_getinfo_layout() {
        assert_eq!(IPT_FILTER_ENTRIES_SIZE, 632);
        assert_eq!(IP6T_FILTER_ENTRIES_SIZE, 856);
        assert_eq!(XtablesFamily::V4.filter_get_entries_total(), 672);
        assert_eq!(XtablesFamily::V6.filter_get_entries_total(), 896);

        let v4 = encode_getinfo(XtablesFamily::V4, &make_getinfo_req(b"filter")).unwrap();
        assert_eq!(&v4[..7], b"filter\0");
        assert_eq!(u32::from_ne_bytes(v4[32..36].try_into().unwrap()), 0x0e);
        assert_eq!(u32::from_ne_bytes(v4[40..44].try_into().unwrap()), 0);
        assert_eq!(u32::from_ne_bytes(v4[44..48].try_into().unwrap()), 152);
        assert_eq!(u32::from_ne_bytes(v4[48..52].try_into().unwrap()), 304);
        assert_eq!(u32::from_ne_bytes(v4[60..64].try_into().unwrap()), 0);
        assert_eq!(u32::from_ne_bytes(v4[64..68].try_into().unwrap()), 152);
        assert_eq!(u32::from_ne_bytes(v4[68..72].try_into().unwrap()), 304);
        assert_eq!(u32::from_ne_bytes(v4[76..80].try_into().unwrap()), 4);
        assert_eq!(u32::from_ne_bytes(v4[80..84].try_into().unwrap()), 632);

        let v6 = encode_getinfo(XtablesFamily::V6, &make_getinfo_req(b"filter")).unwrap();
        assert_eq!(u32::from_ne_bytes(v6[44..48].try_into().unwrap()), 208);
        assert_eq!(u32::from_ne_bytes(v6[48..52].try_into().unwrap()), 416);
        assert_eq!(u32::from_ne_bytes(v6[80..84].try_into().unwrap()), 856);

        assert_eq!(
            encode_getinfo(XtablesFamily::V4, &make_getinfo_req(b"nat")),
            Err(SockOptError::NoEntry)
        );
        assert_eq!(
            encode_getinfo(XtablesFamily::V4, &[b'a'; XT_GETINFO_SIZE]),
            Err(SockOptError::InvalidValue)
        );
    }

    #[test]
    fn get_entries_round_trip_and_bounds() {
        let mut out = [0u8; MAX_XT_GET_ENTRIES_SIZE];
        let req4 = make_get_entries_req(b"filter", 632);
        let n4 = encode_get_entries(XtablesFamily::V4, &req4, 672, &mut out).unwrap();
        assert_eq!(n4, 672);
        assert_eq!(&out[..7], b"filter\0");
        assert_eq!(u32::from_ne_bytes(out[32..36].try_into().unwrap()), 632);
        assert_eq!(
            u16::from_ne_bytes(out[40 + 88..40 + 90].try_into().unwrap()),
            112
        );
        assert_eq!(
            u16::from_ne_bytes(out[40 + 90..40 + 92].try_into().unwrap()),
            152
        );
        assert_eq!(
            i32::from_ne_bytes(out[40 + 112 + 32..40 + 112 + 36].try_into().unwrap()),
            XT_VERDICT_ACCEPT
        );
        let err4 = 40 + 456;
        assert_eq!(
            u16::from_ne_bytes(out[err4 + 90..err4 + 92].try_into().unwrap()),
            176
        );
        assert_eq!(&out[err4 + 112 + 2..err4 + 112 + 7], b"ERROR");
        assert_eq!(&out[err4 + 112 + 32..err4 + 112 + 37], b"ERROR");

        let req6 = make_get_entries_req(b"filter", 856);
        let n6 = encode_get_entries(XtablesFamily::V6, &req6, 896, &mut out).unwrap();
        assert_eq!(n6, 896);
        assert_eq!(
            u16::from_ne_bytes(out[40 + 140..40 + 142].try_into().unwrap()),
            168
        );
        assert_eq!(
            u16::from_ne_bytes(out[40 + 142..40 + 144].try_into().unwrap()),
            208
        );
        let err6 = 40 + 624;
        assert_eq!(&out[err6 + 168 + 32..err6 + 168 + 37], b"ERROR");

        assert_eq!(
            encode_get_entries(XtablesFamily::V4, &req4, 671, &mut out),
            Err(SockOptError::InvalidValue)
        );
        let bad_sz = make_get_entries_req(b"filter", 128);
        assert_eq!(
            encode_get_entries(XtablesFamily::V4, &bad_sz, 672, &mut out),
            Err(SockOptError::InvalidValue)
        );
    }

    #[test]
    fn get_revision_and_set_validation() {
        let mut rev = [0u8; XT_GET_REVISION_SIZE];
        rev[..3].copy_from_slice(b"tcp");
        rev[XT_EXTENSION_MAXNAMELEN] = 0;
        assert_eq!(
            validate_get_revision(XtablesGetOp::GetRevisionMatch, &rev),
            Ok(())
        );
        rev[XT_EXTENSION_MAXNAMELEN] = 6;
        assert_eq!(
            validate_get_revision(XtablesGetOp::GetRevisionMatch, &rev),
            Err(SockOptError::NoEntry)
        );

        let mut tgt = [0u8; XT_GET_REVISION_SIZE];
        tgt[..6].copy_from_slice(b"REJECT");
        assert_eq!(
            validate_get_revision(XtablesGetOp::GetRevisionTarget, &tgt),
            Ok(())
        );
        tgt[..6].copy_from_slice(b"BOGUS\0");
        assert_eq!(
            validate_get_revision(XtablesGetOp::GetRevisionTarget, &tgt),
            Err(SockOptError::NoEntry)
        );

        assert_eq!(
            classify_xtables_getsockopt(IPPROTO_IP, XT_SO_GET_INFO),
            Some((XtablesFamily::V4, XtablesGetOp::GetInfo))
        );
        assert_eq!(
            classify_xtables_getsockopt(IPPROTO_IPV6, XT_SO_GET_ENTRIES),
            Some((XtablesFamily::V6, XtablesGetOp::GetEntries))
        );
        assert_eq!(
            classify_xtables_setsockopt(IPPROTO_IP, XT_SO_SET_REPLACE),
            Some((XtablesFamily::V4, XtablesSetOp::Replace))
        );
        assert_eq!(
            validate_xtables_set_request(XtablesSetOp::Replace, false, XT_REPLACE_HDR_SIZE - 1),
            Err(SockOptError::InvalidValue)
        );
        assert_eq!(
            validate_xtables_set_request(XtablesSetOp::Replace, true, XT_REPLACE_HDR_SIZE),
            Err(SockOptError::InvalidValue)
        );
        assert_eq!(
            validate_xtables_set_request(XtablesSetOp::Replace, false, XT_REPLACE_HDR_SIZE),
            Ok(())
        );
        assert_eq!(
            validate_xtables_set_request(
                XtablesSetOp::AddCounters,
                false,
                XT_COUNTERS_INFO_HDR_SIZE
            ),
            Ok(())
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_validate_get_entries_size_exact() {
        let is_v6: bool = kani::any();
        let req_len: usize = kani::any();
        let declared_size: u32 = kani::any();
        let family = if is_v6 {
            XtablesFamily::V6
        } else {
            XtablesFamily::V4
        };

        match validate_get_entries_size(family, req_len, declared_size) {
            Ok(total) => {
                assert_eq!(declared_size as usize, family.filter_entries_size());
                assert_eq!(total, family.filter_get_entries_total());
                assert!(req_len >= total);
                assert!(total <= MAX_XT_GET_ENTRIES_SIZE);
            }
            Err(SockOptError::InvalidValue) => {
                assert!(
                    declared_size as usize != family.filter_entries_size()
                        || req_len < family.filter_get_entries_total()
                );
            }
            Err(_) => unreachable!(),
        }
    }

    #[kani::proof]
    fn kani_validate_xtables_set_request_exact() {
        let is_replace: bool = kani::any();
        let is_null: bool = kani::any();
        let optlen: usize = kani::any();
        let (op, min_len) = if is_replace {
            (XtablesSetOp::Replace, XT_REPLACE_HDR_SIZE)
        } else {
            (XtablesSetOp::AddCounters, XT_COUNTERS_INFO_HDR_SIZE)
        };

        match validate_xtables_set_request(op, is_null, optlen) {
            Ok(()) => {
                assert!(!is_null);
                assert!(optlen >= min_len);
            }
            Err(SockOptError::InvalidValue) => {
                assert!(is_null || optlen < min_len);
            }
            Err(_) => unreachable!(),
        }
    }
}
