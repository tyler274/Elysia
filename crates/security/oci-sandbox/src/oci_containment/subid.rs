//! Overflow-safe UID/GID subid range validation for rootless OCI containers.

use super::ContainmentError;

/// Contiguous UID or GID mapping range between container and host namespaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdRange {
    /// Starting ID inside the container user namespace.
    pub container_start: u32,
    /// Starting unprivileged ID on the host (`>= 1`).
    pub host_start: u32,
    /// Number of mapped IDs (`>= 1`).
    pub count: u32,
}

/// Returns `true` iff half-open intervals `[a_start, a_start + a_count)` and
/// `[b_start, b_start + b_count)` overlap or either range overflows `u32`.
#[must_use]
pub const fn ranges_overlap(a_start: u32, a_count: u32, b_start: u32, b_count: u32) -> bool {
    let (Some(a_end), Some(b_end)) = (a_start.checked_add(a_count), b_start.checked_add(b_count))
    else {
        return true;
    };
    a_start < b_end && b_start < a_end
}

/// Returns `true` iff `r` is non-empty, overflow-free, excludes host root (`0`),
/// and stays within `max_host_id` (inclusive upper bound).
#[must_use]
pub const fn is_valid_range(r: IdRange, max_host_id: u32) -> bool {
    if r.count == 0 || r.host_start == 0 {
        return false;
    }
    let Some(host_end) = r.host_start.checked_add(r.count) else {
        return false;
    };
    if r.container_start.checked_add(r.count).is_none() {
        return false;
    }
    // host_end is exclusive, so max inclusive host ID is host_end - 1.
    host_end - 1 <= max_host_id
}

/// Returns `true` iff two ranges are individually valid and disjoint in both
/// container and host namespaces.
#[must_use]
pub const fn validate_pair_disjoint(a: IdRange, b: IdRange, max_host_id: u32) -> bool {
    if !is_valid_range(a, max_host_id) || !is_valid_range(b, max_host_id) {
        return false;
    }
    !ranges_overlap(a.host_start, a.count, b.host_start, b.count)
        && !ranges_overlap(a.container_start, a.count, b.container_start, b.count)
}

/// Validate a non-empty slice of UID/GID mapping ranges for rootless execution.
///
/// Rejects empty slices, zero-length mappings, host root (`0`) mapping,
/// arithmetic overflow, ranges exceeding `max_host_id`, and any overlap in
/// either container or host ID spaces.
pub fn validate_subid_ranges(ranges: &[IdRange], max_host_id: u32) -> Result<(), ContainmentError> {
    if ranges.is_empty() {
        return Err(ContainmentError::InvalidSubId("empty mapping list"));
    }
    let mut i = 0;
    while i < ranges.len() {
        if !is_valid_range(ranges[i], max_host_id) {
            return Err(ContainmentError::InvalidSubId(
                "range invalid, maps host root, overflows, or exceeds max_host_id",
            ));
        }
        let mut j = i + 1;
        while j < ranges.len() {
            if ranges_overlap(
                ranges[i].host_start,
                ranges[i].count,
                ranges[j].host_start,
                ranges[j].count,
            ) {
                return Err(ContainmentError::InvalidSubId(
                    "overlapping host subid range",
                ));
            }
            if ranges_overlap(
                ranges[i].container_start,
                ranges[i].count,
                ranges[j].container_start,
                ranges[j].count,
            ) {
                return Err(ContainmentError::InvalidSubId(
                    "overlapping container subid range",
                ));
            }
            j += 1;
        }
        i += 1;
    }
    Ok(())
}
