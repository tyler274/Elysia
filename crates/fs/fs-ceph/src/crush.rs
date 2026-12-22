//! Deterministic failure-domain-aware CRUSH placement map.

use alloc::vec::Vec;

use crate::CephError;

/// Maximum OSD entries modeled in a single CRUSH cluster map.
pub const MAX_OSDS: usize = 64;

/// Physical placement group identifier `(pool_id, seed)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PgId {
    pub pool_id: u32,
    pub seed: u32,
}

/// Failure-domain topology tags for an OSD bucket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OsdEntry {
    pub osd_id: u32,
    pub host_id: u32,
    pub rack_id: u32,
    /// Relative placement weight (0 excludes the OSD from selection).
    pub weight: u32,
    pub up: bool,
    pub in_cluster: bool,
}

impl OsdEntry {
    #[must_use]
    pub const fn is_eligible(&self) -> bool {
        self.up && self.in_cluster && self.weight > 0
    }
}

/// Placement failure-domain separation rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureDomain {
    /// Every replica must reside on a distinct OSD.
    Osd,
    /// Prefer/require distinct hosts for replicas.
    Host,
    /// Prefer/require distinct racks for replicas.
    Rack,
}

impl FailureDomain {
    #[must_use]
    const fn domain_key(self, entry: &OsdEntry) -> u32 {
        match self {
            Self::Osd => entry.osd_id,
            Self::Host => entry.host_id,
            Self::Rack => entry.rack_id,
        }
    }
}

/// CRUSH cluster topology table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrushMap {
    pub epoch: u64,
    pub osds: Vec<OsdEntry>,
}

impl CrushMap {
    /// Create a CRUSH map rejecting duplicate `osd_id` entries or overflow beyond `MAX_OSDS`.
    pub fn new(epoch: u64, osds: Vec<OsdEntry>) -> Result<Self, CephError> {
        if osds.len() > MAX_OSDS {
            return Err(CephError::CapacityExceeded);
        }
        for i in 0..osds.len() {
            for j in (i + 1)..osds.len() {
                if osds[i].osd_id == osds[j].osd_id {
                    return Err(CephError::InvalidArgument);
                }
            }
        }
        Ok(Self { epoch, osds })
    }

    /// Deterministic SplitMix64-based straw2-style weighted score for `(pg, osd)`.
    /// Higher score wins; exact ties break deterministically by smaller `osd_id`.
    #[must_use]
    pub fn score_osd(pg: PgId, entry: &OsdEntry) -> u128 {
        let mut x = (u64::from(pg.pool_id) << 32)
            ^ u64::from(pg.seed)
            ^ (u64::from(entry.osd_id).wrapping_mul(0x9E37_79B9_7F4A_7C15));
        x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x ^= x >> 31;
        // Weight-scaled hash in u128 avoids overflow and floating-point nondeterminism.
        u128::from(x) * u128::from(entry.weight)
    }

    /// Select up to `pool_size` eligible OSDs respecting `domain` separation.
    ///
    /// First element is the PG primary; remaining elements are replicas.
    pub fn select_acting_set(
        &self,
        pg: PgId,
        pool_size: usize,
        domain: FailureDomain,
    ) -> Result<Vec<u32>, CephError> {
        if pool_size == 0 || pool_size > MAX_OSDS {
            return Err(CephError::InvalidArgument);
        }
        let mut ranked: Vec<(u128, u32, u32)> = Vec::with_capacity(self.osds.len());
        let mut i = 0;
        while i < self.osds.len() {
            let e = &self.osds[i];
            if e.is_eligible() {
                ranked.push((Self::score_osd(pg, e), e.osd_id, domain.domain_key(e)));
            }
            i += 1;
        }
        if ranked.is_empty() {
            return Err(CephError::NoEligibleOsd);
        }

        let mut selected = Vec::with_capacity(pool_size);
        let mut used_domains = Vec::with_capacity(pool_size);
        // Pick the highest-ranked unused-domain OSD per slot (ties broken by smaller osd_id).
        for _ in 0..pool_size {
            let mut best: Option<(u128, u32, u32)> = None;
            let mut k = 0;
            while k < ranked.len() {
                let cand = ranked[k];
                k += 1;
                let mut seen = false;
                let mut u = 0;
                while u < used_domains.len() {
                    if used_domains[u] == cand.2 {
                        seen = true;
                        break;
                    }
                    u += 1;
                }
                if seen {
                    continue;
                }
                let better = match best {
                    None => true,
                    Some(cur) => cand.0 > cur.0 || (cand.0 == cur.0 && cand.1 < cur.1),
                };
                if better {
                    best = Some(cand);
                }
            }
            let Some((_, osd_id, dom_key)) = best else {
                break;
            };
            used_domains.push(dom_key);
            selected.push(osd_id);
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;

    #[test]
    fn host_separation_and_determinism() {
        let map = CrushMap::new(
            1,
            vec![
                OsdEntry {
                    osd_id: 0,
                    host_id: 1,
                    rack_id: 1,
                    weight: 100,
                    up: true,
                    in_cluster: true,
                },
                OsdEntry {
                    osd_id: 1,
                    host_id: 1,
                    rack_id: 1,
                    weight: 100,
                    up: true,
                    in_cluster: true,
                },
                OsdEntry {
                    osd_id: 2,
                    host_id: 2,
                    rack_id: 1,
                    weight: 100,
                    up: true,
                    in_cluster: true,
                },
                OsdEntry {
                    osd_id: 3,
                    host_id: 3,
                    rack_id: 2,
                    weight: 100,
                    up: true,
                    in_cluster: true,
                },
            ],
        )
        .expect("crush map");

        let pg = PgId {
            pool_id: 1,
            seed: 42,
        };
        let a = map
            .select_acting_set(pg, 3, FailureDomain::Host)
            .expect("a");
        let b = map
            .select_acting_set(pg, 3, FailureDomain::Host)
            .expect("b");
        assert_eq!(a, b);
        assert_eq!(a.len(), 3);
        let hosts: Vec<u32> = a
            .iter()
            .map(|id| map.osds.iter().find(|e| e.osd_id == *id).unwrap().host_id)
            .collect();
        assert_ne!(hosts[0], hosts[1]);
        assert_ne!(hosts[0], hosts[2]);
        assert_ne!(hosts[1], hosts[2]);
    }

    #[test]
    fn excludes_down_and_zero_weight_osds() {
        let map = CrushMap::new(
            2,
            vec![OsdEntry {
                osd_id: 7,
                host_id: 1,
                rack_id: 1,
                weight: 0,
                up: true,
                in_cluster: true,
            }],
        )
        .expect("map");
        assert_eq!(
            map.select_acting_set(
                PgId {
                    pool_id: 1,
                    seed: 1
                },
                1,
                FailureDomain::Osd
            ),
            Err(CephError::NoEligibleOsd)
        );
    }
}
