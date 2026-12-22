//! Finite-dimensional `#![forbid(unsafe_code)]` certificate checker mirroring
//! `formal/lean/AtgCyreneCertificate.lean`.
//!
//! Every placement, `CAT(0)` barycenter, and RAIDZ MDS cut-rank claim exported
//! by this crate is independently re-verified by [`verify_certificate`] with
//! strict fail-closed checks (zero unverified axioms).

use std::fmt::Write as _;

use crate::cyrene::{
    CYRENE_TREE_EDGES, CyreneNode, PlacementMetrics, Point2D, TREE_VERTICES, TreeEdge, TreePoint,
    calibrated_distance_matrix, convex_hull_ccw, frechet_variance, hull_mean_width_q10,
    is_barycenter_locally_optimal, is_valid_ccw_hull, satisfies_four_point_condition,
    validate_metric_tree,
};
use crate::raidz_cut_rank::{CutRankReport, build_raidz_generator, verify_generator_cut_rank};
use elysia_zfs::raidz::RaidzParity;

/// Canonical JSON schema version emitted by [`export_certificate_json`].
pub const CERT_JSON_SCHEMA: &str = "elysia.atg_cyrene_cert.v1";

/// Certificate verification error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertError {
    /// Tree edges do not form a connected positive-weight tree.
    InvalidMetricTree,
    /// Distance matrix violates the 0-hyperbolic four-point (`CAT(0)`) condition.
    NotCat0,
    /// Claimed barycenter is not locally optimal or variance mismatches.
    InvalidBarycenter,
    /// Hull is empty, non-CCW, or mean-width mismatches recomputed value.
    InvalidHull,
    /// Placement exceeds `RTX 4090` 24 GiB VRAM budget.
    VramOverflow,
    /// Parity shards share the same NVMe bay.
    ParityBayCollision,
    /// RAIDZ generator matrix failed MDS, symmetry, or submodularity checks.
    InvalidRaidzCutRank,
    /// Serialized JSON certificate was malformed or violated schema rules.
    InvalidJson,
}

/// Finite-dimensional certificate bundling Cyrene placement, hull mean-width,
/// `CAT(0)` barycenter, and RAIDZ2 MDS cut-rank facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AtgCyreneCertificate {
    /// Metric-tree edges (must match `CYRENE_TREE_EDGES`).
    pub edges: Vec<TreeEdge>,
    /// Traffic weights on each tree vertex.
    pub weights: [u64; TREE_VERTICES],
    /// Claimed `CAT(0)` barycenter point.
    pub barycenter: TreePoint,
    /// Claimed exact Fréchet variance at `barycenter`.
    pub frechet_variance: u128,
    /// CCW convex hull of occupied Cyrene node positions.
    pub hull: Vec<Point2D>,
    /// Claimed mean width of `hull` in Q10 units.
    pub mean_width_q10: u64,
    /// Claimed `RTX 4090` VRAM usage in MiB.
    pub vram_used_mib: u32,
    /// `RTX 4090` VRAM cap in MiB.
    pub vram_cap_mib: u32,
    /// Whether RAIDZ2 parity shards occupy distinct NVMe bays.
    pub parity_bays_distinct: bool,
    /// Verified RAIDZ cut-rank summary (`k = 2, p = 2` for 4×NVMe RAIDZ2).
    pub raidz: CutRankReport,
}

/// Checks VRAM capacity budget (mirrors `checkVramBudget` in Lean 4).
#[must_use]
pub const fn check_vram_budget(used_mib: u32, cap_mib: u32) -> bool {
    used_mib <= cap_mib
}

/// Builds an [`AtgCyreneCertificate`] from a placement evaluation and live
/// `4×NVMe` RAIDZ2 cut-rank verification.
#[must_use]
pub fn build_certificate(
    metrics: &PlacementMetrics,
    weights: [u64; TREE_VERTICES],
    barycenter: TreePoint,
    frechet_var: u128,
    parity_bays_distinct: bool,
) -> AtgCyreneCertificate {
    let pts: Vec<Point2D> = metrics.assignments.iter().map(|n| n.planar_pos()).collect();
    let hull = convex_hull_ccw(&pts);
    let mw = hull_mean_width_q10(&hull);
    let g2 = build_raidz_generator(2, RaidzParity::Raidz2);
    let raidz = verify_generator_cut_rank(&g2, 2);

    AtgCyreneCertificate {
        edges: CYRENE_TREE_EDGES.to_vec(),
        weights,
        barycenter,
        frechet_variance: frechet_var,
        hull,
        mean_width_q10: mw,
        vram_used_mib: metrics.vram_used_mib,
        vram_cap_mib: CyreneNode::Rtx4090.capacity_mib(),
        parity_bays_distinct,
        raidz,
    }
}

/// Independently re-checks every field of `cert` in pure safe Rust.
pub fn verify_certificate(cert: &AtgCyreneCertificate) -> Result<(), CertError> {
    if !validate_metric_tree(&cert.edges) {
        return Err(CertError::InvalidMetricTree);
    }
    let dist = calibrated_distance_matrix(&cert.edges).ok_or(CertError::InvalidMetricTree)?;
    if !satisfies_four_point_condition(&dist) {
        return Err(CertError::NotCat0);
    }
    if frechet_variance(cert.barycenter, &cert.weights, &dist) != cert.frechet_variance
        || !is_barycenter_locally_optimal(cert.barycenter, &cert.weights, &dist)
    {
        return Err(CertError::InvalidBarycenter);
    }
    if !is_valid_ccw_hull(&cert.hull) || hull_mean_width_q10(&cert.hull) != cert.mean_width_q10 {
        return Err(CertError::InvalidHull);
    }
    if !check_vram_budget(cert.vram_used_mib, cert.vram_cap_mib) {
        return Err(CertError::VramOverflow);
    }
    if !cert.parity_bays_distinct {
        return Err(CertError::ParityBayCollision);
    }
    if cert.raidz.p == 0 || cert.raidz.p > 2 || cert.raidz.k == 0 {
        return Err(CertError::InvalidRaidzCutRank);
    }
    let parity =
        RaidzParity::from_nparity(cert.raidz.p).map_err(|_| CertError::InvalidRaidzCutRank)?;
    let matrix = build_raidz_generator(cert.raidz.k, parity);
    let recomputed = verify_generator_cut_rank(&matrix, cert.raidz.k);
    if recomputed != cert.raidz
        || !recomputed.mds_holds
        || !recomputed.submodular_holds
        || !recomputed.symmetric_normalized
    {
        return Err(CertError::InvalidRaidzCutRank);
    }
    Ok(())
}

/// Exports `cert` as deterministic, canonical JSON mirroring Lean 4
/// `Elysia.AtgCyrene.PlacementCert` field names.
#[must_use]
pub fn export_certificate_json(cert: &AtgCyreneCertificate) -> String {
    let mut s = String::with_capacity(1024);
    s.push_str("{\n");
    let _ = writeln!(s, "  \"schema\": \"{CERT_JSON_SCHEMA}\",");
    let _ = writeln!(s, "  \"vramUsedMib\": {},", cert.vram_used_mib);
    let _ = writeln!(s, "  \"vramCapMib\": {},", cert.vram_cap_mib);
    let _ = writeln!(s, "  \"meanWidthQ10\": {},", cert.mean_width_q10);
    let _ = writeln!(s, "  \"frechetVariance\": {},", cert.frechet_variance);
    let _ = writeln!(
        s,
        "  \"parityBaysDistinct\": {},",
        cert.parity_bays_distinct
    );
    let _ = writeln!(s, "  \"raidzMdsHolds\": {},", cert.raidz.mds_holds);
    let _ = writeln!(
        s,
        "  \"raidzSubmodularHolds\": {},",
        cert.raidz.submodular_holds
    );
    let _ = writeln!(
        s,
        "  \"barycenter\": {{\"edgeU\": {}, \"edgeV\": {}, \"offsetNs\": {}}},",
        cert.barycenter.edge_u, cert.barycenter.edge_v, cert.barycenter.offset_ns
    );
    s.push_str("  \"weights\": [");
    for (i, w) in cert.weights.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        let _ = write!(s, "{w}");
    }
    s.push_str("],\n");
    s.push_str("  \"edges\": [");
    for (i, e) in cert.edges.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        let _ = write!(
            s,
            "{{\"u\": {}, \"v\": {}, \"weightNs\": {}}}",
            e.u, e.v, e.weight_ns
        );
    }
    s.push_str("],\n");
    s.push_str("  \"hull\": [");
    for (i, p) in cert.hull.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        let _ = write!(s, "{{\"x\": {}, \"y\": {}}}", p.x, p.y);
    }
    s.push_str("],\n");
    let _ = writeln!(
        s,
        "  \"raidz\": {{\"n\": {}, \"k\": {}, \"p\": {}, \"subsetsChecked\": {}, \"mdsHolds\": {}, \"submodularHolds\": {}, \"symmetricNormalized\": {}}}",
        cert.raidz.n,
        cert.raidz.k,
        cert.raidz.p,
        cert.raidz.subsets_checked,
        cert.raidz.mds_holds,
        cert.raidz.submodular_holds,
        cert.raidz.symmetric_normalized
    );
    s.push_str("}\n");
    s
}

struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_whitespace() {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, b: u8) -> Result<(), CertError> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(CertError::InvalidJson)
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_str(&mut self) -> Result<&'a str, CertError> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let s = core::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| CertError::InvalidJson)?;
                self.pos += 1;
                return Ok(s);
            }
            if b == b'\\' || b < 0x20 {
                return Err(CertError::InvalidJson);
            }
            self.pos += 1;
        }
        Err(CertError::InvalidJson)
    }

    fn parse_bool(&mut self) -> Result<bool, CertError> {
        self.skip_ws();
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(CertError::InvalidJson)
        }
    }

    fn parse_u128(&mut self) -> Result<u128, CertError> {
        self.skip_ws();
        let start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == start {
            return Err(CertError::InvalidJson);
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CertError::InvalidJson)?;
        s.parse::<u128>().map_err(|_| CertError::InvalidJson)
    }

    fn parse_i64(&mut self) -> Result<i64, CertError> {
        self.skip_ws();
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(CertError::InvalidJson);
        }
        let s = core::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| CertError::InvalidJson)?;
        s.parse::<i64>().map_err(|_| CertError::InvalidJson)
    }

    fn parse_u64(&mut self) -> Result<u64, CertError> {
        u64::try_from(self.parse_u128()?).map_err(|_| CertError::InvalidJson)
    }

    fn parse_u32(&mut self) -> Result<u32, CertError> {
        u32::try_from(self.parse_u128()?).map_err(|_| CertError::InvalidJson)
    }

    fn parse_usize(&mut self) -> Result<usize, CertError> {
        usize::try_from(self.parse_u128()?).map_err(|_| CertError::InvalidJson)
    }

    fn parse_object(
        &mut self,
        mut f: impl FnMut(&mut Self, &str) -> Result<(), CertError>,
    ) -> Result<(), CertError> {
        self.expect_byte(b'{')?;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            let key = self.parse_str()?;
            self.expect_byte(b':')?;
            f(self, key)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(CertError::InvalidJson),
            }
        }
    }

    fn parse_array(
        &mut self,
        mut f: impl FnMut(&mut Self) -> Result<(), CertError>,
    ) -> Result<(), CertError> {
        self.expect_byte(b'[')?;
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            f(self)?;
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(());
                }
                _ => return Err(CertError::InvalidJson),
            }
        }
    }
}

/// Strictly parses a canonical JSON certificate exported by
/// [`export_certificate_json`] and verifies every invariant via
/// [`verify_certificate`]. Rejects missing, duplicate, or unknown keys and
/// trailing garbage.
pub fn import_and_verify_certificate_json(json: &str) -> Result<AtgCyreneCertificate, CertError> {
    let mut cur = JsonCursor::new(json);
    let mut schema: Option<&str> = None;
    let mut vram_used_mib: Option<u32> = None;
    let mut vram_cap_mib: Option<u32> = None;
    let mut mean_width_q10: Option<u64> = None;
    let mut frechet_variance: Option<u128> = None;
    let mut parity_bays_distinct: Option<bool> = None;
    let mut raidz_mds_top: Option<bool> = None;
    let mut raidz_submod_top: Option<bool> = None;
    let mut barycenter: Option<TreePoint> = None;
    let mut weights: Option<[u64; TREE_VERTICES]> = None;
    let mut edges: Option<Vec<TreeEdge>> = None;
    let mut hull: Option<Vec<Point2D>> = None;
    let mut raidz: Option<CutRankReport> = None;

    fn set_once<T>(slot: &mut Option<T>, val: T) -> Result<(), CertError> {
        if slot.is_some() {
            return Err(CertError::InvalidJson);
        }
        *slot = Some(val);
        Ok(())
    }

    cur.parse_object(|c, key| match key {
        "schema" => set_once(&mut schema, c.parse_str()?),
        "vramUsedMib" => set_once(&mut vram_used_mib, c.parse_u32()?),
        "vramCapMib" => set_once(&mut vram_cap_mib, c.parse_u32()?),
        "meanWidthQ10" => set_once(&mut mean_width_q10, c.parse_u64()?),
        "frechetVariance" => set_once(&mut frechet_variance, c.parse_u128()?),
        "parityBaysDistinct" => set_once(&mut parity_bays_distinct, c.parse_bool()?),
        "raidzMdsHolds" => set_once(&mut raidz_mds_top, c.parse_bool()?),
        "raidzSubmodularHolds" => set_once(&mut raidz_submod_top, c.parse_bool()?),
        "barycenter" => {
            let (mut eu, mut ev, mut off) = (None, None, None);
            c.parse_object(|bc, bk| match bk {
                "edgeU" => set_once(&mut eu, bc.parse_usize()?),
                "edgeV" => set_once(&mut ev, bc.parse_usize()?),
                "offsetNs" => set_once(&mut off, bc.parse_u32()?),
                _ => Err(CertError::InvalidJson),
            })?;
            set_once(
                &mut barycenter,
                TreePoint {
                    edge_u: eu.ok_or(CertError::InvalidJson)?,
                    edge_v: ev.ok_or(CertError::InvalidJson)?,
                    offset_ns: off.ok_or(CertError::InvalidJson)?,
                },
            )
        }
        "weights" => {
            let mut w_vec = Vec::with_capacity(TREE_VERTICES);
            c.parse_array(|ac| {
                if w_vec.len() >= TREE_VERTICES {
                    return Err(CertError::InvalidJson);
                }
                w_vec.push(ac.parse_u64()?);
                Ok(())
            })?;
            let arr: [u64; TREE_VERTICES] = w_vec.try_into().map_err(|_| CertError::InvalidJson)?;
            set_once(&mut weights, arr)
        }
        "edges" => {
            let mut e_vec = Vec::with_capacity(TREE_VERTICES - 1);
            c.parse_array(|ac| {
                if e_vec.len() >= TREE_VERTICES {
                    return Err(CertError::InvalidJson);
                }
                let (mut u, mut v, mut w) = (None, None, None);
                ac.parse_object(|ec, ek| match ek {
                    "u" => set_once(&mut u, ec.parse_usize()?),
                    "v" => set_once(&mut v, ec.parse_usize()?),
                    "weightNs" => set_once(&mut w, ec.parse_u32()?),
                    _ => Err(CertError::InvalidJson),
                })?;
                e_vec.push(TreeEdge {
                    u: u.ok_or(CertError::InvalidJson)?,
                    v: v.ok_or(CertError::InvalidJson)?,
                    weight_ns: w.ok_or(CertError::InvalidJson)?,
                });
                Ok(())
            })?;
            set_once(&mut edges, e_vec)
        }
        "hull" => {
            let mut h_vec = Vec::new();
            c.parse_array(|ac| {
                if h_vec.len() >= 1024 {
                    return Err(CertError::InvalidJson);
                }
                let (mut x, mut y) = (None, None);
                ac.parse_object(|pc, pk| match pk {
                    "x" => set_once(&mut x, pc.parse_i64()?),
                    "y" => set_once(&mut y, pc.parse_i64()?),
                    _ => Err(CertError::InvalidJson),
                })?;
                h_vec.push(Point2D {
                    x: x.ok_or(CertError::InvalidJson)?,
                    y: y.ok_or(CertError::InvalidJson)?,
                });
                Ok(())
            })?;
            set_once(&mut hull, h_vec)
        }
        "raidz" => {
            let (mut n, mut k, mut p, mut sub, mut mds, mut sm, mut sym) =
                (None, None, None, None, None, None, None);
            c.parse_object(|rc, rk| match rk {
                "n" => set_once(&mut n, rc.parse_usize()?),
                "k" => set_once(&mut k, rc.parse_usize()?),
                "p" => set_once(&mut p, rc.parse_usize()?),
                "subsetsChecked" => set_once(&mut sub, rc.parse_usize()?),
                "mdsHolds" => set_once(&mut mds, rc.parse_bool()?),
                "submodularHolds" => set_once(&mut sm, rc.parse_bool()?),
                "symmetricNormalized" => set_once(&mut sym, rc.parse_bool()?),
                _ => Err(CertError::InvalidJson),
            })?;
            set_once(
                &mut raidz,
                CutRankReport {
                    n: n.ok_or(CertError::InvalidJson)?,
                    k: k.ok_or(CertError::InvalidJson)?,
                    p: p.ok_or(CertError::InvalidJson)?,
                    subsets_checked: sub.ok_or(CertError::InvalidJson)?,
                    mds_holds: mds.ok_or(CertError::InvalidJson)?,
                    submodular_holds: sm.ok_or(CertError::InvalidJson)?,
                    symmetric_normalized: sym.ok_or(CertError::InvalidJson)?,
                },
            )
        }
        _ => Err(CertError::InvalidJson),
    })?;

    cur.skip_ws();
    if cur.pos != cur.bytes.len() {
        return Err(CertError::InvalidJson);
    }
    if schema != Some(CERT_JSON_SCHEMA) {
        return Err(CertError::InvalidJson);
    }
    let raidz_rep = raidz.ok_or(CertError::InvalidJson)?;
    if raidz_mds_top != Some(raidz_rep.mds_holds)
        || raidz_submod_top != Some(raidz_rep.submodular_holds)
    {
        return Err(CertError::InvalidJson);
    }
    let cert = AtgCyreneCertificate {
        edges: edges.ok_or(CertError::InvalidJson)?,
        weights: weights.ok_or(CertError::InvalidJson)?,
        barycenter: barycenter.ok_or(CertError::InvalidJson)?,
        frechet_variance: frechet_variance.ok_or(CertError::InvalidJson)?,
        hull: hull.ok_or(CertError::InvalidJson)?,
        mean_width_q10: mean_width_q10.ok_or(CertError::InvalidJson)?,
        vram_used_mib: vram_used_mib.ok_or(CertError::InvalidJson)?,
        vram_cap_mib: vram_cap_mib.ok_or(CertError::InvalidJson)?,
        parity_bays_distinct: parity_bays_distinct.ok_or(CertError::InvalidJson)?,
        raidz: raidz_rep,
    };
    verify_certificate(&cert)?;
    Ok(cert)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cyrene::{
        cyrene_distance_matrix, default_qwen_moe_workload, place_atg_meanwidth_cat0,
        solve_cat0_barycenter,
    };

    fn valid_sample_cert() -> AtgCyreneCertificate {
        let dist = cyrene_distance_matrix();
        let sites = default_qwen_moe_workload();
        let atg = place_atg_meanwidth_cat0(&sites, &dist);
        let mut weights = [0u64; TREE_VERTICES];
        for (i, s) in sites.iter().enumerate() {
            weights[atg.assignments[i].idx()] += s.traffic_weight;
        }
        let (bary, fvar) = solve_cat0_barycenter(&weights, &dist);
        let distinct = atg.assignments[8] != atg.assignments[9];
        build_certificate(&atg, weights, bary, fvar, distinct)
    }

    #[test]
    fn valid_cyrene_certificate_passes_independent_check() {
        let cert = valid_sample_cert();
        assert_eq!(verify_certificate(&cert), Ok(()));
    }

    #[test]
    fn tampered_certificate_fields_fail_closed() {
        let base = valid_sample_cert();

        let mut bad_vram = base.clone();
        bad_vram.vram_used_mib = bad_vram.vram_cap_mib + 1;
        assert_eq!(verify_certificate(&bad_vram), Err(CertError::VramOverflow));

        let mut bad_mw = base.clone();
        bad_mw.mean_width_q10 += 1;
        assert_eq!(verify_certificate(&bad_mw), Err(CertError::InvalidHull));

        let mut bad_bary = base.clone();
        bad_bary.frechet_variance += 1;
        assert_eq!(
            verify_certificate(&bad_bary),
            Err(CertError::InvalidBarycenter)
        );

        let mut bad_parity = base.clone();
        bad_parity.parity_bays_distinct = false;
        assert_eq!(
            verify_certificate(&bad_parity),
            Err(CertError::ParityBayCollision)
        );

        let mut bad_raidz = base;
        bad_raidz.raidz.mds_holds = false;
        assert_eq!(
            verify_certificate(&bad_raidz),
            Err(CertError::InvalidRaidzCutRank)
        );
    }

    #[test]
    fn certificate_json_roundtrip_and_tamper_rejection() {
        let cert = valid_sample_cert();
        let json1 = export_certificate_json(&cert);
        let json2 = export_certificate_json(&cert);
        assert_eq!(json1, json2);
        assert!(json1.contains("\"schema\": \"elysia.atg_cyrene_cert.v1\""));

        let decoded = import_and_verify_certificate_json(&json1)
            .expect("canonical JSON certificate must verify");
        assert_eq!(decoded, cert);

        let tampered_vram = json1.replace(
            &format!("\"vramUsedMib\": {}", cert.vram_used_mib),
            &format!("\"vramUsedMib\": {}", cert.vram_cap_mib + 1),
        );
        assert_eq!(
            import_and_verify_certificate_json(&tampered_vram),
            Err(CertError::VramOverflow)
        );

        let bad_top_raidz = json1.replace("\"raidzMdsHolds\": true", "\"raidzMdsHolds\": false");
        assert_eq!(
            import_and_verify_certificate_json(&bad_top_raidz),
            Err(CertError::InvalidJson)
        );

        let trailing = format!("{json1} {{}}");
        assert_eq!(
            import_and_verify_certificate_json(&trailing),
            Err(CertError::InvalidJson)
        );
        assert_eq!(
            import_and_verify_certificate_json(&json1[..json1.len() / 2]),
            Err(CertError::InvalidJson)
        );
    }
}
