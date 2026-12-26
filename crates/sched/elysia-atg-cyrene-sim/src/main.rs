//! CLI entrypoint for the offline Cyrene ATG placement simulator, RAIDZ MDS
//! cut-rank verifier, and finite-dimensional certificate checker.

#![forbid(unsafe_code)]

use elysia_atg_cyrene_sim::cert::{
    build_certificate, export_certificate_json, import_and_verify_certificate_json,
    verify_certificate,
};
use elysia_atg_cyrene_sim::cyrene::{
    CYRENE_TREE_EDGES, TREE_VERTICES, calibrate_edges_from_sysfs, calibrated_distance_matrix,
    cyrene_distance_matrix, default_qwen_moe_workload, place_atg_meanwidth_cat0,
    place_pairwise_greedy, render_comparison_text, solve_cat0_barycenter,
};
use elysia_atg_cyrene_sim::raidz_cut_rank::{
    build_raidz_generator, verify_generator_cut_rank, verify_elysia_zfs_raidz_matches_cut_rank,
};
use elysia_zfs::raidz::RaidzParity;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut emit_json: Option<Option<String>> = None;
    let mut verify_json: Option<String> = None;
    let mut calibrate_sysfs = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--emit-json" => {
                if let Some(next) = args.get(i + 1)
                    && !next.starts_with("--")
                {
                    emit_json = Some(Some(next.clone()));
                    i += 1;
                } else {
                    emit_json = Some(None);
                }
            }
            "--verify-json" => {
                let path = args
                    .get(i + 1)
                    .expect("--verify-json requires a file path")
                    .clone();
                verify_json = Some(path);
                i += 1;
            }
            "--calibrate-sysfs" => {
                calibrate_sysfs = true;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
        i += 1;
    }

    if let Some(path) = verify_json {
        let content = std::fs::read_to_string(&path).expect("failed to read JSON certificate");
        match import_and_verify_certificate_json(&content) {
            Ok(cert) => {
                println!(
                    "JSON Certificate OK: vram={}/{} MiB mean_width_q10={} var={}",
                    cert.vram_used_mib,
                    cert.vram_cap_mib,
                    cert.mean_width_q10,
                    cert.frechet_variance
                );
                return;
            }
            Err(err) => {
                eprintln!("JSON Certificate FAILED: {err:?}");
                std::process::exit(1);
            }
        }
    }

    let (edges, calibrated) = if calibrate_sysfs {
        let text =
            std::fs::read_to_string("/sys/devices/system/node/node0/distance").unwrap_or_default();
        calibrate_edges_from_sysfs(&CYRENE_TREE_EDGES, &text)
    } else {
        (CYRENE_TREE_EDGES, false)
    };
    let dist = calibrated_distance_matrix(&edges).unwrap_or_else(cyrene_distance_matrix);

    let sites = default_qwen_moe_workload();
    let pw = place_pairwise_greedy(&sites, &dist);
    let atg = place_atg_meanwidth_cat0(&sites, &dist);

    let mut weights = [0u64; TREE_VERTICES];
    for (idx, s) in sites.iter().enumerate() {
        weights[atg.assignments[idx].idx()] += s.traffic_weight;
    }
    let (bary, fvar) = solve_cat0_barycenter(&weights, &dist);
    let distinct = atg.assignments[8] != atg.assignments[9];
    let mut cert = build_certificate(&atg, weights, bary, fvar, distinct);
    cert.edges = edges.to_vec();
    verify_certificate(&cert).expect("generated Cyrene certificate must verify");

    if let Some(maybe_path) = emit_json {
        let json = export_certificate_json(&cert);
        match maybe_path {
            Some(path) => std::fs::write(&path, &json).expect("failed to write JSON certificate"),
            None => print!("{json}"),
        }
        return;
    }

    print!("{}", render_comparison_text(&sites, &pw, &atg));
    if calibrate_sysfs {
        println!(
            "Topology calibration: {}",
            if calibrated {
                "applied from /sys/devices/system/node/node0/distance"
            } else {
                "default representative edges (sysfs absent or single-node)"
            }
        );
    }

    let g1 = build_raidz_generator(3, RaidzParity::Raidz1);
    let r1 = verify_generator_cut_rank(&g1, 3);
    let g2 = build_raidz_generator(2, RaidzParity::Raidz2);
    let r2 = verify_generator_cut_rank(&g2, 2);
    let x1 = verify_elysia_zfs_raidz_matches_cut_rank(RaidzParity::Raidz1, [0x41, 0x54, 0x47])
        .expect("RAIDZ1 cross-check");
    let x2 = verify_elysia_zfs_raidz_matches_cut_rank(RaidzParity::Raidz2, [0xC9, 0xE7])
        .expect("RAIDZ2 cross-check");

    println!(
        "RAIDZ1(k=3,p=1): subsets={} mds={} submod={} elysia_zfs_checked={}",
        r1.subsets_checked, r1.mds_holds, r1.submodular_holds, x1
    );
    println!(
        "RAIDZ2(k=2,p=2): subsets={} mds={} submod={} elysia_zfs_checked={}",
        r2.subsets_checked, r2.mds_holds, r2.submodular_holds, x2
    );
    println!(
        "Certificate: OK (bary=({}, {}, +{}ns), var={}, mean_width_q10={})",
        bary.edge_u, bary.edge_v, bary.offset_ns, fvar, cert.mean_width_q10
    );
}
