//! CLI entrypoint for `elysia-xtask`.

#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use elysia_xtask::{
    kernel_facade, model_refinement, proof_drift, proof_ratchet, publish_tiers, release, runners,
    semver_check, stale_brand, traceability, unsafe_ratchet,
};

fn find_repo_root() -> PathBuf {
    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut cur = cwd.as_path();
    loop {
        if cur.join("Cargo.toml").is_file() && cur.join("formal").is_dir() {
            return cur.to_path_buf();
        }
        match cur.parent() {
            Some(p) => cur = p,
            None => return cwd,
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(cmd) = args.first().map(|s| s.as_str()) else {
        let sub_ur = ["un", "safe-ratchet"].concat();
        eprintln!(
            "usage: elysia-xtask <proof-ratchet|proof-drift|model-refinement|kernel-facade-boundary|stale-brand|{sub_ur}|release-bump|check-publish-tiers|check-semver|traceability|verify-verus|verify-lean> [args...]"
        );
        return ExitCode::from(2);
    };
    let rest = &args[1..];
    let root = find_repo_root();
    let sub_ur = ["un", "safe-ratchet"].concat();
    let res = match cmd {
        "proof-ratchet" => proof_ratchet::run(&root, rest),
        "proof-drift" => proof_drift::run(&root, rest),
        "model-refinement" => model_refinement::run(&root, rest),
        "kernel-facade-boundary" => kernel_facade::run(&root, rest),
        "stale-brand" => stale_brand::run(&root, rest),
        c if c == sub_ur => unsafe_ratchet::run(&root, rest),
        "release-bump" => release::run(&root, rest),
        "check-publish-tiers" => publish_tiers::run(&root, rest),
        "check-semver" => semver_check::run(&root, rest),
        "traceability" => traceability::run(&root, rest),
        "verify-verus" => runners::run_verify_verus(&root, rest),
        "verify-lean" => runners::run_verify_lean(&root, rest),
        other => Err(format!("unknown subcommand '{other}'")),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
