//! Inspect a real OpenZFS vdev image (labels L0..L3, XDR nvlist config, and active uberblock).
//!
//! Run with:
//! `cargo run --manifest-path crates/zfs/elysia-zfs/Cargo.toml --features std --example inspect_vdev -- <pool.img>`

use std::env;
use std::process::ExitCode;

use elysia_zfs::{FileDevice, probe_vdev};

fn main() -> ExitCode {
    let Some(path) = env::args().nth(1) else {
        eprintln!("usage: inspect_vdev <vdev.img>");
        return ExitCode::from(2);
    };

    let dev = match FileDevice::open(&path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error opening {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    match probe_vdev(&dev) {
        Ok(probe) => {
            let lbl = probe.best_label();
            let cfg = &lbl.config;
            let ub = &probe.active_uberblock;
            let bp = &ub.uberblock.rootbp;
            println!("file: {path}");
            println!("aligned_psize: {}", probe.aligned_psize);
            println!("valid_labels: {}/4", probe.valid_label_count());
            for (i, res) in probe.label_results.iter().enumerate() {
                match res {
                    Ok(l) => println!(
                        "  L{i}: OK (offset={:#x}, txg={}, endian={:?})",
                        l.phys_offset, l.config.txg, l.endian
                    ),
                    Err(e) => println!("  L{i}: ERR ({e})"),
                }
            }
            println!("pool_name: {}", cfg.name);
            println!("version: {}", cfg.version);
            println!("state: {}", cfg.state);
            println!("label_txg: {}", cfg.txg);
            println!("pool_guid: {}", cfg.pool_guid);
            println!("top_guid: {}", cfg.top_guid);
            println!("vdev_guid: {}", cfg.guid);
            println!("ashift: {}", probe.ashift);
            println!("features_for_read: {:?}", cfg.features_for_read);
            println!(
                "uberblock_scan: shift={} slots/label={} valid={} corrupted={} empty={}",
                probe.scan_stats.ub_shift,
                probe.scan_stats.slots_per_label,
                probe.scan_stats.valid_uberblocks,
                probe.scan_stats.corrupted_slots,
                probe.scan_stats.empty_slots,
            );
            println!(
                "active_uberblock: label=L{} slot={} offset={:#x} magic={:#x} version={} txg={} timestamp={} guid_sum={}",
                ub.label_index,
                ub.slot_index,
                ub.physical_offset,
                ub.uberblock.magic,
                ub.uberblock.version,
                ub.uberblock.txg,
                ub.uberblock.timestamp,
                ub.uberblock.guid_sum,
            );
            println!(
                "rootbp: lsize={} psize={} comp={:?} cksum={:?} type={} level={} endian={:?} crypt={} emb={} birth={}L/{}P fill={}",
                bp.lsize(),
                bp.psize(),
                bp.compression(),
                bp.checksum(),
                bp.object_type(),
                bp.level(),
                bp.byte_order(),
                bp.uses_crypt(),
                bp.is_embedded(),
                bp.logical_birth(),
                bp.physical_birth(),
                bp.fill,
            );
            for (i, dva) in bp.dva.iter().enumerate() {
                if dva.is_valid() {
                    println!(
                        "  DVA[{i}]=<{}:{:#x}:{:#x}> (phys={:#x})",
                        dva.vdev(),
                        dva.offset(),
                        dva.asize(),
                        dva.physical_offset().unwrap_or(0)
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("probe failed for {path}: {e}");
            ExitCode::FAILURE
        }
    }
}
