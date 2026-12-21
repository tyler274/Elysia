#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    elysia_zfs_cli::run_from_env()
}
