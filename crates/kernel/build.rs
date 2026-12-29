use std::path::PathBuf;
use time::OffsetDateTime;
use time::macros::format_description;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let linker_script = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => manifest_dir.join("src/arch/arm64/boot/linker.ld"),
        Ok("riscv64") => manifest_dir.join("src/arch/riscv64/linker.ld"),
        Ok("x86_64") => manifest_dir.join("src/arch/x86_64/linker.ld"),
        Ok(arch) => {
            println!("Unsupported arch: {arch}");
            std::process::exit(1);
        }
        Err(_) => unreachable!("Cargo should always set the arch"),
    };

    println!("cargo::rerun-if-changed={}", linker_script.display());
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        println!("cargo::rustc-link-arg=-T{}", linker_script.display());
    }

    // Set an environment variable with the date and time of the build
    let now = OffsetDateTime::now_utc();
    let format = format_description!(
        "[weekday repr:short] [month repr:short] [day] [hour]:[minute]:[second] UTC [year]"
    );
    let timestamp = now.format(&format).unwrap();
    #[cfg(feature = "smp")]
    println!("cargo:rustc-env=ELYSIA_VERSION=#1 Elysia SMP {timestamp}");
    #[cfg(not(feature = "smp"))]
    println!("cargo:rustc-env=ELYSIA_VERSION=#1 Elysia {timestamp}");
}
