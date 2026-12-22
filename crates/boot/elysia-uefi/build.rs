use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=ELYSIA_KERNEL_ELF");
    println!("cargo:rerun-if-env-changed=ELYSIA_DEFAULT_CMDLINE");

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let embedded_rs = out_dir.join("embedded_kernel.rs");

    let default_cmdline = env::var("ELYSIA_DEFAULT_CMDLINE").unwrap_or_default();

    let kernel_expr = match env::var("ELYSIA_KERNEL_ELF") {
        Ok(path) if !path.is_empty() => {
            let direct = PathBuf::from(&path);
            let resolved = if direct.exists() {
                direct
            } else {
                let manifest_dir =
                    PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
                manifest_dir.parent().unwrap_or(&manifest_dir).join(&path)
            };
            let abs = fs::canonicalize(&resolved).unwrap_or_else(|e| {
                panic!("ELYSIA_KERNEL_ELF={path:?} could not be resolved: {e}");
            });
            println!("cargo:rerun-if-changed={}", abs.display());
            format!("include_bytes!({:?})", abs.to_string_lossy())
        }
        _ => "&[]".to_string(),
    };

    let contents = format!(
        "/// Embedded Elysia x86_64 kernel ELF image (populated when `ELYSIA_KERNEL_ELF` is set).\n\
         #[unsafe(link_section = \".rodata\")]\n\
         pub static EMBEDDED_KERNEL_ELF: &[u8] = {kernel_expr};\n\
         /// Compile-time fallback kernel command line when UEFI `LoadOptions` is empty.\n\
         pub const DEFAULT_CMDLINE: &str = {default_cmdline:?};\n"
    );

    fs::write(&embedded_rs, contents).expect("failed to write embedded_kernel.rs");
}
