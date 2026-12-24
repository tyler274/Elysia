//! Build a minimal raw OpenZFS pool image containing `/dev`, `/sbin`, and a
//! static x86_64 ELF64 `/sbin/init` that prints `ELYSIA_ZFS_ROOT_SMOKE_PASS`
//! and exits with status 0.
//!
//! Usage:
//!   cargo run --manifest-path crates/zfs/elysia-zfs-cli/Cargo.toml \
//!     --example make_root_smoke_pool -- <output-path> [pool-name]

use std::env;
use std::fs::File;
use std::process::ExitCode;

use elysia_zfs::{DatasetKey, FileDevice, FileDeviceMut, ZfsDatasetWriter, ZfsPool, ZplFilesystem};

const IMAGE_SIZE_BYTES: u64 = 16 * 1024 * 1024;
const MSG: &[u8] = b"ELYSIA_ZFS_ROOT_SMOKE_PASS\n";

fn build_tiny_x86_64_elf(msg: &[u8]) -> Vec<u8> {
    let base_va: u64 = 0x0040_0000;
    let code_off: usize = 64 + 56; // ELF64 header + 1 PT_LOAD phdr
    let mut code = Vec::with_capacity(33);
    code.extend_from_slice(&[0xb8, 0x01, 0x00, 0x00, 0x00]); // mov eax, 1 (SYS_write)
    code.extend_from_slice(&[0xbf, 0x01, 0x00, 0x00, 0x00]); // mov edi, 1 (stdout)
    code.extend_from_slice(&[0x48, 0x8d, 0x35, 0x10, 0x00, 0x00, 0x00]); // lea rsi, [rip+0x10]
    code.push(0xba); // mov edx, msg.len()
    code.extend_from_slice(&(msg.len() as u32).to_le_bytes());
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    code.extend_from_slice(&[0xb8, 0xe7, 0x00, 0x00, 0x00]); // mov eax, 231 (SYS_exit_group)
    code.extend_from_slice(&[0x31, 0xff]); // xor edi, edi
    code.extend_from_slice(&[0x0f, 0x05]); // syscall
    debug_assert_eq!(code.len(), 33);

    let total_size = code_off + code.len() + msg.len();
    let mut elf = vec![0u8; total_size];

    // ELF64 header
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    elf[24..32].copy_from_slice(&(base_va + code_off as u64).to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // PT_LOAD program header (RX)
    let ph = 64;
    elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[ph + 8..ph + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    elf[ph + 16..ph + 24].copy_from_slice(&base_va.to_le_bytes()); // p_vaddr
    elf[ph + 24..ph + 32].copy_from_slice(&base_va.to_le_bytes()); // p_paddr
    elf[ph + 32..ph + 40].copy_from_slice(&(total_size as u64).to_le_bytes()); // p_filesz
    elf[ph + 40..ph + 48].copy_from_slice(&(total_size as u64).to_le_bytes()); // p_memsz
    elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align

    elf[code_off..code_off + code.len()].copy_from_slice(&code);
    elf[code_off + code.len()..].copy_from_slice(msg);
    elf
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some(out_path) = args.first() else {
        return Err("usage: make_root_smoke_pool <output-path> [pool-name]".to_string());
    };
    let pool_name = args.get(1).map_or("rpool", String::as_str);

    let file = File::create(out_path).map_err(|e| format!("create `{out_path}`: {e}"))?;
    file.set_len(IMAGE_SIZE_BYTES)
        .map_err(|e| format!("set_len `{out_path}`: {e}"))?;
    drop(file);

    elysia_zfs_cli::format::format_pool(pool_name, 12, 0, std::slice::from_ref(out_path), true)?;

    let root_ino = {
        let dev = FileDevice::open(out_path).map_err(|e| format!("open `{out_path}`: {e}"))?;
        let pool = ZfsPool::open(&dev).map_err(|e| format!("open pool: {e}"))?;
        let ds = pool
            .open_dataset(pool_name, DatasetKey::None)
            .map_err(|e| format!("open dataset: {e}"))?;
        let zpl = ZplFilesystem::open(&dev, &ds).map_err(|e| format!("open ZPL: {e}"))?;
        zpl.root_ino()
    };

    let init_elf = build_tiny_x86_64_elf(MSG);
    let dev_rw = FileDeviceMut::open(out_path).map_err(|e| format!("open_rw `{out_path}`: {e}"))?;
    let mut writer =
        ZfsDatasetWriter::open(dev_rw, pool_name).map_err(|e| format!("open writer: {e}"))?;
    writer
        .create_dir(root_ino, "dev", 0o755, 0, 0)
        .map_err(|e| format!("mkdir /dev: {e}"))?;
    let sbin_ino = writer
        .create_dir(root_ino, "sbin", 0o755, 0, 0)
        .map_err(|e| format!("mkdir /sbin: {e}"))?;
    writer
        .create_file(sbin_ino, "init", 0o755, 0, 0, &init_elf)
        .map_err(|e| format!("write /sbin/init: {e}"))?;
    writer
        .commit_and_reopen()
        .map_err(|e| format!("commit pool: {e}"))?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
