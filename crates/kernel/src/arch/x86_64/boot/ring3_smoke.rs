//! Embedded Ring-3 `x86_64` ELF64 smoke binary generator and `init` launcher.

use alloc::{string::ToString, vec, vec::Vec};
use core::{arch::global_asm, slice};

use elysia_lib::{
    fs::{FileType, OpenFlags, attr::FilePermissions, path::Path, pathbuf::PathBuf},
    memory::PAGE_SIZE,
};

use crate::{fs::VFS, process, sched::syscall_ctx::ProcessCtx};

global_asm!(include_str!("ring3_smoke.S"), options(att_syntax));

unsafe extern "C" {
    static __ring3_smoke_start: u8;
    static __ring3_smoke_end: u8;
}

const ELF_BASE_VA: u64 = 0x0040_0000;
const ELF_TEXT_VA: u64 = 0x0040_1000;
const ELF_DATA_VA: u64 = 0x0040_2000;

/// Wraps `__ring3_smoke_start..__ring3_smoke_end` in a standards-compliant
/// 64-bit little-endian `ET_EXEC` `EM_X86_64` ELF binary (`8 KiB`).
fn build_ring3_smoke_elf64() -> Vec<u8> {
    let start = (&raw const __ring3_smoke_start).addr();
    let end = (&raw const __ring3_smoke_end).addr();
    let code_len = end - start;
    assert!(
        code_len <= PAGE_SIZE,
        "ring3_smoke code ({code_len} bytes) exceeds 4 KiB page"
    );
    let code = unsafe { slice::from_raw_parts(&raw const __ring3_smoke_start, code_len) };

    let mut elf = vec![0u8; PAGE_SIZE * 2];

    // --- Elf64_Ehdr (64 bytes at offset 0) ---
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // e_machine = EM_X86_64
    elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
    elf[24..32].copy_from_slice(&ELF_TEXT_VA.to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff = 64
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize = 64
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize = 56
    elf[56..58].copy_from_slice(&3u16.to_le_bytes()); // e_phnum = 3

    let write_phdr = |buf: &mut [u8],
                      idx: usize,
                      flags: u32,
                      offset: u64,
                      vaddr: u64,
                      filesz: u64,
                      memsz: u64| {
        let base = 64 + idx * 56;
        buf[base..base + 4].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        buf[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&offset.to_le_bytes());
        buf[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[base + 24..base + 32].copy_from_slice(&vaddr.to_le_bytes()); // p_paddr
        buf[base + 32..base + 40].copy_from_slice(&filesz.to_le_bytes());
        buf[base + 40..base + 48].copy_from_slice(&memsz.to_le_bytes());
        buf[base + 48..base + 56].copy_from_slice(&(PAGE_SIZE as u64).to_le_bytes());
    };

    // PT_LOAD #0: ELF header + phdrs (PF_R = 4) at 0x400000
    write_phdr(
        &mut elf,
        0,
        4,
        0,
        ELF_BASE_VA,
        PAGE_SIZE as u64,
        PAGE_SIZE as u64,
    );
    // PT_LOAD #1: .text + rodata strings (PF_R | PF_X = 5) at 0x401000
    write_phdr(
        &mut elf,
        1,
        5,
        PAGE_SIZE as u64,
        ELF_TEXT_VA,
        code_len as u64,
        PAGE_SIZE as u64,
    );
    // PT_LOAD #2: zeroed RW data/TLS/sigaction page (PF_R | PF_W = 6) at 0x402000
    write_phdr(
        &mut elf,
        2,
        6,
        (PAGE_SIZE * 2) as u64,
        ELF_DATA_VA,
        0,
        PAGE_SIZE as u64,
    );

    // Copy Ring-3 machine code into file offset 0x1000.
    elf[PAGE_SIZE..PAGE_SIZE + code_len].copy_from_slice(code);
    elf
}

/// Mounts `tmpfs` + `devfs`, writes `/bin/init_smoke` (real `EM_X86_64` ELF64),
/// wires stdin/stdout/stderr to `/dev/console` (COM1), and invokes `kernel_exec`.
pub async fn launch_ring3_smoke_init(mut ctx: ProcessCtx) {
    VFS.mount_root("tmpfs", None)
        .await
        .expect("Failed to mount tmpfs root on x86_64");

    let task = ctx.shared().clone();
    assert!(task.process.tgid.is_init());

    task.fs.set_root_and_cwd(
        (VFS.root_inode(), PathBuf::from("/")),
        (VFS.root_inode(), PathBuf::from("/")),
    );

    VFS.mkdir(
        Path::new("/dev"),
        VFS.root_inode(),
        FilePermissions::from_bits_truncate(0o755),
        &task,
    )
    .await
    .expect("Failed to create /dev");

    let dev_inode = VFS
        .resolve_path_absolute(Path::new("/dev"), VFS.root_inode())
        .await
        .expect("Failed to resolve /dev");
    VFS.mount(dev_inode, "devfs", None)
        .await
        .expect("Failed to mount devfs");

    VFS.mkdir(
        Path::new("/bin"),
        VFS.root_inode(),
        FilePermissions::from_bits_truncate(0o755),
        &task,
    )
    .await
    .expect("Failed to create /bin");

    let bin_inode = VFS
        .resolve_path_absolute(Path::new("/bin"), VFS.root_inode())
        .await
        .expect("Failed to resolve /bin");

    let smoke_inode = bin_inode
        .create(
            "init_smoke",
            FileType::File,
            FilePermissions::from_bits_truncate(0o755),
            None,
        )
        .await
        .expect("Failed to create /bin/init_smoke");

    let elf_bytes = build_ring3_smoke_elf64();
    let written = smoke_inode
        .write_at(0, &elf_bytes)
        .await
        .expect("Failed to write /bin/init_smoke ELF64");
    assert_eq!(written, elf_bytes.len());

    let console = VFS
        .open(
            Path::new("/dev/console"),
            OpenFlags::O_RDWR,
            VFS.root_inode(),
            FilePermissions::empty(),
            &task,
        )
        .await
        .expect("Could not open /dev/console for x86_64 init");

    {
        let _fd_table_arc = task.fd_table.shared();
        let mut fd_table = _fd_table_arc.lock_save_irq();
        fd_table.insert(console.clone()).expect("stdin fd");
        fd_table.insert(console.clone()).expect("stdout fd");
        fd_table.insert(console).expect("stderr fd");
    }

    drop(task);

    process::exec::kernel_exec(
        &mut ctx,
        Path::new("/bin/init_smoke"),
        smoke_inode,
        vec!["/bin/init_smoke".to_string()],
        vec![],
    )
    .await
    .expect("kernel_exec(/bin/init_smoke) failed");
}
