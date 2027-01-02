use crate::ArchImpl;
use crate::process::ptrace::{TracePoint, ptrace_stop};
use crate::process::{Comm, ITimers};
use crate::sched::syscall_ctx::ProcessCtx;
use crate::{
    arch::Arch,
    fs::VFS,
    memory::{
        page::ClaimedPage,
        uaccess::{copy_from_user, cstr::UserCStr},
    },
    process::{ctx::Context, thread_group::signal::SignalActionState},
};
use alloc::borrow::ToOwned;
use alloc::{string::String, vec};
use alloc::{string::ToString, sync::Arc, vec::Vec};
use auxv::{
    AT_BASE, AT_CLKTCK, AT_EGID, AT_ENTRY, AT_EUID, AT_EXECFN, AT_GID, AT_NULL, AT_PAGESZ, AT_PHDR,
    AT_PHENT, AT_PHNUM, AT_RANDOM, AT_SECURE, AT_UID,
};
use core::ffi::c_char;
use elysia_lib::memory::address_space::{UserAddressSpace, VirtualMemory};
use elysia_lib::{
    error::{ExecError, KernelError, Result},
    fs::{Inode, path::Path},
    memory::{
        PAGE_SIZE,
        address::{TUA, VA},
        paging::permissions::PtePermissions,
        proc_vm::{
            ProcessVM,
            exec_plan::{
                INLINE_PHDR_BUF_BYTES, MAX_EXEC_ARGS, MAX_EXEC_ENVP, MAX_EXEC_INTERP_BYTES,
                MAX_EXEC_TOTAL_BYTES, checked_ph_table_size, compute_stack_plan, fill_at_random,
                stream_stack_pages,
            },
            memory_map::MemoryMap,
            vmarea::{VMAPermissions, VMArea, VMAreaKind},
        },
        region::VirtMemoryRegion,
    },
};
use object::Endian;
use object::elf::{ET_DYN, ProgramHeader64};
use object::{
    LittleEndian,
    elf::{self, PT_LOAD},
    read::elf::{FileHeader, ProgramHeader},
};

mod auxv;

const LINKER_BIAS: usize = 0x0000_7000_0000_0000;
const PROG_BIAS: usize = 0x0000_5000_0000_0000;

// Place user stacks well below `security::uaccess::USER_VA_MAX`
// (`0x0000_7FFF_FFFF_F000`) on every architecture so stack locals pass uaccess bounds.
const STACK_END: usize = 0x0000_7800_0000_0000;
const STACK_SZ: usize = 0x2000 * 0x400;
const STACK_START: usize = STACK_END - STACK_SZ;

/// Applies an optional load bias to an ELF virtual address with overflow and
/// canonical user-space upper-bound checks (`CWE-190`).
pub(crate) const fn checked_exec_bias_va(vaddr: u64, bias: Option<usize>) -> Option<usize> {
    elysia_lib::memory::proc_vm::exec_plan::checked_exec_bias_va(
        vaddr,
        bias,
        security::uaccess::USER_VA_MAX,
    )
}

async fn read_phdr_table<E: Endian>(
    inode: &Arc<dyn Inode>,
    ehdr_bytes: &[u8],
    elf: &elf::FileHeader64<E>,
    endian: E,
    inline: &mut [u8; INLINE_PHDR_BUF_BYTES],
    heap: &mut Vec<u8>,
) -> Result<usize> {
    let ph_table_size = checked_phdr_table_size(elf, endian)?;
    if ph_table_size <= INLINE_PHDR_BUF_BYTES {
        inline[..ehdr_bytes.len()].copy_from_slice(ehdr_bytes);
        if ph_table_size > ehdr_bytes.len() {
            inode
                .read_at(
                    ehdr_bytes.len() as u64,
                    &mut inline[ehdr_bytes.len()..ph_table_size],
                )
                .await?;
        }
        return Ok(ph_table_size);
    }
    heap.resize(ph_table_size, 0);
    heap[..ehdr_bytes.len()].copy_from_slice(ehdr_bytes);
    inode
        .read_at(ehdr_bytes.len() as u64, &mut heap[ehdr_bytes.len()..])
        .await?;
    Ok(ph_table_size)
}

/// Process a set of progream headers from an ELF. Create VMAs for all `PT_LOAD`
/// segments, optionally applying `bias` to the load address.
///
/// If a VMA was found that contains the headers themselves, the address of the
/// *VMA* is returned.
fn process_prog_headers<E: Endian>(
    hdrs: &[ProgramHeader64<E>],
    vmas: &mut Vec<VMArea>,
    bias: Option<usize>,
    elf_file: Arc<dyn Inode>,
    path: &Path,
    endian: E,
) -> Option<VA> {
    let mut hdr_addr = None;

    for hdr in hdrs {
        if hdr.p_type(endian) == PT_LOAD {
            let mut vma = VMArea::from_pheader(elf_file.clone(), *hdr, endian, bias);

            // Find PHDR: Assumption segment with p_offset == 0 contains
            // headers.
            if hdr.p_offset.get(endian) == 0 {
                hdr_addr = Some(vma.region().start_address());
            }

            vma.set_name(path.as_str());

            vmas.push(vma);
        }
    }

    hdr_addr
}

#[cfg(target_arch = "x86_64")]
const EXPECTED_MACHINE: u16 = elf::EM_X86_64;
#[cfg(target_arch = "aarch64")]
const EXPECTED_MACHINE: u16 = elf::EM_AARCH64;
#[cfg(target_arch = "riscv64")]
const EXPECTED_MACHINE: u16 = elf::EM_RISCV;

/// Validates ELF64 program-header table bounds without integer overflow or
/// unbounded allocation (`CWE-190`, `CWE-400`, `CWE-770`).
fn checked_phdr_table_size<E: Endian>(elf: &elf::FileHeader64<E>, endian: E) -> Result<usize> {
    let phnum = elf.e_phnum.get(endian);
    if phnum == 0 {
        return Ok(0);
    }
    let phentsize = elf.e_phentsize.get(endian);
    if phentsize as usize != core::mem::size_of::<ProgramHeader64<LittleEndian>>() {
        return Err(ExecError::InvalidPHdrFormat.into());
    }
    let phoff = elf.e_phoff.get(endian);
    if phoff < core::mem::size_of::<elf::FileHeader64<LittleEndian>>() as u64 {
        return Err(ExecError::InvalidPHdrFormat.into());
    }
    checked_ph_table_size(phoff, phnum, phentsize)
        .ok_or_else(|| ExecError::InvalidPHdrFormat.into())
}

async fn exec_elf(
    ctx: &mut ProcessCtx,
    inode: Arc<dyn Inode>,
    path: &Path,
    argv: Vec<String>,
    envp: Vec<String>,
) -> Result<()> {
    // Read ELF header
    let mut buf = [0u8; core::mem::size_of::<elf::FileHeader64<LittleEndian>>()];
    inode.read_at(0, &mut buf).await?;

    let elf = elf::FileHeader64::<LittleEndian>::parse(buf.as_slice())
        .map_err(|_| ExecError::InvalidElfFormat)?;
    let endian = elf.endian().map_err(|_| ExecError::InvalidElfFormat)?;

    if elf.e_machine.get(endian) != EXPECTED_MACHINE {
        return Err(ExecError::InvalidElfFormat.into());
    }

    // Read program header table without re-reading header bytes 0..64.
    let mut inline_ph = [0u8; INLINE_PHDR_BUF_BYTES];
    let mut heap_ph = Vec::new();
    let ph_len = read_phdr_table(&inode, &buf, elf, endian, &mut inline_ph, &mut heap_ph).await?;
    let ph_slice = if ph_len <= INLINE_PHDR_BUF_BYTES {
        &inline_ph[..ph_len]
    } else {
        &heap_ph[..ph_len]
    };

    let hdrs = elf
        .program_headers(endian, ph_slice)
        .map_err(|_| ExecError::InvalidPHdrFormat)?;

    // Detect PT_INTERP (dynamic linker) if present
    let mut interp_path: Option<String> = None;
    for hdr in hdrs.iter() {
        if hdr.p_type(endian) == elf::PT_INTERP {
            let off = hdr.p_offset(endian);
            let filesz_u64 = hdr.p_filesz(endian);
            if filesz_u64 == 0 {
                break;
            }
            if filesz_u64 > MAX_EXEC_INTERP_BYTES as u64 || off.checked_add(filesz_u64).is_none() {
                return Err(ExecError::InvalidPHdrFormat.into());
            }
            let filesz = filesz_u64 as usize;

            let mut ibuf = vec![0u8; filesz];
            inode.read_at(off, &mut ibuf).await?;

            let len = ibuf.iter().position(|&b| b == 0).unwrap_or(filesz);
            let s = core::str::from_utf8(&ibuf[..len]).map_err(|_| ExecError::InvalidElfFormat)?;
            interp_path = Some(s.to_string());
            break;
        }
    }

    // Set up a program bias for PIE.
    let main_bias = if elf.e_type.get(endian) == ET_DYN {
        Some(PROG_BIAS)
    } else {
        None
    };

    let mut auxv = vec![
        AT_PHNUM,
        elf.e_phnum.get(endian) as _,
        AT_PHENT,
        elf.e_phentsize(endian) as _,
    ];

    let mut vmas = Vec::new();

    // Process the binary program headers. Prefer an explicit `PT_PHDR` entry
    // when present (standard for dynamically linked glibc binaries), falling
    // back to the `p_offset == 0` `PT_LOAD` mapping + `e_phoff`.
    let explicit_phdr = match hdrs.iter().find(|hdr| hdr.p_type(endian) == elf::PT_PHDR) {
        Some(hdr) => Some(VA::from_value(
            checked_exec_bias_va(hdr.p_vaddr(endian), main_bias)
                .ok_or(ExecError::InvalidPHdrFormat)?,
        )),
        None => None,
    };

    let fallback_phdr =
        process_prog_headers(hdrs, &mut vmas, main_bias, inode.clone(), path, endian)
            .map(|hdr_addr| hdr_addr.add_bytes(elf.e_phoff(endian) as _));

    if let Some(phdr_va) = explicit_phdr.or(fallback_phdr) {
        auxv.push(AT_PHDR);
        auxv.push(phdr_va.value() as _);
    }

    let main_entry = VA::from_value(
        checked_exec_bias_va(elf.e_entry(endian), main_bias).ok_or(ExecError::InvalidElfFormat)?,
    );

    // AT_ENTRY is the same in the static and interp case.
    auxv.push(AT_ENTRY);
    auxv.push(main_entry.value() as _);

    let exec_attr = inode.getattr().await?;
    let exec_abs = if path.is_absolute() {
        path.to_owned()
    } else {
        let cwd = ctx.shared().fs.cwd_path();
        elysia_lib::fs::pathbuf::PathBuf::from(prctl::statmount_openat2::normalize_abs_path(
            Some(cwd.as_str()),
            path.as_str(),
        ))
    };
    let exec_mnt_id = crate::fs::VFS
        .resolve_with_mnt(exec_abs.as_path(), ctx.shared(), true)
        .await
        .map(|(_, mid)| mid)
        .ok();
    let allow_suid_for = |task: &crate::process::Task| -> bool {
        let nosuid = exec_mnt_id.is_none_or(|mid| crate::fs::VFS.is_mount_nosuid(mid, task));
        !task
            .no_new_privs
            .load(core::sync::atomic::Ordering::Acquire)
            && !task.in_user_ns.load(core::sync::atomic::Ordering::Acquire)
            && !task.ptrace.lock_save_irq().is_being_traced()
            && !nosuid
    };
    let allow_suid = allow_suid_for(ctx.shared());
    let (new_euid, new_suid, new_egid, new_sgid) = {
        let creds = ctx.shared().creds.lock_save_irq();
        let uid: u32 = creds.uid().into();
        let cur_euid: u32 = creds.euid().into();
        let gid: u32 = creds.gid().into();
        let cur_egid: u32 = creds.egid().into();
        let (ne, ns, ng, nsg) = prctl::personality::resolve_exec_ids(
            cur_euid,
            cur_egid,
            exec_attr.uid.into(),
            exec_attr.gid.into(),
            exec_attr.permissions.bits() as u32,
            allow_suid,
        );
        let at_secure = u64::from(uid != ne || gid != ng);
        auxv.extend_from_slice(&[
            AT_UID, uid as u64, AT_EUID, ne as u64, AT_GID, gid as u64, AT_EGID, ng as u64,
            AT_CLKTCK, 100, AT_SECURE, at_secure,
        ]);
        (ne, ns, ng, nsg)
    };

    let entry_addr = if let Some(path) = interp_path {
        auxv.push(AT_BASE);
        auxv.push(LINKER_BIAS as _);

        // Returns the entry address of the interp program.
        process_interp(ctx, path, &mut vmas).await?
    } else {
        // Otherwise, it's just the binary itself.
        main_entry
    };

    let mut stack_vma = VMArea::new(
        VirtMemoryRegion::new(VA::from_value(STACK_START), STACK_SZ),
        VMAreaKind::Anon,
        VMAPermissions::rw(),
    );

    stack_vma.set_name("[stack]");

    vmas.push(stack_vma);

    let mut mem_map = MemoryMap::from_vmas(vmas)?;
    let stack_ptr = setup_user_stack(&mut mem_map, &argv, &envp, auxv)?;

    // We are now committed to the exec.  Inform ptrace.
    ptrace_stop(ctx, TracePoint::Exec).await;

    let user_ctx = ArchImpl::new_user_context(entry_addr, stack_ptr);
    let vm = ProcessVM::from_map(mem_map);
    let new_comm = argv
        .first()
        .map(|s| Comm::new(proc_fmt::sys_info::extract_comm_basename(s.as_str())));

    {
        let current_task = ctx.task_mut();

        if let Some(new_comm) = new_comm {
            *current_task.comm.lock_save_irq() = new_comm;
        }

        current_task.ctx = Context::from_user_ctx(user_ctx);
        current_task.set_sud(None);
        if allow_suid_for(current_task) {
            current_task
                .creds
                .lock_save_irq()
                .apply_exec_ids(new_euid, new_suid, new_egid, new_sgid);
        }
        current_task.creds.lock_save_irq().clear_keepcaps_on_exec();
        current_task.vm.replace(vm);
        current_task.vm.activate();
        *current_task.process.signals.lock_save_irq() = SignalActionState::new_default();
        *current_task.alt_stack.lock_save_irq() = None;
        let mut fr = ctx.shared().fault_recovery.lock_save_irq();
        *fr = crate::process::partition::TaskFaultRecovery::default();
        ctx.shared().has_recovered_ctx.clear();
    }

    // `CLONE_VFORK` parents must resume as soon as the child has stopped using
    // the shared address space, before any later async cleanup can block.
    ctx.shared().process.complete_vfork();

    // Close all the CLOEXEC FDs on a cloned table (which gets a new generation
    // and drops inherited reservations), then swap it in. Stale pre-exec
    // reservations carry the old generation and cannot install into or release
    // a same-numbered slot in the replacement table.
    let mut fd_table = ctx.shared().fd_table.shared().lock_save_irq().clone();
    fd_table.close_cloexec_entries().await;
    drop(ctx.shared().fd_table.replace_private(fd_table));
    *ctx.shared().process.executable.lock_save_irq() = Some(path.to_owned());
    *ctx.shared().i_timers.lock_save_irq() = ITimers::default();

    Ok(())
}

async fn exec_script(
    ctx: &mut ProcessCtx,
    path: &Path,
    inode: Arc<dyn Inode>,
    argv: Vec<String>,
    envp: Vec<String>,
) -> Result<()> {
    // Parse shebang line to get interpreter path and arguments
    let mut buf = vec![0u8; 256];
    let n = inode.read_at(0, &mut buf).await?;
    if n < 2 || !buf[..n].starts_with(b"#!") {
        return Err(ExecError::InvalidScriptFormat.into());
    }
    let end = buf[..n]
        .iter()
        .position(|&b| b == b'\n' || b == 0)
        .unwrap_or(n);
    let first_line =
        core::str::from_utf8(&buf[..end]).map_err(|_| ExecError::InvalidScriptFormat)?;
    let parts: Vec<&str> = first_line[2..].split_whitespace().collect();
    if parts.is_empty() {
        Err(ExecError::InvalidScriptFormat)?;
    }
    let interp_path = parts[0];
    let interp_args: Vec<String> = parts[1..].iter().map(|s| s.to_string()).collect();
    // Build new argv: [interpreter, interp_args..., script_path, original_argv...]
    let mut new_argv = Vec::new();
    new_argv.push(interp_path.to_string());
    new_argv.extend(interp_args);
    new_argv.push(path.as_str().to_string());
    new_argv.extend(argv.into_iter().skip(1)); // Skip original argv[0]
    // Resolve interpreter inode
    let interp_path = Path::new(interp_path);
    let task = ctx.shared();
    let interp_inode = VFS
        .resolve_exec(interp_path, VFS.root_inode(), task)
        .await?;
    // Execute interpreter
    exec_elf(ctx, interp_inode, interp_path, new_argv, envp).await?;
    Ok(())
}

pub async fn kernel_exec(
    ctx: &mut ProcessCtx,
    path: &Path,
    inode: Arc<dyn Inode>,
    argv: Vec<String>,
    envp: Vec<String>,
) -> Result<()> {
    if VFS.is_noexec_fs(inode.id().fs_id()) {
        return Err(elysia_lib::error::FsError::PermissionDenied.into());
    }
    let mut buf = [0u8; 4];
    inode.read_at(0, &mut buf).await?;
    if buf == [0x7F, b'E', b'L', b'F'] {
        exec_elf(ctx, inode, path, argv, envp).await
    } else if buf.starts_with(b"#!") {
        exec_script(ctx, path, inode, argv, envp).await
    } else {
        Err(ExecError::InvalidElfFormat.into())
    }
}

// Sets up the user stack according to the System V ABI.
//
// The stack layout from high addresses to low addresses is:
// - Argument and Environment strings
// - Padding to 16-byte boundary
// - Auxiliary Vector (auxv)
// - Environment pointers (envp)
// - Argument pointers (argv)
// - Argument count (argc)
//
// The final stack pointer will point to `argc`.
fn setup_user_stack(
    mm: &mut MemoryMap<<ArchImpl as VirtualMemory>::ProcessAddressSpace>,
    argv: &[String],
    envp: &[String],
    mut auxv: Vec<u64>,
) -> Result<VA> {
    let mut string_addrs = Vec::with_capacity(envp.len() + argv.len());
    let mut total_string_size: usize = 0;

    const AT_RANDOM_SIZE: usize = elysia_lib::memory::proc_vm::exec_plan::AT_RANDOM_SIZE;
    let random_va = STACK_END - AT_RANDOM_SIZE;

    for s in envp.iter().chain(argv.iter()) {
        let len = s.len().checked_add(1).ok_or(KernelError::TooLarge)?;
        total_string_size = total_string_size
            .checked_add(len)
            .ok_or(KernelError::TooLarge)?;
        if total_string_size > STACK_SZ {
            return Err(KernelError::TooLarge);
        }
        string_addrs.push(len);
    }

    let mut current_va = random_va;
    for len in string_addrs.iter_mut().rev() {
        current_va = current_va.checked_sub(*len).ok_or(KernelError::TooLarge)?;
        *len = current_va;
    }

    let (envp_addrs, argv_addrs) = string_addrs.split_at(envp.len());

    auxv.push(AT_PAGESZ);
    auxv.push(PAGE_SIZE as u64);
    auxv.push(AT_RANDOM);
    auxv.push(random_va as u64);
    if let Some(&execfn_addr) = argv_addrs.first() {
        auxv.push(AT_EXECFN);
        auxv.push(execfn_addr as u64);
    }
    auxv.push(AT_NULL);
    auxv.push(0);

    let mut info_block =
        Vec::<u64>::with_capacity(1 + argv_addrs.len() + 1 + envp_addrs.len() + 1 + auxv.len());
    info_block.push(argv.len() as u64);
    info_block.extend(argv_addrs.iter().map(|&addr| addr as u64));
    info_block.push(0);
    info_block.extend(envp_addrs.iter().map(|&addr| addr as u64));
    info_block.push(0);
    info_block.append(&mut auxv);

    let plan = compute_stack_plan(
        STACK_END,
        STACK_SZ,
        PAGE_SIZE,
        total_string_size,
        info_block.len(),
    )
    .ok_or(KernelError::TooLarge)?;
    let rand_bytes = fill_at_random(
        crate::drivers::timer::uptime().as_nanos() as u64,
        plan.final_sp as u64,
    );

    stream_stack_pages(
        elysia_lib::memory::proc_vm::exec_plan::StackWriteInputs {
            plan: &plan,
            stack_end: STACK_END,
            page_size: PAGE_SIZE,
            argv,
            envp,
            info_block: &info_block,
            random_bytes: &rand_bytes,
        },
        |_| ClaimedPage::alloc_zeroed(),
        |p| p.as_slice_mut(),
        |i, page| {
            let page_va = VA::from_value(STACK_END - (i + 1) * PAGE_SIZE);
            mm.address_space_mut()
                .map_page(page.leak(), page_va, PtePermissions::rw(true))
        },
    )?;

    Ok(VA::from_value(plan.final_sp))
}

// Dynamic linker path: map PT_INTERP interpreter and return start address of
// the interpreter program.
async fn process_interp(
    ctx: &ProcessCtx,
    interp_path: String,
    vmas: &mut Vec<VMArea>,
) -> Result<VA> {
    // Resolve interpreter path from root; this assumes interp_path is absolute.
    let task = ctx.shared();
    let path = Path::new(&interp_path);
    let interp_inode = VFS.resolve_exec(path, VFS.root_inode(), task).await?;

    // Parse interpreter ELF header
    let mut hdr_buf = [0u8; core::mem::size_of::<elf::FileHeader64<LittleEndian>>()];
    interp_inode.read_at(0, &mut hdr_buf).await?;
    let interp_elf = elf::FileHeader64::<LittleEndian>::parse(&hdr_buf[..])
        .map_err(|_| ExecError::InvalidElfFormat)?;
    let iendian = interp_elf
        .endian()
        .map_err(|_| ExecError::InvalidElfFormat)?;
    if interp_elf.e_machine.get(iendian) != EXPECTED_MACHINE {
        return Err(ExecError::InvalidElfFormat.into());
    }

    // Read interpreter program headers without re-reading header bytes 0..64.
    let mut inline_ph = [0u8; INLINE_PHDR_BUF_BYTES];
    let mut heap_ph = Vec::new();
    let ph_len = read_phdr_table(
        &interp_inode,
        &hdr_buf,
        interp_elf,
        iendian,
        &mut inline_ph,
        &mut heap_ph,
    )
    .await?;
    let interp_ph_slice = if ph_len <= INLINE_PHDR_BUF_BYTES {
        &inline_ph[..ph_len]
    } else {
        &heap_ph[..ph_len]
    };
    let interp_hdrs = interp_elf
        .program_headers(iendian, interp_ph_slice)
        .map_err(|_| ExecError::InvalidPHdrFormat)?;

    // Build VMAs for interpreter
    process_prog_headers(
        interp_hdrs,
        vmas,
        Some(LINKER_BIAS),
        interp_inode,
        path,
        iendian,
    );

    let interp_entry = VA::from_value(
        checked_exec_bias_va(interp_elf.e_entry(iendian), Some(LINKER_BIAS))
            .ok_or(ExecError::InvalidElfFormat)?,
    );

    Ok(interp_entry)
}

pub async fn sys_execve(
    ctx: &mut ProcessCtx,
    path: TUA<c_char>,
    mut usr_argv: TUA<TUA<c_char>>,
    mut usr_env: TUA<TUA<c_char>>,
) -> Result<usize> {
    crate::process::capsicum::check_global(&ctx.shared().process)?;
    let task = ctx.shared().clone();
    const MAX_ARG_STRLEN: usize = 128 * 1024;
    let mut buf = vec![0u8; MAX_ARG_STRLEN];
    let mut argv = Vec::new();
    let mut envp = Vec::new();
    let mut total_bytes: usize = 0;

    loop {
        if argv.len() >= MAX_EXEC_ARGS {
            return Err(KernelError::TooLarge);
        }
        let ptr = copy_from_user(usr_argv).await?;

        if ptr.is_null() {
            break;
        }

        let str = UserCStr::from_ptr(ptr).copy_from_user(&mut buf).await?;
        total_bytes = total_bytes
            .checked_add(str.len().checked_add(1).ok_or(KernelError::TooLarge)?)
            .ok_or(KernelError::TooLarge)?;
        if total_bytes > MAX_EXEC_TOTAL_BYTES {
            return Err(KernelError::TooLarge);
        }
        argv.push(str.to_string());
        usr_argv = usr_argv.add_objs(1);
    }

    loop {
        if envp.len() >= MAX_EXEC_ENVP {
            return Err(KernelError::TooLarge);
        }
        let ptr = copy_from_user(usr_env).await?;

        if ptr.is_null() {
            break;
        }

        let str = UserCStr::from_ptr(ptr).copy_from_user(&mut buf).await?;
        total_bytes = total_bytes
            .checked_add(str.len().checked_add(1).ok_or(KernelError::TooLarge)?)
            .ok_or(KernelError::TooLarge)?;
        if total_bytes > MAX_EXEC_TOTAL_BYTES {
            return Err(KernelError::TooLarge);
        }
        envp.push(str.to_string());
        usr_env = usr_env.add_objs(1);
    }

    let path = Path::new(UserCStr::from_ptr(path).copy_from_user(&mut buf).await?);
    let cwd = task.fs.cwd_inode();
    let inode = VFS.resolve_exec(path, cwd, &task).await?;

    kernel_exec(ctx, path, inode, argv, envp).await?;

    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_os = "none", elysia_macros::ktest)]
    #[cfg_attr(not(target_os = "none"), test)]
    fn exec_ph_table_and_bias_va_reject_overflow() {
        assert_eq!(checked_ph_table_size(64, 4, 56), Some(288));
        assert_eq!(checked_ph_table_size(64, 0, 56), None);
        assert_eq!(checked_ph_table_size(64, 4, 0), None);
        assert_eq!(checked_ph_table_size(u64::MAX, 1, 56), None);
        assert_eq!(checked_ph_table_size(0, u16::MAX, u16::MAX), None);
        assert_eq!(
            checked_exec_bias_va(0x1000, Some(PROG_BIAS)),
            Some(PROG_BIAS + 0x1000)
        );
        assert_eq!(checked_exec_bias_va(u64::MAX, Some(PROG_BIAS)), None);
        assert_eq!(
            checked_exec_bias_va(security::uaccess::USER_VA_MAX, None),
            None
        );
    }
}
