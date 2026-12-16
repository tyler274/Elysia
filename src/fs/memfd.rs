use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::shared_anon::SharedAnon;
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::process::fd_table::FdFlags;
use crate::sched::syscall_ctx::ProcessCtx;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec;
use async_trait::async_trait;
use core::ffi::c_char;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use libkernel::error::{FsError, KernelError, Result};
use libkernel::fs::attr::{FileAttr, FilePermissions};
use libkernel::fs::{FileType, Inode, InodeId, OpenFlags, SeekFrom};
use libkernel::memory::PAGE_SIZE;
use libkernel::memory::address::{TUA, UA};

const MFD_CLOEXEC: u32 = 0x0001;
const MFD_ALLOW_SEALING: u32 = 0x0002;
const MFD_HUGETLB: u32 = 0x0004;
const MFD_NOEXEC_SEAL: u32 = 0x0008;
const MFD_EXEC: u32 = 0x0010;
const MFD_HUGE_MASK: u32 = 0x3f << 26;

pub const F_SEAL_SEAL: u32 = 0x0001;
pub const F_SEAL_SHRINK: u32 = 0x0002;
pub const F_SEAL_GROW: u32 = 0x0004;
pub const F_SEAL_WRITE: u32 = 0x0008;
pub const F_SEAL_FUTURE_WRITE: u32 = 0x0010;
pub const F_SEAL_EXEC: u32 = 0x0020;

const KNOWN_SEALS: u32 =
    F_SEAL_SEAL | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_FUTURE_WRITE | F_SEAL_EXEC;

/// Synthetic filesystem ID for anonymous `memfd_create` inodes.
const MEMFD_FS_ID: u64 = 0x6d65_6d66_6400;
static NEXT_MEMFD_INO: AtomicU64 = AtomicU64::new(1);

struct MemFdInode {
    id: InodeId,
    backing: Arc<SharedAnon>,
    size: Arc<AtomicUsize>,
}

#[async_trait]
impl Inode for MemFdInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let size = self.size.load(Ordering::Acquire);
        let offset = offset as usize;
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let n = (size - offset).min(buf.len());
        self.backing.read_at(offset, &mut buf[..n]);
        Ok(n)
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let size = self.size.load(Ordering::Acquire) as u64;
        Ok(FileAttr {
            id: self.id,
            size,
            block_size: PAGE_SIZE as u32,
            blocks: size.div_ceil(512),
            file_type: FileType::File,
            nlinks: 1,
            permissions: FilePermissions::S_IRUSR | FilePermissions::S_IWUSR,
            ..Default::default()
        })
    }

    async fn lookup(&self, _name: &str) -> Result<Arc<dyn Inode>> {
        Err(FsError::NotADirectory.into())
    }

    fn as_any(&self) -> &dyn core::any::Any {
        self
    }
}

pub struct MemFd {
    backing: Arc<SharedAnon>,
    size: Arc<AtomicUsize>,
    seals: Arc<AtomicU32>,
}

impl MemFd {
    fn new(allow_sealing: bool, noexec_seal: bool) -> (Self, Arc<dyn Inode>) {
        let backing = Arc::new(SharedAnon::new());
        let size = Arc::new(AtomicUsize::new(0));
        let mut init_seals = if allow_sealing { 0 } else { F_SEAL_SEAL };
        if noexec_seal {
            init_seals |= F_SEAL_EXEC;
        }
        let seals = Arc::new(AtomicU32::new(init_seals));
        let ino = NEXT_MEMFD_INO.fetch_add(1, Ordering::Relaxed);
        let inode: Arc<dyn Inode> = Arc::new(MemFdInode {
            id: InodeId::from_fsid_and_inodeid(MEMFD_FS_ID, ino),
            backing: backing.clone(),
            size: size.clone(),
        });
        (
            Self {
                backing,
                size,
                seals,
            },
            inode,
        )
    }

    pub fn backing(&self) -> Arc<SharedAnon> {
        self.backing.clone()
    }

    pub fn get_seals(&self) -> u32 {
        self.seals.load(Ordering::Acquire)
    }

    pub fn add_seals(&mut self, new_seals: u32) -> Result<()> {
        if new_seals & !KNOWN_SEALS != 0 {
            return Err(KernelError::InvalidValue);
        }
        let cur = self.seals.load(Ordering::Acquire);
        if cur & F_SEAL_SEAL != 0 {
            return Err(KernelError::NotPermitted);
        }
        self.seals.store(cur | new_seals, Ordering::Release);
        Ok(())
    }
}

#[async_trait]
impl FileOps for MemFd {
    fn anonymous_name(&self) -> Option<&'static str> {
        Some("/memfd:anon")
    }

    async fn readat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        if count == 0 {
            return Ok(0);
        }
        let size = self.size.load(Ordering::Acquire);
        let offset = offset as usize;
        if offset >= size {
            return Ok(0);
        }
        let read_len = (size - offset).min(count);
        let mut tmp = vec![0u8; read_len];
        self.backing.read_at(offset, &mut tmp);
        copy_to_user_slice(&tmp, buf).await?;
        Ok(read_len)
    }

    async fn writeat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        let seals = self.get_seals();
        if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(KernelError::NotPermitted);
        }
        if count == 0 {
            return Ok(0);
        }
        let offset = offset as usize;
        let end = offset.checked_add(count).ok_or(KernelError::InvalidValue)?;
        let cur_size = self.size.load(Ordering::Acquire);
        if end > cur_size && (seals & F_SEAL_GROW != 0) {
            return Err(KernelError::NotPermitted);
        }
        let mut tmp = vec![0u8; count];
        copy_from_user_slice(buf, &mut tmp).await?;
        self.backing.write_at(offset, &tmp)?;
        if end > cur_size {
            self.size.store(end, Ordering::Release);
        }
        Ok(count)
    }

    async fn truncate(&mut self, _ctx: &FileCtx, new_size: usize) -> Result<()> {
        let seals = self.get_seals();
        if seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(KernelError::NotPermitted);
        }
        let cur_size = self.size.load(Ordering::Acquire);
        if new_size < cur_size && (seals & F_SEAL_SHRINK != 0) {
            return Err(KernelError::NotPermitted);
        }
        if new_size > cur_size && (seals & F_SEAL_GROW != 0) {
            return Err(KernelError::NotPermitted);
        }
        if new_size < cur_size {
            self.backing.truncate(new_size);
        }
        self.size.store(new_size, Ordering::Release);
        Ok(())
    }

    async fn seek(&mut self, ctx: &mut FileCtx, pos: SeekFrom) -> Result<u64> {
        fn saturating_add_signed(u: u64, i: i64) -> u64 {
            if i >= 0 {
                u.saturating_add(i as u64)
            } else {
                u.saturating_sub(i.unsigned_abs())
            }
        }

        let size = self.size.load(Ordering::Acquire) as u64;
        ctx.pos = match pos {
            SeekFrom::Start(x) => x,
            SeekFrom::End(x) => saturating_add_signed(size, x),
            SeekFrom::Current(x) => saturating_add_signed(ctx.pos, x),
        };

        Ok(ctx.pos)
    }

    fn as_memfd(&mut self) -> Option<&mut MemFd> {
        Some(self)
    }
}

pub async fn sys_memfd_create(ctx: &ProcessCtx, _name: TUA<c_char>, flags: u32) -> Result<usize> {
    let valid_flags = MFD_CLOEXEC | MFD_ALLOW_SEALING | MFD_HUGETLB | MFD_NOEXEC_SEAL | MFD_EXEC;
    let unknown = flags & !(valid_flags | MFD_HUGE_MASK);
    if unknown != 0 {
        return Err(KernelError::InvalidValue);
    }
    if (flags & MFD_NOEXEC_SEAL != 0) && (flags & MFD_EXEC != 0) {
        return Err(KernelError::InvalidValue);
    }

    let allow_sealing = (flags & MFD_ALLOW_SEALING) != 0;
    let noexec_seal = (flags & MFD_NOEXEC_SEAL) != 0;
    let (memfd, inode) = MemFd::new(allow_sealing, noexec_seal);
    let mut open_file = OpenFile::new(Box::new(memfd), OpenFlags::O_RDWR);
    open_file.set_inode(inode);

    let fd_flags = if flags & MFD_CLOEXEC != 0 {
        FdFlags::CLOEXEC
    } else {
        FdFlags::empty()
    };

    Ok(ctx
        .shared()
        .fd_table
        .lock_save_irq()
        .insert_with_flags(Arc::new(open_file), fd_flags)?
        .as_raw() as usize)
}
