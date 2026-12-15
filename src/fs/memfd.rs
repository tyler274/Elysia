use crate::fs::fops::FileOps;
use crate::fs::open_file::{FileCtx, OpenFile};
use crate::memory::uaccess::{copy_from_user_slice, copy_to_user_slice};
use crate::process::fd_table::FdFlags;
use crate::sched::syscall_ctx::ProcessCtx;
use crate::sync::Mutex;
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use async_trait::async_trait;
use core::ffi::c_char;
use core::sync::atomic::{AtomicU64, Ordering};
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
    data: Arc<Mutex<Vec<u8>>>,
}

#[async_trait]
impl Inode for MemFdInode {
    fn id(&self) -> InodeId {
        self.id
    }

    async fn getattr(&self) -> Result<FileAttr> {
        let size = self.data.lock().await.len() as u64;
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
    data: Arc<Mutex<Vec<u8>>>,
    seals: u32,
}

impl MemFd {
    fn new(allow_sealing: bool, noexec_seal: bool) -> (Self, Arc<dyn Inode>) {
        let data = Arc::new(Mutex::new(Vec::new()));
        let mut seals = if allow_sealing { 0 } else { F_SEAL_SEAL };
        if noexec_seal {
            seals |= F_SEAL_EXEC;
        }
        let ino = NEXT_MEMFD_INO.fetch_add(1, Ordering::Relaxed);
        let inode: Arc<dyn Inode> = Arc::new(MemFdInode {
            id: InodeId::from_fsid_and_inodeid(MEMFD_FS_ID, ino),
            data: data.clone(),
        });
        (Self { data, seals }, inode)
    }

    pub fn get_seals(&self) -> u32 {
        self.seals
    }

    pub fn add_seals(&mut self, new_seals: u32) -> Result<()> {
        if new_seals & !KNOWN_SEALS != 0 {
            return Err(KernelError::InvalidValue);
        }
        if self.seals & F_SEAL_SEAL != 0 {
            return Err(KernelError::NotPermitted);
        }
        self.seals |= new_seals;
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
        let data = self.data.lock().await;
        let offset = offset as usize;
        if offset >= data.len() {
            return Ok(0);
        }
        let available = data.len() - offset;
        let read_len = available.min(count);
        copy_to_user_slice(&data[offset..offset + read_len], buf).await?;
        Ok(read_len)
    }

    async fn writeat(&mut self, buf: UA, count: usize, offset: u64) -> Result<usize> {
        if self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(KernelError::NotPermitted);
        }
        if count == 0 {
            return Ok(0);
        }
        let mut data = self.data.lock().await;
        let offset = offset as usize;
        let end = offset.checked_add(count).ok_or(KernelError::InvalidValue)?;
        if end > data.len() {
            if self.seals & F_SEAL_GROW != 0 {
                return Err(KernelError::NotPermitted);
            }
            data.resize(end, 0);
        }
        copy_from_user_slice(buf, &mut data[offset..end]).await?;
        Ok(count)
    }

    async fn truncate(&mut self, _ctx: &FileCtx, new_size: usize) -> Result<()> {
        let mut data = self.data.lock().await;
        if self.seals & (F_SEAL_WRITE | F_SEAL_FUTURE_WRITE) != 0 {
            return Err(KernelError::NotPermitted);
        }
        if new_size < data.len() && (self.seals & F_SEAL_SHRINK != 0) {
            return Err(KernelError::NotPermitted);
        }
        if new_size > data.len() && (self.seals & F_SEAL_GROW != 0) {
            return Err(KernelError::NotPermitted);
        }
        data.resize(new_size, 0);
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

        let size = self.data.lock().await.len() as u64;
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
