//! Thin kernel facade over [`xattr::FallbackXattrStore`].

use crate::sync::SpinLock;
use alloc::{string::String, vec::Vec};
use elysia_lib::{
    error::{FsError, Result},
    fs::InodeId,
};
pub use xattr::ENODATA_RET;
use xattr::{FallbackXattrStore, XattrStoreError};

static STORE: SpinLock<FallbackXattrStore> = SpinLock::new(FallbackXattrStore::new());
fn key(id: InodeId) -> (u64, u64) {
    (id.fs_id(), id.inode_id())
}
const fn map_err(e: XattrStoreError) -> FsError {
    match e {
        XattrStoreError::AlreadyExists => FsError::AlreadyExists,
        XattrStoreError::NotFound => FsError::NotFound,
    }
}

pub fn setxattr(id: InodeId, name: &str, value: &[u8], create: bool, replace: bool) -> Result<()> {
    STORE
        .lock_save_irq()
        .set(key(id), name, value, create, replace)
        .map_err(|e| map_err(e).into())
}
pub fn getxattr(id: InodeId, name: &str) -> Result<Vec<u8>> {
    STORE
        .lock_save_irq()
        .get(key(id), name)
        .map_err(|e| map_err(e).into())
}
pub fn listxattr(id: InodeId) -> Vec<String> {
    STORE.lock_save_irq().list(key(id))
}
pub fn removexattr(id: InodeId, name: &str) -> Result<()> {
    STORE
        .lock_save_irq()
        .remove(key(id), name)
        .map_err(|e| map_err(e).into())
}
pub fn clear_inode(id: InodeId) {
    STORE.lock_save_irq().clear_inode(key(id));
}
