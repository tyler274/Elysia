use crate::arch::{Arch, ArchImpl};
use alloc::vec::Vec;

pub fn read_cmdline() -> Vec<u8> {
    ArchImpl::get_cmdline().unwrap_or_default().into_bytes()
}
