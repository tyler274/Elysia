//! Maps [`KernelError`] variants to POSIX `errno` values
//! for returning results to user-space system calls.

#![allow(missing_docs)]

use crate::error::FsError;

use super::KernelError;

pub const EPERM: isize = -1;
pub const ENOENT: isize = -2;
pub const ESRCH: isize = -3;
pub const EINTR: isize = -4;
pub const EIO: isize = -5;
pub const ENXIO: isize = -6;
pub const E2BIG: isize = -7;
pub const ENOEXEC: isize = -8;
pub const EBADF: isize = -9;
pub const ECHILD: isize = -10;
pub const EAGAIN: isize = -11;
pub const ENOMEM: isize = -12;
pub const EACCES: isize = -13;
pub const EFAULT: isize = -14;
pub const ENOTBLK: isize = -15;
pub const EBUSY: isize = -16;
pub const EEXIST: isize = -17;
pub const EXDEV: isize = -18;
pub const ENODEV: isize = -19;
pub const ENOTDIR: isize = -20;
pub const EISDIR: isize = -21;
pub const EINVAL: isize = -22;
pub const ENFILE: isize = -23;
pub const EMFILE: isize = -24;
pub const ENOTTY: isize = -25;
pub const ETXTBSY: isize = -26;
pub const EFBIG: isize = -27;
pub const ENOSPC: isize = -28;
pub const ESPIPE: isize = -29;
pub const EROFS: isize = -30;
pub const EMLINK: isize = -31;
pub const EPIPE: isize = -32;
pub const EDOM: isize = -33;
pub const ERANGE: isize = -34;
pub const EDEADLK: isize = -35;
pub const EWOULDBLOCK: isize = -EAGAIN;
pub const ENAMETOOLONG: isize = -36;
pub const ENOSYS: isize = -38;
pub const ENOTEMPTY: isize = -39;
pub const ELOOP: isize = -40;
pub const EOVERFLOW: isize = -75;
pub const ENOTSOCK: isize = -88;
pub const ENOPROTOOPT: isize = -92;
pub const EOPNOTSUPP: isize = -95;
pub const EAFNOSUPPORT: isize = -97;
pub const ETIMEDOUT: isize = -110;
pub const ECONNREFUSED: isize = -111;
pub const EOWNERDEAD: isize = -130;
pub const ECANCELED: isize = -125;
/// Capsicum errnos, numbered as in the Linux Capsicum port.
pub const ECAPMODE: isize = -134;
pub const ENOTCAPABLE: isize = -135;

pub fn kern_err_to_syscall(err: KernelError) -> isize {
    match err {
        KernelError::BadFd => EBADF,
        KernelError::InvalidValue => EINVAL,
        KernelError::TooLarge => E2BIG,
        KernelError::Fault => EFAULT,
        KernelError::TryAgain => EAGAIN,
        KernelError::BrokenPipe => EPIPE,
        KernelError::InUse => EBUSY,
        KernelError::NotPermitted => EPERM,
        KernelError::BufferFull | KernelError::NameTooLong => ENAMETOOLONG,
        KernelError::Fs(FsError::NotFound) => ENOENT,
        KernelError::Fs(FsError::IsADirectory) => EISDIR,
        KernelError::Fs(FsError::NotADirectory) => ENOTDIR,
        KernelError::Fs(FsError::AlreadyExists) => EEXIST,
        KernelError::Fs(FsError::DirectoryNotEmpty) => ENOTEMPTY,
        KernelError::Fs(FsError::Busy) => EBUSY,
        KernelError::Fs(FsError::InvalidInput) => EINVAL, // TODO: Is this right?
        KernelError::Fs(FsError::PermissionDenied) => EACCES,
        KernelError::Fs(FsError::ReadOnlyFilesystem) => EROFS,
        KernelError::Fs(FsError::Io) => EIO,
        KernelError::Fs(FsError::TooManyFiles) => EMFILE,
        KernelError::Fs(FsError::NoDevice) | KernelError::Fs(FsError::DriverNotFound) => ENODEV,
        KernelError::Fs(FsError::NoDeviceOrAddress) => ENXIO,
        KernelError::Fs(FsError::CrossDevice) => EXDEV,
        KernelError::Fs(FsError::InvalidFs) | KernelError::Fs(FsError::OutOfBounds) => EINVAL,
        KernelError::Fs(FsError::Loop) => ELOOP,
        KernelError::NotATty => ENOTTY,
        KernelError::SeekPipe => ESPIPE,
        KernelError::NotSupported => ENOSYS,
        KernelError::NoMemory => ENOMEM,
        KernelError::TimedOut => ETIMEDOUT,
        KernelError::RangeError => ERANGE,
        KernelError::NoChildProcess => ECHILD,
        KernelError::OpNotSupported => EOPNOTSUPP,
        KernelError::NoProtoOpt => ENOPROTOOPT,
        KernelError::Interrupted => EINTR,
        KernelError::NoProcess => ESRCH,
        KernelError::AddressFamilyNotSupported => EAFNOSUPPORT,
        KernelError::Cancelled => ECANCELED,
        KernelError::Deadlock => EDEADLK,
        KernelError::CapMode => ECAPMODE,
        KernelError::NotCapable => ENOTCAPABLE,
        KernelError::NoSpace => ENOSPC,
        KernelError::Overflow => EOVERFLOW,
        KernelError::OwnerDead => EOWNERDEAD,
        KernelError::NotASocket => ENOTSOCK,
        KernelError::NoMemRegion => ENOMEM,
        KernelError::MappingError(map_err) => match map_err {
            crate::error::MapError::AlreadyMapped => EEXIST,
            crate::error::MapError::WalkFailed | crate::error::MapError::NotL3Mapped => EFAULT,
            crate::error::MapError::PhysNotAligned
            | crate::error::MapError::VirtNotAligned
            | crate::error::MapError::SizeMismatch
            | crate::error::MapError::InvalidDescriptor
            | crate::error::MapError::TooSmall
            | crate::error::MapError::NonCanonicalAddress => EINVAL,
        },
        KernelError::Io(_) => EIO,
        KernelError::Exec(_) => ENOEXEC,
        KernelError::Probe(_) => ENODEV,
        KernelError::Other("connection refused") => ECONNREFUSED,
        KernelError::Other(_) => EIO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_filesystem_maps_to_erofs() {
        assert_eq!(
            kern_err_to_syscall(KernelError::Fs(FsError::ReadOnlyFilesystem)),
            EROFS
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::Fs(FsError::PermissionDenied)),
            EACCES
        );
    }

    #[test]
    fn fs_io_maps_to_eio() {
        assert_eq!(EIO, -5);
        assert_eq!(kern_err_to_syscall(KernelError::Fs(FsError::Io)), EIO);
    }

    #[test]
    fn existing_fs_and_invalid_value_errnos_unchanged() {
        let cases = [
            (KernelError::InvalidValue, EINVAL),
            (KernelError::Fs(FsError::NotFound), ENOENT),
            (KernelError::Fs(FsError::IsADirectory), EISDIR),
            (KernelError::Fs(FsError::NotADirectory), ENOTDIR),
            (KernelError::Fs(FsError::AlreadyExists), EEXIST),
            (KernelError::Fs(FsError::DirectoryNotEmpty), ENOTEMPTY),
            (KernelError::Fs(FsError::Busy), EBUSY),
            (KernelError::Fs(FsError::InvalidInput), EINVAL),
            (KernelError::Fs(FsError::PermissionDenied), EACCES),
            (KernelError::Fs(FsError::ReadOnlyFilesystem), EROFS),
            (KernelError::Fs(FsError::TooManyFiles), EMFILE),
            (KernelError::Fs(FsError::NoDevice), ENODEV),
            (KernelError::Fs(FsError::NoDeviceOrAddress), ENXIO),
            (KernelError::Fs(FsError::DriverNotFound), ENODEV),
            (KernelError::Fs(FsError::CrossDevice), EXDEV),
            (KernelError::Other("connection refused"), ECONNREFUSED),
            (KernelError::Fs(FsError::Loop), ELOOP),
            (KernelError::NotASocket, ENOTSOCK),
        ];
        for (err, expected) in cases {
            assert_eq!(kern_err_to_syscall(err), expected);
        }
    }

    #[test]
    fn not_a_socket_and_previously_panicking_variants_do_not_panic() {
        assert_eq!(ENOTSOCK, -88);
        assert_eq!(kern_err_to_syscall(KernelError::NotASocket), ENOTSOCK);
        assert_eq!(kern_err_to_syscall(KernelError::NoMemRegion), ENOMEM);
        assert_eq!(
            kern_err_to_syscall(KernelError::MappingError(
                crate::error::MapError::AlreadyMapped
            )),
            EEXIST
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::MappingError(
                crate::error::MapError::WalkFailed
            )),
            EFAULT
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::MappingError(
                crate::error::MapError::NonCanonicalAddress
            )),
            EINVAL
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::Io(crate::error::IoError::OutOfBounds)),
            EIO
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::Exec(crate::error::ExecError::InvalidElfFormat)),
            ENOEXEC
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::Probe(crate::error::ProbeError::NoMatch)),
            ENODEV
        );
        assert_eq!(
            kern_err_to_syscall(KernelError::Other("unclassified error")),
            EIO
        );
    }
}
