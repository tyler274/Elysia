use crate::register_test;
use std::ffi::CString;

const KVM_GET_API_VERSION: libc::Ioctl = 0xAE00;
const KVM_CREATE_VM: libc::Ioctl = 0xAE01;
const KVM_CHECK_EXTENSION: libc::Ioctl = 0xAE03;
const KVM_GET_VCPU_MMAP_SIZE: libc::Ioctl = 0xAE04;
const KVM_SET_USER_MEMORY_REGION: libc::Ioctl = 0x4020_AE46u32 as libc::Ioctl;
const KVM_CREATE_IRQCHIP: libc::Ioctl = 0xAE60;
const KVM_IRQFD: libc::Ioctl = 0x4020_AE76u32 as libc::Ioctl;
const KVM_IOEVENTFD: libc::Ioctl = 0x4040_AE79u32 as libc::Ioctl;
const KVM_IOEVENTFD_FLAG_DATAMATCH: u32 = 1 << 0;
const KVM_IOEVENTFD_FLAG_PIO: u32 = 1 << 1;
const KVM_IOEVENTFD_FLAG_DEASSIGN: u32 = 1 << 2;
const KVM_IRQFD_FLAG_DEASSIGN: u32 = 1 << 0;

#[repr(C)]
struct KvmIoeventFd {
    datamatch: u64,
    addr: u64,
    len: u32,
    fd: i32,
    flags: u32,
    pad: [u8; 36],
}

#[repr(C)]
struct KvmIrqFd {
    fd: u32,
    gsi: u32,
    flags: u32,
    resamplefd: u32,
    pad: [u8; 16],
}

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

fn test_kvm_device_contract() {
    enum Sys<'a> {
        Open(&'a CString),
        Ioctl(i32, libc::Ioctl, usize),
        EventFd,
        WriteU64(i32, u64),
        Close(i32),
    }
    // SAFETY: callers supply open descriptors and initialized pointers valid for each syscall.
    let sys = |op: Sys<'_>| -> isize {
        unsafe {
            match op {
                Sys::Open(p) => libc::open(p.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) as isize,
                Sys::Ioctl(f, r, a) => libc::ioctl(f, r, a) as isize,
                Sys::EventFd => libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) as isize,
                Sys::WriteU64(f, v) => libc::write(f, (&raw const v).cast(), 8),
                Sys::Close(f) => libc::close(f) as isize,
            }
        }
    };
    let ioctl_n = |f: i32, req: libc::Ioctl, a: usize| sys(Sys::Ioctl(f, req, a)) as i32;

    let path = CString::new("/dev/kvm").unwrap();
    let fd = sys(Sys::Open(&path)) as i32;
    if fd < 0 {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        assert!(
            err == libc::ENODEV || err == libc::ENOENT,
            "unexpected open(/dev/kvm) failure errno={err}"
        );
        return;
    }

    assert_eq!(ioctl_n(fd, KVM_GET_API_VERSION, 0), 12);
    assert_eq!(
        [
            ioctl_n(fd, KVM_CHECK_EXTENSION, 3),
            ioctl_n(fd, KVM_CHECK_EXTENSION, 0),
            ioctl_n(fd, KVM_CHECK_EXTENSION, 9999),
            ioctl_n(fd, KVM_CHECK_EXTENSION, 32),
            ioctl_n(fd, KVM_CHECK_EXTENSION, 36),
        ],
        [1, 1, 0, 1, 1]
    );
    assert!(ioctl_n(fd, KVM_GET_VCPU_MMAP_SIZE, 0) >= 4096);

    let vm_fd = ioctl_n(fd, KVM_CREATE_VM, 0);
    assert!(vm_fd >= 0, "KVM_CREATE_VM failed");

    // Reject upper-half kernel addresses and NULL userspace_addr.
    for bad_uaddr in [0u64, 0xFFFF_8000_0000_0000u64] {
        let mut reg = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0x1000,
            memory_size: 4096,
            userspace_addr: bad_uaddr,
        };
        assert_eq!(
            ioctl_n(vm_fd, KVM_SET_USER_MEMORY_REGION, (&raw mut reg) as usize),
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
    }

    assert_eq!(ioctl_n(vm_fd, KVM_CREATE_IRQCHIP, 0), 0);

    let io_efd = sys(Sys::EventFd) as i32;
    assert!(io_efd >= 0, "eventfd for ioeventfd failed");
    let mut io_cfg = KvmIoeventFd {
        datamatch: 0x1234,
        addr: 0x3F8,
        len: 4,
        fd: io_efd,
        flags: KVM_IOEVENTFD_FLAG_PIO | KVM_IOEVENTFD_FLAG_DATAMATCH,
        pad: [0; 36],
    };
    assert_eq!(ioctl_n(vm_fd, KVM_IOEVENTFD, (&raw mut io_cfg) as usize), 0);
    io_cfg.flags |= KVM_IOEVENTFD_FLAG_DEASSIGN;
    assert_eq!(ioctl_n(vm_fd, KVM_IOEVENTFD, (&raw mut io_cfg) as usize), 0);

    let irq_efd = sys(Sys::EventFd) as i32;
    assert!(irq_efd >= 0, "eventfd for irqfd failed");
    let mut bad_irq = KvmIrqFd {
        fd: irq_efd as u32,
        gsi: 24,
        flags: 0,
        resamplefd: 0,
        pad: [0; 16],
    };
    assert_eq!(ioctl_n(vm_fd, KVM_IRQFD, (&raw mut bad_irq) as usize), -1);
    let mut irq_cfg = KvmIrqFd {
        fd: irq_efd as u32,
        gsi: 4,
        flags: 0,
        resamplefd: 0,
        pad: [0; 16],
    };
    assert_eq!(ioctl_n(vm_fd, KVM_IRQFD, (&raw mut irq_cfg) as usize), 0);
    assert_eq!(sys(Sys::WriteU64(irq_efd, 1)), 8);
    irq_cfg.flags = KVM_IRQFD_FLAG_DEASSIGN;
    assert_eq!(ioctl_n(vm_fd, KVM_IRQFD, (&raw mut irq_cfg) as usize), 0);
    let _ = sys(Sys::Close(io_efd));
    let _ = sys(Sys::Close(irq_efd));
    let _ = sys(Sys::Close(vm_fd));
    let _ = sys(Sys::Close(fd));
}

register_test!(test_kvm_device_contract);
