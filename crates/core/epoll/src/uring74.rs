//! Pure-safe Linux 7.4+ `io_uring` setup, provided buffer ring (`PBUF_RING`),
//! zero-copy `SEND_ZC`/`RECV_ZC`, and futex SQE validation contracts.
//!
//! Complements `security::io_uring_cbpf` opcode filtering with zero `unsafe`.

/// `IORING_SETUP_SQPOLL`: kernel polling thread submits SQEs.
pub const IORING_SETUP_SQPOLL: u32 = 1 << 1;
/// `IORING_SETUP_COOP_TASKRUN`: cooperative task work scheduling.
pub const IORING_SETUP_COOP_TASKRUN: u32 = 1 << 8;
/// `IORING_SETUP_SQE128`: 128-byte SQE format.
pub const IORING_SETUP_SQE128: u32 = 1 << 10;
/// `IORING_SETUP_CQE32`: 32-byte CQE format.
pub const IORING_SETUP_CQE32: u32 = 1 << 11;
/// `IORING_SETUP_SINGLE_ISSUER`: single task submits to the ring.
pub const IORING_SETUP_SINGLE_ISSUER: u32 = 1 << 12;
/// `IORING_SETUP_DEFER_TASKRUN`: defer task work until explicit wait/enter.
pub const IORING_SETUP_DEFER_TASKRUN: u32 = 1 << 13;

/// Supported setup flag mask for Linux 7.4+ ring configuration checks.
pub const IORING_SETUP_VALID_MASK: u32 = IORING_SETUP_SQPOLL
    | IORING_SETUP_COOP_TASKRUN
    | IORING_SETUP_SQE128
    | IORING_SETUP_CQE32
    | IORING_SETUP_SINGLE_ISSUER
    | IORING_SETUP_DEFER_TASKRUN;

/// `IORING_SEND_ZC_REPORT_USAGE`: request notification CQE usage bit.
pub const IORING_SEND_ZC_REPORT_USAGE: u16 = 1 << 3;
/// `IORING_OP_SEND_ZC` opcode number.
pub const IORING_OP_SEND_ZC_NUM: u8 = 47;
/// `IORING_OP_FUTEX_WAIT` opcode number.
pub const IORING_OP_FUTEX_WAIT_NUM: u8 = 51;
/// `IORING_OP_FUTEX_WAKE` opcode number.
pub const IORING_OP_FUTEX_WAKE_NUM: u8 = 52;
/// `IORING_OP_FUTEX_WAITV` opcode number.
pub const IORING_OP_FUTEX_WAITV_NUM: u8 = 53;
/// `IORING_OP_RECV_ZC` opcode number.
pub const IORING_OP_RECV_ZC_NUM: u8 = 58;

/// Maximum ring entries accepted by `io_uring_setup` validation.
pub const MAX_URING_ENTRIES: u32 = 32_768;
/// Maximum provided buffer ring (`PBUF_RING`) entries.
pub const MAX_PBUF_RING_ENTRIES: u32 = 32_768;
/// Maximum `IORING_OP_FUTEX_WAITV` entries in a single SQE.
pub const MAX_URING_FUTEX_WAITV: u32 = 128;

/// Errors returned by Linux 7.4+ `io_uring` contract checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Uring74Error {
    /// Unknown or incompatible setup/SQE flag combination (`EINVAL`).
    InvalidFlags,
    /// Ring entry count is zero, non-power-of-two, or exceeds maximum (`EINVAL`).
    InvalidEntries,
    /// Buffer pointer is null, unaligned, or wraps around (`EINVAL`/`EFAULT`).
    InvalidBuffer,
    /// Provided buffer ring is empty (`ENOBUFS`).
    NoBuffers,
    /// Provided buffer ring is already at capacity (`ENOSPC`).
    RingFull,
    /// Futex count or flags violate Linux 7.4+ ABI bounds (`EINVAL`).
    InvalidFutexSqe,
}

/// Validates `io_uring_setup` flags and entry counts for Linux 7.4+ rings.
pub const fn validate_uring_setup(entries: u32, flags: u32) -> Result<(), Uring74Error> {
    if entries == 0 || entries > MAX_URING_ENTRIES || !entries.is_power_of_two() {
        return Err(Uring74Error::InvalidEntries);
    }
    if (flags & !IORING_SETUP_VALID_MASK) != 0 {
        return Err(Uring74Error::InvalidFlags);
    }
    let defer = (flags & IORING_SETUP_DEFER_TASKRUN) != 0;
    let single = (flags & IORING_SETUP_SINGLE_ISSUER) != 0;
    let sqpoll = (flags & IORING_SETUP_SQPOLL) != 0;
    if defer && (!single || sqpoll) {
        return Err(Uring74Error::InvalidFlags);
    }
    Ok(())
}

/// Validates zero-copy `IORING_OP_SEND_ZC` / `IORING_OP_RECV_ZC` SQE bounds.
pub const fn validate_zc_sqe(
    opcode: u8,
    addr: u64,
    len: u32,
    zc_flags: u16,
) -> Result<(), Uring74Error> {
    if opcode != IORING_OP_SEND_ZC_NUM && opcode != IORING_OP_RECV_ZC_NUM {
        return Err(Uring74Error::InvalidFlags);
    }
    if (zc_flags & !IORING_SEND_ZC_REPORT_USAGE) != 0 {
        return Err(Uring74Error::InvalidFlags);
    }
    if opcode == IORING_OP_RECV_ZC_NUM && zc_flags != 0 {
        return Err(Uring74Error::InvalidFlags);
    }
    if addr == 0 || len == 0 {
        return Err(Uring74Error::InvalidBuffer);
    }
    if addr.checked_add(len as u64).is_none() {
        return Err(Uring74Error::InvalidBuffer);
    }
    Ok(())
}

/// Validates `IORING_OP_FUTEX_WAIT`/`WAKE`/`WAITV` SQE parameters.
pub const fn validate_futex_sqe(
    opcode: u8,
    uaddr: u64,
    nr_futexes: u32,
    futex_flags: u32,
) -> Result<(), Uring74Error> {
    // Allow FUTEX2_SIZE_U32 (0x02) or FUTEX2_SIZE_U64 (0x03) plus FUTEX2_PRIVATE (0x80).
    let valid_flags = 0x02u32 | 0x03u32 | 0x80u32;
    if (futex_flags & !valid_flags) != 0 {
        return Err(Uring74Error::InvalidFutexSqe);
    }
    let size_bits = futex_flags & 0x03u32;
    if size_bits != 0x02 && size_bits != 0x03 {
        return Err(Uring74Error::InvalidFutexSqe);
    }
    let align = if size_bits == 0x03 { 8u64 } else { 4u64 };
    if uaddr == 0 || (uaddr & (align - 1)) != 0 || uaddr.checked_add(align).is_none() {
        return Err(Uring74Error::InvalidBuffer);
    }
    match opcode {
        IORING_OP_FUTEX_WAIT_NUM | IORING_OP_FUTEX_WAKE_NUM => {
            if nr_futexes != 1 {
                return Err(Uring74Error::InvalidFutexSqe);
            }
            Ok(())
        }
        IORING_OP_FUTEX_WAITV_NUM => {
            if nr_futexes == 0 || nr_futexes > MAX_URING_FUTEX_WAITV {
                return Err(Uring74Error::InvalidFutexSqe);
            }
            Ok(())
        }
        _ => Err(Uring74Error::InvalidFlags),
    }
}

/// Bounded accounting state for a Linux 7.4+ provided buffer ring (`PBUF_RING`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PbufRing {
    bgid: u16,
    capacity: u32,
    available: u32,
    head: u32,
    tail: u32,
}

impl PbufRing {
    /// Creates an empty provided buffer ring with power-of-two capacity.
    pub const fn new(bgid: u16, capacity: u32) -> Result<Self, Uring74Error> {
        if capacity == 0 || capacity > MAX_PBUF_RING_ENTRIES || !capacity.is_power_of_two() {
            return Err(Uring74Error::InvalidEntries);
        }
        Ok(Self {
            bgid,
            capacity,
            available: 0,
            head: 0,
            tail: 0,
        })
    }

    /// Returns the buffer group ID.
    pub const fn bgid(&self) -> u16 {
        self.bgid
    }

    /// Returns the total ring capacity.
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    /// Returns the number of buffers currently available to the kernel.
    pub const fn available(&self) -> u32 {
        self.available
    }

    /// Publishes one buffer slot into the ring.
    pub const fn push(&mut self) -> Result<u32, Uring74Error> {
        if self.available >= self.capacity {
            return Err(Uring74Error::RingFull);
        }
        let slot = self.tail & (self.capacity - 1);
        self.tail = self.tail.wrapping_add(1);
        self.available += 1;
        Ok(slot)
    }

    /// Consumes one buffer slot from the ring for a receive/read operation.
    pub const fn pop(&mut self) -> Result<u32, Uring74Error> {
        if self.available == 0 {
            return Err(Uring74Error::NoBuffers);
        }
        let slot = self.head & (self.capacity - 1);
        self.head = self.head.wrapping_add(1);
        self.available -= 1;
        Ok(slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defer_taskrun_requires_single_issuer_and_forbids_sqpoll() {
        assert_eq!(
            validate_uring_setup(64, IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN),
            Ok(())
        );
        assert_eq!(
            validate_uring_setup(64, IORING_SETUP_DEFER_TASKRUN),
            Err(Uring74Error::InvalidFlags)
        );
        assert_eq!(
            validate_uring_setup(
                64,
                IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN | IORING_SETUP_SQPOLL
            ),
            Err(Uring74Error::InvalidFlags)
        );
        assert_eq!(
            validate_uring_setup(48, 0),
            Err(Uring74Error::InvalidEntries)
        );
    }

    #[test]
    fn zc_futex_and_pbuf_ring_contracts() {
        assert_eq!(
            validate_zc_sqe(
                IORING_OP_SEND_ZC_NUM,
                0x4000,
                1024,
                IORING_SEND_ZC_REPORT_USAGE
            ),
            Ok(())
        );
        assert_eq!(
            validate_zc_sqe(
                IORING_OP_RECV_ZC_NUM,
                0x4000,
                1024,
                IORING_SEND_ZC_REPORT_USAGE
            ),
            Err(Uring74Error::InvalidFlags)
        );
        assert_eq!(
            validate_futex_sqe(IORING_OP_FUTEX_WAIT_NUM, 0x1000, 1, 0x82),
            Ok(())
        );
        assert_eq!(
            validate_futex_sqe(IORING_OP_FUTEX_WAITV_NUM, 0x1008, 129, 0x83),
            Err(Uring74Error::InvalidFutexSqe)
        );

        let mut ring = PbufRing::new(7, 2).unwrap();
        assert_eq!(ring.pop(), Err(Uring74Error::NoBuffers));
        assert_eq!(ring.push(), Ok(0));
        assert_eq!(ring.push(), Ok(1));
        assert_eq!(ring.push(), Err(Uring74Error::RingFull));
        assert_eq!(ring.pop(), Ok(0));
        assert_eq!(ring.available(), 1);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_defer_taskrun_invariants() {
        let entries: u32 = kani::any();
        let flags: u32 = kani::any();
        if validate_uring_setup(entries, flags).is_ok() {
            assert!(entries > 0 && entries <= MAX_URING_ENTRIES && entries.is_power_of_two());
            if (flags & IORING_SETUP_DEFER_TASKRUN) != 0 {
                assert!((flags & IORING_SETUP_SINGLE_ISSUER) != 0);
                assert!((flags & IORING_SETUP_SQPOLL) == 0);
            }
        }
    }
}
