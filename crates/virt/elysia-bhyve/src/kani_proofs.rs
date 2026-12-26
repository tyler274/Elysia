//! Zero-`kani::assume` bounded model-checking proofs for `elysia-bhyve`.

use crate::exit_guard::{
    ExitGuardError, MAX_PIO_COUNT, MMIO_POISON_U32, MMIO_POISON_U64, check_mmio_read_u32,
    check_mmio_read_u64, validate_io_exit, validate_mmio_exit,
};

#[kani::proof]
fn kani_bhyve_io_exit_bounds_sound() {
    let size: u8 = kani::any();
    let count: u32 = kani::any();
    let data_offset: u64 = kani::any();
    let run_size: usize = kani::any();

    if let Ok(off) = validate_io_exit(size, count, data_offset, run_size) {
        assert!(size == 1 || size == 2 || size == 4);
        assert!(count >= 1 && count <= MAX_PIO_COUNT);
        let bytes = (size as u64).checked_mul(count as u64).unwrap();
        let end = data_offset.checked_add(bytes).unwrap();
        assert!(end <= run_size as u64);
        assert_eq!(off as u64, data_offset);
    }
}

#[kani::proof]
fn kani_bhyve_mmio_exit_and_poison_fail_closed() {
    let phys_addr: u64 = kani::any();
    let len: u32 = kani::any();
    let win_start: u64 = kani::any();
    let win_len: u64 = kani::any();

    if validate_mmio_exit(phys_addr, len, win_start, win_len).is_ok() {
        assert!(len == 1 || len == 2 || len == 4 || len == 8);
        assert!(win_len > 0);
        let win_end = win_start.checked_add(win_len).unwrap();
        let acc_end = phys_addr.checked_add(len as u64).unwrap();
        assert!(phys_addr >= win_start && acc_end <= win_end);
    }

    let r32: u32 = kani::any();
    assert_eq!(
        check_mmio_read_u32(r32),
        if r32 == MMIO_POISON_U32 {
            Err(ExitGuardError::HostDevicePoison)
        } else {
            Ok(r32)
        }
    );

    let r64: u64 = kani::any();
    assert_eq!(
        check_mmio_read_u64(r64),
        if r64 == MMIO_POISON_U64 {
            Err(ExitGuardError::HostDevicePoison)
        } else {
            Ok(r64)
        }
    );
}
