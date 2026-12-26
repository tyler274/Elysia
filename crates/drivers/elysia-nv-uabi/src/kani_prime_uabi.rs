//! Zero-`kani::assume` bounded proof for `prime_uabi`.

use crate::prime_uabi::{
    MAX_NV_MINOR, NV_UABI_POISON_U32, PRIME_EXPORT_VALID_FLAGS, validate_prime_export_ioctl,
};

#[kani::proof]
fn kani_prime_uabi_envelope_fail_closed() {
    let minor: u32 = kani::any();
    let flags: u32 = kani::any();
    let status: u32 = kani::any();
    let ok = validate_prime_export_ioctl(minor, flags, status).is_ok();
    assert_eq!(
        ok,
        status != NV_UABI_POISON_U32
            && minor <= MAX_NV_MINOR
            && (flags & !PRIME_EXPORT_VALID_FLAGS) == 0
    );
}
