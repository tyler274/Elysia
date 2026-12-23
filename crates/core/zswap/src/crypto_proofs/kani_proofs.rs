//! Zero-`kani::assume` bounded model-checking harnesses for `elysian-zswap-crypto-proofs`.

use crate::crypto_proofs::slab_slot::{SlabError, SlabSlot};
use crate::crypto_proofs::swap_crypto::{
    SwapGateFlags, check_swappable, encrypt_model_in_place, model_tag, zeroize_and_verify,
};

#[kani::proof]
fn kani_memfd_secret_and_rt_gate_fail_closed() {
    let flags = SwapGateFlags {
        memfd_secret: kani::any(),
        rt_pinned: kani::any(),
        mlocked: kani::any(),
        confidential_vm: kani::any(),
    };
    let ok = check_swappable(flags).is_ok();
    let any_forbidden =
        flags.memfd_secret || flags.rt_pinned || flags.mlocked || flags.confidential_vm;
    assert_eq!(ok, !any_forbidden);
}

#[kani::proof]
fn kani_slab_slot_no_double_free_and_no_uaf() {
    let slot = SlabSlot::new();
    let h1 = slot.try_alloc().unwrap();
    assert_eq!(slot.try_alloc(), Err(SlabError::AlreadyLive));
    assert!(slot.try_pin(h1).is_ok());
    assert_eq!(slot.try_free(h1), Err(SlabError::Pinned));
    assert!(slot.unpin(h1).is_ok());
    assert!(slot.try_free(h1).is_ok());
    assert_eq!(slot.try_free(h1), Err(SlabError::StaleOrFreed));
    let h2 = slot.try_alloc().unwrap();
    assert!(h2.generation > h1.generation);
    assert_eq!(slot.try_pin(h1), Err(SlabError::StaleOrFreed));
    assert_eq!(slot.try_free(h1), Err(SlabError::StaleOrFreed));
}

#[kani::proof]
fn kani_zeroize_clears_all_bytes_and_encrypt_roundtrip() {
    let b0: u8 = kani::any();
    let b1: u8 = kani::any();
    let mut buf = [b0, b1];
    let tag = encrypt_model_in_place(0xA5A5_5A5A, 7, 1, &mut buf);
    assert_eq!(tag, model_tag(0xA5A5_5A5A, 7, 1, &buf));
    assert!(
        crate::crypto_proofs::swap_crypto::decrypt_model_in_place(0xA5A5_5A5A, 7, 1, &mut buf, tag)
            .is_ok()
    );
    assert!(buf[0] == b0 && buf[1] == b1);
    assert!(zeroize_and_verify(&mut buf).is_ok());
    assert!(buf[0] == 0 && buf[1] == 0);
}
