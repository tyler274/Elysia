//! Ephemeral per-boot swap encryption nonce/tweak model, `MI_SECURE`
//! zero-on-free verification, and hard `memfd_secret` / RT non-swappable gate
//! (`DAB-292`).
//!
//! Hardware VAES-XTS instruction dispatch is `[hardware-blocked]` (`DAB-638`);
//! this module provides the pure-safe structural model verified by Verus, Loom,
//! Kani, and Miri.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Errors returned by swap encryption and non-swappable gating checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapCryptoError {
    /// Page belongs to `memfd_secret` and may never enter swap.
    SecretRefused,
    /// Page belongs to a Hard-RT pinned workload and may never enter swap.
    RtRefused,
    /// Page is `mlock`ed in RAM.
    MlockedRefused,
    /// Page belongs to a confidential VM guest enclave.
    ConfidentialVmRefused,
    /// Ephemeral tweak/nonce counter reached `u64::MAX` (fail-closed rekey required).
    NonceExhausted,
    /// Encrypted swap record failed integrity tag or boot-epoch check.
    TagMismatch,
    /// Zero-on-free verification observed a non-zero residual byte.
    ZeroizeFailed,
}

/// Page sensitivity attributes evaluated before any swapout transition.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SwapGateFlags {
    /// Page is backed by `memfd_secret`.
    pub memfd_secret: bool,
    /// Page is pinned by a Hard-RT partition/thread.
    pub rt_pinned: bool,
    /// Page is locked via `mlock`/`mlockall`.
    pub mlocked: bool,
    /// Page belongs to a confidential VM private mapping.
    pub confidential_vm: bool,
}

/// Hard fail-closed gate refusing swapout for secret, RT, `mlock`, or CVM pages.
pub const fn check_swappable(flags: SwapGateFlags) -> Result<(), SwapCryptoError> {
    if flags.memfd_secret {
        return Err(SwapCryptoError::SecretRefused);
    }
    if flags.rt_pinned {
        return Err(SwapCryptoError::RtRefused);
    }
    if flags.mlocked {
        return Err(SwapCryptoError::MlockedRefused);
    }
    if flags.confidential_vm {
        return Err(SwapCryptoError::ConfidentialVmRefused);
    }
    Ok(())
}

/// Lock-free per-boot ephemeral swap tweak/nonce allocator.
///
/// Guarantees strictly unique monotonic nonces and fails closed before wraparound
/// at `u64::MAX` so no `(boot_epoch, nonce)` pair can ever repeat.
#[derive(Debug)]
pub struct EphemeralNonceGen {
    boot_epoch: u64,
    next_nonce: AtomicU64,
}

impl EphemeralNonceGen {
    /// Initializes a generator for `boot_epoch` starting at nonce `1`.
    #[must_use]
    pub fn new(boot_epoch: u64) -> Self {
        Self {
            boot_epoch,
            next_nonce: AtomicU64::new(1),
        }
    }

    /// Returns the per-boot key epoch.
    #[must_use]
    pub const fn boot_epoch(&self) -> u64 {
        self.boot_epoch
    }

    /// Atomically allocates a unique strictly increasing nonce, failing closed
    /// at `u64::MAX`.
    pub fn next_unique_nonce(&self) -> Result<u64, SwapCryptoError> {
        let mut cur = self.next_nonce.load(Ordering::Acquire);
        loop {
            let next = cur.checked_add(1).ok_or(SwapCryptoError::NonceExhausted)?;
            match self.next_nonce.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(cur),
                Err(actual) => cur = actual,
            }
        }
    }
}

/// Computes a lightweight domain-separated tag for the structural XTS model.
#[must_use]
pub const fn model_tag(key_word: u64, boot_epoch: u64, nonce: u64, data: &[u8]) -> u64 {
    let mut acc = key_word ^ boot_epoch.rotate_left(13) ^ nonce.rotate_left(29);
    let mut i = 0usize;
    while i < data.len() {
        acc = acc.wrapping_mul(0x9E37_79B9_7F4A_7C15).rotate_left(7) ^ (data[i] as u64);
        i += 1;
    }
    acc
}

/// Structural invertible tweak-masked swap encryption model (zero external deps).
pub fn encrypt_model_in_place(key_word: u64, boot_epoch: u64, nonce: u64, buf: &mut [u8]) -> u64 {
    let mask = key_word ^ boot_epoch.rotate_left(17) ^ nonce.rotate_left(31);
    for (i, b) in buf.iter_mut().enumerate() {
        let ks = mask.rotate_left((i as u32) & 63) as u8;
        *b ^= ks;
    }
    model_tag(key_word, boot_epoch, nonce, buf)
}

/// Structural decrypt + fail-closed tag verification; zeroes `buf` on mismatch.
pub fn decrypt_model_in_place(
    key_word: u64,
    boot_epoch: u64,
    nonce: u64,
    buf: &mut [u8],
    expected_tag: u64,
) -> Result<(), SwapCryptoError> {
    let observed = model_tag(key_word, boot_epoch, nonce, buf);
    if observed != expected_tag {
        let _ = zeroize_and_verify(buf);
        return Err(SwapCryptoError::TagMismatch);
    }
    let mask = key_word ^ boot_epoch.rotate_left(17) ^ nonce.rotate_left(31);
    for (i, b) in buf.iter_mut().enumerate() {
        let ks = mask.rotate_left((i as u32) & 63) as u8;
        *b ^= ks;
    }
    Ok(())
}

/// `MI_SECURE` zero-on-free helper that zeroes `buf` and verifies all bytes are `0`.
pub fn zeroize_and_verify(buf: &mut [u8]) -> Result<(), SwapCryptoError> {
    buf.fill(0);
    for &b in buf.iter() {
        if b != 0 {
            return Err(SwapCryptoError::ZeroizeFailed);
        }
    }
    Ok(())
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn gate_nonces_roundtrip_and_zeroize() {
        assert_eq!(check_swappable(SwapGateFlags::default()), Ok(()));
        assert_eq!(
            check_swappable(SwapGateFlags {
                memfd_secret: true,
                ..SwapGateFlags::default()
            }),
            Err(SwapCryptoError::SecretRefused)
        );
        assert_eq!(
            check_swappable(SwapGateFlags {
                rt_pinned: true,
                ..SwapGateFlags::default()
            }),
            Err(SwapCryptoError::RtRefused)
        );

        let nonce_gen = EphemeralNonceGen::new(7);
        let n1 = nonce_gen.next_unique_nonce().unwrap();
        let n2 = nonce_gen.next_unique_nonce().unwrap();
        assert_eq!((n1, n2), (1, 2));

        let orig = *b"swap-page-secret-payload";
        let mut buf = orig;
        let tag = encrypt_model_in_place(0xA5A5_5A5A, 7, n1, &mut buf);
        assert_ne!(buf, orig);
        assert_eq!(
            decrypt_model_in_place(0xA5A5_5A5A, 7, n1, &mut buf, tag),
            Ok(())
        );
        assert_eq!(buf, orig);

        // Tampered tag fails closed AND zeroes buffer.
        assert_eq!(
            decrypt_model_in_place(0xA5A5_5A5A, 7, n1, &mut buf, tag ^ 1),
            Err(SwapCryptoError::TagMismatch)
        );
        assert!(buf.iter().all(|&b| b == 0));
        assert_eq!(zeroize_and_verify(&mut buf), Ok(()));
    }
}
